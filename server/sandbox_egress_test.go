package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/wpsec/ARTEX-local/db"
	"github.com/wpsec/ARTEX-local/sandbox"
)

func TestSandboxEgressPolicyUsesDedicatedToken(t *testing.T) {
	t.Parallel()
	server := &Server{sandboxEgressPolicyToken: "gateway-token"}
	req := httptest.NewRequest("GET", "/api/internal/sandbox-egress/health", nil)
	if server.sandboxEgressAuthorized(req) {
		t.Fatal("missing token authorized sandbox egress policy")
	}
	req.Header.Set("Authorization", "Bearer gateway-token")
	if !server.sandboxEgressAuthorized(req) {
		t.Fatal("dedicated egress token was rejected")
	}
	req.Header.Set("Authorization", "Bearer unrelated-token")
	if server.sandboxEgressAuthorized(req) {
		t.Fatal("wrong token authorized sandbox egress policy")
	}
}

func TestSandboxEgressTunnelCannotBypassBlockedURL(t *testing.T) {
	block := []db.AssetInterceptRule{{Kind: "exact_url", Pattern: "https://target.example.test/private", Enabled: true}}
	for _, test := range []struct {
		scheme  string
		host    string
		port    int
		allowed bool
	}{
		{"tcp", "target.example.test", 443, false},
		{"https", "target.example.test", 443, false},
		{"tcp", "target.example.test", 22, true},
		{"tcp", "other.example.test", 443, true},
	} {
		request := sandbox.EgressPolicyRequest{TaskID: 1, Host: test.host, Port: test.port, Scheme: test.scheme}
		decision := sandboxEgressAssetGate(block, nil, []string{test.host}, nil, nil, request)
		if decision.Allowed != test.allowed {
			t.Errorf("%s %s:%d allowed=%v", test.scheme, test.host, test.port, decision.Allowed)
		}
	}
}

func TestSandboxTaskEgressDenial(t *testing.T) {
	t.Parallel()
	checks := []struct {
		name      string
		lifecycle taskLifecycleState
		port      int
		deny      bool
		category  string
	}{
		{name: "普通端点交给授权检查", port: 8080},
		{name: "管理端口", port: 22, deny: true, category: "protected_management_port"},
		{name: "已暂停", lifecycle: taskLifecycleState{Paused: true}, port: 8080, deny: true},
		{name: "排队中", lifecycle: taskLifecycleState{Queued: true}, port: 8080, deny: true},
		{name: "停止中", lifecycle: taskLifecycleState{Status: "stopping"}, port: 8080, deny: true},
		{name: "已完成", lifecycle: taskLifecycleState{Status: "done"}, port: 8080, deny: true},
	}
	for _, check := range checks {
		t.Run(check.name, func(t *testing.T) {
			reason, category := sandboxTaskEgressDenial(check.lifecycle, check.port)
			if (reason != "") != check.deny || category != check.category {
				t.Fatalf("reason=%q category=%q", reason, category)
			}
		})
	}
}

func TestSandboxExactEgressGrant(t *testing.T) {
	t.Parallel()
	request := sandbox.EgressPolicyRequest{Host: "fixture.example.test", Scheme: "https", Port: 8443}
	if sandboxHasExactEgressGrant(nil, request) {
		t.Fatal("空规则不能授权连接")
	}
	for _, check := range []struct {
		kind, pattern string
		enabled, want bool
	}{
		{"exact_url", "https://fixture.example.test:8443", true, true},
		{"exact_url", "https://fixture.example.test:8443", false, false},
		{"exact_url", "https://fixture.example.test:443", true, false},
		{"exact_url", "tcp://fixture.example.test:8443", true, false},
		{"exact_url", "https://other.example.test:8443", true, false},
		{"exact_url", "https://fixture.example.test:8443/path", true, false},
		{"exact_domain", "fixture.example.test", true, false},
		{"cidr", "192.0.2.0/24", true, false},
	} {
		allow := []db.AssetInterceptRule{{Kind: check.kind, Pattern: check.pattern, Enabled: check.enabled}}
		if sandboxHasExactEgressGrant(allow, request) != check.want {
			t.Errorf("kind=%s pattern=%s enabled=%v want=%v", check.kind, check.pattern, check.enabled, check.want)
		}
	}
}

func TestNormalizeSandboxEgressHost(t *testing.T) {
	t.Parallel()
	valid, err := normalizeSandboxEgressHost("Target.Example.Test.")
	if err != nil || valid != "target.example.test" {
		t.Fatalf("normalized host = %q, err=%v", valid, err)
	}
	if _, err := normalizeSandboxEgressHost("target.example.test/path"); err == nil {
		t.Fatal("path-bearing host accepted")
	}
}

func TestValidSandboxEgressHoneypotReportKeepsLowRulesReviewOnly(t *testing.T) {
	base := sandbox.EgressHoneypotReport{
		TaskID: 1, Host: "target.example.test", Port: 443, Scheme: "https", Signal: "deception_fingerprint",
	}
	for _, confidence := range []string{"low", "medium", "high"} {
		report := base
		report.Confidence = confidence
		if !validSandboxEgressHoneypotReport(report) {
			t.Fatalf("confidence %q was rejected", confidence)
		}
	}
	invalid := base
	invalid.Confidence = "unknown"
	if validSandboxEgressHoneypotReport(invalid) {
		t.Fatal("unsupported confidence was accepted")
	}
	maliciousFile := base
	maliciousFile.Signal = "malicious_file_delivery"
	maliciousFile.Confidence = "high"
	if !validSandboxEgressHoneypotReport(maliciousFile) {
		t.Fatal("malicious-file delivery signal was rejected")
	}
}

func TestSandboxEgressAllowsManualTaskLinkedIPWithoutCyberspaceSelection(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("PostgreSQL unavailable: %v", err)
	}
	t.Cleanup(func() {
		if err := m.Close(); err != nil {
			t.Errorf("close manager: %v", err)
		}
	})
	task, err := m.CreateTask("手工靶场", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, err := parseTaskID(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	assetID, err := m.Assets().UpsertIP(db.UpsertIPReq{IP: "198.51.100.32", TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := m.pg.DeleteTask(taskID); err != nil {
			t.Errorf("cleanup task: %v", err)
		}
		if _, err := m.pg.Exec(`DELETE FROM assets WHERE id=$1`, assetID); err != nil {
			t.Errorf("cleanup asset: %v", err)
		}
	})

	s := &Server{m: m, sandboxEgressPolicyToken: "fixture-policy"}
	requestBody, err := json.Marshal(sandbox.EgressPolicyRequest{
		TaskID: taskID, Host: "198.51.100.32", Port: 80, Scheme: "http",
	})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/internal/sandbox-egress/authorize", strings.NewReader(string(requestBody)))
	request.Header.Set("Authorization", "Bearer fixture-policy")
	response := httptest.NewRecorder()
	s.authorizeSandboxEgress(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	var decision sandbox.EgressPolicyResponse
	if err := json.NewDecoder(response.Body).Decode(&decision); err != nil {
		t.Fatal(err)
	}
	if !decision.Allowed {
		t.Fatalf("manual linked target denied: %+v", decision)
	}

	requestBody, err = json.Marshal(sandbox.EgressPolicyRequest{
		TaskID: taskID, Host: "pypi.org", Port: 443, Scheme: "https",
	})
	if err != nil {
		t.Fatal(err)
	}
	request = httptest.NewRequest(http.MethodPost, "/api/internal/sandbox-egress/authorize", strings.NewReader(string(requestBody)))
	request.Header.Set("Authorization", "Bearer fixture-policy")
	response = httptest.NewRecorder()
	s.authorizeSandboxEgress(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("dependency status=%d body=%s", response.Code, response.Body.String())
	}
	if err := json.NewDecoder(response.Body).Decode(&decision); err != nil {
		t.Fatal(err)
	}
	if !decision.Allowed {
		t.Fatalf("dependency request was treated as target scope: %+v", decision)
	}

	requestBody, err = json.Marshal(sandbox.EgressPolicyRequest{
		TaskID: taskID, Host: "cdn.example.test", Port: 443, Scheme: "https",
	})
	if err != nil {
		t.Fatal(err)
	}
	request = httptest.NewRequest(http.MethodPost, "/api/internal/sandbox-egress/authorize", strings.NewReader(string(requestBody)))
	request.Header.Set("Authorization", "Bearer fixture-policy")
	response = httptest.NewRecorder()
	s.authorizeSandboxEgress(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("unrelated outbound status=%d body=%s", response.Code, response.Body.String())
	}
	if err := json.NewDecoder(response.Body).Decode(&decision); err != nil {
		t.Fatal(err)
	}
	if !decision.Allowed {
		t.Fatalf("unrelated outbound request denied: %+v", decision)
	}
}

func TestSandboxEgressDoesNotRequireCyberspaceScopeAtConnectionTime(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("PostgreSQL unavailable: %v", err)
	}
	t.Cleanup(func() {
		if err := m.Close(); err != nil {
			t.Errorf("close manager: %v", err)
		}
	})
	task, err := m.CreateTaskWithOptions("198.51.100.33", "fixture", db.TaskCreateOptions{CyberspaceProviderIDs: []string{"fixture"}})
	if err != nil {
		t.Fatal(err)
	}
	taskID, err := parseTaskID(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	assetID, err := m.Assets().UpsertIP(db.UpsertIPReq{IP: "198.51.100.33", TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := m.pg.DeleteTask(taskID); err != nil {
			t.Errorf("cleanup task: %v", err)
		}
		if _, err := m.pg.Exec(`DELETE FROM assets WHERE id=$1`, assetID); err != nil {
			t.Errorf("cleanup asset: %v", err)
		}
	})

	s := &Server{m: m, sandboxEgressPolicyToken: "fixture-policy"}
	requestBody, err := json.Marshal(sandbox.EgressPolicyRequest{
		TaskID: taskID, Host: "198.51.100.33", Port: 80, Scheme: "http",
	})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/internal/sandbox-egress/authorize", strings.NewReader(string(requestBody)))
	request.Header.Set("Authorization", "Bearer fixture-policy")
	response := httptest.NewRecorder()
	s.authorizeSandboxEgress(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	var decision sandbox.EgressPolicyResponse
	if err := json.NewDecoder(response.Body).Decode(&decision); err != nil {
		t.Fatal(err)
	}
	if !decision.Allowed {
		t.Fatalf("declared target was denied by connection policy: %+v", decision)
	}
}

func TestSandboxEgressAllowsScanningAndBlocksOnlyUnscopedPublicCollection(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("PostgreSQL unavailable: %v", err)
	}
	t.Cleanup(func() {
		if err := m.Close(); err != nil {
			t.Errorf("close manager: %v", err)
		}
	})
	task, err := m.CreateTask("https://httpbin.org", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, err := parseTaskID(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := m.pg.DeleteTask(taskID); err != nil {
			t.Errorf("cleanup task: %v", err)
		}
	})
	s := &Server{m: m, sandboxEgressPolicyToken: "fixture-policy"}
	s.seed(task, task.Description)

	requestDecision := func(id int64, host string) sandbox.EgressPolicyResponse {
		t.Helper()
		body, err := json.Marshal(sandbox.EgressPolicyRequest{TaskID: id, Host: host, Port: 443, Scheme: "https"})
		if err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodPost, "/api/internal/sandbox-egress/authorize", strings.NewReader(string(body)))
		request.Header.Set("Authorization", "Bearer fixture-policy")
		response := httptest.NewRecorder()
		s.authorizeSandboxEgress(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
		}
		var decision sandbox.EgressPolicyResponse
		if err := json.NewDecoder(response.Body).Decode(&decision); err != nil {
			t.Fatal(err)
		}
		return decision
	}

	if decision := requestDecision(taskID, "httpbin.org"); !decision.Allowed {
		t.Fatalf("declared public target denied: %+v", decision)
	}
	if decision := requestDecision(taskID, "example.org"); !decision.Allowed {
		t.Fatalf("normal probing traffic was blocked by egress scope: %+v", decision)
	}
	if decision := requestDecision(taskID, "api.ip.sb"); decision.Allowed || decision.Reason != "疑似目标诱导的公开服务信息采集已阻断；原目标和其他测试继续执行" {
		t.Fatalf("public collection decision=%+v", decision)
	}
	events, err := m.PG().ListTaskSecurityEvents(taskID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) == 0 || events[0].Category != "target_induced_public_service_collection" || events[0].TargetHost != "api.ip.sb" || events[0].TargetPort != 443 {
		t.Fatalf("public collection event=%+v", events)
	}

	explicitTask, err := m.CreateTask("https://weibo.com", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	explicitTaskID, err := parseTaskID(explicitTask.ID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := m.pg.DeleteTask(explicitTaskID); err != nil {
			t.Errorf("cleanup explicit public target: %v", err)
		}
	})
	s.seed(explicitTask, explicitTask.Description)
	if decision := requestDecision(explicitTaskID, "weibo.com"); !decision.Allowed {
		t.Fatalf("explicit public target was treated as target-induced collection: %+v", decision)
	}
}

func TestSandboxEgressPolicyRouteIsExact(t *testing.T) {
	t.Parallel()
	if !sandboxEgressPolicyRoute("/api/internal/sandbox-egress/authorize") {
		t.Fatal("registered policy route is not exempt from console JWT")
	}
	if !sandboxEgressPolicyRoute("/api/internal/sandbox-egress/network-pool") {
		t.Fatal("network pool policy route is not registered")
	}
	if !sandboxEgressPolicyRoute("/api/internal/sandbox-egress/honeypot") {
		t.Fatal("honeypot policy route is not registered")
	}
	if sandboxEgressPolicyRoute("/api/internal/sandbox-egress/future") {
		t.Fatal("unknown internal route bypasses console JWT")
	}
}

func TestSandboxNetworkPoolPolicyRequiresTokenAndAvailableStore(t *testing.T) {
	s := &Server{sandboxEgressPolicyToken: "fixture-policy"}
	for _, tc := range []struct {
		token string
		want  int
	}{
		{"", http.StatusUnauthorized},
		{"Bearer fixture-other", http.StatusUnauthorized},
		{"Bearer fixture-policy", http.StatusServiceUnavailable},
	} {
		req := httptest.NewRequest(http.MethodPost, "/api/internal/sandbox-egress/network-pool", strings.NewReader(`{"task_id":42,"subnet":"10.128.0.0/16"}`))
		req.Header.Set("Authorization", tc.token)
		response := httptest.NewRecorder()
		s.authorizeSandboxNetworkPool(response, req)
		if response.Code != tc.want {
			t.Fatalf("token fixture status = %d, want %d", response.Code, tc.want)
		}
	}
}
