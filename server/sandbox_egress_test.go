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

func TestSandboxEgressPortAllowlistIsExactAcrossProtocols(t *testing.T) {
	allow := []db.AssetInterceptRule{{
		Enabled: true,
		Action:  "allow",
		Kind:    "fuzzy_url",
		Pattern: "//192.168.10.205:18001",
	}}
	for _, scheme := range []string{"http", "https", "tcp"} {
		request := sandbox.EgressPolicyRequest{TaskID: 19, Host: "192.168.10.205", Port: 18001, Scheme: scheme}
		if decision := sandboxEgressAssetGate(nil, allow, nil, nil, nil, request); !decision.Allowed {
			t.Errorf("authorized %s port was denied: %+v", scheme, decision)
		}
	}
	for _, test := range []struct {
		host string
		port int
	}{
		{host: "192.168.10.205", port: 18002},
		{host: "192.168.10.205.attacker.example", port: 18001},
	} {
		request := sandbox.EgressPolicyRequest{TaskID: 19, Host: test.host, Port: test.port, Scheme: "tcp"}
		if decision := sandboxEgressAssetGate(nil, allow, nil, nil, nil, request); decision.Allowed {
			t.Errorf("out-of-scope endpoint %s:%d was allowed", test.host, test.port)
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

func TestSandboxEgressAllowsPublicCollectionDestinations(t *testing.T) {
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
	for _, host := range []string{"api.ip.sb", "www.baidu.com", "web.yy.com", "i.qr.weibo.cn"} {
		if decision := requestDecision(taskID, host); !decision.Allowed {
			t.Errorf("public collection destination %q denied: %+v", host, decision)
		}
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
