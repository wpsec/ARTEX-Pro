package server

import (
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
}

func TestSandboxEgressIntentServiceKeepsOrdinaryIntentInTaskScopeMode(t *testing.T) {
	intent := &db.Node{Kind: "intent", Payload: []byte(`{"source":"agent","summary":"常规任务意图"}`)}
	_, matched, restricted := sandboxEgressIntentService(intent, sandbox.EgressPolicyRequest{
		Host: "target.example.test", Port: 443, Scheme: "https",
	})
	if matched || restricted {
		t.Fatalf("普通意图不应启用服务画像限制 matched=%v restricted=%v", matched, restricted)
	}
}

func TestSandboxEgressIntentServiceRestrictsExplicitProfiles(t *testing.T) {
	intent := &db.Node{Kind: "intent", Payload: []byte(`{
		"source":"cyberspace_search","execution_mode":"approved_services","scope_host":"target.example.test",
		"service_hints":[{"host":"target.example.test","protocol":"https","port":"443"}]
	}`)}
	service, matched, restricted := sandboxEgressIntentService(intent, sandbox.EgressPolicyRequest{
		Host: "target.example.test", Port: 443, Scheme: "https",
	})
	if !restricted || !matched || service.Host != "target.example.test" {
		t.Fatalf("精确服务画像未命中 service=%+v matched=%v restricted=%v", service, matched, restricted)
	}
	_, matched, restricted = sandboxEgressIntentService(intent, sandbox.EgressPolicyRequest{
		Host: "target.example.test", Port: 8443, Scheme: "https",
	})
	if !restricted || matched {
		t.Fatalf("画像模式必须拒绝未声明端点 matched=%v restricted=%v", matched, restricted)
	}
}

func TestSandboxEgressRuntimeInfrastructureAllowsBoundDependencyOutsideScope(t *testing.T) {
	t.Parallel()
	if !sandboxEgressRuntimeInfrastructureAllowed(false, false, true) {
		t.Fatal("out-of-scope PyPI dependency request was not recognized")
	}
	if !sandboxEgressRuntimeInfrastructureAllowed(false, false, true) {
		t.Fatal("valid bound intent could not obtain a fixed runtime dependency")
	}
	if sandboxEgressRuntimeInfrastructureAllowed(true, false, true) {
		t.Fatal("authorized target scope was relabeled as runtime infrastructure")
	}
	if sandboxEgressRuntimeInfrastructureAllowed(false, true, true) {
		t.Fatal("approved target service was relabeled as runtime infrastructure")
	}
	if sandboxEgressRuntimeInfrastructureAllowed(false, false, false) {
		t.Fatal("lookalike authority bypassed task scope through runtime infrastructure")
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
