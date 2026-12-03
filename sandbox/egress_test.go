package sandbox

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"testing"
)

type fakeEgressPolicy struct {
	mu       sync.Mutex
	readyErr error
	response EgressPolicyResponse
	requests []EgressPolicyRequest
	reports  []EgressDenyReport
}

func (f *fakeEgressPolicy) ReportDenied(_ context.Context, report EgressDenyReport) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reports = append(f.reports, report)
	return nil
}

func (f *fakeEgressPolicy) Ready(context.Context) error { return f.readyErr }

func (f *fakeEgressPolicy) Authorize(_ context.Context, request EgressPolicyRequest) (EgressPolicyResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, request)
	return f.response, nil
}

func newTestEgressProxy(t *testing.T, policy *fakeEgressPolicy) *EgressProxy {
	t.Helper()
	proxy, err := newEgressProxy(EgressProxyConfig{
		ListenAddr: "127.0.0.1:8792", AdminAddr: "127.0.0.1:8793", AdminToken: "admin-token",
		ProtectedCIDRs: []string{"10.0.0.0/8"},
	}, policy)
	if err != nil {
		t.Fatal(err)
	}
	proxy.resolver = func(_ context.Context, host string) ([]netip.Addr, error) {
		switch host {
		case "allowed.example.test":
			return []netip.Addr{netip.MustParseAddr("192.0.2.20")}, nil
		case "protected.example.test":
			return []netip.Addr{netip.MustParseAddr("10.1.2.3")}, nil
		default:
			return []netip.Addr{netip.MustParseAddr("192.0.2.21")}, nil
		}
	}
	return proxy
}

func TestEgressAdminRegistrationRequiresTokenAndScopesSourceIP(t *testing.T) {
	t.Parallel()
	policy := &fakeEgressPolicy{response: EgressPolicyResponse{Allowed: true}}
	proxy := newTestEgressProxy(t, policy)
	request := httptest.NewRequest(http.MethodPut, "/v1/registrations/42", strings.NewReader(`{"runner_ip":"192.0.2.10","supervisor":"a"}`))
	denied := httptest.NewRecorder()
	proxy.AdminHandler().ServeHTTP(denied, request)
	if denied.Code != http.StatusUnauthorized {
		t.Fatalf("missing token status = %d", denied.Code)
	}
	request = httptest.NewRequest(http.MethodPut, "/v1/registrations/42", strings.NewReader(`{"runner_ip":"192.0.2.10","supervisor":"a"}`))
	request.Header.Set("Authorization", "Bearer admin-token")
	accepted := httptest.NewRecorder()
	proxy.AdminHandler().ServeHTTP(accepted, request)
	if accepted.Code != http.StatusNoContent {
		t.Fatalf("registration status = %d, body=%s", accepted.Code, accepted.Body.String())
	}
	if taskID, err := proxy.taskForRemote("192.0.2.10:12345"); err != nil || taskID != 42 {
		t.Fatalf("registered task = %d, err=%v", taskID, err)
	}
}

func TestEgressProxyRejectsUnregisteredAndProtectedDestinationsBeforePolicy(t *testing.T) {
	t.Parallel()
	policy := &fakeEgressPolicy{response: EgressPolicyResponse{Allowed: true}}
	proxy := newTestEgressProxy(t, policy)
	request := httptest.NewRequest(http.MethodGet, "http://allowed.example.test/", nil)
	request.RemoteAddr = "192.0.2.10:12345"
	response := httptest.NewRecorder()
	proxy.DataHandler().ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("unregistered source status = %d", response.Code)
	}
	proxy.mu.Lock()
	proxy.registrations[netip.MustParseAddr("192.0.2.10")] = egressRegistration{taskID: 42, supervisor: "a"}
	proxy.mu.Unlock()
	request = httptest.NewRequest(http.MethodGet, "http://protected.example.test/", nil)
	request.RemoteAddr = "192.0.2.10:12345"
	response = httptest.NewRecorder()
	proxy.DataHandler().ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("protected destination status = %d", response.Code)
	}
	policy.mu.Lock()
	defer policy.mu.Unlock()
	if len(policy.requests) != 0 {
		t.Fatalf("protected destination reached policy: %#v", policy.requests)
	}
	if !reflect.DeepEqual(policy.reports, []EgressDenyReport{{TaskID: 42, Category: "protected_destination"}}) {
		t.Fatalf("protected destination reports = %#v", policy.reports)
	}
}

func TestEgressProxyUsesTaskPolicyForEveryAllowedDestination(t *testing.T) {
	t.Parallel()
	policy := &fakeEgressPolicy{response: EgressPolicyResponse{Allowed: false, Reason: "outside scope"}}
	proxy := newTestEgressProxy(t, policy)
	proxy.mu.Lock()
	proxy.registrations[netip.MustParseAddr("192.0.2.10")] = egressRegistration{taskID: 42, supervisor: "a"}
	proxy.mu.Unlock()
	request := httptest.NewRequest(http.MethodGet, "http://allowed.example.test:8080/path", nil)
	request.RemoteAddr = "192.0.2.10:12345"
	response := httptest.NewRecorder()
	proxy.DataHandler().ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("policy denial status = %d", response.Code)
	}
	policy.mu.Lock()
	defer policy.mu.Unlock()
	if len(policy.requests) != 1 {
		t.Fatalf("policy calls = %d", len(policy.requests))
	}
	if got := policy.requests[0]; got.TaskID != 42 || got.Host != "allowed.example.test" || got.Port != 8080 || got.Scheme != "http" {
		t.Fatalf("policy request = %#v", got)
	}
}

func TestHTTPPolicyAuthorizerUsesDedicatedBearerToken(t *testing.T) {
	t.Parallel()
	var got EgressPolicyRequest
	var denied EgressDenyReport
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer policy-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/health":
			_ = json.NewEncoder(w).Encode(map[string]bool{"ready": true})
		case "/authorize":
			if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
				t.Fatal(err)
			}
			_ = json.NewEncoder(w).Encode(EgressPolicyResponse{Allowed: true})
		case "/denied":
			if err := json.NewDecoder(r.Body).Decode(&denied); err != nil {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	authorizer, err := NewHTTPPolicyAuthorizer(server.URL, "policy-token")
	if err != nil {
		t.Fatal(err)
	}
	if err := authorizer.Ready(context.Background()); err != nil {
		t.Fatalf("policy ready: %v", err)
	}
	response, err := authorizer.Authorize(context.Background(), EgressPolicyRequest{TaskID: 9, Host: "target.example.test", Port: 443, Scheme: "https"})
	if err != nil || !response.Allowed {
		t.Fatalf("authorize = %#v, %v", response, err)
	}
	if got.TaskID != 9 || got.Host != "target.example.test" || got.Port != 443 || got.Scheme != "https" {
		t.Fatalf("policy request = %#v", got)
	}
	if err := authorizer.ReportDenied(context.Background(), EgressDenyReport{TaskID: 9, Category: "protected_destination"}); err != nil {
		t.Fatalf("report denied: %v", err)
	}
	if denied.TaskID != 9 || denied.Category != "protected_destination" {
		t.Fatalf("deny report = %#v", denied)
	}
}

func TestEgressControlEndpointsRequireHTTPSOutsideLoopback(t *testing.T) {
	t.Parallel()
	if _, err := NewHTTPPolicyAuthorizer("http://policy.internal:8443", "policy-token"); err == nil {
		t.Fatal("non-loopback HTTP policy endpoint was accepted")
	}
	if _, err := NewEgressAdminClient("http://admin.internal:8443", "admin-token", "supervisor-a"); err == nil {
		t.Fatal("non-loopback HTTP admin endpoint was accepted")
	}
}
