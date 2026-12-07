package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/wpsec/ARTEX-local/runner"
)

type fakeResolver struct {
	endpoint string
	ensure   []int64
	lookup   []int64
	stopped  []int64
	causes   []string
	readyErr error
	metrics  runner.SandboxMetrics
}

func (f *fakeResolver) Ensure(_ context.Context, taskID int64) (string, error) {
	f.ensure = append(f.ensure, taskID)
	return f.endpoint, nil
}

func (f *fakeResolver) Lookup(_ context.Context, taskID int64) (string, bool, error) {
	f.lookup = append(f.lookup, taskID)
	return f.endpoint, f.endpoint != "", nil
}

func (f *fakeResolver) Stop(_ context.Context, taskID int64, cause string) error {
	f.stopped = append(f.stopped, taskID)
	f.causes = append(f.causes, cause)
	return nil
}

func (f *fakeResolver) Ready(context.Context) error { return f.readyErr }

func (f *fakeResolver) SandboxMetrics(context.Context) (runner.SandboxMetrics, error) {
	return f.metrics, nil
}

func newSandboxServer(t *testing.T, resolver *fakeResolver) (*runner.Signer, *Server) {
	t.Helper()
	base := t.TempDir()
	signer, err := runner.LoadOrCreateSigner(filepath.Join(base, "control", "private.key"), filepath.Join(base, "public", "runner.pub"))
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewServer(filepath.Join(base, "public", "runner.pub"), resolver)
	if err != nil {
		t.Fatal(err)
	}
	return signer, server
}

func TestSandboxServerForwardsOnlyVerifiedTaskCommand(t *testing.T) {
	var forwarded []byte
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/commands" {
			t.Fatalf("backend path = %q", r.URL.Path)
		}
		var err error
		forwarded, err = readRequestBody(r)
		if err != nil {
			t.Fatal(err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"exit_code":0,"output":"ok"}`))
	}))
	t.Cleanup(backend.Close)
	resolver := &fakeResolver{endpoint: backend.URL}
	signer, gateway := newSandboxServer(t, resolver)
	capability, err := signer.IssueCommand(42, 9, runner.CommandRequest{Command: "printf ok"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(runner.CommandRequest{Capability: capability, Command: "printf ok"})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/commands", bytes.NewReader(body))
	result := httptest.NewRecorder()
	gateway.ServeHTTP(result, req)
	if result.Code != http.StatusOK || string(result.Body.Bytes()) != `{"exit_code":0,"output":"ok"}` {
		t.Fatalf("gateway response = %d %s", result.Code, result.Body.String())
	}
	if len(resolver.ensure) != 1 || resolver.ensure[0] != 42 {
		t.Fatalf("Ensure calls = %#v", resolver.ensure)
	}
	if !bytes.Equal(forwarded, body) {
		t.Fatalf("forwarded request differs from signed request\n got: %s\nwant: %s", forwarded, body)
	}
}

func TestSandboxServerForwardsOnlyVerifiedTaskHTTP(t *testing.T) {
	var forwarded []byte
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/http" {
			t.Fatalf("backend path = %q", r.URL.Path)
		}
		var err error
		forwarded, err = readRequestBody(r)
		if err != nil {
			t.Fatal(err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":200,"body":"ok"}`))
	}))
	t.Cleanup(backend.Close)
	resolver := &fakeResolver{endpoint: backend.URL}
	signer, gateway := newSandboxServer(t, resolver)
	request := runner.HTTPRequest{Method: http.MethodGet, URL: "https://example.invalid/"}
	capability, err := signer.IssueHTTP(42, 9, request, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	request.Capability = capability
	body, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	recorder := httptest.NewRecorder()
	gateway.ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, "/v1/http", bytes.NewReader(body)))
	if recorder.Code != http.StatusOK {
		t.Fatalf("gateway status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if len(forwarded) == 0 || resolver.ensure[0] != 42 {
		t.Fatalf("forwarded=%q ensure=%v", forwarded, resolver.ensure)
	}
}

func TestSandboxServerForwardsOnlyVerifiedTaskTCPProbe(t *testing.T) {
	var forwarded []byte
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/probe" {
			t.Fatalf("backend path = %q", r.URL.Path)
		}
		var err error
		forwarded, err = readRequestBody(r)
		if err != nil {
			t.Fatal(err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"kind":"banner","data":"K1BPTkcNCg==","is_error":false}`))
	}))
	t.Cleanup(backend.Close)
	resolver := &fakeResolver{endpoint: backend.URL}
	signer, gateway := newSandboxServer(t, resolver)
	request := runner.ProbeRequest{
		EgressCapability: "bound-egress-capability", Host: "service.example.test", Port: 6379,
		ApplicationProtocol: "redis", Kind: "auto", TimeoutMS: 3000,
	}
	capability, err := signer.IssueProbe(42, 9, request, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	request.Capability = capability
	body, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	recorder := httptest.NewRecorder()
	gateway.ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, "/v1/probe", bytes.NewReader(body)))
	if recorder.Code != http.StatusOK || !bytes.Contains(recorder.Body.Bytes(), []byte(`"kind":"banner"`)) {
		t.Fatalf("gateway response=%d %s", recorder.Code, recorder.Body.String())
	}
	if !bytes.Equal(forwarded, body) || len(resolver.ensure) != 1 || resolver.ensure[0] != 42 {
		t.Fatalf("forwarded request mismatch or wrong task runner: forwarded=%q want=%q ensure=%v", forwarded, body, resolver.ensure)
	}
}

func TestSandboxGatewayIsCompatibleWithRunnerClient(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/commands" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"exit_code":0,"output":"gateway-ok"}`))
	}))
	t.Cleanup(backend.Close)
	resolver := &fakeResolver{endpoint: backend.URL}
	signer, gateway := newSandboxServer(t, resolver)
	gatewayHTTP := httptest.NewServer(gateway)
	t.Cleanup(gatewayHTTP.Close)
	client, err := runner.NewClient(gatewayHTTP.URL, signer)
	if err != nil {
		t.Fatal(err)
	}
	result, err := client.Execute(context.Background(), 42, 9, "printf gateway-ok", 1000)
	if err != nil {
		t.Fatal(err)
	}
	if result.ExitCode != 0 || result.Output != "gateway-ok" {
		t.Fatalf("Runner client result = %#v", result)
	}
	if len(resolver.ensure) != 1 || resolver.ensure[0] != 42 {
		t.Fatalf("Ensure calls = %#v", resolver.ensure)
	}
}

func TestSandboxServerRejectsInvalidOrMismatchedCapability(t *testing.T) {
	resolver := &fakeResolver{endpoint: "http://127.0.0.1:1"}
	_, gateway := newSandboxServer(t, resolver)
	for _, body := range [][]byte{
		[]byte(`{"capability":"not-a-capability","command":"printf no"}`),
		[]byte(`{"capability":"","command":"printf no"}`),
	} {
		result := httptest.NewRecorder()
		gateway.ServeHTTP(result, httptest.NewRequest(http.MethodPost, "/v1/commands", bytes.NewReader(body)))
		if result.Code != http.StatusUnauthorized {
			t.Fatalf("invalid capability status = %d", result.Code)
		}
	}
	if len(resolver.ensure) != 0 {
		t.Fatalf("invalid request reached resolver: %#v", resolver.ensure)
	}
}

func TestSandboxServerClosesOnlyVerifiedTaskSandbox(t *testing.T) {
	resolver := &fakeResolver{}
	signer, gateway := newSandboxServer(t, resolver)
	capability, err := signer.IssueTaskClose(42, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]string{"capability": capability})
	if err != nil {
		t.Fatal(err)
	}
	result := httptest.NewRecorder()
	gateway.ServeHTTP(result, httptest.NewRequest(http.MethodPost, "/v1/tasks/close", bytes.NewReader(body)))
	if result.Code != http.StatusNoContent {
		t.Fatalf("close status = %d: %s", result.Code, result.Body.String())
	}
	if len(resolver.stopped) != 1 || resolver.stopped[0] != 42 || resolver.causes[0] != runner.TaskDestructionCauseClosed {
		t.Fatalf("Stop calls = %#v causes=%#v", resolver.stopped, resolver.causes)
	}
}

func TestSandboxServerMetricsExposeOnlyClassifiedLifecycleData(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	resolver := &fakeResolver{metrics: runner.SandboxMetrics{
		CollectedAt:   now,
		ActiveRunners: 1,
		Tasks: []runner.SandboxTaskMetric{{
			TaskID: 42, CreatedAt: now.Add(-time.Minute), CreationMillis: 80,
			RuntimeSeconds: 60, CPUPercentPeak: 3.5, MemoryBytesPeak: 16 << 20,
		}},
	}}
	_, gateway := newSandboxServer(t, resolver)
	result := httptest.NewRecorder()
	gateway.ServeHTTP(result, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if result.Code != http.StatusOK {
		t.Fatalf("metrics status = %d: %s", result.Code, result.Body.String())
	}
	var metrics runner.SandboxMetrics
	if err := json.NewDecoder(result.Body).Decode(&metrics); err != nil {
		t.Fatal(err)
	}
	if metrics.ActiveRunners != 1 || len(metrics.Tasks) != 1 || metrics.Tasks[0].TaskID != 42 {
		t.Fatalf("metrics = %#v", metrics)
	}
}

func TestSandboxServerHealthReflectsSupervisorReadiness(t *testing.T) {
	resolver := &fakeResolver{}
	_, gateway := newSandboxServer(t, resolver)
	result := httptest.NewRecorder()
	gateway.ServeHTTP(result, httptest.NewRequest(http.MethodGet, "/health", nil))
	var healthy runner.HealthResponse
	if err := json.NewDecoder(result.Body).Decode(&healthy); err != nil {
		t.Fatal(err)
	}
	if !healthy.Ready || healthy.ProtocolVersion != runner.ProtocolVersion || !healthy.NonRootRequired || !healthy.ReadOnlyRootRequired || !healthy.SandboxSupervisor {
		t.Fatalf("healthy response = %#v", healthy)
	}
}
