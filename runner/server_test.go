package runner

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func newRunnerTestServer(t *testing.T) (*Signer, *Server, *httptest.Server) {
	t.Helper()
	base := t.TempDir()
	signer, err := LoadOrCreateSigner(base+"/control/private.key", base+"/public/runner.pub")
	if err != nil {
		t.Fatal(err)
	}
	handler, err := NewServer(ServerConfig{
		PublicKeyPath: base + "/public/runner.pub", Workspace: base + "/workspace", RequireNonRoot: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	httpServer := httptest.NewServer(handler)
	t.Cleanup(httpServer.Close)
	return signer, handler, httpServer
}

func TestRunnerExecutesCapabilityOnce(t *testing.T) {
	signer, _, httpServer := newRunnerTestServer(t)
	capability, err := signer.IssueCommand(12, 34, CommandRequest{Command: "printf runner-ok"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(CommandRequest{Capability: capability, Command: "printf runner-ok"})
	if err != nil {
		t.Fatal(err)
	}
	request := func() *http.Request {
		req, err := http.NewRequest(http.MethodPost, httpServer.URL+"/v1/commands", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		return req
	}
	response, err := http.DefaultClient.Do(request())
	if err != nil {
		t.Fatal(err)
	}
	var result CommandResponse
	if err := json.NewDecoder(response.Body).Decode(&result); err != nil {
		response.Body.Close()
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK || result.Output != "runner-ok" || result.ExitCode != 0 {
		t.Fatalf("runner response: status=%d result=%+v", response.StatusCode, result)
	}
	response, err = http.DefaultClient.Do(request())
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusConflict {
		t.Fatalf("replay status=%d, want %d", response.StatusCode, http.StatusConflict)
	}
}

func TestRunnerRejectsModifiedCommandPayloadWithoutConsumingCapability(t *testing.T) {
	signer, _, httpServer := newRunnerTestServer(t)
	capability, err := signer.IssueCommand(12, 34, CommandRequest{Command: "printf approved"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if got := runnerCommandStatus(httpServer.URL, capability, "printf modified"); got != http.StatusUnauthorized {
		t.Fatalf("modified command status=%d, want %d", got, http.StatusUnauthorized)
	}
	if got := runnerCommandStatus(httpServer.URL, capability, "printf approved"); got != http.StatusOK {
		t.Fatalf("bound command status=%d, want %d", got, http.StatusOK)
	}
}

func TestRunnerRejectsModifiedFilePayloadWithoutConsumingCapability(t *testing.T) {
	signer, _, httpServer := newRunnerTestServer(t)
	request := FileRequest{Operation: fileOperationWrite, Path: "evidence.txt", Content: "approved"}
	capability, err := signer.IssueFile(12, 34, request, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	request.Capability = capability
	request.Content = "modified"
	if got := runnerFileStatus(httpServer.URL, request); got != http.StatusUnauthorized {
		t.Fatalf("modified file request status=%d, want %d", got, http.StatusUnauthorized)
	}
	request.Content = "approved"
	if got := runnerFileStatus(httpServer.URL, request); got != http.StatusOK {
		t.Fatalf("bound file request status=%d, want %d", got, http.StatusOK)
	}
}

func TestRunnerHTTPExecutesSignedRequestAndRejectsPayloadChanges(t *testing.T) {
	var gotMethod, gotBody, gotHeader string
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotHeader = r.Header.Get("X-Task")
		body, _ := io.ReadAll(r.Body)
		gotBody = string(body)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(target.Close)

	signer, _, httpServer := newRunnerTestServer(t)
	request := HTTPRequest{Method: http.MethodPost, URL: target.URL, Headers: map[string]string{"X-Task": "approved"}, Body: "approved", EgressCapability: "bound-egress-capability"}
	capability, err := signer.IssueHTTP(12, 34, request, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	request.Capability = capability
	request.EgressCapability = "modified-egress-capability"
	if got := runnerHTTPStatus(httpServer.URL, request); got != http.StatusUnauthorized {
		t.Fatalf("modified egress capability status=%d, want %d", got, http.StatusUnauthorized)
	}
	request.EgressCapability = "bound-egress-capability"
	request.AllowInvalidTLSCert = true
	if got := runnerHTTPStatus(httpServer.URL, request); got != http.StatusUnauthorized {
		t.Fatalf("modified TLS policy status=%d, want %d", got, http.StatusUnauthorized)
	}
	request.AllowInvalidTLSCert = false
	request.Body = "modified"
	if got := runnerHTTPStatus(httpServer.URL, request); got != http.StatusUnauthorized {
		t.Fatalf("modified HTTP request status=%d, want %d", got, http.StatusUnauthorized)
	}
	request.Body = "approved"
	if got := runnerHTTPStatus(httpServer.URL, request); got != http.StatusOK {
		t.Fatalf("bound HTTP request status=%d, want %d", got, http.StatusOK)
	}
	if gotMethod != http.MethodPost || gotHeader != "approved" || gotBody != "approved" {
		t.Fatalf("target request method=%q header=%q body=%q", gotMethod, gotHeader, gotBody)
	}
}

func TestRunnerRestrictsInvalidTLSOverrideToCapturedReadOnlyTaskProbe(t *testing.T) {
	signer, _, httpServer := newRunnerTestServer(t)
	valid := HTTPRequest{
		Method: http.MethodGet, URL: "https://example.test/", EgressCapability: "signed-egress-capability",
		CaptureHoneypotEvidence: true, AllowInvalidTLSCert: true,
	}
	for _, test := range []struct {
		name     string
		intentID int64
		mutate   func(*HTTPRequest)
	}{
		{name: "missing intent", intentID: 0},
		{name: "evidence capture disabled", intentID: 34, mutate: func(request *HTTPRequest) { request.CaptureHoneypotEvidence = false }},
		{name: "non GET method", intentID: 34, mutate: func(request *HTTPRequest) { request.Method = http.MethodPost }},
		{name: "path expansion", intentID: 34, mutate: func(request *HTTPRequest) { request.URL = "https://example.test/admin" }},
		{name: "query expansion", intentID: 34, mutate: func(request *HTTPRequest) { request.URL = "https://example.test/?x=1" }},
		{name: "request body", intentID: 34, mutate: func(request *HTTPRequest) { request.Body = "payload" }},
		{name: "missing egress capability", intentID: 34, mutate: func(request *HTTPRequest) { request.EgressCapability = "" }},
		{name: "extra request header", intentID: 34, mutate: func(request *HTTPRequest) { request.Headers = map[string]string{"Host": "other.example.test"} }},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := valid
			request.Headers = nil
			if test.mutate != nil {
				test.mutate(&request)
			}
			capability, err := signer.IssueHTTP(12, test.intentID, request, time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			request.Capability = capability
			if got := runnerHTTPStatus(httpServer.URL, request); got != http.StatusUnauthorized {
				t.Fatalf("invalid TLS override request status=%d, want %d", got, http.StatusUnauthorized)
			}
		})
	}
}

func TestRunnerRevocationStopsActiveHTTP(t *testing.T) {
	started := make(chan struct{})
	canceled := make(chan struct{})
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-r.Context().Done()
		close(canceled)
	}))
	t.Cleanup(target.Close)

	signer, _, httpServer := newRunnerTestServer(t)
	client, err := NewClient(httpServer.URL, signer)
	if err != nil {
		t.Fatal(err)
	}
	type result struct {
		response HTTPResponse
		err      error
	}
	resultCh := make(chan result, 1)
	go func() {
		response, err := client.HTTP(context.Background(), 88, 1, HTTPRequest{Method: http.MethodGet, URL: target.URL, TimeoutMS: 60_000})
		resultCh <- result{response: response, err: err}
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("Runner HTTP request did not reach target")
	}
	if err := client.RevokeTask(context.Background(), 88); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-resultCh:
		if got.err != nil || !got.response.IsError {
			t.Fatalf("revoked HTTP result=%+v err=%v", got.response, got.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("revoked Runner HTTP request did not stop")
	}
	select {
	case <-canceled:
	case <-time.After(2 * time.Second):
		t.Fatal("target request context was not canceled")
	}
}

func TestRunnerHTTPReturnsFirstRedirectWithoutFollowing(t *testing.T) {
	var requests int
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.URL.Path == "/start" {
			w.Header().Set("Location", "/next")
			w.WriteHeader(http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(target.Close)

	signer, _, httpServer := newRunnerTestServer(t)
	client, err := NewClient(httpServer.URL, signer)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.HTTP(context.Background(), 12, 34, HTTPRequest{Method: http.MethodGet, URL: target.URL + "/start"})
	if err != nil {
		t.Fatal(err)
	}
	if response.Status != http.StatusFound || response.RedirectURL != "/next" || requests != 1 {
		t.Fatalf("redirect response=%+v requests=%d", response, requests)
	}
}

func runnerHTTPStatus(endpoint string, request HTTPRequest) int {
	body, _ := json.Marshal(request)
	response, err := http.Post(endpoint+"/v1/http", "application/json", bytes.NewReader(body))
	if err != nil {
		return 0
	}
	defer response.Body.Close()
	return response.StatusCode
}

func TestRunnerClientUsesSignedCapabilities(t *testing.T) {
	signer, _, httpServer := newRunnerTestServer(t)
	client, err := NewClient(httpServer.URL, signer)
	if err != nil {
		t.Fatal(err)
	}
	result, err := client.Execute(context.Background(), 1, 2, "printf client-ok", 1000)
	if err != nil {
		t.Fatal(err)
	}
	if result.Output != "client-ok" || result.ExitCode != 0 {
		t.Fatalf("runner client result=%+v", result)
	}
}

func TestRunnerClientTCPProbeUsesSignedTaskEgressAndCapturesBanner(t *testing.T) {
	base := t.TempDir()
	signer, err := LoadOrCreateSigner(base+"/control/private.key", base+"/public/runner.pub")
	if err != nil {
		t.Fatal(err)
	}
	type proxyRequest struct {
		host       string
		capability string
	}
	observed := make(chan proxyRequest, 1)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		observed <- proxyRequest{host: r.Host, capability: r.Header.Get(EgressCapabilityHeader)}
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			t.Error("HTTP test proxy does not support CONNECT hijacking")
			return
		}
		conn, buffered, err := hijacker.Hijack()
		if err != nil {
			t.Errorf("hijack CONNECT: %v", err)
			return
		}
		defer conn.Close()
		if _, err := buffered.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			t.Errorf("write CONNECT response: %v", err)
			return
		}
		if err := buffered.Flush(); err != nil {
			t.Errorf("flush CONNECT response: %v", err)
			return
		}
		if _, err := io.WriteString(conn, "SSH-2.0-fixture-service\r\n"); err != nil {
			t.Errorf("write fixture banner: %v", err)
		}
	}))
	t.Cleanup(proxy.Close)
	handler, err := NewServer(ServerConfig{
		PublicKeyPath: base + "/public/runner.pub", Workspace: base + "/workspace",
		ProxyAddr: proxy.URL, EnableEgressCapabilityProxy: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	runnerServer := httptest.NewServer(handler)
	t.Cleanup(runnerServer.Close)
	client, err := NewClient(runnerServer.URL, signer)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.TCPProbe(context.Background(), 39, 74, ProbeRequest{
		Host: "service.example.test", Port: 22, ApplicationProtocol: "ssh", Kind: "auto", TimeoutMS: 2000,
	})
	if err != nil {
		t.Fatal(err)
	}
	if response.IsError || string(response.Data) != "SSH-2.0-fixture-service\r\n" || response.Kind != "banner" {
		t.Fatalf("signed TCP probe response=%+v", response)
	}
	select {
	case request := <-observed:
		if request.host != "service.example.test:22" || request.capability == "" {
			t.Fatalf("CONNECT request host=%q has task capability=%v", request.host, request.capability != "")
		}
	case <-time.After(time.Second):
		t.Fatal("Runner did not send a signed CONNECT request through the configured task egress")
	}
}

func TestRunnerRejectsModifiedProbeProtocolWithoutConsumingCapability(t *testing.T) {
	signer, _, httpServer := newRunnerTestServer(t)
	egress, err := signer.IssueEgress(39, 74, EgressRequest{Host: "service.example.test", Port: 6379, Scheme: "https"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	request := ProbeRequest{EgressCapability: egress, Host: "service.example.test", Port: 6379, ApplicationProtocol: "redis", Kind: "auto", TimeoutMS: 1000}
	capability, err := signer.IssueProbe(39, 74, request, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	request.Capability = capability
	post := func() (int, ProbeResponse) {
		body, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		response, err := http.Post(httpServer.URL+"/v1/probe", "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		var result ProbeResponse
		if response.StatusCode == http.StatusOK {
			if err := json.NewDecoder(response.Body).Decode(&result); err != nil {
				t.Fatal(err)
			}
		}
		return response.StatusCode, result
	}
	request.ApplicationProtocol = "mqtt"
	if status, _ := post(); status != http.StatusUnauthorized {
		t.Fatalf("modified protocol status=%d, want %d", status, http.StatusUnauthorized)
	}
	request.ApplicationProtocol = "redis"
	if status, result := post(); status != http.StatusOK || !result.IsError {
		t.Fatalf("bound request status=%d result=%+v; want request accepted then safely rejected without egress", status, result)
	}
}

func TestRunnerClientUsesConfiguredTLS(t *testing.T) {
	signer, handler, _ := newRunnerTestServer(t)
	tlsServer := httptest.NewTLSServer(handler)
	defer tlsServer.Close()

	untrusted, err := NewClient(tlsServer.URL, signer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := untrusted.Health(context.Background()); err == nil {
		t.Fatal("default trust store accepted the fixture private certificate")
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsServer.Certificate().Raw})
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		t.Fatal("append fixture CA")
	}
	trusted, err := NewClientWithTLS(tlsServer.URL, signer, &tls.Config{RootCAs: pool})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := trusted.Health(context.Background()); err != nil {
		t.Fatalf("configured TLS client health: %v", err)
	}
}

func TestRunnerClientUsesTaskRootScratchForMainAgent(t *testing.T) {
	signer, _, httpServer := newRunnerTestServer(t)
	client, err := NewClient(httpServer.URL, signer)
	if err != nil {
		t.Fatal(err)
	}
	result, err := client.Execute(context.Background(), 12, 0, "printf main-agent-ok", 1000)
	if err != nil {
		t.Fatal(err)
	}
	if result.Output != "main-agent-ok" {
		t.Fatalf("root scratch command output=%q", result.Output)
	}
}

func TestRunnerClientRejectsUnprotectedRemoteEndpoint(t *testing.T) {
	base := t.TempDir()
	signer, err := LoadOrCreateSigner(base+"/control/private.key", base+"/public/runner.pub")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		endpoint string
		wantErr  bool
	}{
		{name: "loopback ipv4 http", endpoint: "http://127.0.0.1:8790"},
		{name: "loopback ipv6 http", endpoint: "http://[::1]:8790"},
		{name: "remote https", endpoint: "https://runner.internal:8790"},
		{name: "remote http", endpoint: "http://runner.internal:8790", wantErr: true},
		{name: "private address http", endpoint: "http://10.0.0.9:8790", wantErr: true},
		{name: "hostname loopback alias", endpoint: "http://localhost:8790", wantErr: true},
		{name: "unexpected path", endpoint: "https://runner.internal:8790/api", wantErr: true},
		{name: "unsupported scheme", endpoint: "ftp://runner.internal:8790", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewClient(tc.endpoint, signer)
			if (err != nil) != tc.wantErr {
				t.Fatalf("NewClient(%q) error = %v, wantErr=%v", tc.endpoint, err, tc.wantErr)
			}
		})
	}
}

func TestRunnerClientRejectsRedirectsAndEnvironmentProxy(t *testing.T) {
	base := t.TempDir()
	signer, err := LoadOrCreateSigner(base+"/control/private.key", base+"/public/runner.pub")
	if err != nil {
		t.Fatal(err)
	}
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://runner.example.invalid/health", http.StatusFound)
	}))
	t.Cleanup(redirect.Close)
	client, err := NewClient(redirect.URL, signer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Health(context.Background()); err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("Health redirect error = %v, want redirect rejection", err)
	}
	transport, ok := client.http.Transport.(*http.Transport)
	if !ok || transport.Proxy != nil {
		t.Fatalf("runner client must not inherit an environment proxy: %#v", client.http.Transport)
	}
}

func TestRunnerSignerRejectsPublicKeyWithinPrivateDirectory(t *testing.T) {
	base := t.TempDir()
	_, err := LoadOrCreateSigner(base+"/control/runner/command.ed25519", base+"/control/runner/public/runner.pub")
	if err == nil || !strings.Contains(err.Error(), "outside the private-key directory") {
		t.Fatalf("LoadOrCreateSigner accepted an unsafe public-key path: %v", err)
	}
}

func TestRunnerHealthReportsOnlyDeploymentReadiness(t *testing.T) {
	_, _, httpServer := newRunnerTestServer(t)
	response, err := http.Get(httpServer.URL + "/health")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("health status=%d, want %d", response.StatusCode, http.StatusOK)
	}
	var health HealthResponse
	if err := json.NewDecoder(response.Body).Decode(&health); err != nil {
		t.Fatal(err)
	}
	if health.ProtocolVersion != ProtocolVersion || health.NonRootRequired || health.ReadOnlyRootRequired || !health.WorkspaceReady || health.Ready || health.SandboxSupervisor {
		t.Fatalf("test Runner health=%+v, want workspace-ready but production requirement absent", health)
	}
}

func TestRunnerEnvironmentDoesNotInheritControlValues(t *testing.T) {
	t.Setenv("ARTEX_TEST_CONTROL_SECRET", "must-not-reach-runner")
	env := runnerEnv("/scratch", "/scratch/tmp", "", "", "", "")
	for _, item := range env {
		if strings.HasPrefix(item, "ARTEX_TEST_CONTROL_SECRET=") {
			t.Fatalf("control value leaked into runner environment: %q", item)
		}
	}
	if got := os.Getenv("ARTEX_TEST_CONTROL_SECRET"); got != "must-not-reach-runner" {
		t.Fatal("test environment setup failed")
	}
}

func TestRunnerEnvironmentExposesOnlyConfiguredSkillsSnapshot(t *testing.T) {
	env := runnerEnv("/workspace/tasks/1", "/workspace/tasks/1/.tmp", "", "", "/run/artex/skills", "")
	foundSkills := false
	for _, item := range env {
		if item == "ARTEX_SKILL_DIR=/run/artex/skills" {
			foundSkills = true
		}
		if strings.HasPrefix(item, "ARTEX_PG_DSN=") || strings.HasPrefix(item, "ARTEX_RUNNER_PUBLIC_KEY=") {
			t.Fatalf("Runner env unexpectedly contains control-plane values: %v", env)
		}
	}
	if !foundSkills {
		t.Fatalf("skills snapshot path missing from Runner env: %v", env)
	}
}

func TestRunnerRejectsInvalidProxyConfiguration(t *testing.T) {
	base := t.TempDir()
	_, err := LoadOrCreateSigner(base+"/control/private.key", base+"/public/runner.pub")
	if err != nil {
		t.Fatal(err)
	}
	_, err = NewServer(ServerConfig{PublicKeyPath: base + "/public/runner.pub", Workspace: base + "/workspace", ProxyAddr: "127.0.0.1:8788"})
	if err == nil || !strings.Contains(err.Error(), "runner proxy") {
		t.Fatalf("invalid proxy error = %v", err)
	}
	_, err = NewServer(ServerConfig{PublicKeyPath: base + "/public/runner.pub", Workspace: base + "/workspace", ProxyCACert: base + "/ca.pem"})
	if err == nil || !strings.Contains(err.Error(), "requires runner proxy") {
		t.Fatalf("proxy CA without proxy error = %v", err)
	}
	_, err = NewServer(ServerConfig{PublicKeyPath: base + "/public/runner.pub", Workspace: base + "/workspace", SkillsDir: "skills"})
	if err == nil || !strings.Contains(err.Error(), "skills directory") {
		t.Fatalf("relative skills directory error = %v", err)
	}
}

func TestRunnerRevocationStopsActiveTaskAndRejectsOlderCapabilities(t *testing.T) {
	signer, server, httpServer := newRunnerTestServer(t)
	stale, err := signer.IssueCommand(12, 34, CommandRequest{Command: "printf stale"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	running, err := signer.IssueCommand(12, 34, CommandRequest{Command: "sleep 10"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	status := make(chan int, 1)
	go func() {
		status <- runnerCommandStatus(httpServer.URL, running, "sleep 10")
	}()
	deadline := time.Now().Add(time.Second)
	for {
		server.mu.Lock()
		active := len(server.active[12])
		server.mu.Unlock()
		if active > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("runner command did not become active")
		}
		time.Sleep(10 * time.Millisecond)
	}
	client, err := NewClient(httpServer.URL, signer)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.RevokeTask(context.Background(), 12); err != nil {
		t.Fatal(err)
	}
	if got := <-status; got != http.StatusOK {
		t.Fatalf("revoked command status=%d, want %d", got, http.StatusOK)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("revoked command returned too late: %s", elapsed)
	}
	if got := runnerCommandStatus(httpServer.URL, stale, "printf stale"); got != http.StatusConflict {
		t.Fatalf("pre-revocation capability status=%d, want %d", got, http.StatusConflict)
	}
	result, err := client.Execute(context.Background(), 12, 34, "printf resumed", 1000)
	if err != nil {
		t.Fatal(err)
	}
	if result.Output != "resumed" || result.ExitCode != 0 {
		t.Fatalf("post-revocation command result=%+v", result)
	}
}

func TestRunnerCloseRemovesOnlyTaskScratch(t *testing.T) {
	signer, server, httpServer := newRunnerTestServer(t)
	client, err := NewClient(httpServer.URL, signer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Execute(context.Background(), 12, 34, "printf evidence > evidence.txt", 1000); err != nil {
		t.Fatal(err)
	}
	taskScratch, err := server.taskScratch(12, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(taskScratch + "/i34/evidence.txt"); err != nil {
		t.Fatalf("runner scratch was not created: %v", err)
	}
	if err := client.CloseTask(context.Background(), 12); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(taskScratch); !os.IsNotExist(err) {
		t.Fatalf("task scratch exists after close: %v", err)
	}
	if _, err := client.Execute(context.Background(), 12, 34, "printf resumed", 1000); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(taskScratch + "/i34"); err != nil {
		t.Fatalf("new task command did not recreate isolated scratch: %v", err)
	}
}

func TestRunnerReclaimsExpiredScratch(t *testing.T) {
	_, server, _ := newRunnerTestServer(t)
	server.scratchTTL = time.Millisecond
	taskScratch, err := server.taskScratch(77, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(taskScratch+"/i1", 0o700); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Minute)
	if err := os.Chtimes(taskScratch, old, old); err != nil {
		t.Fatal(err)
	}
	server.cleanupExpiredScratch(time.Now())
	if _, err := os.Stat(taskScratch); !os.IsNotExist(err) {
		t.Fatalf("expired task scratch exists after cleanup: %v", err)
	}
}

func TestRunnerScratchFileOperationsStayInsideIntentBoundary(t *testing.T) {
	signer, server, httpServer := newRunnerTestServer(t)
	client, err := NewClient(httpServer.URL, signer)
	if err != nil {
		t.Fatal(err)
	}
	write, err := client.File(context.Background(), 12, 34, FileRequest{Operation: fileOperationWrite, Path: "notes/evidence.txt", Content: "first\nsecond"})
	if err != nil || write.IsError || !strings.Contains(write.Output, "Created notes/evidence.txt") {
		t.Fatalf("write result=%+v err=%v", write, err)
	}
	read, err := client.File(context.Background(), 12, 34, FileRequest{Operation: fileOperationRead, Path: "notes/evidence.txt"})
	if err != nil || read.IsError || !strings.Contains(read.Output, "     1\tfirst") {
		t.Fatalf("read result=%+v err=%v", read, err)
	}
	edit, err := client.File(context.Background(), 12, 34, FileRequest{Operation: fileOperationEdit, Path: "notes/evidence.txt", OldString: "second", NewString: "verified"})
	if err != nil || edit.IsError || !strings.Contains(edit.Output, "Edited notes/evidence.txt") {
		t.Fatalf("edit result=%+v err=%v", edit, err)
	}
	list, err := client.File(context.Background(), 12, 34, FileRequest{Operation: fileOperationList, Path: "notes"})
	if err != nil || list.IsError || !strings.Contains(list.Output, "evidence.txt") {
		t.Fatalf("list result=%+v err=%v", list, err)
	}

	traversal, err := client.File(context.Background(), 12, 34, FileRequest{Operation: fileOperationRead, Path: "../control/secret"})
	if err != nil || !traversal.IsError || !strings.Contains(traversal.Output, "escapes") {
		t.Fatalf("traversal result=%+v err=%v", traversal, err)
	}
	scratch, err := server.taskScratch(12, 34)
	if err != nil {
		t.Fatal(err)
	}
	external := t.TempDir()
	if err := os.WriteFile(external+"/outside.txt", []byte("must-not-read"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(external, scratch+"/escape"); err != nil {
		t.Fatal(err)
	}
	symlink, err := client.File(context.Background(), 12, 34, FileRequest{Operation: fileOperationRead, Path: "escape/outside.txt"})
	if err != nil || !symlink.IsError || strings.Contains(symlink.Output, "must-not-read") {
		t.Fatalf("symlink result=%+v err=%v", symlink, err)
	}
}

func TestRunnerReturnsIntegrityEventWhenTaskScratchIsReplaced(t *testing.T) {
	signer, server, _ := newRunnerTestServer(t)
	if err := os.RemoveAll(server.workspace + "/tasks"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), server.workspace+"/tasks"); err != nil {
		t.Fatal(err)
	}
	capability, err := signer.IssueCommand(12, 34, CommandRequest{Command: "printf must-not-run"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	result, err := server.runCommand(context.Background(), mustVerifyCapability(t, server, capability), CommandRequest{Command: "printf must-not-run"})
	if err != nil {
		t.Fatal(err)
	}
	if result.IntegrityEvent == nil || result.IntegrityEvent.Type != "runner_workspace_symlink" {
		t.Fatalf("integrity event = %+v, want workspace symlink classification", result.IntegrityEvent)
	}
	if result.Output != "" {
		t.Fatalf("command unexpectedly ran: %q", result.Output)
	}
}

func TestRunnerStopsCommandWhenWorkspaceIntegrityChanges(t *testing.T) {
	signer, server, _ := newRunnerTestServer(t)
	capability, err := signer.IssueCommand(12, 34, CommandRequest{Command: "sleep 10"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	type commandResult struct {
		response CommandResponse
		err      error
	}
	resultCh := make(chan commandResult, 1)
	go func() {
		response, runErr := server.runCommand(
			context.Background(),
			mustVerifyCapability(t, server, capability),
			CommandRequest{Command: "sleep 10"},
		)
		resultCh <- commandResult{response: response, err: runErr}
	}()

	deadline := time.Now().Add(time.Second)
	for {
		server.mu.Lock()
		active := len(server.active[12])
		server.mu.Unlock()
		if active > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("runner command did not become active")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := os.RemoveAll(server.workspace + "/tasks"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), server.workspace+"/tasks"); err != nil {
		t.Fatal(err)
	}

	select {
	case result := <-resultCh:
		if result.err != nil {
			t.Fatal(result.err)
		}
		if result.response.IntegrityEvent == nil || result.response.IntegrityEvent.Type != "runner_workspace_symlink" {
			t.Fatalf("integrity event = %+v, want workspace symlink classification", result.response.IntegrityEvent)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("runner did not stop after workspace integrity changed")
	}
}

func runnerCommandStatus(endpoint, capability, command string) int {
	body, err := json.Marshal(CommandRequest{Capability: capability, Command: command})
	if err != nil {
		return 0
	}
	response, err := http.Post(endpoint+"/v1/commands", "application/json", bytes.NewReader(body))
	if err != nil {
		return 0
	}
	defer response.Body.Close()
	return response.StatusCode
}

func runnerFileStatus(endpoint string, request FileRequest) int {
	body, err := json.Marshal(request)
	if err != nil {
		return 0
	}
	response, err := http.Post(endpoint+"/v1/files", "application/json", bytes.NewReader(body))
	if err != nil {
		return 0
	}
	defer response.Body.Close()
	return response.StatusCode
}
