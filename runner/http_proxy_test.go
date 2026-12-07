package runner

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRunnerProxyServerNameForIPTargets(t *testing.T) {
	tests := []struct {
		name string
		host string
	}{
		{name: "IPv4", host: "192.0.2.10"},
		{name: "IPv6", host: "2001:db8::10"},
	}

	seen := make(map[string]struct{}, len(tests))
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := runnerProxyServerName(test.host)
			if !strings.HasPrefix(got, "ip-") || !strings.HasSuffix(got, ".invalid") || strings.Contains(got, "artex") {
				t.Fatalf("runnerProxyServerName(%q) = %q, want an internal DNS name", test.host, got)
			}
			if got == test.host || got != runnerProxyServerName(test.host) {
				t.Fatalf("runnerProxyServerName(%q) = %q, want a stable name distinct from the IP", test.host, got)
			}
			if _, exists := seen[got]; exists {
				t.Fatalf("runnerProxyServerName(%q) collides with another IP target", test.host)
			}
			seen[got] = struct{}{}
		})
	}
	if got := runnerProxyServerName("example.test"); got != "" {
		t.Fatalf("runnerProxyServerName(domain) = %q, want no override", got)
	}
}

func TestRunnerOnlyForwardsEgressCapabilityToConfiguredSandboxProxy(t *testing.T) {
	for _, test := range []struct {
		name    string
		enabled bool
		want    string
	}{
		{name: "ordinary proxy", enabled: false, want: ""},
		{name: "sandbox proxy", enabled: true, want: "signed-egress-capability"},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := ""
			proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got = r.Header.Get(EgressCapabilityHeader)
				w.WriteHeader(http.StatusNoContent)
			}))
			defer proxy.Close()
			server := &Server{proxyAddr: proxy.URL, egressCapabilityProxy: test.enabled}
			response := server.runHTTP(context.Background(), HTTPRequest{
				Method: "GET", URL: "http://target.example.test/", EgressCapability: "signed-egress-capability",
			})
			if response.IsError || response.Status != http.StatusNoContent {
				t.Fatalf("response = %+v", response)
			}
			if got != test.want {
				t.Fatalf("proxy egress capability = %q, want %q", got, test.want)
			}
		})
	}
}

func TestRunnerHTTPSProbeReadsSelfSignedServiceThroughSignedEgress(t *testing.T) {
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "<title>local service</title>")
	}))
	target.Config.ErrorLog = log.New(io.Discard, "", 0)
	t.Cleanup(target.Close)

	egressCapability := "signed-egress-capability"
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			t.Errorf("proxy method=%q, want CONNECT", r.Method)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if got := r.Header.Get(EgressCapabilityHeader); got != egressCapability {
			t.Errorf("proxy egress capability=%q, want signed value", got)
		}
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			t.Error("proxy response writer does not support CONNECT")
			return
		}
		clientConn, buffered, err := hijacker.Hijack()
		if err != nil {
			t.Errorf("hijack CONNECT: %v", err)
			return
		}
		upstream, err := net.Dial("tcp", r.Host)
		if err != nil {
			_ = clientConn.Close()
			t.Errorf("dial local TLS service: %v", err)
			return
		}
		if _, err := fmt.Fprint(buffered, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			_ = clientConn.Close()
			_ = upstream.Close()
			t.Errorf("write CONNECT response: %v", err)
			return
		}
		if err := buffered.Flush(); err != nil {
			_ = clientConn.Close()
			_ = upstream.Close()
			t.Errorf("flush CONNECT response: %v", err)
			return
		}
		go func() {
			_, _ = io.Copy(upstream, clientConn)
			_ = upstream.Close()
		}()
		go func() {
			_, _ = io.Copy(clientConn, upstream)
			_ = clientConn.Close()
			_ = upstream.Close()
		}()
	}))
	t.Cleanup(proxy.Close)

	server := &Server{proxyAddr: proxy.URL, egressCapabilityProxy: true}
	request := HTTPRequest{
		Method: http.MethodGet, URL: target.URL + "/", EgressCapability: egressCapability,
		CaptureHoneypotEvidence: true,
	}
	verifiedResponse := server.runHTTP(context.Background(), request)
	if !verifiedResponse.IsError {
		t.Fatalf("self-signed target unexpectedly passed normal certificate verification: %+v", verifiedResponse)
	}
	request.AllowInvalidTLSCert = true
	response := server.runHTTP(context.Background(), request)
	if response.IsError || response.Status != http.StatusOK || response.HoneypotEvidence == nil ||
		string(response.HoneypotEvidence.Body) != "<title>local service</title>" {
		t.Fatalf("signed self-signed HTTPS observation response=%+v", response)
	}
}
