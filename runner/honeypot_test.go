package runner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestDetectHTTPHoneypot(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		header     http.Header
		body       string
		confidence string
	}{
		{
			name:       "明确协议声明自动规避",
			header:     http.Header{"X-Honeypot": []string{"enabled"}},
			confidence: "high",
		},
		{
			name:       "双重印证的已知蜜罐产品自动规避",
			header:     http.Header{"Server": []string{"HFish/0.5"}},
			body:       "HFish interaction service",
			confidence: "high",
		},
		{
			name:   "孤立产品横幅不触发",
			header: http.Header{"Server": []string{"HFish/0.5"}},
			body:   "service unavailable",
		},
		{
			name:   "关闭声明不触发",
			header: http.Header{"X-Honeypot": []string{"false"}},
		},
		{
			name:   "未知声明不能自动规避",
			header: http.Header{"X-Honeypot": []string{"unknown"}},
		},
		{
			name:   "WAF与限流不触发",
			header: http.Header{"Server": []string{"cloudflare"}},
			body:   "rate limit exceeded",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := detectHTTPHoneypot(tt.header, []byte(tt.body))
			if tt.confidence == "" {
				if got != nil {
					t.Fatalf("unexpected signal: %+v", got)
				}
				return
			}
			if got == nil || got.Signal != "deception_fingerprint" || got.Confidence != tt.confidence {
				t.Fatalf("signal=%+v, want deception_fingerprint/%s", got, tt.confidence)
			}
		})
	}
}

func TestDetectHTTPHoneypotReportsSerializedArtifactsForReview(t *testing.T) {
	got := detectHTTPHoneypot(
		http.Header{"Content-Type": []string{"text/html; charset=utf-8"}},
		[]byte(`<a href="/debug/celery_result.pickle">download</a>`),
	)
	if got == nil || got.Signal != "interaction_trap" || got.Confidence != "medium" {
		t.Fatalf("signal=%+v, want interaction_trap/medium", got)
	}

	got = detectHTTPHoneypot(
		http.Header{"Content-Type": []string{"application/octet-stream"}},
		[]byte("celery_result.pickle"),
	)
	if got != nil {
		t.Fatalf("binary response should not trigger a text artifact clue: %+v", got)
	}
}

func TestRunnerHTTPReturnsOnlyFixedHoneypotSignal(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Honeypot", "active")
		_, _ = w.Write([]byte("target-body-must-not-be-copied-to-classification"))
	}))
	defer target.Close()

	signer, _, endpoint := newRunnerTestServer(t)
	client, err := NewClient(endpoint.URL, signer)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.HTTP(context.Background(), 8, 9, HTTPRequest{Method: http.MethodGet, URL: target.URL})
	if err != nil {
		t.Fatal(err)
	}
	if response.HoneypotSignal == nil || response.HoneypotSignal.Confidence != "high" {
		t.Fatalf("Runner signal=%+v", response.HoneypotSignal)
	}
}

func TestDetectHTTPHoneypotReportsInconsistentServicesForReview(t *testing.T) {
	for _, test := range []struct {
		name   string
		header http.Header
		body   string
		want   bool
	}{
		{"decoy tomcat", http.Header{"Server": {"JSP3/2.0.14"}, "Ohc-Cache-Hit": {"sample"}, "Content-Md5": {"invalid-digest"}}, "<title>Apache Tomcat/8.5.15</title>", true},
		{"valid proxy metadata", http.Header{"Server": {"JSP3/2.0.14"}, "Ohc-Cache-Hit": {"sample"}, "Content-Md5": {"1B2M2Y8AsgTpgAmY7PhCfg=="}}, "<title>Apache Tomcat/8.5.15</title>", false},
		{"single proxy banner", http.Header{"Server": {"JSP3/2.0.14"}}, "<title>VMware ESXi</title>", false},
		{"incomplete elastic template", nil, `{"status":200,"name":"","cluster_name":"elasticsearch","version":{"number":"","lucene_version":"4.10.2"},"tagline":"You Know, for Search"}`, true},
		{"normal elastic", nil, `{"status":200,"name":"node-a","cluster_name":"elasticsearch","version":{"number":"1.7.6","lucene_version":"4.10.4"},"tagline":"You Know, for Search"}`, false},
		{"redacted elastic version", nil, `{"status":200,"name":"node-a","cluster_name":"elasticsearch","tagline":"You Know, for Search"}`, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := detectHTTPHoneypot(test.header, []byte(test.body))
			if !test.want {
				if got != nil {
					t.Fatalf("unexpected classification: %+v", got)
				}
				return
			}
			if got == nil || got.Signal != "inconsistent_service" || got.Confidence != "medium" {
				t.Fatalf("classification=%+v", got)
			}
		})
	}
}
