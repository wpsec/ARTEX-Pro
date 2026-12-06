package db

import "testing"

func TestNormalizeTaskTargetHoneypotInput(t *testing.T) {
	t.Parallel()
	valid, err := normalizeTaskTargetHoneypotInput(TaskTargetHoneypotInput{
		TaskID: 1, AssetID: 2, Port: 8443, Scheme: " HTTPS ", Source: " operator ", Signal: " interaction_trap ", Confidence: " high ",
	})
	if err != nil {
		t.Fatalf("normalize valid input: %v", err)
	}
	if valid.Source != "operator" || valid.Signal != "interaction_trap" || valid.Confidence != "high" || valid.Scheme != "https" {
		t.Fatalf("unexpected normalized input: %#v", valid)
	}
	if _, err := normalizeTaskTargetHoneypotInput(TaskTargetHoneypotInput{
		TaskID: 1, AssetID: 2, Port: 8443, Scheme: "https", Source: "worker", Signal: "interaction_trap", Confidence: "medium",
	}); err != nil {
		t.Fatalf("normalize Worker source: %v", err)
	}
	if _, err := normalizeTaskTargetHoneypotInput(TaskTargetHoneypotInput{
		TaskID: 1, AssetID: 2, Port: 8443, Scheme: "https", Source: "aggregator", Signal: "corroborated_behavior", Confidence: "medium",
	}); err != nil {
		t.Fatalf("normalize aggregated conclusion: %v", err)
	}
	if _, err := normalizeTaskTargetHoneypotInput(TaskTargetHoneypotInput{
		TaskID: 1, AssetID: 2, Port: 65536, Source: "operator", Signal: "interaction_trap", Confidence: "high",
	}); err == nil {
		t.Fatal("port outside the valid range must be rejected")
	}
	if _, err := normalizeTaskTargetHoneypotInput(TaskTargetHoneypotInput{
		TaskID: 1, AssetID: 2, Source: "operator", Signal: "waf", Confidence: "high",
	}); err == nil {
		t.Fatal("WAF must not be accepted as a target honeypot signal")
	}
}

func TestTargetHoneypotExactRule(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name                 string
		url, domain, ip      string
		port                 int
		scheme               string
		wantKind, wantTarget string
		wantErr              bool
	}{
		{name: "URL主机优先且限制端口", url: "https://target.example.test/login", domain: "target.example.test", ip: "192.0.2.8", port: 8443, scheme: "https", wantKind: "exact_url", wantTarget: "https://target.example.test:8443"},
		{name: "域名回退仍限制端口", domain: "target.example.test", ip: "192.0.2.8", port: 8080, scheme: "http", wantKind: "exact_url", wantTarget: "http://target.example.test:8080"},
		{name: "IP回退仍限制端口", ip: "192.0.2.8", port: 22, scheme: "tcp", wantKind: "exact_url", wantTarget: "tcp://192.0.2.8:22"},
		{name: "无精确主机", port: 80, scheme: "http", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			kind, target, err := targetHoneypotExactRule(tt.url, tt.domain, tt.ip, tt.port, tt.scheme)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error")
				}
				return
			}
			if err != nil {
				t.Fatalf("targetHoneypotExactRule: %v", err)
			}
			if kind != tt.wantKind || target != tt.wantTarget {
				t.Fatalf("got (%q, %q), want (%q, %q)", kind, target, tt.wantKind, tt.wantTarget)
			}
		})
	}
}

func TestAutomaticTargetHoneypotAvoidanceUsesTaskLocalBlock(t *testing.T) {
	t.Parallel()
	if automaticTargetHoneypotAvoidance.status != TaskTargetHoneypotStatusAvoided {
		t.Fatalf("avoidance status = %q", automaticTargetHoneypotAvoidance.status)
	}
	if automaticTargetHoneypotAvoidance.blockNote == operatorTargetHoneypotIsolation.blockNote {
		t.Fatal("automatic avoidance must remain distinguishable from operator isolation")
	}
	if automaticTargetHoneypotAvoidance.blockNote != "蜜罐识别与规避：已证实蜜罐自动规避服务端点" {
		t.Fatalf("automatic avoidance note = %q", automaticTargetHoneypotAvoidance.blockNote)
	}
}

func TestTargetHoneypotApplicationProtocolUsesServiceFingerprint(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		serviceType string
		serviceName string
		want        string
	}{
		{name: "Redis 指纹", serviceType: "other", serviceName: "redis", want: "redis"},
		{name: "大小写规范化", serviceType: "other", serviceName: " MySQL ", want: "mysql"},
		{name: "HTTP 由传输协议展示", serviceType: "http", serviceName: "http", want: ""},
		{name: "未知产品不能伪装为协议", serviceType: "other", serviceName: "redis-console", want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := targetHoneypotApplicationProtocol(tt.serviceType, tt.serviceName); got != tt.want {
				t.Fatalf("targetHoneypotApplicationProtocol(%q, %q)=%q, want %q", tt.serviceType, tt.serviceName, got, tt.want)
			}
		})
	}
}

func TestNormalizeTaskTargetHoneypotLLMAssessmentResult(t *testing.T) {
	t.Parallel()
	valid, err := normalizeTaskTargetHoneypotLLMAssessmentResult(TaskTargetHoneypotLLMAssessmentResult{
		Assessment:              "needs_verification",
		Confidence:              "medium",
		SupportingSignalIDs:     []string{"target_honeypot:interaction_trap"},
		CounterSignalIDs:        []string{},
		RecommendedVerification: "independent_request",
		ReasonCode:              "prioritize_independent_verification",
		ModelID:                 "fixture",
	})
	if err != nil || valid.Assessment != "needs_verification" {
		t.Fatalf("valid result=%+v err=%v", valid, err)
	}
	for _, result := range []TaskTargetHoneypotLLMAssessmentResult{
		{Assessment: "verified", Confidence: "medium", RecommendedVerification: "none", ReasonCode: "fixed_signals_inconclusive"},
		{Assessment: "normal", Confidence: "medium", RecommendedVerification: "independent_request", ReasonCode: "fixed_signals_inconclusive"},
		{Assessment: "needs_verification", Confidence: "high", RecommendedVerification: "independent_request", ReasonCode: "prioritize_independent_verification"},
		{Assessment: "suspected", Confidence: "low", SupportingSignalIDs: []string{"target_honeypot:interaction_trap", "target_honeypot:interaction_trap"}, RecommendedVerification: "none", ReasonCode: "fixed_signals_support_suspicion"},
		{Assessment: "suspected", Confidence: "low", SupportingSignalIDs: []string{"interaction_trap"}, RecommendedVerification: "none", ReasonCode: "fixed_signals_support_suspicion"},
	} {
		if _, err := normalizeTaskTargetHoneypotLLMAssessmentResult(result); err == nil {
			t.Fatalf("invalid LLM assessment accepted: %+v", result)
		}
	}
}
