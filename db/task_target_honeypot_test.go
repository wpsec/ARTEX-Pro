package db

import "testing"

func TestNormalizeTaskTargetHoneypotInput(t *testing.T) {
	t.Parallel()
	valid, err := normalizeTaskTargetHoneypotInput(TaskTargetHoneypotInput{
		TaskID: 1, AssetID: 2, Source: " operator ", Signal: " interaction_trap ", Confidence: " high ",
	})
	if err != nil {
		t.Fatalf("normalize valid input: %v", err)
	}
	if valid.Source != "operator" || valid.Signal != "interaction_trap" || valid.Confidence != "high" {
		t.Fatalf("unexpected normalized input: %#v", valid)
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
		wantKind, wantTarget string
		wantErr              bool
	}{
		{name: "URL优先", url: "https://target.example.test/login", domain: "target.example.test", ip: "192.0.2.8", wantKind: "exact_url", wantTarget: "https://target.example.test/login"},
		{name: "域名回退", domain: "target.example.test", ip: "192.0.2.8", wantKind: "exact_domain", wantTarget: "target.example.test"},
		{name: "IP回退", ip: "192.0.2.8", wantKind: "exact_ip", wantTarget: "192.0.2.8"},
		{name: "无精确目标", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			kind, target, err := targetHoneypotExactRule(tt.url, tt.domain, tt.ip)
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
	if automaticTargetHoneypotAvoidance.blockedReason != IntentBlockedTargetHoneypot {
		t.Fatalf("avoidance reason = %q", automaticTargetHoneypotAvoidance.blockedReason)
	}
	if automaticTargetHoneypotAvoidance.blockNote == operatorTargetHoneypotIsolation.blockNote {
		t.Fatal("automatic avoidance must remain distinguishable from operator isolation")
	}
	if automaticTargetHoneypotAvoidance.blockNote != "蜜罐识别与规避：明确蜜罐自动止损" {
		t.Fatalf("automatic avoidance note = %q", automaticTargetHoneypotAvoidance.blockNote)
	}
}
