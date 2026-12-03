package db

import "testing"

func TestHoneypotTargetMatchScore(t *testing.T) {
	t.Parallel()
	target, err := parseHoneypotTargetURL("HTTPS://Target.Example.Test:443/api/v1?x=1#fragment")
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name                 string
		assetURL, domain, ip string
		want                 int
	}{
		{name: "完整URL", assetURL: "https://target.example.test/api/v1?x=1", want: 3},
		{name: "同源服务", assetURL: "https://target.example.test/other", want: 2},
		{name: "域名资产", domain: "target.example.test.", want: 1},
		{name: "IP资产", ip: "192.0.2.8", want: 0},
		{name: "不相关资产", domain: "other.example.test", want: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := honeypotTargetMatchScore(target, tt.assetURL, tt.domain, tt.ip); got != tt.want {
				t.Fatalf("score=%d, want %d", got, tt.want)
			}
		})
	}
}

func TestParseHoneypotTargetURLNormalizesIPv6(t *testing.T) {
	t.Parallel()
	target, err := parseHoneypotTargetURL("https://[2001:db8::8]:443/path")
	if err != nil {
		t.Fatal(err)
	}
	if target.full != "https://[2001:db8::8]/path" || target.origin != "https://[2001:db8::8]" || target.host != "2001:db8::8" {
		t.Fatalf("target=%+v", target)
	}
}

func TestParseHoneypotTargetURLRejectsUnscopedTarget(t *testing.T) {
	t.Parallel()
	for _, raw := range []string{"", "/internal", "ftp://target.example.test"} {
		if _, err := parseHoneypotTargetURL(raw); err == nil {
			t.Fatalf("%q was accepted", raw)
		}
	}
}
