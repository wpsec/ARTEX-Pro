package runner

import (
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
