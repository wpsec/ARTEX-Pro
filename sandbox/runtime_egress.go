package sandbox

import "strings"

// trustedRuntimeInfrastructureAuthorities is deliberately exact-match only. It
// keeps package acquisition available without turning the task egress gateway
// into a general Internet proxy.
var trustedRuntimeInfrastructureAuthorities = map[string]struct{}{
	"api.nuget.org":          {},
	"files.pythonhosted.org": {},
	"globalcdn.nuget.org":    {},
	"index.crates.io":        {},
	"proxy.golang.org":       {},
	"pypi.org":               {},
	"registry.npmjs.org":     {},
	"repo.maven.apache.org":  {},
	"static.crates.io":       {},
	"sum.golang.org":         {},
}

// IsTrustedRuntimeInfrastructureDestination identifies official package
// distribution endpoints. It is policy-owned rather than Runner-provided, so a
// command cannot relabel arbitrary target traffic as a runtime dependency.
func IsTrustedRuntimeInfrastructureDestination(host string, port int, scheme string) bool {
	if port != 443 || strings.ToLower(strings.TrimSpace(scheme)) != "https" {
		return false
	}
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	_, ok := trustedRuntimeInfrastructureAuthorities[host]
	return ok
}
