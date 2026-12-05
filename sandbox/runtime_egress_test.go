package sandbox

import "testing"

func TestIsTrustedRuntimeInfrastructureDestination(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name   string
		host   string
		port   int
		scheme string
		want   bool
	}{
		{name: "pypi", host: "pypi.org", port: 443, scheme: "https", want: true},
		{name: "normalizes authority", host: "PyPI.Org.", port: 443, scheme: "HTTPS", want: true},
		{name: "python artifacts", host: "files.pythonhosted.org", port: 443, scheme: "https", want: true},
		{name: "npm", host: "registry.npmjs.org", port: 443, scheme: "https", want: true},
		{name: "debian packages", host: "deb.debian.org", port: 443, scheme: "https", want: true},
		{name: "alpine packages", host: "dl-cdn.alpinelinux.org", port: 443, scheme: "https", want: true},
		{name: "ruby packages", host: "rubygems.org", port: 443, scheme: "https", want: true},
		{name: "composer packages", host: "repo.packagist.org", port: 443, scheme: "https", want: true},
		{name: "suffix lookalike", host: "pypi.org.example.test", port: 443, scheme: "https", want: false},
		{name: "plain http", host: "pypi.org", port: 80, scheme: "http", want: false},
		{name: "alternate port", host: "pypi.org", port: 8443, scheme: "https", want: false},
		{name: "general source hosting", host: "github.com", port: 443, scheme: "https", want: false},
	} {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			if got := IsTrustedRuntimeInfrastructureDestination(test.host, test.port, test.scheme); got != test.want {
				t.Fatalf("IsTrustedRuntimeInfrastructureDestination(%q, %d, %q) = %v, want %v", test.host, test.port, test.scheme, got, test.want)
			}
		})
	}
}
