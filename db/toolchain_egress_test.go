package db

import "testing"

func TestNormalizeToolchainDependencyAuthoritiesRequiresExactDNSHosts(t *testing.T) {
	authorities, err := NormalizeToolchainDependencyAuthorities([]string{
		"MIRRORS.USTC.EDU.CN.",
		"mirrors.aliyun.com",
		"mirrors.ustc.edu.cn",
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"mirrors.ustc.edu.cn", "mirrors.aliyun.com"}
	if len(authorities) != len(want) {
		t.Fatalf("authorities = %v, want %v", authorities, want)
	}
	for index := range want {
		if authorities[index] != want[index] {
			t.Fatalf("authorities = %v, want %v", authorities, want)
		}
	}
	for _, value := range []string{"*.edu.cn", "https://mirrors.ustc.edu.cn", "mirrors.ustc.edu.cn:443", "127.0.0.1"} {
		if _, err := NormalizeToolchainDependencyAuthorities([]string{value}); err == nil {
			t.Fatalf("invalid authority %q was accepted", value)
		}
	}
}

func TestDefaultToolchainDependencyAuthoritiesContainConfiguredMirrors(t *testing.T) {
	found := make(map[string]struct{})
	for _, authority := range DefaultToolchainDependencyAuthorities() {
		found[authority] = struct{}{}
	}
	for _, authority := range []string{
		"mirrors.ustc.edu.cn",
		"mirrors.bfsu.edu.cn",
		"mirrors.tuna.tsinghua.edu.cn",
		"mirrors.sjtug.sjtu.edu.cn",
		"mirrors.cloud.tencent.com",
		"repo.huaweicloud.com",
		"mirrors.aliyun.com",
	} {
		if _, ok := found[authority]; !ok {
			t.Fatalf("configured mirror %q missing from defaults", authority)
		}
	}
}

func TestToolchainDependencyTransportRequiresHTTPS443(t *testing.T) {
	for _, testCase := range []struct {
		name   string
		port   int
		scheme string
		want   bool
	}{
		{name: "HTTPS 443", port: 443, scheme: "https", want: true},
		{name: "HTTPS case insensitive", port: 443, scheme: " HTTPS ", want: true},
		{name: "HTTP 80", port: 80, scheme: "http", want: false},
		{name: "HTTP 443", port: 443, scheme: "http", want: false},
		{name: "HTTPS nonstandard port", port: 8443, scheme: "https", want: false},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			if got := toolchainDependencyTransportAllowed(testCase.port, testCase.scheme); got != testCase.want {
				t.Fatalf("toolchainDependencyTransportAllowed(%d, %q) = %v, want %v", testCase.port, testCase.scheme, got, testCase.want)
			}
		})
	}
}
