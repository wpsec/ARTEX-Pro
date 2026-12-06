package db

import (
	"encoding/json"
	"fmt"
	"net"
	"strings"
)

// SettingToolchainDependencyAuthorities is the control-plane-owned list of
// package-distribution hosts. It deliberately stores authorities only: scheme
// and port are fixed by the egress policy rather than delegated to a client.
const SettingToolchainDependencyAuthorities = "toolchain_dependency_authorities"

var defaultToolchainDependencyAuthorities = []string{
	"api.nuget.org",
	"api.rubygems.org",
	"archive.ubuntu.com",
	"deb.debian.org",
	"dl-cdn.alpinelinux.org",
	"download.docker.com",
	"files.pythonhosted.org",
	"globalcdn.nuget.org",
	"index.crates.io",
	"mirrors.aliyun.com",
	"mirrors.bfsu.edu.cn",
	"mirrors.cloud.tencent.com",
	"mirrors.sjtug.sjtu.edu.cn",
	"mirrors.tuna.tsinghua.edu.cn",
	"mirrors.ustc.edu.cn",
	"proxy.golang.org",
	"pypi.org",
	"raw.githubusercontent.com",
	"repo.huaweicloud.com",
	"repo.maven.apache.org",
	"repo.packagist.org",
	"repo1.maven.org",
	"registry.npmjs.org",
	"registry.yarnpkg.com",
	"rubygems.org",
	"security.debian.org",
	"security.ubuntu.com",
	"static.crates.io",
	"sum.golang.org",
}

// DefaultToolchainDependencyAuthorities returns a copy so callers cannot alter
// the process default before it is persisted as service configuration.
func DefaultToolchainDependencyAuthorities() []string {
	return append([]string(nil), defaultToolchainDependencyAuthorities...)
}

// NormalizeToolchainDependencyAuthorities accepts only literal DNS hostnames.
// Wildcards, paths, schemes, and IP literals would weaken the authority model.
func NormalizeToolchainDependencyAuthorities(authorities []string) ([]string, error) {
	if len(authorities) == 0 || len(authorities) > 128 {
		return nil, fmt.Errorf("工具链依赖源必须为 1 至 128 个完整主机名")
	}
	seen := make(map[string]struct{}, len(authorities))
	normalized := make([]string, 0, len(authorities))
	for _, authority := range authorities {
		host, err := normalizeToolchainDependencyAuthority(authority)
		if err != nil {
			return nil, err
		}
		if _, exists := seen[host]; exists {
			continue
		}
		seen[host] = struct{}{}
		normalized = append(normalized, host)
	}
	if len(normalized) == 0 {
		return nil, fmt.Errorf("工具链依赖源不能为空")
	}
	return normalized, nil
}

func normalizeToolchainDependencyAuthority(value string) (string, error) {
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(value)), ".")
	if len(host) == 0 || len(host) > 253 || !strings.Contains(host, ".") {
		return "", fmt.Errorf("工具链依赖源必须是完整 DNS 主机名: %q", value)
	}
	if net.ParseIP(host) != nil {
		return "", fmt.Errorf("工具链依赖源不能使用 IP 字面量: %q", value)
	}
	if strings.ContainsAny(host, "*?/:@[]\\") {
		return "", fmt.Errorf("工具链依赖源不能包含通配符、协议、端口或路径: %q", value)
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("工具链依赖源标签无效: %q", value)
		}
		for _, char := range label {
			if !(char >= 'a' && char <= 'z') && !(char >= '0' && char <= '9') && char != '-' {
				return "", fmt.Errorf("工具链依赖源只能包含 ASCII DNS 标签: %q", value)
			}
		}
	}
	return host, nil
}

// EnsureToolchainDependencyAuthorities seeds the service setting only once;
// existing operator-managed policy is never replaced during startup.
func (d *DB) EnsureToolchainDependencyAuthorities() error {
	authorities, err := NormalizeToolchainDependencyAuthorities(DefaultToolchainDependencyAuthorities())
	if err != nil {
		return err
	}
	encoded, err := json.Marshal(authorities)
	if err != nil {
		return fmt.Errorf("编码工具链依赖源配置: %w", err)
	}
	_, err = d.InsertSettingIfAbsent(SettingToolchainDependencyAuthorities, string(encoded))
	return err
}

func (d *DB) ToolchainDependencyAuthorities() ([]string, error) {
	value, ok, err := d.GetSetting(SettingToolchainDependencyAuthorities)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("工具链依赖源配置缺失")
	}
	var authorities []string
	if err := json.Unmarshal([]byte(value), &authorities); err != nil {
		return nil, fmt.Errorf("解析工具链依赖源配置: %w", err)
	}
	return NormalizeToolchainDependencyAuthorities(authorities)
}

func (d *DB) SetToolchainDependencyAuthorities(authorities []string) ([]string, error) {
	normalized, err := NormalizeToolchainDependencyAuthorities(authorities)
	if err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(normalized)
	if err != nil {
		return nil, fmt.Errorf("编码工具链依赖源配置: %w", err)
	}
	if err := d.SetSetting(SettingToolchainDependencyAuthorities, string(encoded)); err != nil {
		return nil, err
	}
	return normalized, nil
}

// ToolchainDependencyDestinationAllowed checks one normalized destination
// against the service configuration. knownHost stays true for an approved host
// on the wrong transport so callers can report a dependency-policy denial
// instead of conflating it with an out-of-scope target.
func (d *DB) ToolchainDependencyDestinationAllowed(host string, port int, scheme string) (allowed, knownHost bool, err error) {
	normalizedHost, normalizeErr := normalizeToolchainDependencyAuthority(host)
	if normalizeErr != nil {
		return false, false, nil
	}
	authorities, err := d.ToolchainDependencyAuthorities()
	if err != nil {
		return false, false, err
	}
	for _, authority := range authorities {
		if normalizedHost != authority {
			continue
		}
		return toolchainDependencyTransportAllowed(port, scheme), true, nil
	}
	return false, false, nil
}

func toolchainDependencyTransportAllowed(port int, scheme string) bool {
	return port == 443 && strings.EqualFold(strings.TrimSpace(scheme), "https")
}

// ToolchainDependencyDestinationAllowed reads the same control-plane setting
// for the task-local proxy path, which otherwise has no Server instance.
func (s *AssetStore) ToolchainDependencyDestinationAllowed(host string, port int, scheme string) (allowed, knownHost bool, err error) {
	if s == nil || s.db == nil {
		return false, false, fmt.Errorf("工具链依赖出口策略数据源不可用")
	}
	return s.db.ToolchainDependencyDestinationAllowed(host, port, scheme)
}
