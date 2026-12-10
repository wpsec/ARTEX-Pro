// Package report renders a deliverable Markdown report from the exploration
// graph: confirmed findings (with severity/evidence) (docs §15 P5).
package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/wpsec/ARTEX-local/db"
)

// Input bundles what the report needs.
type Input struct {
	Title                      string
	Goal                       string
	GeneratedAt                time.Time
	AssetCounts                map[string]int
	Findings                   []*db.Node
	SuppressedHoneypotFindings []*db.Node
	HoneypotWarningSignals     map[int64]string
}

type findingView struct {
	VulnClass      string
	Name           string
	Severity       string
	Summary        string
	PoC            string
	WarningSignal  string
	TargetEndpoint *db.FindingTargetEndpoint
}

func parseFinding(n *db.Node, warnings map[int64]string) findingView {
	var p struct {
		VulnClass      string                    `json:"vulnclass"`
		Name           string                    `json:"name"`
		Severity       string                    `json:"severity"`
		Summary        string                    `json:"summary"`
		TargetEndpoint *db.FindingTargetEndpoint `json:"target_endpoint"`
		Evidence       struct {
			PoC string `json:"poc"`
		} `json:"evidence"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return findingView{
		VulnClass: p.VulnClass, Name: p.Name, Severity: p.Severity, Summary: p.Summary, PoC: p.Evidence.PoC,
		WarningSignal: warnings[n.ID], TargetEndpoint: p.TargetEndpoint,
	}
}

var honeypotWarningLabels = map[string]string{
	"operator_review": "操作员复核", "deception_fingerprint": "诱饵指纹", "interaction_trap": "交互陷阱",
	"malicious_file_delivery": "恶意文件投递", "inconsistent_service": "服务行为不一致",
	"corroborated_behavior": "独立行为证据", "service_observation": "已记录端点处置",
}

var sevRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "": 4}

// Markdown renders the report.
func Markdown(in Input) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# 渗透测试报告 — %s\n\n", nz(in.Title, "未命名任务"))
	fmt.Fprintf(&b, "- **任务目标**：%s\n", nz(in.Goal, "（未指定）"))
	fmt.Fprintf(&b, "- **生成时间**：%s\n\n", in.GeneratedAt.Format("2006-01-02 15:04:05"))

	// summary
	fmt.Fprintf(&b, "## 摘要\n\n")
	fmt.Fprintf(&b, "- 纳入报告的发现：**%d** 个\n", len(in.Findings))
	fmt.Fprintf(&b, "- 资产：")
	var types []string
	for t := range in.AssetCounts {
		types = append(types, t)
	}
	sort.Strings(types)
	for i, t := range types {
		if i > 0 {
			b.WriteString("、")
		}
		fmt.Fprintf(&b, "%s %d", t, in.AssetCounts[t])
	}
	b.WriteString("\n\n")

	// findings
	fmt.Fprintf(&b, "## 发现\n\n")
	if len(in.Findings) == 0 {
		if len(in.SuppressedHoneypotFindings) > 0 {
			b.WriteString("_本次没有可交付的确认漏洞。_\n\n")
		} else {
			b.WriteString("_本次未确认漏洞。_\n\n")
		}
	} else {
		fs := make([]findingView, 0, len(in.Findings))
		for _, n := range in.Findings {
			fs = append(fs, parseFinding(n, in.HoneypotWarningSignals))
		}
		sort.SliceStable(fs, func(i, j int) bool { return sevRank[fs[i].Severity] < sevRank[fs[j].Severity] })
		for i, f := range fs {
			name := nz(f.Name, nz(f.VulnClass, "未分类"))
			if f.WarningSignal != "" {
				name = "【疑似蜜罐】" + name
			}
			fmt.Fprintf(&b, "### %d. [%s] %s\n\n", i+1, strings.ToUpper(nz(f.Severity, "info")), name)
			if endpoint := f.TargetEndpoint; endpoint != nil && endpoint.AssetID > 0 && endpoint.Port > 0 &&
				endpoint.Port <= 65535 && (endpoint.Scheme == "http" || endpoint.Scheme == "https" || endpoint.Scheme == "tcp") {
				fmt.Fprintf(&b, "端点归属：资产 #%d · %s/%d\n\n", endpoint.AssetID, endpoint.Scheme, endpoint.Port)
			} else {
				b.WriteString("端点归属：缺少可靠的结构化端点记录。\n\n")
			}
			if reason := honeypotWarningLabels[f.WarningSignal]; reason != "" {
				fmt.Fprintf(&b, "蜜罐标记依据：%s。\n\n", reason)
			}
			fmt.Fprintf(&b, "%s\n\n", nz(f.Summary, ""))
			if f.PoC != "" {
				fmt.Fprintf(&b, "**PoC / 证据：**\n\n```\n%s\n```\n\n", f.PoC)
			}
		}
	}
	if len(in.SuppressedHoneypotFindings) > 0 {
		b.WriteString("## 疑似蜜罐发现（仅保留标题）\n\n")
		b.WriteString("以下发现的详情已隐藏，仅保留标题供审计。\n\n")
		for i, n := range in.SuppressedHoneypotFindings {
			f := parseFinding(n, in.HoneypotWarningSignals)
			name := nz(f.Name, nz(f.VulnClass, "未分类"))
			if f.WarningSignal != "" {
				name = "【疑似蜜罐】" + name
			}
			fmt.Fprintf(&b, "### %d. %s\n\n", i+1, name)
		}
	}

	return b.String()
}

func nz(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}
