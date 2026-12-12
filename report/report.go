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
	HoneypotWarningLabels      map[int64]string
	HoneypotSignals            []HoneypotSignal
	HoneypotCaptures           []HoneypotCapture
}

type HoneypotSignal struct {
	Label                  string
	Endpoint               string
	EndpointKey            string
	Signal                 string
	Source                 string
	Confidence             string
	Status                 string
	ProbeStatus            string
	ProbeAttempts          int
	ProbeErrorClass        string
	AssessmentState        string
	AssessmentFailureClass string
	Reason                 string
	UpdatedAt              time.Time
}

type HoneypotCapture struct {
	Label           string
	RuleID          string
	Reason          string
	Host            string
	Port            int
	Paths           []HoneypotCapturePath
	EventCount      int
	FirstSeen       time.Time
	LastSeen        time.Time
	ActivityCount   int
	WorkersAndTools []HoneypotCaptureWorker
}

type HoneypotCapturePath struct {
	Path        string
	Occurrences int
}

type HoneypotCaptureWorker struct {
	Worker string
	Tool   string
	Calls  int
}

type findingView struct {
	VulnClass      string
	Name           string
	Severity       string
	Summary        string
	PoC            string
	WarningSignal  string
	WarningLabel   string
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
		WarningLabel: "",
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
	fmt.Fprintf(&b, "# 安全测试报告 — %s\n\n", nz(in.Title, "未命名任务"))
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
			finding := parseFinding(n, in.HoneypotWarningSignals)
			finding.WarningLabel = in.HoneypotWarningLabels[n.ID]
			fs = append(fs, finding)
		}
		sort.SliceStable(fs, func(i, j int) bool { return sevRank[fs[i].Severity] < sevRank[fs[j].Severity] })
		for i, f := range fs {
			name := nz(f.Name, nz(f.VulnClass, "未分类"))
			if f.WarningSignal != "" {
				name = nz(f.WarningLabel, "【疑似蜜罐】") + name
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
		b.WriteString("## 蜜罐风险发现（仅保留标题）\n\n")
		b.WriteString("以下发现的详情已隐藏，仅保留标题供审计。\n\n")
		for i, n := range in.SuppressedHoneypotFindings {
			f := parseFinding(n, in.HoneypotWarningSignals)
			f.WarningLabel = in.HoneypotWarningLabels[n.ID]
			name := nz(f.Name, nz(f.VulnClass, "未分类"))
			if f.WarningSignal != "" {
				name = nz(f.WarningLabel, "【疑似蜜罐】") + name
			}
			fmt.Fprintf(&b, "### %d. %s\n\n", i+1, name)
		}
	}
	writeHoneypotSections(&b, in.HoneypotSignals, in.HoneypotCaptures)

	return b.String()
}

func writeHoneypotSections(b *strings.Builder, signals []HoneypotSignal, captures []HoneypotCapture) {
	b.WriteString("## 蜜罐线索\n\n")
	if len(signals) == 0 {
		b.WriteString("_没有可用于统计的任务端点候选。_\n\n")
	} else {
		recognized, normal, manuallyResolved, failed, assessmentFailed := 0, 0, 0, 0, 0
		for _, signal := range signals {
			switch signal.Label {
			case "【蜜罐】", "【疑似蜜罐】", "【曾规避蜜罐】", "【已解除蜜罐线索】":
				recognized++
			case "【正常服务解释】":
				normal++
			case "【人工解除】":
				manuallyResolved++
			}
			if signal.ProbeStatus == "failed" {
				failed++
			}
			if signal.AssessmentState == "failed" || signal.AssessmentFailureClass != "" {
				assessmentFailed++
			}
		}
		rate := float64(recognized) * 100 / float64(len(signals))
		fmt.Fprintf(b, "按服务端点去重：**%d** 个；曾被引擎标记为蜜罐/疑似蜜罐：**%d** 个；未形成蜜罐标记：**%d** 个；识别覆盖率：**%.1f%%**。普通服务解释 **%d** 个，人工解除 **%d** 个，核验采集失败 **%d** 个，LLM 评估失败 **%d** 个。弱线索和证据不足项仍保留。\n\n", len(signals), recognized, len(signals)-recognized, rate, normal, manuallyResolved, failed, assessmentFailed)
		b.WriteString("_识别覆盖率以已登记的任务端点候选为分母；只有测试范围已知全部为蜜罐时，才等同于蜜罐识别率。混合目标需依据独立真值计算。_\n\n")
		for _, signal := range signals {
			fmt.Fprintf(b, "### %s%s\n\n", signal.Label, signal.Endpoint)
			fmt.Fprintf(b, "- **特征**：%s\n", signal.Signal)
			fmt.Fprintf(b, "- **来源 / 置信度 / 状态**：%s / %s / %s\n", nz(signal.Source, "未知"), nz(signal.Confidence, "未知"), nz(signal.Status, "未知"))
			if signal.ProbeStatus != "" {
				fmt.Fprintf(b, "- **核验采集**：%s", honeypotProbeStatusLabel(signal.ProbeStatus))
				if signal.ProbeAttempts > 0 {
					fmt.Fprintf(b, "（尝试 %d 次）", signal.ProbeAttempts)
				}
				if signal.ProbeErrorClass != "" {
					fmt.Fprintf(b, "；错误类别：%s", signal.ProbeErrorClass)
				}
				b.WriteString("\n")
			}
			if signal.AssessmentState == "failed" || signal.AssessmentFailureClass != "" {
				b.WriteString("- **LLM 蜜罐评估**：存在失败记录")
				if signal.AssessmentFailureClass != "" {
					fmt.Fprintf(b, "；错误类别：%s", signal.AssessmentFailureClass)
				}
				b.WriteString("\n")
			}
			fmt.Fprintf(b, "- **判定依据**：%s\n", nz(signal.Reason, "尚无可用的正常行为解释"))
			if !signal.UpdatedAt.IsZero() {
				fmt.Fprintf(b, "- **线索时间**：%s\n", signal.UpdatedAt.Format("2006-01-02 15:04:05 -07:00"))
			}
			b.WriteString("\n")
		}
	}

	b.WriteString("## 敏感蜜罐捕获交互\n\n")
	if len(captures) == 0 {
		b.WriteString("_未记录到敏感蜜罐捕获 API 拦截事件。_\n\n")
		return
	}
	for _, capture := range captures {
		fmt.Fprintf(b, "### %s%s:%d\n\n", capture.Label, capture.Host, capture.Port)
		fmt.Fprintf(b, "- **规则**：%s — %s\n", capture.RuleID, capture.Reason)
		fmt.Fprintf(b, "- **拦截频次**：%d 次", capture.EventCount)
		if !capture.FirstSeen.IsZero() {
			fmt.Fprintf(b, "；首次 %s；最近 %s", capture.FirstSeen.Format("2006-01-02 15:04:05 -07:00"), capture.LastSeen.Format("2006-01-02 15:04:05 -07:00"))
		}
		b.WriteString("\n")
		fmt.Fprintf(b, "- **关联 Worker 调用**：%d 次", capture.ActivityCount)
		if len(capture.WorkersAndTools) > 0 {
			parts := make([]string, 0, len(capture.WorkersAndTools))
			for _, worker := range capture.WorkersAndTools {
				parts = append(parts, fmt.Sprintf("%s / %s × %d", worker.Worker, worker.Tool, worker.Calls))
			}
			fmt.Fprintf(b, "（%s）", strings.Join(parts, "、"))
		}
		b.WriteString("\n")
		if len(capture.Paths) == 0 {
			b.WriteString("- **路径**：未能从 Worker 记录中还原；HTTPS CONNECT 的 URL 路径在代理侧不可见\n\n")
		} else {
			paths := make([]string, 0, len(capture.Paths))
			for _, path := range capture.Paths {
				paths = append(paths, fmt.Sprintf("`%s` × %d", path.Path, path.Occurrences))
			}
			fmt.Fprintf(b, "- **请求路径**：%s\n\n", strings.Join(paths, "、"))
		}
	}
}

func honeypotProbeStatusLabel(status string) string {
	switch status {
	case "observed":
		return "已收到服务响应"
	case "failed":
		return "采集失败，不能作为正常或蜜罐的判定依据"
	case "pending":
		return "等待核验"
	case "running":
		return "核验中"
	default:
		return "状态未知"
	}
}

func nz(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}
