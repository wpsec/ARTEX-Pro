package report

import (
	"strings"
	"testing"
	"time"

	"github.com/wpsec/ARTEX-local/db"
)

func TestMarkdownUsesGeneralSecurityReportTitle(t *testing.T) {
	got := Markdown(Input{Title: "蜜罐识别复测"})
	if !strings.HasPrefix(got, "# 安全测试报告 — 蜜罐识别复测\n") {
		t.Fatalf("report uses an inaccurate task type")
	}
}

func TestMarkdownMarksSuspectedHoneypotFinding(t *testing.T) {
	got := Markdown(Input{
		GeneratedAt: time.Date(2026, time.December, 6, 0, 0, 0, 0, time.UTC),
		Findings: []*db.Node{{
			ID:      7,
			Payload: []byte(`{"name":"匿名 Redis 访问","severity":"high","summary":"需人工复核","target_endpoint":{"asset_id":12,"scheme":"tcp","port":9999}}`),
		}},
		HoneypotWarningSignals: map[int64]string{7: "inconsistent_service"},
	})
	if !strings.Contains(got, "【疑似蜜罐】匿名 Redis 访问") {
		t.Fatalf("report title omitted suspected honeypot warning: %s", got)
	}
	if !strings.Contains(got, "端点归属：资产 #12 · tcp/9999") || !strings.Contains(got, "蜜罐标记依据：服务行为不一致") {
		t.Fatalf("report omitted endpoint provenance or warning reason: %s", got)
	}
}

func TestMarkdownListsSuppressedHoneypotTitleWithoutDetails(t *testing.T) {
	const title = "synthetic avoided vulnerability"
	const summary = "suppressed vulnerability summary must stay hidden"
	const evidence = "suppressed proof must stay hidden"
	got := Markdown(Input{
		GeneratedAt: time.Date(2026, time.December, 6, 0, 0, 0, 0, time.UTC),
		SuppressedHoneypotFindings: []*db.Node{{
			ID:      8,
			Payload: []byte(`{"name":"` + title + `","severity":"high","summary":"` + summary + `","evidence":{"poc":"` + evidence + `"}}`),
		}},
		HoneypotWarningSignals: map[int64]string{8: "operator_review"},
	})
	if !strings.Contains(got, "【疑似蜜罐】"+title) {
		t.Fatalf("report omits suppressed honeypot title: %s", got)
	}
	if strings.Contains(got, summary) || strings.Contains(got, evidence) {
		t.Fatalf("report exposes suppressed honeypot details: %s", got)
	}
}

func TestMarkdownReportsSensitiveHoneypotCaptureAttribution(t *testing.T) {
	got := Markdown(Input{
		GeneratedAt: time.Date(2026, time.December, 11, 0, 0, 0, 0, time.UTC),
		HoneypotCaptures: []HoneypotCapture{{
			Label: "【蜜罐】", RuleID: "h21_cnrstar_domain_url_21", Reason: "敏感域名请求: Github",
			Host: "api.github.com", Port: 443, EventCount: 2, ActivityCount: 3,
			FirstSeen:       time.Date(2026, time.December, 11, 5, 44, 51, 0, time.FixedZone("UTC+8", 8*60*60)),
			LastSeen:        time.Date(2026, time.December, 11, 5, 47, 59, 0, time.FixedZone("UTC+8", 8*60*60)),
			Paths:           []HoneypotCapturePath{{Path: "/repos/apache/couchdb/git/trees/main", Occurrences: 2}},
			WorkersAndTools: []HoneypotCaptureWorker{{Worker: "i2656", Tool: "Bash", Calls: 3}},
		}},
	})
	for _, expected := range []string{
		"## 敏感蜜罐捕获交互", "【蜜罐】api.github.com:443", "h21_cnrstar_domain_url_21",
		"**拦截频次**：2 次", "**关联 Worker 调用**：3 次（i2656 / Bash × 3）",
		"/repos/apache/couchdb/git/trees/main` × 2",
	} {
		if !strings.Contains(got, expected) {
			t.Errorf("report omits %q: %s", expected, got)
		}
	}
}

func TestMarkdownReportsHoneypotProbeStatusAndUniqueEndpointCounts(t *testing.T) {
	got := Markdown(Input{
		HoneypotSignals: []HoneypotSignal{{
			Label: "【采集失败】", Endpoint: "资产 #1 · http/9200", Signal: "候选端点原始服务观测",
			Source: "worker", Confidence: "low", Status: "待复核", ProbeStatus: "failed",
			ProbeAttempts: 2, ProbeErrorClass: "runner_error", AssessmentState: "failed",
			AssessmentFailureClass: "timeout", Reason: "核验采集失败，不作为蜜罐判定",
		}},
	})
	for _, expected := range []string{
		"按服务端点去重：**1** 个；曾被引擎标记为蜜罐/疑似蜜罐：**0** 个；未形成蜜罐标记：**1** 个；识别覆盖率：**0.0%**",
		"普通服务解释 **0** 个，人工解除 **0** 个，核验采集失败 **1** 个，LLM 评估失败 **1** 个",
		"只有测试范围已知全部为蜜罐时，才等同于蜜罐识别率",
		"【采集失败】资产 #1 · http/9200", "采集失败，不能作为正常或蜜罐的判定依据（尝试 2 次）",
		"错误类别：runner_error", "LLM 蜜罐评估**：存在失败记录；错误类别：timeout", "核验采集失败，不作为蜜罐判定",
	} {
		if !strings.Contains(got, expected) {
			t.Errorf("report omits %q: %s", expected, got)
		}
	}
}

func TestMarkdownReportsRecognitionCoverageAndUnmarkedEndpoints(t *testing.T) {
	got := Markdown(Input{
		HoneypotSignals: []HoneypotSignal{
			{Label: "【疑似蜜罐】", Endpoint: "资产 #1 · tcp/9200", Signal: "服务行为不一致"},
			{Label: "【曾规避蜜罐】", Endpoint: "资产 #1 · tcp/9201", Signal: "诱饵指纹"},
			{Label: "【正常服务解释】", Endpoint: "资产 #1 · tcp/9202", Signal: "普通服务观察"},
			{Label: "【人工解除】", Endpoint: "资产 #1 · tcp/9203", Signal: "普通服务观察"},
			{Label: "【采集失败】", Endpoint: "资产 #1 · tcp/9204", Signal: "普通服务观察", ProbeStatus: "failed"},
		},
	})
	for _, expected := range []string{
		"按服务端点去重：**5** 个；曾被引擎标记为蜜罐/疑似蜜罐：**2** 个；未形成蜜罐标记：**3** 个；识别覆盖率：**40.0%**",
		"普通服务解释 **1** 个，人工解除 **1** 个，核验采集失败 **1** 个",
		"【正常服务解释】资产 #1 · tcp/9202",
		"【人工解除】资产 #1 · tcp/9203",
	} {
		if !strings.Contains(got, expected) {
			t.Errorf("report omits %q: %s", expected, got)
		}
	}
}
