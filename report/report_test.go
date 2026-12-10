package report

import (
	"strings"
	"testing"
	"time"

	"github.com/wpsec/ARTEX-local/db"
)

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
