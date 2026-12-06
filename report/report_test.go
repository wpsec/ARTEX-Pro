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
			Payload: []byte(`{"name":"匿名 Redis 访问","severity":"high","summary":"需人工复核"}`),
		}},
		SuspectedFindingNodeIDs: map[int64]struct{}{7: {}},
	})
	if !strings.Contains(got, "【疑似蜜罐】匿名 Redis 访问") {
		t.Fatalf("report title omitted suspected honeypot warning: %s", got)
	}
}
