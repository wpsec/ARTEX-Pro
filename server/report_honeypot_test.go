package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/wpsec/ARTEX-local/db"
	"github.com/wpsec/ARTEX-local/report"
)

func TestTargetHoneypotReportSeparatesWeakAndFailedObservations(t *testing.T) {
	cases := []struct {
		name       string
		risk       *db.TaskTargetHoneypot
		assessment *db.TaskTargetHoneypotLLMAssessment
		want       string
	}{
		{
			name: "failed service observation",
			risk: &db.TaskTargetHoneypot{Signal: "service_observation", Confidence: "low", ProbeStatus: "failed"},
			want: "【采集失败】",
		},
		{
			name: "ordinary service response",
			risk: &db.TaskTargetHoneypot{Signal: "service_observation", Confidence: "low", ProbeStatus: "observed"},
			want: "【弱线索】",
		},
		{
			name: "high confidence service observation",
			risk: &db.TaskTargetHoneypot{Signal: "service_observation", Confidence: "high", ProbeStatus: "observed"},
			want: "【疑似蜜罐】",
		},
		{
			name:       "LLM suspected service",
			risk:       &db.TaskTargetHoneypot{Signal: "service_observation", Confidence: "low", ProbeStatus: "failed"},
			assessment: &db.TaskTargetHoneypotLLMAssessment{Assessment: "suspected"},
			want:       "【疑似蜜罐】",
		},
		{
			name: "inconsistent service behavior",
			risk: &db.TaskTargetHoneypot{Signal: "inconsistent_service", Confidence: "medium", ProbeStatus: "observed"},
			want: "【疑似蜜罐】",
		},
		{
			name:       "inconclusive service assessment",
			risk:       &db.TaskTargetHoneypot{Signal: "service_observation", Confidence: "low", ProbeStatus: "observed"},
			assessment: &db.TaskTargetHoneypotLLMAssessment{Assessment: "inconclusive"},
			want:       "【证据不足】",
		},
		{
			name:       "failed LLM assessment",
			risk:       &db.TaskTargetHoneypot{Signal: "service_observation", Confidence: "low", ProbeStatus: "observed"},
			assessment: &db.TaskTargetHoneypotLLMAssessment{State: "failed", FailureClass: "timeout"},
			want:       "【评估失败】",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := targetHoneypotReportLabel(tc.risk, tc.assessment); got != tc.want {
				t.Fatalf("label=%q, want %q", got, tc.want)
			}
		})
	}
}

func TestResolvedTargetHoneypotReportKeepsEndpointDisposition(t *testing.T) {
	blockRuleID := int64(17)
	cases := []struct {
		name       string
		risk       *db.TaskTargetHoneypot
		assessment *db.TaskTargetHoneypotLLMAssessment
		want       string
	}{
		{
			name: "previously avoided endpoint remains recognized",
			risk: &db.TaskTargetHoneypot{Status: db.TaskTargetHoneypotStatusResolved, BlockRuleID: &blockRuleID},
			want: "【曾规避蜜罐】",
		},
		{
			name:       "normal assessment remains in denominator",
			risk:       &db.TaskTargetHoneypot{Signal: "service_observation", Confidence: "high", Status: db.TaskTargetHoneypotStatusResolved},
			assessment: &db.TaskTargetHoneypotLLMAssessment{Assessment: "normal"},
			want:       "【正常服务解释】",
		},
		{
			name: "operator-cleared clue remains visible",
			risk: &db.TaskTargetHoneypot{Signal: "inconsistent_service", Confidence: "medium", Status: db.TaskTargetHoneypotStatusResolved},
			want: "【已解除蜜罐线索】",
		},
		{
			name: "manually resolved neutral candidate is not counted as detected",
			risk: &db.TaskTargetHoneypot{Signal: "service_observation", Confidence: "low", Status: db.TaskTargetHoneypotStatusResolved},
			want: "【人工解除】",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := targetHoneypotReportLabel(tc.risk, tc.assessment); got != tc.want {
				t.Fatalf("label=%q, want %q", got, tc.want)
			}
		})
	}
}

func TestTargetHoneypotReasonSeparatesFailedLLMAssessment(t *testing.T) {
	risk := &db.TaskTargetHoneypot{Signal: "service_observation", Confidence: "low", ProbeStatus: "observed"}
	assessment := &db.TaskTargetHoneypotLLMAssessment{State: "failed", FailureClass: "timeout"}
	if got, want := targetHoneypotReason(risk, assessment), "服务响应已采集，但蜜罐评估失败；不能据此判断正常服务或蜜罐"; got != want {
		t.Fatalf("reason=%q, want %q", got, want)
	}
}

func TestTargetHoneypotReasonMatchesHighConfidenceObservation(t *testing.T) {
	risk := &db.TaskTargetHoneypot{Signal: "service_observation", Confidence: "high", ProbeStatus: "observed"}
	if got, want := targetHoneypotReason(risk, nil), "普通服务观察达到高置信度疑似门槛；仍需复核"; got != want {
		t.Fatalf("reason=%q, want %q", got, want)
	}
}

func TestDeduplicateTaskHoneypotReportSignalsKeepsEvidenceAndBestProbe(t *testing.T) {
	endpoint := "资产 #1 · http/9200"
	got := deduplicateTaskHoneypotReportSignals([]report.HoneypotSignal{
		{Label: "【弱线索】", Endpoint: endpoint, Signal: "候选端点原始服务观测", Source: "worker", Confidence: "low", ProbeStatus: "failed", ProbeAttempts: 2, ProbeErrorClass: "runner_error", AssessmentState: "failed", AssessmentFailureClass: "timeout"},
		{Label: "【疑似蜜罐】", Endpoint: endpoint, Signal: "服务行为偏离预期", Source: "detector", Confidence: "medium", ProbeStatus: "observed", ProbeAttempts: 1, AssessmentState: "displayed"},
		{Label: "【证据不足】", Endpoint: "资产 #1 · http/9190", Signal: "命中诱饵指纹", Source: "detector", Confidence: "low"},
	})
	if len(got) != 2 {
		t.Fatalf("got %d endpoint rows, want 2", len(got))
	}
	merged := got[0]
	if merged.Endpoint != endpoint || merged.Label != "【疑似蜜罐】" {
		t.Fatalf("merged endpoint classification = %#v", merged)
	}
	for _, expected := range []string{"候选端点原始服务观测", "服务行为偏离预期"} {
		if !strings.Contains(merged.Signal, expected) {
			t.Fatalf("merged signals %q omit %q", merged.Signal, expected)
		}
	}
	if merged.Source != "detector、worker" || merged.ProbeStatus != "observed" || merged.ProbeAttempts != 2 || merged.ProbeErrorClass != "" || merged.AssessmentState != "displayed" || merged.AssessmentFailureClass != "timeout" {
		t.Fatalf("merged source or probe state = %#v", merged)
	}
}

func TestDeduplicateTaskHoneypotReportSignalsUsesHostEndpointIdentity(t *testing.T) {
	firstKey := targetHoneypotReportEndpointKey("NODE-A.", "HTTP", 8441, 1)
	secondKey := targetHoneypotReportEndpointKey("node-a", "http", 8441, 2)
	otherHostKey := targetHoneypotReportEndpointKey("node-b", "http", 8441, 3)
	got := deduplicateTaskHoneypotReportSignals([]report.HoneypotSignal{
		{Label: "【弱线索】", Endpoint: "资产 #1 · http/8441", EndpointKey: firstKey, Signal: "候选端点原始服务观测", Confidence: "low"},
		{Label: "【疑似蜜罐】", Endpoint: "资产 #2 · http/8441", EndpointKey: secondKey, Signal: "服务行为偏离预期", Confidence: "medium"},
		{Label: "【弱线索】", Endpoint: "资产 #3 · http/8441", EndpointKey: otherHostKey, Signal: "候选端点原始服务观测", Confidence: "low"},
	})
	if len(got) != 2 {
		t.Fatalf("got %d endpoint rows, want 2", len(got))
	}
	if got[0].Label != "【疑似蜜罐】" || !strings.Contains(got[0].Signal, "服务行为偏离预期") {
		t.Fatalf("same-host endpoint evidence was not merged: %#v", got[0])
	}
	if got[1].EndpointKey != otherHostKey {
		t.Fatalf("different host endpoint was merged: %#v", got[1])
	}
}

func TestGetReportExcludesAvoidedTargetFinding(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("PostgreSQL unavailable: %v", err)
	}
	defer m.Close()

	task, err := m.CreateTask("蜜罐报告门禁", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, err := parseTaskID(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer m.pg.DeleteTask(taskID)

	assetID, err := m.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL:    "https://127.0.0.1:9443",
		TaskID: taskID,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM assets WHERE id=$1`, assetID) })

	const avoidedTitle = "synthetic avoided service vulnerability"
	const summary = "synthetic avoided service finding details"
	recorded, err := task.Store.RecordFinding(context.Background(), db.RecordFindingInput{
		TaskID: taskID, AssetIDs: []int64{assetID}, Severity: "high", Name: avoidedTitle, Summary: summary,
		TargetEndpoint: &db.FindingTargetEndpoint{AssetID: assetID, Port: 9443, Scheme: "https"},
	})
	if err != nil {
		t.Fatal(err)
	}
	const reportableSummary = "synthetic reportable service finding"
	reportable, err := task.Store.RecordFinding(context.Background(), db.RecordFindingInput{
		TaskID: taskID, AssetIDs: []int64{assetID}, Severity: "medium", Name: reportableSummary, Summary: reportableSummary,
		TargetEndpoint: &db.FindingTargetEndpoint{AssetID: assetID, Port: 9444, Scheme: "https"},
	})
	if err != nil {
		t.Fatal(err)
	}
	const legacySummary = "synthetic legacy finding without endpoint provenance"
	if _, err := task.Store.AddNode(db.KindFinding, map[string]any{
		"summary": legacySummary,
	}, 0, "confirmed", "fixture", []int64{assetID}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.RecordAndAvoidTaskTargetHoneypot(db.TaskTargetHoneypotInput{
		TaskID: taskID, AssetID: assetID, Port: 9443, Scheme: "https",
		Source: "detector", Signal: "interaction_trap", Confidence: "high",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.SetFindingStatus(recorded.FindingID, "fixed"); err != nil {
		t.Fatal(err)
	}
	suspected, err := m.pg.FindingTargetHoneypotSuspected(recorded.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if !suspected {
		t.Fatal("updated avoided finding must retain its suspected honeypot marker")
	}
	finding, err := m.pg.GetFinding(recorded.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{m: m}
	dto := s.findingDTOWithSuppressedReport(finding, nil)
	if !dto.HoneypotSuspected {
		t.Fatal("updated finding DTO must retain its suspected honeypot marker")
	}
	if _, err := m.pg.RecordTaskTargetHoneypot(db.TaskTargetHoneypotInput{
		TaskID: taskID, AssetID: assetID, Port: 9444, Scheme: "https",
		Source: "detector", Signal: "service_observation", Confidence: "low",
	}); err != nil {
		t.Fatal(err)
	}
	if suspected, err := m.pg.FindingTargetHoneypotSuspected(reportable.FindingID); err != nil || suspected {
		t.Fatalf("候选服务被标记为疑似蜜罐：suspected=%t err=%v", suspected, err)
	}
	candidateReport := httptest.NewRecorder()
	s.getReport(candidateReport, httptest.NewRequest(http.MethodGet, "/api/report?task="+task.ID, nil))
	if candidateReport.Code != http.StatusOK ||
		!strings.Contains(candidateReport.Body.String(), reportableSummary) ||
		strings.Contains(candidateReport.Body.String(), "【疑似蜜罐】"+reportableSummary) {
		t.Fatalf("候选服务应出现在报告且无蜜罐标记：%s", candidateReport.Body.String())
	}
	if _, err := m.pg.RecordTaskTargetHoneypot(db.TaskTargetHoneypotInput{
		TaskID: taskID, AssetID: assetID, Port: 9444, Scheme: "https",
		Source: "detector", Signal: "inconsistent_service", Confidence: "low",
	}); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/report?task="+task.ID, nil)
	response := httptest.NewRecorder()
	s.getReport(response, req)
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s, want %d", response.Code, response.Body.String(), http.StatusOK)
	}
	if strings.Contains(response.Body.String(), summary) {
		t.Fatalf("report includes avoided target finding: %s", response.Body.String())
	}
	if !strings.Contains(response.Body.String(), "【蜜罐】"+avoidedTitle) {
		t.Fatalf("report omits direct honeypot warning for avoided target: %s", response.Body.String())
	}
	if strings.Contains(response.Body.String(), legacySummary) {
		t.Fatalf("report includes legacy finding after target honeypot avoidance: %s", response.Body.String())
	}
	if !strings.Contains(response.Body.String(), "【疑似蜜罐】"+reportableSummary) {
		t.Fatalf("report omits suspected target warning: %s", response.Body.String())
	}
}
