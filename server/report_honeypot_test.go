package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/wpsec/ARTEX-local/db"
)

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
