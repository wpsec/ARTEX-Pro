package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/wpsec/ARTEX-local/db"
)

func TestTaskReportFindingsExcludeRelatedTaskContext(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("PostgreSQL unavailable: %v", err)
	}
	t.Cleanup(func() {
		if err := m.Close(); err != nil {
			t.Errorf("close manager: %v", err)
		}
	})

	source, err := m.CreateTask("关联任务", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	sourceID, err := parseTaskID(source.ID)
	if err != nil {
		t.Fatal(err)
	}
	current, err := m.CreateTaskWithOptions("报告任务", "fixture", db.TaskCreateOptions{SourceTaskIDs: []int64{sourceID}})
	if err != nil {
		t.Fatal(err)
	}
	currentID, err := parseTaskID(current.ID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, taskID := range []int64{currentID, sourceID} {
			if err := m.pg.DeleteTask(taskID); err != nil {
				t.Errorf("cleanup task %d: %v", taskID, err)
			}
		}
	})

	const sourceSummary = "source finding must stay investigation context"
	if _, err := source.Store.AddNode(db.KindFinding, map[string]any{"summary": sourceSummary}, 0, "confirmed", "fixture", nil); err != nil {
		t.Fatal(err)
	}
	const currentSummary = "current finding is report evidence"
	if _, err := current.Store.AddNode(db.KindFinding, map[string]any{"summary": currentSummary}, 0, "confirmed", "fixture", nil); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: m}
	reportReq := httptest.NewRequest(http.MethodGet, "/api/tasks/"+current.ID+"/report-findings", nil)
	reportReq.SetPathValue("id", current.ID)
	reportRes := httptest.NewRecorder()
	s.taskReportFindings(reportRes, reportReq)
	if reportRes.Code != http.StatusOK {
		t.Fatalf("report findings status=%d body=%s", reportRes.Code, reportRes.Body.String())
	}
	var reported []FindingDTO
	if err := json.NewDecoder(reportRes.Body).Decode(&reported); err != nil {
		t.Fatal(err)
	}
	if len(reported) != 1 || reported[0].Summary != currentSummary || reported[0].Inherited {
		t.Fatalf("report findings=%+v, want only current task finding", reported)
	}

	contextReq := httptest.NewRequest(http.MethodGet, "/api/exploration/findings?task="+current.ID, nil)
	contextRes := httptest.NewRecorder()
	s.findings(contextRes, contextReq)
	if contextRes.Code != http.StatusOK {
		t.Fatalf("context findings status=%d body=%s", contextRes.Code, contextRes.Body.String())
	}
	var contextFindings []FindingDTO
	if err := json.NewDecoder(contextRes.Body).Decode(&contextFindings); err != nil {
		t.Fatal(err)
	}
	if len(contextFindings) != 2 {
		t.Fatalf("context findings=%+v, want current and related findings", contextFindings)
	}
	for _, finding := range contextFindings {
		switch finding.Summary {
		case currentSummary:
			if finding.Inherited {
				t.Fatalf("current finding marked inherited: %+v", finding)
			}
		case sourceSummary:
			if !finding.Inherited || finding.SourceTaskID != source.ID {
				t.Fatalf("related finding provenance=%+v", finding)
			}
		default:
			t.Fatalf("unexpected finding in context view: %+v", finding)
		}
	}
}
