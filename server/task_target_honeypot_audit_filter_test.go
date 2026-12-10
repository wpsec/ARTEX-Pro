package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/wpsec/ARTEX-local/db"
)

func TestTaskHoneypotAuditFilterPaginatesMatchingRecords(t *testing.T) {
	pg := openSandboxIntegrationDB(t)
	taskRow, err := pg.CreateTaskWithOptions("归档端点筛选", "验证归档记录分页", db.TaskCreateOptions{AntiHoneypotEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := pg.DeleteTask(taskRow.ID); err != nil {
			t.Errorf("清理测试任务：%v", err)
		}
	})
	assets := pg.Assets()
	assetID, err := assets.UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "https://127.0.0.1:18444", TaskID: taskRow.ID})
	if err != nil {
		t.Fatal(err)
	}
	for index, signal := range []string{"inconsistent_service", "service_observation", "inconsistent_service"} {
		if _, err := pg.RecordTaskTargetHoneypot(db.TaskTargetHoneypotInput{
			TaskID: taskRow.ID, AssetID: assetID, Port: 18444 + index, Scheme: "https",
			Source: "detector", Signal: signal, Confidence: "medium",
		}); err != nil {
			t.Fatal(err)
		}
	}
	task := taskFromPG(taskRow, nil, nil)
	s := &Server{m: &Manager{pg: pg, assets: assets, tasks: map[string]*Task{task.ID: task}}}

	type result struct {
		Items    []db.TaskTargetHoneypot      `json:"items"`
		Total    int64                        `json:"total"`
		AllTotal int64                        `json:"total_all"`
		Summary  db.TaskTargetHoneypotSummary `json:"endpoint_summary"`
	}
	read := func(filter string, page int) result {
		t.Helper()
		path := fmt.Sprintf("/api/tasks/%s/target-honeypots?include_summary=1&size=1&page=%d&filter=%s", task.ID, page, filter)
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.SetPathValue("id", task.ID)
		res := httptest.NewRecorder()
		s.taskTargetHoneypots(res, req)
		if res.Code != http.StatusOK {
			t.Fatalf("归档筛选 %s：HTTP %d，%s", filter, res.Code, res.Body.String())
		}
		var response result
		if err := json.NewDecoder(res.Body).Decode(&response); err != nil {
			t.Fatal(err)
		}
		return response
	}
	first, second := read("suspicious", 0), read("suspicious", 1)
	for _, response := range []result{first, second} {
		if response.Total != 2 || response.AllTotal != 3 || len(response.Items) != 1 ||
			response.Items[0].Signal != "inconsistent_service" || response.Summary.Observed != 3 || response.Summary.Suspicious != 2 {
			t.Fatalf("归档疑点分页或全量汇总不符：%+v", response)
		}
	}
	if first.Items[0].ID == second.Items[0].ID {
		t.Fatal("筛选后的两页返回了同一条记录")
	}
	candidates := read("candidates", 0)
	if candidates.Total != 1 || len(candidates.Items) != 1 || candidates.Items[0].Signal != "service_observation" {
		t.Fatalf("归档普通候选筛选不符：%+v", candidates)
	}
	empty := read("unmapped_records", 0)
	if empty.Total != 0 || empty.AllTotal != 3 || len(empty.Items) != 0 {
		t.Fatalf("空筛选误返回记录或丢失全量计数：%+v", empty)
	}
}
