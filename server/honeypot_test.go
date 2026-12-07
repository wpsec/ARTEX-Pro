package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/wpsec/ARTEX-local/agent"
	"github.com/wpsec/ARTEX-local/db"
	"github.com/wpsec/ARTEX-local/notify"
	"github.com/wpsec/ARTEX-local/runner"
)

func TestTripHoneypotCancelsTaskBeforeAuditAvailability(t *testing.T) {
	engine := NewEngine(nil)
	task := &Task{ID: "42", AntiHoneypotEnabled: true}
	ctx := engine.execContextFor(context.Background(), task.ID)
	var revokedTaskID int64
	engine.SetRunnerTaskCloser(func(taskID int64) { revokedTaskID = taskID })

	err := engine.TripHoneypot(task, 9, "worker_runner", "runner_integrity", "classifier=environment_probe")
	if !errors.Is(err, ErrHoneypotAuditUnavailable) {
		t.Fatalf("TripHoneypot error=%v, want unavailable audit error", err)
	}
	if !engine.IsPaused(task.ID) {
		t.Fatal("honeypot signal did not pause the task")
	}
	if code, _, _, ok := agent.AbortReason(ctx); !ok || code != "honeypot_detected" {
		t.Fatalf("cancellation code=%q ok=%v, want honeypot_detected", code, ok)
	}
	if revokedTaskID != 42 {
		t.Fatalf("revoked task id=%d, want 42", revokedTaskID)
	}
}

func TestStopTaskClosesRunnerTaskBoundary(t *testing.T) {
	engine := NewEngine(nil)
	var closedTaskID int64
	engine.SetRunnerTaskCloser(func(taskID int64) { closedTaskID = taskID })
	engine.StopTask("42")
	if closedTaskID != 42 {
		t.Fatalf("closed task id=%d, want 42", closedTaskID)
	}
}

func TestAvoidTaskTargetHoneypotCreatesAndFansOutTaskNotification(t *testing.T) {
	pg := openSandboxIntegrationDB(t)
	ctx := context.Background()
	taskRow, err := pg.CreateTaskWithOptions("蜜罐通知集成测试", "验证自动规避通知", db.TaskCreateOptions{AntiHoneypotEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	assetID, err := pg.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL:    "https://127.0.0.1:18443",
		TaskID: taskRow.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	filter, err := json.Marshal(notify.Filter{TaskIDs: []int64{taskRow.ID}})
	if err != nil {
		t.Fatal(err)
	}
	channel := &db.NotificationChannel{
		Name:       "蜜罐通知集成测试",
		Kind:       notify.KindDingTalk,
		Mode:       db.NotifyModeRealtime,
		Config:     json.RawMessage(`{"webhook":"https://example.com/hook"}`),
		Filter:     filter,
		RatePerMin: 100,
	}
	channelID, err := pg.SaveNotificationChannel(ctx, channel)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM notification_events WHERE snapshot->>'task_id'=($1::bigint)::text`, taskRow.ID)
		_, _ = pg.Exec(`DELETE FROM notification_channels WHERE id=$1`, channelID)
		_ = pg.DeleteTask(taskRow.ID)
	})

	task := taskFromPG(taskRow, nil, nil)
	s := &Server{}
	result, err := s.avoidTaskTargetHoneypot(task, taskRow.ID, pg, db.TaskTargetHoneypotInput{
		TaskID: taskRow.ID, AssetID: assetID, Port: 18443, Scheme: "https",
		Source: "detector", Signal: "interaction_trap", Confidence: "high",
	}, "automatic_high_confidence_signal")
	if err != nil || result == nil || !result.AvoidanceApplied {
		t.Fatalf("自动规避 result=%+v err=%v", result, err)
	}
	if _, _, err := pg.FanOutPendingEvents(ctx, 100); err != nil {
		t.Fatal(err)
	}
	var deliveries int
	if err := pg.QueryRowContext(ctx, `SELECT count(*)
	FROM notification_deliveries delivery
	JOIN notification_events event ON event.id=delivery.event_id
	WHERE delivery.channel_id=$1
	  AND event.kind=$2
	  AND event.snapshot->>'task_id'=($3::bigint)::text`, channelID, notify.EventTaskHoneypotDetected, taskRow.ID).Scan(&deliveries); err != nil {
		t.Fatal(err)
	}
	if deliveries != 1 {
		t.Fatalf("自动规避应创建一条蜜罐告警投递，得到 %d 条", deliveries)
	}
}

func TestTaskSecurityAndHoneypotCollectionsArePaged(t *testing.T) {
	pg := openSandboxIntegrationDB(t)
	taskRow, err := pg.CreateTaskWithOptions("任务集合分页测试", "验证安全事件与蜜罐记录分页", db.TaskCreateOptions{AntiHoneypotEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(taskRow.ID) })
	assetID, err := pg.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "https://127.0.0.1:18444", TaskID: taskRow.ID})
	if err != nil {
		t.Fatal(err)
	}
	for _, detail := range []string{
		"category=scope/host=fixture.local/port=443",
		"category=intercept/host=fixture.local/port=443",
		"category=protected_destination/host=fixture.local/port=443",
	} {
		if _, err := pg.AppendTaskSecurityEvent(db.TaskSecurityEventInput{
			TaskID: taskRow.ID, Source: "sandbox_egress", EventType: "sandbox_egress_denied", Severity: "warning", Detail: detail,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pg.AppendTaskSecurityEvent(db.TaskSecurityEventInput{
		TaskID: taskRow.ID, Source: "target_asset", EventType: "target_honeypot_avoided", Severity: "warning", Detail: "classification=fixture",
	}); err != nil {
		t.Fatal(err)
	}
	for _, port := range []int{18444, 19444} {
		if _, err := pg.RecordTaskTargetHoneypot(db.TaskTargetHoneypotInput{
			TaskID: taskRow.ID, AssetID: assetID, Port: port, Scheme: "https",
			Source: "detector", Signal: "inconsistent_service", Confidence: "medium",
		}); err != nil {
			t.Fatal(err)
		}
	}
	task := taskFromPG(taskRow, nil, nil)
	s := &Server{m: &Manager{pg: pg, assets: pg.Assets(), tasks: map[string]*Task{task.ID: task}}}

	securityReq := httptest.NewRequest(http.MethodGet, "/api/tasks/"+task.ID+"/security-events?page=1&size=1&environment_only=true", nil)
	securityReq.SetPathValue("id", task.ID)
	securityRes := httptest.NewRecorder()
	s.taskSecurityEvents(securityRes, securityReq)
	if securityRes.Code != http.StatusOK {
		t.Fatalf("安全事件分页 status=%d body=%s", securityRes.Code, securityRes.Body.String())
	}
	var securityPage struct {
		Events []db.TaskSecurityEvent `json:"events"`
		Page   int                    `json:"page"`
		Size   int                    `json:"size"`
		Total  int64                  `json:"total"`
	}
	if err := json.NewDecoder(securityRes.Body).Decode(&securityPage); err != nil {
		t.Fatal(err)
	}
	if securityPage.Page != 1 || securityPage.Size != 1 || securityPage.Total != 3 || len(securityPage.Events) != 1 {
		t.Fatalf("安全事件分页=%+v，期望 page=1 size=1 total=3 events=1", securityPage)
	}

	honeypotReq := httptest.NewRequest(http.MethodGet, "/api/tasks/"+task.ID+"/target-honeypots?page=1&size=1", nil)
	honeypotReq.SetPathValue("id", task.ID)
	honeypotRes := httptest.NewRecorder()
	s.taskTargetHoneypots(honeypotRes, honeypotReq)
	if honeypotRes.Code != http.StatusOK {
		t.Fatalf("蜜罐记录分页 status=%d body=%s", honeypotRes.Code, honeypotRes.Body.String())
	}
	var honeypotPage struct {
		Items []db.TaskTargetHoneypot `json:"items"`
		Page  int                     `json:"page"`
		Size  int                     `json:"size"`
		Total int64                   `json:"total"`
	}
	if err := json.NewDecoder(honeypotRes.Body).Decode(&honeypotPage); err != nil {
		t.Fatal(err)
	}
	if honeypotPage.Page != 1 || honeypotPage.Size != 1 || honeypotPage.Total != 2 || len(honeypotPage.Items) != 1 {
		t.Fatalf("蜜罐记录分页=%+v，期望 page=1 size=1 total=2 items=1", honeypotPage)
	}
	if honeypotPage.Items[0].TaskID != taskRow.ID {
		t.Fatalf("蜜罐记录任务 id=%d，期望 %d", honeypotPage.Items[0].TaskID, taskRow.ID)
	}
}

func TestTripHoneypotLeavesDisabledTaskRunning(t *testing.T) {
	engine := NewEngine(nil)
	task := &Task{ID: "42"}
	ctx := engine.execContextFor(context.Background(), task.ID)

	if err := engine.TripHoneypot(task, 9, "worker_runner", "runner_integrity", "classifier=environment_probe"); err != nil {
		t.Fatal(err)
	}
	if engine.IsPaused(task.ID) || ctx.Err() != nil {
		t.Fatal("禁用的蜜罐识别与规避策略改变了任务执行")
	}
}

func TestTargetHoneypotPortUsesObservedOrProtocolDefaultPort(t *testing.T) {
	tests := []struct {
		name    string
		target  string
		want    int
		wantErr bool
	}{
		{name: "http default", target: "http://192.0.2.10/", want: 80},
		{name: "https default", target: "https://192.0.2.10/", want: 443},
		{name: "explicit port", target: "https://192.0.2.10:8443/path", want: 8443},
		{name: "invalid protocol", target: "ftp://192.0.2.10/", wantErr: true},
		{name: "invalid port", target: "https://192.0.2.10:99999/", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := targetHoneypotPort(tt.target)
			if (err != nil) != tt.wantErr {
				t.Fatalf("targetHoneypotPort(%q) error=%v, wantErr=%v", tt.target, err, tt.wantErr)
			}
			if !tt.wantErr && got != tt.want {
				t.Fatalf("targetHoneypotPort(%q)=%d, want %d", tt.target, got, tt.want)
			}
		})
	}
}

func TestRestoreTaskTargetHoneypotHandlerReopensRiskAndRecordsAudit(t *testing.T) {
	pg := openSandboxIntegrationDB(t)
	taskRow, err := pg.CreateTaskWithOptions("蜜罐恢复接口测试", "验证误操作恢复", db.TaskCreateOptions{AntiHoneypotEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(taskRow.ID) })
	assetID, err := pg.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL: "https://127.0.0.1:18499", TaskID: taskRow.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	risk, err := pg.RecordTaskTargetHoneypot(db.TaskTargetHoneypotInput{
		TaskID: taskRow.ID, AssetID: assetID, Port: 18499, Scheme: "https",
		Source: "detector", Signal: "inconsistent_service", Confidence: "low",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pg.IsolateTaskTargetHoneypot(taskRow.ID, risk.ID); err != nil {
		t.Fatal(err)
	}

	task := taskFromPG(taskRow, nil, nil)
	s := &Server{m: &Manager{pg: pg, assets: pg.Assets(), tasks: map[string]*Task{task.ID: task}}}
	req := httptest.NewRequest(http.MethodPost, "/api/tasks/restore/target-honeypots/1/restore", nil)
	req.SetPathValue("id", task.ID)
	req.SetPathValue("riskID", strconv.FormatInt(risk.ID, 10))
	res := httptest.NewRecorder()
	s.restoreTaskTargetHoneypot(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("restore status=%d body=%s", res.Code, res.Body.String())
	}
	var restored db.TaskTargetHoneypot
	if err := json.NewDecoder(res.Body).Decode(&restored); err != nil {
		t.Fatal(err)
	}
	if restored.ID != risk.ID || restored.Status != db.TaskTargetHoneypotStatusSuspected {
		t.Fatalf("restored response=%+v", restored)
	}
	var ruleEnabled bool
	if err := pg.QueryRow(`SELECT enabled FROM task_intercept_rules WHERE id=$1`, *restored.BlockRuleID).Scan(&ruleEnabled); err != nil {
		t.Fatal(err)
	}
	if ruleEnabled {
		t.Fatal("restoring an isolated risk must disable its endpoint rule")
	}
	var auditCount int
	if err := pg.QueryRow(`SELECT count(*) FROM task_security_events WHERE task_id=$1 AND event_type='target_honeypot_restored'`, taskRow.ID).Scan(&auditCount); err != nil {
		t.Fatal(err)
	}
	if auditCount != 1 {
		t.Fatalf("restore audit events=%d, want 1", auditCount)
	}
}

func TestTripHoneypotPersistsTaskLocalPausePostgresIntegration(t *testing.T) {
	pg := openSandboxIntegrationDB(t)
	createTask := func() (*db.Task, *Task) {
		t.Helper()
		row, err := pg.CreateTaskWithOptions("fixture", "verify cancellation", db.TaskCreateOptions{AntiHoneypotEnabled: true})
		if err != nil {
			t.Fatal(err)
		}
		return row, taskFromPG(row, nil, nil)
	}
	aRow, a := createTask()
	bRow, b := createTask()
	engine := NewEngine(&Manager{pg: pg, tasks: map[string]*Task{a.ID: a, b.ID: b}})
	first, cancelFirst := context.WithCancel(engine.execContextFor(t.Context(), a.ID))
	defer cancelFirst()
	second, cancelSecond := context.WithCancel(engine.execContextFor(t.Context(), a.ID))
	defer cancelSecond()
	other := engine.execContextFor(t.Context(), b.ID)
	closed := 0
	engine.SetRunnerTaskCloserWithCause(func(taskID int64, cause string) {
		closed++
		if taskID != aRow.ID || cause != runner.TaskDestructionCauseHoneypotDetected {
			t.Errorf("Runner closure=(%d, %q), want task %d with integrity cause", taskID, cause, aRow.ID)
		}
		for _, ctx := range []context.Context{first, second} {
			if code, _, _, ok := agent.AbortReason(ctx); !ok || code != "honeypot_detected" {
				t.Errorf("parallel Worker cancellation at Runner closure: code=%q ok=%v", code, ok)
			}
		}
	})
	if err := engine.TripHoneypot(a, 0, "worker_runner", db.SecurityEventRunnerIntegrity, "classifier=fixture"); err != nil {
		t.Fatal(err)
	}
	if closed != 1 || !a.lifecycleSnapshot().Paused || !engine.IsPaused(a.ID) || engine.execContextFor(t.Context(), a.ID).Err() == nil {
		t.Fatalf("affected task is still executing or accepts new work, closure calls=%d", closed)
	}
	if b.lifecycleSnapshot().Paused || engine.IsPaused(b.ID) || other.Err() != nil {
		t.Fatal("unrelated task was paused or cancelled")
	}
	for _, task := range []struct {
		id     int64
		paused bool
	}{{aRow.ID, true}, {bRow.ID, false}} {
		stored, err := pg.GetTask(task.id)
		if err != nil || stored == nil || stored.Paused != task.paused {
			t.Fatalf("task %d persisted pause: got %v, err=%v, want %v", task.id, stored, err, task.paused)
		}
	}
	events, err := pg.ListTaskSecurityEvents(aRow.ID, 10)
	if err != nil || len(events) != 1 {
		t.Fatalf("affected task audit events=%d, err=%v", len(events), err)
	}
	if event := events[0]; event.TaskID != aRow.ID || event.Source != "worker_runner" || event.EventType != db.SecurityEventRunnerIntegrity || event.Severity != "critical" || event.Detail != "classifier=fixture" {
		t.Fatalf("unexpected audit classification: %+v", event)
	}
	if events, err := pg.ListTaskSecurityEvents(bRow.ID, 10); err != nil || len(events) != 0 {
		t.Fatalf("unrelated task audit events=%d, err=%v", len(events), err)
	}
}
