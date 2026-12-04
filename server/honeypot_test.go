package server

import (
	"context"
	"errors"
	"testing"

	"github.com/wpsec/ARTEX-local/agent"
	"github.com/wpsec/ARTEX-local/db"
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
