package server

import (
	"context"
	"errors"
	"testing"

	"github.com/wpsec/ARTEX-local/agent"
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
		t.Fatal("disabled anti-honeypot policy altered task execution")
	}
}
