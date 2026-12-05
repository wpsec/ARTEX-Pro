package server

import (
	"context"
	"errors"
	"testing"

	"github.com/wpsec/ARTEX-local/agent"
	"github.com/wpsec/ARTEX-local/runner"
)

type taskRunnerLifecycleFake struct {
	agent.DirectWorkerCommandRunner
	closedTaskID int64
	cause        string
	err          error
}

func (f *taskRunnerLifecycleFake) CloseTaskWithCause(_ context.Context, taskID int64, cause string) error {
	f.closedTaskID = taskID
	f.cause = cause
	return f.err
}

func TestCloseTaskRunnerPreservesUserStopCause(t *testing.T) {
	fake := &taskRunnerLifecycleFake{}
	s := &Server{workerCommandRunner: fake}
	if err := s.closeTaskRunner(context.Background(), 29, runner.TaskDestructionCauseStoppedByUser); err != nil {
		t.Fatal(err)
	}
	if fake.closedTaskID != 29 || fake.cause != runner.TaskDestructionCauseStoppedByUser {
		t.Fatalf("close call=(%d,%q), want (29,%q)", fake.closedTaskID, fake.cause, runner.TaskDestructionCauseStoppedByUser)
	}
}

func TestCloseTaskRunnerPreservesScheduledPauseCause(t *testing.T) {
	fake := &taskRunnerLifecycleFake{}
	s := &Server{workerCommandRunner: fake}
	if err := s.closeTaskRunner(context.Background(), 29, runner.TaskDestructionCauseScheduledPause); err != nil {
		t.Fatal(err)
	}
	if fake.closedTaskID != 29 || fake.cause != runner.TaskDestructionCauseScheduledPause {
		t.Fatalf("close call=(%d,%q), want (29,%q)", fake.closedTaskID, fake.cause, runner.TaskDestructionCauseScheduledPause)
	}
}

func TestCloseTaskRunnerReturnsCleanupFailure(t *testing.T) {
	want := errors.New("runner unavailable")
	s := &Server{workerCommandRunner: &taskRunnerLifecycleFake{err: want}}
	if err := s.closeTaskRunner(context.Background(), 29, runner.TaskDestructionCauseStoppedByUser); !errors.Is(err, want) {
		t.Fatalf("close error=%v, want %v", err, want)
	}
}

func TestStopTaskControlPausesAndReleasesRunner(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	task, err := m.CreateTask("stop fixture", "release isolated runner", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()

	fake := &taskRunnerLifecycleFake{}
	s := newAdmissionTestServer(m, nil)
	s.workerCommandRunner = fake
	result, err := s.applyTaskControl(task, "stop")
	if err != nil {
		t.Fatal(err)
	}
	if !result.Paused || !result.RunnerReleased || result.Status != "paused" {
		t.Fatalf("stop result=%+v", result)
	}
	if fake.closedTaskID != mustTaskID(t, task.ID) || fake.cause != runner.TaskDestructionCauseStoppedByUser {
		t.Fatalf("close call=(%d,%q)", fake.closedTaskID, fake.cause)
	}
	stored, err := m.pg.GetTask(mustTaskID(t, task.ID))
	if err != nil {
		t.Fatal(err)
	}
	if stored == nil || !stored.Paused || task.Queued {
		t.Fatalf("stored task=%+v", stored)
	}
}
