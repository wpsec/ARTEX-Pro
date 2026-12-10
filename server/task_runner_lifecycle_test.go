package server

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/wpsec/ARTEX-local/agent"
	"github.com/wpsec/ARTEX-local/db"
	"github.com/wpsec/ARTEX-local/runner"
)

func TestTaskRunnerActiveUsesLatestSupervisorSnapshot(t *testing.T) {
	t.Parallel()
	s := &Server{}
	now := time.Now()
	if s.taskRunnerActive(29, now) {
		t.Fatal("Supervisor 未返回快照时无法确认 Runner 存在")
	}
	s.observeTaskRunners(runner.SandboxMetrics{Tasks: []runner.SandboxTaskMetric{
		{TaskID: 29},
		{TaskID: 30, DestroyedAt: &now},
	}}, now)
	if !s.taskRunnerActive(29, now) || s.taskRunnerActive(30, now) || s.taskRunnerActive(31, now) {
		t.Fatal("只有 Supervisor 仍在管理的任务 Runner 可以释放")
	}
	if s.taskRunnerActive(29, now.Add(3*sandboxMetricsPollInterval)) {
		t.Fatal("过期快照无法确认 Runner 仍然存在")
	}
	s.observeTaskRunners(runner.SandboxMetrics{}, now.Add(time.Second))
	if s.taskRunnerActive(29, now.Add(time.Second)) {
		t.Fatal("Supervisor 返回空快照后应移除旧 Runner 状态")
	}
}

type taskRunnerLifecycleFake struct {
	agent.DirectWorkerCommandRunner
	closedTaskID int64
	cause        string
	err          error
	onClose      func()
}

func (f *taskRunnerLifecycleFake) CloseTaskWithCause(_ context.Context, taskID int64, cause string) error {
	f.closedTaskID = taskID
	f.cause = cause
	if f.onClose != nil {
		f.onClose()
	}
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

func TestStopTaskControlCancelsScopedRunAndReleasesRunner(t *testing.T) {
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
	task.AntiHoneypotEnabled = true
	taskID := mustTaskID(t, task.ID)
	intent, err := task.Store.AddIntent(map[string]any{"summary": "待停止的合成意图"}, 1, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := m.ApplyTaskPause(task.ID); err != nil {
		t.Fatal(err)
	}
	nodeID, err := task.Store.AddNode(db.KindFinding, map[string]any{"summary": "合成发现"}, 1, "confirmed", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	findingID, err := m.pg.AddFinding(taskID, nodeID, "fixture", "合成报告", db.SeverityLow, "fixture", "fixture", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	conversation, err := m.pg.CreateConversation("reporter", "合成报告会话", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.pg.DeleteConversation(conversation.ID) }()
	if _, err := m.pg.AppendConvActivity(conversation.ID, db.Activity{
		Kind: "user", Detail: fmt.Sprintf("finding recorded: %d\n{}", nodeID),
	}); err != nil {
		t.Fatal(err)
	}
	if queued, err := m.pg.EnqueueTaskIncompleteFindingReportRecoveries(t.Context(), taskID); err != nil || queued != 1 {
		t.Fatalf("初始化报告队列失败：%d %v", queued, err)
	}

	fake := &taskRunnerLifecycleFake{}
	s := newAdmissionTestServer(m, nil)
	s.workerCommandRunner = fake
	runCtx, finish, ok := s.startTaskBoundRun(t.Context(), taskID)
	if !ok {
		t.Fatal("未能登记合成报告运行")
	}
	go func() {
		<-runCtx.Done()
		finish()
	}()
	fake.onClose = func() {
		if s.engine.inflightCount(task.ID) != 0 {
			t.Error("释放沙箱前应先等待任务报告停止")
		}
	}
	fake.err = errors.New("temporary Runner cleanup failure")
	if result, err := s.applyTaskControl(task, "stop"); err == nil || result.Status != "stopping" {
		t.Fatalf("清理失败时应保持停止中：result=%+v err=%v", result, err)
	}
	if !errors.Is(context.Cause(runCtx), agent.AbortTaskStoppedByUser) || s.engine.inflightCount(task.ID) != 0 {
		t.Fatal("Runner 清理失败后报告仍应取消并完成收尾")
	}
	if _, err := s.applyTaskControl(task, "resume"); err == nil {
		t.Fatal("停止中任务不能恢复运行")
	}
	if has, err := m.pg.HasFindingReportRecoveries(t.Context(), taskID); err != nil || has {
		t.Fatalf("有未取消的报告队列任务：has=%t err=%v", has, err)
	}
	if finding, err := m.pg.GetFinding(findingID); err != nil || finding == nil {
		t.Fatalf("停止不应丢失已保存的发现：finding=%+v err=%v", finding, err)
	}
	fake.err = nil
	result, err := s.applyTaskControl(task, "stop")
	if err != nil {
		t.Fatal(err)
	}
	if result.Paused || !result.RunnerReleased || result.Status != "stopped" {
		t.Fatalf("stop result=%+v", result)
	}
	if fake.closedTaskID != mustTaskID(t, task.ID) || fake.cause != runner.TaskDestructionCauseStoppedByUser {
		t.Fatalf("close call=(%d,%q)", fake.closedTaskID, fake.cause)
	}
	stored, err := m.pg.GetTask(mustTaskID(t, task.ID))
	if err != nil {
		t.Fatal(err)
	}
	if stored == nil || stored.Paused || stored.Queued || stored.Status != "stopped" || stored.CompletedAt == nil {
		t.Fatalf("stored task=%+v", stored)
	}
	node, err := task.Store.GetNode(intent)
	if err != nil || node == nil || node.State != "stopped" {
		t.Fatalf("未执行的意图未停止：node=%+v err=%v", node, err)
	}
	if _, err := m.pg.QueueTaskArchive(taskID); err != nil {
		t.Fatalf("已停止的任务无法进入归档队列：%v", err)
	}
	plain, err := m.CreateTask("无沙箱任务停止验证", "合成任务", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(plain.ID, DeleteTaskOptions{}) }()
	fake.err = errors.New("Sandbox Supervisor unavailable")
	result, err = s.applyTaskControl(plain, "stop")
	if err != nil || result.Status != "stopped" || result.RunnerReleased || fake.closedTaskID != taskID {
		t.Fatalf("未使用沙箱的任务应直接停止：result=%+v err=%v", result, err)
	}
}
