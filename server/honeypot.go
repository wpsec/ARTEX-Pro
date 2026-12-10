package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strconv"
	"time"

	"github.com/wpsec/ARTEX-local/agent"
	pgdb "github.com/wpsec/ARTEX-local/db"
	"github.com/wpsec/ARTEX-local/runner"
)

var ErrHoneypotAuditUnavailable = errors.New("蜜罐识别与规避事件存储不可用")

const runnerIntegrityStoreTimeout = 5 * time.Second

func (s *Server) handleRunnerIntegritySignal(signal agent.RunnerIntegritySignal) {
	if !validRunnerIntegritySignal(signal) {
		log.Printf("[runner] 忽略无效完整性事件：task=%d", signal.TaskID)
		return
	}
	task, found := s.m.Task(strconv.FormatInt(signal.TaskID, 10))
	if !found || !task.AntiHoneypotEnabled {
		return
	}
	if status := task.lifecycleSnapshot().Status; isTerminalStatus(status) || pgdb.IsTaskStopState(status) || s.engine.IsDeleting(task.ID) {
		return
	}
	// A concurrent admission may own the scheduler lock. Close the execution
	// barrier before waiting for it, including when multiple signals arrive.
	task.integrityInProgress.Add(1)
	defer task.integrityInProgress.Add(-1)
	s.engine.Pause(task.ID, agent.AbortHoneypotDetected)
	closeResult := s.engine.beginIntegrityRunnerClose(signal.TaskID)
	s.cancelTaskChat(task.ID, agent.AbortChatPausedWithTask)
	s.concMu.Lock()
	defer s.concMu.Unlock()
	if current, ok := s.m.Task(task.ID); !ok || current != task {
		return
	}
	if status := task.lifecycleSnapshot().Status; isTerminalStatus(status) || pgdb.IsTaskStopState(status) || s.engine.IsDeleting(task.ID) {
		return
	}
	if err := s.engine.finishIntegrityPause(task, pgdb.TaskSecurityEventInput{
		TaskID: signal.TaskID, IntentID: signal.IntentID, Source: "worker_runner", EventType: signal.EventType,
		Severity: "critical", Detail: signal.Detail,
	}, closeResult); err != nil {
		log.Printf("[runner] 任务 %d 完整性事件处置未完成: %v", signal.TaskID, err)
	}
	if task.lifecycleSnapshot().Paused {
		s.goBackground(s.reconcileConcurrency)
	}
}

func (e *Engine) integrityPausePending(taskID string) bool {
	_, pending := e.pendingIntegrityPause.Load(taskID)
	return pending
}

// TripHoneypot stops execution and initiates release before audit persistence.
func (e *Engine) TripHoneypot(t *Task, intentID int64, source, eventType, detail string) error {
	if t == nil {
		return fmt.Errorf("task is required")
	}
	if !t.AntiHoneypotEnabled {
		return nil
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		return fmt.Errorf("invalid task id %q", t.ID)
	}

	// A single task execution context covers parallel workers, so this interrupts
	// every in-flight Planner/Worker call before any remote or database work.
	e.pendingIntegrityPause.Store(t.ID, true)
	e.Pause(t.ID, agent.AbortHoneypotDetected)
	return e.finishIntegrityPause(t, pgdb.TaskSecurityEventInput{
		TaskID: taskID, IntentID: intentID, Source: source, EventType: eventType,
		Severity: "critical", Detail: detail,
	}, e.beginIntegrityRunnerClose(taskID))
}

func (e *Engine) beginIntegrityRunnerClose(taskID int64) <-chan error {
	// A slow or unavailable database must not delay revocation of existing connections.
	closeResult := make(chan error, 1)
	go func() {
		if e.runnerTaskClose == nil {
			closeResult <- errors.New("Sandbox Supervisor 无法释放任务执行环境")
			return
		}
		closeResult <- e.runnerTaskClose(taskID, runner.TaskDestructionCauseHoneypotDetected)
	}()
	return closeResult
}

func (e *Engine) finishIntegrityPause(t *Task, event pgdb.TaskSecurityEventInput, closeResult <-chan error) error {
	e.pendingIntegrityPause.Store(t.ID, true)
	if e.m == nil || e.m.pg == nil {
		return errors.Join(ErrHoneypotAuditUnavailable, <-closeResult)
	}
	pauseCtx, cancelPause := context.WithTimeout(context.Background(), runnerIntegrityStoreTimeout)
	pauseErr := e.m.applyTaskPause(pauseCtx, t.ID, true)
	cancelPause()
	if pauseErr != nil {
		pauseErr = fmt.Errorf("持久化任务暂停: %w", pauseErr)
	}

	closeErr := <-closeResult
	storeCtx, cancelStore := context.WithTimeout(context.Background(), runnerIntegrityStoreTimeout)
	defer cancelStore()
	releaseStateErr := e.m.pg.SetTaskSandboxRunnerReleasedContext(storeCtx, event.TaskID, closeErr == nil)
	if closeErr != nil {
		closeErr = fmt.Errorf("释放任务执行环境未确认: %w", closeErr)
	}
	_, eventErr := e.m.pg.AppendTaskSecurityEventContext(storeCtx, event)
	if eventErr != nil {
		eventErr = fmt.Errorf("记录蜜罐识别与规避事件: %w", eventErr)
	}
	if pauseErr == nil {
		e.pendingIntegrityPause.Delete(t.ID)
	}
	return errors.Join(pauseErr, closeErr, releaseStateErr, eventErr)
}
