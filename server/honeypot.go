package server

import (
	"errors"
	"fmt"
	"strconv"

	"github.com/wpsec/ARTEX-local/agent"
	pgdb "github.com/wpsec/ARTEX-local/db"
	"github.com/wpsec/ARTEX-local/runner"
)

var ErrHoneypotAuditUnavailable = errors.New("蜜罐识别与规避事件存储不可用")

// TripHoneypot is the only task-wide stop path exposed to an isolated Worker
// Runner. It stops execution before attempting audit persistence: a delayed or
// unavailable database must never let a suspicious task keep running.
//
// detail must be a short classifier label, never raw environment data, command
// input/output, headers, tokens, or target response content.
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
	// every in-flight Planner/Worker call before any best-effort persistence work.
	e.Pause(t.ID, agent.AbortHoneypotDetected)
	e.closeRunnerTaskWithCause(taskID, runner.TaskDestructionCauseHoneypotDetected)

	if e.m == nil || e.m.pg == nil {
		return ErrHoneypotAuditUnavailable
	}
	_, eventErr := e.m.pg.AppendTaskSecurityEvent(pgdb.TaskSecurityEventInput{
		TaskID: taskID, IntentID: intentID, Source: source, EventType: eventType,
		Severity: "critical", Detail: detail,
	})
	// Keep the memory pause even when persistence fails. A failed state write must
	// be visible to the caller instead of being compensated by resuming execution.
	pauseErr := e.m.ApplyTaskPause(t.ID)
	if eventErr != nil && pauseErr != nil {
		return fmt.Errorf("记录蜜罐识别与规避事件失败: %w; 暂停任务失败: %v", eventErr, pauseErr)
	}
	if eventErr != nil {
		return fmt.Errorf("记录蜜罐识别与规避事件: %w", eventErr)
	}
	if pauseErr != nil {
		return fmt.Errorf("持久化任务暂停: %w", pauseErr)
	}
	return nil
}
