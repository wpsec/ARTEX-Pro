package server

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/wpsec/ARTEX-local/agent"
	"github.com/wpsec/ARTEX-local/db"
	"github.com/wpsec/ARTEX-local/runner"
)

const taskRunnerCloseTimeout = 5 * time.Second

type taskRunnerSnapshot struct {
	observedAt            time.Time
	active                map[int64]struct{}
	deploymentMemoryBytes *uint64
}

func (s *Server) observeTaskRunners(metrics runner.SandboxMetrics, observedAt time.Time) {
	active := make(map[int64]struct{}, len(metrics.Tasks))
	for _, metric := range metrics.Tasks {
		if metric.DestroyedAt == nil {
			active[metric.TaskID] = struct{}{}
		}
	}
	s.taskRunners.Store(&taskRunnerSnapshot{
		observedAt: observedAt, active: active, deploymentMemoryBytes: metrics.DeploymentMemoryBytes,
	})
}

func (s *Server) taskRunnerActive(taskID int64, now time.Time) bool {
	snapshot := s.taskRunners.Load()
	if snapshot == nil || now.Sub(snapshot.observedAt) > 2*sandboxMetricsPollInterval {
		return false
	}
	_, ok := snapshot.active[taskID]
	return ok
}

// closeTaskRunner releases a task-owned Runner synchronously so an operator can
// retry a failed explicit stop instead of assuming the execution boundary ended.
func (s *Server) closeTaskRunner(ctx context.Context, taskID int64, cause string) error {
	if s == nil || taskID <= 0 || s.workerCommandRunner == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, taskRunnerCloseTimeout)
	defer cancel()
	if closer, ok := s.workerCommandRunner.(agent.TaskCommandCloserWithCause); ok {
		return closer.CloseTaskWithCause(ctx, taskID, cause)
	}
	if closer, ok := s.workerCommandRunner.(agent.TaskCommandCloser); ok {
		return closer.CloseTask(ctx, taskID)
	}
	return nil
}

func (s *Server) confirmIntegrityRunnerRelease(taskID int64) error {
	if s == nil || s.m == nil || s.m.PG() == nil || s.engine == nil || s.engine.runnerTaskClose == nil {
		return errors.New("Sandbox Supervisor 无法确认完整性告警后的 Runner 回收")
	}
	ctx, cancel := context.WithTimeout(context.Background(), taskRunnerCloseTimeout)
	defer cancel()
	if err := s.engine.runnerTaskClose(taskID, runner.TaskDestructionCauseHoneypotDetected); err != nil {
		return fmt.Errorf("回收完整性异常的 Runner 失败: %w", err)
	}
	if err := s.m.PG().SetTaskSandboxRunnerReleasedContext(ctx, taskID, true); err != nil {
		return err
	}
	if _, err := s.m.PG().AppendTaskSecurityEventContext(ctx, db.TaskSecurityEventInput{
		TaskID: taskID, Source: "worker_runner", EventType: "runner_integrity_released",
		Severity: "info", Detail: "classification=runner_cleanup_confirmed",
	}); err != nil {
		return fmt.Errorf("记录 Runner 完整性回收确认失败: %w", err)
	}
	return nil
}
