package server

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/wpsec/ARTEX-local/agent"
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

// releasePausedTaskRunner deliberately requires a closer before reporting a
// release; the best-effort close used by terminal task cleanup can omit one.
func (s *Server) releasePausedTaskRunner(id string) error {
	taskID, err := strconv.ParseInt(id, 10, 64)
	if err != nil || taskID <= 0 {
		return errors.New("任务标识无效")
	}
	_, hasReasonedCloser := s.workerCommandRunner.(agent.TaskCommandCloserWithCause)
	_, hasCloser := s.workerCommandRunner.(agent.TaskCommandCloser)
	if !hasReasonedCloser && !hasCloser {
		return errors.New("Sandbox Supervisor 无法释放任务执行环境")
	}
	if err := s.closeTaskRunner(context.Background(), taskID, runner.TaskDestructionCausePaused); err != nil {
		return err
	}
	return s.m.PG().SetTaskSandboxRunnerReleased(taskID, true)
}
