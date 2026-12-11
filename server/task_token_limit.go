package server

import (
	"context"
	"errors"
	"log"
	"time"

	"github.com/wpsec/ARTEX-local/agent"
	"github.com/wpsec/ARTEX-local/db"
)

var (
	errTaskTokenLimitReached     = errors.New("任务 Token 上限已达到，任务已自动暂停")
	errTaskTokenUsageUnavailable = errors.New("无法确认任务 Token 用量，任务已暂停")
)

func (s *Server) taskTokenUsageRecorded(taskID string, recordErr error) {
	if err := s.checkTaskTokenBudget(taskID, recordErr); err != nil && !errors.Is(err, errTaskTokenLimitReached) && !errors.Is(err, errTaskTokenUsageUnavailable) {
		log.Printf("[task-token] task %s 检查 Token 上限失败: %v", taskID, err)
	}
}

func (s *Server) checkTaskTokenBudget(taskID string, recordErr error) error {
	t, exists := s.m.Task(taskID)
	if !exists || t.TokenLimit <= 0 {
		return nil
	}
	if recordErr != nil || s.m.pg == nil {
		s.pauseTaskForTokenLimit(t, "token_usage_unavailable", 0)
		return errTaskTokenUsageUnavailable
	}
	used, err := s.m.pg.TaskLLMTokenTotal(taskID)
	if err != nil {
		s.pauseTaskForTokenLimit(t, "token_usage_unavailable", 0)
		return errTaskTokenUsageUnavailable
	}
	if used >= t.TokenLimit {
		s.pauseTaskForTokenLimit(t, "token_limit_reached", used)
		return errTaskTokenLimitReached
	}
	return nil
}

func (s *Server) pauseTaskForTokenLimit(t *Task, errorKind string, used int64) bool {
	if t == nil || s.engine.IsDeleting(t.ID) {
		return false
	}
	s.concMu.Lock()
	defer s.concMu.Unlock()
	current, exists := s.m.Task(t.ID)
	if !exists || current != t || s.engine.IsDeleting(t.ID) {
		return false
	}
	lifecycle := t.lifecycleSnapshot()
	if lifecycle.Paused || isTerminalStatus(lifecycle.Status) {
		return false
	}
	if s.m.pg == nil {
		log.Printf("[task-token] task %s 用量存储不可用，暂停状态无法持久化", t.ID)
		s.pauseTaskInMemory(t)
		return false
	}
	ctx, cancel := context.WithTimeout(s.ctx, 5*time.Second)
	defer cancel()
	changed, err := s.m.ApplyTaskTokenLimitPause(ctx, t.ID, used, t.TokenLimit, errorKind)
	if err != nil {
		log.Printf("[task-token] task %s 自动暂停持久化失败: %v", t.ID, err)
		s.pauseTaskInMemory(t)
		return false
	}
	if !changed {
		return false
	}
	s.engine.Pause(t.ID, agent.AbortLLMUnavailable)
	s.cancelTaskChat(t.ID, agent.AbortChatLLMUnavailable)
	summary := "任务 Token 用量无法确认，已自动暂停。"
	if errorKind == "token_limit_reached" {
		summary = "任务已达到 Token 上限，已自动暂停。"
	}
	s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "text", IsError: true, Summary: summary})
	s.goBackground(s.reconcileConcurrency)
	return true
}

func (s *Server) pauseTaskInMemory(t *Task) {
	t.updateLifecycle(func(state *taskLifecycleState) {
		state.Paused = true
		state.Queued = false
		state.QueuedAt = 0
	})
	if s.engine != nil {
		s.engine.Pause(t.ID, agent.AbortLLMUnavailable)
	}
	s.cancelTaskChat(t.ID, agent.AbortChatLLMUnavailable)
}
