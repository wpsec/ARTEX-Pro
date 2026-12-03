package server

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/wpsec/ARTEX-local/db"
)

const manualReportRecoveryBatch = 20

type taskReportRecoveryResult struct {
	Queued  int64 `json:"queued"`
	Started int   `json:"started"`
}

func reporterRecoveryTrigger(triggers []*db.AgentTrigger) *db.AgentTrigger {
	for _, trigger := range triggers {
		if strings.EqualFold(trigger.AgentKey, "reporter") && trigger.OnToolCall && containsFold(trigger.ToolNames, "report_finding") {
			return trigger
		}
	}
	return nil
}

func (s *Server) startFindingReportRecoveries(ctx context.Context, trigger *db.AgentTrigger, taskID int64, limit int) (int, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return 0, fmt.Errorf("报告恢复服务不可用")
	}
	if trigger == nil {
		return 0, fmt.Errorf("Reporter 的 report_finding 触发器未启用")
	}
	if s.chatAgentRef() == nil {
		return 0, fmt.Errorf("Reporter 当前不可用")
	}
	var (
		recoveries []*db.FindingReportRecovery
		err        error
	)
	if taskID > 0 {
		recoveries, err = s.m.pg.ClaimTaskFindingReportRecoveries(ctx, taskID, limit, reportRecoveryLease)
	} else {
		recoveries, err = s.m.pg.ClaimFindingReportRecoveries(ctx, limit, reportRecoveryLease)
	}
	if err != nil {
		return 0, err
	}
	started := 0
	for _, recovery := range recoveries {
		if s.StartFindingReportRecovery(recovery, trigger) {
			started++
			continue
		}
		if _, finishErr := s.m.pg.FinishFindingReportRecovery(ctx, *recovery); finishErr != nil {
			return started, fmt.Errorf("回退未入队报告恢复 task=%d finding=%d: %w", recovery.TaskID, recovery.FindingID, finishErr)
		}
	}
	return started, nil
}

func manualReportRecoveryAllowed(task *Task) error {
	if task == nil {
		return fmt.Errorf("任务不存在")
	}
	lifecycle := task.lifecycleSnapshot()
	if isTerminalStatus(lifecycle.Status) {
		return fmt.Errorf("终态任务不能撰写报告")
	}
	if task.windowSnapshot().policy != nil {
		return fmt.Errorf("定时任务会自动恢复报告，无需手动撰写")
	}
	if !lifecycle.Paused {
		return fmt.Errorf("请先暂停普通任务，再撰写报告")
	}
	return nil
}

// writeTaskReports explicitly starts report-only recovery for one paused ordinary
// task. It never resumes the task's planner or workers.
func (s *Server) writeTaskReports(w http.ResponseWriter, r *http.Request) {
	taskID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, http.StatusBadRequest, "bad task id")
		return
	}
	task, ok := s.m.Task(strconv.FormatInt(taskID, 10))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	if err := manualReportRecoveryAllowed(task); err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	triggers, err := s.m.pg.ListEnabledTriggers()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	trigger := reporterRecoveryTrigger(triggers)
	if trigger == nil {
		writeErr(w, http.StatusConflict, "Reporter 的 report_finding 触发器未启用")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	queued, err := s.m.pg.EnqueueTaskIncompleteFindingReportRecoveries(ctx, taskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	started, err := s.startFindingReportRecoveries(ctx, trigger, taskID, manualReportRecoveryBatch)
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, taskReportRecoveryResult{Queued: queued, Started: started})
}
