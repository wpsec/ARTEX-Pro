package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/wpsec/ARTEX-local/db"
)

// Scheduler drives P3 triggers: on each tick it fires due interval triggers and
// scans for new findings / newly-met goals (any task) to fire event triggers.
// Every fire first becomes a durable dispatch. The process-local queue still owns
// per-agent ordering and merging, but it no longer decides whether an event survives
// a restart. Triggers only attach to CUSTOM agents.
type Scheduler struct {
	s                     *Server
	pg                    *db.DB
	tick                  time.Duration
	reportRecoveryBefore  time.Time
	reportRecoveryChecked bool
}

const (
	schedKeyLastFinding    = "last_finding_id"    // watermark: max finding node id fired for
	schedKeyFiredGoals     = "fired_goals"        // JSON array of goal node ids already fired
	schedKeyLastTimeout    = "last_timeout_id"    // watermark: max task id fired for task timeout
	schedKeyLastToolCall   = "last_toolcall_id"   // watermark: max activity id fired for tool call
	schedKeyLastTaskCreate = "last_taskcreate_id" // watermark: max task id fired for task create
	triggerDispatchBatch   = 100
	triggerDispatchLease   = 30 * time.Second
	candidateApprovalLease = 2 * time.Minute
)

func newScheduler(s *Server) *Scheduler {
	return &Scheduler{s: s, pg: s.m.pg, tick: 5 * time.Second, reportRecoveryBefore: time.Now()}
}

// Run loops until ctx is done, ticking the scheduler. Started once from server New.
func (sc *Scheduler) Run(ctx context.Context) {
	if sc.pg == nil {
		return
	}
	initialized := false
	if err := sc.init(ctx); err != nil {
		log.Printf("[scheduler] 初始化 Trigger 投递状态失败，将重试: %v", err)
	} else {
		initialized = true
	}
	t := time.NewTicker(sc.tick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if !initialized {
				if err := sc.init(ctx); err != nil {
					log.Printf("[scheduler] 初始化 Trigger 投递状态失败，将重试: %v", err)
					continue
				}
				initialized = true
			}
			sc.s.reconcileConcurrency() // 并发上限:有空位就把排队任务补位启动
			sc.step()
		}
	}
}

// init seeds missing watermarks so a first deployment does not replay historical
// events. All missing values are committed together; a failed seed is retried before
// the scheduler processes live events.
func (sc *Scheduler) init(ctx context.Context) error {
	state := map[string]string{}
	if value, err := sc.schedulerState(schedKeyLastFinding); err != nil {
		return err
	} else if value == "" {
		var maxID int64
		evs, err := sc.pg.NewFindingsSince(0)
		if err != nil {
			return fmt.Errorf("seed finding watermark: %w", err)
		}
		for _, e := range evs {
			if e.NodeID > maxID {
				maxID = e.NodeID
			}
		}
		state[schedKeyLastFinding] = strconv.FormatInt(maxID, 10)
	}
	if value, err := sc.schedulerState(schedKeyFiredGoals); err != nil {
		return err
	} else if value == "" {
		set := map[int64]bool{}
		evs, err := sc.pg.MetGoals()
		if err != nil {
			return fmt.Errorf("seed goal watermark: %w", err)
		}
		for _, e := range evs {
			set[e.NodeID] = true
		}
		state[schedKeyFiredGoals] = marshalFiredGoalSet(set)
	}
	if value, err := sc.schedulerState(schedKeyLastTimeout); err != nil {
		return err
	} else if value == "" {
		var maxID int64
		evs, err := sc.pg.TimedOutTasksSince(0)
		if err != nil {
			return fmt.Errorf("seed timeout watermark: %w", err)
		}
		for _, e := range evs {
			if e.NodeID > maxID {
				maxID = e.NodeID
			}
		}
		state[schedKeyLastTimeout] = strconv.FormatInt(maxID, 10)
	}
	if value, err := sc.schedulerState(schedKeyLastToolCall); err != nil {
		return err
	} else if value == "" {
		var maxID int64
		evs, err := sc.pg.NewToolCallsSince(0)
		if err != nil {
			return fmt.Errorf("seed tool-call watermark: %w", err)
		}
		for _, e := range evs {
			if e.NodeID > maxID {
				maxID = e.NodeID
			}
		}
		state[schedKeyLastToolCall] = strconv.FormatInt(maxID, 10)
	}
	if value, err := sc.schedulerState(schedKeyLastTaskCreate); err != nil {
		return err
	} else if value == "" {
		var maxID int64
		evs, err := sc.pg.NewTasksSince(0)
		if err != nil {
			return fmt.Errorf("seed task-create watermark: %w", err)
		}
		for _, e := range evs {
			if e.NodeID > maxID {
				maxID = e.NodeID
			}
		}
		state[schedKeyLastTaskCreate] = strconv.FormatInt(maxID, 10)
	}
	if len(state) == 0 {
		return nil
	}
	_, err := sc.pg.PersistTriggerDispatches(ctx, nil, state, nil)
	return err
}

func (sc *Scheduler) step() {
	if approved, released, err := sc.pg.RecoverTaskCyberspaceCandidateApprovals(sc.schedulerContext(), false, candidateApprovalLease); err != nil {
		log.Printf("[scheduler] 恢复中断的候选审批失败: %v", err)
	} else if approved > 0 || released > 0 {
		log.Printf("[scheduler] 已恢复候选审批：完成 %d，回退待复核 %d", approved, released)
	}
	sc.dispatchTriggerRuns()
	triggers, err := sc.pg.ListEnabledTriggers()
	if err != nil {
		log.Printf("[scheduler] 读取启用 Trigger 失败: %v", err)
		return
	}
	if len(triggers) == 0 {
		return
	}
	sc.fireIntervals(triggers)
	sc.fireFindings(triggers)
	sc.fireGoals(triggers)
	sc.fireTaskTimeouts(triggers)
	sc.fireToolCalls(triggers)
	sc.fireTaskCreates(triggers)
	sc.recoverIncompleteFindingReports(triggers)
	sc.dispatchTriggerRuns()
}

func (sc *Scheduler) dispatchTriggerRuns() {
	if sc.s == nil {
		return
	}
	dispatches, err := sc.pg.ClaimTriggerDispatches(sc.schedulerContext(), triggerDispatchBatch, triggerDispatchLease)
	if err != nil {
		log.Printf("[scheduler] 领取 Trigger 投递失败: %v", err)
		return
	}
	for _, dispatch := range dispatches {
		if sc.s.StartTriggeredDispatchRun(dispatch) {
			continue
		}
		if err := sc.pg.ReleaseTriggerDispatches(sc.schedulerContext(), []int64{dispatch.ID}, fmt.Errorf("trigger queue unavailable")); err != nil {
			log.Printf("[scheduler] 释放 Trigger 投递 %d 失败: %v", dispatch.ID, err)
		}
	}
}

func (sc *Scheduler) schedulerContext() context.Context {
	if sc.s != nil && sc.s.ctx != nil {
		return sc.s.ctx
	}
	return context.Background()
}

// recoverIncompleteFindingReports replays only findings that predate this
// process. New findings continue through the normal tool-call trigger, avoiding
// duplicate reporter runs while recovering fires lost during a prior restart.
func (sc *Scheduler) recoverIncompleteFindingReports(triggers []*db.AgentTrigger) {
	if sc.reportRecoveryChecked || sc.s.chatAgentRef() == nil {
		return
	}
	var reporterTrigger *db.AgentTrigger
	for _, trigger := range triggers {
		if strings.EqualFold(trigger.AgentKey, "reporter") && trigger.OnToolCall && containsFold(trigger.ToolNames, "report_finding") {
			reporterTrigger = trigger
			break
		}
	}
	if reporterTrigger == nil {
		return
	}
	incomplete, err := sc.pg.FindingsMissingReportsBefore(sc.reportRecoveryBefore)
	if err != nil {
		log.Printf("[reporter] 查询重启前未完成的漏洞报告失败: %v", err)
		return
	}
	sc.reportRecoveryChecked = true
	for _, finding := range incomplete {
		result := fmt.Sprintf("finding recorded: %d\n{\"finding_id\":\"%d\",\"finding_node_id\":\"%d\"}",
			finding.NodeID, finding.FindingID, finding.NodeID)
		message := reporterTrigger.ToolCallMessage +
			"\n\n【服务重启后的报告恢复】以下漏洞记录已保存在数据库，但详细报告和交付报告均未保存。请勿再次调用 report_finding；重新读取该任务的漏洞证据、执行过程和流量版本，再按报告流程一次保存两份报告。" +
			"\n\n【恢复记录】\n工具: report_finding\n工具输出（根据已保存记录恢复）: " + result
		sc.s.StartTriggeredRun(reporterTrigger.AgentKey,
			fmt.Sprintf("报告恢复 · task#%d · finding#%d", finding.TaskID, finding.FindingID),
			message, finding.TaskID, true, finding.TaskDescription, finding.TaskGoal)
	}
}

// fireIntervals fires triggers whose interval has elapsed since last_fire.
func (sc *Scheduler) fireIntervals(triggers []*db.AgentTrigger) {
	now := time.Now()
	for _, tr := range triggers {
		if tr.IntervalSec <= 0 {
			continue
		}
		due := tr.LastFire == nil || now.Sub(*tr.LastFire) >= time.Duration(tr.IntervalSec)*time.Second
		if !due {
			continue
		}
		ctx := "\n\n【本次为定时触发】" + now.Format(" 2006-01-02 15:04:05 MST")
		slot := now.UTC().Unix() / int64(tr.IntervalSec)
		dispatch := db.TriggerDispatch{
			TriggerID: tr.ID, DedupeKey: fmt.Sprintf("interval:%d", slot), AgentKey: tr.AgentKey,
			Title: fmt.Sprintf("定时触发 · %s", now.Format("15:04")), Message: tr.IntervalMessage + ctx,
		}
		if _, err := sc.pg.PersistTriggerDispatches(sc.schedulerContext(), []db.TriggerDispatch{dispatch}, nil, []int64{tr.ID}); err != nil {
			log.Printf("[scheduler] 持久化定时 Trigger %d 失败: %v", tr.ID, err)
		}
	}
}

// fireFindings fires on_finding triggers for findings above the persisted
// watermark (monotonic node id → no double-fire across restarts).
func (sc *Scheduler) fireFindings(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnFinding {
			want = append(want, tr)
		}
	}
	last, ok := sc.schedulerCursor(schedKeyLastFinding)
	if !ok {
		return
	}
	events, err := sc.pg.NewFindingsSince(last)
	if err != nil {
		log.Printf("[scheduler] 读取 finding Trigger 事件失败: %v", err)
		return
	}
	if len(events) == 0 {
		return
	}
	// Advance the watermark whether or not any on_finding trigger is active: a
	// finding fires only for triggers live at the moment it appears. Otherwise a
	// trigger enabled later would replay the entire historical backlog at once.
	maxID := last
	dispatches := make([]db.TriggerDispatch, 0, len(events)*len(want))
	for _, e := range events {
		if e.NodeID > maxID {
			maxID = e.NodeID
		}
		if len(want) == 0 {
			continue
		}
		msgCtx := fmt.Sprintf("\n\n【本次由任务发现 finding 触发】\n发现: [%s/%s] %s",
			e.VulnClass, e.Severity, e.Summary)
		for _, tr := range want {
			dispatches = append(dispatches, db.TriggerDispatch{
				TriggerID: tr.ID, DedupeKey: fmt.Sprintf("finding:%d", e.NodeID), AgentKey: tr.AgentKey,
				Title: fmt.Sprintf("finding 触发 · task#%d", e.TaskID), Message: tr.FindingMessage + msgCtx,
				TaskID: e.TaskID, Mergeable: true, TaskDesc: e.TaskDesc, TaskGoal: e.TaskGoal,
			})
		}
	}
	if _, err := sc.pg.PersistTriggerDispatches(sc.schedulerContext(), dispatches, map[string]string{schedKeyLastFinding: strconv.FormatInt(maxID, 10)}, nil); err != nil {
		log.Printf("[scheduler] 持久化 finding Trigger 失败: %v", err)
	}
}

// fireGoals fires on_goal_met triggers for met goals not yet in the fired set.
func (sc *Scheduler) fireGoals(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnGoalMet {
			want = append(want, tr)
		}
	}
	events, err := sc.pg.MetGoals()
	if err != nil {
		log.Printf("[scheduler] 读取目标达成 Trigger 事件失败: %v", err)
		return
	}
	if len(events) == 0 {
		return
	}
	// Mark goals as consumed whether or not a trigger is active, so enabling an
	// on_goal_met trigger later doesn't replay every already-met goal.
	fired, ok := sc.firedGoalSet()
	if !ok {
		return
	}
	changed := false
	dispatches := make([]db.TriggerDispatch, 0, len(events)*len(want))
	for _, e := range events {
		if fired[e.NodeID] {
			continue
		}
		fired[e.NodeID] = true
		changed = true
		if len(want) == 0 {
			continue
		}
		msgCtx := fmt.Sprintf("\n\n【本次由任务完成目标触发】\n达成目标: %s", e.Summary)
		for _, tr := range want {
			dispatches = append(dispatches, db.TriggerDispatch{
				TriggerID: tr.ID, DedupeKey: fmt.Sprintf("goal:%d", e.NodeID), AgentKey: tr.AgentKey,
				Title: fmt.Sprintf("目标触发 · task#%d", e.TaskID), Message: tr.GoalMessage + msgCtx,
				TaskID: e.TaskID, Mergeable: true, TaskDesc: e.TaskDesc, TaskGoal: e.TaskGoal,
			})
		}
	}
	if changed {
		if _, err := sc.pg.PersistTriggerDispatches(sc.schedulerContext(), dispatches, map[string]string{schedKeyFiredGoals: marshalFiredGoalSet(fired)}, nil); err != nil {
			log.Printf("[scheduler] 持久化目标达成 Trigger 失败: %v", err)
		}
	}
}

// fireTaskTimeouts fires on_task_timeout triggers for tasks that newly reached
// status='timeout' above the persisted watermark (task id → no double-fire).
func (sc *Scheduler) fireTaskTimeouts(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnTaskTimeout {
			want = append(want, tr)
		}
	}
	last, ok := sc.schedulerCursor(schedKeyLastTimeout)
	if !ok {
		return
	}
	events, err := sc.pg.TimedOutTasksSince(last)
	if err != nil {
		log.Printf("[scheduler] 读取任务超时 Trigger 事件失败: %v", err)
		return
	}
	if len(events) == 0 {
		return
	}
	// Advance the watermark even with no active trigger — see fireFindings.
	maxID := last
	dispatches := make([]db.TriggerDispatch, 0, len(events)*len(want))
	for _, e := range events {
		if e.NodeID > maxID {
			maxID = e.NodeID
		}
		if len(want) == 0 {
			continue
		}
		msgCtx := "\n\n【本次由任务超时触发】"
		for _, tr := range want {
			dispatches = append(dispatches, db.TriggerDispatch{
				TriggerID: tr.ID, DedupeKey: fmt.Sprintf("task_timeout:%d", e.NodeID), AgentKey: tr.AgentKey,
				Title: fmt.Sprintf("超时触发 · task#%d", e.TaskID), Message: tr.TaskTimeoutMessage + msgCtx,
				TaskID: e.TaskID, Mergeable: true, TaskDesc: e.TaskDesc, TaskGoal: e.TaskGoal,
			})
		}
	}
	if _, err := sc.pg.PersistTriggerDispatches(sc.schedulerContext(), dispatches, map[string]string{schedKeyLastTimeout: strconv.FormatInt(maxID, 10)}, nil); err != nil {
		log.Printf("[scheduler] 持久化任务超时 Trigger 失败: %v", err)
	}
}

// fireTaskCreates fires on_task_create triggers for tasks newly created above the
// persisted watermark (task id → no double-fire across restarts).
func (sc *Scheduler) fireTaskCreates(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnTaskCreate {
			want = append(want, tr)
		}
	}
	last, ok := sc.schedulerCursor(schedKeyLastTaskCreate)
	if !ok {
		return
	}
	events, err := sc.pg.NewTasksSince(last)
	if err != nil {
		log.Printf("[scheduler] 读取任务创建 Trigger 事件失败: %v", err)
		return
	}
	if len(events) == 0 {
		return
	}
	// Advance the watermark even with no active trigger — see fireFindings.
	maxID := last
	dispatches := make([]db.TriggerDispatch, 0, len(events)*len(want))
	for _, e := range events {
		if e.NodeID > maxID {
			maxID = e.NodeID
		}
		if len(want) == 0 {
			continue
		}
		msgCtx := "\n\n【本次由任务创建触发】"
		for _, tr := range want {
			dispatches = append(dispatches, db.TriggerDispatch{
				TriggerID: tr.ID, DedupeKey: fmt.Sprintf("task_create:%d", e.NodeID), AgentKey: tr.AgentKey,
				Title: fmt.Sprintf("任务创建触发 · task#%d", e.TaskID), Message: tr.TaskCreateMessage + msgCtx,
				TaskID: e.TaskID, Mergeable: true, TaskDesc: e.TaskDesc, TaskGoal: e.TaskGoal,
			})
		}
	}
	if _, err := sc.pg.PersistTriggerDispatches(sc.schedulerContext(), dispatches, map[string]string{schedKeyLastTaskCreate: strconv.FormatInt(maxID, 10)}, nil); err != nil {
		log.Printf("[scheduler] 持久化任务创建 Trigger 失败: %v", err)
	}
}

// fireToolCalls fires on_tool_call triggers for tool calls (tool_result rows) above
// the persisted watermark whose tool name is in the trigger's selected set. The fire
// message carries the task id/desc/goal + tool name + (truncated) input & output.
func (sc *Scheduler) fireToolCalls(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnToolCall && len(tr.ToolNames) > 0 {
			want = append(want, tr)
		}
	}
	last, ok := sc.schedulerCursor(schedKeyLastToolCall)
	if !ok {
		return
	}
	events, err := sc.pg.NewToolCallsSince(last)
	if err != nil {
		log.Printf("[scheduler] 读取工具调用 Trigger 事件失败: %v", err)
		return
	}
	if len(events) == 0 {
		return
	}
	// Advance the watermark even with no active trigger — see fireFindings.
	maxID := last
	dispatches := make([]db.TriggerDispatch, 0, len(events)*len(want))
	for _, e := range events {
		if e.NodeID > maxID {
			maxID = e.NodeID
		}
		if len(want) == 0 {
			continue
		}
		// A failed finding write has no committed finding to report. Keep other
		// tool-error triggers available for user-defined automation.
		if e.ToolIsErr && e.Tool == "report_finding" {
			continue
		}
		errTag := ""
		if e.ToolIsErr {
			errTag = "[error] "
		}
		msgCtx := fmt.Sprintf("\n\n【本次由工具调用触发】\n工具: %s\n入参: %s\n返回: %s%s",
			e.Tool, trunc(e.ToolInput, 1500), errTag, trunc(e.ToolOutput, 1500))
		for _, tr := range want {
			if !containsFold(tr.ToolNames, e.Tool) {
				continue
			}
			dispatches = append(dispatches, db.TriggerDispatch{
				TriggerID: tr.ID, DedupeKey: fmt.Sprintf("tool_call:%d", e.NodeID), AgentKey: tr.AgentKey,
				Title: fmt.Sprintf("工具触发 · %s · task#%d", e.Tool, e.TaskID), Message: tr.ToolCallMessage + msgCtx,
				TaskID: e.TaskID, Mergeable: true, TaskDesc: e.TaskDesc, TaskGoal: e.TaskGoal,
			})
		}
	}
	if _, err := sc.pg.PersistTriggerDispatches(sc.schedulerContext(), dispatches, map[string]string{schedKeyLastToolCall: strconv.FormatInt(maxID, 10)}, nil); err != nil {
		log.Printf("[scheduler] 持久化工具调用 Trigger 失败: %v", err)
	}
}

// containsFold reports whether name is in set (case-insensitive).
func containsFold(set []string, name string) bool {
	for _, s := range set {
		if strings.EqualFold(s, name) {
			return true
		}
	}
	return false
}

// trunc caps s to max runes, appending an ellipsis + original length when cut.
func trunc(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + fmt.Sprintf("…(已截断,共 %d 字)", len(r))
}

func (sc *Scheduler) schedulerState(key string) (string, error) {
	value, err := sc.pg.GetSchedState(key)
	if err != nil {
		return "", fmt.Errorf("read scheduler state %q: %w", key, err)
	}
	return value, nil
}

// mustState remains for focused scheduler tests and diagnostic callers. Runtime
// scheduling paths use schedulerState/schedulerCursor so database failures stop
// watermark advancement instead of being silently converted into an empty value.
func (sc *Scheduler) mustState(key string) string {
	value, err := sc.schedulerState(key)
	if err != nil {
		log.Printf("[scheduler] 读取状态 %q 失败: %v", key, err)
		return ""
	}
	return value
}

func (sc *Scheduler) schedulerCursor(key string) (int64, bool) {
	raw, err := sc.schedulerState(key)
	if err != nil {
		log.Printf("[scheduler] 读取游标失败: %v", err)
		return 0, false
	}
	if raw == "" {
		return 0, true
	}
	value, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		log.Printf("[scheduler] 游标 %q 无效: %v", key, err)
		return 0, false
	}
	return value, true
}

func (sc *Scheduler) firedGoalSet() (map[int64]bool, bool) {
	out := map[int64]bool{}
	raw, err := sc.schedulerState(schedKeyFiredGoals)
	if err != nil {
		log.Printf("[scheduler] 读取目标游标失败: %v", err)
		return nil, false
	}
	if raw == "" {
		return out, true
	}
	var ids []int64
	if err := json.Unmarshal([]byte(raw), &ids); err != nil {
		log.Printf("[scheduler] 目标游标无效: %v", err)
		return nil, false
	}
	for _, id := range ids {
		out[id] = true
	}
	return out, true
}

func marshalFiredGoalSet(set map[int64]bool) string {
	ids := make([]int64, 0, len(set))
	for id := range set {
		ids = append(ids, id)
	}
	b, _ := json.Marshal(ids) // []int64 cannot fail to marshal.
	return string(b)
}
