package server

import (
	"errors"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/wpsec/ARTEX-local/agent"
	"github.com/wpsec/ARTEX-local/db"
)

type taskTargetHoneypotReq struct {
	AssetID    int64  `json:"asset_id"`
	Port       int    `json:"port,omitempty"`
	IntentID   int64  `json:"intent_id,omitempty"`
	Signal     string `json:"signal"`
	Confidence string `json:"confidence"`
}

type taskTargetHoneypotDTO struct {
	*db.TaskTargetHoneypot
	AssetLabel string `json:"asset_label"`
}

// targetHoneypotSignalReporter records every Worker signal, but only turns a
// clear high-confidence signal into a task-local stop-loss. It never pauses the
// whole task; uncertain signals stay visible for operator review.
func (s *Server) targetHoneypotSignalReporter(task *Task) agent.TargetHoneypotReporter {
	if task == nil || !task.AntiHoneypotEnabled || s.m.pg == nil {
		return nil
	}
	taskID, err := parseTaskID(task.ID)
	if err != nil {
		log.Printf("[target-honeypot] 无法为任务 %q 配置自动线索上报: %v", task.ID, err)
		return nil
	}
	return func(signal agent.TargetHoneypotSignal) error {
		if signal.TaskID != taskID || signal.IntentID <= 0 || signal.AssetID <= 0 {
			return errors.New("目标侧蜜罐线索上下文无效")
		}
		switch signal.Signal {
		case "deception_fingerprint", "interaction_trap", "inconsistent_service":
		default:
			return errors.New("目标侧蜜罐线索分类无效")
		}
		switch signal.Confidence {
		case "low", "medium", "high":
		default:
			return errors.New("目标侧蜜罐线索置信度无效")
		}
		input := db.TaskTargetHoneypotInput{
			TaskID: taskID, AssetID: signal.AssetID, IntentID: signal.IntentID,
			Port:   signal.Port,
			Source: "detector", Signal: signal.Signal, Confidence: signal.Confidence,
		}
		if !agent.AutomaticTargetHoneypotAvoidanceApplies(input.Confidence) {
			_, err := s.m.pg.RecordTaskTargetHoneypot(input)
			return err
		}
		_, err = s.avoidTaskTargetHoneypot(task, taskID, s.m.pg, input, "automatic_high_confidence_signal")
		return err
	}
}

// targetHoneypotHTTPDetectionReporter turns an isolated Runner's fixed result
// into a task-local assessment only after exact intent-asset resolution. The
// detector never contributes target body, headers or request content.
func (s *Server) targetHoneypotHTTPDetectionReporter(task *Task) agent.TargetHoneypotHTTPDetectionReporter {
	reportSignal := s.targetHoneypotSignalReporter(task)
	if task == nil || reportSignal == nil {
		return nil
	}
	taskID, err := parseTaskID(task.ID)
	if err != nil {
		log.Printf("[target-honeypot] 无法为任务 %q 配置 Runner HTTP 检测: %v", task.ID, err)
		return nil
	}
	return func(detection agent.TargetHoneypotHTTPDetection) error {
		if detection.TaskID != taskID || detection.IntentID <= 0 {
			return errors.New("Runner HTTP 蜜罐检测上下文无效")
		}
		assetID, matched, err := s.m.Assets().MatchIntentTargetURL(taskID, detection.IntentID, detection.TargetURL)
		if err != nil {
			return err
		}
		if !matched {
			return errors.New("Runner HTTP 蜜罐信号未匹配到当前 Intent 已锚定资产")
		}
		port, err := targetHoneypotPort(detection.TargetURL)
		if err != nil {
			return err
		}
		return reportSignal(agent.TargetHoneypotSignal{
			TaskID: taskID, IntentID: detection.IntentID, AssetID: assetID,
			Port:   port,
			Signal: detection.Signal, Confidence: detection.Confidence,
		})
	}
}

func targetHoneypotPort(rawURL string) (int, error) {
	target, err := url.Parse(rawURL)
	if err != nil {
		return 0, err
	}
	port := target.Port()
	if port == "" {
		switch strings.ToLower(target.Scheme) {
		case "http":
			port = "80"
		case "https":
			port = "443"
		default:
			return 0, errors.New("Runner HTTP 蜜罐检测协议无效")
		}
	}
	value, err := strconv.Atoi(port)
	if err != nil || value < 1 || value > 65535 {
		return 0, errors.New("Runner HTTP 蜜罐检测端口无效")
	}
	return value, nil
}

// avoidTaskTargetHoneypot makes a durable asset-local stop-loss before asking
// in-flight work to stop. The rule closes the gap if a Worker finishes or a new
// Worker is claimed while the cancellation request is in flight.
func (s *Server) avoidTaskTargetHoneypot(task *Task, taskID int64, pg *db.DB, input db.TaskTargetHoneypotInput, classification string) (*db.TaskTargetHoneypotIsolation, error) {
	if task == nil || pg == nil {
		return nil, errors.New("目标侧蜜罐规避上下文无效")
	}
	result, err := pg.RecordAndAvoidTaskTargetHoneypot(input)
	if err != nil {
		return nil, err
	}
	if result == nil || result.Risk == nil {
		return nil, errors.New("目标侧蜜罐规避未返回风险记录")
	}
	if s.engine != nil {
		for _, intentID := range result.RunningIntentIDs {
			if err := s.engine.StopWorkForTargetHoneypotAvoidance(intentID); err != nil {
				log.Printf("[honeypot-avoidance] task %d intent #%d 规避停止请求未送达: %v", taskID, intentID, err)
			}
		}
	}
	if result.AvoidanceApplied {
		if _, err := pg.AppendTaskSecurityEvent(db.TaskSecurityEventInput{
			TaskID: taskID, Source: "target_asset", EventType: "target_honeypot_avoided", Severity: "warning", Detail: "classification=" + classification,
		}); err != nil {
			log.Printf("[honeypot-avoidance] task %d 写入规避审计事件失败: %v", taskID, err)
		}
	}
	task.Notify()
	return result, nil
}

func (s *Server) targetHoneypotTask(w http.ResponseWriter, r *http.Request) (*Task, int64, *db.DB, bool) {
	pg := s.pg(w)
	if pg == nil {
		return nil, 0, nil, false
	}
	taskID, ok := pathInt(r, "id")
	if !ok || taskID <= 0 {
		writeErr(w, http.StatusBadRequest, "任务 id 无效")
		return nil, 0, nil, false
	}
	task, ok := s.m.Task(strconv.FormatInt(taskID, 10))
	if !ok {
		writeErr(w, http.StatusNotFound, "任务不存在")
		return nil, 0, nil, false
	}
	return task, taskID, pg, true
}

func writeTaskTargetHoneypotError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, db.ErrTaskTargetHoneypotInvalid):
		writeErr(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, db.ErrTaskTargetHoneypotNotFound):
		writeErr(w, http.StatusNotFound, "目标资产风险记录不存在")
	default:
		writeErr(w, http.StatusInternalServerError, "目标资产风险操作失败")
	}
}

// taskTargetHoneypots exposes task-private target-side assessments. It is separate
// from task security events because a suspicious target is not evidence that the
// local execution environment has been compromised.
func (s *Server) taskTargetHoneypots(w http.ResponseWriter, r *http.Request) {
	task, taskID, pg, ok := s.targetHoneypotTask(w, r)
	if !ok {
		return
	}
	risks, err := pg.ListTaskTargetHoneypots(taskID)
	if err != nil {
		writeTaskTargetHoneypotError(w, err)
		return
	}
	if risks == nil {
		risks = []*db.TaskTargetHoneypot{}
	}
	assetIDs := make([]int64, 0, len(risks))
	for _, risk := range risks {
		assetIDs = append(assetIDs, risk.AssetID)
	}
	assets, err := s.m.Assets().GetByIDsInScope(taskID, assetIDs)
	if err != nil {
		writeTaskTargetHoneypotError(w, err)
		return
	}
	assetLabels := make(map[int64]string, len(assets))
	assetPorts := make(map[int64]*int, len(assets))
	for _, asset := range assets {
		assetLabels[asset.ID] = assetLabel(asset)
		assetPorts[asset.ID] = asset.Port
	}
	items := make([]taskTargetHoneypotDTO, 0, len(risks))
	for _, risk := range risks {
		if risk.Port == nil {
			risk.Port = assetPorts[risk.AssetID]
		}
		items = append(items, taskTargetHoneypotDTO{
			TaskTargetHoneypot: risk,
			AssetLabel:         assetLabels[risk.AssetID],
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"honeypot_avoidance_enabled": task.AntiHoneypotEnabled,
		"enabled":                    task.AntiHoneypotEnabled, // 兼容旧客户端
		"items":                      items,
	})
}

// reportTaskTargetHoneypot accepts a fixed-category signal and immediately applies
// a task-local avoidance. The operator may subsequently confirm isolation or lift
// the avoidance; callers cannot provide raw target data or create arbitrary rules.
func (s *Server) reportTaskTargetHoneypot(w http.ResponseWriter, r *http.Request) {
	task, taskID, pg, ok := s.targetHoneypotTask(w, r)
	if !ok {
		return
	}
	if !task.AntiHoneypotEnabled {
		writeErr(w, http.StatusConflict, "该任务未启用蜜罐识别与规避，不能登记目标侧蜜罐风险")
		return
	}
	var req taskTargetHoneypotReq
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式无效")
		return
	}
	result, err := s.avoidTaskTargetHoneypot(task, taskID, pg, db.TaskTargetHoneypotInput{
		TaskID:     taskID,
		AssetID:    req.AssetID,
		Port:       req.Port,
		IntentID:   req.IntentID,
		Source:     "operator",
		Signal:     req.Signal,
		Confidence: req.Confidence,
	}, "operator_signal")
	if err != nil {
		writeTaskTargetHoneypotError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"risk":             result.Risk,
		"blocked_intents":  result.BlockedIntentIDs,
		"stopping_intents": result.RunningIntentIDs,
	})
}

// isolateTaskTargetHoneypot confirms the operator review. The database makes the
// task-only intercept durable first; only then are in-flight matching workers asked
// to stop, so a retry cannot leave a runner active without a gate.
func (s *Server) isolateTaskTargetHoneypot(w http.ResponseWriter, r *http.Request) {
	task, taskID, pg, ok := s.targetHoneypotTask(w, r)
	if !ok {
		return
	}
	if !task.AntiHoneypotEnabled {
		writeErr(w, http.StatusConflict, "该任务未启用蜜罐识别与规避，不能隔离目标资产")
		return
	}
	riskID, ok := pathInt(r, "riskID")
	if !ok || riskID <= 0 {
		writeErr(w, http.StatusBadRequest, "风险记录 id 无效")
		return
	}
	result, err := pg.IsolateTaskTargetHoneypot(taskID, riskID)
	if err != nil {
		writeTaskTargetHoneypotError(w, err)
		return
	}
	for _, intentID := range result.RunningIntentIDs {
		if err := s.engine.StopWorkForTargetHoneypotIsolation(intentID); err != nil {
			// The execution-start guard covers a race where this work finished or was
			// claimed just as the isolation transaction committed.
			log.Printf("[honeypot-avoidance] task %d intent #%d 隔离停止请求未送达: %v", taskID, intentID, err)
		}
	}
	if _, err := pg.AppendTaskSecurityEvent(db.TaskSecurityEventInput{
		TaskID: taskID, Source: "target_asset", EventType: "target_honeypot_isolated", Severity: "warning", Detail: "classification=operator_confirmed",
	}); err != nil {
		log.Printf("[honeypot-avoidance] task %d 写入分类审计事件失败: %v", taskID, err)
	}
	task.Notify()
	writeJSON(w, http.StatusOK, map[string]any{
		"risk":             result.Risk,
		"blocked_intents":  result.BlockedIntentIDs,
		"stopping_intents": result.RunningIntentIDs,
	})
}

// resolveTaskTargetHoneypot turns off only the intercept rule linked to this risk.
// It does not reopen stopped intents; re-execution remains an explicit operator act.
func (s *Server) resolveTaskTargetHoneypot(w http.ResponseWriter, r *http.Request) {
	_, taskID, pg, ok := s.targetHoneypotTask(w, r)
	if !ok {
		return
	}
	riskID, ok := pathInt(r, "riskID")
	if !ok || riskID <= 0 {
		writeErr(w, http.StatusBadRequest, "风险记录 id 无效")
		return
	}
	risk, err := pg.ResolveTaskTargetHoneypot(taskID, riskID)
	if err != nil {
		writeTaskTargetHoneypotError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, risk)
}
