package server

import (
	"context"
	"errors"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/wpsec/ARTEX-local/agent"
	"github.com/wpsec/ARTEX-local/db"
	"github.com/wpsec/ARTEX-local/notify"
)

type taskTargetHoneypotReq struct {
	AssetID    int64  `json:"asset_id"`
	Port       int    `json:"port"`
	Scheme     string `json:"scheme"`
	IntentID   int64  `json:"intent_id,omitempty"`
	Signal     string `json:"signal"`
	Confidence string `json:"confidence"`
}

type taskTargetHoneypotDTO struct {
	*db.TaskTargetHoneypot
	AssetLabel string `json:"asset_label"`
}

// targetHoneypotSignalReporter records Worker signals and applies a task-local
// stop-loss for medium- and high-confidence evidence, without pausing the
// whole task.
func (s *Server) targetHoneypotSignalReporter(task *Task) agent.TargetHoneypotReporter {
	return s.targetHoneypotSignalReporterWithSource(task, "worker", false)
}

func (s *Server) targetHoneypotSignalReporterWithSource(task *Task, source string, preserveHighConfidence bool) agent.TargetHoneypotReporter {
	if task == nil || !task.AntiHoneypotEnabled || s.m.pg == nil {
		return nil
	}
	taskID, err := parseTaskID(task.ID)
	if err != nil {
		log.Printf("[target-honeypot] 无法为任务 %q 配置自动线索上报: %v", task.ID, err)
		return nil
	}
	return func(signal agent.TargetHoneypotSignal) (agent.TargetHoneypotReportResult, error) {
		if signal.TaskID != taskID || signal.IntentID <= 0 || signal.AssetID <= 0 {
			return agent.TargetHoneypotReportResult{}, errors.New("目标侧蜜罐线索上下文无效")
		}
		switch signal.Signal {
		case "deception_fingerprint", "interaction_trap", "malicious_file_delivery", "inconsistent_service":
		default:
			return agent.TargetHoneypotReportResult{}, errors.New("目标侧蜜罐线索分类无效")
		}
		switch signal.Confidence {
		case "low", "medium", "high":
		default:
			return agent.TargetHoneypotReportResult{}, errors.New("目标侧蜜罐线索置信度无效")
		}
		confidence := signal.Confidence
		if !preserveHighConfidence && confidence == "high" {
			confidence = "medium"
		}
		input := db.TaskTargetHoneypotInput{
			TaskID: taskID, AssetID: signal.AssetID, IntentID: signal.IntentID,
			Port:   signal.Port,
			Scheme: signal.Scheme,
			Source: source, Signal: signal.Signal, Confidence: confidence,
		}
		if agent.AutomaticTargetHoneypotAvoidanceApplies(input.Confidence) {
			result, avoidErr := s.avoidTaskTargetHoneypot(task, taskID, s.m.pg, input, "automatic_medium_or_high_confidence_signal")
			if avoidErr != nil {
				return agent.TargetHoneypotReportResult{}, avoidErr
			}
			return targetHoneypotReportResult(result), avoidErr
		}
		decision, recordErr := s.m.pg.RecordTaskTargetHoneypotWithDecision(input)
		if recordErr != nil {
			return agent.TargetHoneypotReportResult{}, recordErr
		}
		if decision.EndpointCorroborated {
			input = corroboratedTargetHoneypotInput(input)
			result, avoidErr := s.avoidTaskTargetHoneypot(task, taskID, s.m.pg, input, "automatic_corroborated_independent_evidence")
			return targetHoneypotReportResult(result), avoidErr
		}
		s.skipFindingNotificationsForTargetHoneypot(taskID, input)
		return agent.TargetHoneypotReportResult{Status: db.TaskTargetHoneypotStatusSuspected}, nil
	}
}

// corroboratedTargetHoneypotInput records the control-plane conclusion, rather
// than attributing the automatic stop-loss to either contributing observation.
func corroboratedTargetHoneypotInput(input db.TaskTargetHoneypotInput) db.TaskTargetHoneypotInput {
	input.IntentID = 0
	input.Source = "aggregator"
	input.Signal = "corroborated_behavior"
	input.Confidence = "medium"
	return input
}

func targetHoneypotReportResult(result *db.TaskTargetHoneypotIsolation) agent.TargetHoneypotReportResult {
	if result == nil || result.Risk == nil {
		return agent.TargetHoneypotReportResult{}
	}
	return agent.TargetHoneypotReportResult{
		Status:                    result.Risk.Status,
		AutomaticAvoidanceApplied: result.AvoidanceApplied,
	}
}

func corroboratesTargetHoneypotSignal(previous *db.TaskTargetHoneypot, current db.TaskTargetHoneypotInput) bool {
	return db.CorroboratesTaskTargetHoneypotSignal(previous, current)
}

// targetHoneypotHTTPDetectionReporter turns an isolated Runner's fixed result
// into a task-local assessment only after exact intent-asset resolution. The
// detector never contributes target body, headers or request content.
func (s *Server) targetHoneypotHTTPDetectionReporter(task *Task) agent.TargetHoneypotHTTPDetectionReporter {
	reportSignal := s.targetHoneypotSignalReporterWithSource(task, "detector", true)
	if task == nil || reportSignal == nil {
		return nil
	}
	taskID, err := parseTaskID(task.ID)
	if err != nil {
		log.Printf("[target-honeypot] 无法为任务 %q 配置 Runner HTTP 检测: %v", task.ID, err)
		return nil
	}
	return func(detection agent.TargetHoneypotHTTPDetection) (agent.TargetHoneypotReportResult, error) {
		if detection.TaskID != taskID || detection.IntentID <= 0 {
			return agent.TargetHoneypotReportResult{}, errors.New("Runner HTTP 蜜罐检测上下文无效")
		}
		assetID, matched, err := s.m.Assets().MatchIntentTargetURL(taskID, detection.IntentID, detection.TargetURL)
		if err != nil {
			return agent.TargetHoneypotReportResult{}, err
		}
		if !matched {
			return agent.TargetHoneypotReportResult{}, errors.New("Runner HTTP 蜜罐信号未匹配到当前 Intent 已锚定资产")
		}
		port, err := targetHoneypotPort(detection.TargetURL)
		if err != nil {
			return agent.TargetHoneypotReportResult{}, err
		}
		targetURL, err := url.Parse(detection.TargetURL)
		if err != nil {
			return agent.TargetHoneypotReportResult{}, err
		}
		return reportSignal(agent.TargetHoneypotSignal{
			TaskID: taskID, IntentID: detection.IntentID, AssetID: assetID,
			Port: port, Scheme: strings.ToLower(targetURL.Scheme),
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

// avoidTaskTargetHoneypot applies a durable task-local stop-loss to one service endpoint.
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
	if result.AvoidanceApplied {
		if _, err := pg.AppendTaskSecurityEvent(db.TaskSecurityEventInput{
			TaskID: taskID, Source: "target_asset", EventType: "target_honeypot_avoided", Severity: "warning", Detail: "classification=" + classification,
		}); err != nil {
			log.Printf("[honeypot-avoidance] task %d 写入规避审计事件失败: %v", taskID, err)
		}
		s.skipFindingNotificationsForTargetHoneypot(taskID, input)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := pg.AddNotificationEvent(ctx, notify.EventTaskHoneypotDetected, 0, notify.Snapshot{
			Kind:      notify.EventTaskHoneypotDetected,
			TaskID:    taskID,
			Name:      "已识别目标蜜罐并规避",
			VulnClass: "目标蜜罐规避",
			Severity:  "critical",
			Summary:   "该服务端点已自动规避，后续漏洞通知与报告已抑制；处置记录见任务安全事件。",
			AssetIDs:  []int64{input.AssetID},
		}); err != nil {
			log.Printf("[honeypot-avoidance] task %d 登记蜜罐通知失败: %v", taskID, err)
		}
	}
	task.Notify()
	return result, nil
}

func (s *Server) skipFindingNotificationsForTargetHoneypot(taskID int64, input db.TaskTargetHoneypotInput) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := s.m.pg.SkipFindingNotificationsForTargetHoneypot(ctx, taskID, input.AssetID, input.Port, input.Scheme); err != nil {
		log.Printf("[honeypot-avoidance] task %d 取消活动蜜罐端点漏洞通知失败: %v", taskID, err)
	}
}

func (s *Server) avoidTaskTargetHoneypotAssetBehaviorCluster(task *Task, taskID int64, pg *db.DB, input db.TaskTargetHoneypotInput) (bool, bool, error) {
	if task == nil || pg == nil {
		return false, false, errors.New("目标侧蜜罐行为聚集规避上下文无效")
	}
	results, triggered, err := pg.AvoidTaskTargetHoneypotAssetBehaviorCluster(taskID, input.AssetID)
	if err != nil || !triggered {
		return false, false, err
	}
	applied := false
	assetIDs := make([]int64, 0, len(results))
	seenAssetIDs := make(map[int64]struct{}, len(results))
	for _, result := range results {
		if result == nil || result.Risk == nil || !result.AvoidanceApplied || result.Risk.Port == nil {
			continue
		}
		applied = true
		if _, exists := seenAssetIDs[result.Risk.AssetID]; !exists {
			seenAssetIDs[result.Risk.AssetID] = struct{}{}
			assetIDs = append(assetIDs, result.Risk.AssetID)
		}
		if _, err := pg.AppendTaskSecurityEvent(db.TaskSecurityEventInput{
			TaskID: taskID, Source: "target_asset", EventType: "target_honeypot_avoided", Severity: "warning", Detail: "classification=asset_behavior_cluster",
		}); err != nil {
			log.Printf("[honeypot-avoidance] task %d 写入跨服务规避审计事件失败: %v", taskID, err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if _, err := pg.SkipFindingNotificationsForTargetHoneypot(ctx, taskID, result.Risk.AssetID, *result.Risk.Port, result.Risk.Scheme); err != nil {
			log.Printf("[honeypot-avoidance] task %d 取消跨服务蜜罐漏洞通知失败: %v", taskID, err)
		}
		cancel()
	}
	if applied {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if _, err := pg.AddNotificationEvent(ctx, notify.EventTaskHoneypotDetected, 0, notify.Snapshot{
			Kind:      notify.EventTaskHoneypotDetected,
			TaskID:    taskID,
			Name:      "已识别多服务蜜罐并自动规避",
			VulnClass: "目标蜜罐规避",
			Severity:  "critical",
			Summary:   "同一任务范围内的主机在多个服务端点出现相互印证的行为异常，系统已自动规避有风险证据的端点，并抑制该主机的漏洞报告。",
			AssetIDs:  assetIDs,
		}); err != nil {
			log.Printf("[honeypot-avoidance] task %d 登记跨服务蜜罐通知失败: %v", taskID, err)
		}
		cancel()
		task.Notify()
	}
	return true, applied, nil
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

func taskTargetHoneypotAssetLabel(asset *db.Asset) string {
	if asset == nil {
		return ""
	}
	if strings.TrimSpace(asset.URL) != "" {
		if parsed, err := url.Parse(strings.TrimSpace(asset.URL)); err == nil && parsed.Hostname() != "" {
			return parsed.Hostname()
		}
	}
	for _, value := range []string{asset.Domain, asset.IP, asset.RootDomain, asset.AppName, asset.BundleID, asset.ServiceName} {
		if value = strings.TrimSpace(value); value != "" {
			return value
		}
	}
	return assetLabel(asset)
}

// taskTargetHoneypots exposes task-private target-side assessments. It is separate
// from task security events because a suspicious target is not evidence that the
// local execution environment has been compromised.
func (s *Server) taskTargetHoneypots(w http.ResponseWriter, r *http.Request) {
	task, taskID, pg, ok := s.targetHoneypotTask(w, r)
	if !ok {
		return
	}
	page, size, offset, err := taskCollectionPage(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	assetIDs, err := taskCollectionAssetIDs(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	search, err := taskCollectionSearch(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	risks, total, err := pg.ListTaskTargetHoneypotsSearchPage(taskID, assetIDs, offset, size, search)
	if err != nil {
		writeTaskTargetHoneypotError(w, err)
		return
	}
	if risks == nil {
		risks = []*db.TaskTargetHoneypot{}
	}
	riskAssetIDs := make([]int64, 0, len(risks))
	for _, risk := range risks {
		riskAssetIDs = append(riskAssetIDs, risk.AssetID)
	}
	assets, err := s.m.Assets().GetByIDsInScope(taskID, riskAssetIDs)
	if err != nil {
		writeTaskTargetHoneypotError(w, err)
		return
	}
	assetLabels := make(map[int64]string, len(assets))
	for _, asset := range assets {
		assetLabels[asset.ID] = taskTargetHoneypotAssetLabel(asset)
	}
	items := make([]taskTargetHoneypotDTO, 0, len(risks))
	for _, risk := range risks {
		items = append(items, taskTargetHoneypotDTO{
			TaskTargetHoneypot: risk,
			AssetLabel:         assetLabels[risk.AssetID],
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"honeypot_avoidance_enabled": task.AntiHoneypotEnabled,
		"enabled":                    task.AntiHoneypotEnabled, // 兼容旧客户端
		"items":                      items,
		"page":                       page,
		"size":                       size,
		"total":                      total,
	})
}

// reportTaskTargetHoneypot accepts a fixed-category signal and requires an exact
// service endpoint. Callers cannot provide raw target data or arbitrary rules.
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
		Scheme:     req.Scheme,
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
		"blocked_intents":  []int64{},
		"stopping_intents": []int64{},
	})
}

// isolateTaskTargetHoneypot confirms the operator review and persists an exact
// task-local service endpoint rule.
func (s *Server) isolateTaskTargetHoneypot(w http.ResponseWriter, r *http.Request) {
	task, taskID, pg, ok := s.targetHoneypotTask(w, r)
	if !ok {
		return
	}
	if !task.AntiHoneypotEnabled {
		writeErr(w, http.StatusConflict, "该任务未启用蜜罐识别与规避，不能隔离目标服务")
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
	if _, err := pg.AppendTaskSecurityEvent(db.TaskSecurityEventInput{
		TaskID: taskID, Source: "target_asset", EventType: "target_honeypot_isolated", Severity: "warning", Detail: "classification=operator_confirmed",
	}); err != nil {
		log.Printf("[honeypot-avoidance] task %d 写入分类审计事件失败: %v", taskID, err)
	}
	task.Notify()
	writeJSON(w, http.StatusOK, map[string]any{
		"risk":             result.Risk,
		"blocked_intents":  []int64{},
		"stopping_intents": []int64{},
	})
}

// resolveTaskTargetHoneypot turns off only the endpoint rule linked to this risk.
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
