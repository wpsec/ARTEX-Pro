package server

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/wpsec/ARTEX-local/db"
	"github.com/wpsec/ARTEX-local/honeypotrules"
	"github.com/wpsec/ARTEX-local/notify"
	"github.com/wpsec/ARTEX-local/sandbox"
)

const maxSandboxEgressPolicyRequestBytes = 4 << 10

func sandboxEgressPolicyRoute(path string) bool {
	switch path {
	case "/api/internal/sandbox-egress/health", "/api/internal/sandbox-egress/authorize", "/api/internal/sandbox-egress/denied", "/api/internal/sandbox-egress/network-pool", "/api/internal/sandbox-egress/honeypot":
		return true
	default:
		return false
	}
}

func (s *Server) authorizeSandboxNetworkPool(w http.ResponseWriter, r *http.Request) {
	if !s.sandboxEgressAuthorized(r) {
		writeErr(w, http.StatusUnauthorized, "未授权")
		return
	}
	if s == nil || s.m == nil || s.m.Assets() == nil || s.m.PG() == nil {
		writeErr(w, http.StatusServiceUnavailable, "数据源不可用")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxSandboxEgressPolicyRequestBytes)
	var request sandbox.EgressNetworkPoolRequest
	if err := decode(r, &request); err != nil || request.TaskID <= 0 {
		writeErr(w, http.StatusBadRequest, "请求格式无效")
		return
	}
	if task, ok := s.m.Task(strconv.FormatInt(request.TaskID, 10)); ok && db.IsTaskStopState(task.lifecycleSnapshot().Status) {
		writeJSON(w, http.StatusOK, sandbox.EgressPolicyResponse{Allowed: false, Reason: "任务正在停止或已停止"})
		return
	}
	pool, err := netip.ParsePrefix(strings.TrimSpace(request.Subnet))
	if err != nil || !pool.Addr().Is4() || pool != pool.Masked() {
		writeErr(w, http.StatusBadRequest, "任务网桥地址池无效")
		return
	}
	overlaps, err := s.m.Assets().TaskSandboxNetworkOverlaps(r.Context(), request.TaskID, pool.String())
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "任务地址池冲突检查失败")
		return
	}
	writeJSON(w, http.StatusOK, sandbox.EgressPolicyResponse{Allowed: !overlaps})
}

// sandboxEgressPolicyHealth is intentionally separate from the unauthenticated
// public health route. The shared gateway must prove its control-plane identity
// before a Supervisor can create isolated task containers.
func (s *Server) sandboxEgressPolicyHealth(w http.ResponseWriter, r *http.Request) {
	if !s.sandboxEgressAuthorized(r) {
		writeErr(w, http.StatusUnauthorized, "未授权")
		return
	}
	if s == nil || s.m == nil || s.m.Assets() == nil || s.m.PG() == nil {
		writeErr(w, http.StatusServiceUnavailable, "数据源不可用")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ready": true})
}

// authorizeSandboxEgress applies endpoint avoidance and configured asset rules.
// Task scope is handled before execution; this connection-level check must not
// second-guess normal probing, port discovery, or toolchain behavior.
func (s *Server) authorizeSandboxEgress(w http.ResponseWriter, r *http.Request) {
	if !s.sandboxEgressAuthorized(r) {
		writeErr(w, http.StatusUnauthorized, "未授权")
		return
	}
	if s == nil || s.m == nil || s.m.Assets() == nil || s.m.PG() == nil {
		writeErr(w, http.StatusServiceUnavailable, "数据源不可用")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxSandboxEgressPolicyRequestBytes)
	var request sandbox.EgressPolicyRequest
	if err := decode(r, &request); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式无效")
		return
	}
	host, err := normalizeSandboxEgressHost(request.Host)
	if err != nil || request.TaskID <= 0 || request.IntentID < 0 || request.Port < 1 || request.Port > 65535 || (request.Scheme != "http" && request.Scheme != "https" && request.Scheme != "tcp") {
		writeJSON(w, http.StatusOK, sandbox.EgressPolicyResponse{Allowed: false, Reason: "请求目标无效"})
		return
	}
	safeTargetPath := db.SanitizeEgressTargetPath(request.TargetPath)
	if (request.TargetPath != "" && safeTargetPath != request.TargetPath) || (request.Scheme == "tcp" && request.TargetPath != "") ||
		(request.TargetFingerprint != "" && (request.TargetPath == "" || !db.IsValidEgressTargetFingerprint(request.TargetFingerprint))) {
		writeJSON(w, http.StatusOK, sandbox.EgressPolicyResponse{Allowed: false, Reason: "请求路径无效"})
		return
	}
	request.Host = host
	task, taskFound := s.m.Task(strconv.FormatInt(request.TaskID, 10))
	if !taskFound || task == nil || db.IsTaskStopState(task.lifecycleSnapshot().Status) {
		writeJSON(w, http.StatusOK, sandbox.EgressPolicyResponse{Allowed: false, Reason: "任务不存在或已结束"})
		return
	}
	if task.AntiHoneypotEnabled {
		avoided, err := s.m.Assets().TargetHoneypotAvoidedAtEndpoint(request.TaskID, request.Host, request.Port, request.Scheme)
		if err != nil {
			writeErr(w, http.StatusServiceUnavailable, "蜜罐规避状态读取失败")
			return
		}
		if avoided {
			s.writeSandboxEgressDenied(request.TaskID, request.IntentID, "target_honeypot", "", request.Host, request.Port, "")
			writeJSON(w, http.StatusOK, sandbox.EgressPolicyResponse{Allowed: false, Reason: "该服务端点已自动规避，停止对此端点的请求并转向其他授权目标"})
			return
		}
	}
	globalBlock, err := s.m.Assets().ListAssetInterceptRules()
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "拦截规则读取失败")
		return
	}
	taskBlock, taskAllow, err := s.m.Assets().TaskInterceptRulesSplit(request.TaskID)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "任务拦截规则读取失败")
		return
	}
	blockRules := append(globalBlock, taskBlock...)
	var domains, ips []string
	addEndpoint := func(host string) {
		if ip := net.ParseIP(host); ip != nil {
			ips = append(ips, ip.String())
		} else {
			domains = append(domains, db.DomainKey(host))
		}
	}
	addEndpoint(request.Host)
	if decision := sandboxEgressAssetGate(blockRules, taskAllow, domains, ips, nil, request); !decision.Allowed {
		s.writeSandboxEgressDenied(request.TaskID, request.IntentID, "intercept", "", request.Host, request.Port, "")
		writeJSON(w, http.StatusOK, sandbox.EgressPolicyResponse{Allowed: false, Reason: "目标被任务拦截规则阻断"})
		return
	}
	targetAsset := false
	if task.AntiHoneypotEnabled {
		at := time.Now()
		intentID := request.IntentID
		if intentID > 0 && (request.Scheme == "http" || request.Scheme == "https") {
			targetURL := request.Scheme + "://" + net.JoinHostPort(request.Host, strconv.Itoa(request.Port)) + "/"
			_, matchedTargetAsset, err := s.m.Assets().MatchIntentTargetURL(request.TaskID, intentID, targetURL)
			if err != nil {
				log.Printf("[sandbox-egress] task %d intent %d 目标端点关联失败: %v", request.TaskID, intentID, err)
			} else {
				targetAsset = matchedTargetAsset
			}
		}
		if !targetAsset {
			activities, err := s.m.PG().TaskEgressActivityMatches(request.TaskID, request.Host, request.Port, at)
			var direct db.TaskEgressActivityMatch
			var hasDirect bool
			if err != nil {
				log.Printf("[sandbox-egress] task %d Worker 请求关联失败: %v", request.TaskID, err)
			} else if direct, hasDirect = db.DirectTaskEgressWorkerRequest(activities, at, intentID); hasDirect {
				if intentID == 0 {
					intentID = direct.NodeID
				}
				if intentID > 0 && request.Scheme != "tcp" {
					targetURL := request.Scheme + "://" + net.JoinHostPort(request.Host, strconv.Itoa(request.Port)) + "/"
					_, targetAsset, err = s.m.Assets().MatchIntentTargetURL(request.TaskID, intentID, targetURL)
					if err != nil {
						log.Printf("[sandbox-egress] task %d intent %d 目标端点关联失败: %v", request.TaskID, intentID, err)
						targetAsset = false
					}
				}
			}
			if hasDirect && intentID > 0 && !targetAsset && request.TargetPath != "" && direct.Path == request.TargetPath &&
				db.IsValidEgressTargetFingerprint(request.TargetFingerprint) && direct.TargetFingerprint == request.TargetFingerprint {
				induced, err := s.m.PG().TaskEgressDestinationInducedByTargetResponse(request.TaskID, intentID, direct.Worker, request.Host, request.Port, request.TargetPath, request.TargetFingerprint, at)
				if err != nil {
					log.Printf("[sandbox-egress] task %d intent %d 目标诱导关联失败: %v", request.TaskID, intentID, err)
				} else if induced {
					s.writeSandboxEgressDenied(request.TaskID, intentID, "target_induced_external", "", request.Host, request.Port, request.TargetPath)
					writeJSON(w, http.StatusOK, sandbox.EgressPolicyResponse{Allowed: false, Reason: "蜜罐目标响应诱导访问该外部服务，出口已阻止"})
					return
				}
			}
		}
	}
	writeJSON(w, http.StatusOK, sandbox.EgressPolicyResponse{
		Allowed:        true,
		DetectHoneypot: task.AntiHoneypotEnabled,
		TargetAsset:    targetAsset,
	})
}

func (s *Server) reportSandboxEgressHoneypot(w http.ResponseWriter, r *http.Request) {
	if !s.sandboxEgressAuthorized(r) {
		writeErr(w, http.StatusUnauthorized, "未授权")
		return
	}
	if s == nil || s.m == nil || s.m.PG() == nil || s.m.Assets() == nil {
		writeErr(w, http.StatusServiceUnavailable, "数据源不可用")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxSandboxEgressPolicyRequestBytes)
	var report sandbox.EgressHoneypotReport
	if err := decode(r, &report); err != nil {
		writeErr(w, http.StatusBadRequest, "蜜罐检测结果无效")
		return
	}
	host, err := normalizeSandboxEgressHost(report.Host)
	if err != nil || report.TaskID <= 0 || report.IntentID < 0 || report.Port < 1 || report.Port > 65535 || (report.Scheme != "http" && report.Scheme != "https") || !validSandboxEgressHoneypotReport(report) {
		writeErr(w, http.StatusBadRequest, "蜜罐检测结果无效")
		return
	}
	report.Host = host
	task, ok := s.m.Task(strconv.FormatInt(report.TaskID, 10))
	if !ok || task == nil || !task.AntiHoneypotEnabled {
		writeErr(w, http.StatusConflict, "任务未启用蜜罐识别与规避")
		return
	}
	allowed, _, err := s.m.Assets().TaskExecutionTargetMatch(r.Context(), report.TaskID, report.Host)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "任务授权范围检查失败")
		return
	}
	if !allowed {
		writeErr(w, http.StatusForbidden, "蜜罐检测目标不在任务授权范围内")
		return
	}
	targetURL := report.Scheme + "://" + net.JoinHostPort(report.Host, strconv.Itoa(report.Port)) + "/"
	assetID, matched, err := s.m.Assets().MatchTaskTargetAuthority(report.TaskID, targetURL)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "任务资产匹配失败")
		return
	}
	if !matched {
		if _, err := s.m.PG().AppendTaskSecurityEvent(db.TaskSecurityEventInput{
			TaskID: report.TaskID, IntentID: report.IntentID, Source: "target_asset", EventType: "target_honeypot_unmapped", Severity: "warning",
			Detail: "classification=" + report.Signal + "/confidence=" + report.Confidence,
		}); err != nil {
			log.Printf("[target-honeypot] task %d 保存未匹配检测事件失败: %v", report.TaskID, err)
			writeErr(w, http.StatusServiceUnavailable, "蜜罐检测事件保存失败")
			return
		}
		task.Notify()
		w.WriteHeader(http.StatusNoContent)
		return
	}
	input := db.TaskTargetHoneypotInput{
		TaskID: report.TaskID, IntentID: report.IntentID, AssetID: assetID, Port: report.Port, Scheme: report.Scheme, Source: "detector",
		Signal: report.Signal, Confidence: report.Confidence,
	}
	if input.Confidence == "high" {
		if _, err := s.avoidTaskTargetHoneypot(task, report.TaskID, s.m.PG(), input, "high_confidence_"+input.Signal); err != nil {
			writeTaskTargetHoneypotError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	decision, err := s.m.PG().RecordTaskTargetHoneypotWithDecision(input)
	if err != nil {
		writeTaskTargetHoneypotError(w, err)
		return
	}
	if decision.Changed {
		task.Notify()
	}
	s.queueTargetHoneypotLLMAssessment(task, decision.Risk, nil)
	w.WriteHeader(http.StatusNoContent)
}

func validSandboxEgressHoneypotReport(report sandbox.EgressHoneypotReport) bool {
	validSignal := report.Signal == "deception_fingerprint" || report.Signal == "interaction_trap" || report.Signal == "malicious_file_delivery" || report.Signal == "inconsistent_service"
	validConfidence := report.Confidence == "low" || report.Confidence == "medium" || report.Confidence == "high"
	return validSignal && validConfidence
}

func (s *Server) recordSandboxEgressHardDeny(w http.ResponseWriter, r *http.Request) {
	if !s.sandboxEgressAuthorized(r) {
		writeErr(w, http.StatusUnauthorized, "未授权")
		return
	}
	if s == nil || s.m == nil || s.m.PG() == nil {
		writeErr(w, http.StatusServiceUnavailable, "数据源不可用")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxSandboxEgressPolicyRequestBytes)
	var report sandbox.EgressDenyReport
	if err := decode(r, &report); err != nil || report.TaskID <= 0 || report.IntentID < 0 || !validSandboxEgressDenyReport(report) {
		writeErr(w, http.StatusBadRequest, "请求格式无效")
		return
	}
	if (report.Host == "") != (report.Port == 0) || report.Port < 0 || report.Port > 65535 {
		writeErr(w, http.StatusBadRequest, "请求格式无效")
		return
	}
	if report.Host != "" {
		host, err := normalizeSandboxEgressHost(report.Host)
		if err != nil || host != report.Host || report.Port < 1 {
			writeErr(w, http.StatusBadRequest, "请求格式无效")
			return
		}
	}
	safePath := ""
	if report.Category != "honeypot_rule" && report.Category != "target_induced_external" && report.TargetPath != "" {
		writeErr(w, http.StatusBadRequest, "请求格式无效")
		return
	}
	safePath = db.SanitizeEgressTargetPath(report.TargetPath)
	if report.TargetPath != "" && safePath == "" {
		writeErr(w, http.StatusBadRequest, "请求格式无效")
		return
	}
	audited := s.writeSandboxEgressDenied(report.TaskID, report.IntentID, report.Category, report.RuleID, report.Host, report.Port, safePath)
	if audited && report.Category == "honeypot_rule" {
		rule, _ := honeypotrules.Lookup(report.RuleID)
		endpoint := net.JoinHostPort(report.Host, strconv.Itoa(report.Port))
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		if _, err := s.m.PG().AddNotificationEvent(ctx, notify.EventTaskHoneypotDetected, 0, notify.Snapshot{
			Kind:      notify.EventTaskHoneypotDetected,
			TaskID:    report.TaskID,
			Name:      "已识别蜜罐捕获特征并规避",
			VulnClass: "目标蜜罐规避",
			Severity:  "critical",
			Summary:   "原因：" + rule.Reason + "；已阻止访问服务 " + endpoint + "。",
		}); err != nil {
			log.Printf("[sandbox-egress] task %d 登记蜜罐通知失败: %v", report.TaskID, err)
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func validSandboxEgressDenyReport(report sandbox.EgressDenyReport) bool {
	switch report.Category {
	case "protected_destination":
		return report.RuleID == ""
	case "honeypot_rule":
		if report.Host == "" || report.Port < 1 || report.Port > 65535 {
			return false
		}
		_, ok := honeypotrules.Lookup(report.RuleID)
		return ok
	case "target_induced_external":
		return report.RuleID == "" && report.Host != "" && report.Port >= 1 && report.Port <= 65535
	default:
		return false
	}
}

func (s *Server) sandboxEgressAuthorized(r *http.Request) bool {
	if s == nil || strings.TrimSpace(s.sandboxEgressPolicyToken) == "" {
		return false
	}
	const prefix = "Bearer "
	value := r.Header.Get("Authorization")
	if !strings.HasPrefix(value, prefix) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(strings.TrimPrefix(value, prefix)), []byte(s.sandboxEgressPolicyToken)) == 1
}

func normalizeSandboxEgressHost(value string) (string, error) {
	value = strings.Trim(strings.TrimSpace(strings.ToLower(value)), "[]")
	if value == "" || strings.ContainsAny(value, "/\\@") {
		return "", errors.New("host is invalid")
	}
	if ip := net.ParseIP(value); ip != nil {
		return ip.String(), nil
	}
	if strings.HasSuffix(value, ".") {
		value = strings.TrimSuffix(value, ".")
	}
	domain := db.DomainKey(value)
	if domain == "" || domain != value {
		return "", errors.New("host is invalid")
	}
	return domain, nil
}

func (s *Server) writeSandboxEgressDenied(taskID, intentID int64, category, ruleID, host string, port int, targetPath string) bool {
	if taskID <= 0 || s == nil || s.m == nil || s.m.PG() == nil {
		return false
	}
	detail := "category=" + category
	if category == "honeypot_rule" {
		if _, ok := honeypotrules.Lookup(ruleID); !ok {
			return false
		}
		detail += "/rule_id=" + ruleID
	}
	if category == "honeypot_rule" || category == "target_induced_external" {
		if safePath := db.SanitizeEgressTargetPath(targetPath); safePath != "" {
			detail += "/path_b64=" + base64.RawURLEncoding.EncodeToString([]byte(safePath))
		}
	}
	if normalized, err := normalizeSandboxEgressHost(host); err == nil && normalized == host && len(host) <= 253 && port >= 1 && port <= 65535 {
		detail += "/host=" + host + "/port=" + strconv.Itoa(port)
	}
	if _, err := s.m.PG().AppendTaskSecurityEvent(db.TaskSecurityEventInput{
		TaskID: taskID, IntentID: intentID, Source: "sandbox_egress", EventType: "sandbox_egress_denied", Severity: "warning", Detail: detail,
	}); err != nil {
		// A denial remains fail-closed even if the audit datastore is temporarily unavailable.
		log.Printf("[sandbox-egress] task %d 写入拒绝审计事件失败: %v", taskID, err)
		return false
	}
	return true
}

// A TCP or TLS tunnel has no path. Reject it when an exact URL block shares its
// authority, otherwise opening a socket could bypass asset containment.
func sandboxEgressAssetGate(block, allow []db.AssetInterceptRule, domains, ips, serviceURLs []string, request sandbox.EgressPolicyRequest) db.AssetGateDecision {
	if len(serviceURLs) == 0 {
		serviceURLs = []string{request.Scheme + "://" + net.JoinHostPort(request.Host, strconv.Itoa(request.Port))}
	}
	if request.Scheme == "tcp" || request.Scheme == "https" {
		for _, rule := range block {
			if !rule.Enabled || rule.Kind != "exact_url" {
				continue
			}
			u, err := url.Parse(strings.TrimSpace(rule.Pattern))
			if err != nil || u.Hostname() == "" {
				continue
			}
			for _, serviceURL := range serviceURLs {
				service, parseErr := url.Parse(serviceURL)
				if parseErr != nil {
					continue
				}
				host, hostErr := normalizeSandboxEgressHost(u.Hostname())
				serviceHost, serviceErr := normalizeSandboxEgressHost(service.Hostname())
				if hostErr != nil || serviceErr != nil || host != serviceHost {
					continue
				}
				port := u.Port()
				if port == "" && u.Scheme == "http" {
					port = "80"
				}
				if port == "" && u.Scheme == "https" {
					port = "443"
				}
				if port == service.Port() || (service.Port() == "" && port == strconv.Itoa(request.Port)) {
					return db.AssetGateDecision{Allowed: false, Reason: rule.Reason()}
				}
			}
		}
	}
	return db.EvaluateAssetGate(block, allow, domains, ips, serviceURLs)
}
