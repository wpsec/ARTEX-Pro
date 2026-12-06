package server

import (
	"crypto/subtle"
	"errors"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/wpsec/ARTEX-local/db"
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

// authorizeSandboxEgress performs the current task-boundary and interception
// checks for one proxy connection. It receives no Worker command, response body,
// Runner capability, LLM credential, or operator JWT.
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
	request.Host = host
	taskAuthorized, err := s.m.Assets().HasTaskCyberspaceAuthorization(r.Context(), request.TaskID)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "任务授权范围检查失败")
		return
	}
	if !taskAuthorized {
		s.writeSandboxEgressDenied(request.TaskID, request.IntentID, "scope", request.Host, request.Port)
		writeJSON(w, http.StatusOK, sandbox.EgressPolicyResponse{Allowed: false, Reason: "任务没有已确认的授权范围"})
		return
	}
	service, serviceScoped, serviceRestricted, serviceContextValid, err := s.sandboxEgressApprovedService(request)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "已批准服务画像读取失败")
		return
	}
	if !serviceContextValid {
		s.writeSandboxEgressDenied(request.TaskID, request.IntentID, "service_profile", request.Host, request.Port)
		writeJSON(w, http.StatusOK, sandbox.EgressPolicyResponse{Allowed: false, Reason: "当前意图无效"})
		return
	}
	trustedRuntimeInfrastructure, knownToolchainHost, err := s.m.PG().ToolchainDependencyDestinationAllowed(request.Host, request.Port, request.Scheme)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "工具链依赖出口策略读取失败")
		return
	}
	if serviceRestricted && !serviceScoped && !trustedRuntimeInfrastructure {
		if knownToolchainHost {
			s.writeSandboxEgressDenied(request.TaskID, request.IntentID, "toolchain_dependency_source_not_allowed", request.Host, request.Port)
			writeJSON(w, http.StatusOK, sandbox.EgressPolicyResponse{Allowed: false, Reason: "工具链依赖源未允许：请将客户端依赖源改为服务端配置的完整镜像主机名，并使用 HTTPS/443"})
			return
		}
		s.writeSandboxEgressDenied(request.TaskID, request.IntentID, "service_profile", request.Host, request.Port)
		writeJSON(w, http.StatusOK, sandbox.EgressPolicyResponse{Allowed: false, Reason: "未命中当前意图的已批准服务画像"})
		return
	}
	matchHost := request.Host
	if serviceScoped {
		matchHost = service.Host
	}
	var allowed bool
	var reason string
	if serviceScoped {
		allowed, reason, err = s.m.Assets().TaskCyberspaceExecutionTargetMatch(r.Context(), request.TaskID, matchHost)
	} else {
		allowed, reason, err = s.m.Assets().TaskExecutionTargetMatch(r.Context(), request.TaskID, matchHost)
	}
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "任务授权范围检查失败")
		return
	}
	if !allowed && serviceScoped && service.ConnectAddress != "" {
		allowed, reason, err = s.m.Assets().TaskCyberspaceExecutionTargetMatch(r.Context(), request.TaskID, service.ConnectAddress)
		if err != nil {
			writeErr(w, http.StatusServiceUnavailable, "服务连接地址授权范围检查失败")
			return
		}
	}
	runtimeInfrastructure := sandboxEgressRuntimeInfrastructureAllowed(allowed, serviceScoped, trustedRuntimeInfrastructure)
	if serviceRestricted && !serviceScoped && allowed {
		s.writeSandboxEgressDenied(request.TaskID, request.IntentID, "service_profile", request.Host, request.Port)
		writeJSON(w, http.StatusOK, sandbox.EgressPolicyResponse{Allowed: false, Reason: "未命中当前意图的已批准服务画像"})
		return
	}
	if !allowed && !runtimeInfrastructure {
		if knownToolchainHost {
			s.writeSandboxEgressDenied(request.TaskID, request.IntentID, "toolchain_dependency_source_not_allowed", request.Host, request.Port)
			writeJSON(w, http.StatusOK, sandbox.EgressPolicyResponse{Allowed: false, Reason: "工具链依赖源未允许：请将客户端依赖源改为服务端配置的完整镜像主机名，并使用 HTTPS/443"})
			return
		}
		s.writeSandboxEgressDenied(request.TaskID, request.IntentID, "scope", request.Host, request.Port)
		writeJSON(w, http.StatusOK, sandbox.EgressPolicyResponse{Allowed: false, Reason: "目标超出授权范围"})
		return
	}
	if runtimeInfrastructure {
		reason = "受控工具链基础设施"
	}
	task, taskFound := s.m.Task(strconv.FormatInt(request.TaskID, 10))
	if !runtimeInfrastructure && taskFound && task.AntiHoneypotEnabled {
		candidates := []string{request.Host}
		if serviceScoped {
			candidates = append(candidates, service.Host, service.ConnectAddress)
		}
		for _, candidate := range candidates {
			if candidate == "" {
				continue
			}
			avoided, err := s.m.Assets().TargetHoneypotAvoidedAtEndpoint(request.TaskID, candidate, request.Port, request.Scheme)
			if err != nil {
				writeErr(w, http.StatusServiceUnavailable, "蜜罐规避状态读取失败")
				return
			}
			if avoided {
				s.writeSandboxEgressDenied(request.TaskID, request.IntentID, "target_honeypot", request.Host, request.Port)
				writeJSON(w, http.StatusOK, sandbox.EgressPolicyResponse{
					Allowed: false,
					Reason:  "该服务端点已自动规避，停止对此端点的请求并转向其他授权目标",
				})
				return
			}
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
	serviceURLs := []string{}
	addEndpoint := func(host string) {
		if ip := net.ParseIP(host); ip != nil {
			ips = append(ips, ip.String())
		} else {
			domains = append(domains, db.DomainKey(host))
		}
		serviceURLs = append(serviceURLs, request.Scheme+"://"+net.JoinHostPort(host, strconv.Itoa(request.Port)))
	}
	if serviceScoped {
		addEndpoint(service.Host)
		if service.ConnectAddress != "" {
			addEndpoint(service.ConnectAddress)
		}
	} else {
		addEndpoint(request.Host)
	}
	gateAllowRules := taskAllow
	if runtimeInfrastructure {
		gateAllowRules = nil
	}
	if decision := sandboxEgressAssetGate(blockRules, gateAllowRules, domains, ips, serviceURLs, request); !decision.Allowed {
		s.writeSandboxEgressDenied(request.TaskID, request.IntentID, "intercept", request.Host, request.Port)
		writeJSON(w, http.StatusOK, sandbox.EgressPolicyResponse{Allowed: false, Reason: "目标被任务拦截规则阻断"})
		return
	}
	writeJSON(w, http.StatusOK, sandbox.EgressPolicyResponse{
		Allowed: true, Reason: reason,
		DetectHoneypot: !runtimeInfrastructure && taskFound && task.AntiHoneypotEnabled,
	})
}

// sandboxEgressRuntimeInfrastructureAllowed grants a control-plane-configured
// dependency exception only outside task scope and approved target services.
func sandboxEgressRuntimeInfrastructureAllowed(targetAuthorized, serviceScoped, configuredDependency bool) bool {
	return !targetAuthorized && !serviceScoped && configuredDependency
}

// sandboxEgressApprovedService resolves a capability-bound intent locally. It
// never accepts a profile selected by the Runner; only the persisted intent may
// widen a connection address to its approved virtual-host identity.
func (s *Server) sandboxEgressApprovedService(request sandbox.EgressPolicyRequest) (db.TaskCyberspaceApprovedService, bool, bool, bool, error) {
	if request.IntentID == 0 {
		return db.TaskCyberspaceApprovedService{}, false, false, true, nil
	}
	if s == nil || s.m == nil || s.m.PG() == nil {
		return db.TaskCyberspaceApprovedService{}, false, true, false, errors.New("task store is unavailable")
	}
	task, ok := s.m.Task(strconv.FormatInt(request.TaskID, 10))
	if !ok || task == nil || task.ExpID <= 0 {
		return db.TaskCyberspaceApprovedService{}, false, true, false, nil
	}
	store := task.Store
	if store == nil {
		store = s.m.PG().Exploration(task.ExpID)
	}
	intent, err := store.GetNode(request.IntentID)
	if err != nil {
		return db.TaskCyberspaceApprovedService{}, false, true, false, err
	}
	if intent == nil || intent.Kind != "intent" {
		return db.TaskCyberspaceApprovedService{}, false, true, false, nil
	}
	service, matched, restricted := sandboxEgressIntentService(intent, request)
	return service, matched, restricted, true, nil
}

// sandboxEgressIntentService keeps explicit approved-service mode fail-closed,
// while ordinary task intents keep the normal task scope and interception gates.
func sandboxEgressIntentService(intent *db.Node, request sandbox.EgressPolicyRequest) (db.TaskCyberspaceApprovedService, bool, bool) {
	profiles, restricted := db.TaskCyberspaceApprovedServices(intent)
	if !restricted {
		return db.TaskCyberspaceApprovedService{}, false, false
	}
	for _, profile := range profiles {
		if profile.Scheme != request.Scheme || profile.Port != request.Port {
			continue
		}
		if request.Host == profile.Host || request.Host == profile.ConnectAddress || request.Host == profile.HTTPHost {
			return profile, true, true
		}
	}
	return db.TaskCyberspaceApprovedService{}, false, true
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
			TaskID: report.TaskID, Source: "target_asset", EventType: "target_honeypot_unmapped", Severity: "warning",
			Detail: "classification=" + report.Signal + "; confidence=" + report.Confidence,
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
	if report.Confidence == "high" {
		if _, err := s.avoidTaskTargetHoneypot(task, report.TaskID, s.m.PG(), input, "automatic_high_confidence_signal"); err != nil {
			writeErr(w, http.StatusServiceUnavailable, "高置信蜜罐资产规避失败")
			return
		}
	} else {
		decision, err := s.m.PG().RecordTaskTargetHoneypotWithDecision(input)
		if err != nil {
			writeTaskTargetHoneypotError(w, err)
			return
		}
		if decision.EndpointCorroborated {
			input = corroboratedTargetHoneypotInput(input)
			if _, err := s.avoidTaskTargetHoneypot(task, report.TaskID, s.m.PG(), input, "automatic_corroborated_independent_evidence"); err != nil {
				writeErr(w, http.StatusServiceUnavailable, "中置信蜜罐资产规避失败")
				return
			}
		} else {
			task.Notify()
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func validSandboxEgressHoneypotReport(report sandbox.EgressHoneypotReport) bool {
	validSignal := report.Signal == "deception_fingerprint" || report.Signal == "interaction_trap" || report.Signal == "inconsistent_service"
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
	if err := decode(r, &report); err != nil || report.TaskID <= 0 || report.Category != "protected_destination" {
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
	s.writeSandboxEgressDenied(report.TaskID, 0, report.Category, report.Host, report.Port)
	w.WriteHeader(http.StatusNoContent)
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

func (s *Server) writeSandboxEgressDenied(taskID, intentID int64, category, host string, port int) {
	if taskID <= 0 || s == nil || s.m == nil || s.m.PG() == nil {
		return
	}
	detail := "category=" + category
	if normalized, err := normalizeSandboxEgressHost(host); err == nil && normalized == host && len(host) <= 253 && port >= 1 && port <= 65535 {
		detail += "/host=" + host + "/port=" + strconv.Itoa(port)
	}
	if _, err := s.m.PG().AppendTaskSecurityEvent(db.TaskSecurityEventInput{
		TaskID: taskID, IntentID: intentID, Source: "sandbox_egress", EventType: "sandbox_egress_denied", Severity: "warning", Detail: detail,
	}); err != nil {
		// A denial remains fail-closed even if the audit datastore is temporarily unavailable.
		log.Printf("[sandbox-egress] task %d 写入拒绝审计事件失败: %v", taskID, err)
	}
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
