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
	case "/api/internal/sandbox-egress/health", "/api/internal/sandbox-egress/authorize", "/api/internal/sandbox-egress/denied", "/api/internal/sandbox-egress/network-pool":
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
	if s == nil || s.m == nil || s.m.Assets() == nil {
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
	if s == nil || s.m == nil || s.m.Assets() == nil {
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
	if s == nil || s.m == nil || s.m.Assets() == nil {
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
	if err != nil || request.TaskID <= 0 || request.Port < 1 || request.Port > 65535 || (request.Scheme != "http" && request.Scheme != "https" && request.Scheme != "tcp") {
		writeJSON(w, http.StatusOK, sandbox.EgressPolicyResponse{Allowed: false, Reason: "请求目标无效"})
		return
	}
	request.Host = host
	allowed, reason, err := s.m.Assets().TaskExecutionTargetMatch(r.Context(), request.TaskID, request.Host)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "任务授权范围检查失败")
		return
	}
	if !allowed {
		s.writeSandboxEgressDenied(request.TaskID, "scope")
		writeJSON(w, http.StatusOK, sandbox.EgressPolicyResponse{Allowed: false, Reason: "未命中任务授权范围"})
		return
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
	if ip := net.ParseIP(request.Host); ip != nil {
		ips = []string{ip.String()}
	} else {
		domains = []string{db.DomainKey(request.Host)}
	}
	serviceURL := request.Scheme + "://" + net.JoinHostPort(request.Host, strconv.Itoa(request.Port))
	if decision := sandboxEgressAssetGate(blockRules, taskAllow, domains, ips, serviceURL, request); !decision.Allowed {
		s.writeSandboxEgressDenied(request.TaskID, "intercept")
		writeJSON(w, http.StatusOK, sandbox.EgressPolicyResponse{Allowed: false, Reason: "目标被任务拦截规则阻断"})
		return
	}
	writeJSON(w, http.StatusOK, sandbox.EgressPolicyResponse{Allowed: true, Reason: reason})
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
	s.writeSandboxEgressDenied(report.TaskID, report.Category)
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

func (s *Server) writeSandboxEgressDenied(taskID int64, category string) {
	if taskID <= 0 || s == nil || s.m == nil || s.m.PG() == nil {
		return
	}
	if _, err := s.m.PG().AppendTaskSecurityEvent(db.TaskSecurityEventInput{
		TaskID: taskID, Source: "sandbox_egress", EventType: "sandbox_egress_denied", Severity: "warning", Detail: "category=" + category,
	}); err != nil {
		// A denial remains fail-closed even if the audit datastore is temporarily unavailable.
		log.Printf("[sandbox-egress] task %d 写入拒绝审计事件失败: %v", taskID, err)
	}
}

// A TCP or TLS tunnel has no path. Reject it when an exact URL block shares its
// authority, otherwise opening a socket could bypass asset containment.
func sandboxEgressAssetGate(block, allow []db.AssetInterceptRule, domains, ips []string, serviceURL string, request sandbox.EgressPolicyRequest) db.AssetGateDecision {
	if request.Scheme == "tcp" || request.Scheme == "https" {
		for _, rule := range block {
			if !rule.Enabled || rule.Kind != "exact_url" {
				continue
			}
			u, err := url.Parse(strings.TrimSpace(rule.Pattern))
			if err != nil || u.Hostname() == "" {
				continue
			}
			host, err := normalizeSandboxEgressHost(u.Hostname())
			if err != nil || host != request.Host {
				continue
			}
			port := u.Port()
			if port == "" && u.Scheme == "http" {
				port = "80"
			}
			if port == "" && u.Scheme == "https" {
				port = "443"
			}
			if port == strconv.Itoa(request.Port) {
				return db.AssetGateDecision{Allowed: false, Reason: rule.Reason()}
			}
		}
	}
	return db.EvaluateAssetGate(block, allow, domains, ips, []string{serviceURL})
}
