package runner

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	maxHTTPResponse              = 1 << 20
	maxRunnerHTTPResponsePayload = 80 << 20
)

type activeHTTPRequest struct{ cancel context.CancelFunc }

// HTTPRequest is an already-rendered custom HTTP tool request. The capability
// binds every field that can affect the Runner's network behavior.
type HTTPRequest struct {
	Capability              string            `json:"capability"`
	EgressCapability        string            `json:"egress_capability,omitempty"`
	CaptureHoneypotEvidence bool              `json:"capture_honeypot_evidence,omitempty"`
	Method                  string            `json:"method"`
	URL                     string            `json:"url"`
	Headers                 map[string]string `json:"headers"`
	Body                    string            `json:"body"`
	TimeoutMS               int               `json:"timeout_ms"`
	Proxy                   string            `json:"proxy,omitempty"`
}

// HTTPResponse returns the same status and body shape as the existing custom
// HTTP tool while keeping transport failures out of control-plane execution.
type HTTPResponse struct {
	Status           int               `json:"status"`
	Body             string            `json:"body"`
	RedirectURL      string            `json:"redirect_url,omitempty"`
	IsError          bool              `json:"is_error"`
	Error            string            `json:"error,omitempty"`
	IntegrityEvent   *IntegrityEvent   `json:"integrity_event,omitempty"`
	HoneypotSignal   *HoneypotSignal   `json:"honeypot_signal,omitempty"`
	HoneypotSignals  []HoneypotSignal  `json:"honeypot_signals,omitempty"`
	HoneypotEvidence *HoneypotEvidence `json:"honeypot_evidence,omitempty"`
	HoneypotAvoided  bool              `json:"-"`
}

// HoneypotEvidence carries the original HTTP response bytes to the control
// plane when a fixed Runner rule finds a honeypot clue.
type HoneypotEvidence struct {
	Status        int                 `json:"status"`
	Headers       map[string][]string `json:"headers"`
	Body          []byte              `json:"body"`
	BodyTruncated bool                `json:"body_truncated"`
}

func (s *Server) httpRequest(w http.ResponseWriter, r *http.Request) {
	var request HTTPRequest
	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		httpError(w, "invalid HTTP request", http.StatusBadRequest)
		return
	}
	claim, err := verifyCapability(s.publicKey, request.Capability, time.Now())
	if err != nil || claim.Operation != operationHTTP {
		httpError(w, "invalid HTTP capability", http.StatusUnauthorized)
		return
	}
	requestHash, err := httpRequestHash(request)
	if err != nil || !capabilityBindsRequest(claim, requestHash) {
		httpError(w, "invalid HTTP capability", http.StatusUnauthorized)
		return
	}
	if !s.consume(claim, time.Now()) {
		httpError(w, "runner capability already used or revoked", http.StatusConflict)
		return
	}
	if event := s.integrityEvent(); event != nil {
		writeHTTPResponse(w, HTTPResponse{IntegrityEvent: event})
		return
	}
	requestCtx, cancel := context.WithCancel(r.Context())
	active := &activeHTTPRequest{cancel: cancel}
	if !s.trackHTTP(claim, active) {
		cancel()
		httpError(w, "runner capability already revoked", http.StatusConflict)
		return
	}
	defer func() {
		cancel()
		s.untrackHTTP(claim.TaskID, active)
	}()
	writeHTTPResponse(w, s.runHTTP(requestCtx, request))
}

func (s *Server) trackHTTP(claim Capability, request *activeHTTPRequest) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if cutoff := s.revoked[claim.TaskID]; cutoff >= claim.IssuedAt {
		return false
	}
	if s.activeHTTP[claim.TaskID] == nil {
		s.activeHTTP[claim.TaskID] = make(map[*activeHTTPRequest]struct{})
	}
	s.activeHTTP[claim.TaskID][request] = struct{}{}
	return true
}

func (s *Server) untrackHTTP(taskID int64, request *activeHTTPRequest) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if requests := s.activeHTTP[taskID]; requests != nil {
		delete(requests, request)
		if len(requests) == 0 {
			delete(s.activeHTTP, taskID)
		}
	}
}

func writeHTTPResponse(w http.ResponseWriter, response HTTPResponse) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(response)
}

func (s *Server) runHTTP(ctx context.Context, request HTTPRequest) HTTPResponse {
	method := strings.ToUpper(strings.TrimSpace(request.Method))
	if method == "" {
		method = http.MethodGet
	}
	target, err := url.Parse(strings.TrimSpace(request.URL))
	if err != nil || target.Scheme == "" || target.Host == "" || (target.Scheme != "http" && target.Scheme != "https") {
		return HTTPResponse{IsError: true, Error: "HTTP URL 必须是绝对 http 或 https 地址"}
	}
	timeout := 30 * time.Second
	if request.TimeoutMS > 0 {
		timeout = time.Duration(request.TimeoutMS) * time.Millisecond
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(runCtx, method, target.String(), strings.NewReader(request.Body))
	if err != nil {
		return HTTPResponse{IsError: true, Error: "构造 HTTP 请求失败"}
	}
	for key, value := range request.Headers {
		req.Header.Set(key, value)
	}
	// This header is reserved for the internal Sandbox boundary. A custom tool
	// must never be able to relay a caller-supplied value to an upstream service.
	req.Header.Del(EgressCapabilityHeader)
	proxyAddr := strings.TrimSpace(request.Proxy)
	proxyCA := ""
	egressCapability := ""
	if proxyAddr == "" {
		proxyAddr = s.proxyAddr
		proxyCA = s.proxyCA
		if s.egressCapabilityProxy {
			egressCapability = strings.TrimSpace(request.EgressCapability)
		}
	}
	if egressCapability != "" && proxyAddr != "" {
		req.Header.Set(EgressCapabilityHeader, egressCapability)
	}
	transport, err := runnerHTTPTransport(proxyAddr, proxyCA, egressCapability)
	if err != nil {
		return HTTPResponse{IsError: true, Error: "Runner HTTP 代理不可用"}
	}
	if proxyCA != "" {
		// TLS omits SNI for IP literals, while the recording proxy needs SNI to
		// issue a matching leaf certificate. Keep name verification by using a
		// stable internal DNS name derived from the authorized IP target.
		if serverName := runnerProxyServerName(target.Hostname()); serverName != "" {
			transport.TLSClientConfig = transport.TLSClientConfig.Clone()
			transport.TLSClientConfig.ServerName = serverName
		}
	}
	client := &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return HTTPResponse{IsError: true, Error: "HTTP 请求失败"}
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxHTTPResponse+1))
	if err != nil {
		return HTTPResponse{IsError: true, Error: "读取 HTTP 响应失败"}
	}
	bodyTruncated := len(body) > maxHTTPResponse
	if bodyTruncated {
		body = body[:maxHTTPResponse]
	}
	signals := DetectHTTPHoneypotSignalsForURL(target.String(), resp.Header, body)
	response := HTTPResponse{
		Status:          resp.StatusCode,
		Body:            string(body),
		RedirectURL:     resp.Header.Get("Location"),
		HoneypotSignals: signals,
	}
	if len(signals) > 0 {
		response.HoneypotSignal = &response.HoneypotSignals[0]
	}
	if len(signals) > 0 || request.CaptureHoneypotEvidence {
		response.HoneypotEvidence = &HoneypotEvidence{
			Status: resp.StatusCode, Headers: resp.Header.Clone(), Body: append([]byte(nil), body...), BodyTruncated: bodyTruncated,
		}
	}
	return response
}

func runnerProxyServerName(host string) string {
	ip := net.ParseIP(strings.TrimSpace(host))
	if ip == nil {
		return ""
	}
	sum := sha256.Sum256(ip.To16())
	return "ip-" + hex.EncodeToString(sum[:]) + ".invalid"
}

func runnerHTTPTransport(proxyAddr, proxyCA, egressCapability string) (*http.Transport, error) {
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return nil, fmt.Errorf("default HTTP transport is unavailable")
	}
	transport := base.Clone()
	transport.Proxy = nil
	if strings.TrimSpace(proxyAddr) != "" {
		proxyURL, err := url.Parse(proxyAddr)
		if err != nil || proxyURL.Host == "" || (proxyURL.Scheme != "http" && proxyURL.Scheme != "https" && proxyURL.Scheme != "socks5") {
			return nil, fmt.Errorf("invalid Runner HTTP proxy")
		}
		transport.Proxy = http.ProxyURL(proxyURL)
		if strings.TrimSpace(egressCapability) != "" {
			transport.ProxyConnectHeader = make(http.Header)
			transport.ProxyConnectHeader.Set(EgressCapabilityHeader, egressCapability)
		}
	}
	if strings.TrimSpace(proxyCA) == "" {
		return transport, nil
	}
	pem, err := os.ReadFile(proxyCA)
	if err != nil {
		return nil, fmt.Errorf("load Runner proxy CA: %w", err)
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("Runner proxy CA is invalid")
	}
	transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	return transport, nil
}
