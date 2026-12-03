package sandbox

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	maxEgressAdminRequestBytes = 8 << 10
	egressPolicyTimeout        = 3 * time.Second
)

// EgressPolicyRequest contains only the task identity and connection facts. The
// gateway intentionally never forwards command text, request bodies, or Runner
// capabilities to the control-plane policy endpoint.
type EgressPolicyRequest struct {
	TaskID int64  `json:"task_id"`
	Host   string `json:"host"`
	Port   int    `json:"port"`
	Scheme string `json:"scheme"`
}

// EgressPolicyResponse is deliberately narrow so a denied connection cannot
// turn the egress gateway into a task metadata oracle.
type EgressPolicyResponse struct {
	Allowed bool   `json:"allowed"`
	Reason  string `json:"reason,omitempty"`
}

// EgressDenyReport preserves task-visible auditing for hard gateway denials
// without carrying the denied target value back into the control plane.
type EgressDenyReport struct {
	TaskID   int64  `json:"task_id"`
	Category string `json:"category"`
}

// EgressPolicyAuthorizer makes one fail-closed decision for each requested
// destination. Implementations must not cache allow decisions because task scope
// and interception rules may change while a Runner remains alive.
type EgressPolicyAuthorizer interface {
	Authorize(context.Context, EgressPolicyRequest) (EgressPolicyResponse, error)
	Ready(context.Context) error
}

type egressPolicyDenyReporter interface {
	ReportDenied(context.Context, EgressDenyReport) error
}

// HTTPPolicyAuthorizer invokes the control-plane-only policy endpoint. It uses a
// deployment secret distinct from both console JWTs and Runner capabilities.
type HTTPPolicyAuthorizer struct {
	endpoint string
	token    string
	http     *http.Client
}

func NewHTTPPolicyAuthorizer(endpoint, token string) (*HTTPPolicyAuthorizer, error) {
	endpoint = strings.TrimRight(strings.TrimSpace(endpoint), "/")
	token = strings.TrimSpace(token)
	if _, err := validControlPlaneURL(endpoint, "sandbox egress policy endpoint"); err != nil {
		return nil, err
	}
	if token == "" {
		return nil, fmt.Errorf("sandbox egress policy token is required")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	return &HTTPPolicyAuthorizer{
		endpoint: endpoint,
		token:    token,
		http: &http.Client{
			Timeout:   egressPolicyTimeout,
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("sandbox egress policy redirects are not allowed")
			},
		},
	}, nil
}

func validControlPlaneURL(endpoint, label string) (*url.URL, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("%s is invalid", label)
	}
	if u.Scheme == "http" {
		ip, err := netip.ParseAddr(u.Hostname())
		if err != nil || !ip.IsLoopback() {
			return nil, fmt.Errorf("%s must use HTTPS outside loopback", label)
		}
	}
	return u, nil
}

func (a *HTTPPolicyAuthorizer) Ready(ctx context.Context) error {
	if a == nil || a.http == nil {
		return errors.New("sandbox egress policy authorizer is unavailable")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.endpoint+"/health", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	resp, err := a.http.Do(req)
	if err != nil {
		return fmt.Errorf("sandbox egress policy health: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("sandbox egress policy health: status %d", resp.StatusCode)
	}
	var body struct {
		Ready bool `json:"ready"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&body); err != nil || !body.Ready {
		return errors.New("sandbox egress policy is not ready")
	}
	return nil
}

func (a *HTTPPolicyAuthorizer) Authorize(ctx context.Context, input EgressPolicyRequest) (EgressPolicyResponse, error) {
	if a == nil || a.http == nil {
		return EgressPolicyResponse{}, errors.New("sandbox egress policy authorizer is unavailable")
	}
	body, err := json.Marshal(input)
	if err != nil {
		return EgressPolicyResponse{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.endpoint+"/authorize", strings.NewReader(string(body)))
	if err != nil {
		return EgressPolicyResponse{}, err
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.http.Do(req)
	if err != nil {
		return EgressPolicyResponse{}, fmt.Errorf("sandbox egress policy request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return EgressPolicyResponse{}, fmt.Errorf("sandbox egress policy request: status %d", resp.StatusCode)
	}
	var result EgressPolicyResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&result); err != nil {
		return EgressPolicyResponse{}, fmt.Errorf("decode sandbox egress policy response: %w", err)
	}
	return result, nil
}

func (a *HTTPPolicyAuthorizer) ReportDenied(ctx context.Context, input EgressDenyReport) error {
	if a == nil || a.http == nil {
		return errors.New("sandbox egress policy authorizer is unavailable")
	}
	body, err := json.Marshal(input)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.endpoint+"/denied", strings.NewReader(string(body)))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.http.Do(req)
	if err != nil {
		return fmt.Errorf("sandbox egress denial report: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("sandbox egress denial report: status %d", resp.StatusCode)
	}
	return nil
}

// EgressProxyConfig is deployment-owned. ListenAddr is attached only to the
// internal Sandbox network; AdminAddr belongs on a separate control network or
// loopback listener which task containers cannot reach.
type EgressProxyConfig struct {
	ListenAddr     string
	AdminAddr      string
	AdminToken     string
	PolicyEndpoint string
	PolicyToken    string
	ProtectedCIDRs []string
}

type egressRegistration struct {
	taskID     int64
	supervisor string
}

// EgressProxy is the only process joined to both the Sandbox and external/control
// networks. It identifies a Runner by Docker-assigned source IP and asks the
// control plane for every outbound destination decision.
type EgressProxy struct {
	policy     EgressPolicyAuthorizer
	adminToken string
	protected  []netip.Prefix

	mu            sync.RWMutex
	registrations map[netip.Addr]egressRegistration
	deniedMu      sync.Mutex
	denied        map[string]struct{}

	resolver  func(context.Context, string) ([]netip.Addr, error)
	dialer    net.Dialer
	transport *http.Transport
}

func NewEgressProxy(cfg EgressProxyConfig) (*EgressProxy, error) {
	policy, err := NewHTTPPolicyAuthorizer(cfg.PolicyEndpoint, cfg.PolicyToken)
	if err != nil {
		return nil, err
	}
	return newEgressProxy(cfg, policy)
}

func newEgressProxy(cfg EgressProxyConfig, policy EgressPolicyAuthorizer) (*EgressProxy, error) {
	if strings.TrimSpace(cfg.ListenAddr) == "" || strings.TrimSpace(cfg.AdminAddr) == "" {
		return nil, errors.New("sandbox egress listen and admin addresses are required")
	}
	if strings.TrimSpace(cfg.AdminToken) == "" {
		return nil, errors.New("sandbox egress admin token is required")
	}
	if policy == nil {
		return nil, errors.New("sandbox egress policy authorizer is required")
	}
	protected := make([]netip.Prefix, 0, len(cfg.ProtectedCIDRs))
	for _, raw := range cfg.ProtectedCIDRs {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			return nil, fmt.Errorf("sandbox protected CIDR is invalid: %w", err)
		}
		protected = append(protected, prefix.Masked())
	}
	if len(protected) == 0 {
		return nil, errors.New("at least one sandbox protected CIDR is required")
	}
	p := &EgressProxy{
		policy:        policy,
		adminToken:    strings.TrimSpace(cfg.AdminToken),
		protected:     protected,
		registrations: make(map[netip.Addr]egressRegistration),
		denied:        make(map[string]struct{}),
		resolver: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		},
	}
	p.transport = &http.Transport{
		Proxy:             nil,
		DialContext:       p.dialContext,
		ForceAttemptHTTP2: false,
	}
	return p, nil
}

// Serve listens on both separately routed interfaces until ctx is cancelled.
func (p *EgressProxy) Serve(ctx context.Context, cfg EgressProxyConfig) error {
	if p == nil {
		return errors.New("sandbox egress proxy is unavailable")
	}
	data, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen sandbox egress data plane: %w", err)
	}
	defer data.Close()
	admin, err := net.Listen("tcp", cfg.AdminAddr)
	if err != nil {
		return fmt.Errorf("listen sandbox egress admin plane: %w", err)
	}
	defer admin.Close()
	dataServer := &http.Server{Handler: p.DataHandler(), ReadHeaderTimeout: 10 * time.Second}
	adminServer := &http.Server{Handler: p.AdminHandler(), ReadHeaderTimeout: 10 * time.Second}
	errCh := make(chan error, 2)
	go func() { errCh <- dataServer.Serve(data) }()
	go func() { errCh <- adminServer.Serve(admin) }()
	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = dataServer.Shutdown(shutdownCtx)
		_ = adminServer.Shutdown(shutdownCtx)
		return nil
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

func (p *EgressProxy) DataHandler() http.Handler { return http.HandlerFunc(p.serveData) }

func (p *EgressProxy) AdminHandler() http.Handler { return http.HandlerFunc(p.serveAdmin) }

func (p *EgressProxy) serveAdmin(w http.ResponseWriter, r *http.Request) {
	if !p.authorizedAdmin(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if r.Method == http.MethodGet && r.URL.Path == "/v1/health" {
		ctx, cancel := context.WithTimeout(r.Context(), egressPolicyTimeout)
		defer cancel()
		if err := p.policy.Ready(ctx); err != nil {
			http.Error(w, "policy unavailable", http.StatusServiceUnavailable)
			return
		}
		writeEgressJSON(w, http.StatusOK, map[string]bool{"ready": true})
		return
	}
	if r.Method == http.MethodDelete && r.URL.Path == "/v1/registrations" {
		supervisor := strings.TrimSpace(r.URL.Query().Get("supervisor"))
		if supervisor == "" {
			http.Error(w, "supervisor is required", http.StatusBadRequest)
			return
		}
		p.clearSupervisor(supervisor)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if !strings.HasPrefix(r.URL.Path, "/v1/registrations/") {
		http.NotFound(w, r)
		return
	}
	taskID, err := strconv.ParseInt(strings.TrimPrefix(r.URL.Path, "/v1/registrations/"), 10, 64)
	if err != nil || taskID <= 0 {
		http.Error(w, "task id is invalid", http.StatusBadRequest)
		return
	}
	switch r.Method {
	case http.MethodPut:
		r.Body = http.MaxBytesReader(w, r.Body, maxEgressAdminRequestBytes)
		var request struct {
			RunnerIP   string `json:"runner_ip"`
			Supervisor string `json:"supervisor"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			http.Error(w, "registration is invalid", http.StatusBadRequest)
			return
		}
		ip, err := netip.ParseAddr(strings.TrimSpace(request.RunnerIP))
		if err != nil || !ip.IsValid() || ip.IsLoopback() || ip.IsUnspecified() {
			http.Error(w, "runner IP is invalid", http.StatusBadRequest)
			return
		}
		if strings.TrimSpace(request.Supervisor) == "" {
			http.Error(w, "supervisor is required", http.StatusBadRequest)
			return
		}
		p.mu.Lock()
		p.registrations[ip.Unmap()] = egressRegistration{taskID: taskID, supervisor: strings.TrimSpace(request.Supervisor)}
		p.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	case http.MethodDelete:
		supervisor := strings.TrimSpace(r.URL.Query().Get("supervisor"))
		if supervisor == "" {
			http.Error(w, "supervisor is required", http.StatusBadRequest)
			return
		}
		p.removeTask(taskID, supervisor)
		w.WriteHeader(http.StatusNoContent)
	default:
		http.NotFound(w, r)
	}
}

func (p *EgressProxy) authorizedAdmin(r *http.Request) bool {
	if p == nil {
		return false
	}
	const prefix = "Bearer "
	value := strings.TrimPrefix(r.Header.Get("Authorization"), prefix)
	if !strings.HasPrefix(r.Header.Get("Authorization"), prefix) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(value), []byte(p.adminToken)) == 1
}

func (p *EgressProxy) clearSupervisor(supervisor string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for ip, registration := range p.registrations {
		if registration.supervisor == supervisor {
			delete(p.registrations, ip)
		}
	}
}

func (p *EgressProxy) removeTask(taskID int64, supervisor string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for ip, registration := range p.registrations {
		if registration.taskID == taskID && registration.supervisor == supervisor {
			delete(p.registrations, ip)
		}
	}
}

func (p *EgressProxy) serveData(w http.ResponseWriter, r *http.Request) {
	taskID, err := p.taskForRemote(r.RemoteAddr)
	if err != nil {
		http.Error(w, "sandbox egress source is not registered", http.StatusForbidden)
		return
	}
	host, port, scheme, err := egressDestination(r)
	if err != nil {
		http.Error(w, "sandbox egress destination is invalid", http.StatusBadRequest)
		return
	}
	if err := p.checkDestination(r.Context(), taskID, host, port, scheme); err != nil {
		http.Error(w, "sandbox egress denied", http.StatusForbidden)
		return
	}
	if r.Method == http.MethodConnect {
		p.serveConnect(w, r, host, port)
		return
	}
	p.serveHTTP(w, r)
}

func (p *EgressProxy) taskForRemote(remote string) (int64, error) {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return 0, err
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return 0, err
	}
	p.mu.RLock()
	registration, ok := p.registrations[ip.Unmap()]
	p.mu.RUnlock()
	if !ok || registration.taskID <= 0 {
		return 0, errors.New("unregistered sandbox source")
	}
	return registration.taskID, nil
}

func egressDestination(r *http.Request) (host string, port int, scheme string, err error) {
	if r.Method == http.MethodConnect {
		host, port, err = splitEgressHostPort(r.Host, 443)
		return host, port, "https", err
	}
	if r.URL == nil || (r.URL.Scheme != "http" && r.URL.Scheme != "https") || r.URL.Host == "" {
		return "", 0, "", errors.New("absolute http proxy URL is required")
	}
	defaultPort := 80
	if r.URL.Scheme == "https" {
		defaultPort = 443
	}
	host, port, err = splitEgressHostPort(r.URL.Host, defaultPort)
	return host, port, r.URL.Scheme, err
}

func splitEgressHostPort(value string, defaultPort int) (string, int, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", 0, errors.New("host is required")
	}
	if host, rawPort, err := net.SplitHostPort(value); err == nil {
		port, parseErr := strconv.Atoi(rawPort)
		if parseErr != nil || port < 1 || port > 65535 {
			return "", 0, errors.New("port is invalid")
		}
		normalized, _, normalizeErr := normalizeEgressHost(host)
		return normalized, port, normalizeErr
	}
	if strings.Count(value, ":") > 1 && !strings.HasPrefix(value, "[") {
		return "", 0, errors.New("IPv6 host must be bracketed")
	}
	host, _, err := normalizeEgressHost(value)
	return host, defaultPort, err
}

func normalizeEgressHost(value string) (string, int, error) {
	value = strings.Trim(strings.TrimSpace(strings.ToLower(value)), "[]")
	if value == "" || strings.ContainsAny(value, "/\\@") {
		return "", 0, errors.New("host is invalid")
	}
	if ip, err := netip.ParseAddr(value); err == nil {
		return ip.String(), 0, nil
	}
	if strings.HasSuffix(value, ".") {
		value = strings.TrimSuffix(value, ".")
	}
	if value == "" || strings.Contains(value, "..") {
		return "", 0, errors.New("host is invalid")
	}
	return value, 0, nil
}

func (p *EgressProxy) checkDestination(ctx context.Context, taskID int64, host string, port int, scheme string) error {
	addresses, err := p.resolveAddresses(ctx, host)
	if err != nil {
		return err
	}
	for _, address := range addresses {
		if p.protectedAddress(address) {
			p.reportHardDeny(taskID, "protected_destination")
			return errors.New("destination is protected")
		}
	}
	policyCtx, cancel := context.WithTimeout(ctx, egressPolicyTimeout)
	defer cancel()
	decision, err := p.policy.Authorize(policyCtx, EgressPolicyRequest{TaskID: taskID, Host: host, Port: port, Scheme: scheme})
	if err != nil {
		return err
	}
	if !decision.Allowed {
		return errors.New("destination is outside task authorization")
	}
	return nil
}

func (p *EgressProxy) reportHardDeny(taskID int64, category string) {
	if p == nil || taskID <= 0 || category == "" {
		return
	}
	key := strconv.FormatInt(taskID, 10) + ":" + category
	p.deniedMu.Lock()
	if _, exists := p.denied[key]; exists {
		p.deniedMu.Unlock()
		return
	}
	p.denied[key] = struct{}{}
	p.deniedMu.Unlock()
	reporter, ok := p.policy.(egressPolicyDenyReporter)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), egressPolicyTimeout)
	defer cancel()
	if err := reporter.ReportDenied(ctx, EgressDenyReport{TaskID: taskID, Category: category}); err != nil {
		// Network enforcement already occurred; retry would only let a malicious
		// Runner amplify control-plane writes when its target is consistently denied.
		return
	}
}

func (p *EgressProxy) resolveAddresses(ctx context.Context, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip.Unmap()}, nil
	}
	addresses, err := p.resolver(ctx, host)
	if err != nil || len(addresses) == 0 {
		return nil, errors.New("destination name could not be resolved")
	}
	return addresses, nil
}

func (p *EgressProxy) protectedAddress(address netip.Addr) bool {
	address = address.Unmap()
	if !address.IsValid() || address.IsLoopback() || address.IsUnspecified() || address.IsMulticast() || address.IsLinkLocalUnicast() || address.IsLinkLocalMulticast() {
		return true
	}
	for _, prefix := range p.protected {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

func (p *EgressProxy) dialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, rawPort, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(rawPort)
	if err != nil || port < 1 || port > 65535 {
		return nil, errors.New("destination port is invalid")
	}
	addresses, err := p.resolveAddresses(ctx, host)
	if err != nil {
		return nil, err
	}
	var lastErr error
	for _, candidate := range addresses {
		if p.protectedAddress(candidate) {
			return nil, errors.New("destination is protected")
		}
		conn, err := p.dialer.DialContext(ctx, network, net.JoinHostPort(candidate.String(), strconv.Itoa(port)))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, errors.New("destination could not be reached")
}

func (p *EgressProxy) serveHTTP(w http.ResponseWriter, r *http.Request) {
	request := r.Clone(r.Context())
	request.RequestURI = ""
	request.Header.Del("Proxy-Authorization")
	request.Header.Del("Proxy-Connection")
	response, err := p.transport.RoundTrip(request)
	if err != nil {
		http.Error(w, "sandbox egress request failed", http.StatusBadGateway)
		return
	}
	defer response.Body.Close()
	for key, values := range response.Header {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	w.WriteHeader(response.StatusCode)
	_, _ = io.Copy(w, response.Body)
}

func (p *EgressProxy) serveConnect(w http.ResponseWriter, r *http.Request, host string, port int) {
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "sandbox egress does not support tunnels", http.StatusInternalServerError)
		return
	}
	upstream, err := p.dialContext(r.Context(), "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		http.Error(w, "sandbox egress tunnel failed", http.StatusBadGateway)
		return
	}
	defer upstream.Close()
	client, buffered, err := hijacker.Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	if _, err := client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}
	if buffered.Reader.Buffered() > 0 {
		if _, err := io.CopyN(upstream, buffered, int64(buffered.Reader.Buffered())); err != nil {
			return
		}
	}
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(upstream, client)
		close(done)
	}()
	_, _ = io.Copy(client, upstream)
	<-done
}

func writeEgressJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
