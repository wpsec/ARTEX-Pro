package runner

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const maxTCPProbeResponseBytes = 8 << 10

// ProbeRequest describes one bounded, read-only observation of an authorized
// TCP service. The capability binds the destination and probe mode.
type ProbeRequest struct {
	Capability          string `json:"capability"`
	EgressCapability    string `json:"egress_capability"`
	Host                string `json:"host"`
	Port                int    `json:"port"`
	ApplicationProtocol string `json:"application_protocol,omitempty"`
	Kind                string `json:"kind"`
	TimeoutMS           int    `json:"timeout_ms"`
}

type ProbeTLSInfo struct {
	Version           string   `json:"version"`
	CipherSuite       string   `json:"cipher_suite,omitempty"`
	ALPN              string   `json:"alpn,omitempty"`
	Subject           string   `json:"subject,omitempty"`
	Issuer            string   `json:"issuer,omitempty"`
	DNSNames          []string `json:"dns_names,omitempty"`
	NotBefore         string   `json:"not_before,omitempty"`
	NotAfter          string   `json:"not_after,omitempty"`
	SHA256Fingerprint string   `json:"sha256_fingerprint,omitempty"`
}

type ProbeResponse struct {
	Kind           string          `json:"kind"`
	Data           []byte          `json:"data,omitempty"`
	Truncated      bool            `json:"truncated,omitempty"`
	TLS            *ProbeTLSInfo   `json:"tls,omitempty"`
	IsError        bool            `json:"is_error"`
	Error          string          `json:"error,omitempty"`
	IntegrityEvent *IntegrityEvent `json:"integrity_event,omitempty"`
}

func normalizeProbeRequest(request ProbeRequest) (ProbeRequest, error) {
	egress, err := NewEgressRequest(request.Host, request.Port, "https")
	if err != nil {
		return ProbeRequest{}, err
	}
	request.Host = egress.Host
	request.Port = egress.Port
	request.Kind = strings.ToLower(strings.TrimSpace(request.Kind))
	request.ApplicationProtocol = strings.ToLower(strings.TrimSpace(request.ApplicationProtocol))
	if request.Kind == "" {
		request.Kind = "auto"
	}
	switch request.Kind {
	case "auto", "banner", "tls":
	default:
		return ProbeRequest{}, fmt.Errorf("TCP probe kind is invalid")
	}
	if !validProbeApplicationProtocol(request.ApplicationProtocol) {
		return ProbeRequest{}, fmt.Errorf("TCP probe application protocol is invalid")
	}
	if request.TimeoutMS < 0 || request.TimeoutMS > 8000 {
		return ProbeRequest{}, fmt.Errorf("TCP probe timeout is invalid")
	}
	return request, nil
}

func probeRequestHash(request ProbeRequest) (string, error) {
	normalized, err := normalizeProbeRequest(request)
	if err != nil {
		return "", err
	}
	return requestHash(struct {
		EgressCapability    string `json:"egress_capability"`
		Host                string `json:"host"`
		Port                int    `json:"port"`
		ApplicationProtocol string `json:"application_protocol,omitempty"`
		Kind                string `json:"kind"`
		TimeoutMS           int    `json:"timeout_ms"`
	}{normalized.EgressCapability, normalized.Host, normalized.Port, normalized.ApplicationProtocol, normalized.Kind, normalized.TimeoutMS})
}

func validProbeApplicationProtocol(protocol string) bool {
	switch protocol {
	case "", "redis", "mysql", "postgresql", "mongodb", "mssql", "ssh", "smtp", "ftp", "telnet", "dns", "ldap", "amqp", "memcached", "kafka", "mqtt":
		return true
	default:
		return false
	}
}

func (s *Server) tcpProbe(w http.ResponseWriter, r *http.Request) {
	var request ProbeRequest
	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		httpError(w, "invalid TCP probe request", http.StatusBadRequest)
		return
	}
	claim, err := verifyCapability(s.publicKey, request.Capability, time.Now())
	if err != nil || claim.Operation != operationProbe {
		httpError(w, "invalid TCP probe capability", http.StatusUnauthorized)
		return
	}
	normalized, err := normalizeProbeRequest(request)
	if err != nil {
		httpError(w, "invalid TCP probe request", http.StatusBadRequest)
		return
	}
	requestHash, err := probeRequestHash(request)
	if err != nil || !capabilityBindsRequest(claim, requestHash) {
		httpError(w, "invalid TCP probe capability", http.StatusUnauthorized)
		return
	}
	if !s.consume(claim, time.Now()) {
		httpError(w, "runner capability already used or revoked", http.StatusConflict)
		return
	}
	if event := s.integrityEvent(); event != nil {
		writeProbeResponse(w, ProbeResponse{
			Kind: normalized.Kind, IsError: true, Error: "runner integrity check failed", IntegrityEvent: event,
		})
		return
	}
	requestCtx, cancel := context.WithTimeout(r.Context(), probeTimeout(normalized.TimeoutMS))
	active := &activeHTTPRequest{cancel: cancel}
	if !s.trackHTTP(claim, active) {
		cancel()
		httpError(w, "runner task has been revoked", http.StatusConflict)
		return
	}
	defer func() {
		cancel()
		s.untrackHTTP(claim.TaskID, active)
	}()
	writeProbeResponse(w, s.runTCPProbe(requestCtx, normalized))
}

func (s *Server) runTCPProbe(ctx context.Context, request ProbeRequest) ProbeResponse {
	conn, err := s.dialEgressTunnel(ctx, request)
	if err != nil {
		return ProbeResponse{Kind: request.Kind, IsError: true, Error: "任务出口隧道连接失败"}
	}
	defer conn.Close()

	if request.Kind == "tls" {
		return probeTLS(ctx, conn, request.Host)
	}
	window := probeTimeout(request.TimeoutMS) / 6
	if window < 250*time.Millisecond {
		window = 250 * time.Millisecond
	} else if window > 750*time.Millisecond {
		window = 750 * time.Millisecond
	}
	_ = conn.SetReadDeadline(time.Now().Add(window))
	data, readErr := io.ReadAll(io.LimitReader(conn, maxTCPProbeResponseBytes+1))
	if len(data) > maxTCPProbeResponseBytes {
		return ProbeResponse{Kind: "banner", Data: data[:maxTCPProbeResponseBytes], Truncated: true}
	}
	if len(data) > 0 {
		return ProbeResponse{Kind: "banner", Data: data}
	}
	if request.Kind == "banner" {
		if readErr != nil && !isNetworkTimeout(readErr) && !errors.Is(readErr, io.EOF) {
			return ProbeResponse{Kind: "banner", IsError: true, Error: "服务响应读取失败"}
		}
		return ProbeResponse{Kind: "banner"}
	}
	if request.ApplicationProtocol != "" {
		response := probeApplicationProtocol(ctx, conn, request.Host, request.ApplicationProtocol, probeTimeout(request.TimeoutMS))
		if len(response.Data) > 0 || response.TLS != nil || response.IsError {
			return response
		}
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return ProbeResponse{Kind: "tls", IsError: true, Error: "TLS 探测连接不可用"}
	}
	return probeTLS(ctx, conn, request.Host)
}

func probeApplicationProtocol(ctx context.Context, conn net.Conn, host, protocol string, timeout time.Duration) ProbeResponse {
	request, ok := applicationProbeRequest(protocol)
	if !ok {
		return ProbeResponse{}
	}
	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return ProbeResponse{Kind: "banner", IsError: true, Error: "服务探测连接不可用"}
	}
	if _, err := conn.Write(request); err != nil {
		return ProbeResponse{Kind: "banner", IsError: true, Error: "服务协议探测未完成"}
	}
	if protocol == "postgresql" {
		var response [1]byte
		if _, err := io.ReadFull(conn, response[:]); err != nil {
			return ProbeResponse{}
		}
		if response[0] != 'S' {
			return ProbeResponse{Kind: "banner", Data: response[:]}
		}
		tlsResponse := probeTLS(ctx, conn, host)
		tlsResponse.Data = response[:]
		return tlsResponse
	}
	if protocol == "mqtt" {
		var response [4]byte
		if _, err := io.ReadFull(conn, response[:]); err != nil {
			return ProbeResponse{}
		}
		if _, err := conn.Write([]byte{0xe0, 0x00}); err != nil {
			return ProbeResponse{Kind: "banner", Data: response[:], IsError: true, Error: "MQTT 探测连接断开失败"}
		}
		return ProbeResponse{Kind: "banner", Data: response[:]}
	}
	data, err := io.ReadAll(io.LimitReader(conn, maxTCPProbeResponseBytes+1))
	if len(data) > maxTCPProbeResponseBytes {
		return ProbeResponse{Kind: "banner", Data: data[:maxTCPProbeResponseBytes], Truncated: true}
	}
	if len(data) == 0 && err != nil && !isNetworkTimeout(err) && !errors.Is(err, io.EOF) {
		return ProbeResponse{Kind: "banner", IsError: true, Error: "服务协议探测未完成"}
	}
	return ProbeResponse{Kind: "banner", Data: data}
}

func applicationProbeRequest(protocol string) ([]byte, bool) {
	switch protocol {
	case "redis":
		return []byte("*1\r\n$4\r\nPING\r\n"), true
	case "memcached":
		return []byte("version\r\n"), true
	case "postgresql":
		return []byte{0, 0, 0, 8, 4, 210, 22, 47}, true
	case "kafka":
		return []byte{0, 0, 0, 10, 0, 18, 0, 0, 0, 1, 0, 0}, true
	case "amqp":
		return []byte("AMQP\x00\x01\x00\x00"), true
	case "mqtt":
		return []byte{0x10, 0x17, 0x00, 0x04, 'M', 'Q', 'T', 'T', 0x04, 0x02, 0x00, 0x01, 0x00, 0x0b, 'a', 'r', 't', 'e', 'x', '-', 'p', 'r', 'o', 'b', 'e'}, true
	case "ldap":
		return []byte{0x30, 0x25, 0x02, 0x01, 0x01, 0x63, 0x20, 0x04, 0x00, 0x0a, 0x01, 0x00,
			0x0a, 0x01, 0x00, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x01, 0x01, 0x00,
			0x87, 0x0b, 'o', 'b', 'j', 'e', 'c', 't', 'C', 'l', 'a', 's', 's', 0x30, 0x00}, true
	case "mssql":
		return []byte{0x12, 0x01, 0x00, 0x16, 0x00, 0x00, 0x01, 0x00,
			0x00, 0x00, 0x06, 0x01, 0x00, 0x0c, 0xff,
			0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, true
	case "dns":
		query := []byte{0x41, 0x52, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0,
			7, 'v', 'e', 'r', 's', 'i', 'o', 'n', 4, 'b', 'i', 'n', 'd', 0, 0, 16, 0, 3}
		return append([]byte{byte(len(query) >> 8), byte(len(query))}, query...), true
	case "mongodb":
		return mongoHelloProbeRequest(), true
	default:
		return nil, false
	}
}

func mongoHelloProbeRequest() []byte {
	// The OP_MSG hello command reads server metadata and does not alter database state.
	bson := []byte{35, 0, 0, 0, 0x01, 'h', 'e', 'l', 'l', 'o', 0,
		0, 0, 0, 0, 0, 0, 0xf0, 0x3f, 0x02, '$', 'd', 'b', 0,
		6, 0, 0, 0, 'a', 'd', 'm', 'i', 'n', 0, 0}
	body := make([]byte, 5+len(bson))
	body[4] = 0
	copy(body[5:], bson)
	request := make([]byte, 16+len(body))
	putLittleEndian32(request[0:4], uint32(len(request)))
	putLittleEndian32(request[4:8], 1)
	putLittleEndian32(request[8:12], 0)
	putLittleEndian32(request[12:16], 2013)
	copy(request[16:], body)
	return request
}

func putLittleEndian32(target []byte, value uint32) {
	target[0], target[1], target[2], target[3] = byte(value), byte(value>>8), byte(value>>16), byte(value>>24)
}

func probeTimeout(timeoutMS int) time.Duration {
	if timeoutMS <= 0 {
		return 3 * time.Second
	}
	return time.Duration(timeoutMS) * time.Millisecond
}

func isNetworkTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func probeTLS(ctx context.Context, conn net.Conn, host string) ProbeResponse {
	tlsConn := tls.Client(conn, &tls.Config{MinVersion: tls.VersionTLS10, ServerName: host, InsecureSkipVerify: true}) //nolint:gosec // The certificate is evidence, not a trust decision.
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return ProbeResponse{Kind: "tls", IsError: true, Error: "TLS 握手未完成"}
	}
	state := tlsConn.ConnectionState()
	info := &ProbeTLSInfo{
		Version: tlsVersionName(state.Version), CipherSuite: tls.CipherSuiteName(state.CipherSuite), ALPN: state.NegotiatedProtocol,
	}
	if len(state.PeerCertificates) > 0 {
		cert := state.PeerCertificates[0]
		digest := sha256.Sum256(cert.Raw)
		info.Subject, info.Issuer = cert.Subject.String(), cert.Issuer.String()
		info.DNSNames = append([]string(nil), cert.DNSNames...)
		info.NotBefore, info.NotAfter = cert.NotBefore.UTC().Format(time.RFC3339), cert.NotAfter.UTC().Format(time.RFC3339)
		info.SHA256Fingerprint = hex.EncodeToString(digest[:])
	}
	return ProbeResponse{Kind: "tls", TLS: info}
}

func tlsVersionName(version uint16) string {
	switch version {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return "unknown"
	}
}

func (s *Server) dialEgressTunnel(ctx context.Context, request ProbeRequest) (net.Conn, error) {
	if !s.egressCapabilityProxy || strings.TrimSpace(request.EgressCapability) == "" {
		return nil, errors.New("intent-bound Sandbox egress capability is unavailable")
	}
	proxyURL, err := url.Parse(strings.TrimSpace(s.proxyAddr))
	if err != nil || proxyURL.Host == "" || (proxyURL.Scheme != "http" && proxyURL.Scheme != "https") {
		return nil, errors.New("Runner HTTP egress proxy is unavailable")
	}
	dialer := &net.Dialer{Timeout: probeTimeout(request.TimeoutMS)}
	conn, err := dialer.DialContext(ctx, "tcp", proxyURL.Host)
	if err != nil {
		return nil, err
	}
	if proxyURL.Scheme == "https" {
		tlsConn := tls.Client(conn, &tls.Config{MinVersion: tls.VersionTLS12, ServerName: proxyURL.Hostname()})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, err
		}
		conn = tlsConn
	}
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			_ = conn.Close()
			return nil, err
		}
	}
	authority := net.JoinHostPort(request.Host, strconv.Itoa(request.Port))
	writer := bufio.NewWriter(conn)
	if _, err := fmt.Fprintf(writer, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n%s: %s\r\n\r\n", authority, authority, EgressCapabilityHeader, request.EgressCapability); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if err := writer.Flush(); err != nil {
		_ = conn.Close()
		return nil, err
	}
	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if response.StatusCode != http.StatusOK {
		if response.Body != nil {
			_ = response.Body.Close()
		}
		_ = conn.Close()
		return nil, fmt.Errorf("Sandbox CONNECT rejected: %s", response.Status)
	}
	return &bufferedProbeConn{Conn: conn, reader: reader}, nil
}

type bufferedProbeConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedProbeConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

func writeProbeResponse(w http.ResponseWriter, response ProbeResponse) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(response)
}
