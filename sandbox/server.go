package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/wpsec/ARTEX-local/runner"
)

const maxRunnerRequestBytes = 1 << 20

// TaskRunnerResolver maps a verified task ID to its disposable Runner. The
// Supervisor owns this mapping; callers cannot nominate an arbitrary endpoint.
type TaskRunnerResolver interface {
	Ensure(context.Context, int64) (string, error)
	Lookup(context.Context, int64) (string, bool, error)
	Stop(context.Context, int64, string) error
	Ready(context.Context) error
}

// TaskRunnerMetricsProvider is optional because non-Docker test resolvers only
// implement the execution boundary. Production Supervisor deployments provide it.
type TaskRunnerMetricsProvider interface {
	SandboxMetrics(context.Context) (runner.SandboxMetrics, error)
}

// Server is the narrow Supervisor gateway. It handles only the existing Runner
// protocol and requires a control-plane-signed capability before it can create,
// route to, revoke, or destroy any task container.
type Server struct {
	verifier *runner.Verifier
	resolver TaskRunnerResolver
	http     *http.Client
}

// NewServer constructs a Supervisor handler from public trust material only.
func NewServer(publicKeyPath string, resolver TaskRunnerResolver) (*Server, error) {
	if resolver == nil {
		return nil, fmt.Errorf("sandbox task Runner resolver is required")
	}
	verifier, err := runner.LoadVerifier(publicKeyPath)
	if err != nil {
		return nil, err
	}
	return &Server{
		verifier: verifier,
		resolver: resolver,
		http: &http.Client{
			Timeout:   11 * time.Minute,
			Transport: &http.Transport{Proxy: nil},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return fmt.Errorf("sandbox Runner redirects are not allowed")
			},
		},
	}, nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet && r.URL.Path == "/health" {
		s.health(w, r)
		return
	}
	if r.Method == http.MethodGet && r.URL.Path == "/metrics" {
		s.metrics(w, r)
		return
	}
	if r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}
	body, err := readRequestBody(r)
	if err != nil {
		http.Error(w, "invalid Runner request", http.StatusBadRequest)
		return
	}
	claim, err := s.verifyPathCapability(r.URL.Path, body)
	if err != nil {
		http.Error(w, "invalid Runner capability", http.StatusUnauthorized)
		return
	}
	switch r.URL.Path {
	case "/v1/commands", "/v1/files", "/v1/http", "/v1/probe":
		endpoint, err := s.resolver.Ensure(r.Context(), claim.TaskID)
		if err != nil {
			// Preserve a generic response because this boundary faces the control plane,
			// while keeping deployment failures diagnosable on the Supervisor itself.
			log.Printf("[sandbox] task %d Runner unavailable: %v", claim.TaskID, err)
			http.Error(w, "task Runner is unavailable", http.StatusBadGateway)
			return
		}
		s.forward(w, r, endpoint, body)
	case "/v1/tasks/revoke":
		endpoint, found, err := s.resolver.Lookup(r.Context(), claim.TaskID)
		if err != nil {
			http.Error(w, "task Runner is unavailable", http.StatusBadGateway)
			return
		}
		if !found {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		s.forward(w, r, endpoint, body)
	case "/v1/tasks/close":
		var request struct {
			Cause string `json:"cause"`
		}
		if err := json.Unmarshal(body, &request); err != nil {
			http.Error(w, "invalid Runner request", http.StatusBadRequest)
			return
		}
		cause, err := runner.NormalizeTaskDestructionCause(request.Cause)
		if err != nil {
			http.Error(w, "invalid task destruction cause", http.StatusBadRequest)
			return
		}
		if err := s.resolver.Stop(r.Context(), claim.TaskID, cause); err != nil {
			http.Error(w, "task Runner cleanup failed", http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) metrics(w http.ResponseWriter, r *http.Request) {
	provider, ok := s.resolver.(TaskRunnerMetricsProvider)
	if !ok {
		http.NotFound(w, r)
		return
	}
	metrics, err := provider.SandboxMetrics(r.Context())
	if err != nil {
		http.Error(w, "sandbox metrics are unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(metrics)
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	ready := s.resolver.Ready(r.Context()) == nil
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(runner.HealthResponse{
		ProtocolVersion:        runner.ProtocolVersion,
		Ready:                  ready,
		NonRootRequired:        true,
		ReadOnlyRootRequired:   true,
		RootFilesystemReadOnly: true,
		WorkspaceReady:         ready,
		SandboxSupervisor:      true,
	})
}

func readRequestBody(r *http.Request) ([]byte, error) {
	defer r.Body.Close()
	body, err := io.ReadAll(io.LimitReader(r.Body, maxRunnerRequestBytes+1))
	if err != nil || len(body) > maxRunnerRequestBytes {
		return nil, fmt.Errorf("read request body")
	}
	return body, nil
}

func (s *Server) verifyPathCapability(path string, body []byte) (runner.Capability, error) {
	var envelope struct {
		Capability string `json:"capability"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil || strings.TrimSpace(envelope.Capability) == "" {
		return runner.Capability{}, fmt.Errorf("decode Runner capability")
	}
	claim, err := s.verifier.Verify(envelope.Capability)
	if err != nil {
		return runner.Capability{}, err
	}
	if !pathMatchesOperation(path, claim.Operation) {
		return runner.Capability{}, fmt.Errorf("Runner capability operation does not match route")
	}
	return claim, nil
}

func pathMatchesOperation(path, operation string) bool {
	switch path {
	case "/v1/commands":
		return operation == runner.OperationCommand
	case "/v1/files":
		return operation == runner.OperationFile
	case "/v1/http":
		return operation == runner.OperationHTTP
	case "/v1/probe":
		return operation == runner.OperationProbe
	case "/v1/tasks/revoke":
		return operation == runner.OperationRevokeTask
	case "/v1/tasks/close":
		return operation == runner.OperationCloseTask
	default:
		return false
	}
}

func (s *Server) forward(w http.ResponseWriter, original *http.Request, endpoint string, body []byte) {
	endpoint = strings.TrimRight(strings.TrimSpace(endpoint), "/")
	if endpoint == "" {
		http.Error(w, "task Runner is unavailable", http.StatusBadGateway)
		return
	}
	req, err := http.NewRequestWithContext(original.Context(), http.MethodPost, endpoint+original.URL.Path, bytes.NewReader(body))
	if err != nil {
		http.Error(w, "task Runner is unavailable", http.StatusBadGateway)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.http.Do(req)
	if err != nil {
		http.Error(w, "task Runner is unavailable", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	if contentType := resp.Header.Get("Content-Type"); contentType != "" {
		w.Header().Set("Content-Type", contentType)
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(resp.Body, maxRunnerRequestBytes))
}
