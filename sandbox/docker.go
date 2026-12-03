// Package sandbox owns the narrow host-side lifecycle for disposable Worker
// containers. It is intentionally separate from the control plane and Runner:
// only this component is meant to receive Docker access.
package sandbox

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/wpsec/ARTEX-local/runner"
)

const (
	runnerUID      = "65532:65532"
	runnerPort     = "8790"
	publicKeyMount = "/run/artex/runner.pub"
	proxyCAMount   = "/run/artex/egress-ca.pem"
	skillsMount    = "/run/artex/skills"

	maxSkillSnapshotBytes int64 = 64 << 20
)

var dockerName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

// Config is deployment-owned, not task-controlled. Image must be pinned by
// digest so a task can never cause the Supervisor to execute a mutable image.
// Network must be an internal Docker network. The configured egress proxy is
// deployed as its only path to an external network, so target traffic keeps its
// dynamic capability without giving a task Runner a direct control-plane route.
type Config struct {
	Instance          string
	Image             string
	Network           string
	PublicKeyPath     string
	EgressProxyURL    string
	EgressProxyCAPath string
	// EgressAdminURL is on the Supervisor control path, never on the task
	// network. It binds the Docker-assigned Runner IP to exactly one task before
	// that Runner can use the shared egress gateway.
	EgressAdminURL   string
	EgressAdminToken string
	// SkillsSourcePath and SkillsSnapshotRoot are deployment-owned. When both
	// are present, each task receives a private immutable copy rather than a
	// writable bind of the control-plane skills tree.
	SkillsSourcePath   string
	SkillsSnapshotRoot string
	CPU                string
	Memory             string
	PIDs               int
}

// Sandbox identifies one container created for exactly one task.
type Sandbox struct {
	TaskID      int64
	Name        string
	ContainerID string
}

// DockerSupervisor is the only component that may issue the constrained Docker
// commands below. It accepts no image, mount, network, user, or command input
// from task content.
type DockerSupervisor struct {
	cfg     Config
	command commandRunner

	mu        sync.Mutex
	endpoints map[int64]string
	http      *http.Client
	egress    egressAdmin
}

type egressAdmin interface {
	Ready(context.Context) error
	Register(context.Context, int64, string) error
	Unregister(context.Context, int64) error
	ClearSupervisor(context.Context) error
}

type commandRunner interface {
	Run(context.Context, string, ...string) ([]byte, error)
}

type systemCommandRunner struct{}

func (systemCommandRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

// NewDockerSupervisor validates the deployment contract but does not contact
// Docker. Docker is invoked only when Start or Stop is explicitly called.
func NewDockerSupervisor(cfg Config) (*DockerSupervisor, error) {
	return newDockerSupervisor(cfg, systemCommandRunner{})
}

func newDockerSupervisor(cfg Config, command commandRunner) (*DockerSupervisor, error) {
	egress, err := NewEgressAdminClient(cfg.EgressAdminURL, cfg.EgressAdminToken, cfg.Instance)
	if err != nil {
		return nil, err
	}
	return newDockerSupervisorWithEgress(cfg, command, egress)
}

func newDockerSupervisorWithEgress(cfg Config, command commandRunner, egress egressAdmin) (*DockerSupervisor, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	if command == nil {
		return nil, fmt.Errorf("sandbox command runner is required")
	}
	if egress == nil {
		return nil, fmt.Errorf("sandbox egress admin client is required")
	}
	if err := cfg.prepareSkillsSnapshotRoot(); err != nil {
		return nil, err
	}
	return &DockerSupervisor{
		cfg:       cfg,
		command:   command,
		endpoints: make(map[int64]string),
		http:      &http.Client{Timeout: time.Second, Transport: &http.Transport{Proxy: nil}},
		egress:    egress,
	}, nil
}

func (c Config) validate() error {
	if !dockerName.MatchString(c.Instance) {
		return fmt.Errorf("sandbox Supervisor instance name is invalid")
	}
	if !strings.Contains(strings.TrimSpace(c.Image), "@sha256:") {
		return fmt.Errorf("sandbox image must be pinned by digest")
	}
	if !dockerName.MatchString(c.Network) {
		return fmt.Errorf("sandbox network name is invalid")
	}
	if !filepath.IsAbs(c.PublicKeyPath) {
		return fmt.Errorf("sandbox public-key path must be absolute")
	}
	if strings.TrimSpace(c.EgressProxyURL) == "" {
		return fmt.Errorf("sandbox egress proxy is required")
	}
	proxy, err := url.Parse(c.EgressProxyURL)
	if err != nil || proxy.Host == "" || (proxy.Scheme != "http" && proxy.Scheme != "https") {
		return fmt.Errorf("sandbox egress proxy must be an HTTP URL with a host")
	}
	if strings.TrimSpace(c.EgressProxyCAPath) != "" && !filepath.IsAbs(c.EgressProxyCAPath) {
		return fmt.Errorf("sandbox egress proxy CA path must be absolute")
	}
	if _, err := NewEgressAdminClient(c.EgressAdminURL, c.EgressAdminToken, c.Instance); err != nil {
		return err
	}
	skillsSource := strings.TrimSpace(c.SkillsSourcePath)
	skillsRoot := strings.TrimSpace(c.SkillsSnapshotRoot)
	if (skillsSource == "") != (skillsRoot == "") {
		return fmt.Errorf("sandbox skills source and snapshot root must be configured together")
	}
	if skillsSource != "" {
		if !filepath.IsAbs(skillsSource) || !filepath.IsAbs(skillsRoot) {
			return fmt.Errorf("sandbox skills paths must be absolute")
		}
		if pathInside(filepath.Clean(skillsSource), filepath.Clean(skillsRoot)) || pathInside(filepath.Clean(skillsRoot), filepath.Clean(skillsSource)) {
			return fmt.Errorf("sandbox skills source and snapshot root must not overlap")
		}
		info, err := os.Lstat(skillsSource)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("sandbox skills source must be a non-symlink directory")
		}
		if info, err := os.Lstat(skillsRoot); err == nil && (info.Mode()&os.ModeSymlink != 0 || !info.IsDir()) {
			return fmt.Errorf("sandbox skills snapshot root must be a non-symlink directory")
		} else if err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("inspect sandbox skills snapshot root: %w", err)
		}
	}
	if strings.TrimSpace(c.CPU) == "" || strings.TrimSpace(c.Memory) == "" || c.PIDs <= 0 {
		return fmt.Errorf("sandbox CPU, memory, and process limits are required")
	}
	return nil
}

func (c Config) skillsSnapshotEnabled() bool {
	return strings.TrimSpace(c.SkillsSourcePath) != ""
}

func (c Config) prepareSkillsSnapshotRoot() error {
	if !c.skillsSnapshotEnabled() {
		return nil
	}
	if err := os.MkdirAll(filepath.Clean(c.SkillsSnapshotRoot), 0o700); err != nil {
		return fmt.Errorf("create sandbox skills snapshot root: %w", err)
	}
	if err := os.Chmod(filepath.Clean(c.SkillsSnapshotRoot), 0o700); err != nil {
		return fmt.Errorf("protect sandbox skills snapshot root: %w", err)
	}
	return nil
}

// Reconcile removes orphaned task containers created by the same Supervisor
// instance before it starts accepting requests. A restart must not leave a
// previously trusted execution boundary running without its control path.
func (s *DockerSupervisor) Reconcile(ctx context.Context) error {
	if s == nil || s.command == nil {
		return fmt.Errorf("sandbox supervisor is unavailable")
	}
	if s.egress == nil {
		return fmt.Errorf("sandbox egress admin client is unavailable")
	}
	output, err := s.command.Run(ctx, "docker", "ps", "--quiet", "--filter", "label=io.artex.sandbox=worker-runner", "--filter", "label=io.artex.supervisor="+s.cfg.Instance)
	if err != nil {
		return fmt.Errorf("list orphaned task sandboxes: %w", err)
	}
	orphans := strings.Fields(string(output))
	for _, containerID := range orphans {
		if err := s.disconnectSandboxNetwork(ctx, containerID); err != nil {
			return fmt.Errorf("disconnect orphaned task sandbox network: %w", err)
		}
	}
	if err := s.egress.ClearSupervisor(ctx); err != nil {
		return fmt.Errorf("clear stale sandbox egress registrations: %w", err)
	}
	for _, containerID := range orphans {
		if _, err := s.command.Run(ctx, "docker", "rm", "--force", containerID); err != nil {
			return fmt.Errorf("remove orphaned task sandbox: %w", err)
		}
	}
	if err := s.clearSkillSnapshots(); err != nil {
		return err
	}
	return nil
}

// Start creates one non-root Runner container for taskID. It reuses the pinned
// image; the command contains no image build or pull operation.
func (s *DockerSupervisor) Start(ctx context.Context, taskID int64) (Sandbox, error) {
	if s == nil || s.command == nil {
		return Sandbox{}, fmt.Errorf("sandbox supervisor is unavailable")
	}
	name, err := sandboxName(taskID)
	if err != nil {
		return Sandbox{}, err
	}
	return s.start(ctx, name, taskID)
}

// Stop destroys only taskID's deterministic Runner container. It is intentionally
// a Docker rm --force rather than a broad prune so unrelated images and containers
// cannot be removed by 蜜罐识别与规避 cleanup.
func (s *DockerSupervisor) Stop(ctx context.Context, taskID int64) error {
	if s == nil || s.command == nil {
		return fmt.Errorf("sandbox supervisor is unavailable")
	}
	name, err := sandboxName(taskID)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.unregisterEgressLocked(ctx, taskID, name); err != nil {
		return err
	}
	if err := s.removeLocked(ctx, name); err != nil {
		return err
	}
	if err := s.removeSkillSnapshot(taskID); err != nil {
		return err
	}
	delete(s.endpoints, taskID)
	return nil
}

// Close removes every Runner container this Supervisor started before its own
// graceful exit. It never runs a global Docker prune and therefore cannot touch
// another deployment's images or containers.
func (s *DockerSupervisor) Close(ctx context.Context) error {
	if s == nil || s.command == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var firstErr error
	taskIDs := make([]int64, 0, len(s.endpoints))
	for taskID := range s.endpoints {
		taskIDs = append(taskIDs, taskID)
	}
	sort.Slice(taskIDs, func(i, j int) bool { return taskIDs[i] < taskIDs[j] })
	for _, taskID := range taskIDs {
		name, err := sandboxName(taskID)
		if err == nil {
			err = s.unregisterEgressLocked(ctx, taskID, name)
		}
		if err == nil {
			err = s.removeLocked(ctx, name)
		}
		if err != nil && firstErr == nil {
			firstErr = err
		}
		if err == nil {
			if cleanupErr := s.removeSkillSnapshot(taskID); cleanupErr != nil && firstErr == nil {
				firstErr = cleanupErr
			}
		}
		delete(s.endpoints, taskID)
	}
	return firstErr
}

// Ready confirms that the deployment-owned prerequisites needed to create a
// task Runner are already present. The supervisor never pulls images, so a
// health response must not advertise readiness when the pinned image or the
// constrained network is absent.
func (s *DockerSupervisor) Ready(ctx context.Context) error {
	if s == nil || s.command == nil {
		return fmt.Errorf("sandbox supervisor is unavailable")
	}
	checks := []struct {
		args    []string
		failure string
	}{
		{args: []string{"version", "--format", "{{.Server.Version}}"}, failure: "sandbox Docker daemon is unavailable"},
		{args: []string{"image", "inspect", "--format", "{{.Id}}", s.cfg.Image}, failure: "sandbox pinned image is unavailable"},
	}
	for _, check := range checks {
		output, err := s.command.Run(ctx, "docker", check.args...)
		if err != nil || strings.TrimSpace(string(output)) == "" {
			return fmt.Errorf("%s", check.failure)
		}
	}
	network, err := s.command.Run(ctx, "docker", "network", "inspect", "--format", "{{.Internal}}", s.cfg.Network)
	if err != nil || strings.TrimSpace(string(network)) != "true" {
		return fmt.Errorf("sandbox network must be internal")
	}
	if s.egress == nil {
		return fmt.Errorf("sandbox egress admin client is unavailable")
	}
	if err := s.egress.Ready(ctx); err != nil {
		return fmt.Errorf("sandbox egress gateway is unavailable: %w", err)
	}
	return nil
}

// Ensure returns the private endpoint for taskID's disposable Runner. A task
// receives at most one container while this Supervisor is alive; failure to
// reach a freshly created Runner removes it before returning an error.
func (s *DockerSupervisor) Ensure(ctx context.Context, taskID int64) (string, error) {
	if s == nil || s.command == nil {
		return "", fmt.Errorf("sandbox supervisor is unavailable")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if endpoint := s.endpoints[taskID]; endpoint != "" {
		return endpoint, nil
	}
	name, err := sandboxName(taskID)
	if err != nil {
		return "", err
	}
	endpoint, inspectErr := s.inspectEndpoint(ctx, name)
	if inspectErr != nil {
		if _, err := s.start(ctx, name, taskID); err != nil {
			return "", err
		}
		endpoint, inspectErr = s.inspectEndpoint(ctx, name)
	}
	if inspectErr == nil {
		if err := s.registerEgressLocked(ctx, taskID, endpoint); err != nil {
			inspectErr = err
		}
	}
	if inspectErr == nil {
		inspectErr = s.waitReady(ctx, endpoint)
	}
	if inspectErr != nil {
		_ = s.unregisterEgressLocked(context.Background(), taskID, name)
		if cleanupErr := s.removeLocked(context.Background(), name); cleanupErr == nil {
			_ = s.removeSkillSnapshot(taskID)
		}
		return "", inspectErr
	}
	s.endpoints[taskID] = endpoint
	return endpoint, nil
}

// Lookup returns a known in-memory task endpoint without creating a new
// container. Revoke/close requests must never resurrect a completed task.
func (s *DockerSupervisor) Lookup(_ context.Context, taskID int64) (string, bool, error) {
	if s == nil {
		return "", false, fmt.Errorf("sandbox supervisor is unavailable")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	endpoint := s.endpoints[taskID]
	return endpoint, endpoint != "", nil
}

func (s *DockerSupervisor) start(ctx context.Context, name string, taskID int64) (Sandbox, error) {
	skillSnapshot, err := s.prepareSkillSnapshot(taskID)
	if err != nil {
		return Sandbox{}, err
	}
	output, err := s.command.Run(ctx, "docker", s.startArgs(name, taskID, skillSnapshot)...)
	if err != nil {
		_ = s.removeSkillSnapshot(taskID)
		return Sandbox{}, fmt.Errorf("start task sandbox: %w", err)
	}
	containerID := strings.TrimSpace(string(output))
	if containerID == "" {
		_ = s.removeSkillSnapshot(taskID)
		return Sandbox{}, fmt.Errorf("start task sandbox: Docker returned no container ID")
	}
	return Sandbox{TaskID: taskID, Name: name, ContainerID: containerID}, nil
}

func (s *DockerSupervisor) inspectEndpoint(ctx context.Context, name string) (string, error) {
	output, err := s.command.Run(ctx, "docker", "inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", name)
	if err != nil {
		return "", fmt.Errorf("inspect task sandbox: %w", err)
	}
	ip := net.ParseIP(strings.TrimSpace(string(output)))
	if ip == nil {
		return "", fmt.Errorf("inspect task sandbox: Runner has no private IP")
	}
	return "http://" + net.JoinHostPort(ip.String(), runnerPort), nil
}

func (s *DockerSupervisor) waitReady(ctx context.Context, endpoint string) error {
	deadline := time.NewTimer(15 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		if s.runnerReady(ctx, endpoint) {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return fmt.Errorf("task sandbox Runner did not become ready")
		case <-ticker.C:
		}
	}
}

func (s *DockerSupervisor) runnerReady(ctx context.Context, endpoint string) bool {
	requestCtx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(requestCtx, http.MethodGet, endpoint+"/health", nil)
	if err != nil {
		return false
	}
	resp, err := s.http.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	var health runner.HealthResponse
	return json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&health) == nil && health.ProtocolVersion == runner.ProtocolVersion && health.Ready && health.NonRootRequired && health.ReadOnlyRootRequired && health.RootFilesystemReadOnly && health.WorkspaceReady
}

func dockerContainerNotFound(output []byte, err error) bool {
	text := string(output)
	if err != nil {
		text += "\n" + err.Error()
	}
	return strings.Contains(strings.ToLower(text), "no such container")
}

func (s *DockerSupervisor) removeLocked(ctx context.Context, name string) error {
	output, err := s.command.Run(ctx, "docker", "rm", "--force", name)
	if err != nil && !dockerContainerNotFound(output, err) {
		return fmt.Errorf("destroy task sandbox: %w", err)
	}
	return nil
}

// unregisterEgressLocked revokes the source-IP policy before removing a
// container. If the gateway cannot confirm revocation, disconnect the task from
// the only Sandbox network and leave it allocated for a later retry; deleting it
// first could let Docker reuse a still-authorized IP for another task.
func (s *DockerSupervisor) unregisterEgressLocked(ctx context.Context, taskID int64, name string) error {
	if s.egress == nil {
		return fmt.Errorf("sandbox egress admin client is unavailable")
	}
	if err := s.egress.Unregister(ctx, taskID); err == nil {
		return nil
	} else {
		if disconnectErr := s.disconnectSandboxNetwork(ctx, name); disconnectErr != nil {
			return fmt.Errorf("revoke sandbox egress registration: %w; disconnect sandbox network: %v", err, disconnectErr)
		}
		return fmt.Errorf("revoke sandbox egress registration: %w", err)
	}
}

func (s *DockerSupervisor) disconnectSandboxNetwork(ctx context.Context, name string) error {
	output, err := s.command.Run(ctx, "docker", "network", "disconnect", "--force", s.cfg.Network, name)
	if err != nil && !dockerContainerNotFound(output, err) {
		return err
	}
	return nil
}

func (s *DockerSupervisor) registerEgressLocked(ctx context.Context, taskID int64, endpoint string) error {
	if s.egress == nil {
		return fmt.Errorf("sandbox egress admin client is unavailable")
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Hostname() == "" || net.ParseIP(u.Hostname()) == nil {
		return fmt.Errorf("inspect task sandbox: Runner has no private IP")
	}
	if err := s.egress.Register(ctx, taskID, u.Hostname()); err != nil {
		return fmt.Errorf("register task sandbox egress: %w", err)
	}
	return nil
}

func (s *DockerSupervisor) startArgs(name string, taskID int64, skillSnapshot string) []string {
	args := []string{
		"run", "--detach", "--rm", "--pull=never", "--name", name,
		"--label", "io.artex.sandbox=worker-runner",
		"--label", "io.artex.supervisor=" + s.cfg.Instance,
		"--label", fmt.Sprintf("io.artex.task-id=%d", taskID),
		"--network", s.cfg.Network,
		"--user", runnerUID,
		"--read-only",
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges:true",
		"--pids-limit", fmt.Sprintf("%d", s.cfg.PIDs),
		"--memory", s.cfg.Memory,
		"--cpus", s.cfg.CPU,
		"--tmpfs", "/tmp:rw,nosuid,nodev,mode=1777,size=128m",
		"--tmpfs", "/workspace:rw,nosuid,nodev,mode=0777,size=512m",
		"--mount", "type=bind,src=" + filepath.Clean(s.cfg.PublicKeyPath) + ",dst=" + publicKeyMount + ",readonly",
	}
	if s.cfg.EgressProxyCAPath != "" {
		args = append(args, "--mount", "type=bind,src="+filepath.Clean(s.cfg.EgressProxyCAPath)+",dst="+proxyCAMount+",readonly")
	}
	if skillSnapshot != "" {
		args = append(args, "--mount", "type=bind,src="+skillSnapshot+",dst="+skillsMount+",readonly")
	}
	args = append(args,
		"--entrypoint", "/app/artex",
		s.cfg.Image,
		"-runner", "-runner-addr", "0.0.0.0:"+runnerPort,
		"-runner-public-key", publicKeyMount,
		"-runner-workspace", "/workspace",
		"-runner-proxy", s.cfg.EgressProxyURL,
	)
	if s.cfg.EgressProxyCAPath != "" {
		args = append(args, "-runner-proxy-ca", proxyCAMount)
	}
	if skillSnapshot != "" {
		args = append(args, "-runner-skills-dir", skillsMount)
	}
	return args
}

func (s *DockerSupervisor) skillSnapshotPath(taskID int64) (string, error) {
	if !s.cfg.skillsSnapshotEnabled() {
		return "", nil
	}
	if taskID <= 0 {
		return "", fmt.Errorf("sandbox task ID must be positive")
	}
	root := filepath.Clean(s.cfg.SkillsSnapshotRoot)
	path := filepath.Join(root, "task-"+strconv.FormatInt(taskID, 10))
	if !pathInside(root, path) {
		return "", fmt.Errorf("sandbox skills snapshot escapes root")
	}
	return path, nil
}

func (s *DockerSupervisor) prepareSkillSnapshot(taskID int64) (string, error) {
	target, err := s.skillSnapshotPath(taskID)
	if err != nil || target == "" {
		return target, err
	}
	if _, err := os.Lstat(target); err == nil {
		return "", fmt.Errorf("sandbox skills snapshot already exists for task %d", taskID)
	} else if !os.IsNotExist(err) {
		return "", fmt.Errorf("inspect sandbox skills snapshot: %w", err)
	}
	temporary := target + ".tmp"
	if err := makeWritableTree(temporary); err != nil && !os.IsNotExist(err) {
		return "", fmt.Errorf("unlock sandbox skills snapshot temp: %w", err)
	}
	if err := os.RemoveAll(temporary); err != nil {
		return "", fmt.Errorf("clear sandbox skills snapshot temp: %w", err)
	}
	if err := os.MkdirAll(temporary, 0o700); err != nil {
		return "", fmt.Errorf("create sandbox skills snapshot: %w", err)
	}
	if err := copySkillTree(filepath.Clean(s.cfg.SkillsSourcePath), temporary); err != nil {
		_ = os.RemoveAll(temporary)
		return "", err
	}
	if err := makeReadOnlyTree(temporary); err != nil {
		_ = os.RemoveAll(temporary)
		return "", err
	}
	if err := os.Rename(temporary, target); err != nil {
		_ = os.RemoveAll(temporary)
		return "", fmt.Errorf("finalize sandbox skills snapshot: %w", err)
	}
	return target, nil
}

func (s *DockerSupervisor) removeSkillSnapshot(taskID int64) error {
	target, err := s.skillSnapshotPath(taskID)
	if err != nil || target == "" {
		return err
	}
	if err := makeWritableTree(target); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("unlock sandbox skills snapshot: %w", err)
	}
	if err := os.RemoveAll(target); err != nil {
		return fmt.Errorf("remove sandbox skills snapshot: %w", err)
	}
	return nil
}

func (s *DockerSupervisor) clearSkillSnapshots() error {
	if !s.cfg.skillsSnapshotEnabled() {
		return nil
	}
	entries, err := os.ReadDir(filepath.Clean(s.cfg.SkillsSnapshotRoot))
	if err != nil {
		return fmt.Errorf("list sandbox skills snapshots: %w", err)
	}
	for _, entry := range entries {
		if !entry.IsDir() || !strings.HasPrefix(entry.Name(), "task-") {
			continue
		}
		taskID, err := strconv.ParseInt(strings.TrimPrefix(entry.Name(), "task-"), 10, 64)
		if err != nil || taskID <= 0 {
			continue
		}
		if err := s.removeSkillSnapshot(taskID); err != nil {
			return err
		}
	}
	return nil
}

func copySkillTree(source, destination string) error {
	var copied int64
	err := filepath.WalkDir(source, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("sandbox skills source contains symlink")
		}
		relative, err := filepath.Rel(source, path)
		if err != nil || !pathInside(source, path) {
			return fmt.Errorf("sandbox skills source escapes root")
		}
		if relative == "." {
			return nil
		}
		target := filepath.Join(destination, relative)
		if !pathInside(destination, target) {
			return fmt.Errorf("sandbox skills snapshot escapes root")
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.IsDir() {
			return os.MkdirAll(target, 0o700)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("sandbox skills source contains unsupported file")
		}
		if info.Size() > maxSkillSnapshotBytes-copied {
			return fmt.Errorf("sandbox skills snapshot exceeds %d bytes", maxSkillSnapshotBytes)
		}
		input, err := os.Open(path)
		if err != nil {
			return err
		}
		output, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			_ = input.Close()
			return err
		}
		remaining := maxSkillSnapshotBytes - copied
		written, copyErr := io.Copy(output, io.LimitReader(input, remaining+1))
		inputCloseErr := input.Close()
		closeErr := output.Close()
		if copyErr != nil {
			return copyErr
		}
		if inputCloseErr != nil {
			return inputCloseErr
		}
		if closeErr != nil {
			return closeErr
		}
		copied += written
		if copied > maxSkillSnapshotBytes {
			return fmt.Errorf("sandbox skills snapshot exceeds %d bytes", maxSkillSnapshotBytes)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("copy sandbox skills snapshot: %w", err)
	}
	return nil
}

func makeReadOnlyTree(root string) error {
	return filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("sandbox skills snapshot contains symlink")
		}
		if entry.IsDir() {
			return os.Chmod(path, 0o555)
		}
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("sandbox skills snapshot contains unsupported file")
		}
		mode := info.Mode().Perm() & 0o555
		if mode&0o444 == 0 {
			mode = 0o444
		}
		return os.Chmod(path, mode)
	})
}

func makeWritableTree(root string) error {
	return filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("sandbox skills snapshot contains symlink")
		}
		if entry.IsDir() {
			return os.Chmod(path, 0o700)
		}
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("sandbox skills snapshot contains unsupported file")
		}
		return os.Chmod(path, 0o600)
	})
}

func pathInside(root, candidate string) bool {
	relative, err := filepath.Rel(root, candidate)
	return err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(os.PathSeparator))
}

func sandboxName(taskID int64) (string, error) {
	if taskID <= 0 {
		return "", fmt.Errorf("sandbox task ID must be positive")
	}
	return fmt.Sprintf("artex-sandbox-%d", taskID), nil
}
