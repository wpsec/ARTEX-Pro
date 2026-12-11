// Package sandbox owns the narrow host-side lifecycle for disposable Worker
// containers. It is intentionally separate from the control plane and Runner:
// only this component is meant to receive Docker access.
package sandbox

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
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
	runnerUID            = "65532:65532"
	runnerPort           = "8790"
	publicKeyMount       = "/run/artex/runner.pub"
	proxyCAMount         = "/run/artex/egress-ca.pem"
	skillsMount          = "/run/artex/skills"
	runnerEmptyDataMount = "/app/data:ro,nosuid,nodev,noexec,mode=0555,size=1m"

	maxSkillSnapshotBytes       int64 = 64 << 20
	maxRetainedDestroyedMetrics       = 256
)

var dockerName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

// Config is deployment-owned, not task-controlled. Image must be pinned by
// digest so a task can never cause the Supervisor to execute a mutable image.
// Network must be an internal Docker network. The configured egress proxy is
// deployed as its only path to an external network, so target traffic keeps its
// dynamic capability without giving a task Runner a direct control-plane route.
type Config struct {
	Instance            string
	Image               string
	Network             string
	TaskNetworkPool     string
	SupervisorContainer string
	EgressContainer     string
	PublicKeyPath       string
	EgressProxyURL      string
	EgressSocksProxyURL string
	// EgressProxyCAPath is the traffic recorder CA mounted read-only into every
	// Runner. Requiring it prevents HTTPS capture from silently degrading.
	EgressProxyCAPath string
	// EgressAdminURL is on the Supervisor control path, never on the task
	// network. It binds the Docker-assigned Runner IP to exactly one task before
	// that Runner can use the shared egress gateway.
	EgressAdminURL   string
	EgressAdminToken string
	EgressAdminTLS   *tls.Config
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

	mu              sync.Mutex
	closing         bool
	endpoints       map[int64]string
	knownContainers map[int64]string
	pendingCleanup  map[int64]string
	expectedOrphans map[int64]string
	metrics         map[int64]*sandboxTaskMetric
	taskNetworks    *taskNetworkManager
	ownedNetworks   map[int64]taskNetwork
	http            *http.Client
	egress          egressAdmin
}

type sandboxTaskMetric struct {
	metric      runner.SandboxTaskMetric
	containerID string
}

type egressAdmin interface {
	Ready(context.Context) error
	VerifyNetwork(context.Context, string) error
	AuthorizeNetworkPool(context.Context, int64, string) error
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
	egress, err := NewEgressAdminClientWithTLS(cfg.EgressAdminURL, cfg.EgressAdminToken, cfg.Instance, cfg.EgressAdminTLS)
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
		cfg:             cfg,
		command:         command,
		endpoints:       make(map[int64]string),
		knownContainers: make(map[int64]string),
		pendingCleanup:  make(map[int64]string),
		expectedOrphans: make(map[int64]string),
		metrics:         make(map[int64]*sandboxTaskMetric),
		ownedNetworks:   make(map[int64]taskNetwork),
		http:            &http.Client{Timeout: time.Second, Transport: &http.Transport{Proxy: nil}},
		egress:          egress,
	}, nil
}

func (c Config) validate() error {
	if !dockerName.MatchString(c.Instance) {
		return fmt.Errorf("sandbox Supervisor instance name is invalid")
	}
	if !strings.Contains(strings.TrimSpace(c.Image), "@sha256:") {
		return fmt.Errorf("sandbox image must be pinned by digest")
	}
	if strings.TrimSpace(c.TaskNetworkPool) == "" && !dockerName.MatchString(c.Network) {
		return fmt.Errorf("sandbox network name is invalid")
	}
	if strings.TrimSpace(c.TaskNetworkPool) != "" && (!dockerName.MatchString(c.SupervisorContainer) || !dockerName.MatchString(c.EgressContainer) || c.SupervisorContainer == c.EgressContainer) {
		return fmt.Errorf("task network Supervisor and egress container identities are required")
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
	if c.EgressSocksProxyURL != "" {
		u, err := url.Parse(c.EgressSocksProxyURL)
		if err != nil || u.Hostname() == "" || u.Port() == "" || u.Scheme != "socks5h" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
			return fmt.Errorf("sandbox SOCKS proxy must be a socks5h URL with host and port")
		}
	}
	if strings.TrimSpace(c.EgressProxyCAPath) == "" || !filepath.IsAbs(c.EgressProxyCAPath) {
		return fmt.Errorf("sandbox traffic proxy CA path must be absolute")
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
	if s.taskNetworks == nil && strings.TrimSpace(s.cfg.TaskNetworkPool) != "" {
		if err := s.initializeTaskNetworks(ctx); err != nil {
			return err
		}
	}
	if s.taskNetworks != nil {
		return s.reconcileTaskNetworks(ctx)
	}
	output, err := s.command.Run(ctx, "docker", "ps", "--all", "--no-trunc", "--format", "{{.ID}}|{{.State}}", "--filter", "label=io.artex.sandbox=worker-runner", "--filter", "label=io.artex.supervisor="+s.cfg.Instance)
	if err != nil {
		return fmt.Errorf("list orphaned task sandboxes: %w", err)
	}
	var orphans []string
	for _, entry := range strings.Fields(string(output)) {
		containerID, state, ok := strings.Cut(entry, "|")
		if !ok || containerID == "" || state == "" {
			return fmt.Errorf("list orphaned task sandboxes: unexpected container state")
		}
		orphans = append(orphans, containerID)
		switch state {
		case "created", "exited", "dead":
		default:
			if err := s.disconnectSandboxNetwork(ctx, containerID); err != nil {
				return fmt.Errorf("disconnect orphaned task sandbox network: %w", err)
			}
		}
	}
	if err := s.egress.ClearSupervisor(ctx); err != nil {
		return fmt.Errorf("clear stale sandbox egress registrations: %w", err)
	}
	for _, containerID := range orphans {
		if err := s.removeLocked(ctx, containerID); err != nil {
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
	name, err := s.sandboxName(taskID)
	if err != nil {
		return Sandbox{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing {
		return Sandbox{}, fmt.Errorf("sandbox supervisor is closing")
	}
	if strings.TrimSpace(s.cfg.TaskNetworkPool) != "" && s.taskNetworks == nil {
		return Sandbox{}, errors.New("task network manager is not initialized")
	}
	if _, pending := s.pendingCleanup[taskID]; pending {
		return Sandbox{}, fmt.Errorf("task sandbox cleanup is pending")
	}
	if s.endpoints[taskID] != "" || s.knownContainers[taskID] != "" {
		return Sandbox{}, fmt.Errorf("task sandbox is already active")
	}
	box, err := s.start(ctx, name, taskID)
	if err == nil {
		s.knownContainers[taskID] = box.ContainerID
	}
	return box, err
}

// Stop verifies container ownership before revoking access or destroying a Runner.
func (s *DockerSupervisor) Stop(ctx context.Context, taskID int64, cause string) error {
	if s == nil || s.command == nil {
		return fmt.Errorf("sandbox supervisor is unavailable")
	}
	cause, err := runner.NormalizeTaskDestructionCause(cause)
	if err != nil {
		return err
	}
	name, err := s.sandboxName(taskID)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// Waiting for another task's Docker operations must not spend this cleanup budget.
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	delete(s.endpoints, taskID)
	s.pendingCleanup[taskID] = cause
	id, err := s.findTaskContainer(cleanupCtx, name, taskID)
	if err != nil {
		return err
	}
	if err := s.verifyTrackedContainerID(taskID, id); err != nil {
		return err
	}
	if err := s.destroyTaskContainerLocked(cleanupCtx, taskID, id); err != nil {
		return err
	}
	s.markDestroyedLocked(taskID, cause)
	delete(s.pendingCleanup, taskID)
	delete(s.expectedOrphans, taskID)
	delete(s.knownContainers, taskID)
	s.pruneDestroyedMetricsLocked()
	return nil
}

// RetryPendingCleanup keeps failed cleanup attempts from leaving task Runners
// behind until the Supervisor exits. Each attempt is bounded independently.
func (s *DockerSupervisor) RetryPendingCleanup(ctx context.Context) error {
	if s == nil || s.command == nil {
		return fmt.Errorf("sandbox supervisor is unavailable")
	}
	s.mu.Lock()
	taskIDs := make([]int64, 0, len(s.pendingCleanup))
	for taskID := range s.pendingCleanup {
		taskIDs = append(taskIDs, taskID)
	}
	s.mu.Unlock()
	sort.Slice(taskIDs, func(i, j int) bool { return taskIDs[i] < taskIDs[j] })
	var failures []error
	for _, taskID := range taskIDs {
		if err := ctx.Err(); err != nil {
			return errors.Join(append(failures, err)...)
		}
		s.mu.Lock()
		if err := ctx.Err(); err != nil {
			s.mu.Unlock()
			return errors.Join(append(failures, err)...)
		}
		cause, pending := s.pendingCleanup[taskID]
		if pending {
			attemptCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			name, err := s.sandboxName(taskID)
			if err == nil {
				var id string
				id, err = s.findTaskContainer(attemptCtx, name, taskID)
				if err == nil {
					err = s.verifyTrackedContainerID(taskID, id)
				}
				if err == nil {
					err = s.destroyTaskContainerLocked(attemptCtx, taskID, id)
				}
			}
			cancel()
			if err != nil {
				failures = append(failures, fmt.Errorf("task %d: %w", taskID, err))
			} else {
				s.markDestroyedLocked(taskID, cause)
				s.pruneDestroyedMetricsLocked()
				delete(s.pendingCleanup, taskID)
				delete(s.expectedOrphans, taskID)
				delete(s.knownContainers, taskID)
			}
		}
		s.mu.Unlock()
	}
	return errors.Join(failures...)
}

// DiscoverOrphanedRunners catches containers created after an interrupted Docker
// request. Ownership and ID are rechecked before scheduling any cleanup.
func (s *DockerSupervisor) DiscoverOrphanedRunners(ctx context.Context) error {
	if s == nil || s.command == nil {
		return fmt.Errorf("sandbox supervisor is unavailable")
	}
	output, err := s.command.Run(ctx, "docker", "ps", "--all", "--no-trunc", "--format", `{{.ID}}|{{.Label "io.artex.task-id"}}`, "--filter", "label=io.artex.sandbox=worker-runner", "--filter", "label=io.artex.supervisor="+s.cfg.Instance)
	if err != nil {
		return fmt.Errorf("list task sandboxes: %w", err)
	}
	var failures []error
	for _, entry := range strings.Fields(string(output)) {
		id, rawTaskID, ok := strings.Cut(entry, "|")
		taskID, parseErr := strconv.ParseInt(rawTaskID, 10, 64)
		if !ok || id == "" || parseErr != nil || taskID <= 0 {
			failures = append(failures, fmt.Errorf("list task sandboxes: invalid container metadata"))
			continue
		}
		s.mu.Lock()
		if s.closing || s.knownContainers[taskID] != "" || s.endpoints[taskID] != "" || s.pendingCleanup[taskID] != "" {
			s.mu.Unlock()
			continue
		}
		name, nameErr := s.sandboxName(taskID)
		var currentID string
		if nameErr == nil {
			currentID, nameErr = s.findTaskContainer(ctx, name, taskID)
		}
		if nameErr != nil {
			failures = append(failures, fmt.Errorf("inspect orphan task %d: %w", taskID, nameErr))
		} else if currentID == id {
			s.pendingCleanup[taskID] = runner.TaskDestructionCauseClosed
			s.expectedOrphans[taskID] = id
		} else if currentID != "" {
			failures = append(failures, fmt.Errorf("inspect orphan task %d: container ID changed", taskID))
		}
		s.mu.Unlock()
	}
	if s.taskNetworks != nil {
		if err := s.discoverOrphanedTaskNetworks(ctx); err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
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
	s.closing = true
	taskIDs := make([]int64, 0, len(s.endpoints))
	for taskID := range s.endpoints {
		taskIDs = append(taskIDs, taskID)
	}
	for taskID := range s.pendingCleanup {
		if _, active := s.endpoints[taskID]; !active {
			taskIDs = append(taskIDs, taskID)
		}
	}
	for taskID := range s.knownContainers {
		if _, active := s.endpoints[taskID]; !active {
			if _, pending := s.pendingCleanup[taskID]; !pending {
				taskIDs = append(taskIDs, taskID)
			}
		}
	}
	sort.Slice(taskIDs, func(i, j int) bool { return taskIDs[i] < taskIDs[j] })
	// Keep every Runner out of the routing table even if Docker cleanup fails.
	clear(s.endpoints)
	var failures []error
	for _, taskID := range taskIDs {
		cause := s.pendingCleanup[taskID]
		if cause == "" {
			cause = runner.TaskDestructionCauseSupervisorShutdown
			s.pendingCleanup[taskID] = cause
		}
		name, err := s.sandboxName(taskID)
		if err == nil {
			var id string
			id, err = s.findTaskContainer(ctx, name, taskID)
			if err == nil {
				err = s.verifyTrackedContainerID(taskID, id)
			}
			if err == nil {
				err = s.destroyTaskContainerLocked(ctx, taskID, id)
			}
		}
		if err != nil {
			failures = append(failures, fmt.Errorf("task %d: %w", taskID, err))
			continue
		}
		s.markDestroyedLocked(taskID, cause)
		s.pruneDestroyedMetricsLocked()
		delete(s.pendingCleanup, taskID)
		delete(s.expectedOrphans, taskID)
		delete(s.knownContainers, taskID)
	}
	return errors.Join(failures...)
}

// Ready confirms that the deployment-owned prerequisites needed to create a
// task Runner are already present. The supervisor never pulls images, so a
// health response must not advertise readiness when the pinned image or the
// constrained network is absent.
const sandboxNetworkIsolationFormat = `{{.Internal}}|{{index .Options "com.docker.network.bridge.gateway_mode_ipv4"}}|{{.EnableIPv6}}|{{index .Options "com.docker.network.bridge.gateway_mode_ipv6"}}|{{range .IPAM.Config}}{{.Subnet}},{{end}}`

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
		if check.args[0] == "version" && s.taskNetworks != nil {
			major, _, ok := strings.Cut(strings.TrimSpace(string(output)), ".")
			version, err := strconv.Atoi(major)
			if !ok || err != nil || version < 28 {
				return errors.New("task networks require Docker Engine 28 or newer")
			}
		}
	}
	if s.egress == nil {
		return fmt.Errorf("sandbox egress admin client is unavailable")
	}
	if strings.TrimSpace(s.cfg.TaskNetworkPool) != "" && s.taskNetworks == nil {
		return errors.New("task network manager is not initialized")
	}
	if err := s.egress.Ready(ctx); err != nil {
		return fmt.Errorf("sandbox egress gateway is unavailable: %w", err)
	}
	if s.taskNetworks != nil {
		if err := s.egress.VerifyNetwork(ctx, s.taskNetworks.pool.String()); err != nil {
			return fmt.Errorf("task network pool is not protected by the egress gateway: %w", err)
		}
		return nil
	}
	return s.verifySandboxNetwork(ctx)
}

func (s *DockerSupervisor) verifySandboxNetwork(ctx context.Context) error {
	return s.verifyNetwork(ctx, s.cfg.Network)
}

func (s *DockerSupervisor) verifyNetwork(ctx context.Context, name string) error {
	network, err := s.command.Run(ctx, "docker", "network", "inspect", "--format", sandboxNetworkIsolationFormat, name)
	fields := strings.Split(strings.TrimSpace(string(network)), "|")
	if err != nil || len(fields) != 5 || fields[0] != "true" {
		return fmt.Errorf("sandbox network must be internal")
	}
	if fields[2] != "true" && fields[2] != "false" {
		return fmt.Errorf("sandbox network IPv6 configuration is invalid")
	}
	if fields[1] != "isolated" || (fields[2] == "true" && fields[3] != "isolated") {
		return fmt.Errorf("sandbox network must use isolated gateway mode (Docker Engine 28+) to prevent access to host services")
	}
	var ipv4, ipv6 bool
	for _, raw := range strings.Split(fields[4], ",") {
		if raw == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(raw)
		if err != nil || prefix.Addr().Is4In6() {
			return fmt.Errorf("sandbox network contains an invalid subnet")
		}
		if prefix.Addr().Is4() {
			ipv4 = true
		} else {
			ipv6 = true
		}
		if err := s.egress.VerifyNetwork(ctx, prefix.Masked().String()); err != nil {
			return fmt.Errorf("sandbox network subnet is not protected by the egress gateway: %w", err)
		}
	}
	if !ipv4 || (fields[2] == "true" && !ipv6) {
		return fmt.Errorf("sandbox network is missing an enabled IP subnet")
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
	if s.closing {
		return "", fmt.Errorf("sandbox supervisor is closing")
	}
	if strings.TrimSpace(s.cfg.TaskNetworkPool) != "" && s.taskNetworks == nil {
		return "", errors.New("task network manager is not initialized")
	}
	if _, pending := s.pendingCleanup[taskID]; pending {
		return "", fmt.Errorf("task sandbox cleanup is pending")
	}
	if endpoint := s.endpoints[taskID]; endpoint != "" {
		// The gateway keeps registrations in memory, so a gateway restart can
		// leave this cached Runner without an authorized egress identity.
		if err := s.registerEgressLocked(ctx, taskID, endpoint); err != nil {
			return "", err
		}
		return endpoint, nil
	}
	name, err := s.sandboxName(taskID)
	if err != nil {
		return "", err
	}
	startedAt := time.Now()
	id, err := s.findTaskContainer(ctx, name, taskID)
	if err != nil {
		return "", err
	}
	if id != "" && s.knownContainers[taskID] != id {
		if s.knownContainers[taskID] != "" {
			return "", fmt.Errorf("task sandbox container ID changed")
		}
		s.pendingCleanup[taskID] = runner.TaskDestructionCauseClosed
		s.expectedOrphans[taskID] = id
		return "", fmt.Errorf("untracked task sandbox requires cleanup")
	}
	if id == "" {
		sandbox, err := s.start(ctx, name, taskID)
		if err != nil {
			return "", err
		}
		id = sandbox.ContainerID
	}
	networkName := s.cfg.Network
	if s.taskNetworks != nil {
		network, ok := s.ownedNetworks[taskID]
		if !ok || !validDockerID(network.ID) {
			return "", errors.New("task network is not tracked")
		}
		networkName = network.Name
	}
	endpoint, inspectErr := s.inspectEndpointOnNetwork(ctx, id, networkName)
	if inspectErr == nil {
		if s.taskNetworks != nil {
			inspectErr = s.verifyTaskNetworkRunner(ctx, taskID, id, endpoint)
		}
	}
	if inspectErr == nil {
		if err := s.verifyNetwork(ctx, networkName); err != nil {
			inspectErr = err
		} else if err := s.registerEgressLocked(ctx, taskID, endpoint); err != nil {
			inspectErr = err
		}
	}
	if inspectErr == nil {
		inspectErr = s.waitReady(ctx, endpoint)
	}
	if inspectErr != nil {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		if err := s.destroyTaskContainerLocked(cleanupCtx, taskID, id); err != nil {
			s.pendingCleanup[taskID] = runner.TaskDestructionCauseClosed
			return "", fmt.Errorf("%w; clean up task sandbox: %w", inspectErr, err)
		}
		delete(s.knownContainers, taskID)
		return "", inspectErr
	}
	s.endpoints[taskID] = endpoint
	s.knownContainers[taskID] = id
	if entry := s.metrics[taskID]; entry == nil || entry.containerID != id {
		s.metrics[taskID] = &sandboxTaskMetric{metric: runner.SandboxTaskMetric{
			TaskID: taskID, CreatedAt: startedAt, CreationMillis: time.Since(startedAt).Milliseconds(),
		}, containerID: id}
	}
	return endpoint, nil
}

// SandboxMetrics returns bounded, classified Runner lifecycle information. It
// samples Docker on demand instead of giving task containers any Docker access.
func (s *DockerSupervisor) SandboxMetrics(ctx context.Context) (runner.SandboxMetrics, error) {
	if s == nil || s.command == nil {
		return runner.SandboxMetrics{}, fmt.Errorf("sandbox supervisor is unavailable")
	}
	type sampleTarget struct {
		taskID      int64
		containerID string
	}
	s.mu.Lock()
	targets := make([]sampleTarget, 0, len(s.metrics))
	for taskID, entry := range s.metrics {
		if entry != nil && entry.metric.DestroyedAt == nil {
			targets = append(targets, sampleTarget{taskID: taskID, containerID: entry.containerID})
		}
	}
	s.mu.Unlock()
	samples, deploymentMemory := s.deploymentResources(ctx)
	missing := make(map[int64]string)
	for _, target := range targets {
		sample, ok := samples[target.containerID]
		if !ok {
			output, err := s.command.Run(ctx, "docker", "stats", "--no-stream", "--format", "{{.CPUPerc}}|{{.MemUsage}}", target.containerID)
			if err != nil {
				if dockerContainerNotFound(output, err) {
					missing[target.taskID] = target.containerID
				}
				continue
			}
			sample.cpu, sample.memory, ok = parseDockerStats(string(output))
			if !ok {
				continue
			}
		}
		s.mu.Lock()
		if entry := s.metrics[target.taskID]; entry != nil && entry.metric.DestroyedAt == nil && entry.containerID == target.containerID {
			if sample.cpu > entry.metric.CPUPercentPeak {
				entry.metric.CPUPercentPeak = sample.cpu
			}
			if sample.memory > entry.metric.MemoryBytesPeak {
				entry.metric.MemoryBytesPeak = sample.memory
			}
		}
		s.mu.Unlock()
	}
	now := time.Now()
	s.mu.Lock()
	result := runner.SandboxMetrics{CollectedAt: now, DeploymentMemoryBytes: deploymentMemory, Tasks: make([]runner.SandboxTaskMetric, 0, len(s.metrics))}
	for _, entry := range s.metrics {
		if entry == nil {
			continue
		}
		metric := entry.metric
		if metric.DestroyedAt == nil && missing[metric.TaskID] != "" && missing[metric.TaskID] == entry.containerID {
			continue
		}
		end := now
		if metric.DestroyedAt != nil {
			end = *metric.DestroyedAt
		} else {
			result.ActiveRunners++
		}
		metric.RuntimeSeconds = int64(end.Sub(metric.CreatedAt).Seconds())
		if metric.RuntimeSeconds < 0 {
			metric.RuntimeSeconds = 0
		}
		result.Tasks = append(result.Tasks, metric)
	}
	s.mu.Unlock()
	sort.Slice(result.Tasks, func(i, j int) bool { return result.Tasks[i].TaskID < result.Tasks[j].TaskID })
	return result, nil
}

func (s *DockerSupervisor) markDestroyedLocked(taskID int64, cause string) {
	entry := s.metrics[taskID]
	if entry == nil || entry.metric.DestroyedAt != nil {
		return
	}
	now := time.Now()
	entry.metric.DestroyedAt = &now
	entry.metric.DestructionCause = cause
}

// pruneDestroyedMetricsLocked bounds Supervisor memory. The control plane polls
// this endpoint continuously and owns durable history, so only a recent terminal
// window must remain in the Docker-owning process.
func (s *DockerSupervisor) pruneDestroyedMetricsLocked() {
	type retiredMetric struct {
		taskID      int64
		destroyedAt time.Time
	}
	retired := make([]retiredMetric, 0)
	for taskID, entry := range s.metrics {
		if entry != nil && entry.metric.DestroyedAt != nil {
			retired = append(retired, retiredMetric{taskID: taskID, destroyedAt: *entry.metric.DestroyedAt})
		}
	}
	if len(retired) <= maxRetainedDestroyedMetrics {
		return
	}
	sort.Slice(retired, func(i, j int) bool { return retired[i].destroyedAt.Before(retired[j].destroyedAt) })
	for _, metric := range retired[:len(retired)-maxRetainedDestroyedMetrics] {
		delete(s.metrics, metric.taskID)
	}
}

func parseDockerStats(output string) (float64, uint64, bool) {
	parts := strings.Split(strings.TrimSpace(output), "|")
	if len(parts) != 2 {
		return 0, 0, false
	}
	cpu, err := strconv.ParseFloat(strings.TrimSuffix(strings.TrimSpace(parts[0]), "%"), 64)
	if err != nil || cpu < 0 {
		return 0, 0, false
	}
	used := strings.TrimSpace(strings.SplitN(parts[1], "/", 2)[0])
	memory, ok := parseDockerBytes(used)
	return cpu, memory, ok
}

func parseDockerBytes(value string) (uint64, bool) {
	value = strings.TrimSpace(value)
	if value == "" || value == "--" {
		return 0, false
	}
	cut := 0
	for cut < len(value) && (value[cut] == '.' || value[cut] >= '0' && value[cut] <= '9') {
		cut++
	}
	if cut == 0 {
		return 0, false
	}
	number, err := strconv.ParseFloat(value[:cut], 64)
	if err != nil || number < 0 {
		return 0, false
	}
	multipliers := map[string]float64{"B": 1, "kB": 1e3, "MB": 1e6, "GB": 1e9, "TB": 1e12, "KiB": 1 << 10, "MiB": 1 << 20, "GiB": 1 << 30, "TiB": 1 << 40}
	multiplier, ok := multipliers[strings.TrimSpace(value[cut:])]
	if !ok {
		return 0, false
	}
	return uint64(number * multiplier), true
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
	networkName, proxyURL, socksURL := s.cfg.Network, s.cfg.EgressProxyURL, s.cfg.EgressSocksProxyURL
	if s.taskNetworks != nil {
		network, createErr := s.taskNetworks.create(ctx, taskID)
		if network.Name != "" {
			s.ownedNetworks[taskID] = network
		}
		if createErr != nil {
			if network.Name != "" {
				s.pendingCleanup[taskID] = runner.TaskDestructionCauseClosed
			} else if cleanupErr := s.removeSkillSnapshot(taskID); cleanupErr != nil {
				return Sandbox{}, errors.Join(createErr, cleanupErr)
			}
			return Sandbox{}, createErr
		}
		ip, connectErr := s.taskNetworks.connect(ctx, network)
		if connectErr != nil {
			s.pendingCleanup[taskID] = runner.TaskDestructionCauseClosed
			return Sandbox{}, connectErr
		}
		networkName = network.Name
		proxyURL, err = proxyURLWithHost(proxyURL, ip)
		if err == nil && socksURL != "" {
			socksURL, err = proxyURLWithHost(socksURL, ip)
		}
		if err != nil {
			s.pendingCleanup[taskID] = runner.TaskDestructionCauseClosed
			return Sandbox{}, err
		}
	}
	output, err := s.command.Run(ctx, "docker", s.startArgsForNetwork(name, taskID, skillSnapshot, networkName, proxyURL, socksURL)...)
	if err != nil {
		s.pendingCleanup[taskID] = runner.TaskDestructionCauseClosed
		return Sandbox{}, fmt.Errorf("start task sandbox: %w", err)
	}
	containerID := strings.TrimSpace(string(output))
	if containerID == "" {
		s.pendingCleanup[taskID] = runner.TaskDestructionCauseClosed
		return Sandbox{}, fmt.Errorf("start task sandbox: Docker returned no container ID")
	}
	return Sandbox{TaskID: taskID, Name: name, ContainerID: containerID}, nil
}

const taskContainerOwnershipFormat = `{{.Id}}|{{index .Config.Labels "io.artex.sandbox"}}|{{index .Config.Labels "io.artex.supervisor"}}|{{index .Config.Labels "io.artex.task-id"}}`

func (s *DockerSupervisor) findTaskContainer(ctx context.Context, name string, taskID int64) (string, error) {
	output, err := s.command.Run(ctx, "docker", "container", "inspect", "--format", taskContainerOwnershipFormat, name)
	if err != nil {
		if dockerContainerNotFound(output, err) {
			return "", nil
		}
		return "", fmt.Errorf("inspect task sandbox ownership: %w", err)
	}
	fields := strings.Split(strings.TrimSpace(string(output)), "|")
	if len(fields) != 4 || fields[0] == "" || fields[1] != "worker-runner" || fields[2] != s.cfg.Instance || fields[3] != strconv.FormatInt(taskID, 10) {
		return "", fmt.Errorf("task sandbox container does not belong to this Supervisor and task")
	}
	return fields[0], nil
}

func (s *DockerSupervisor) verifyTrackedContainerID(taskID int64, id string) error {
	if id == "" {
		return nil
	}
	for _, expected := range []string{s.expectedOrphans[taskID], s.knownContainers[taskID]} {
		if expected != "" && expected != id {
			return errors.New("task sandbox container ID changed")
		}
	}
	return nil
}

func (s *DockerSupervisor) inspectEndpoint(ctx context.Context, id string) (string, error) {
	return s.inspectEndpointOnNetwork(ctx, id, s.cfg.Network)
}

func (s *DockerSupervisor) inspectEndpointOnNetwork(ctx context.Context, id, network string) (string, error) {
	format := fmt.Sprintf(`{{with index .NetworkSettings.Networks %q}}{{.IPAddress}}{{end}}`, network)
	output, err := s.command.Run(ctx, "docker", "container", "inspect", "--format", format, id)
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

func (s *DockerSupervisor) destroyTaskContainerLocked(ctx context.Context, taskID int64, id string) error {
	if err := s.unregisterEgressLocked(ctx, taskID, id); err != nil {
		return err
	}
	if id != "" {
		if err := s.removeLocked(ctx, id); err != nil {
			return err
		}
	}
	if s.taskNetworks != nil {
		network, ok := s.ownedNetworks[taskID]
		if !ok {
			var err error
			network, err = s.taskNetworks.network(taskID)
			if err != nil {
				return err
			}
		}
		if err := s.taskNetworks.remove(ctx, network); err != nil {
			return fmt.Errorf("remove task network: %w", err)
		}
		delete(s.ownedNetworks, taskID)
	}
	return s.removeSkillSnapshot(taskID)
}

func (s *DockerSupervisor) removeLocked(ctx context.Context, id string) error {
	output, err := s.command.Run(ctx, "docker", "rm", "--force", id)
	if err != nil && !dockerContainerNotFound(output, err) {
		return fmt.Errorf("destroy task sandbox: %w", err)
	}
	return nil
}

// unregisterEgressLocked leaves the Runner record available for a later retry
// when revocation fails. Disconnecting it stops further requests from this Runner.
func (s *DockerSupervisor) unregisterEgressLocked(ctx context.Context, taskID int64, id string) error {
	if s.egress == nil {
		return fmt.Errorf("sandbox egress admin client is unavailable")
	}
	if err := s.egress.Unregister(ctx, taskID); err == nil {
		return nil
	} else {
		if id != "" {
			disconnectCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			if disconnectErr := s.disconnectTaskNetwork(disconnectCtx, taskID, id); disconnectErr != nil {
				return fmt.Errorf("revoke sandbox egress registration: %w; disconnect sandbox network: %v", err, disconnectErr)
			}
		}
		return fmt.Errorf("revoke sandbox egress registration: %w", err)
	}
}

func (s *DockerSupervisor) disconnectTaskNetwork(ctx context.Context, taskID int64, id string) error {
	if s.taskNetworks == nil {
		return s.disconnectSandboxNetwork(ctx, id)
	}
	network, ok := s.ownedNetworks[taskID]
	if !ok {
		return errors.New("task network is not tracked")
	}
	info, exists, err := s.taskNetworks.inspect(ctx, network)
	if err != nil || !exists {
		return err
	}
	if _, present := info.Containers[id]; !present {
		return nil
	}
	_, err = s.command.Run(ctx, "docker", "network", "disconnect", "--force", info.ID, id)
	return err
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
	return s.startArgsForNetwork(name, taskID, skillSnapshot, s.cfg.Network, s.cfg.EgressProxyURL, s.cfg.EgressSocksProxyURL)
}

func (s *DockerSupervisor) startArgsForNetwork(name string, taskID int64, skillSnapshot, networkName, proxyURL, socksURL string) []string {
	args := []string{
		"run", "--detach", "--rm", "--pull=never", "--name", name,
		"--label", "io.artex.sandbox=worker-runner",
		"--label", "io.artex.supervisor=" + s.cfg.Instance,
		"--label", fmt.Sprintf("io.artex.task-id=%d", taskID),
		"--network", networkName,
		"--user", runnerUID,
		"--read-only",
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges:true",
		"--pids-limit", fmt.Sprintf("%d", s.cfg.PIDs),
		"--memory", s.cfg.Memory,
		"--cpus", s.cfg.CPU,
		"--tmpfs", "/tmp:rw,nosuid,nodev,mode=1777,size=128m",
		"--tmpfs", "/workspace:rw,nosuid,nodev,mode=0777,size=512m",
		// Override the shared image VOLUME so Runners get no persistent data volume.
		"--tmpfs", runnerEmptyDataMount,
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
		"-runner-proxy", proxyURL,
		"-runner-egress-capability-proxy",
	)
	if socksURL != "" {
		args = append(args, "-runner-socks-proxy", socksURL)
	}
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
		if err := os.Chmod(target, 0o600|(info.Mode().Perm()&0o111)); err != nil {
			return err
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
		// Snapshot files belong to the Supervisor, while the Runner has another UID.
		mode := os.FileMode(0o444)
		if info.Mode().Perm()&0o111 != 0 {
			mode = 0o555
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

func (s *DockerSupervisor) sandboxName(taskID int64) (string, error) {
	if taskID <= 0 {
		return "", fmt.Errorf("sandbox task ID must be positive")
	}
	return fmt.Sprintf("artex-sandbox-%s-%d", s.cfg.Instance, taskID), nil
}
