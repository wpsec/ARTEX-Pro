package sandbox

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wpsec/ARTEX-local/runner"
)

func TestTaskNetworkRealDockerIsolation(t *testing.T) {
	image := strings.TrimSpace(os.Getenv("ARTEX_TEST_DOCKER_NETWORK_IMAGE"))
	pool := strings.TrimSpace(os.Getenv("ARTEX_TEST_DOCKER_NETWORK_POOL"))
	if image == "" || pool == "" {
		t.Skip("set ARTEX_TEST_DOCKER_NETWORK_IMAGE to a local Python image and ARTEX_TEST_DOCKER_NETWORK_POOL to an unused private CIDR with room for two /29 networks")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	instance := fmt.Sprintf("net-test-%d-%d", os.Getpid(), time.Now().UnixNano())
	docker := systemCommandRunner{}
	run := func(ctx context.Context, args ...string) string {
		t.Helper()
		out, err := docker.Run(ctx, "docker", args...)
		if err != nil {
			t.Fatalf("docker %s: %v: %s", strings.Join(args, " "), err, out)
		}
		return strings.TrimSpace(string(out))
	}
	cleanup := func(action func(context.Context) error) {
		t.Cleanup(func() {
			cleanupCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := action(cleanupCtx); err != nil {
				t.Errorf("clean up Docker fixture: %v", err)
			}
		})
	}
	seed := run(ctx, "network", "create", "--internal", "--ipv6=false", instance+"-control")
	if !validDockerID(seed) {
		t.Fatalf("invalid fixture network ID %q", seed)
	}
	cleanup(func(ctx context.Context) error {
		out, err := docker.Run(ctx, "docker", "network", "rm", seed)
		if err != nil {
			return fmt.Errorf("remove control network: %w: %s", err, out)
		}
		return nil
	})
	stop := func(ctx context.Context, id string) error {
		out, err := docker.Run(ctx, "docker", "stop", "--time", "1", id)
		if err != nil && !dockerContainerNotFound(out, err) {
			return fmt.Errorf("stop fixture: %w: %s", err, out)
		}
		return nil
	}
	start := func(network, suffix string, taskID int64, command ...string) string {
		t.Helper()
		name := instance + "-" + suffix
		labels := []string{}
		if taskID > 0 {
			name = fmt.Sprintf("artex-sandbox-%s-%d", instance, taskID)
			labels = []string{"--label", "io.artex.sandbox=worker-runner", "--label", "io.artex.supervisor=" + instance,
				"--label", fmt.Sprintf("io.artex.task-id=%d", taskID)}
		}
		args := []string{"run", "--detach", "--rm", "--pull=never", "--network", network, "--name", name,
			"--user", "65532:65532", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
			"--pids-limit", "32", "--memory", "64m"}
		args = append(args, labels...)
		args = append(args, "--entrypoint", "timeout", image, "120")
		id := run(ctx, append(args, command...)...)
		if !validDockerID(id) {
			t.Fatalf("invalid fixture container ID %q", id)
		}
		cleanup(func(ctx context.Context) error { return stop(ctx, id) })
		return id
	}
	serve := []string{"python", "-B", "-m", "http.server", "8000", "--directory", "/tmp"}
	supervisor := start(seed, "supervisor", 0, serve...)
	egress := start(seed, "egress", 0, serve...)
	controlIP, err := netip.ParseAddr(run(ctx, "container", "inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", supervisor))
	if err != nil {
		t.Fatalf("invalid control network fixture address: %v", err)
	}
	manager, err := newTaskNetworkManager(docker, fakeEgressAdmin{}, instance, pool, supervisor, egress)
	if err != nil {
		t.Fatal(err)
	}
	if manager.pool.Bits() > 28 {
		t.Fatal("fixture pool must fit two task networks")
	}
	createTask := func(taskID int64) (taskNetwork, string, netip.Addr, netip.Addr) {
		t.Helper()
		network, err := manager.create(ctx, taskID)
		if network.Name != "" {
			cleanup(func(ctx context.Context) error { return manager.remove(ctx, network) })
		}
		if err != nil {
			t.Fatal(err)
		}
		sharedIP, err := manager.connect(ctx, network)
		if err != nil {
			t.Fatal(err)
		}
		id := start(network.ID, "", taskID, serve...)
		info, exists, err := manager.inspect(ctx, network)
		if err != nil || !exists || len(info.Containers) != 3 {
			t.Fatalf("task %d network: exists=%v members=%d err=%v", taskID, exists, len(info.Containers), err)
		}
		ip, err := netip.ParsePrefix(info.Containers[id].IPv4Address)
		if err != nil || !network.Subnet.Contains(ip.Addr()) {
			t.Fatalf("task %d fixture address: %v", taskID, err)
		}
		return network, id, ip.Addr(), sharedIP
	}
	netA, a, ipA, sharedA := createTask(1)
	netB, b, ipB, sharedB := createTask(2)
	const head = `import http.client, sys
c = http.client.HTTPConnection(sys.argv[1], 8000, timeout=1)
try:
    c.request("HEAD", "/")
    status = c.getresponse().status
except OSError:
    sys.exit(23)
sys.exit(0 if status == 200 else 24)`
	probe := func(id string, ip netip.Addr) ([]byte, error) {
		return docker.Run(ctx, "docker", "exec", id, "python", "-B", "-c", head, ip.String())
	}
	waitReachable := func(id string, ip netip.Addr) {
		t.Helper()
		for i := 0; i < 4; i++ {
			if _, err := probe(id, ip); err == nil {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		out, err := probe(id, ip)
		if err != nil {
			t.Fatalf("HTTP fixture at %s is unreachable: %v: %s", ip, err, out)
		}
	}
	assertIsolated := func(id string, ip netip.Addr) {
		t.Helper()
		out, err := probe(id, ip)
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 23 {
			t.Fatalf("expected connection to %s to be denied: %v: %s", ip, err, out)
		}
	}
	waitReachable(a, ipA)
	waitReachable(b, ipB)
	waitReachable(a, sharedA)
	waitReachable(b, sharedB)
	waitReachable(egress, controlIP)
	assertIsolated(a, controlIP)
	assertIsolated(b, controlIP)
	assertIsolated(a, ipB)
	assertIsolated(b, ipA)
	cfg := testConfig()
	cfg.Instance = instance
	resolver, err := newTestDockerSupervisor(t, cfg, docker)
	if err != nil {
		t.Fatal(err)
	}
	resolver.taskNetworks = manager
	resolver.ownedNetworks[1], resolver.ownedNetworks[2] = netA, netB
	resolver.knownContainers[1], resolver.knownContainers[2] = a, b
	resolver.endpoints[1], resolver.endpoints[2] = "http://"+ipA.String()+":8000", "http://"+ipB.String()+":8000"
	resolver.metrics[1] = &sandboxTaskMetric{metric: runner.SandboxTaskMetric{TaskID: 1, CreatedAt: time.Now()}, containerID: a}
	keys := t.TempDir()
	publicKey := filepath.Join(keys, "public", "runner.pub")
	signer, err := runner.LoadOrCreateSigner(filepath.Join(keys, "private", "runner.key"), publicKey)
	if err != nil {
		t.Fatal(err)
	}
	gateway, err := NewServer(publicKey, resolver)
	if err != nil {
		t.Fatal(err)
	}
	denied := httptest.NewRecorder()
	gateway.ServeHTTP(denied, httptest.NewRequest(http.MethodPost, "/v1/tasks/close", strings.NewReader(`{"capability":"invalid"}`)))
	if denied.Code != http.StatusUnauthorized {
		t.Fatalf("unsigned close status=%d", denied.Code)
	}
	waitReachable(a, sharedA)
	server := httptest.NewServer(gateway)
	t.Cleanup(server.Close)
	client, err := runner.NewClient(server.URL, signer)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.CloseTaskWithCause(ctx, 1, runner.TaskDestructionCauseHoneypotDetected); err != nil {
		t.Fatal(err)
	}
	if out, err := docker.Run(ctx, "docker", "container", "inspect", a); !dockerContainerNotFound(out, err) {
		t.Fatalf("closed task container still exists: %v", err)
	}
	if endpoint, found, err := resolver.Lookup(ctx, 1); err != nil || found || endpoint != "" {
		t.Fatalf("closed task is still routable: found=%v err=%v", found, err)
	}
	if metric := resolver.metrics[1].metric; metric.DestroyedAt == nil || metric.DestructionCause != runner.TaskDestructionCauseHoneypotDetected {
		t.Fatalf("close lost its lifecycle classification: %+v", metric)
	}
	if err := client.CloseTaskWithCause(ctx, 1, runner.TaskDestructionCauseHoneypotDetected); err != nil {
		t.Fatal(err)
	}
	waitReachable(b, sharedB)
	remaining, err := manager.discover(ctx)
	if err != nil || len(remaining) != 1 || remaining[0] != netB {
		t.Fatalf("network cleanup affected the other task: %v, err=%v", remaining, err)
	}
}
