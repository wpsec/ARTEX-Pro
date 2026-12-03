package sandbox

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestDockerSupervisorDiscoversRealOrphan(t *testing.T) {
	image := strings.TrimSpace(os.Getenv("ARTEX_TEST_DOCKER_IMAGE"))
	if image == "" {
		t.Skip("ARTEX_TEST_DOCKER_IMAGE is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 75*time.Second)
	defer cancel()
	cfg := testConfig()
	cfg.Instance = fmt.Sprintf("integration-%d-%d", os.Getpid(), time.Now().UnixNano())
	supervisor, err := newTestDockerSupervisor(t, cfg, systemCommandRunner{})
	if err != nil {
		t.Fatal(err)
	}
	name, err := supervisor.sandboxName(42)
	if err != nil {
		t.Fatal(err)
	}
	output, err := exec.CommandContext(ctx, "docker", "run", "--detach", "--rm", "--pull=never", "--network", "none",
		"--name", name, "--label", "io.artex.sandbox=worker-runner", "--label", "io.artex.supervisor="+cfg.Instance,
		"--label", "io.artex.task-id=42", "--entrypoint", "sleep", image, "20").CombinedOutput()
	if err != nil {
		t.Fatalf("start temporary container: %v: %s", err, output)
	}
	id := strings.TrimSpace(string(output))
	if err := supervisor.DiscoverOrphanedRunners(ctx); err != nil {
		t.Fatal(err)
	}
	if supervisor.expectedOrphans[42] != id || supervisor.pendingCleanup[42] == "" {
		t.Fatalf("real orphan was not discovered: expected=%q", supervisor.expectedOrphans[42])
	}
	if _, err := supervisor.Ensure(ctx, 42); err == nil {
		t.Fatal("orphan must not be reused")
	}
	if output, err := exec.CommandContext(ctx, "docker", "wait", id).CombinedOutput(); err != nil || strings.TrimSpace(string(output)) != "0" {
		t.Fatalf("temporary container exit: %v: %s", err, output)
	}
	if err := supervisor.RetryPendingCleanup(ctx); err != nil {
		t.Fatal(err)
	}
	if len(supervisor.pendingCleanup) != 0 || len(supervisor.expectedOrphans) != 0 {
		t.Fatalf("cleanup state remains: %#v", supervisor.pendingCleanup)
	}
}
