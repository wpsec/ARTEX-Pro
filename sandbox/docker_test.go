package sandbox

import (
	"context"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/wpsec/ARTEX-local/runner"
)

type commandCall struct {
	name string
	args []string
}

type fakeCommandRunner struct {
	output []byte
	err    error
	calls  []commandCall
	run    func(name string, args ...string) ([]byte, error)
}

type contextCheckingCommandRunner struct {
	calls    []commandCall
	deadline time.Time
}

func (f *contextCheckingCommandRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, commandCall{name: name, args: append([]string(nil), args...)})
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if args[0] == "container" {
		f.deadline, _ = ctx.Deadline()
		return []byte("runner-42-id|worker-runner|artex-supervisor|42"), nil
	}
	return nil, nil
}

type fakeEgressAdmin struct{}

func (fakeEgressAdmin) Ready(context.Context) error                               { return nil }
func (fakeEgressAdmin) VerifyNetwork(context.Context, string) error               { return nil }
func (fakeEgressAdmin) AuthorizeNetworkPool(context.Context, int64, string) error { return nil }
func (fakeEgressAdmin) Register(context.Context, int64, string) error             { return nil }
func (fakeEgressAdmin) Unregister(context.Context, int64) error                   { return nil }
func (fakeEgressAdmin) ClearSupervisor(context.Context) error                     { return nil }

type recordingEgressAdmin struct {
	registered []struct {
		taskID int64
		ip     string
	}
	unregistered []int64
	clearCount   int
	err          error
}

func (f *recordingEgressAdmin) VerifyNetwork(context.Context, string) error { return f.err }
func (f *recordingEgressAdmin) AuthorizeNetworkPool(context.Context, int64, string) error {
	return f.err
}

type selectiveEgressAdmin struct {
	fakeEgressAdmin
	failingTask int64
}

func (f selectiveEgressAdmin) Unregister(_ context.Context, taskID int64) error {
	if taskID == f.failingTask {
		return errors.New("gateway unavailable for task")
	}
	return nil
}

func (f *recordingEgressAdmin) Ready(context.Context) error { return f.err }
func (f *recordingEgressAdmin) Register(_ context.Context, taskID int64, ip string) error {
	if f.err != nil {
		return f.err
	}
	f.registered = append(f.registered, struct {
		taskID int64
		ip     string
	}{taskID, ip})
	return nil
}
func (f *recordingEgressAdmin) Unregister(_ context.Context, taskID int64) error {
	if f.err != nil {
		return f.err
	}
	f.unregistered = append(f.unregistered, taskID)
	return nil
}
func (f *recordingEgressAdmin) ClearSupervisor(context.Context) error {
	if f.err != nil {
		return f.err
	}
	f.clearCount++
	return nil
}

func newTestDockerSupervisor(t *testing.T, cfg Config, command commandRunner) (*DockerSupervisor, error) {
	t.Helper()
	return newDockerSupervisorWithEgress(cfg, command, fakeEgressAdmin{})
}

var _ TaskRunnerResolver = (*DockerSupervisor)(nil)

func (f *fakeCommandRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, commandCall{name: name, args: append([]string(nil), args...)})
	if f.run != nil {
		return f.run(name, args...)
	}
	return f.output, f.err
}

func testConfig() Config {
	return Config{
		Instance:          "artex-supervisor",
		Image:             "registry.example/artex@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Network:           "artex-egress-task-net",
		PublicKeyPath:     "/srv/artex/runner-public/runner.pub",
		EgressProxyURL:    "http://egress-proxy:8080",
		EgressProxyCAPath: "/srv/artex/runner-public/egress-ca.pem",
		EgressAdminURL:    "http://127.0.0.1:8081",
		EgressAdminToken:  "test-egress-admin-token",
		CPU:               "1.0",
		Memory:            "1g",
		PIDs:              256,
	}
}

func TestDockerSupervisorStartUsesOnlyFixedHardenedArgs(t *testing.T) {
	fake := &fakeCommandRunner{output: []byte("container-id\n")}
	supervisor, err := newTestDockerSupervisor(t, testConfig(), fake)
	if err != nil {
		t.Fatal(err)
	}
	sandbox, err := supervisor.Start(context.Background(), 42)
	if err != nil {
		t.Fatal(err)
	}
	if sandbox != (Sandbox{TaskID: 42, Name: "artex-sandbox-artex-supervisor-42", ContainerID: "container-id"}) {
		t.Fatalf("sandbox = %#v", sandbox)
	}
	if len(fake.calls) != 1 || fake.calls[0].name != "docker" {
		t.Fatalf("Docker calls = %#v", fake.calls)
	}
	args := fake.calls[0].args
	for _, required := range []string{
		"--detach", "--rm", "--pull=never", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
		"--user", runnerUID, "--network", testConfig().Network, "--pids-limit", "256", "--memory", "1g", "--cpus", "1.0",
		"/workspace:rw,nosuid,nodev,mode=0777,size=512m", runnerEmptyDataMount, "-runner", "-runner-public-key", publicKeyMount,
	} {
		if !contains(args, required) {
			t.Fatalf("Docker args missing %q: %#v", required, args)
		}
	}
	joined := strings.Join(args, " ")
	for _, forbidden := range []string{"--privileged", "docker.sock", "dst=/app/data", "/app/skills", " build ", " pull "} {
		if strings.Contains(joined, forbidden) {
			t.Fatalf("Docker args contain forbidden %q: %s", forbidden, joined)
		}
	}
	if !strings.Contains(joined, testConfig().Image) || !strings.Contains(joined, "--entrypoint /app/artex") {
		t.Fatalf("Runner image or entrypoint missing: %s", joined)
	}
}

func TestDockerSupervisorSnapshotsSkillsReadOnlyPerTask(t *testing.T) {
	base := t.TempDir()
	source := filepath.Join(base, "skills-source")
	if err := os.MkdirAll(filepath.Join(source, "network", "scripts"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "network", "SKILL.md"), []byte("# Network\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "network", "scripts", "probe.sh"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := testConfig()
	cfg.SkillsSourcePath = source
	cfg.SkillsSnapshotRoot = filepath.Join(base, "snapshots")
	fake := &fakeCommandRunner{run: func(_ string, args ...string) ([]byte, error) {
		if args[0] == "container" {
			return []byte("container-id|worker-runner|artex-supervisor|42\n"), nil
		}
		return []byte("container-id\n"), nil
	}}
	supervisor, err := newTestDockerSupervisor(t, cfg, fake)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := supervisor.Start(context.Background(), 42); err != nil {
		t.Fatal(err)
	}
	snapshot := filepath.Join(cfg.SkillsSnapshotRoot, "task-42")
	content, err := os.ReadFile(filepath.Join(snapshot, "network", "SKILL.md"))
	if err != nil || string(content) != "# Network\n" {
		t.Fatalf("skills snapshot content=%q err=%v", content, err)
	}
	info, err := os.Stat(filepath.Join(snapshot, "network", "scripts", "probe.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o555 {
		t.Fatalf("Runner cannot read/execute snapshot script: mode=%v", info.Mode())
	}
	info, err = os.Stat(filepath.Join(snapshot, "network", "SKILL.md"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o444 {
		t.Fatalf("Runner cannot read immutable skill: mode=%v", info.Mode())
	}
	joined := strings.Join(fake.calls[0].args, " ")
	wantMount := "src=" + snapshot + ",dst=" + skillsMount + ",readonly"
	if !strings.Contains(joined, wantMount) || !strings.Contains(joined, "-runner-skills-dir "+skillsMount) {
		t.Fatalf("skills snapshot mount missing: %s", joined)
	}
	if err := supervisor.Stop(context.Background(), 42, runner.TaskDestructionCauseClosed); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(snapshot); !os.IsNotExist(err) {
		t.Fatalf("skills snapshot remains after stop: %v", err)
	}
}

func TestDockerSupervisorRejectsLinkedSkillsSource(t *testing.T) {
	base := t.TempDir()
	source := filepath.Join(base, "skills-source")
	if err := os.MkdirAll(source, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(base, "outside"), filepath.Join(source, "linked")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	cfg := testConfig()
	cfg.SkillsSourcePath = source
	cfg.SkillsSnapshotRoot = filepath.Join(base, "snapshots")
	fake := &fakeCommandRunner{output: []byte("container-id\n")}
	supervisor, err := newTestDockerSupervisor(t, cfg, fake)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := supervisor.Start(context.Background(), 42); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("linked skills source error=%v", err)
	}
	if len(fake.calls) != 0 {
		t.Fatalf("Docker must not start with linked skills source: %#v", fake.calls)
	}
}

func TestDockerSupervisorReconcileRemovesOnlyTaskSkillSnapshots(t *testing.T) {
	base := t.TempDir()
	source := filepath.Join(base, "skills-source")
	if err := os.MkdirAll(source, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "SKILL.md"), []byte("# skill\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := testConfig()
	cfg.SkillsSourcePath = source
	cfg.SkillsSnapshotRoot = filepath.Join(base, "snapshots")
	fake := &fakeCommandRunner{}
	supervisor, err := newTestDockerSupervisor(t, cfg, fake)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := supervisor.prepareSkillSnapshot(42); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfg.SkillsSnapshotRoot, "keep.txt"), []byte("unrelated"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := supervisor.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(cfg.SkillsSnapshotRoot, "task-42")); !os.IsNotExist(err) {
		t.Fatalf("task skills snapshot remains after reconcile: %v", err)
	}
	if _, err := os.Stat(filepath.Join(cfg.SkillsSnapshotRoot, "keep.txt")); err != nil {
		t.Fatalf("unrelated snapshot-root file was removed: %v", err)
	}
}

func TestDockerSupervisorReconcilesOnlyOwnOrphans(t *testing.T) {
	fake := &fakeCommandRunner{output: []byte("abc123|running\ndef456|exited\n")}
	supervisor, err := newTestDockerSupervisor(t, testConfig(), fake)
	if err != nil {
		t.Fatal(err)
	}
	if err := supervisor.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	want := []commandCall{
		{name: "docker", args: []string{"ps", "--all", "--no-trunc", "--format", "{{.ID}}|{{.State}}", "--filter", "label=io.artex.sandbox=worker-runner", "--filter", "label=io.artex.supervisor=artex-supervisor"}},
		{name: "docker", args: []string{"network", "disconnect", "--force", "artex-egress-task-net", "abc123"}},
		{name: "docker", args: []string{"rm", "--force", "abc123"}},
		{name: "docker", args: []string{"rm", "--force", "def456"}},
	}
	if !reflect.DeepEqual(fake.calls, want) {
		t.Fatalf("Docker calls = %#v, want %#v", fake.calls, want)
	}
}

func TestDockerSupervisorStopOnlyRemovesTaskContainer(t *testing.T) {
	fake := &fakeCommandRunner{output: []byte("runner-42-id|worker-runner|artex-supervisor|42\n")}
	supervisor, err := newTestDockerSupervisor(t, testConfig(), fake)
	if err != nil {
		t.Fatal(err)
	}
	if err := supervisor.Stop(context.Background(), 42, runner.TaskDestructionCauseClosed); err != nil {
		t.Fatal(err)
	}
	want := []commandCall{
		{name: "docker", args: []string{"container", "inspect", "--format", taskContainerOwnershipFormat, "artex-sandbox-artex-supervisor-42"}},
		{name: "docker", args: []string{"rm", "--force", "runner-42-id"}},
	}
	if !reflect.DeepEqual(fake.calls, want) {
		t.Fatalf("Docker calls = %#v, want %#v", fake.calls, want)
	}
}

func TestDockerSupervisorStopTreatsMissingTaskContainerAsAlreadyCleaned(t *testing.T) {
	fake := &fakeCommandRunner{output: []byte("Error response from daemon: No such container"), err: errors.New("exit status 1")}
	supervisor, err := newTestDockerSupervisor(t, testConfig(), fake)
	if err != nil {
		t.Fatal(err)
	}
	if err := supervisor.Stop(context.Background(), 42, runner.TaskDestructionCauseClosed); err != nil {
		t.Fatalf("Stop missing sandbox: %v", err)
	}
	if len(fake.calls) != 1 {
		t.Fatalf("only the ownership lookup is needed: %#v", fake.calls)
	}
}

func TestDockerSupervisorRejectsContainerOwnedByAnotherDeployment(t *testing.T) {
	fake := &fakeCommandRunner{output: []byte("other-container-id|worker-runner|other-supervisor|42\n")}
	egress := &recordingEgressAdmin{}
	supervisor, err := newDockerSupervisorWithEgress(testConfig(), fake, egress)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := supervisor.Ensure(context.Background(), 42); err == nil || !strings.Contains(err.Error(), "does not belong") {
		t.Fatalf("Ensure error = %v", err)
	}
	if err := supervisor.Stop(context.Background(), 42, runner.TaskDestructionCauseClosed); err == nil || !strings.Contains(err.Error(), "does not belong") {
		t.Fatalf("Stop error = %v", err)
	}
	if len(fake.calls) != 2 || len(egress.registered) != 0 || len(egress.unregistered) != 0 {
		t.Fatalf("unowned container was used: calls=%#v, egress=%#v", fake.calls, egress)
	}
}

func TestDockerSupervisorRunnerNameDiffersAcrossDeployments(t *testing.T) {
	cfg := testConfig()
	first, err := newTestDockerSupervisor(t, cfg, &fakeCommandRunner{output: []byte("runner-a\n")})
	if err != nil {
		t.Fatal(err)
	}
	cfg.Instance = "other-supervisor"
	second, err := newTestDockerSupervisor(t, cfg, &fakeCommandRunner{output: []byte("runner-b\n")})
	if err != nil {
		t.Fatal(err)
	}
	a, err := first.Start(context.Background(), 42)
	if err != nil {
		t.Fatal(err)
	}
	b, err := second.Start(context.Background(), 42)
	if err != nil {
		t.Fatal(err)
	}
	if a.Name == b.Name {
		t.Fatalf("both Supervisors used container name %q", a.Name)
	}
}

func TestDockerSupervisorRegistersPrivateRunnerIPWithEgressGateway(t *testing.T) {
	t.Parallel()
	egress := &recordingEgressAdmin{}
	supervisor, err := newDockerSupervisorWithEgress(testConfig(), &fakeCommandRunner{}, egress)
	if err != nil {
		t.Fatal(err)
	}
	if err := supervisor.registerEgressLocked(context.Background(), 42, "http://192.0.2.12:8790"); err != nil {
		t.Fatal(err)
	}
	if got := egress.registered; !reflect.DeepEqual(got, []struct {
		taskID int64
		ip     string
	}{{42, "192.0.2.12"}}) {
		t.Fatalf("egress registration = %#v", got)
	}
}

func TestDockerSupervisorReRegistersCachedRunnerAfterEgressRestart(t *testing.T) {
	t.Parallel()
	egress := &recordingEgressAdmin{}
	supervisor, err := newDockerSupervisorWithEgress(testConfig(), &fakeCommandRunner{}, egress)
	if err != nil {
		t.Fatal(err)
	}
	endpoint := "http://192.0.2.12:8790"
	supervisor.endpoints[42] = endpoint

	got, err := supervisor.Ensure(context.Background(), 42)
	if err != nil {
		t.Fatal(err)
	}
	if got != endpoint {
		t.Fatalf("Ensure endpoint = %q, want %q", got, endpoint)
	}
	if want := []struct {
		taskID int64
		ip     string
	}{{42, "192.0.2.12"}}; !reflect.DeepEqual(egress.registered, want) {
		t.Fatalf("egress registrations = %#v, want %#v", egress.registered, want)
	}

	egress.err = errors.New("gateway unavailable")
	if got, err := supervisor.Ensure(context.Background(), 42); err == nil || got != "" {
		t.Fatalf("Ensure with failed registration = (%q, %v), want empty endpoint and error", got, err)
	}
}

func TestDockerSupervisorDisconnectsSandboxNetworkWhenEgressRevocationFails(t *testing.T) {
	t.Parallel()
	fake := &fakeCommandRunner{output: []byte("runner-42-id|worker-runner|artex-supervisor|42\n")}
	egress := &recordingEgressAdmin{err: errors.New("gateway unavailable")}
	supervisor, err := newDockerSupervisorWithEgress(testConfig(), fake, egress)
	if err != nil {
		t.Fatal(err)
	}
	supervisor.endpoints[42] = "http://192.0.2.42:8790"
	if err := supervisor.Stop(context.Background(), 42, runner.TaskDestructionCauseClosed); err == nil || !strings.Contains(err.Error(), "revoke sandbox egress") {
		t.Fatalf("Stop error = %v", err)
	}
	want := []commandCall{
		{name: "docker", args: []string{"container", "inspect", "--format", taskContainerOwnershipFormat, "artex-sandbox-artex-supervisor-42"}},
		{name: "docker", args: []string{"network", "disconnect", "--force", "artex-egress-task-net", "runner-42-id"}},
	}
	if !reflect.DeepEqual(fake.calls, want) {
		t.Fatalf("Docker calls = %#v, want %#v", fake.calls, want)
	}
	if _, found, err := supervisor.Lookup(context.Background(), 42); err != nil || found {
		t.Fatalf("Lookup after failed stop: found=%v err=%v", found, err)
	}
	if _, err := supervisor.Ensure(context.Background(), 42); err == nil || !strings.Contains(err.Error(), "cleanup is pending") {
		t.Fatalf("Ensure after failed stop: %v", err)
	}
	egress.err = nil
	if err := supervisor.RetryPendingCleanup(context.Background()); err != nil {
		t.Fatalf("retry pending cleanup: %v", err)
	}
	if _, pending := supervisor.pendingCleanup[42]; pending {
		t.Fatal("successful retry retained pending cleanup")
	}
	if len(fake.calls) != 4 || !reflect.DeepEqual(fake.calls[3].args, []string{"rm", "--force", "runner-42-id"}) {
		t.Fatalf("cleanup retry calls = %#v", fake.calls)
	}
}

func TestDockerSupervisorStopCleansUpAfterCallerCancellation(t *testing.T) {
	fake := &contextCheckingCommandRunner{}
	supervisor, err := newTestDockerSupervisor(t, testConfig(), fake)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := supervisor.Stop(ctx, 42, runner.TaskDestructionCauseClosed); err != nil {
		t.Fatalf("cleanup after caller cancellation: %v", err)
	}
	if len(fake.calls) != 2 || !reflect.DeepEqual(fake.calls[1].args, []string{"rm", "--force", "runner-42-id"}) {
		t.Fatalf("Docker calls = %#v", fake.calls)
	}
}

func TestDockerSupervisorStopStartsCleanupTimeoutAfterLock(t *testing.T) {
	fake := &contextCheckingCommandRunner{}
	supervisor, err := newTestDockerSupervisor(t, testConfig(), fake)
	if err != nil {
		t.Fatal(err)
	}
	supervisor.mu.Lock()
	started := make(chan struct{})
	stopped := make(chan error, 1)
	go func() {
		close(started)
		stopped <- supervisor.Stop(t.Context(), 42, runner.TaskDestructionCauseClosed)
	}()
	<-started
	// Give Stop time to wait behind an operation for a different task.
	time.Sleep(50 * time.Millisecond)
	releasedAt := time.Now()
	supervisor.mu.Unlock()
	if err := <-stopped; err != nil {
		t.Fatal(err)
	}
	if want := releasedAt.Add(10 * time.Second); fake.deadline.Before(want) {
		t.Fatalf("cleanup deadline = %v, want at or after %v", fake.deadline, want)
	}
}

func TestDockerSupervisorDisconnectUsesIndependentContext(t *testing.T) {
	fake := &contextCheckingCommandRunner{}
	egress := &recordingEgressAdmin{err: context.DeadlineExceeded}
	supervisor, err := newDockerSupervisorWithEgress(testConfig(), fake, egress)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := supervisor.unregisterEgressLocked(ctx, 42, "runner-42-id"); err == nil || !strings.Contains(err.Error(), "revoke sandbox egress") {
		t.Fatalf("unregister error = %v", err)
	}
	if len(fake.calls) != 1 || !reflect.DeepEqual(fake.calls[0].args, []string{"network", "disconnect", "--force", testConfig().Network, "runner-42-id"}) {
		t.Fatalf("Docker calls = %#v", fake.calls)
	}
}

func TestDockerSupervisorFailedStartupDoesNotRemoveRunnerBeforeRevocation(t *testing.T) {
	fake := &fakeCommandRunner{run: func(_ string, args ...string) ([]byte, error) {
		switch args[0] {
		case "container":
			if args[3] == taskContainerOwnershipFormat {
				return []byte("No such container"), errors.New("exit status 1")
			}
			return []byte("192.0.2.12\n"), nil
		case "run":
			return []byte("runner-42-id\n"), nil
		case "network":
			if args[1] == "inspect" {
				return []byte("true|isolated|false|<no value>|192.0.2.0/24,"), nil
			}
			return nil, nil
		default:
			return nil, nil
		}
	}}
	egress := &recordingEgressAdmin{err: errors.New("gateway unavailable")}
	supervisor, err := newDockerSupervisorWithEgress(testConfig(), fake, egress)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := supervisor.Ensure(context.Background(), 42); err == nil || !strings.Contains(err.Error(), "revoke sandbox egress") {
		t.Fatalf("Ensure error = %v", err)
	}
	if len(fake.calls) != 5 || !reflect.DeepEqual(fake.calls[4].args, []string{"network", "disconnect", "--force", testConfig().Network, "runner-42-id"}) {
		t.Fatalf("Docker calls = %#v", fake.calls)
	}
	if _, err := supervisor.Ensure(context.Background(), 42); err == nil || !strings.Contains(err.Error(), "cleanup is pending") {
		t.Fatalf("Ensure after failed startup cleanup: %v", err)
	}
}

func TestDockerSupervisorTracksUncertainDockerStart(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{name: "docker error", err: errors.New("client timed out")},
		{name: "missing container id"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeCommandRunner{run: func(_ string, args ...string) ([]byte, error) {
				switch args[0] {
				case "run":
					return nil, tc.err
				case "container":
					return []byte("runner-42-id|worker-runner|artex-supervisor|42"), nil
				default:
					return nil, nil
				}
			}}
			supervisor, err := newTestDockerSupervisor(t, testConfig(), fake)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := supervisor.Start(context.Background(), 42); err == nil {
				t.Fatal("expected uncertain start to fail")
			}
			if _, err := supervisor.Ensure(context.Background(), 42); err == nil || !strings.Contains(err.Error(), "cleanup is pending") {
				t.Fatalf("Ensure after uncertain start: %v", err)
			}
			if err := supervisor.RetryPendingCleanup(context.Background()); err != nil {
				t.Fatalf("retry uncertain start cleanup: %v", err)
			}
			if _, pending := supervisor.pendingCleanup[42]; pending {
				t.Fatal("successful cleanup retained pending state")
			}
			if len(fake.calls) != 3 || !reflect.DeepEqual(fake.calls[2].args, []string{"rm", "--force", "runner-42-id"}) {
				t.Fatalf("Docker calls = %#v", fake.calls)
			}
		})
	}
}

func TestDockerSupervisorDiscoversLateRunnerWithoutTouchingActiveTask(t *testing.T) {
	lateAppeared := false
	fake := &fakeCommandRunner{run: func(_ string, args ...string) ([]byte, error) {
		switch args[0] {
		case "ps":
			if lateAppeared {
				return []byte("active-id|7\nlate-id|42\n"), nil
			}
			return []byte("active-id|7\n"), nil
		case "container":
			return []byte("late-id|worker-runner|artex-supervisor|42"), nil
		default:
			return nil, nil
		}
	}}
	supervisor, err := newTestDockerSupervisor(t, testConfig(), fake)
	if err != nil {
		t.Fatal(err)
	}
	supervisor.knownContainers[7] = "active-id"
	supervisor.endpoints[7] = "http://192.0.2.7:8790"
	if err := supervisor.DiscoverOrphanedRunners(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(supervisor.pendingCleanup) != 0 {
		t.Fatalf("active task scheduled for cleanup: %#v", supervisor.pendingCleanup)
	}
	lateAppeared = true
	if err := supervisor.DiscoverOrphanedRunners(context.Background()); err != nil {
		t.Fatal(err)
	}
	if supervisor.pendingCleanup[42] != runner.TaskDestructionCauseClosed {
		t.Fatalf("late runner not scheduled: %#v", supervisor.pendingCleanup)
	}
	if err := supervisor.RetryPendingCleanup(context.Background()); err != nil {
		t.Fatal(err)
	}
	if supervisor.knownContainers[7] != "active-id" || supervisor.endpoints[7] == "" {
		t.Fatal("active runner was affected")
	}
	if len(fake.calls) != 5 || !reflect.DeepEqual(fake.calls[4].args, []string{"rm", "--force", "late-id"}) {
		t.Fatalf("Docker calls = %#v", fake.calls)
	}
}

func TestDockerSupervisorOrphanDiscoveryRejectsChangedContainerID(t *testing.T) {
	fake := &fakeCommandRunner{run: func(_ string, args ...string) ([]byte, error) {
		if args[0] == "ps" {
			return []byte("old-id|42"), nil
		}
		return []byte("new-id|worker-runner|artex-supervisor|42"), nil
	}}
	supervisor, err := newTestDockerSupervisor(t, testConfig(), fake)
	if err != nil {
		t.Fatal(err)
	}
	if err := supervisor.DiscoverOrphanedRunners(context.Background()); err == nil {
		t.Fatal("expected changed container ID to be rejected")
	}
	if len(supervisor.pendingCleanup) != 0 {
		t.Fatalf("changed container scheduled for cleanup: %#v", supervisor.pendingCleanup)
	}
}

func TestDockerSupervisorOrphanCleanupRejectsReplacement(t *testing.T) {
	replaced := false
	fake := &fakeCommandRunner{run: func(_ string, args ...string) ([]byte, error) {
		if args[0] == "ps" {
			return []byte("old-id|42"), nil
		}
		if args[0] == "container" {
			if replaced {
				return []byte("new-id|worker-runner|artex-supervisor|42"), nil
			}
			return []byte("old-id|worker-runner|artex-supervisor|42"), nil
		}
		return nil, nil
	}}
	supervisor, err := newTestDockerSupervisor(t, testConfig(), fake)
	if err != nil {
		t.Fatal(err)
	}
	if err := supervisor.DiscoverOrphanedRunners(context.Background()); err != nil {
		t.Fatal(err)
	}
	replaced = true
	if err := supervisor.RetryPendingCleanup(context.Background()); err == nil || !strings.Contains(err.Error(), "container ID changed") {
		t.Fatalf("cleanup of replaced container: %v", err)
	}
	if len(fake.calls) != 3 || supervisor.expectedOrphans[42] != "old-id" {
		t.Fatalf("replacement was touched or guard lost: calls=%#v", fake.calls)
	}
}

func TestDockerSupervisorEnsureRejectsUntrackedRunner(t *testing.T) {
	fake := &fakeCommandRunner{output: []byte("late-id|worker-runner|artex-supervisor|42")}
	supervisor, err := newTestDockerSupervisor(t, testConfig(), fake)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := supervisor.Ensure(context.Background(), 42); err == nil || !strings.Contains(err.Error(), "requires cleanup") {
		t.Fatalf("Ensure untracked runner: %v", err)
	}
	if supervisor.pendingCleanup[42] != runner.TaskDestructionCauseClosed || len(fake.calls) != 1 {
		t.Fatalf("untracked runner state=%#v calls=%#v", supervisor.pendingCleanup, fake.calls)
	}
}

func TestDockerSupervisorRetryPendingCleanupContinuesAfterFailure(t *testing.T) {
	fake := &fakeCommandRunner{run: func(_ string, args ...string) ([]byte, error) {
		if args[0] == "container" {
			taskID := strings.TrimPrefix(args[len(args)-1], "artex-sandbox-artex-supervisor-")
			return []byte("runner-" + taskID + "-id|worker-runner|artex-supervisor|" + taskID), nil
		}
		return nil, nil
	}}
	supervisor, err := newDockerSupervisorWithEgress(testConfig(), fake, selectiveEgressAdmin{failingTask: 7})
	if err != nil {
		t.Fatal(err)
	}
	supervisor.pendingCleanup[7] = runner.TaskDestructionCauseClosed
	supervisor.pendingCleanup[42] = runner.TaskDestructionCauseCompleted
	if err := supervisor.RetryPendingCleanup(context.Background()); err == nil {
		t.Fatal("expected failed task cleanup to be reported")
	}
	if _, pending := supervisor.pendingCleanup[7]; !pending {
		t.Fatal("failed cleanup was lost")
	}
	if _, pending := supervisor.pendingCleanup[42]; pending {
		t.Fatal("successful cleanup was not cleared")
	}
	if len(fake.calls) != 4 || !reflect.DeepEqual(fake.calls[3].args, []string{"rm", "--force", "runner-42-id"}) {
		t.Fatalf("cleanup calls = %#v", fake.calls)
	}
}

func TestDockerSupervisorCloseRemovesOnlyTrackedTaskSandboxes(t *testing.T) {
	fake := &fakeCommandRunner{run: func(_ string, args ...string) ([]byte, error) {
		if args[0] == "container" {
			taskID := strings.TrimPrefix(args[len(args)-1], "artex-sandbox-artex-supervisor-")
			return []byte("runner-" + taskID + "-id|worker-runner|artex-supervisor|" + taskID), nil
		}
		return nil, nil
	}}
	supervisor, err := newTestDockerSupervisor(t, testConfig(), fake)
	if err != nil {
		t.Fatal(err)
	}
	supervisor.endpoints[7] = "http://172.20.0.7:8790"
	supervisor.endpoints[42] = "http://172.20.0.42:8790"
	if err := supervisor.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	want := []commandCall{
		{name: "docker", args: []string{"container", "inspect", "--format", taskContainerOwnershipFormat, "artex-sandbox-artex-supervisor-7"}},
		{name: "docker", args: []string{"rm", "--force", "runner-7-id"}},
		{name: "docker", args: []string{"container", "inspect", "--format", taskContainerOwnershipFormat, "artex-sandbox-artex-supervisor-42"}},
		{name: "docker", args: []string{"rm", "--force", "runner-42-id"}},
	}
	if !reflect.DeepEqual(fake.calls, want) {
		t.Fatalf("Docker calls = %#v, want %#v", fake.calls, want)
	}
	if len(supervisor.endpoints) != 0 {
		t.Fatalf("tracked endpoints remain: %#v", supervisor.endpoints)
	}
}

func TestDockerSupervisorCloseKeepsFailedCleanupPending(t *testing.T) {
	fake := &fakeCommandRunner{run: func(_ string, args ...string) ([]byte, error) {
		if args[0] == "container" {
			taskID := strings.TrimPrefix(args[len(args)-1], "artex-sandbox-artex-supervisor-")
			return []byte("runner-" + taskID + "-id|worker-runner|artex-supervisor|" + taskID), nil
		}
		return nil, nil
	}}
	supervisor, err := newDockerSupervisorWithEgress(testConfig(), fake, selectiveEgressAdmin{failingTask: 7})
	if err != nil {
		t.Fatal(err)
	}
	supervisor.endpoints[7] = "http://172.20.0.7:8790"
	supervisor.knownContainers[7] = "runner-7-id"
	supervisor.knownContainers[42] = "runner-42-id"
	if err := supervisor.Close(t.Context()); err == nil {
		t.Fatal("expected cleanup failure")
	}
	if endpoint, found, err := supervisor.Lookup(t.Context(), 7); err != nil || found || endpoint != "" {
		t.Fatalf("failed cleanup left a routable Runner: endpoint=%q found=%v err=%v", endpoint, found, err)
	}
	if cause := supervisor.pendingCleanup[7]; cause != runner.TaskDestructionCauseSupervisorShutdown {
		t.Fatalf("pending cleanup cause = %q", cause)
	}
	if supervisor.knownContainers[7] != "runner-7-id" || supervisor.knownContainers[42] != "" {
		t.Fatalf("tracked containers after partial cleanup: %v", supervisor.knownContainers)
	}
	supervisor.egress = fakeEgressAdmin{}
	if err := supervisor.RetryPendingCleanup(t.Context()); err != nil {
		t.Fatal(err)
	}
	if supervisor.knownContainers[7] != "" || supervisor.pendingCleanup[7] != "" {
		t.Fatal("successful retry left cleanup state")
	}
}

func TestDockerSupervisorCloseRejectsNewRunners(t *testing.T) {
	fake := &fakeCommandRunner{}
	supervisor, err := newTestDockerSupervisor(t, testConfig(), fake)
	if err != nil {
		t.Fatal(err)
	}
	if err := supervisor.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := supervisor.Ensure(context.Background(), 42); err == nil || !strings.Contains(err.Error(), "supervisor is closing") {
		t.Fatalf("Ensure after close: %v", err)
	}
	if _, err := supervisor.Start(context.Background(), 42); err == nil || !strings.Contains(err.Error(), "supervisor is closing") {
		t.Fatalf("Start after close: %v", err)
	}
	if len(fake.calls) != 0 {
		t.Fatalf("unexpected Docker calls: %#v", fake.calls)
	}
}

func TestDockerSupervisorRejectsUnsafeConfigAndTaskID(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*Config)
	}{
		{name: "mutable image", mutate: func(c *Config) { c.Image = "registry.example/artex:0.3.20" }},
		{name: "missing instance", mutate: func(c *Config) { c.Instance = "" }},
		{name: "missing egress proxy", mutate: func(c *Config) { c.EgressProxyURL = "" }},
		{name: "missing traffic proxy CA", mutate: func(c *Config) { c.EgressProxyCAPath = "" }},
		{name: "relative public key", mutate: func(c *Config) { c.PublicKeyPath = "runner.pub" }},
		{name: "partial skills snapshot", mutate: func(c *Config) { c.SkillsSourcePath = "/srv/artex/skills" }},
		{name: "overlapping skills paths", mutate: func(c *Config) {
			c.SkillsSourcePath, c.SkillsSnapshotRoot = "/srv/artex/skills", "/srv/artex/skills/snapshots"
		}},
		{name: "unlimited processes", mutate: func(c *Config) { c.PIDs = 0 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testConfig()
			tc.mutate(&cfg)
			if _, err := newTestDockerSupervisor(t, cfg, &fakeCommandRunner{}); err == nil {
				t.Fatal("unsafe config was accepted")
			}
		})
	}
	supervisor, err := newTestDockerSupervisor(t, testConfig(), &fakeCommandRunner{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := supervisor.Start(context.Background(), 0); err == nil {
		t.Fatal("zero task ID was accepted")
	}
}

func TestDockerSupervisorPropagatesDockerFailures(t *testing.T) {
	fake := &fakeCommandRunner{err: errors.New("docker unavailable")}
	supervisor, err := newTestDockerSupervisor(t, testConfig(), fake)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := supervisor.Start(context.Background(), 42); err == nil || !strings.Contains(err.Error(), "start task sandbox") {
		t.Fatalf("Start error = %v", err)
	}
	if err := supervisor.Stop(context.Background(), 42, runner.TaskDestructionCauseClosed); err == nil || !strings.Contains(err.Error(), "inspect task sandbox ownership") {
		t.Fatalf("Stop error = %v", err)
	}
}

func TestDockerSupervisorInspectsOnlyContainerPrivateEndpoint(t *testing.T) {
	fake := &fakeCommandRunner{output: []byte("172.20.0.15\n")}
	supervisor, err := newTestDockerSupervisor(t, testConfig(), fake)
	if err != nil {
		t.Fatal(err)
	}
	endpoint, err := supervisor.inspectEndpoint(context.Background(), "runner-42-id")
	if err != nil {
		t.Fatal(err)
	}
	if endpoint != "http://172.20.0.15:8790" {
		t.Fatalf("endpoint = %q", endpoint)
	}
	want := []commandCall{{name: "docker", args: []string{"container", "inspect", "--format", `{{with index .NetworkSettings.Networks "artex-egress-task-net"}}{{.IPAddress}}{{end}}`, "runner-42-id"}}}
	if !reflect.DeepEqual(fake.calls, want) {
		t.Fatalf("Docker calls = %#v, want %#v", fake.calls, want)
	}
}

func TestDockerSupervisorReadyVerifiesPinnedImageAndNetwork(t *testing.T) {
	fake := &fakeCommandRunner{run: func(name string, args ...string) ([]byte, error) {
		if name != "docker" {
			return nil, errors.New("unexpected command")
		}
		switch args[0] {
		case "version":
			return []byte("27.0.0\n"), nil
		case "image":
			return []byte("sha256:local-image\n"), nil
		case "network":
			return []byte("true|isolated|false|<no value>|192.0.2.0/24,\n"), nil
		default:
			return nil, errors.New("unexpected docker operation")
		}
	}}
	supervisor, err := newTestDockerSupervisor(t, testConfig(), fake)
	if err != nil {
		t.Fatal(err)
	}
	if err := supervisor.Ready(context.Background()); err != nil {
		t.Fatalf("Ready() error = %v", err)
	}
	want := []commandCall{
		{name: "docker", args: []string{"version", "--format", "{{.Server.Version}}"}},
		{name: "docker", args: []string{"image", "inspect", "--format", "{{.Id}}", testConfig().Image}},
		{name: "docker", args: []string{"network", "inspect", "--format", sandboxNetworkIsolationFormat, testConfig().Network}},
	}
	if !reflect.DeepEqual(fake.calls, want) {
		t.Fatalf("Docker calls = %#v, want %#v", fake.calls, want)
	}
}

func TestDockerSupervisorReadyRejectsMissingPrerequisite(t *testing.T) {
	fake := &fakeCommandRunner{run: func(_ string, args ...string) ([]byte, error) {
		if args[0] == "image" {
			return []byte("Error response from daemon: No such image"), errors.New("exit status 1")
		}
		return []byte("ready\n"), nil
	}}
	supervisor, err := newTestDockerSupervisor(t, testConfig(), fake)
	if err != nil {
		t.Fatal(err)
	}
	if err := supervisor.Ready(context.Background()); err == nil || !strings.Contains(err.Error(), "pinned image") {
		t.Fatalf("Ready() error = %v, want pinned image failure", err)
	}
}

func TestDockerSupervisorReadyRejectsNonInternalNetwork(t *testing.T) {
	fake := &fakeCommandRunner{run: func(_ string, args ...string) ([]byte, error) {
		if args[0] == "network" {
			return []byte("false\n"), nil
		}
		return []byte("ready\n"), nil
	}}
	supervisor, err := newTestDockerSupervisor(t, testConfig(), fake)
	if err != nil {
		t.Fatal(err)
	}
	if err := supervisor.Ready(context.Background()); err == nil || !strings.Contains(err.Error(), "internal") {
		t.Fatalf("Ready() error = %v, want internal network failure", err)
	}
}

func TestDockerSupervisorReadyRejectsHostReachableNetwork(t *testing.T) {
	for _, network := range []string{"true|nat|false|<no value>|192.0.2.0/24,", "true|isolated|true|nat|192.0.2.0/24,2001:db8::/64,"} {
		fake := &fakeCommandRunner{run: func(_ string, args ...string) ([]byte, error) {
			if args[0] == "network" {
				return []byte(network), nil
			}
			return []byte("ready"), nil
		}}
		supervisor, err := newTestDockerSupervisor(t, testConfig(), fake)
		if err != nil {
			t.Fatal(err)
		}
		if err := supervisor.Ready(context.Background()); err == nil || !strings.Contains(err.Error(), "isolated") {
			t.Fatalf("host-reachable network %q error=%v", network, err)
		}
	}
}

func TestDockerSupervisorRejectsUnprotectedNetworkBeforeRegistration(t *testing.T) {
	proxy := newTestEgressProxy(t, &fakeEgressPolicy{response: EgressPolicyResponse{Allowed: true}})
	server := httptest.NewServer(proxy.AdminHandler())
	defer server.Close()
	egress, err := NewEgressAdminClient(server.URL, proxy.adminToken, testConfig().Instance)
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeCommandRunner{run: func(_ string, args ...string) ([]byte, error) {
		switch args[0] {
		case "container":
			if args[3] == taskContainerOwnershipFormat {
				return []byte("No such container"), errors.New("exit status 1")
			}
			return []byte("192.0.2.12"), nil
		case "run":
			return []byte("runner-42-id"), nil
		case "network":
			return []byte("true|isolated|false|<no value>|192.0.2.0/24,"), nil
		case "rm":
			return nil, nil
		default:
			return nil, errors.New("unexpected Docker operation")
		}
	}}
	supervisor, err := newDockerSupervisorWithEgress(testConfig(), fake, egress)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := supervisor.Ensure(context.Background(), 42); err == nil || !strings.Contains(err.Error(), "not protected") {
		t.Fatalf("unprotected network accepted: %v", err)
	}
	if len(proxy.registrations) != 0 {
		t.Fatal("unprotected Runner was registered")
	}
	last := fake.calls[len(fake.calls)-1]
	if !reflect.DeepEqual(last.args, []string{"rm", "--force", "runner-42-id"}) {
		t.Fatalf("Runner was not cleaned up: %#v", last)
	}
}

func TestDockerSupervisorRequiresEveryEnabledNetworkSubnet(t *testing.T) {
	for _, network := range []string{
		"true|isolated|false|<no value>|",
		"true|isolated|true|isolated|192.0.2.0/24,",
		"true|isolated|true|isolated|2001:db8::/64,",
		"true|isolated|false|<no value>|bad-subnet,",
	} {
		fake := &fakeCommandRunner{output: []byte(network)}
		supervisor, err := newTestDockerSupervisor(t, testConfig(), fake)
		if err != nil {
			t.Fatal(err)
		}
		if err := supervisor.verifySandboxNetwork(context.Background()); err == nil {
			t.Fatalf("invalid network accepted: %q", network)
		}
	}
}

func TestParseDockerStats(t *testing.T) {
	t.Parallel()
	cpu, memory, ok := parseDockerStats("12.5%|64.25MiB / 1GiB\n")
	if !ok || cpu != 12.5 || memory != uint64(64.25*(1<<20)) {
		t.Fatalf("parseDockerStats = (%v, %d, %v)", cpu, memory, ok)
	}
	if _, _, ok := parseDockerStats("invalid"); ok {
		t.Fatal("invalid Docker stats were accepted")
	}
}

func TestDockerSupervisorMetricsSamplesActiveRunner(t *testing.T) {
	t.Parallel()
	fake := &fakeCommandRunner{run: func(name string, args ...string) ([]byte, error) {
		if name != "docker" || !reflect.DeepEqual(args, []string{"stats", "--no-stream", "--format", "{{.CPUPerc}}|{{.MemUsage}}", "runner-42-id"}) {
			return nil, errors.New("unexpected Docker metrics command")
		}
		return []byte("6.5%|96MiB / 1GiB\n"), nil
	}}
	supervisor, err := newTestDockerSupervisor(t, testConfig(), fake)
	if err != nil {
		t.Fatal(err)
	}
	supervisor.metrics[42] = &sandboxTaskMetric{metric: runner.SandboxTaskMetric{TaskID: 42, CreatedAt: time.Now().Add(-3 * time.Second)}, containerID: "runner-42-id"}
	metrics, err := supervisor.SandboxMetrics(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if metrics.ActiveRunners != 1 || len(metrics.Tasks) != 1 {
		t.Fatalf("metrics = %#v", metrics)
	}
	got := metrics.Tasks[0]
	if got.CPUPercentPeak != 6.5 || got.MemoryBytesPeak != 96*(1<<20) || got.RuntimeSeconds < 2 {
		t.Fatalf("task metric = %#v", got)
	}
	supervisor.mu.Lock()
	supervisor.markDestroyedLocked(42, "task_closed")
	supervisor.mu.Unlock()
	metrics, err = supervisor.SandboxMetrics(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if metrics.ActiveRunners != 0 || metrics.Tasks[0].DestroyedAt == nil || metrics.Tasks[0].DestructionCause != "task_closed" {
		t.Fatalf("destroyed metric = %#v", metrics.Tasks[0])
	}
}

func TestDockerSupervisorIgnoresStatsFromReplacedRunner(t *testing.T) {
	fake := &fakeCommandRunner{}
	supervisor, err := newTestDockerSupervisor(t, testConfig(), fake)
	if err != nil {
		t.Fatal(err)
	}
	old := &sandboxTaskMetric{metric: runner.SandboxTaskMetric{TaskID: 42}, containerID: "old-runner-id"}
	supervisor.metrics[42] = old
	fake.run = func(_ string, args ...string) ([]byte, error) {
		if args[0] != "stats" || args[len(args)-1] != old.containerID {
			return nil, errors.New("unexpected Docker metrics command")
		}
		supervisor.mu.Lock()
		supervisor.metrics[42] = &sandboxTaskMetric{metric: runner.SandboxTaskMetric{TaskID: 42}, containerID: "new-runner-id"}
		supervisor.mu.Unlock()
		return []byte("30.00%|64MiB / 1GiB"), nil
	}
	metrics, err := supervisor.SandboxMetrics(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(metrics.Tasks) != 1 || metrics.Tasks[0].CPUPercentPeak != 0 || metrics.Tasks[0].MemoryBytesPeak != 0 {
		t.Fatalf("replacement Runner inherited stale stats: %#v", metrics)
	}
}

func TestDockerSupervisorMetricsExcludeMissingRunner(t *testing.T) {
	t.Parallel()
	fake := &fakeCommandRunner{run: func(_ string, _ ...string) ([]byte, error) {
		return []byte("Error response from daemon: No such container"), errors.New("exit status 1")
	}}
	supervisor, err := newTestDockerSupervisor(t, testConfig(), fake)
	if err != nil {
		t.Fatal(err)
	}
	supervisor.metrics[42] = &sandboxTaskMetric{
		metric:      runner.SandboxTaskMetric{TaskID: 42, CreatedAt: time.Now()},
		containerID: "old-runner-id",
	}
	metrics, err := supervisor.SandboxMetrics(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if metrics.ActiveRunners != 0 || len(metrics.Tasks) != 0 {
		t.Fatalf("已不存在的 Runner 仍出现在 Supervisor 快照中：%+v", metrics)
	}
}

func TestDockerSupervisorPrunesOnlyOldDestroyedMetrics(t *testing.T) {
	supervisor, err := newTestDockerSupervisor(t, testConfig(), &fakeCommandRunner{})
	if err != nil {
		t.Fatal(err)
	}
	base := time.Now().Add(-time.Hour)
	for taskID := int64(1); taskID <= maxRetainedDestroyedMetrics+1; taskID++ {
		destroyedAt := base.Add(time.Duration(taskID) * time.Second)
		supervisor.metrics[taskID] = &sandboxTaskMetric{metric: runner.SandboxTaskMetric{
			TaskID: taskID, CreatedAt: base, DestroyedAt: &destroyedAt,
		}}
	}
	supervisor.pruneDestroyedMetricsLocked()
	if len(supervisor.metrics) != maxRetainedDestroyedMetrics {
		t.Fatalf("retained metrics = %d", len(supervisor.metrics))
	}
	if _, found := supervisor.metrics[1]; found {
		t.Fatal("oldest destroyed metric was retained")
	}
	if _, found := supervisor.metrics[maxRetainedDestroyedMetrics+1]; !found {
		t.Fatal("newest destroyed metric was pruned")
	}
}

func contains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
