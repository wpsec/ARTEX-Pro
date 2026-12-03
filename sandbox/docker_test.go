package sandbox

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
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

type fakeEgressAdmin struct{}

func (fakeEgressAdmin) Ready(context.Context) error                   { return nil }
func (fakeEgressAdmin) Register(context.Context, int64, string) error { return nil }
func (fakeEgressAdmin) Unregister(context.Context, int64) error       { return nil }
func (fakeEgressAdmin) ClearSupervisor(context.Context) error         { return nil }

type recordingEgressAdmin struct {
	registered []struct {
		taskID int64
		ip     string
	}
	unregistered []int64
	clearCount   int
	err          error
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
	if sandbox != (Sandbox{TaskID: 42, Name: "artex-sandbox-42", ContainerID: "container-id"}) {
		t.Fatalf("sandbox = %#v", sandbox)
	}
	if len(fake.calls) != 1 || fake.calls[0].name != "docker" {
		t.Fatalf("Docker calls = %#v", fake.calls)
	}
	args := fake.calls[0].args
	for _, required := range []string{
		"--detach", "--rm", "--pull=never", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
		"--user", runnerUID, "--network", testConfig().Network, "--pids-limit", "256", "--memory", "1g", "--cpus", "1.0",
		"/workspace:rw,nosuid,nodev,mode=0777,size=512m", "-runner", "-runner-public-key", publicKeyMount,
	} {
		if !contains(args, required) {
			t.Fatalf("Docker args missing %q: %#v", required, args)
		}
	}
	joined := strings.Join(args, " ")
	for _, forbidden := range []string{"--privileged", "docker.sock", "/app/data", "/app/skills", " build ", " pull "} {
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
	fake := &fakeCommandRunner{output: []byte("container-id\n")}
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
	if err != nil || info.Mode().Perm()&0o222 != 0 {
		t.Fatalf("skills snapshot mode=%v err=%v", info.Mode(), err)
	}
	joined := strings.Join(fake.calls[0].args, " ")
	wantMount := "src=" + snapshot + ",dst=" + skillsMount + ",readonly"
	if !strings.Contains(joined, wantMount) || !strings.Contains(joined, "-runner-skills-dir "+skillsMount) {
		t.Fatalf("skills snapshot mount missing: %s", joined)
	}
	if err := supervisor.Stop(context.Background(), 42); err != nil {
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
	fake := &fakeCommandRunner{output: []byte("abc123\ndef456\n")}
	supervisor, err := newTestDockerSupervisor(t, testConfig(), fake)
	if err != nil {
		t.Fatal(err)
	}
	if err := supervisor.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	want := []commandCall{
		{name: "docker", args: []string{"ps", "--quiet", "--filter", "label=io.artex.sandbox=worker-runner", "--filter", "label=io.artex.supervisor=artex-supervisor"}},
		{name: "docker", args: []string{"network", "disconnect", "--force", "artex-egress-task-net", "abc123"}},
		{name: "docker", args: []string{"network", "disconnect", "--force", "artex-egress-task-net", "def456"}},
		{name: "docker", args: []string{"rm", "--force", "abc123"}},
		{name: "docker", args: []string{"rm", "--force", "def456"}},
	}
	if !reflect.DeepEqual(fake.calls, want) {
		t.Fatalf("Docker calls = %#v, want %#v", fake.calls, want)
	}
}

func TestDockerSupervisorStopOnlyRemovesTaskContainer(t *testing.T) {
	fake := &fakeCommandRunner{}
	supervisor, err := newTestDockerSupervisor(t, testConfig(), fake)
	if err != nil {
		t.Fatal(err)
	}
	if err := supervisor.Stop(context.Background(), 42); err != nil {
		t.Fatal(err)
	}
	want := []commandCall{{name: "docker", args: []string{"rm", "--force", "artex-sandbox-42"}}}
	if !reflect.DeepEqual(fake.calls, want) {
		t.Fatalf("Docker calls = %#v, want %#v", fake.calls, want)
	}
}

func TestDockerSupervisorStopTreatsMissingTaskContainerAsAlreadyCleaned(t *testing.T) {
	fake := &fakeCommandRunner{output: []byte("Error response from daemon: No such container: artex-sandbox-42"), err: errors.New("exit status 1")}
	supervisor, err := newTestDockerSupervisor(t, testConfig(), fake)
	if err != nil {
		t.Fatal(err)
	}
	if err := supervisor.Stop(context.Background(), 42); err != nil {
		t.Fatalf("Stop missing sandbox: %v", err)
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

func TestDockerSupervisorDisconnectsSandboxNetworkWhenEgressRevocationFails(t *testing.T) {
	t.Parallel()
	fake := &fakeCommandRunner{}
	egress := &recordingEgressAdmin{err: errors.New("gateway unavailable")}
	supervisor, err := newDockerSupervisorWithEgress(testConfig(), fake, egress)
	if err != nil {
		t.Fatal(err)
	}
	if err := supervisor.Stop(context.Background(), 42); err == nil || !strings.Contains(err.Error(), "revoke sandbox egress") {
		t.Fatalf("Stop error = %v", err)
	}
	want := []commandCall{{name: "docker", args: []string{"network", "disconnect", "--force", "artex-egress-task-net", "artex-sandbox-42"}}}
	if !reflect.DeepEqual(fake.calls, want) {
		t.Fatalf("Docker calls = %#v, want %#v", fake.calls, want)
	}
}

func TestDockerSupervisorCloseRemovesOnlyTrackedTaskSandboxes(t *testing.T) {
	fake := &fakeCommandRunner{}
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
		{name: "docker", args: []string{"rm", "--force", "artex-sandbox-7"}},
		{name: "docker", args: []string{"rm", "--force", "artex-sandbox-42"}},
	}
	if !reflect.DeepEqual(fake.calls, want) {
		t.Fatalf("Docker calls = %#v, want %#v", fake.calls, want)
	}
	if len(supervisor.endpoints) != 0 {
		t.Fatalf("tracked endpoints remain: %#v", supervisor.endpoints)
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
	if err := supervisor.Stop(context.Background(), 42); err == nil || !strings.Contains(err.Error(), "destroy task sandbox") {
		t.Fatalf("Stop error = %v", err)
	}
}

func TestDockerSupervisorInspectsOnlyContainerPrivateEndpoint(t *testing.T) {
	fake := &fakeCommandRunner{output: []byte("172.20.0.15\n")}
	supervisor, err := newTestDockerSupervisor(t, testConfig(), fake)
	if err != nil {
		t.Fatal(err)
	}
	endpoint, err := supervisor.inspectEndpoint(context.Background(), "artex-sandbox-42")
	if err != nil {
		t.Fatal(err)
	}
	if endpoint != "http://172.20.0.15:8790" {
		t.Fatalf("endpoint = %q", endpoint)
	}
	want := []commandCall{{name: "docker", args: []string{"inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", "artex-sandbox-42"}}}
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
			return []byte("true\n"), nil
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
		{name: "docker", args: []string{"network", "inspect", "--format", "{{.Internal}}", testConfig().Network}},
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

func contains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
