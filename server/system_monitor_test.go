package server

import (
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/wpsec/ARTEX-local/agent"
	"github.com/wpsec/ARTEX-local/runner"
)

func TestSystemMonitorReportsRealCPUDeltas(t *testing.T) {
	initial, ok := readCPUCounters("cpu 100 0 20 80 0 0 0 0 12 0\n")
	if !ok || initial.total != 200 {
		t.Fatalf("初始计数=%+v", initial)
	}
	next, ok := readCPUCounters("cpu 110 0 21 88 1 0 0 0 14 0\n")
	if !ok {
		t.Fatal("读取 CPU 计数失败")
	}
	if got := cpuPercentBetween(initial, next); got == nil || *got != 55 {
		t.Fatalf("CPU 使用率=%v", got)
	}
	if cpuPercentBetween(next, initial) != nil {
		t.Fatal("计数器回退后应等待下一次采样")
	}
}

type monitorTestRunner struct{ agent.WorkerCommandRunner }

func (monitorTestRunner) UsesDedicatedWorkerRunner() bool { return true }

func TestSystemMonitorSeparatesWorkspaceAndHostSamples(t *testing.T) {
	s := &Server{workerCommandRunner: monitorTestRunner{}}
	now := time.Now()
	cpu := 42.0
	s.systemMonitor.Store(&systemMonitorSample{
		CPUPercent: &cpu, ObservedAt: now.Add(-8 * time.Second),
	})
	s.systemWorkspace.Store(&systemWorkspaceSample{
		usage: 5, observedAt: now.Add(-3 * time.Minute),
	})
	read := func() systemMonitorSample {
		t.Helper()
		recorder := httptest.NewRecorder()
		s.getSystemMonitor(recorder, nil)
		var result systemMonitorSample
		if err := json.Unmarshal(recorder.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	if sample := read(); sample.CPUPercent == nil || *sample.CPUPercent != cpu || sample.MemoryUsedBytes != nil || sample.WorkspaceUsedBytes != nil {
		t.Fatalf("expired disk obscured the host sample: %+v", sample)
	}
	s.systemMonitor.Store(nil)
	s.systemWorkspace.Store(&systemWorkspaceSample{usage: 5, observedAt: now})
	used := uint64(500 << 20)
	s.observeTaskRunners(runner.SandboxMetrics{DeploymentMemoryBytes: &used, Tasks: []runner.SandboxTaskMetric{{TaskID: 42}}}, now)
	if sample := read(); sample.CPUPercent != nil || sample.WorkspaceUsedBytes == nil || *sample.WorkspaceUsedBytes != 5 ||
		sample.MemoryUsedBytes == nil || *sample.MemoryUsedBytes != used || sample.SandboxCount == nil || *sample.SandboxCount != 1 {
		t.Fatalf("missing host stats obscured workspace usage: %+v", sample)
	}
	s.observeTaskRunners(runner.SandboxMetrics{DeploymentMemoryBytes: &used}, now.Add(-time.Minute))
	if sample := read(); sample.MemoryUsedBytes != nil || sample.WorkspaceUsedBytes == nil {
		t.Fatalf("expired Runner metrics leaked or obscured workspace usage: %+v", sample)
	}
}
