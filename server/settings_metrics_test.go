package server

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wpsec/ARTEX-local/agent"
	"github.com/wpsec/ARTEX-local/runner"
)

type settingsMetricsRunner struct {
	agent.WorkerCommandRunner
	calls atomic.Int32
}

func (*settingsMetricsRunner) UsesDedicatedWorkerRunner() bool { return true }

func (r *settingsMetricsRunner) SandboxMetrics(context.Context) (runner.SandboxMetrics, error) {
	r.calls.Add(1)
	return runner.SandboxMetrics{}, nil
}

func TestSettingsSandboxMetricsUseBackgroundSnapshot(t *testing.T) {
	pg := openSandboxIntegrationDB(t)
	metricsRunner := &settingsMetricsRunner{}
	s := &Server{
		m:                   &Manager{pg: pg},
		workerCommandRunner: metricsRunner,
	}

	payload := s.honeypotAvoidanceMetrics()
	if metricsRunner.calls.Load() != 0 {
		t.Fatal("settings metrics requested Supervisor data synchronously")
	}
	if payload["available"] != false {
		t.Fatalf("missing sample should be unavailable: %+v", payload)
	}

	s.cachedSandboxMetrics.Store(&sandboxMetricsCache{
		metrics: runner.SandboxMetrics{
			CollectedAt:   time.Now(),
			ActiveRunners: 2,
			Tasks: []runner.SandboxTaskMetric{{
				TaskID:          41,
				CPUPercentPeak:  12.5,
				MemoryBytesPeak: 8 << 20,
			}},
		},
		observedAt: time.Now(),
	})
	payload = s.honeypotAvoidanceMetrics()
	if metricsRunner.calls.Load() != 0 {
		t.Fatal("settings metrics refreshed the Supervisor synchronously")
	}
	if payload["available"] != true || payload["active_runners"] != 2 || payload["cpu_percent_peak"] != 12.5 {
		t.Fatalf("fresh cached metrics missing from settings payload: %+v", payload)
	}

	s.cachedSandboxMetrics.Store(&sandboxMetricsCache{observedAt: time.Now().Add(-sandboxMetricsCacheMaxAge - time.Second)})
	payload = s.honeypotAvoidanceMetrics()
	if payload["available"] != false {
		t.Fatalf("expired metrics should be unavailable: %+v", payload)
	}
}

var _ agent.DedicatedWorkerRunnerMetrics = (*settingsMetricsRunner)(nil)
