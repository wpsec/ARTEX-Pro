package server

import (
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	systemMonitorInterval = 3 * time.Second
	systemMonitorMaxAge   = 30 * time.Second
)

type resourceBytes struct {
	Used  uint64 `json:"used"`
	Total uint64 `json:"total"`
}

type systemMonitorSample struct {
	CPUPercent   *float64       `json:"cpu_percent"`
	Memory       *resourceBytes `json:"memory"`
	Workspace    *resourceBytes `json:"workspace"`
	SandboxCount *int           `json:"sandbox_count"`
	ObservedAt   time.Time      `json:"observed_at"`
}

type systemWorkspaceSample struct {
	usage      resourceBytes
	observedAt time.Time
}

type cpuCounters struct {
	total, idle uint64
}

func readCPUCounters(data string) (cpuCounters, bool) {
	line, _, _ := strings.Cut(data, "\n")
	fields := strings.Fields(line)
	if len(fields) < 5 || fields[0] != "cpu" {
		return cpuCounters{}, false
	}
	var result cpuCounters
	// Linux includes guest time in user/nice, so count only the first eight fields.
	for i, field := range fields[1:min(len(fields), 9)] {
		value, err := strconv.ParseUint(field, 10, 64)
		if err != nil {
			return cpuCounters{}, false
		}
		result.total += value
		if i == 3 || i == 4 {
			result.idle += value
		}
	}
	return result, true
}

func cpuPercentBetween(previous, current cpuCounters) *float64 {
	if previous.total == 0 || current.total <= previous.total || current.idle < previous.idle {
		return nil
	}
	total, idle := current.total-previous.total, current.idle-previous.idle
	if idle > total {
		return nil
	}
	percent := 100 * float64(total-idle) / float64(total)
	return &percent
}

func readSystemMemory(data string) *resourceBytes {
	var total, available uint64
	var hasAvailable bool
	for _, line := range strings.Split(data, "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok || (key != "MemTotal" && key != "MemAvailable") {
			continue
		}
		fields := strings.Fields(value)
		if len(fields) != 2 || fields[1] != "kB" {
			continue
		}
		n, err := strconv.ParseUint(fields[0], 10, 54)
		if err != nil {
			continue
		}
		if key == "MemTotal" {
			total = n * 1024
		} else {
			available, hasAvailable = n*1024, true
		}
	}
	if total == 0 || !hasAvailable || available > total {
		return nil
	}
	return &resourceBytes{Used: total - available, Total: total}
}

func (s *Server) sampleSystemMonitor() {
	ticker := time.NewTicker(systemMonitorInterval)
	defer ticker.Stop()
	var previous cpuCounters
	for {
		sample := &systemMonitorSample{ObservedAt: time.Now()}
		if data, err := os.ReadFile("/proc/stat"); err == nil {
			if current, ok := readCPUCounters(string(data)); ok {
				sample.CPUPercent = cpuPercentBetween(previous, current)
				previous = current
			}
		}
		if data, err := os.ReadFile("/proc/meminfo"); err == nil {
			sample.Memory = readSystemMemory(string(data))
		}
		s.systemMonitor.Store(sample)
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *Server) sampleSystemWorkspace() {
	ticker := time.NewTicker(systemMonitorInterval)
	defer ticker.Stop()
	for {
		if usage, err := filesystemUsage(s.m.dir); err == nil {
			s.systemWorkspace.Store(&systemWorkspaceSample{usage: usage, observedAt: time.Now()})
		}
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *Server) getSystemMonitor(w http.ResponseWriter, _ *http.Request) {
	var sample systemMonitorSample
	now := time.Now()
	if latest := s.systemMonitor.Load(); latest != nil && now.Sub(latest.ObservedAt) <= systemMonitorMaxAge {
		sample = *latest
	}
	if disk := s.systemWorkspace.Load(); disk != nil && now.Sub(disk.observedAt) <= systemMonitorMaxAge {
		sample.Workspace = &disk.usage
		if disk.observedAt.After(sample.ObservedAt) {
			sample.ObservedAt = disk.observedAt
		}
	}
	if !s.antiHoneypotRunnerAvailable() {
		count := 0
		sample.SandboxCount = &count
	} else if snapshot := s.taskRunners.Load(); snapshot != nil && now.Sub(snapshot.observedAt) <= 2*sandboxMetricsPollInterval {
		count := len(snapshot.active)
		sample.SandboxCount = &count
	}
	writeJSON(w, http.StatusOK, sample)
}
