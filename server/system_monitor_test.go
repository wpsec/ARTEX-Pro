package server

import "testing"

func TestSystemMonitorReportsRealDeltasAndAvailableMemory(t *testing.T) {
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
	mem := readSystemMemory("MemTotal: 8192 kB\nMemAvailable: 2048 kB\nMemFree: 128 kB\n")
	if mem == nil || mem.Used != 6144*1024 || mem.Total != 8192*1024 {
		t.Fatalf("内存数据=%+v", mem)
	}
}
