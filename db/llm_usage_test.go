package db

import (
	"strconv"
	"testing"
)

func TestTaskLLMTokenTotalUsesInputAndOutputWithoutDoubleCountingCache(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}

	task, err := d.CreateTask("usage ledger", "budget", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID := strconv.FormatInt(task.ID, 10)
	t.Cleanup(func() {
		if _, err := d.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, taskID); err != nil {
			t.Errorf("delete test usage rows: %v", err)
		}
		if err := d.DeleteTask(task.ID); err != nil {
			t.Errorf("delete test task: %v", err)
		}
	})

	for _, usage := range []*LLMUsage{
		{TaskID: taskID, InputTokens: 12, OutputTokens: 5, CacheRead: 10, CacheWrite: 2, Status: "ok"},
		{TaskID: taskID, InputTokens: 7, OutputTokens: 3, CacheRead: 4, Status: "error"},
	} {
		if err := d.InsertLLMUsage(usage); err != nil {
			t.Fatal(err)
		}
	}

	total, err := d.TaskLLMTokenTotal(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if total != 27 {
		t.Fatalf("unexpected token total: got %d, want 27", total)
	}
}
