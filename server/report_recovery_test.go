package server

import (
	"context"
	"testing"

	"github.com/wpsec/ARTEX-local/db"
)

func TestFindingReportRecoveryDoesNotClaimWhenReporterLLMUnavailable(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("PostgreSQL unavailable: %v", err)
	}
	t.Cleanup(func() {
		if err := m.Close(); err != nil {
			t.Errorf("close Reporter recovery test manager: %v", err)
		}
	})

	task, err := m.CreateTask("Reporter 空队列测试", "验证无 LLM 时不消耗重试次数", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, err := parseTaskID(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if task.WorkspaceKey == "" {
		t.Fatal("new task has no persistent workspace key")
	}
	persistedTask, err := m.pg.GetTask(taskID)
	persistedKey := ""
	if persistedTask != nil {
		persistedKey = persistedTask.WorkspaceKey
	}
	if err != nil || persistedTask == nil || persistedKey != task.WorkspaceKey {
		t.Fatalf("persisted workspace key=%q err=%v, want %q", persistedKey, err, task.WorkspaceKey)
	}
	t.Cleanup(func() {
		if err := m.pg.DeleteTask(taskID); err != nil {
			t.Errorf("delete Reporter recovery task: %v", err)
		}
	})

	nodeID, err := task.Store.AddNode(db.KindFinding, map[string]any{"summary": "recovery fixture"}, 5, "confirmed", "fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	findingID, err := m.pg.AddFinding(taskID, nodeID, "report-recovery-test", "recovery fixture", db.SeverityHigh, "summary", "evidence", "fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{m: m}
	trigger := &db.AgentTrigger{AgentKey: "reporter"}
	if started, err := s.startFindingReportRecoveries(context.Background(), trigger, taskID, 1); err != nil || started != 0 {
		t.Fatalf("empty recovery queue started=%d err=%v", started, err)
	}
	if _, err := m.pg.Exec(`INSERT INTO finding_report_recoveries(finding_id,task_id,node_id,evidence_version)
VALUES($1,$2,$3,0)`, findingID, taskID, nodeID); err != nil {
		t.Fatal(err)
	}

	for range 2 {
		started, err := s.startFindingReportRecoveries(context.Background(), trigger, taskID, 1)
		if err != nil || started != 0 {
			t.Fatalf("start without Reporter LLM started=%d err=%v", started, err)
		}
	}
	var state string
	var attempts int
	if err := m.pg.QueryRowContext(context.Background(), `SELECT state,attempts FROM finding_report_recoveries WHERE finding_id=$1`, findingID).Scan(&state, &attempts); err != nil {
		t.Fatal(err)
	}
	if state != "pending" || attempts != 0 {
		t.Fatalf("recovery state=%q attempts=%d, want pending and 0", state, attempts)
	}
}

func TestManualReportRecoveryAllowed(t *testing.T) {
	cases := []struct {
		name string
		task Task
		want bool
	}{
		{name: "paused ordinary task", task: Task{ID: "24", Paused: true}, want: true},
		{name: "ordinary task still running", task: Task{ID: "24"}, want: false},
		{
			name: "paused scheduled task",
			task: Task{ID: "24", Paused: true, runWindow: taskRunWindowState{policy: &db.TaskRunWindow{}}},
			want: true,
		},
		{name: "terminal task", task: Task{ID: "24", Paused: true, Status: "done"}, want: false},
	}
	for index := range cases {
		tc := &cases[index]
		t.Run(tc.name, func(t *testing.T) {
			err := manualReportRecoveryAllowed(&tc.task)
			if (err == nil) != tc.want {
				t.Fatalf("manualReportRecoveryAllowed() error = %v, want allowed=%t", err, tc.want)
			}
		})
	}
}
