package server

import (
	"testing"

	"github.com/wpsec/ARTEX-local/db"
)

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
