package server

import (
	"sync"
	"testing"

	"github.com/wpsec/ARTEX-local/agent"
	"github.com/wpsec/ARTEX-local/db"
)

func TestCorroboratesTargetHoneypotSignal(t *testing.T) {
	port := 443
	baseline := &db.TaskTargetHoneypot{
		AssetID: 91, Port: &port, Scheme: "https", Signal: "deception_fingerprint",
		Confidence: "medium", Status: db.TaskTargetHoneypotStatusSuspected,
	}
	valid := db.TaskTargetHoneypotInput{
		AssetID: 91, Port: 443, Scheme: "https", Source: "detector",
		Signal: "interaction_trap", Confidence: "medium",
	}
	if !corroboratesTargetHoneypotSignal(baseline, valid) {
		t.Fatal("independent medium signals on the same endpoint must corroborate")
	}

	tests := []struct {
		name     string
		previous *db.TaskTargetHoneypot
		current  db.TaskTargetHoneypotInput
	}{
		{"repeated signal", baseline, db.TaskTargetHoneypotInput{AssetID: 91, Port: 443, Scheme: "https", Source: "detector", Signal: "deception_fingerprint", Confidence: "medium"}},
		{"different endpoint", baseline, db.TaskTargetHoneypotInput{AssetID: 91, Port: 8443, Scheme: "https", Source: "detector", Signal: "interaction_trap", Confidence: "medium"}},
		{"inconsistent metadata alone", &db.TaskTargetHoneypot{AssetID: 91, Port: &port, Scheme: "https", Signal: "inconsistent_service", Confidence: "medium", Status: db.TaskTargetHoneypotStatusSuspected}, valid},
		{"operator signal", baseline, db.TaskTargetHoneypotInput{AssetID: 91, Port: 443, Scheme: "https", Source: "operator", Signal: "interaction_trap", Confidence: "medium"}},
		{"resolved assessment", &db.TaskTargetHoneypot{AssetID: 91, Port: &port, Scheme: "https", Signal: "deception_fingerprint", Confidence: "medium", Status: db.TaskTargetHoneypotStatusResolved}, valid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if corroboratesTargetHoneypotSignal(tt.previous, tt.current) {
				t.Fatal("unexpected automatic avoidance corroboration")
			}
		})
	}
}

func TestTargetHoneypotReporterAvoidsOnlyCorroboratedEndpoint(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("PostgreSQL unavailable: %v", err)
	}
	defer m.Close()

	task, err := m.CreateTask("蜜罐关联规避", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	task.AntiHoneypotEnabled = true
	taskID, err := parseTaskID(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	assetID, err := m.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL: "https://127.0.0.1:9445", TaskID: taskID,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM assets WHERE id=$1`, assetID) })
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "synthetic"}, 1, []int64{assetID}, "test")
	if err != nil {
		t.Fatal(err)
	}

	reporter := (&Server{m: m}).targetHoneypotSignalReporter(task)
	if reporter == nil {
		t.Fatal("expected target honeypot reporter")
	}
	if err := reporter(agent.TargetHoneypotSignal{
		TaskID: taskID, IntentID: intentID, AssetID: assetID, Port: 9445, Scheme: "https",
		Signal: "deception_fingerprint", Confidence: "medium",
	}); err != nil {
		t.Fatal(err)
	}
	risks, err := m.pg.ListTaskTargetHoneypots(taskID)
	if err != nil || len(risks) != 1 || risks[0].Status != db.TaskTargetHoneypotStatusSuspected {
		t.Fatalf("first medium signal risks=%+v err=%v", risks, err)
	}
	if err := reporter(agent.TargetHoneypotSignal{
		TaskID: taskID, IntentID: intentID, AssetID: assetID, Port: 9445, Scheme: "https",
		Signal: "interaction_trap", Confidence: "medium",
	}); err != nil {
		t.Fatal(err)
	}
	risks, err = m.pg.ListTaskTargetHoneypots(taskID)
	if err != nil || len(risks) != 1 || risks[0].Status != db.TaskTargetHoneypotStatusAvoided {
		t.Fatalf("corroborated medium signals did not avoid endpoint: risks=%+v err=%v", risks, err)
	}
}

func TestTargetHoneypotReporterAvoidsConcurrentCorroboratedEndpoint(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("PostgreSQL unavailable: %v", err)
	}
	defer m.Close()

	task, err := m.CreateTask("蜜罐并发规避", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	task.AntiHoneypotEnabled = true
	taskID, err := parseTaskID(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	assetID, err := m.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL: "https://127.0.0.1:9447", TaskID: taskID,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM assets WHERE id=$1`, assetID) })
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "synthetic"}, 1, []int64{assetID}, "test")
	if err != nil {
		t.Fatal(err)
	}

	reporter := (&Server{m: m}).targetHoneypotSignalReporter(task)
	start := make(chan struct{})
	errs := make(chan error, 2)
	var workers sync.WaitGroup
	for _, signal := range []string{"deception_fingerprint", "interaction_trap"} {
		workers.Add(1)
		go func(signal string) {
			defer workers.Done()
			<-start
			errs <- reporter(agent.TargetHoneypotSignal{
				TaskID: taskID, IntentID: intentID, AssetID: assetID, Port: 9447, Scheme: "https",
				Signal: signal, Confidence: "medium",
			})
		}(signal)
	}
	close(start)
	workers.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}

	risks, err := m.pg.ListTaskTargetHoneypots(taskID)
	if err != nil || len(risks) != 1 || risks[0].Status != db.TaskTargetHoneypotStatusAvoided {
		t.Fatalf("concurrent corroborated signals did not avoid endpoint: risks=%+v err=%v", risks, err)
	}
}
