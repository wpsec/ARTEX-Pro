package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/wpsec/ARTEX-local/db"
)

const serviceAuditBatchSize = 64

func TestEnsureTargetHoneypotServiceAuditIntentProbesTaskInventory(t *testing.T) {
	pg := testDB(t)
	t.Cleanup(func() {
		if err := pg.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})
	task, err := pg.CreateTaskWithOptions("蜜罐服务审计测试", "覆盖任务授权服务清单", db.TaskCreateOptions{AntiHoneypotEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := pg.DeleteTask(task.ID); err != nil {
			t.Errorf("delete test task: %v", err)
		}
	})

	assets := pg.Assets()
	openPorts := []db.PortService{{Port: 22, Service: "ssh"}}
	for i := 0; i < 18; i++ {
		port := 30000 + i
		service := "tcp"
		if i == 0 {
			port = 8080
			service = "http"
		}
		openPorts = append(openPorts, db.PortService{Port: port, Service: service})
	}
	ipID, err := assets.UpsertIP(db.UpsertIPReq{IP: "192.0.2.211", OpenPorts: openPorts, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	serviceID, err := assets.UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "http://192.0.2.211:8080", IP: "192.0.2.211", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	endpointID, err := assets.UpsertEndpoint(db.UpsertEndpointReq{URL: "http://192.0.2.211:8080/login", Method: "GET", IP: "192.0.2.211", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}

	exploration := pg.Exploration(task.ExplorationID)
	planner := NewPlanner(nil, "", t.TempDir(), nil, 0, 0)
	planner.SetTargetHoneypotReporter(func(TargetHoneypotSignal) (TargetHoneypotReportResult, error) {
		return TargetHoneypotReportResult{}, nil
	})
	met, reason, err := planner.Plan(context.Background(), task.ID, assets, exploration, "审计全部登记服务", nil, nil)
	if err != nil || met || reason != "" {
		t.Fatalf("planner must defer goal judgment for the service audit: met=%v reason=%q err=%v", met, reason, err)
	}
	intentID, pending, err := ensureTargetHoneypotServiceAuditIntent(task.ID, assets, exploration)
	if err != nil || !pending || intentID <= 0 {
		t.Fatalf("ensure service audit intent=(%d, %v), err=%v", intentID, pending, err)
	}
	intent, err := exploration.GetNode(intentID)
	if err != nil || intent == nil {
		t.Fatalf("load generated audit intent: intent=%v err=%v", intent, err)
	}
	var payload struct {
		Audit    bool    `json:"target_honeypot_service_audit"`
		AssetIDs []int64 `json:"asset_ids"`
	}
	if err := json.Unmarshal(intent.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	anchored := make(map[int64]struct{}, len(payload.AssetIDs))
	for _, id := range payload.AssetIDs {
		anchored[id] = struct{}{}
	}
	if !payload.Audit || len(payload.AssetIDs) != 3 {
		t.Fatalf("generated intent payload does not anchor the IP, service and endpoint: %+v", payload)
	}
	for _, id := range []int64{ipID, serviceID, endpointID} {
		if _, ok := anchored[id]; !ok {
			t.Fatalf("generated intent did not include task asset %d: %+v", id, payload.AssetIDs)
		}
	}

	if _, err := assets.EnsureTaskTargetHoneypotProbeCandidates(task.ID, intentID); err != nil {
		t.Fatalf("create candidates from generated intent: %v", err)
	}
	tools := NewToolSet(exploration, "worker")
	tools.as = assets
	tools.SetTaskID(task.ID)
	tools.SetOwnerNode(intentID)
	var probed atomic.Int32
	tools.SetTargetHoneypotServiceProbe(func(_ context.Context, target db.TaskTargetHoneypotProbeTarget) (map[string]any, error) {
		probed.Add(1)
		return map[string]any{"risk_id": target.RiskID, "port": target.Port}, nil
	})
	completed, failed, err := tools.preflightTargetHoneypotServices(context.Background())
	if err != nil || failed != 0 || completed != 21 || probed.Load() != 21 {
		t.Fatalf("preflight=(%d complete, %d failed, %d probed), err=%v; want 21 successful targets", completed, failed, probed.Load(), err)
	}

	if nextID, pending, err := ensureTargetHoneypotServiceAuditIntent(task.ID, assets, exploration); err != nil || !pending || nextID != intentID {
		t.Fatalf("pending audit intent=(%d, %v), err=%v; want same active intent", nextID, pending, err)
	}
	if changed, err := exploration.CompareAndSetIntentState(intentID, "open", "done"); err != nil || !changed {
		t.Fatalf("complete service audit intent: changed=%v err=%v", changed, err)
	}

	newIP := fmt.Sprintf("192.0.2.%d", 212+task.ID%40)
	if _, err := assets.UpsertIP(db.UpsertIPReq{IP: newIP, OpenPorts: []db.PortService{{Port: 45555, Service: "tcp"}}, TaskID: task.ID}); err != nil {
		t.Fatal(err)
	}
	if nextID, pending, err := ensureTargetHoneypotServiceAuditIntent(task.ID, assets, exploration); err != nil || !pending || nextID <= intentID {
		t.Fatalf("newly discovered service audit=(%d, %v), err=%v", nextID, pending, err)
	}

}

func TestEnsureTargetHoneypotServiceAuditIntentContinuesAfterBatchLimit(t *testing.T) {
	pg := testDB(t)
	t.Cleanup(func() {
		if err := pg.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})
	task, err := pg.CreateTaskWithOptions("蜜罐服务审计分批测试", "确保大清单逐批核验", db.TaskCreateOptions{AntiHoneypotEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := pg.DeleteTask(task.ID); err != nil {
			t.Errorf("delete test task: %v", err)
		}
	})

	assets := pg.Assets()
	for i := 1; i <= serviceAuditBatchSize+1; i++ {
		ip := fmt.Sprintf("198.51.100.%d", i)
		if _, err := assets.UpsertIP(db.UpsertIPReq{
			IP: ip, OpenPorts: []db.PortService{{Port: 30000 + i, Service: "tcp"}}, TaskID: task.ID,
		}); err != nil {
			t.Fatalf("insert task service asset %s: %v", ip, err)
		}
	}

	exploration := pg.Exploration(task.ExplorationID)
	firstID, pending, err := ensureTargetHoneypotServiceAuditIntent(task.ID, assets, exploration)
	if err != nil || !pending || firstID <= 0 {
		t.Fatalf("first audit intent=(%d, %v), err=%v", firstID, pending, err)
	}
	first, err := exploration.GetNode(firstID)
	if err != nil || first == nil {
		t.Fatalf("load first audit intent: intent=%v err=%v", first, err)
	}
	var firstPayload struct {
		AssetIDs []int64 `json:"asset_ids"`
	}
	if err := json.Unmarshal(first.Payload, &firstPayload); err != nil {
		t.Fatal(err)
	}
	if len(firstPayload.AssetIDs) != serviceAuditBatchSize {
		t.Fatalf("first batch has %d assets; want %d", len(firstPayload.AssetIDs), serviceAuditBatchSize)
	}
	if changed, err := exploration.CompareAndSetIntentState(firstID, "open", "done"); err != nil || !changed {
		t.Fatalf("complete first audit intent: changed=%v err=%v", changed, err)
	}

	secondID, pending, err := ensureTargetHoneypotServiceAuditIntent(task.ID, assets, exploration)
	if err != nil || !pending || secondID <= firstID {
		t.Fatalf("second audit intent=(%d, %v), err=%v", secondID, pending, err)
	}
	second, err := exploration.GetNode(secondID)
	if err != nil || second == nil {
		t.Fatalf("load second audit intent: intent=%v err=%v", second, err)
	}
	var secondPayload struct {
		AssetIDs []int64 `json:"asset_ids"`
	}
	if err := json.Unmarshal(second.Payload, &secondPayload); err != nil {
		t.Fatal(err)
	}
	if len(secondPayload.AssetIDs) != 1 {
		t.Fatalf("second batch does not contain the remaining service asset: %+v", secondPayload.AssetIDs)
	}
	for _, id := range firstPayload.AssetIDs {
		if id == secondPayload.AssetIDs[0] {
			t.Fatalf("second batch repeated asset %d from the completed first batch", id)
		}
	}
	if changed, err := exploration.CompareAndSetIntentState(secondID, "open", "done"); err != nil || !changed {
		t.Fatalf("complete second audit intent: changed=%v err=%v", changed, err)
	}
	if id, pending, err := ensureTargetHoneypotServiceAuditIntent(task.ID, assets, exploration); err != nil || pending || id != 0 {
		t.Fatalf("completed inventory audit=(%d, %v), err=%v; want no pending audit", id, pending, err)
	}
}
