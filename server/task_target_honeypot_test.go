package server

import (
	"encoding/json"
	"sync"
	"testing"

	"github.com/wpsec/ARTEX-local/agent"
	"github.com/wpsec/ARTEX-local/db"
	"github.com/wpsec/ARTEX-local/notify"
)

func TestCorroboratesTargetHoneypotSignal(t *testing.T) {
	port := 443
	baselineIntentID := int64(10)
	baseline := &db.TaskTargetHoneypot{
		AssetID: 91, Port: &port, Scheme: "https", IntentID: &baselineIntentID, Source: "detector", Signal: "deception_fingerprint",
		Confidence: "low", Status: db.TaskTargetHoneypotStatusSuspected,
	}
	valid := db.TaskTargetHoneypotInput{
		AssetID: 91, Port: 443, Scheme: "https", IntentID: 11, Source: "worker",
		Signal: "interaction_trap", Confidence: "medium",
	}
	if !corroboratesTargetHoneypotSignal(baseline, valid) {
		t.Fatal("independent detector and Worker evidence must corroborate")
	}
	inconsistent := valid
	inconsistent.Signal = "inconsistent_service"
	if !corroboratesTargetHoneypotSignal(baseline, inconsistent) {
		t.Fatal("distinct Worker behavior category must corroborate a detector clue")
	}
	workerPrevious := *baseline
	workerPrevious.Source = "worker"
	workerPrevious.Confidence = "medium"
	workerPrevious.Signal = "interaction_trap"
	workerIntentID := int64(10)
	workerPrevious.IntentID = &workerIntentID
	sameIntentID := int64(11)
	workerCurrent := db.TaskTargetHoneypotInput{
		AssetID: 91, Port: 443, Scheme: "https", IntentID: 11, Source: "detector",
		Signal: "deception_fingerprint", Confidence: "low",
	}
	if !corroboratesTargetHoneypotSignal(&workerPrevious, workerCurrent) {
		t.Fatal("evidence order must not affect corroboration")
	}

	tests := []struct {
		name     string
		previous *db.TaskTargetHoneypot
		current  db.TaskTargetHoneypotInput
	}{
		{"repeated signal", baseline, db.TaskTargetHoneypotInput{AssetID: 91, Port: 443, Scheme: "https", IntentID: 11, Source: "worker", Signal: "deception_fingerprint", Confidence: "medium"}},
		{"different endpoint", baseline, db.TaskTargetHoneypotInput{AssetID: 91, Port: 8443, Scheme: "https", IntentID: 11, Source: "worker", Signal: "interaction_trap", Confidence: "medium"}},
		{"same source", baseline, db.TaskTargetHoneypotInput{AssetID: 91, Port: 443, Scheme: "https", Source: "detector", Signal: "interaction_trap", Confidence: "medium"}},
		{"missing previous intent", &db.TaskTargetHoneypot{AssetID: 91, Port: &port, Scheme: "https", Source: "detector", Signal: "deception_fingerprint", Confidence: "low", Status: db.TaskTargetHoneypotStatusSuspected}, valid},
		{"missing current intent", baseline, db.TaskTargetHoneypotInput{AssetID: 91, Port: 443, Scheme: "https", Source: "worker", Signal: "interaction_trap", Confidence: "medium"}},
		{"same intent", &db.TaskTargetHoneypot{AssetID: 91, Port: &port, Scheme: "https", IntentID: &sameIntentID, Source: "detector", Signal: "deception_fingerprint", Confidence: "low", Status: db.TaskTargetHoneypotStatusSuspected}, valid},
		{"operator signal", baseline, db.TaskTargetHoneypotInput{AssetID: 91, Port: 443, Scheme: "https", Source: "operator", Signal: "interaction_trap", Confidence: "medium"}},
		{"two medium observations", &db.TaskTargetHoneypot{AssetID: 91, Port: &port, Scheme: "https", Source: "detector", Signal: "deception_fingerprint", Confidence: "medium", Status: db.TaskTargetHoneypotStatusSuspected}, valid},
		{"resolved assessment", &db.TaskTargetHoneypot{AssetID: 91, Port: &port, Scheme: "https", Source: "detector", Signal: "deception_fingerprint", Confidence: "low", Status: db.TaskTargetHoneypotStatusResolved}, valid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if corroboratesTargetHoneypotSignal(tt.previous, tt.current) {
				t.Fatal("unexpected automatic avoidance corroboration")
			}
		})
	}
}

func TestTargetHoneypotReportResultReflectsControlPlaneOutcome(t *testing.T) {
	result := targetHoneypotReportResult(&db.TaskTargetHoneypotIsolation{
		Risk:             &db.TaskTargetHoneypot{Status: db.TaskTargetHoneypotStatusAvoided},
		AvoidanceApplied: true,
	})
	if result.Status != db.TaskTargetHoneypotStatusAvoided || !result.AutomaticAvoidanceApplied {
		t.Fatalf("result=%+v", result)
	}
	if result := targetHoneypotReportResult(nil); result.Status != "" || result.AutomaticAvoidanceApplied {
		t.Fatalf("nil result=%+v", result)
	}
}

func TestTargetHoneypotTCPHTTPFallbackMustMatchAnchoredEndpoint(t *testing.T) {
	target := db.TaskTargetHoneypotProbeTarget{Host: "192.0.2.10", Port: 8088}
	valid := agent.TargetHoneypotTCPDetection{
		HTTPProbeAttempted: true,
		HTTPURL:            "http://192.0.2.10:8088/", HTTPMethod: "GET", HTTPStatus: 200,
		HTTPHeaders: map[string][]string{"Content-Type": {"text/html"}}, HTTPBody: []byte("fixture"),
	}
	if err := validateTargetHoneypotTCPHTTPExchange(valid, target); err != nil {
		t.Fatalf("valid same-endpoint exchange was rejected: %v", err)
	}
	fixedSignal := valid
	fixedSignal.HTTPDetectionSignal = "interaction_trap"
	fixedSignal.HTTPDetectionConfidence = "high"
	if err := validateTargetHoneypotTCPHTTPExchange(fixedSignal, target); err != nil {
		t.Fatalf("fixed Runner signal with same-endpoint exchange was rejected: %v", err)
	}
	tlsEvidence := valid
	tlsEvidence.HTTPURL = "https://192.0.2.10:8088/"
	tlsEvidence.HTTPAllowInvalidTLSCert = true
	if err := validateTargetHoneypotTCPHTTPExchange(tlsEvidence, target); err != nil {
		t.Fatalf("valid same-endpoint HTTPS exchange was rejected: %v", err)
	}
	if err := validateTargetHoneypotTCPHTTPExchange(agent.TargetHoneypotTCPDetection{}, target); err != nil {
		t.Fatalf("TCP-only evidence should remain valid: %v", err)
	}
	for name, mutate := range map[string]func(*agent.TargetHoneypotTCPDetection){
		"different host":  func(detection *agent.TargetHoneypotTCPDetection) { detection.HTTPURL = "http://192.0.2.11:8088/" },
		"different port":  func(detection *agent.TargetHoneypotTCPDetection) { detection.HTTPURL = "http://192.0.2.10:8089/" },
		"path expansion":  func(detection *agent.TargetHoneypotTCPDetection) { detection.HTTPURL = "http://192.0.2.10:8088/admin" },
		"query expansion": func(detection *agent.TargetHoneypotTCPDetection) { detection.HTTPURL = "http://192.0.2.10:8088/?x=1" },
		"non GET request": func(detection *agent.TargetHoneypotTCPDetection) { detection.HTTPMethod = "POST" },
		"partial context": func(detection *agent.TargetHoneypotTCPDetection) { detection.HTTPURL = "" },
		"unbound TLS certificate policy": func(detection *agent.TargetHoneypotTCPDetection) {
			detection.HTTPProbeAttempted = false
			detection.HTTPAllowInvalidTLSCert = true
		},
		"TLS policy on plaintext HTTP": func(detection *agent.TargetHoneypotTCPDetection) {
			detection.HTTPAllowInvalidTLSCert = true
		},
		"fixed signal without exchange": func(detection *agent.TargetHoneypotTCPDetection) {
			detection.HTTPURL = ""
			detection.HTTPMethod = ""
			detection.HTTPStatus = 0
			detection.HTTPHeaders = nil
			detection.HTTPBody = nil
			detection.HTTPDetectionSignal = "interaction_trap"
			detection.HTTPDetectionConfidence = "high"
		},
	} {
		t.Run(name, func(t *testing.T) {
			detection := valid
			mutate(&detection)
			if err := validateTargetHoneypotTCPHTTPExchange(detection, target); err == nil {
				t.Fatal("mismatched or incomplete HTTP evidence was accepted")
			}
		})
	}
}

func TestTargetHoneypotReporterAvoidsMediumConfidenceEndpoint(t *testing.T) {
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
	secondIntentID, err := task.Store.AddIntent(map[string]any{"summary": "independent behavior check"}, 1, []int64{assetID}, "test")
	if err != nil {
		t.Fatal(err)
	}

	server := &Server{m: m}
	detector := server.targetHoneypotSignalReporterWithSource(task, "detector", true)
	worker := server.targetHoneypotSignalReporter(task)
	if detector == nil || worker == nil {
		t.Fatal("expected target honeypot reporters")
	}
	first, err := detector(agent.TargetHoneypotSignal{
		TaskID: taskID, IntentID: intentID, AssetID: assetID, Port: 9445, Scheme: "https",
		Signal: "deception_fingerprint", Confidence: "low",
	})
	if err != nil {
		t.Fatal(err)
	}
	if first.Status != db.TaskTargetHoneypotStatusSuspected || first.AutomaticAvoidanceApplied {
		t.Fatalf("single detector result=%+v", first)
	}
	risks, err := m.pg.ListTaskTargetHoneypots(taskID)
	if err != nil || len(risks) != 1 || risks[0].Status != db.TaskTargetHoneypotStatusSuspected ||
		risks[0].Source != "detector" || risks[0].Confidence != "low" {
		t.Fatalf("single detector signal risks=%+v err=%v", risks, err)
	}
	second, err := worker(agent.TargetHoneypotSignal{
		TaskID: taskID, IntentID: secondIntentID, AssetID: assetID, Port: 9445, Scheme: "https",
		Signal: "interaction_trap", Confidence: "medium",
	})
	if err != nil {
		t.Fatal(err)
	}
	if second.Status != db.TaskTargetHoneypotStatusAvoided || !second.AutomaticAvoidanceApplied {
		t.Fatalf("medium-confidence result=%+v", second)
	}
	risks, err = m.pg.ListTaskTargetHoneypots(taskID)
	if err != nil {
		t.Fatal(err)
	}
	var avoided *db.TaskTargetHoneypot
	for _, risk := range risks {
		if risk.Status == db.TaskTargetHoneypotStatusAvoided {
			avoided = risk
			break
		}
	}
	if avoided == nil || avoided.Source != "aggregator" || avoided.Signal != "corroborated_behavior" || avoided.Confidence != "medium" ||
		!avoided.Verified || avoided.VerificationBasis != "independent_evidence" {
		t.Fatalf("independent evidence did not verify and avoid endpoint: risks=%+v", risks)
	}
	var raw []byte
	if err := m.pg.QueryRow(`SELECT snapshot FROM notification_events WHERE kind=$1 AND snapshot->>'task_id'=$2 ORDER BY id DESC LIMIT 1`,
		notify.EventTaskHoneypotDetected, task.ID).Scan(&raw); err != nil {
		t.Fatalf("读取蜜罐通知快照失败: %v", err)
	}
	var snapshot notify.Snapshot
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		t.Fatalf("解析蜜罐通知快照失败: %v", err)
	}
	if len(snapshot.HoneypotEndpoints) != 1 || snapshot.HoneypotEndpoints[0] != "https://127.0.0.1:9445" {
		t.Fatalf("蜜罐通知必须保存精确服务地址，得到 %v", snapshot.HoneypotEndpoints)
	}
}

func TestPlannerHoneypotSignalRequiresCompletedAnchoredIntent(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("PostgreSQL unavailable: %v", err)
	}
	defer m.Close()

	task, err := m.CreateTask("Planner 蜜罐线索交接", "fixture", nil, 0, 0)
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
		URL: "https://127.0.0.1:9448", TaskID: taskID,
	})
	if err != nil {
		t.Fatal(err)
	}
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "completed service observation"}, 1, []int64{assetID}, "test")
	if err != nil {
		t.Fatal(err)
	}
	factID, err := task.Store.AddNode(db.KindFact, map[string]any{
		"summary":    "页面和服务声明不一致",
		"detail":     "声明为完整设备登录服务的端点在多条已授权路径上返回统一 Go 风格 404。",
		"evidence":   "GET /fixture-path -> 404",
		"confidence": "observed",
	}, 5, "confirmed", "worker", []int64{assetID})
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.Link(intentID, db.RelYields, factID); err != nil {
		t.Fatal(err)
	}
	server := &Server{m: m}
	defer server.Close()
	reporter := server.targetHoneypotSignalReporterWithSource(task, "planner", false)
	signal := agent.TargetHoneypotSignal{
		TaskID: taskID, IntentID: intentID, AssetID: assetID, Port: 9448, Scheme: "https",
		Signal: "inconsistent_service", Confidence: "high",
		AnalysisSummary: "最强蜜罐解释：声明为设备登录服务的路径持续返回不匹配响应。最强正常解释：可能只开放认证路由，需直接核验。",
	}
	if _, err := reporter(signal); err == nil {
		t.Fatal("Planner must not cite an intent before its Worker has completed")
	}
	if err := task.Store.SetIntentState(intentID, "done"); err != nil {
		t.Fatal(err)
	}
	pendingIntentID, err := task.Store.AddIntent(map[string]any{"summary": "unfinished service observation"}, 1, []int64{assetID}, "test")
	if err != nil {
		t.Fatal(err)
	}
	pendingFactID, err := task.Store.AddNode(db.KindFact, map[string]any{
		"summary": "尚未完成的观察",
	}, 5, "confirmed", "worker", []int64{assetID})
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.Link(pendingIntentID, db.RelYields, pendingFactID); err != nil {
		t.Fatal(err)
	}
	result, err := reporter(signal)
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != db.TaskTargetHoneypotStatusSuspected || result.RiskID <= 0 || result.AutomaticAvoidanceApplied {
		t.Fatalf("Planner signal must create a reviewable clue without direct isolation: %+v", result)
	}
	risks, err := m.pg.ListTaskTargetHoneypots(taskID)
	if err != nil || len(risks) != 1 || risks[0].Source != "planner" || risks[0].Confidence != "medium" ||
		risks[0].IntentID == nil || *risks[0].IntentID != intentID {
		t.Fatalf("Planner signal was not stored with its bounded provenance: risks=%+v err=%v", risks, err)
	}
	var assessmentID int64
	if err := m.pg.QueryRow(`SELECT id FROM task_target_honeypot_llm_assessments WHERE risk_id=$1 ORDER BY id DESC LIMIT 1`, result.RiskID).Scan(&assessmentID); err != nil {
		t.Fatalf("读取 Planner 交接的蜜罐 LLM 评估失败: %v", err)
	}
	payload, err := m.pg.TaskTargetHoneypotLLMAssessmentInput(taskID, assessmentID)
	if err != nil {
		t.Fatal(err)
	}
	var summary targetHoneypotLLMSummary
	if err := json.Unmarshal(payload, &summary); err != nil {
		t.Fatal(err)
	}
	if len(summary.RelatedFacts) != 1 || summary.RelatedFacts[0].FactID != factID ||
		summary.RelatedFacts[0].IntentID != intentID || summary.RelatedFacts[0].IntentState != "done" ||
		summary.RelatedFacts[0].Detail == "" || summary.RelatedFacts[0].Evidence == "" {
		t.Fatalf("Planner 完成的资产事实没有随线索进入 LLM 输入: %+v", summary.RelatedFacts)
	}
	if summary.PlannerAnalysisSummary != signal.AnalysisSummary {
		t.Fatalf("Planner 分析摘要没有进入 LLM 输入: got %q want %q", summary.PlannerAnalysisSummary, signal.AnalysisSummary)
	}
	if summary.RelatedFacts[0].FactID == pendingFactID {
		t.Fatal("尚未完成 Worker 意图的事实不能进入蜜罐裁定")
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
	secondIntentID, err := task.Store.AddIntent(map[string]any{"summary": "independent behavior check"}, 1, []int64{assetID}, "test")
	if err != nil {
		t.Fatal(err)
	}

	server := &Server{m: m}
	detector := server.targetHoneypotSignalReporterWithSource(task, "detector", true)
	worker := server.targetHoneypotSignalReporter(task)
	start := make(chan struct{})
	errs := make(chan error, 2)
	var workers sync.WaitGroup
	for _, report := range []struct {
		reporter   agent.TargetHoneypotReporter
		intentID   int64
		signal     string
		confidence string
	}{
		{reporter: detector, intentID: intentID, signal: "deception_fingerprint", confidence: "low"},
		{reporter: worker, intentID: secondIntentID, signal: "interaction_trap", confidence: "medium"},
	} {
		workers.Add(1)
		go func(report struct {
			reporter   agent.TargetHoneypotReporter
			intentID   int64
			signal     string
			confidence string
		}) {
			defer workers.Done()
			<-start
			_, err := report.reporter(agent.TargetHoneypotSignal{
				TaskID: taskID, IntentID: report.intentID, AssetID: assetID, Port: 9447, Scheme: "https",
				Signal: report.signal, Confidence: report.confidence,
			})
			errs <- err
		}(report)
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
	if err != nil || len(risks) != 1 || risks[0].Status != db.TaskTargetHoneypotStatusAvoided || risks[0].Source != "aggregator" {
		t.Fatalf("independent evidence must avoid the endpoint: risks=%+v err=%v", risks, err)
	}
}
