package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wpsec/ARTEX-local/db"
)

func TestNormalizeTargetHoneypotSignalInput(t *testing.T) {
	port := 8443
	invalidPort := 65536
	zeroPort := 0
	tests := []struct {
		name    string
		input   targetHoneypotSignalInput
		wantErr bool
	}{
		{
			name:  "接受完整的服务端点线索",
			input: targetHoneypotSignalInput{AssetID: 7, Port: &port, Scheme: " HTTPS ", Signal: " interaction_trap ", Confidence: " high "},
		},
		{
			name:  "Planner 可引用产生观察的意图",
			input: targetHoneypotSignalInput{AssetID: 7, IntentID: 31, Port: &port, Scheme: "https", Signal: "inconsistent_service", Confidence: "medium", AnalysisSummary: "  双向核验摘要  "},
		},
		{
			name:  "允许已确认的服务端口",
			input: targetHoneypotSignalInput{AssetID: 7, Port: &port, Scheme: "https", Signal: "interaction_trap", Confidence: "high"},
		},
		{
			name:    "拒绝超范围端口",
			input:   targetHoneypotSignalInput{AssetID: 7, Port: &invalidPort, Scheme: "https", Signal: "interaction_trap", Confidence: "high"},
			wantErr: true,
		},
		{
			name:    "拒绝零端口",
			input:   targetHoneypotSignalInput{AssetID: 7, Port: &zeroPort, Scheme: "https", Signal: "interaction_trap", Confidence: "high"},
			wantErr: true,
		},
		{
			name:    "拒绝操作员专用分类",
			input:   targetHoneypotSignalInput{AssetID: 7, Port: &port, Scheme: "https", Signal: "operator_review", Confidence: "medium"},
			wantErr: true,
		},
		{
			name:    "拒绝WAF分类",
			input:   targetHoneypotSignalInput{AssetID: 7, Port: &port, Scheme: "https", Signal: "waf_detected", Confidence: "medium"},
			wantErr: true,
		},
		{
			name:    "拒绝缺少资产",
			input:   targetHoneypotSignalInput{Port: &port, Scheme: "https", Signal: "deception_fingerprint", Confidence: "low"},
			wantErr: true,
		},
		{
			name:    "拒绝负数意图编号",
			input:   targetHoneypotSignalInput{AssetID: 7, IntentID: -1, Port: &port, Scheme: "https", Signal: "inconsistent_service", Confidence: "medium"},
			wantErr: true,
		},
		{
			name:    "拒绝超长规划摘要",
			input:   targetHoneypotSignalInput{AssetID: 7, IntentID: 31, Port: &port, Scheme: "https", Signal: "inconsistent_service", Confidence: "medium", AnalysisSummary: strings.Repeat("测", 2049)},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := normalizeTargetHoneypotSignalInput(tt.input)
			if (err != nil) != tt.wantErr {
				t.Fatalf("normalizeTargetHoneypotSignalInput(%+v) error = %v, wantErr %v", tt.input, err, tt.wantErr)
			}
			if !tt.wantErr {
				if got.AssetID != tt.input.AssetID || got.IntentID != tt.input.IntentID || got.Port == nil ||
					got.Signal != strings.TrimSpace(tt.input.Signal) || got.Confidence != strings.TrimSpace(tt.input.Confidence) {
					t.Fatalf("normalized input = %+v", got)
				}
				if got.Scheme != "https" {
					t.Fatalf("normalized endpoint = %v/%q", got.Port, got.Scheme)
				}
				if got.AnalysisSummary != strings.TrimSpace(tt.input.AnalysisSummary) {
					t.Fatalf("normalized analysis summary = %q", got.AnalysisSummary)
				}
				if tt.input.Port != nil && (got.Port == nil || *got.Port != *tt.input.Port) {
					t.Fatalf("normalized port = %v, want %d", got.Port, *tt.input.Port)
				}
			}
		})
	}
	maliciousFile := targetHoneypotSignalInput{
		AssetID: 7, Port: &port, Scheme: "https", Signal: "malicious_file_delivery", Confidence: "high",
	}
	if got, err := normalizeTargetHoneypotSignalInput(maliciousFile); err != nil || got.Signal != "malicious_file_delivery" {
		t.Fatalf("malicious-file delivery signal was rejected: input=%+v output=%+v err=%v", maliciousFile, got, err)
	}
}

func TestTargetHoneypotProbeErrorClass(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		err  error
		want string
	}{
		{name: "deadline", err: context.DeadlineExceeded, want: db.TaskTargetHoneypotProbeErrorTimeout},
		{name: "cancelled", err: context.Canceled, want: db.TaskTargetHoneypotProbeErrorCancelled},
		{name: "dedicated runner not ready", err: ErrDedicatedRunnerNotReady, want: db.TaskTargetHoneypotProbeErrorRunnerUnavailable},
		{name: "runner unavailable", err: errors.New("authorized HTTP Runner is unavailable"), want: db.TaskTargetHoneypotProbeErrorRunnerUnavailable},
		{name: "runner client unavailable", err: errors.New("runner client is unavailable"), want: db.TaskTargetHoneypotProbeErrorRunnerUnavailable},
		{name: "runner rejected", err: errors.New("runner rejected HTTP operation: status 403"), want: db.TaskTargetHoneypotProbeErrorRunnerRejected},
		{name: "runner transport", err: errors.New("runner HTTP request: connection reset"), want: db.TaskTargetHoneypotProbeErrorRunnerTransport},
		{name: "coverage persistence", err: errors.New("保存服务探测覆盖状态失败: database unavailable"), want: db.TaskTargetHoneypotProbeErrorCoveragePersist},
		{name: "unknown", err: errors.New("unexpected internal error"), want: db.TaskTargetHoneypotProbeErrorRunnerError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := targetHoneypotProbeErrorClass(tt.err); got != tt.want {
				t.Fatalf("targetHoneypotProbeErrorClass(%v)=%q, want %q", tt.err, got, tt.want)
			}
		})
	}
}

func TestAutomaticTargetHoneypotAvoidanceApplies(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		signal     string
		confidence string
		want       bool
	}{
		{signal: "interaction_trap", confidence: "high", want: true},
		{signal: "malicious_file_delivery", confidence: "high", want: true},
		{signal: "deception_fingerprint", confidence: "high", want: false},
		{signal: "interaction_trap", confidence: "medium", want: false},
		{signal: "interaction_trap", confidence: "low", want: false},
	} {
		t.Run(tt.signal+"/"+tt.confidence, func(t *testing.T) {
			if got := AutomaticTargetHoneypotAvoidanceApplies(tt.signal, tt.confidence); got != tt.want {
				t.Fatalf("AutomaticTargetHoneypotAvoidanceApplies(%q, %q) = %v, want %v", tt.signal, tt.confidence, got, tt.want)
			}
		})
	}
}

func TestTargetHoneypotWorkerGuidanceDistinguishesStrongAndAmbiguousClues(t *testing.T) {
	for _, phrase := range []string{
		"保持完整测试能力",
		"读取 Worker 环境",
		"不把产品名列表作为结论",
		"每个已确认开放的端口写入该 IP 的 open_ports",
		"只登记少数 HTTP 页面，不算完成资产写回",
		"登记资产不会扩大任务授权范围",
		"单个产品标识",
		"不足以确认蜜罐",
		"所有线索先保持 suspected",
		"review_target_honeypot",
	} {
		if !strings.Contains(targetHoneypotWorkerGuidance, phrase) {
			t.Errorf("蜜罐识别提示缺少规则 %q", phrase)
		}
	}
}

func TestTargetHoneypotVerificationGuidanceAllowsBoundedEvidenceCollection(t *testing.T) {
	for _, phrase := range []string{"一次有界只读预检", "不代表目标正常", "probe_target_honeypot_services", "最多选择 1–4 个", "只发送 GET", "一次 record_fact", "立即结束", "不得自行更新蜜罐状态"} {
		if !strings.Contains(targetHoneypotVerificationWorkerGuidance, phrase) {
			t.Errorf("核验子任务提示缺少规则 %q", phrase)
		}
	}

	tools := NewToolSet(nil, "worker")
	tools.SetTargetHoneypotReporter(func(TargetHoneypotSignal) (TargetHoneypotReportResult, error) {
		return TargetHoneypotReportResult{Status: "suspected"}, nil
	})
	tools.SetTargetHoneypotServiceProbe(func(context.Context, db.TaskTargetHoneypotProbeTarget) (map[string]any, error) {
		return map[string]any{}, nil
	})
	tools.SetTargetHoneypotVerificationRiskID(8)
	names := toolNames(targetHoneypotVerificationTools(tools.WorkerTools()))
	hasFact, hasProbe := false, false
	for _, name := range names {
		hasFact = hasFact || name == "record_fact"
		hasProbe = hasProbe || name == "probe_target_honeypot_services"
	}
	if !hasFact || !hasProbe || len(names) != 2 {
		t.Fatalf("核验子任务可用工具=%v，期望只包含 record_fact 和精确端点只读探测", names)
	}
}

func TestTargetHoneypotVerificationFactIsBoundAndSingleUse(t *testing.T) {
	tools := NewToolSet(nil, "worker")
	tools.SetOwnerNode(34)
	tools.SetTargetHoneypotVerificationRiskID(8)
	tools.SetTargetHoneypotVerificationAssetID(99)

	bound, err := tools.bindTargetHoneypotVerificationFact(factItem{Summary: "核验结论"})
	if err != nil || pid(bound.IntentID) != 34 || !reflect.DeepEqual(pidList(bound.AssetIDs), []int64{99}) {
		t.Fatalf("unattributed fact was not bound to child intent and clue asset: fact=%+v err=%v", bound, err)
	}
	if _, err := tools.bindTargetHoneypotVerificationFact(factItem{Summary: "越权事实", IntentID: json.RawMessage("35")}); err == nil {
		t.Fatal("verification fact accepted another intent")
	}
	if _, err := tools.bindTargetHoneypotVerificationFact(factItem{Summary: "越权资产", AssetIDs: []json.RawMessage{json.RawMessage("100")}}); err == nil {
		t.Fatal("verification fact accepted another asset")
	}

	if !tools.beginTargetHoneypotVerificationFact() {
		t.Fatal("first fact reservation was rejected")
	}
	if tools.beginTargetHoneypotVerificationFact() {
		t.Fatal("concurrent fact submission was accepted")
	}
	tools.finishTargetHoneypotVerificationFact(false)
	if !tools.beginTargetHoneypotVerificationFact() {
		t.Fatal("failed write did not release the fact reservation")
	}
	tools.finishTargetHoneypotVerificationFact(true)
	if tools.beginTargetHoneypotVerificationFact() {
		t.Fatal("verification child accepted a second fact")
	}
}

func TestWorkerToolsOnlyExposeTargetHoneypotReporterWhenWired(t *testing.T) {
	tools := NewToolSet(nil, "worker")
	if containsWorkerTool(toolNames(tools.WorkerTools()), "report_target_honeypot_signal") {
		t.Fatal("worker without reporter must not expose target honeypot signal tool")
	}
	tools.SetTargetHoneypotReporter(func(TargetHoneypotSignal) (TargetHoneypotReportResult, error) {
		return TargetHoneypotReportResult{Status: "suspected"}, nil
	})
	if !containsWorkerTool(toolNames(tools.WorkerTools()), "report_target_honeypot_signal") {
		t.Fatal("worker with reporter must expose target honeypot signal tool")
	}
}

func TestPlannerToolsExposeTargetHoneypotReporterOnlyWhenWired(t *testing.T) {
	tools := NewToolSet(nil, "planner")
	if containsWorkerTool(toolNames(tools.PlannerTools()), "report_target_honeypot_signal") {
		t.Fatal("planner without reporter must not expose target honeypot signal tool")
	}
	tools.SetTargetHoneypotReporter(func(TargetHoneypotSignal) (TargetHoneypotReportResult, error) {
		return TargetHoneypotReportResult{Status: "suspected", RiskID: 9}, nil
	})
	if !containsWorkerTool(toolNames(tools.PlannerTools()), "report_target_honeypot_signal") {
		t.Fatal("planner with reporter must expose target honeypot signal tool")
	}
	for _, tool := range tools.PlannerTools() {
		if tool.Name() != "report_target_honeypot_signal" {
			continue
		}
		schema := tool.InputSchema()
		properties, ok := schema["properties"].(map[string]any)
		if !ok || properties["analysis_summary"] == nil {
			t.Fatal("Planner signal schema must expose its analysis summary")
		}
		required, ok := schema["required"].([]string)
		if !ok || !containsWorkerTool(required, "analysis_summary") {
			t.Fatalf("Planner signal schema must require analysis_summary, got %v", schema["required"])
		}
		return
	}
	t.Fatal("Planner signal tool disappeared while checking its schema")
}

func TestTargetHoneypotPlannerGuidanceRequiresStructuredHandoff(t *testing.T) {
	for _, phrase := range []string{
		"每条具有精确资产",
		"核验子意图",
		"review_target_honeypot",
		"confirmed",
		"false_positive",
		"inconclusive",
		"risk_id",
		"不能因 inconclusive",
	} {
		if !strings.Contains(targetHoneypotPlannerGuidance, phrase) {
			t.Errorf("Planner 蜜罐提示缺少规则 %q", phrase)
		}
	}
}

func TestPreflightTargetHoneypotServicesProbesAllTargetsAndRetriesFailures(t *testing.T) {
	targets := make([]db.TaskTargetHoneypotProbeTarget, 18)
	for i := range targets {
		targets[i] = db.TaskTargetHoneypotProbeTarget{
			RiskID: int64(i + 1), AssetID: 99, Host: "192.0.2.1", Port: 1000 + i, Scheme: "tcp",
		}
	}
	tools := NewToolSet(nil, "worker")
	tools.SetTaskID(12)
	tools.SetOwnerNode(34)
	tools.as = &db.AssetStore{}
	tools.targetHoneypotServiceTargets = func(taskID, intentID int64, limit int) ([]db.TaskTargetHoneypotProbeTarget, error) {
		if taskID != 12 || intentID != 34 || limit != 64 {
			return nil, errors.New("candidate lookup escaped the active task or intent")
		}
		return targets, nil
	}

	var active, peak atomic.Int32
	var mu sync.Mutex
	attempts := make(map[int64]int)
	tools.SetTargetHoneypotServiceProbe(func(_ context.Context, target db.TaskTargetHoneypotProbeTarget) (map[string]any, error) {
		current := active.Add(1)
		defer active.Add(-1)
		for previous := peak.Load(); current > previous && !peak.CompareAndSwap(previous, current); previous = peak.Load() {
		}
		mu.Lock()
		attempts[target.RiskID]++
		attempt := attempts[target.RiskID]
		mu.Unlock()
		time.Sleep(2 * time.Millisecond)
		if target.RiskID == 7 && attempt == 1 {
			return nil, errors.New("temporary runner failure")
		}
		return map[string]any{"risk_id": target.RiskID, "port": target.Port}, nil
	})

	completed, failed, err := tools.preflightTargetHoneypotServices(context.Background())
	if err != nil || completed != 17 || failed != 1 {
		t.Fatalf("first preflight=(%d completed, %d failed), err=%v; want (17, 1)", completed, failed, err)
	}
	completed, failed, err = tools.preflightTargetHoneypotServices(context.Background())
	if err != nil || completed != 1 || failed != 0 {
		t.Fatalf("retry preflight=(%d completed, %d failed), err=%v; want (1, 0)", completed, failed, err)
	}
	completed, failed, err = tools.preflightTargetHoneypotServices(context.Background())
	if err != nil || completed != 0 || failed != 0 {
		t.Fatalf("idempotent preflight=(%d completed, %d failed), err=%v; want (0, 0)", completed, failed, err)
	}
	if got := peak.Load(); got > 4 || got == 0 {
		t.Fatalf("peak probe concurrency=%d, want 1..4", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(attempts) != len(targets) {
		t.Fatalf("probed %d distinct endpoints, want %d", len(attempts), len(targets))
	}
	for _, target := range targets {
		want := 1
		if target.RiskID == 7 {
			want = 2
		}
		if attempts[target.RiskID] != want {
			t.Errorf("risk %d attempts=%d, want %d", target.RiskID, attempts[target.RiskID], want)
		}
	}
}

func TestPreflightTargetHoneypotServiceProbesOnlyBoundRisk(t *testing.T) {
	targets := []db.TaskTargetHoneypotProbeTarget{
		{RiskID: 7, AssetID: 99, Host: "192.0.2.1", Port: 8080, Scheme: "http"},
		{RiskID: 8, AssetID: 99, Host: "192.0.2.1", Port: 8443, Scheme: "https"},
		{RiskID: 9, AssetID: 99, Host: "192.0.2.1", Port: 9000, Scheme: "tcp"},
	}
	tools := NewToolSet(nil, "worker")
	tools.SetTaskID(12)
	tools.SetOwnerNode(34)
	tools.SetTargetHoneypotVerificationRiskID(8)
	tools.as = &db.AssetStore{}
	tools.targetHoneypotServiceTargets = func(taskID, intentID int64, limit int) ([]db.TaskTargetHoneypotProbeTarget, error) {
		if taskID != 12 || intentID != 34 || limit != 64 {
			return nil, errors.New("candidate lookup escaped the active task or intent")
		}
		return targets, nil
	}
	var probed []int64
	tools.SetTargetHoneypotServiceProbe(func(_ context.Context, target db.TaskTargetHoneypotProbeTarget) (map[string]any, error) {
		probed = append(probed, target.RiskID)
		return map[string]any{"risk_id": target.RiskID}, nil
	})

	completed, failed, err := tools.preflightTargetHoneypotService(context.Background(), 8)
	if err != nil || completed != 1 || failed != 0 {
		t.Fatalf("single-risk preflight=(%d completed, %d failed), err=%v", completed, failed, err)
	}
	if len(probed) != 1 || probed[0] != 8 {
		t.Fatalf("single-risk preflight probed risks %v, want [8]", probed)
	}
	if _, _, err := tools.preflightTargetHoneypotService(context.Background(), 7); err == nil {
		t.Fatal("preflight accepted a risk outside the child intent binding")
	}
}

func TestPreflightTargetHoneypotServiceStopsAfterOneRetry(t *testing.T) {
	target := db.TaskTargetHoneypotProbeTarget{RiskID: 8, AssetID: 99, Host: "192.0.2.1", Port: 8443, Scheme: "https"}
	tools := NewToolSet(nil, "worker")
	tools.SetTaskID(12)
	tools.SetOwnerNode(34)
	tools.SetTargetHoneypotVerificationRiskID(target.RiskID)
	tools.as = &db.AssetStore{}
	tools.targetHoneypotServiceTargets = func(int64, int64, int) ([]db.TaskTargetHoneypotProbeTarget, error) {
		return []db.TaskTargetHoneypotProbeTarget{target}, nil
	}
	probeCalls := 0
	tools.SetTargetHoneypotServiceProbe(func(context.Context, db.TaskTargetHoneypotProbeTarget) (map[string]any, error) {
		probeCalls++
		return nil, errors.New("runner unavailable")
	})

	for attempt := 1; attempt <= 3; attempt++ {
		completed, failed, err := tools.preflightTargetHoneypotService(context.Background(), target.RiskID)
		if err != nil || completed != 0 || failed != 1 {
			t.Fatalf("attempt %d=(%d completed, %d failed), err=%v", attempt, completed, failed, err)
		}
	}
	if probeCalls != maxTargetHoneypotServiceAttempts {
		t.Fatalf("persistent failure triggered %d probes, want at most %d", probeCalls, maxTargetHoneypotServiceAttempts)
	}
}

func TestRunTargetHoneypotServiceProbesReturnsProbeResults(t *testing.T) {
	tools := NewToolSet(nil, "worker")
	tools.SetTargetHoneypotServiceProbe(func(_ context.Context, target db.TaskTargetHoneypotProbeTarget) (map[string]any, error) {
		return map[string]any{"risk_id": target.RiskID, "probe_kind": "banner"}, nil
	})
	results, completed, failed := tools.runTargetHoneypotServiceProbes(context.Background(), []db.TaskTargetHoneypotProbeTarget{
		{RiskID: 7, AssetID: 9, Host: "192.0.2.4", Port: 8007, Scheme: "tcp"},
	})
	if completed != 1 || failed != 0 || len(results) != 1 || results[0]["risk_id"] != int64(7) || results[0]["probe_kind"] != "banner" {
		t.Fatalf("probe results=(%v, %d completed, %d failed)", results, completed, failed)
	}
}

func TestRunTargetHoneypotServiceProbesTreatsFailedObservationAsFailure(t *testing.T) {
	tools := NewToolSet(nil, "worker")
	probeCalls := 0
	tools.SetTargetHoneypotServiceProbe(func(_ context.Context, _ db.TaskTargetHoneypotProbeTarget) (map[string]any, error) {
		probeCalls++
		if probeCalls == 1 {
			return map[string]any{"observation_status": "failed"}, nil
		}
		return map[string]any{"observation_status": "observed"}, nil
	})
	targets := []db.TaskTargetHoneypotProbeTarget{{RiskID: 7, AssetID: 9, Host: "192.0.2.4", Port: 8007, Scheme: "tcp"}}

	results, completed, failed := tools.runTargetHoneypotServiceProbes(context.Background(), targets)
	if completed != 0 || failed != 1 || len(results) != 1 || results[0]["error_class"] != db.TaskTargetHoneypotProbeErrorResponse {
		t.Fatalf("failed observation=(%v, %d completed, %d failed), want one response failure", results, completed, failed)
	}

	results, completed, failed = tools.runTargetHoneypotServiceProbes(context.Background(), targets)
	if completed != 1 || failed != 0 || len(results) != 1 || probeCalls != 2 {
		t.Fatalf("retry after failed observation=(%v, %d completed, %d failed, %d calls), want one successful retry", results, completed, failed, probeCalls)
	}
}

func TestHoneypotServiceToolReplaysPreflightResponseWithoutAnotherRequest(t *testing.T) {
	tools := NewToolSet(nil, "worker")
	tools.SetTaskID(12)
	tools.SetOwnerNode(34)
	tools.as = &db.AssetStore{}
	target := db.TaskTargetHoneypotProbeTarget{RiskID: 7, CoverageRiskIDs: []int64{7}, AssetID: 9, Host: "192.0.2.4", Port: 8080, Scheme: "http"}
	tools.targetHoneypotServiceTargets = func(taskID, intentID int64, limit int) ([]db.TaskTargetHoneypotProbeTarget, error) {
		if taskID != 12 || intentID != 34 || limit != 64 {
			t.Fatalf("candidate lookup escaped the task intent: task=%d intent=%d limit=%d", taskID, intentID, limit)
		}
		return []db.TaskTargetHoneypotProbeTarget{target}, nil
	}

	probeCalls := 0
	tools.SetTargetHoneypotServiceProbe(func(_ context.Context, got db.TaskTargetHoneypotProbeTarget) (map[string]any, error) {
		probeCalls++
		if !reflect.DeepEqual(got, target) {
			t.Fatalf("preflight probe target=%+v, want %+v", got, target)
		}
		return map[string]any{
			"risk_id":       got.RiskID,
			"http_status":   200,
			"response_body": `<html><a href="/login">Sign in</a></html>`,
		}, nil
	})
	if completed, failed, err := tools.preflightTargetHoneypotServices(context.Background()); err != nil || completed != 1 || failed != 0 {
		t.Fatalf("preflight=(%d completed, %d failed), err=%v; want (1, 0)", completed, failed, err)
	}
	tool := tools.probeTargetHoneypotServices()
	for _, input := range []string{`{}`, `{"risk_id":7}`} {
		result, err := tool.Call(context.Background(), []byte(input), nil)
		if err != nil {
			t.Fatalf("tool call with %s failed: %v", input, err)
		}
		flattened := result.Flatten()
		for _, expected := range []string{"/login", "response_body", "replayed"} {
			if !strings.Contains(flattened, expected) {
				t.Errorf("tool result for %s does not contain %q: %s", input, expected, flattened)
			}
		}
	}
	if probeCalls != 1 {
		t.Fatalf("preflight runner called %d times after result replay, want 1", probeCalls)
	}
}

func TestTargetHoneypotServiceProbeSchemaSupportsBoundedPathSelection(t *testing.T) {
	schema := NewToolSet(nil, "worker").probeTargetHoneypotServices().InputSchema()
	properties, ok := schema["properties"].(map[string]any)
	if !ok {
		t.Fatalf("service probe schema properties=%T", schema["properties"])
	}
	if properties["risk_id"] == nil {
		t.Fatal("service probe schema is missing risk_id")
	}
	paths, ok := properties["paths"].(map[string]any)
	if !ok || paths["type"] != "array" || paths["minItems"] != 1 || paths["maxItems"] != 4 {
		t.Fatalf("service path schema=%v, want array bounded to 1..4 paths", properties["paths"])
	}
}

func TestTargetHoneypotServicePathProbesAreBoundedAndRetryable(t *testing.T) {
	tools := NewToolSet(nil, "worker")
	attempts := make(map[string]int)
	tools.setTargetHoneypotServicePathProbe(func(_ context.Context, target db.TaskTargetHoneypotProbeTarget, path string) (map[string]any, error) {
		if target.RiskID != 7 || target.Host != "192.0.2.4" || target.Port != 8443 {
			t.Fatalf("path probe escaped the selected service: target=%+v", target)
		}
		attempts[path]++
		if path == "/retry" && attempts[path] == 1 {
			return nil, errors.New("temporary runner failure")
		}
		return map[string]any{"risk_id": target.RiskID, "http_status": 200}, nil
	})
	target := db.TaskTargetHoneypotProbeTarget{RiskID: 7, CoverageRiskIDs: []int64{7}, AssetID: 9, Host: "192.0.2.4", Port: 8443, Scheme: "https"}

	results, completed, failed := tools.runTargetHoneypotServicePathProbes(context.Background(), target, []string{"/login", "/retry", "/login", "/../blocked"})
	if completed != 1 || failed != 2 || len(results) != 3 {
		t.Fatalf("first path batch=(%v, %d completed, %d failed), want (3 results, 1, 2)", results, completed, failed)
	}
	if attempts["/login"] != 1 || attempts["/retry"] != 1 || attempts["/../blocked"] != 0 {
		t.Fatalf("path attempts=%v", attempts)
	}

	_, completed, failed = tools.runTargetHoneypotServicePathProbes(context.Background(), target, []string{"/retry"})
	if completed != 1 || failed != 0 || attempts["/retry"] != 2 {
		t.Fatalf("failed path retry=(%d completed, %d failed), attempts=%v", completed, failed, attempts)
	}
	_, completed, failed = tools.runTargetHoneypotServicePathProbes(context.Background(), target, []string{"/login", "/retry"})
	if completed != 0 || failed != 0 || attempts["/login"] != 1 || attempts["/retry"] != 2 {
		t.Fatalf("successful paths were not idempotent: completed=%d failed=%d attempts=%v", completed, failed, attempts)
	}

	for i := 0; i < 6; i++ {
		path := fmt.Sprintf("/route-%d", i)
		_, completed, failed = tools.runTargetHoneypotServicePathProbes(context.Background(), target, []string{path})
		if completed != 1 || failed != 0 {
			t.Fatalf("path %s exceeded the eight-path budget early: completed=%d failed=%d", path, completed, failed)
		}
	}
	_, completed, failed = tools.runTargetHoneypotServicePathProbes(context.Background(), target, []string{"/overflow"})
	if completed != 0 || failed != 1 || attempts["/overflow"] != 0 {
		t.Fatalf("path budget was not enforced: completed=%d failed=%d attempts=%v", completed, failed, attempts)
	}

	failureTools := NewToolSet(nil, "worker")
	failureCalls := 0
	failureTools.setTargetHoneypotServicePathProbe(func(context.Context, db.TaskTargetHoneypotProbeTarget, string) (map[string]any, error) {
		failureCalls++
		return nil, errors.New("runner unavailable")
	})
	for i := 0; i < 8; i++ {
		_, completed, failed = failureTools.runTargetHoneypotServicePathProbes(context.Background(), target, []string{fmt.Sprintf("/failed-%d", i)})
		if completed != 0 || failed != 1 {
			t.Fatalf("failed unique path %d returned (%d completed, %d failed)", i, completed, failed)
		}
	}
	_, completed, failed = failureTools.runTargetHoneypotServicePathProbes(context.Background(), target, []string{"/ninth"})
	if completed != 0 || failed != 1 || failureCalls != 8 {
		t.Fatalf("failed probes bypassed the distinct-path budget: completed=%d failed=%d calls=%d", completed, failed, failureCalls)
	}
	_, completed, failed = failureTools.runTargetHoneypotServicePathProbes(context.Background(), target, []string{"/failed-0"})
	if completed != 0 || failed != 1 || failureCalls != 9 {
		t.Fatalf("retrying a failed path was blocked or skipped: completed=%d failed=%d calls=%d", completed, failed, failureCalls)
	}
	_, completed, failed = failureTools.runTargetHoneypotServicePathProbes(context.Background(), target, []string{"/failed-0"})
	if completed != 0 || failed != 1 || failureCalls != 9 {
		t.Fatalf("failed path exceeded one retry: completed=%d failed=%d calls=%d", completed, failed, failureCalls)
	}
}

func TestHoneypotPathToolOnlyProbesCurrentIntentRisk(t *testing.T) {
	tools := NewToolSet(nil, "worker")
	tools.SetTaskID(12)
	tools.SetOwnerNode(34)
	tools.as = &db.AssetStore{}
	target := db.TaskTargetHoneypotProbeTarget{RiskID: 7, CoverageRiskIDs: []int64{7}, AssetID: 9, Host: "192.0.2.4", Port: 8443, Scheme: "https"}
	tools.targetHoneypotServiceTargets = func(taskID, intentID int64, limit int) ([]db.TaskTargetHoneypotProbeTarget, error) {
		if taskID != 12 || intentID != 34 || limit != 64 {
			t.Fatalf("candidate lookup escaped the task intent: task=%d intent=%d limit=%d", taskID, intentID, limit)
		}
		return []db.TaskTargetHoneypotProbeTarget{target}, nil
	}
	tools.SetTargetHoneypotServiceProbe(func(context.Context, db.TaskTargetHoneypotProbeTarget) (map[string]any, error) {
		return map[string]any{}, nil
	})
	var probed []string
	tools.setTargetHoneypotServicePathProbe(func(_ context.Context, got db.TaskTargetHoneypotProbeTarget, path string) (map[string]any, error) {
		if !reflect.DeepEqual(got, target) {
			t.Fatalf("probe target=%+v, want %+v", got, target)
		}
		probed = append(probed, path)
		return map[string]any{"risk_id": got.RiskID}, nil
	})
	tool := tools.probeTargetHoneypotServices()
	if _, err := tool.Call(context.Background(), []byte(`{"risk_id":99,"paths":["/login"]}`), nil); err != nil {
		t.Fatal(err)
	}
	if len(probed) != 0 {
		t.Fatalf("unanchored risk was probed: %v", probed)
	}
	if _, err := tool.Call(context.Background(), []byte(`{"risk_id":7,"paths":["/login"]}`), nil); err != nil {
		t.Fatal(err)
	}
	if len(probed) != 1 || probed[0] != "/login" {
		t.Fatalf("anchored candidate probes=%v, want [/login]", probed)
	}
}
