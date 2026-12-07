package db

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestNormalizeTaskTargetHoneypotInput(t *testing.T) {
	t.Parallel()
	valid, err := normalizeTaskTargetHoneypotInput(TaskTargetHoneypotInput{
		TaskID: 1, AssetID: 2, Port: 8443, Scheme: " HTTPS ", Source: " operator ", Signal: " interaction_trap ", Confidence: " high ",
	})
	if err != nil {
		t.Fatalf("normalize valid input: %v", err)
	}
	if valid.Source != "operator" || valid.Signal != "interaction_trap" || valid.Confidence != "high" || valid.Scheme != "https" {
		t.Fatalf("unexpected normalized input: %#v", valid)
	}
	if _, err := normalizeTaskTargetHoneypotInput(TaskTargetHoneypotInput{
		TaskID: 1, AssetID: 2, Port: 8443, Scheme: "https", Source: "worker", Signal: "interaction_trap", Confidence: "medium",
	}); err != nil {
		t.Fatalf("normalize Worker source: %v", err)
	}
	if _, err := normalizeTaskTargetHoneypotInput(TaskTargetHoneypotInput{
		TaskID: 1, AssetID: 2, Port: 8443, Scheme: "https", Source: "aggregator", Signal: "corroborated_behavior", Confidence: "medium",
	}); err != nil {
		t.Fatalf("normalize aggregated conclusion: %v", err)
	}
	if _, err := normalizeTaskTargetHoneypotInput(TaskTargetHoneypotInput{
		TaskID: 1, AssetID: 2, Port: 65536, Source: "operator", Signal: "interaction_trap", Confidence: "high",
	}); err == nil {
		t.Fatal("port outside the valid range must be rejected")
	}
	if _, err := normalizeTaskTargetHoneypotInput(TaskTargetHoneypotInput{
		TaskID: 1, AssetID: 2, Source: "operator", Signal: "waf", Confidence: "high",
	}); err == nil {
		t.Fatal("WAF must not be accepted as a target honeypot signal")
	}
}

func TestTargetHoneypotExactRule(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name                 string
		url, domain, ip      string
		port                 int
		scheme               string
		wantKind, wantTarget string
		wantErr              bool
	}{
		{name: "URL主机优先且限制端口", url: "https://target.example.test/login", domain: "target.example.test", ip: "192.0.2.8", port: 8443, scheme: "https", wantKind: "exact_url", wantTarget: "https://target.example.test:8443"},
		{name: "域名回退仍限制端口", domain: "target.example.test", ip: "192.0.2.8", port: 8080, scheme: "http", wantKind: "exact_url", wantTarget: "http://target.example.test:8080"},
		{name: "IP回退仍限制端口", ip: "192.0.2.8", port: 22, scheme: "tcp", wantKind: "exact_url", wantTarget: "tcp://192.0.2.8:22"},
		{name: "无精确主机", port: 80, scheme: "http", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			kind, target, err := targetHoneypotExactRule(tt.url, tt.domain, tt.ip, tt.port, tt.scheme)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error")
				}
				return
			}
			if err != nil {
				t.Fatalf("targetHoneypotExactRule: %v", err)
			}
			if kind != tt.wantKind || target != tt.wantTarget {
				t.Fatalf("got (%q, %q), want (%q, %q)", kind, target, tt.wantKind, tt.wantTarget)
			}
		})
	}
}

func TestAutomaticTargetHoneypotAvoidanceUsesTaskLocalBlock(t *testing.T) {
	t.Parallel()
	if automaticTargetHoneypotAvoidance.status != TaskTargetHoneypotStatusAvoided {
		t.Fatalf("avoidance status = %q", automaticTargetHoneypotAvoidance.status)
	}
	if automaticTargetHoneypotAvoidance.blockNote == operatorTargetHoneypotIsolation.blockNote {
		t.Fatal("automatic avoidance must remain distinguishable from operator isolation")
	}
	if automaticTargetHoneypotAvoidance.blockNote != "蜜罐识别与规避：已证实蜜罐自动规避服务端点" {
		t.Fatalf("automatic avoidance note = %q", automaticTargetHoneypotAvoidance.blockNote)
	}
}

func TestTargetHoneypotApplicationProtocolUsesServiceFingerprint(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		serviceType string
		serviceName string
		want        string
	}{
		{name: "Redis 指纹", serviceType: "other", serviceName: "redis", want: "redis"},
		{name: "大小写规范化", serviceType: "other", serviceName: " MySQL ", want: "mysql"},
		{name: "HTTP 由传输协议展示", serviceType: "http", serviceName: "http", want: ""},
		{name: "未知产品不能伪装为协议", serviceType: "other", serviceName: "redis-console", want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := targetHoneypotApplicationProtocol(tt.serviceType, tt.serviceName); got != tt.want {
				t.Fatalf("targetHoneypotApplicationProtocol(%q, %q)=%q, want %q", tt.serviceType, tt.serviceName, got, tt.want)
			}
		})
	}
}

func TestNormalizeTaskTargetHoneypotLLMAssessmentResult(t *testing.T) {
	t.Parallel()
	emptySignalIDs, err := marshalTaskTargetHoneypotLLMSignalIDs(nil)
	if err != nil || string(emptySignalIDs) != "[]" {
		t.Fatalf("nil signal IDs encoded as %s, err=%v; want []", emptySignalIDs, err)
	}
	valid, err := normalizeTaskTargetHoneypotLLMAssessmentResult(TaskTargetHoneypotLLMAssessmentResult{
		Assessment:              "needs_verification",
		Confidence:              "medium",
		SupportingSignalIDs:     []string{"target_honeypot:interaction_trap"},
		CounterSignalIDs:        []string{},
		RecommendedVerification: "independent_request",
		ReasonCode:              "prioritize_independent_verification",
		ModelID:                 "fixture",
	})
	if err != nil || valid.Assessment != "needs_verification" {
		t.Fatalf("valid result=%+v err=%v", valid, err)
	}
	for _, result := range []TaskTargetHoneypotLLMAssessmentResult{
		{Assessment: "verified", Confidence: "medium", RecommendedVerification: "none", ReasonCode: "fixed_signals_inconclusive"},
		{Assessment: "normal", Confidence: "medium", RecommendedVerification: "independent_request", ReasonCode: "fixed_signals_inconclusive"},
		{Assessment: "normal", Confidence: "medium", RecommendedVerification: "none", ReasonCode: "normal_behavior_explained", CounterSignalIDs: []string{"target_honeypot:interaction_trap"}},
		{Assessment: "needs_verification", Confidence: "high", RecommendedVerification: "independent_request", ReasonCode: "prioritize_independent_verification"},
		{Assessment: "suspected", Confidence: "low", SupportingSignalIDs: []string{"target_honeypot:interaction_trap", "target_honeypot:interaction_trap"}, RecommendedVerification: "none", ReasonCode: "fixed_signals_support_suspicion"},
		{Assessment: "suspected", Confidence: "low", SupportingSignalIDs: []string{"interaction_trap"}, RecommendedVerification: "none", ReasonCode: "fixed_signals_support_suspicion"},
	} {
		if _, err := normalizeTaskTargetHoneypotLLMAssessmentResult(result); err == nil {
			t.Fatalf("invalid LLM assessment accepted: %+v", result)
		}
	}
	confirmed, err := normalizeTaskTargetHoneypotLLMAssessmentResult(TaskTargetHoneypotLLMAssessmentResult{
		Assessment: "confirmed_honeypot", Confidence: "high",
		SupportingSignalIDs:     []string{"target_honeypot:interaction_trap"},
		RecommendedVerification: "none", ReasonCode: "confirmed_honeypot_evidence",
	})
	if err != nil || confirmed.Assessment != "confirmed_honeypot" {
		t.Fatalf("valid confirmed result=%+v err=%v", confirmed, err)
	}
	for _, result := range []TaskTargetHoneypotLLMAssessmentResult{
		{Assessment: "confirmed_honeypot", Confidence: "medium", SupportingSignalIDs: []string{"target_honeypot:interaction_trap"}, RecommendedVerification: "none", ReasonCode: "confirmed_honeypot_evidence"},
		{Assessment: "confirmed_honeypot", Confidence: "high", RecommendedVerification: "none", ReasonCode: "confirmed_honeypot_evidence"},
		{Assessment: "confirmed_honeypot", Confidence: "high", SupportingSignalIDs: []string{"target_honeypot:interaction_trap"}, RecommendedVerification: "none", ReasonCode: "normal_behavior_explained"},
		{Assessment: "normal", Confidence: "high", RecommendedVerification: "none", ReasonCode: "normal_behavior_explained"},
		{Assessment: "inconclusive", Confidence: "high", RecommendedVerification: "independent_request", ReasonCode: "evidence_inconclusive"},
	} {
		if _, err := normalizeTaskTargetHoneypotLLMAssessmentResult(result); err == nil {
			t.Fatalf("invalid tri-state result accepted: %+v", result)
		}
	}
}

func TestCompleteTaskTargetHoneypotLLMAssessmentIsolatesOnlyConfirmedEndpoint(t *testing.T) {
	d, assets, _ := testSetup(t)
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})

	task, err := d.CreateTaskWithOptions("LLM honeypot fixture", "verify endpoint isolation", TaskCreateOptions{AntiHoneypotEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	domain := fmt.Sprintf("artex-honeypot-llm-%d.example.com", time.Now().UnixNano())
	cleanup := func() {
		if _, err := d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID); err != nil {
			t.Errorf("delete fixture task: %v", err)
		}
		if _, err := d.Exec(`DELETE FROM assets WHERE domain=$1`, domain); err != nil {
			t.Errorf("delete fixture asset: %v", err)
		}
	}
	t.Cleanup(cleanup)
	assetID, err := assets.UpsertRootDomain(UpsertRootDomainReq{Domain: domain, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}

	createRiskAndAssessment := func(port int, hashByte string) (*TaskTargetHoneypot, *TaskTargetHoneypotLLMAssessment) {
		t.Helper()
		risk, err := d.RecordTaskTargetHoneypot(TaskTargetHoneypotInput{
			TaskID: task.ID, AssetID: assetID, Port: port, Scheme: "https",
			Source: "detector", Signal: "inconsistent_service", Confidence: "low",
		})
		if err != nil {
			t.Fatal(err)
		}
		assessment, created, err := d.CreateTaskTargetHoneypotLLMAssessment(TaskTargetHoneypotLLMAssessmentInput{
			RiskID: risk.ID, TaskID: task.ID, SummaryHash: strings.Repeat(hashByte, 64),
			RuleVersion: "target-honeypot-rules-v1", PromptVersion: "target-honeypot-assessment-v3",
			AssessmentInput: []byte(`{"signal_ids":["target_honeypot:inconsistent_service"]}`),
		})
		if err != nil || !created || assessment == nil {
			t.Fatalf("create legacy assessment=(%+v, %v), err=%v", assessment, created, err)
		}
		if err := d.FailTaskTargetHoneypotLLMAssessment(assessment.ID, "invalid_output", 10); err != nil {
			t.Fatalf("mark legacy assessment failed: %v", err)
		}
		retry, retried, err := d.CreateTaskTargetHoneypotLLMAssessment(TaskTargetHoneypotLLMAssessmentInput{
			RiskID: risk.ID, TaskID: task.ID, SummaryHash: strings.Repeat(string(hashByte[0]+1), 64),
			RuleVersion: "target-honeypot-rules-v1", PromptVersion: "target-honeypot-assessment-v4",
			AssessmentInput: []byte(`{"signal_ids":["target_honeypot:inconsistent_service"]}`),
		})
		if err != nil || !retried || retry == nil || retry.ID == assessment.ID {
			t.Fatalf("create corrected-prompt retry=(%+v, %v), previous=%+v, err=%v", retry, retried, assessment, err)
		}
		return risk, retry
	}

	confirmedRisk, confirmedAssessment := createRiskAndAssessment(8443, "a")
	otherService, err := d.RecordTaskTargetHoneypot(TaskTargetHoneypotInput{
		TaskID: task.ID, AssetID: assetID, Port: 9443, Scheme: "https",
		Source: "detector", Signal: "inconsistent_service", Confidence: "low",
	})
	if err != nil {
		t.Fatal(err)
	}
	_, isolation, err := d.CompleteTaskTargetHoneypotLLMAssessment(confirmedAssessment.ID, TaskTargetHoneypotLLMAssessmentResult{
		Assessment: "confirmed_honeypot", Confidence: "high",
		SupportingSignalIDs:     []string{"target_honeypot:inconsistent_service"},
		RecommendedVerification: "none", ReasonCode: "confirmed_honeypot_evidence",
	})
	if err != nil {
		t.Fatalf("complete confirmed assessment: %v", err)
	}
	if isolation == nil || isolation.Risk == nil || isolation.Risk.ID != confirmedRisk.ID ||
		isolation.Risk.Status != TaskTargetHoneypotStatusIsolated || !isolation.Risk.BlockRuleIDValid() ||
		isolation.Risk.VerificationBasis != "llm_confirmed" {
		t.Fatalf("confirmed endpoint was not isolated: %+v", isolation)
	}
	updatedOtherService, err := scanTaskTargetHoneypot(d.QueryRow(`SELECT `+taskTargetHoneypotCols+` FROM task_target_honeypots WHERE id=$1`, otherService.ID))
	if err != nil {
		t.Fatal(err)
	}
	if updatedOtherService.Status != TaskTargetHoneypotStatusSuspected || updatedOtherService.BlockRuleID != nil {
		t.Fatalf("same-host service outside the confirmed port was changed: %+v", updatedOtherService)
	}
	var ruleCount int
	if err := d.QueryRow(`SELECT count(*) FROM task_intercept_rules WHERE task_id=$1 AND note LIKE '%LLM 高置信裁定%'`, task.ID).Scan(&ruleCount); err != nil {
		t.Fatal(err)
	}
	if ruleCount != 1 {
		t.Fatalf("LLM isolation rules=%d, want one exact endpoint rule", ruleCount)
	}
	var ruleKind, rulePattern, ruleAction string
	if err := d.QueryRow(`SELECT kind, pattern, action FROM task_intercept_rules WHERE id=$1`, *isolation.Risk.BlockRuleID).
		Scan(&ruleKind, &rulePattern, &ruleAction); err != nil {
		t.Fatal(err)
	}
	if ruleKind != "exact_url" || rulePattern != "https://"+domain+":8443" || ruleAction != "block" {
		t.Fatalf("isolation rule=(%q, %q, %q), want exact https service on port 8443", ruleKind, rulePattern, ruleAction)
	}

	normalRisk, normalAssessment := createRiskAndAssessment(10443, "b")
	_, normalOutcome, err := d.CompleteTaskTargetHoneypotLLMAssessment(normalAssessment.ID, TaskTargetHoneypotLLMAssessmentResult{
		Assessment: "normal", Confidence: "high",
		CounterSignalIDs:        []string{"target_honeypot:inconsistent_service"},
		RecommendedVerification: "none", ReasonCode: "normal_behavior_explained",
	})
	if err != nil {
		t.Fatalf("complete normal assessment: %v", err)
	}
	normalCurrent, err := scanTaskTargetHoneypot(d.QueryRow(`SELECT `+taskTargetHoneypotCols+` FROM task_target_honeypots WHERE id=$1`, normalRisk.ID))
	if err != nil {
		t.Fatal(err)
	}
	if normalOutcome != nil || normalCurrent.Status != TaskTargetHoneypotStatusSuspected || normalCurrent.BlockRuleID != nil {
		t.Fatalf("normal model assessment changed the suspected row: outcome=%+v risk=%+v", normalOutcome, normalCurrent)
	}

	inconclusiveRisk, inconclusiveAssessment := createRiskAndAssessment(11443, "c")
	_, inconclusiveOutcome, err := d.CompleteTaskTargetHoneypotLLMAssessment(inconclusiveAssessment.ID, TaskTargetHoneypotLLMAssessmentResult{
		Assessment: "inconclusive", Confidence: "medium",
		RecommendedVerification: "independent_request", ReasonCode: "prioritize_independent_verification",
	})
	if err != nil {
		t.Fatalf("complete inconclusive assessment: %v", err)
	}
	if inconclusiveOutcome != nil || inconclusiveRisk.Status != TaskTargetHoneypotStatusSuspected {
		t.Fatalf("inconclusive assessment changed risk state: outcome=%+v risk=%+v", inconclusiveOutcome, inconclusiveRisk)
	}
	exploration := d.Exploration(task.ExplorationID)
	candidates, err := exploration.ListSuspectedTargetHoneypots(10)
	if err != nil {
		t.Fatalf("list verification candidates: %v", err)
	}
	foundInconclusive := false
	for _, candidate := range candidates {
		if candidate.RiskID == inconclusiveRisk.ID && candidate.LLMAssessment == "inconclusive" &&
			candidate.RecommendedVerification == "independent_request" {
			foundInconclusive = true
			break
		}
	}
	if !foundInconclusive {
		t.Fatalf("inconclusive endpoint with bounded verification advice was not scheduled: %+v", candidates)
	}
	allowed, err := exploration.TargetHoneypotVerificationAllowed(inconclusiveRisk.ID, assetID)
	if err != nil || !allowed {
		t.Fatalf("inconclusive endpoint verification allowed=%v err=%v", allowed, err)
	}
	endpoint, err := assets.TargetHoneypotVerificationEndpoint(task.ID, inconclusiveRisk.ID)
	if err != nil || endpoint.Host != domain || endpoint.Port != 11443 || endpoint.Scheme != "https" {
		t.Fatalf("verification endpoint=%+v err=%v", endpoint, err)
	}
}

func TestRestoreResolvedTaskTargetHoneypotReturnsToReviewWithoutReenablingRule(t *testing.T) {
	d, assets, _ := testSetup(t)
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})

	task, err := d.CreateTaskWithOptions("蜜罐恢复复核", "验证误操作恢复", TaskCreateOptions{AntiHoneypotEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	domain := fmt.Sprintf("artex-honeypot-restore-%d.example.com", time.Now().UnixNano())
	t.Cleanup(func() {
		if _, err := d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID); err != nil {
			t.Errorf("delete fixture task: %v", err)
		}
		if _, err := d.Exec(`DELETE FROM assets WHERE domain=$1`, domain); err != nil {
			t.Errorf("delete fixture asset: %v", err)
		}
	})
	assetID, err := assets.UpsertRootDomain(UpsertRootDomainReq{Domain: domain, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	risk, err := d.RecordTaskTargetHoneypot(TaskTargetHoneypotInput{
		TaskID: task.ID, AssetID: assetID, Port: 8080, Scheme: "http",
		Source: "detector", Signal: "inconsistent_service", Confidence: "low",
	})
	if err != nil {
		t.Fatal(err)
	}
	isolation, err := d.IsolateTaskTargetHoneypot(task.ID, risk.ID)
	if err != nil || isolation == nil || isolation.Risk == nil || !isolation.Risk.BlockRuleIDValid() {
		t.Fatalf("isolate risk=(%+v), err=%v", isolation, err)
	}
	restored, err := d.RestoreTaskTargetHoneypot(task.ID, risk.ID)
	if err != nil {
		t.Fatalf("undo isolation: %v", err)
	}
	if restored.Status != TaskTargetHoneypotStatusSuspected || restored.Verified || restored.VerificationBasis != "" ||
		restored.ResolvedAt != nil || restored.IsolatedAt != nil || restored.AvoidedAt != nil {
		t.Fatalf("undoing isolation retained stale containment state: %+v", restored)
	}
	var ruleEnabled bool
	if err := d.QueryRow(`SELECT enabled FROM task_intercept_rules WHERE id=$1`, *restored.BlockRuleID).Scan(&ruleEnabled); err != nil {
		t.Fatal(err)
	}
	if ruleEnabled {
		t.Fatal("undoing isolation must disable the exact containment rule")
	}
	resolved, err := d.ResolveTaskTargetHoneypot(task.ID, risk.ID)
	if err != nil || resolved.Status != TaskTargetHoneypotStatusResolved {
		t.Fatalf("resolve risk=(%+v), err=%v", resolved, err)
	}
	restored, err = d.RestoreTaskTargetHoneypot(task.ID, risk.ID)
	if err != nil || restored.Status != TaskTargetHoneypotStatusSuspected {
		t.Fatalf("restore resolved risk=(%+v), err=%v", restored, err)
	}
}

func TestCompleteNormalTaskTargetHoneypotLLMAssessmentResolvesRisk(t *testing.T) {
	d, assets, _ := testSetup(t)
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})
	task, err := d.CreateTaskWithOptions("LLM 正常裁定", "自动关闭非蜜罐候选", TaskCreateOptions{AntiHoneypotEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	domain := fmt.Sprintf("artex-honeypot-normal-%d.example.com", time.Now().UnixNano())
	t.Cleanup(func() {
		if _, err := d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID); err != nil {
			t.Errorf("delete fixture task: %v", err)
		}
		if _, err := d.Exec(`DELETE FROM assets WHERE domain=$1`, domain); err != nil {
			t.Errorf("delete fixture asset: %v", err)
		}
	})
	assetID, err := assets.UpsertRootDomain(UpsertRootDomainReq{Domain: domain, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	risk, err := d.RecordTaskTargetHoneypot(TaskTargetHoneypotInput{
		TaskID: task.ID, AssetID: assetID, Port: 8080, Scheme: "http",
		Source: "detector", Signal: "service_observation", Confidence: "low",
	})
	if err != nil {
		t.Fatal(err)
	}
	assessment, created, err := d.CreateTaskTargetHoneypotLLMAssessment(TaskTargetHoneypotLLMAssessmentInput{
		RiskID: risk.ID, TaskID: task.ID, SummaryHash: strings.Repeat("b", 64),
		RuleVersion: "target-honeypot-rules-v1", PromptVersion: "target-honeypot-assessment-v7",
		AssessmentInput: []byte(`{"http_exchange_available":true,"target_url":"http://fixture.example/","request_method":"GET","response_status":200,"response_body":"ordinary fixture page"}`),
	})
	if err != nil || !created || assessment == nil {
		t.Fatalf("create assessment=(%+v, %v), err=%v", assessment, created, err)
	}
	completed, isolation, err := d.CompleteTaskTargetHoneypotLLMAssessment(assessment.ID, TaskTargetHoneypotLLMAssessmentResult{
		Assessment: "normal", Confidence: "high", CounterSignalIDs: []string{"target_honeypot:service_observation"},
		RecommendedVerification: "none", ReasonCode: "normal_behavior_explained", ModelID: "fixture-model",
	})
	if err != nil || completed == nil || completed.State != TaskTargetHoneypotLLMAssessmentDisplayed || isolation != nil {
		t.Fatalf("complete normal assessment=(%+v, %+v), err=%v", completed, isolation, err)
	}
	var resolvedStatus string
	if err := d.QueryRow(`SELECT status FROM task_target_honeypots WHERE id=$1 AND task_id=$2`, risk.ID, task.ID).Scan(&resolvedStatus); err != nil {
		t.Fatal(err)
	}
	if resolvedStatus != TaskTargetHoneypotStatusResolved {
		t.Fatalf("normal LLM verdict status=%q, want %q", resolvedStatus, TaskTargetHoneypotStatusResolved)
	}
}

func TestRecordTaskTargetHoneypotCandidateIsIdempotentAndNotCorroboratingEvidence(t *testing.T) {
	d, assets, _ := testSetup(t)
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})

	task, err := d.CreateTaskWithOptions("蜜罐服务覆盖测试", "验证服务候选登记", TaskCreateOptions{AntiHoneypotEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	domain := fmt.Sprintf("artex-honeypot-candidate-%d.example.com", time.Now().UnixNano())
	t.Cleanup(func() {
		if _, err := d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID); err != nil {
			t.Errorf("delete fixture task: %v", err)
		}
		if _, err := d.Exec(`DELETE FROM assets WHERE domain=$1`, domain); err != nil {
			t.Errorf("delete fixture asset: %v", err)
		}
	})
	assetID, err := assets.UpsertRootDomain(UpsertRootDomainReq{Domain: domain, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	intentID, err := d.Exploration(task.ExplorationID).AddIntent(map[string]any{"summary": "核验任务资产服务"}, 5, []int64{assetID}, "planner")
	if err != nil {
		t.Fatalf("create anchored intent: %v", err)
	}
	input := TaskTargetHoneypotInput{
		TaskID: task.ID, AssetID: assetID, IntentID: intentID, Port: 2222, Scheme: "tcp",
		ApplicationProtocol: "ssh", Source: "worker", Signal: "service_observation", Confidence: "low",
	}
	first, created, err := d.RecordTaskTargetHoneypotCandidate(input)
	if err != nil || !created || first == nil || first.Status != TaskTargetHoneypotStatusSuspected || first.ApplicationProtocol != "ssh" {
		t.Fatalf("create candidate=(%+v, created=%v), err=%v", first, created, err)
	}
	second, created, err := d.RecordTaskTargetHoneypotCandidate(input)
	if err != nil || created || second == nil || second.ID != first.ID {
		t.Fatalf("duplicate candidate=(%+v, created=%v), first=%+v, err=%v", second, created, first, err)
	}
	if _, err := d.ResolveTaskTargetHoneypot(task.ID, first.ID); err != nil {
		t.Fatal(err)
	}
	resolved, created, err := d.RecordTaskTargetHoneypotCandidate(input)
	if err != nil || created || resolved == nil || resolved.Status != TaskTargetHoneypotStatusResolved {
		t.Fatalf("existing operator decision changed by inventory=(%+v, created=%v), err=%v", resolved, created, err)
	}

	port := input.Port
	if CorroboratesTaskTargetHoneypotSignal(&TaskTargetHoneypot{
		AssetID: assetID, Port: &port, Scheme: "tcp", Source: "detector", Signal: "inconsistent_service",
		Confidence: "medium", Status: TaskTargetHoneypotStatusSuspected, IntentID: &intentID,
	}, input) {
		t.Fatal("asset inventory must not count as an independent behavioral signal")
	}
}
