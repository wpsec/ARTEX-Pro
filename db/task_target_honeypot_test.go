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
		TaskID: 1, AssetID: 2, IntentID: 9, Port: 8443, Scheme: "https", Source: "planner", Signal: "inconsistent_service", Confidence: "medium",
	}); err != nil {
		t.Fatalf("normalize Planner handoff: %v", err)
	}
	if _, err := normalizeTaskTargetHoneypotInput(TaskTargetHoneypotInput{
		TaskID: 1, AssetID: 2, Port: 8443, Scheme: "https", Source: "planner", Signal: "inconsistent_service", Confidence: "medium",
	}); err == nil {
		t.Fatal("Planner source without an intent provenance must be rejected")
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

func TestTaskTargetHoneypotSignalChanged(t *testing.T) {
	t.Parallel()
	intentID := int64(9)
	risk := &TaskTargetHoneypot{
		IntentID: &intentID, Source: "detector", Signal: "interaction_trap", Confidence: "medium",
		Status: TaskTargetHoneypotStatusSuspected, ApplicationProtocol: "http",
	}
	if !taskTargetHoneypotSignalChanged(nil, risk) {
		t.Fatal("new clue must wake the parent Agent")
	}
	duplicate := *risk
	if taskTargetHoneypotSignalChanged(risk, &duplicate) {
		t.Fatal("duplicate clue must not wake the parent Agent")
	}
	duplicate.Confidence = "high"
	if !taskTargetHoneypotSignalChanged(risk, &duplicate) {
		t.Fatal("changed clue evidence must wake the parent Agent")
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
		if err := d.FailTaskTargetHoneypotLLMAssessmentWithReason(
			assessment.ID, "invalid_output", TaskTargetHoneypotLLMFailureReasonInvalidJSON, 10,
		); err != nil {
			t.Fatalf("mark legacy assessment failed: %v", err)
		}
		latest, err := d.LatestTaskTargetHoneypotLLMAssessments(task.ID, []int64{risk.ID})
		if err != nil || latest[risk.ID] == nil || latest[risk.ID].FailureReasonCode != TaskTargetHoneypotLLMFailureReasonInvalidJSON {
			t.Fatalf("assessment failure reason was not persisted: latest=%+v err=%v", latest[risk.ID], err)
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
	if normalOutcome != nil || normalCurrent.Status != TaskTargetHoneypotStatusResolved || normalCurrent.BlockRuleID != nil || normalCurrent.ResolvedAt == nil {
		t.Fatalf("high-confidence normal assessment did not resolve only its candidate: outcome=%+v risk=%+v", normalOutcome, normalCurrent)
	}
	activeRisks, err := d.ListTaskTargetHoneypots(task.ID)
	if err != nil {
		t.Fatalf("list active honeypot assessments: %v", err)
	}
	for _, risk := range activeRisks {
		if risk.ID == normalRisk.ID {
			t.Fatal("resolved normal candidate remained in the active assessment list")
		}
	}
	reportRisks, err := d.ListTaskTargetHoneypotsForReport(task.ID)
	if err != nil {
		t.Fatalf("list report honeypot assessments: %v", err)
	}
	foundNormalCandidate := false
	for _, risk := range reportRisks {
		if risk.ID == normalRisk.ID && risk.Status == TaskTargetHoneypotStatusResolved {
			foundNormalCandidate = true
			break
		}
	}
	if !foundNormalCandidate {
		t.Fatal("resolved normal candidate was omitted from the report assessment list")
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
		if candidate.RiskID == inconclusiveRisk.ID && candidate.NeedsDirectProbe {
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

func TestSuspectedTargetHoneypotsReachBoundedVerification(t *testing.T) {
	d, assets, _ := testSetup(t)
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})

	task, err := d.CreateTaskWithOptions("未评估蜜罐候选", "只读核验精确服务端点", TaskCreateOptions{AntiHoneypotEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	ports := make([]PortService, 18)
	for index := range ports {
		ports[index] = PortService{Port: 18080 + index, Service: "http"}
	}
	assetID, err := assets.UpsertIP(UpsertIPReq{IP: "192.0.2.10", OpenPorts: ports, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	exploration := d.Exploration(task.ExplorationID)
	intentID, err := exploration.AddIntent(map[string]any{"summary": "核验已发现的服务"}, 5, []int64{assetID}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	wantRiskIDs := make(map[int64]int, len(ports))
	for _, port := range ports {
		candidate, _, err := d.RecordTaskTargetHoneypotCandidate(TaskTargetHoneypotInput{
			TaskID: task.ID, AssetID: assetID, IntentID: intentID, Port: port.Port, Scheme: "http",
			Source: "worker", Signal: "service_observation", Confidence: "low",
		})
		if err != nil {
			t.Fatal(err)
		}
		wantRiskIDs[candidate.ID] = port.Port
	}
	manualRisk, err := d.RecordTaskTargetHoneypot(TaskTargetHoneypotInput{
		TaskID: task.ID, AssetID: assetID, IntentID: intentID, Port: 18200, Scheme: "http",
		Source: "operator", Signal: "inconsistent_service", Confidence: "medium",
	})
	if err != nil {
		t.Fatal(err)
	}
	wantRiskIDs[manualRisk.ID] = 18200
	verifierID, err := exploration.AddIntent(map[string]any{
		"summary":                 "只核验人工登记的疑似服务",
		"target_honeypot_risk_id": manualRisk.ID,
	}, 9, []int64{assetID}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	probeTargets, err := assets.ListTaskTargetHoneypotProbeTargets(task.ID, verifierID, 64)
	if err != nil || len(probeTargets) != 1 || probeTargets[0].RiskID != manualRisk.ID || probeTargets[0].Port != 18200 {
		t.Fatalf("bound verifier targets=%+v err=%v, want only risk %d on port 18200", probeTargets, err, manualRisk.ID)
	}

	candidates, err := exploration.ListSuspectedTargetHoneypots(30)
	if err != nil {
		t.Fatal(err)
	}
	if len(candidates) != 1 {
		t.Fatalf("suspected endpoint candidates exposed=%d, want only the behavior anomaly", len(candidates))
	}
	for _, candidate := range candidates {
		port, exists := wantRiskIDs[candidate.RiskID]
		if !exists || !candidate.NeedsDirectProbe {
			t.Fatalf("suspected endpoint was not exposed for direct verification: %+v", candidate)
		}
		allowed, err := exploration.TargetHoneypotVerificationAllowed(candidate.RiskID, assetID)
		if err != nil || !allowed {
			t.Fatalf("suspected endpoint on port %d verification allowed=%v err=%v", port, allowed, err)
		}
		endpoint, err := assets.TargetHoneypotVerificationEndpoint(task.ID, candidate.RiskID)
		if err != nil || endpoint.Host != "192.0.2.10" || endpoint.Port != port || endpoint.Scheme != "http" {
			t.Fatalf("candidate on port %d was not bound to its exact endpoint: %+v err=%v", port, endpoint, err)
		}
	}
}

func TestTargetHoneypotEndpointVerificationExistsSuppressesUnchangedEndpoint(t *testing.T) {
	d, assets, _ := testSetup(t)
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})

	task, err := d.CreateTaskWithOptions("同端点核验去重", "仅在出现新线索后重新核验", TaskCreateOptions{AntiHoneypotEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	host := fmt.Sprintf("honeypot-dedupe-%x.invalid", time.Now().UnixNano())
	rootAssetID, err := assets.UpsertRootDomain(UpsertRootDomainReq{Domain: host, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	endpointAssetID, err := assets.UpsertEndpoint(UpsertEndpointReq{
		URL: "https://" + host + ":8443/app", Method: "GET", TaskID: task.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if rootAssetID == endpointAssetID {
		t.Fatal("fixture must use separate asset records for the same service")
	}
	t.Cleanup(func() {
		if err := d.DeleteTask(task.ID); err != nil {
			t.Errorf("delete fixture task: %v", err)
		}
		if _, err := d.Exec(`DELETE FROM assets WHERE domain=$1 OR url LIKE $2`, host, "%"+host+"%"); err != nil {
			t.Errorf("delete fixture endpoint assets: %v", err)
		}
	})

	risk, err := d.RecordTaskTargetHoneypot(TaskTargetHoneypotInput{
		TaskID: task.ID, AssetID: rootAssetID, Port: 8443, Scheme: "https",
		Source: "detector", Signal: "deception_fingerprint", Confidence: "low",
	})
	if err != nil {
		t.Fatal(err)
	}
	exploration := d.Exploration(task.ExplorationID)
	verificationID, err := exploration.AddIntent(map[string]any{"target_honeypot_risk_id": risk.ID}, 9, []int64{rootAssetID}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	endpoint, err := assets.TargetHoneypotVerificationEndpoint(task.ID, risk.ID)
	if err != nil {
		t.Fatal(err)
	}
	exists, err := exploration.TargetHoneypotEndpointVerificationExists(task.ID, endpoint)
	if err != nil || !exists {
		t.Fatalf("open endpoint verification exists=%v err=%v", exists, err)
	}
	if _, err := d.Exec(`UPDATE exploration_nodes SET state='done', completed_at=now(), updated_at=now() WHERE id=$1`, verificationID); err != nil {
		t.Fatal(err)
	}
	exists, err = exploration.TargetHoneypotEndpointVerificationExists(task.ID, endpoint)
	if err != nil || !exists {
		t.Fatalf("completed verification for unchanged endpoint exists=%v err=%v", exists, err)
	}

	if _, err := d.RecordTaskTargetHoneypot(TaskTargetHoneypotInput{
		TaskID: task.ID, AssetID: endpointAssetID, Port: 8443, Scheme: "https",
		Source: "detector", Signal: "inconsistent_service", Confidence: "medium",
	}); err != nil {
		t.Fatal(err)
	}
	exists, err = exploration.TargetHoneypotEndpointVerificationExists(task.ID, endpoint)
	if err != nil || exists {
		t.Fatalf("new endpoint evidence should permit one review: exists=%v err=%v", exists, err)
	}

	olderOpenID, err := exploration.AddIntent(map[string]any{"target_honeypot_risk_id": risk.ID}, 9, []int64{rootAssetID}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	newerCompletedID, err := exploration.AddIntent(map[string]any{"target_honeypot_risk_id": risk.ID}, 9, []int64{rootAssetID}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE exploration_nodes SET state='done', completed_at=now(), updated_at=now() WHERE id=$1`, newerCompletedID); err != nil {
		t.Fatal(err)
	}
	exists, err = exploration.TargetHoneypotEndpointVerificationExists(task.ID, endpoint)
	if err != nil || !exists {
		t.Fatalf("older open verification must suppress a newer completed duplicate: exists=%v err=%v", exists, err)
	}
	if _, err := d.Exec(`UPDATE exploration_nodes SET state='done', completed_at=now(), updated_at=now() WHERE id=$1`, olderOpenID); err != nil {
		t.Fatal(err)
	}
	exists, err = exploration.TargetHoneypotEndpointVerificationExists(task.ID, endpoint)
	if err != nil || !exists {
		t.Fatalf("verification completed after the latest clue should suppress repeats: exists=%v err=%v", exists, err)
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

func TestTaskTargetHoneypotLLMAssessmentHistoryIsTaskAndRiskScoped(t *testing.T) {
	d, assets, _ := testSetup(t)
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})
	task, err := d.CreateTaskWithOptions("LLM 历史观察", "核对同端点历史", TaskCreateOptions{AntiHoneypotEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	domain := fmt.Sprintf("artex-honeypot-history-%d.example.com", time.Now().UnixNano())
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
	firstRisk, err := d.RecordTaskTargetHoneypot(TaskTargetHoneypotInput{
		TaskID: task.ID, AssetID: assetID, Port: 8080, Scheme: "http",
		Source: "detector", Signal: "service_observation", Confidence: "low",
	})
	if err != nil {
		t.Fatal(err)
	}
	otherRisk, err := d.RecordTaskTargetHoneypot(TaskTargetHoneypotInput{
		TaskID: task.ID, AssetID: assetID, Port: 8443, Scheme: "https",
		Source: "detector", Signal: "service_observation", Confidence: "low",
	})
	if err != nil {
		t.Fatal(err)
	}
	create := func(riskID int64, hash, body string) int64 {
		t.Helper()
		assessment, created, err := d.CreateTaskTargetHoneypotLLMAssessment(TaskTargetHoneypotLLMAssessmentInput{
			RiskID: riskID, TaskID: task.ID, SummaryHash: strings.Repeat(hash, 64),
			RuleVersion: "target-honeypot-rules-fixture", PromptVersion: "target-honeypot-assessment-fixture",
			AssessmentInput: []byte(fmt.Sprintf(`{"http_exchange_available":true,"target_url":"http://%s:8080/","request_method":"GET","response_status":200,"response_body":%q}`, domain, body)),
		})
		if err != nil || !created || assessment == nil {
			t.Fatalf("create historical assessment=(%+v, %v), err=%v", assessment, created, err)
		}
		return assessment.ID
	}
	create(firstRisk.ID, "a", "first")
	secondID := create(firstRisk.ID, "b", "second")
	thirdID := create(firstRisk.ID, "c", "third")
	create(otherRisk.ID, "d", "other endpoint")

	history, err := d.TaskTargetHoneypotLLMAssessmentHistory(task.ID, firstRisk.ID, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != 2 || history[0].ID != thirdID || history[1].ID != secondID {
		t.Fatalf("history=%+v, want newest two assessments for risk %d", history, firstRisk.ID)
	}
	otherHistory, err := d.TaskTargetHoneypotLLMAssessmentHistory(task.ID, otherRisk.ID, 2)
	if err != nil || len(otherHistory) != 1 || !strings.Contains(string(otherHistory[0].AssessmentInput), "other endpoint") {
		t.Fatalf("other endpoint history=%+v, err=%v", otherHistory, err)
	}
	if _, err := d.TaskTargetHoneypotLLMAssessmentHistory(task.ID, firstRisk.ID, 0); err == nil {
		t.Fatal("zero history limit must be rejected")
	}
}

func TestTaskTargetHoneypotRelatedAssessmentHistoryUsesTaskScopedAnchoredAssets(t *testing.T) {
	d, assets, _ := testSetup(t)
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})
	task, err := d.CreateTaskWithOptions("同主机历史观察", "比较已锚定端点的直接响应", TaskCreateOptions{AntiHoneypotEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	domain := fmt.Sprintf("artex-honeypot-related-history-%d.example.com", time.Now().UnixNano())
	t.Cleanup(func() {
		if _, err := d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID); err != nil {
			t.Errorf("delete fixture task: %v", err)
		}
		if _, err := d.Exec(`DELETE FROM assets WHERE domain=$1`, domain); err != nil {
			t.Errorf("delete fixture assets: %v", err)
		}
	})
	currentAssetID, err := assets.UpsertHTTPService(UpsertHTTPServiceReq{URL: "http://" + domain + ":8080/", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	relatedAssetID, err := assets.UpsertHTTPService(UpsertHTTPServiceReq{URL: "http://" + domain + ":9000/", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	unrelatedAssetID, err := assets.UpsertHTTPService(UpsertHTTPServiceReq{URL: "http://other-" + domain + ":9000/", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	createRisk := func(assetID int64, port int) *TaskTargetHoneypot {
		t.Helper()
		risk, err := d.RecordTaskTargetHoneypot(TaskTargetHoneypotInput{
			TaskID: task.ID, AssetID: assetID, Port: port, Scheme: "http",
			Source: "detector", Signal: "service_observation", Confidence: "low",
		})
		if err != nil {
			t.Fatal(err)
		}
		return risk
	}
	currentRisk := createRisk(currentAssetID, 8080)
	relatedRisk := createRisk(relatedAssetID, 9000)
	unrelatedRisk := createRisk(unrelatedAssetID, 9000)
	createAssessment := func(riskID int64, hash, targetURL string) {
		t.Helper()
		payload := []byte(fmt.Sprintf(`{"transport_protocol":"http","http_exchange_available":true,"target_url":%q,"request_method":"GET","response_status":200,"response_body":"same response"}`, targetURL))
		_, created, err := d.CreateTaskTargetHoneypotLLMAssessment(TaskTargetHoneypotLLMAssessmentInput{
			RiskID: riskID, TaskID: task.ID, SummaryHash: strings.Repeat(hash, 64),
			RuleVersion: "target-honeypot-rules-fixture", PromptVersion: "target-honeypot-assessment-fixture",
			AssessmentInput: payload,
		})
		if err != nil || !created {
			t.Fatalf("create endpoint assessment: created=%v err=%v", created, err)
		}
	}
	createAssessment(currentRisk.ID, "a", "http://"+domain+":8080/")
	createAssessment(relatedRisk.ID, "b", "http://"+domain+":9000/")
	createAssessment(unrelatedRisk.ID, "c", "http://other-"+domain+":9000/")

	history, err := d.TaskTargetHoneypotRelatedAssessmentHistory(task.ID, currentRisk.ID, []int64{relatedAssetID}, 8)
	if err != nil || len(history) != 1 || history[0].RiskID != relatedRisk.ID || history[0].Port != 9000 || history[0].Scheme != "http" || history[0].ServiceType != "http" {
		t.Fatalf("same-host history=%+v err=%v", history, err)
	}
	if _, err := d.TaskTargetHoneypotRelatedAssessmentHistory(task.ID, currentRisk.ID, []int64{relatedAssetID, relatedAssetID}, 8); err != nil {
		t.Fatalf("duplicate same-host asset ids should be accepted: %v", err)
	}
	if _, err := d.TaskTargetHoneypotRelatedAssessmentHistory(task.ID, currentRisk.ID, []int64{relatedAssetID}, 0); err == nil {
		t.Fatal("zero related-history limit must be rejected")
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
	if !second.UpdatedAt.Equal(first.UpdatedAt) {
		t.Fatalf("duplicate observation refreshed candidate timestamp: first=%s second=%s", first.UpdatedAt, second.UpdatedAt)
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

func TestEnsureTaskTargetHoneypotProbeCandidatesCoversAnchoredOpenPorts(t *testing.T) {
	d, assets, _ := testSetup(t)
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})
	task, err := d.CreateTaskWithOptions("多协议蜜罐覆盖", "覆盖所有锚定的开放服务", TaskCreateOptions{AntiHoneypotEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	now := uint64(time.Now().UnixNano())
	ip := fmt.Sprintf("198.18.%d.%d", byte(now>>8), byte(now))
	unanchoredIP := fmt.Sprintf("203.0.113.%d", byte(now%240+1))
	endpointHost := fmt.Sprintf("honeypot-probe-%x.invalid", now)
	unanchoredEndpointHost := fmt.Sprintf("honeypot-unanchored-%x.invalid", now)
	endpointURL := fmt.Sprintf("https://%s:8443/admin", endpointHost)
	unanchoredEndpointURL := fmt.Sprintf("http://%s:8444/private", unanchoredEndpointHost)
	var disabledTaskID int64
	t.Cleanup(func() {
		if _, err := d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID); err != nil {
			t.Errorf("delete fixture task: %v", err)
		}
		if disabledTaskID > 0 {
			if _, err := d.Exec(`DELETE FROM tasks WHERE id=$1`, disabledTaskID); err != nil {
				t.Errorf("delete disabled fixture task: %v", err)
			}
		}
		if _, err := d.Exec(`DELETE FROM assets WHERE url IN ($1,$2) OR domain IN ($3,$4) OR root_domain IN ($3,$4)`, endpointURL, unanchoredEndpointURL, endpointHost, unanchoredEndpointHost); err != nil {
			t.Errorf("delete fixture endpoint assets: %v", err)
		}
		for _, address := range []string{ip, unanchoredIP} {
			if _, err := d.Exec(`DELETE FROM assets WHERE ip=$1`, address); err != nil {
				t.Errorf("delete fixture asset %s: %v", address, err)
			}
		}
	})

	ports := []PortService{
		{Port: 22, Service: "ssh"}, {Port: 80, Service: "http"}, {Port: 443, Service: "tcp"},
		{Port: 4433, Service: "https"}, {Port: 4434, Service: "https"}, {Port: 6379, Service: "redis"},
		{Port: 7879, Service: "http"}, {Port: 8080, Service: "http"}, {Port: 8081, Service: "http"},
		{Port: 9000, Service: "http"}, {Port: 9200, Service: "http"}, {Port: 18001, Service: "tcp"},
		{Port: 18002, Service: "http"}, {Port: 18003, Service: "http"}, {Port: 18004, Service: "http"},
		{Port: 18005, Service: "http"}, {Port: 18006, Service: "http"}, {Port: 18080, Service: "tcp"},
		{Port: 62311, Service: "tcp"},
	}
	assetID, err := assets.UpsertIP(UpsertIPReq{IP: ip, OpenPorts: ports, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	endpointAssetID, err := assets.UpsertEndpoint(UpsertEndpointReq{
		URL: endpointURL, Method: "GET", IP: ip, TaskID: task.ID,
	})
	if err != nil {
		t.Fatalf("insert anchored endpoint asset: %v", err)
	}
	if _, err := assets.UpsertEndpoint(UpsertEndpointReq{
		URL: unanchoredEndpointURL, Method: "GET", TaskID: task.ID,
	}); err != nil {
		t.Fatalf("insert unanchored endpoint asset: %v", err)
	}
	if _, err := assets.UpsertIP(UpsertIPReq{
		IP: unanchoredIP, OpenPorts: []PortService{{Port: 65000, Service: "tcp"}}, TaskID: task.ID,
	}); err != nil {
		t.Fatal(err)
	}
	intentID, err := d.Exploration(task.ExplorationID).AddIntent(map[string]any{"summary": "探测锚定资产的服务"}, 5, []int64{assetID, endpointAssetID}, "planner")
	if err != nil {
		t.Fatalf("create anchored intent: %v", err)
	}
	legacyRisk, err := d.RecordTaskTargetHoneypot(TaskTargetHoneypotInput{
		TaskID: task.ID, AssetID: assetID, Port: 6379, Scheme: "tcp",
		Source: "detector", Signal: "service_observation", Confidence: "low",
	})
	if err != nil {
		t.Fatalf("create pre-existing detector candidate: %v", err)
	}

	created, err := assets.EnsureTaskTargetHoneypotProbeCandidates(task.ID, intentID)
	if err != nil || created != len(ports) {
		t.Fatalf("anchored service inventory created %d honeypot candidates, err=%v; want %d", created, err, len(ports))
	}
	created, err = assets.EnsureTaskTargetHoneypotProbeCandidates(task.ID, intentID)
	if err != nil || created != 0 {
		t.Fatalf("repeated candidate backfill created=%d, err=%v; want 0", created, err)
	}

	targets, err := assets.ListTaskTargetHoneypotProbeTargets(task.ID, intentID, 64)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != len(ports)+1 {
		t.Fatalf("anchored service candidates=%d; want %d: %+v", len(targets), len(ports)+1, targets)
	}
	updatedLegacy, err := scanTaskTargetHoneypot(d.QueryRow(`SELECT `+taskTargetHoneypotCols+` FROM task_target_honeypots WHERE id=$1`, legacyRisk.ID))
	if err != nil {
		t.Fatal(err)
	}
	if updatedLegacy.Source != "detector" || updatedLegacy.Signal != "service_observation" ||
		updatedLegacy.Confidence != "low" || updatedLegacy.ApplicationProtocol != "redis" ||
		updatedLegacy.IntentID == nil || *updatedLegacy.IntentID != intentID || updatedLegacy.ProbeStatus != "pending" {
		t.Fatalf("legacy inventory observation was modified as honeypot evidence: %+v", updatedLegacy)
	}

	disabledTask, err := d.CreateTaskWithOptions("蜜罐识别关闭", "不生成服务候选", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	disabledTaskID = disabledTask.ID
	if _, err := assets.UpsertIP(UpsertIPReq{IP: ip, OpenPorts: ports, TaskID: disabledTask.ID}); err != nil {
		t.Fatal(err)
	}
	disabledIntentID, err := d.Exploration(disabledTask.ExplorationID).AddIntent(map[string]any{"summary": "policy off"}, 5, []int64{assetID}, "planner")
	if err != nil {
		t.Fatalf("create policy-disabled intent: %v", err)
	}
	disabledCreated, err := assets.EnsureTaskTargetHoneypotProbeCandidates(disabledTask.ID, disabledIntentID)
	if err != nil || disabledCreated != 0 {
		t.Fatalf("policy-disabled backfill created=%d, err=%v; want 0", disabledCreated, err)
	}
	disabledTargets, err := assets.ListTaskTargetHoneypotProbeTargets(disabledTask.ID, disabledIntentID, 64)
	if err != nil || len(disabledTargets) != 0 {
		t.Fatalf("policy-disabled probe targets=%d, err=%v; want 0", len(disabledTargets), err)
	}
}

func TestEnsureTaskTargetHoneypotProbeCandidatesAppliesTaskAssetGatePerEndpoint(t *testing.T) {
	d, assets, _ := testSetup(t)
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})
	task, err := d.CreateTaskWithOptions("按授权范围生成蜜罐候选", "候选端点服从任务资产闸门", TaskCreateOptions{AntiHoneypotEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	now := uint64(time.Now().UnixNano())
	allowedIP := fmt.Sprintf("198.19.%d.%d", byte(now>>8), byte(now))
	otherIP := fmt.Sprintf("203.0.113.%d", byte(now%240+1))
	t.Cleanup(func() {
		if _, err := d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID); err != nil {
			t.Errorf("delete fixture task: %v", err)
		}
		for _, address := range []string{allowedIP, otherIP} {
			if _, err := d.Exec(`DELETE FROM assets WHERE ip=$1`, address); err != nil {
				t.Errorf("delete fixture asset %s: %v", address, err)
			}
		}
	})

	ports := []PortService{
		{Port: 80, Service: "http"},
		{Port: 4433, Service: "https"},
		{Port: 62311, Service: "tcp"},
	}
	allowedAssetID, err := assets.UpsertIP(UpsertIPReq{IP: allowedIP, OpenPorts: ports, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	otherAssetID, err := assets.UpsertIP(UpsertIPReq{
		IP: otherIP, OpenPorts: []PortService{{Port: 9090, Service: "http"}}, TaskID: task.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := assets.CreateTaskInterceptRule(task.ID, "allow", "exact_ip", allowedIP, "", true); err != nil {
		t.Fatalf("create task allow rule: %v", err)
	}
	if _, err := assets.CreateTaskInterceptRule(task.ID, "block", "fuzzy_url", "//"+allowedIP+":4433", "", true); err != nil {
		t.Fatalf("create task block rule: %v", err)
	}
	intentID, err := d.Exploration(task.ExplorationID).AddIntent(
		map[string]any{"summary": "按任务授权范围检查蜜罐服务"}, 5, []int64{allowedAssetID, otherAssetID}, "planner",
	)
	if err != nil {
		t.Fatalf("create gated intent: %v", err)
	}

	created, err := assets.EnsureTaskTargetHoneypotProbeCandidates(task.ID, intentID)
	if err != nil || created != 2 {
		t.Fatalf("task asset gate created %d candidates, err=%v; want 2", created, err)
	}
	targets, err := assets.ListTaskTargetHoneypotProbeTargets(task.ID, intentID, 16)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 2 {
		t.Fatalf("gated probe targets=%d; want 2: %+v", len(targets), targets)
	}
	gotPorts := make(map[int]bool, len(targets))
	for _, target := range targets {
		if target.AssetID != allowedAssetID {
			t.Fatalf("probe candidate escaped the task allowlist: %+v", target)
		}
		gotPorts[target.Port] = true
	}
	if !gotPorts[80] || !gotPorts[62311] || gotPorts[4433] {
		t.Fatalf("endpoint block rule was not applied per port: %+v", gotPorts)
	}
}

func TestActiveHoneypotProbeAttemptResolvesExactAnchoredCandidate(t *testing.T) {
	d, assets, _ := testSetup(t)
	var taskID int64
	var ip string
	t.Cleanup(func() {
		if taskID > 0 {
			if _, err := d.Exec(`DELETE FROM tasks WHERE id=$1`, taskID); err != nil {
				t.Errorf("delete fixture task: %v", err)
			}
		}
		if ip != "" {
			if _, err := d.Exec(`DELETE FROM assets WHERE ip=$1`, ip); err != nil {
				t.Errorf("delete fixture asset: %v", err)
			}
		}
		if err := d.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})
	task, err := d.CreateTaskWithOptions("核验运行中蜜罐候选", "按风险记录绑定探测结果", TaskCreateOptions{AntiHoneypotEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	taskID = task.ID
	now := time.Now().UnixNano()
	ip = fmt.Sprintf("198.18.%d.%d", byte(now>>8), byte(now))
	assetID, err := assets.UpsertIP(UpsertIPReq{
		IP: ip, OpenPorts: []PortService{{Port: 18080, Service: "tcp"}}, TaskID: task.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	intentID, err := d.Exploration(task.ExplorationID).AddIntent(map[string]any{"summary": "只读服务探测"}, 5, []int64{assetID}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := assets.EnsureTaskTargetHoneypotProbeCandidates(task.ID, intentID); err != nil {
		t.Fatalf("create anchored probe candidate: %v", err)
	}
	candidates, err := assets.ListTaskTargetHoneypotProbeTargets(task.ID, intentID, 64)
	if err != nil || len(candidates) != 1 {
		t.Fatalf("initial candidates=%d, err=%v; want 1", len(candidates), err)
	}
	riskID := candidates[0].RiskID
	attempt, err := assets.ClaimTaskTargetHoneypotProbe(task.ID, intentID, riskID)
	if err != nil || attempt != 1 {
		t.Fatalf("claim attempt=%d, err=%v; want first attempt", attempt, err)
	}
	listed, err := assets.ListTaskTargetHoneypotProbeTargets(task.ID, intentID, 64)
	if err != nil || len(listed) != 0 {
		t.Fatalf("fresh running attempt leaked into claimable candidates: count=%d err=%v", len(listed), err)
	}
	target, matched, err := assets.TaskTargetHoneypotProbeTargetForActiveAttempt(task.ID, intentID, riskID)
	if err != nil || !matched {
		t.Fatalf("resolve active attempt: matched=%v err=%v", matched, err)
	}
	if target.RiskID != riskID || target.AssetID != assetID || target.Host != ip || target.Port != 18080 || target.Scheme != "tcp" {
		t.Fatalf("resolved candidate does not match the claimed endpoint: %+v", target)
	}
	if _, matched, err := assets.TaskTargetHoneypotProbeTargetForActiveAttempt(task.ID, intentID, riskID+1); err != nil || matched {
		t.Fatalf("unrelated risk resolved as active: matched=%v err=%v", matched, err)
	}
	errorClasses := []string{
		TaskTargetHoneypotProbeErrorRunnerError,
		TaskTargetHoneypotProbeErrorRunnerUnavailable,
		TaskTargetHoneypotProbeErrorRunnerTransport,
		TaskTargetHoneypotProbeErrorRunnerRejected,
		TaskTargetHoneypotProbeErrorTimeout,
		TaskTargetHoneypotProbeErrorCancelled,
		TaskTargetHoneypotProbeErrorResponse,
		TaskTargetHoneypotProbeErrorCoveragePersist,
		TaskTargetHoneypotProbeErrorInterrupted,
	}
	for index, errorClass := range errorClasses {
		if index > 0 {
			if _, err := d.Exec(`UPDATE task_target_honeypots SET probe_status='running', probe_attempts=1 WHERE id=$1`, riskID); err != nil {
				t.Fatalf("reset active probe attempt for %s: %v", errorClass, err)
			}
		}
		if err := assets.FinishTaskTargetHoneypotProbe(task.ID, intentID, riskID, attempt, "failed", errorClass); err != nil {
			t.Fatalf("finish probe attempt with %s: %v", errorClass, err)
		}
		finished, err := scanTaskTargetHoneypot(d.QueryRow(`SELECT `+taskTargetHoneypotCols+` FROM task_target_honeypots WHERE id=$1`, riskID))
		if err != nil || finished.ProbeErrorClass != errorClass {
			t.Fatalf("persist probe error class %s: record=%+v err=%v", errorClass, finished, err)
		}
	}
	attempt, err = assets.ClaimTaskTargetHoneypotProbe(task.ID, intentID, riskID)
	if err != nil || attempt != 2 {
		t.Fatalf("claim retry=%d, err=%v; want second attempt", attempt, err)
	}
	if _, matched, err := assets.TaskTargetHoneypotProbeTargetForActiveAttempt(task.ID, intentID, riskID); err != nil || !matched {
		t.Fatalf("resolve second active attempt: matched=%v err=%v", matched, err)
	}
	if _, err := d.Exec(`UPDATE task_target_honeypots SET probe_started_at=NOW()-INTERVAL '6 minutes' WHERE id=$1`, riskID); err != nil {
		t.Fatalf("age the active probe attempt: %v", err)
	}
	if _, matched, err := assets.TaskTargetHoneypotProbeTargetForActiveAttempt(task.ID, intentID, riskID); err != nil || matched {
		t.Fatalf("stale active attempt resolved: matched=%v err=%v", matched, err)
	}
	if candidates, err := assets.ListTaskTargetHoneypotProbeTargets(task.ID, intentID, 64); err != nil || len(candidates) != 0 {
		t.Fatalf("exhausted stale attempt remained claimable: candidates=%d err=%v", len(candidates), err)
	}
	finished, err := scanTaskTargetHoneypot(d.QueryRow(`SELECT `+taskTargetHoneypotCols+` FROM task_target_honeypots WHERE id=$1`, riskID))
	if err != nil || finished.ProbeStatus != "failed" || finished.ProbeErrorClass != TaskTargetHoneypotProbeErrorInterrupted {
		t.Fatalf("stale attempt classification=%+v err=%v; want probe_interrupted", finished, err)
	}
}
