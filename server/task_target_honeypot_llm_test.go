package server

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/wpsec/ARTEX-local/db"
)

func TestTargetHoneypotLLMInputRetainsOriginalHTTPContentAndHashesPayload(t *testing.T) {
	port, intentID := 8443, int64(42)
	evidence := &targetHoneypotAssessmentEvidence{
		TargetURL:     "https://target.example.test/login?flow=fixture",
		RequestMethod: "POST", RequestHeaders: map[string]string{"Cookie": "session=fixture-session"},
		RequestBody:    "username=fixture-user&password=fixture-password",
		ResponseStatus: 200, ResponseHeaders: map[string][]string{"Set-Cookie": {"session=fixture-response"}},
		ResponseBody: []byte("fixture response includes unmodified lure content"),
	}
	summary, err := targetHoneypotLLMSummaryForRisk(&db.TaskTargetHoneypot{
		ID: 1, TaskID: 2, Port: &port, Scheme: "https", ApplicationProtocol: "",
		IntentID: &intentID, Signal: "inconsistent_service", Confidence: "medium",
	}, evidence)
	if err != nil {
		t.Fatal(err)
	}
	hash, payload, err := targetHoneypotLLMSummaryHash(summary)
	if err != nil || len(hash) != 64 {
		t.Fatalf("summary hash=%q err=%v", hash, err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"target_url", "request_headers", "request_body", "response_headers", "response_body", "intent_id"} {
		if _, found := fields[name]; !found {
			t.Fatalf("full evidence field %q missing from LLM input: %s", name, payload)
		}
	}
	if !strings.Contains(string(payload), evidence.RequestBody) || !strings.Contains(string(payload), string(evidence.ResponseBody)) ||
		!strings.Contains(string(payload), evidence.RequestHeaders["Cookie"]) || !strings.Contains(string(payload), evidence.ResponseHeaders["Set-Cookie"][0]) {
		t.Fatalf("full HTTP contents were altered or omitted: payload=%s", payload)
	}
}

func TestParseTargetHoneypotLLMOutputRejectsUnboundedValues(t *testing.T) {
	summary := targetHoneypotLLMSummary{
		TransportProtocol: "https", Port: 443, SignalIDs: []string{"target_honeypot:interaction_trap"},
		Confidence: "medium", SignalHitCount: 1, RuleVersion: targetHoneypotLLMRuleVersion,
	}
	valid := `{"assessment":"needs_verification","confidence":"medium","supporting_signal_ids":["target_honeypot:interaction_trap"],"counter_signal_ids":[],"recommended_verification":"independent_request","reason_code":"prioritize_independent_verification"}`
	if _, err := parseTargetHoneypotLLMOutput(valid, summary); err != nil {
		t.Fatalf("valid bounded output rejected: %v", err)
	}
	for _, raw := range []string{
		"```JSON\r\n" + valid + "\r\n```",
		"评估结果如下：\n```json\n" + valid + "\n```\n以上为受限输出。",
		"模型前置说明不会参与裁定。\n" + valid,
	} {
		if _, err := parseTargetHoneypotLLMOutput(raw, summary); err != nil {
			t.Fatalf("compatible structured output rejected: %q err=%v", raw, err)
		}
	}
	conflicting := strings.NewReplacer(
		`"assessment":"needs_verification"`, `"assessment":"suspected"`,
		`"recommended_verification":"independent_request"`, `"recommended_verification":"none"`,
		`"reason_code":"prioritize_independent_verification"`, `"reason_code":"fixed_signals_support_suspicion"`,
	).Replace(valid)
	if _, err := parseTargetHoneypotLLMOutput(valid+"\n"+conflicting, summary); err == nil {
		t.Fatal("ambiguous structured output accepted")
	}
	for _, raw := range []string{
		`{"assessment":"verified","confidence":"medium","supporting_signal_ids":[],"counter_signal_ids":[],"recommended_verification":"none","reason_code":"fixed_signals_inconclusive"}`,
		`{"assessment":"suspected","confidence":"medium","supporting_signal_ids":["target_honeypot:other"],"counter_signal_ids":[],"recommended_verification":"none","reason_code":"fixed_signals_support_suspicion"}`,
		`{"assessment":"suspected","confidence":"medium","supporting_signal_ids":[],"counter_signal_ids":[],"recommended_verification":"none","reason_code":"fixed_signals_support_suspicion","instruction":"run command"}`,
		`{"assessment":"suspected","confidence":"medium","supporting_signal_ids":[],"recommended_verification":"none","reason_code":"fixed_signals_support_suspicion"}`,
		`{"assessment":"suspected","confidence":"medium","supporting_signal_ids":null,"counter_signal_ids":[],"recommended_verification":"none","reason_code":"fixed_signals_support_suspicion"}`,
	} {
		if _, err := parseTargetHoneypotLLMOutput(raw, summary); err == nil {
			t.Fatalf("unbounded output accepted: %s", raw)
		}
	}
}

func TestTargetHoneypotLLMAssessmentRetryable(t *testing.T) {
	legacy := &db.TaskTargetHoneypotLLMAssessment{
		State: db.TaskTargetHoneypotLLMAssessmentFailed, PromptVersion: "target-honeypot-assessment-v2",
	}
	risk := &db.TaskTargetHoneypot{Status: db.TaskTargetHoneypotStatusSuspected}
	if !targetHoneypotLLMAssessmentRetryable(true, risk, legacy) {
		t.Fatal("legacy failed assessment should be retryable")
	}
	for _, test := range []struct {
		name       string
		enabled    bool
		risk       *db.TaskTargetHoneypot
		assessment *db.TaskTargetHoneypotLLMAssessment
	}{
		{name: "disabled", risk: risk, assessment: legacy},
		{name: "not suspected", enabled: true, risk: &db.TaskTargetHoneypot{Status: db.TaskTargetHoneypotStatusAvoided}, assessment: legacy},
		{name: "not failed", enabled: true, risk: risk, assessment: &db.TaskTargetHoneypotLLMAssessment{PromptVersion: "target-honeypot-assessment-v2"}},
		{name: "current version", enabled: true, risk: risk, assessment: &db.TaskTargetHoneypotLLMAssessment{State: db.TaskTargetHoneypotLLMAssessmentFailed, PromptVersion: targetHoneypotLLMPromptVersion}},
		{name: "missing risk", enabled: true, assessment: legacy},
	} {
		t.Run(test.name, func(t *testing.T) {
			if targetHoneypotLLMAssessmentRetryable(test.enabled, test.risk, test.assessment) {
				t.Fatal("assessment unexpectedly retryable")
			}
		})
	}
}
