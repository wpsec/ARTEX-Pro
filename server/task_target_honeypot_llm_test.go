package server

import (
	"context"
	"encoding/json"
	"iter"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
	"github.com/wpsec/ARTEX-local/db"
)

type honeypotResponseSequenceProvider struct {
	responses []string
	requests  []llm.CompletionRequest
}

func (p *honeypotResponseSequenceProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(func(llm.StreamEvent, error) bool) {}
}

func (p *honeypotResponseSequenceProvider) Complete(_ context.Context, request llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.requests = append(p.requests, request)
	response := p.responses[len(p.requests)-1]
	accumulator := llm.NewAccumulator()
	accumulator.Add(llm.StreamEvent{Type: llm.SETextDelta, Text: response})
	return accumulator.Message(), "stop", llm.Usage{}, nil
}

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
	if available, ok := fields["http_exchange_available"]; !ok || string(available) != "true" {
		t.Fatalf("LLM input did not identify the full HTTP exchange: %s", payload)
	}
	var decoded targetHoneypotLLMSummary
	if err := json.Unmarshal(payload, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.TargetURL != evidence.TargetURL || decoded.RequestBody != evidence.RequestBody || decoded.ResponseBody != string(evidence.ResponseBody) ||
		decoded.RequestHeaders["Cookie"] != evidence.RequestHeaders["Cookie"] ||
		len(decoded.ResponseHeaders["Set-Cookie"]) != 1 || decoded.ResponseHeaders["Set-Cookie"][0] != evidence.ResponseHeaders["Set-Cookie"][0] {
		t.Fatalf("full HTTP evidence changed after JSON decoding: target=%q request_body=%q response_body=%q",
			decoded.TargetURL, decoded.RequestBody, decoded.ResponseBody)
	}
}

func TestParseTargetHoneypotLLMOutputRejectsUnboundedValues(t *testing.T) {
	summary := targetHoneypotLLMSummary{
		TransportProtocol: "https", Port: 443, SignalIDs: []string{"target_honeypot:interaction_trap"},
		Confidence: "medium", SignalHitCount: 1, RuleVersion: targetHoneypotLLMRuleVersion,
		HTTPExchangeAvailable: true, TargetURL: "https://target.example.test/", RequestMethod: "GET",
	}
	valid := `{"assessment":"inconclusive","confidence":"medium","supporting_signal_ids":["target_honeypot:interaction_trap"],"counter_signal_ids":[],"recommended_verification":"independent_request","reason_code":"prioritize_independent_verification"}`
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
	confirmed := `{"assessment":"confirmed_honeypot","confidence":"high","supporting_signal_ids":["target_honeypot:interaction_trap"],"counter_signal_ids":[],"recommended_verification":"none","reason_code":"confirmed_honeypot_evidence"}`
	parsed, err := parseTargetHoneypotLLMOutput(confirmed, summary)
	if err != nil || parsed.Assessment != "confirmed_honeypot" || parsed.Confidence != "high" {
		t.Fatalf("confirmed honeypot output=%+v err=%v", parsed, err)
	}
	normal := `{"assessment":"normal","confidence":"high","supporting_signal_ids":[],"counter_signal_ids":["target_honeypot:interaction_trap"],"recommended_verification":"none","reason_code":"normal_behavior_explained"}`
	if _, err := parseTargetHoneypotLLMOutput(normal, summary); err != nil {
		t.Fatalf("high-confidence normal output rejected: %v", err)
	}
	inconclusive := `{"assessment":"inconclusive","confidence":"medium","supporting_signal_ids":[],"counter_signal_ids":[],"recommended_verification":"independent_request","reason_code":"prioritize_independent_verification"}`
	if _, err := parseTargetHoneypotLLMOutput(inconclusive, summary); err != nil {
		t.Fatalf("inconclusive output rejected: %v", err)
	}
	summaryOnly := targetHoneypotLLMSummary{
		TransportProtocol: "https", Port: 443, SignalIDs: []string{"target_honeypot:interaction_trap"},
		Confidence: "high", SignalHitCount: 1, RuleVersion: targetHoneypotLLMRuleVersion,
	}
	for _, raw := range []string{confirmed, normal} {
		if _, err := parseTargetHoneypotLLMOutput(raw, summaryOnly); err == nil {
			t.Fatalf("signal-only input produced a final verdict: %s", raw)
		}
	}
	if _, err := parseTargetHoneypotLLMOutput(inconclusive, summaryOnly); err != nil {
		t.Fatalf("signal-only input rejected a bounded inconclusive result: %v", err)
	}
	conflicting := strings.NewReplacer(
		`"assessment":"inconclusive"`, `"assessment":"normal"`,
		`"confidence":"medium"`, `"confidence":"high"`,
		`"supporting_signal_ids":["target_honeypot:interaction_trap"]`, `"supporting_signal_ids":[]`,
		`"counter_signal_ids":[]`, `"counter_signal_ids":["target_honeypot:interaction_trap"]`,
		`"recommended_verification":"independent_request"`, `"recommended_verification":"none"`,
		`"reason_code":"prioritize_independent_verification"`, `"reason_code":"normal_behavior_explained"`,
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
		strings.Replace(confirmed, `"confidence":"high"`, `"confidence":"medium"`, 1),
		strings.Replace(confirmed, `"supporting_signal_ids":["target_honeypot:interaction_trap"]`, `"supporting_signal_ids":[]`, 1),
		strings.Replace(normal, `"counter_signal_ids":["target_honeypot:interaction_trap"]`, `"counter_signal_ids":[]`, 1),
		strings.Replace(normal, `"confidence":"high"`, `"confidence":"medium"`, 1),
		strings.Replace(inconclusive, `"confidence":"medium"`, `"confidence":"high"`, 1),
		strings.Replace(confirmed, `"reason_code":"confirmed_honeypot_evidence"`, `"reason_code":"normal_behavior_explained"`, 1),
	} {
		if _, err := parseTargetHoneypotLLMOutput(raw, summary); err == nil {
			t.Fatalf("unbounded output accepted: %s", raw)
		}
	}
}

func TestRequestTargetHoneypotLLMOutputRetriesInvalidFormatOnce(t *testing.T) {
	summary := targetHoneypotLLMSummary{
		TransportProtocol: "https", Port: 443, SignalIDs: []string{"target_honeypot:interaction_trap"},
		Confidence: "high", SignalHitCount: 1, RuleVersion: targetHoneypotLLMRuleVersion,
		HTTPExchangeAvailable: true, TargetURL: "https://target.example.test/", RequestMethod: "GET",
	}
	valid := `{"assessment":"confirmed_honeypot","confidence":"high","supporting_signal_ids":["target_honeypot:interaction_trap"],"counter_signal_ids":[],"recommended_verification":"none","reason_code":"confirmed_honeypot_evidence"}`
	provider := &honeypotResponseSequenceProvider{responses: []string{"<svg></svg>", valid}}
	output, _, err := requestTargetHoneypotLLMOutput(context.Background(), provider, []byte(`{"fixture":true}`), summary, 512)
	if err != nil || output.Assessment != "confirmed_honeypot" || len(provider.requests) != 2 {
		t.Fatalf("retried output=%+v calls=%d err=%v", output, len(provider.requests), err)
	}
	if len(provider.requests[0].System) != 1 || len(provider.requests[1].System) != 2 ||
		provider.requests[1].System[1] != targetHoneypotLLMFormatRetrySystem ||
		provider.requests[1].Messages[0].Text() != provider.requests[0].Messages[0].Text() {
		t.Fatalf("format retry changed evidence or omitted correction instruction: requests=%+v", provider.requests)
	}

	provider = &honeypotResponseSequenceProvider{responses: []string{"<svg></svg>", "<svg></svg>", valid}}
	if _, _, err := requestTargetHoneypotLLMOutput(context.Background(), provider, []byte(`{"fixture":true}`), summary, 512); err == nil || len(provider.requests) != 2 {
		t.Fatalf("repeated malformed output must fail after one retry: calls=%d err=%v", len(provider.requests), err)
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
