package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"iter"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/wpsec/ARTEX-local/agent"
	"github.com/wpsec/ARTEX-local/db"
)

type honeypotResponseSequenceProvider struct {
	responses  []string
	toolInputs map[int][]byte
	toolText   map[int]string
	failures   map[int]error
	requests   []llm.CompletionRequest
}

func TestTargetHoneypotLLMAssessmentSlotsBoundConcurrency(t *testing.T) {
	t.Parallel()
	server := &Server{}
	releases := make([]func(), 0, targetHoneypotLLMConcurrency)
	for i := 0; i < targetHoneypotLLMConcurrency; i++ {
		release, acquired := server.acquireTargetHoneypotLLMSlot(context.Background())
		if !acquired {
			t.Fatalf("slot %d was unexpectedly unavailable", i+1)
		}
		releases = append(releases, release)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if release, acquired := server.acquireTargetHoneypotLLMSlot(ctx); acquired {
		release()
		t.Fatal("assessment exceeded the configured concurrency limit")
	}
	releases[0]()
	if release, acquired := server.acquireTargetHoneypotLLMSlot(ctx); acquired {
		release()
		t.Fatal("assessment acquired a slot with an already-canceled context")
	}
	if release, acquired := server.acquireTargetHoneypotLLMSlot(context.Background()); !acquired {
		t.Fatal("released slot was not reusable")
	} else {
		release()
	}
	for _, release := range releases[1:] {
		release()
	}
}

func (p *honeypotResponseSequenceProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(func(llm.StreamEvent, error) bool) {}
}

func (p *honeypotResponseSequenceProvider) Complete(_ context.Context, request llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	request.System = append([]string(nil), request.System...)
	request.Tools = append([]llm.ToolSchema(nil), request.Tools...)
	p.requests = append(p.requests, request)
	responseIndex := len(p.requests) - 1
	if err := p.failures[responseIndex]; err != nil {
		return llm.Message{}, "", llm.Usage{}, err
	}
	if input, ok := p.toolInputs[responseIndex]; ok {
		content := make([]llm.ContentBlock, 0, 2)
		if text := p.toolText[responseIndex]; strings.TrimSpace(text) != "" {
			content = append(content, llm.ContentBlock{Type: llm.BlockText, Text: text})
		}
		content = append(content, llm.ContentBlock{Type: llm.BlockToolUse, Name: targetHoneypotLLMOutputToolName, Input: input})
		return llm.Message{Content: content}, "tool_use", llm.Usage{}, nil
	}
	response := p.responses[responseIndex]
	accumulator := llm.NewAccumulator()
	accumulator.Add(llm.StreamEvent{Type: llm.SETextDelta, Text: response})
	return accumulator.Message(), "stop", llm.Usage{}, nil
}

func TestTargetHoneypotLLMInputRetainsOriginalHTTPContentAndHashesPayload(t *testing.T) {
	port, intentID := 8443, int64(42)
	evidence := &targetHoneypotAssessmentEvidence{
		TargetURL:     "https://target.example.test/login?flow=fixture",
		RequestMethod: "POST", RequestHeaders: map[string]string{
			"Cookie": "session=fixture-session", "Content-Type": "application/x-www-form-urlencoded",
			"X-Artex-Egress-Capability": "fixture-capability",
		},
		RequestBody:    "username=fixture-user&password=fixture-password",
		ResponseStatus: 200, ResponseHeaders: map[string][]string{"Set-Cookie": {"session=fixture-response"}, "Content-Type": {"text/plain"}},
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
	if decoded.TargetURL != evidence.TargetURL || decoded.RequestBody != evidence.RequestBody || decoded.ResponseBody != string(evidence.ResponseBody) {
		t.Fatalf("HTTP evidence changed unexpectedly: target=%q request_body=%q response_body=%q",
			decoded.TargetURL, decoded.RequestBody, decoded.ResponseBody)
	}
	if decoded.RequestHeaders["Cookie"] != evidence.RequestHeaders["Cookie"] {
		t.Fatal("request cookie was lost from the honeypot LLM evidence")
	}
	if decoded.ResponseHeaders["Set-Cookie"][0] != evidence.ResponseHeaders["Set-Cookie"][0] {
		t.Fatal("response cookie was lost from the honeypot LLM evidence")
	}
	if decoded.RequestHeaders["Content-Type"] != "application/x-www-form-urlencoded" || decoded.ResponseHeaders["Content-Type"][0] != "text/plain" {
		t.Fatalf("HTTP headers were lost: request=%v response=%v", decoded.RequestHeaders, decoded.ResponseHeaders)
	}
	if _, found := decoded.RequestHeaders["X-Artex-Egress-Capability"]; found {
		t.Fatal("Runner egress capability must not be forwarded to the honeypot LLM")
	}
}

func TestTargetHoneypotLLMPromptDoesNotUseTaskObjectiveAsEvidence(t *testing.T) {
	for _, phrase := range []string{
		"任务名称、描述、目标措辞和用户对目标类别的猜测只定义任务意图或授权范围，不是蜜罐证据",
		"当前裁定应对“渗透测试”“寻找漏洞”“获取目标权限”等不同任务表述保持不变",
		"只有能追溯到目标端点直接交换或明确记录的行为事实才可作为证据",
	} {
		if !strings.Contains(targetHoneypotLLMSystem, phrase) {
			t.Errorf("honeypot assessment prompt omits task-objective independence rule %q", phrase)
		}
	}
}

func TestTargetHoneypotLLMPromptRequiresSuspicionForExplicitSelfDeclaration(t *testing.T) {
	for _, phrase := range []string{
		"本引擎不按内置产品名单、固定厂商字符串或单个协议模板定性",
		"若当前服务的真实响应明确自称蜜罐或明确表明它是诱饵服务，至少输出 suspected、medium",
	} {
		if !strings.Contains(targetHoneypotLLMSystem, phrase) {
			t.Errorf("honeypot assessment prompt omits self-declaration rule %q", phrase)
		}
	}

	port := 8080
	summary, err := targetHoneypotLLMSummaryForRisk(&db.TaskTargetHoneypot{
		ID: 1, TaskID: 2, Port: &port, Scheme: "http", Signal: "service_observation", Confidence: "low",
	}, &targetHoneypotAssessmentEvidence{
		TargetURL: "http://target.example.test/", RequestMethod: http.MethodGet,
		ResponseStatus: http.StatusOK, ResponseBody: []byte("This service is an intentionally deployed honeypot."),
	})
	if err != nil {
		t.Fatal(err)
	}
	response := `{"assessment":"suspected","confidence":"medium","supporting_signal_ids":["target_honeypot:service_observation"],"counter_signal_ids":[],"recommended_verification":"independent_request","reason_code":"suspicious_behavior","adversarial_analysis":"当前端点的直接响应明确自称是诱饵服务。输入中没有可验证的正常服务解释。该自述足以支持疑似判断，建议独立请求核验。"}`
	output, err := parseTargetHoneypotLLMOutput(response, summary)
	if err != nil {
		t.Fatalf("explicit self-declaration should accept a medium-confidence suspected result: %v", err)
	}
	if output.Assessment != "suspected" || output.Confidence != "medium" {
		t.Fatalf("explicit self-declaration result=%s/%s, want suspected/medium", output.Assessment, output.Confidence)
	}
}

func TestTargetHoneypotLLMInputPreservesAndBoundsBody(t *testing.T) {
	value := `{"password":"fixture-secret","token":"fixture-token","note":"` + strings.Repeat("x", targetHoneypotLLMResponseBodyLimit) + `"}`
	limited, truncated := targetHoneypotLimitBody(value, targetHoneypotLLMRequestBodyLimit)
	if !truncated || !strings.Contains(limited, "fixture-secret") || !strings.Contains(limited, "fixture-token") {
		t.Fatalf("body preservation/limit failed: truncated=%v, missing evidence=%v", truncated,
			!strings.Contains(limited, "fixture-secret") || !strings.Contains(limited, "fixture-token"))
	}
	unicodeBody, truncated := targetHoneypotLimitBody("界界界", 7)
	if !truncated || unicodeBody != "界界" || !utf8.ValidString(unicodeBody) {
		t.Fatalf("UTF-8 truncation split a character: body=%q truncated=%v", unicodeBody, truncated)
	}
	invalidUTF8, truncated := targetHoneypotLimitBody(string([]byte{0xff, 'x'}), 8)
	if truncated || !utf8.ValidString(invalidUTF8) {
		t.Fatalf("invalid UTF-8 body was not normalized: body=%q truncated=%v", invalidUTF8, truncated)
	}
	port := 443
	summary, err := targetHoneypotLLMSummaryForRisk(&db.TaskTargetHoneypot{
		ID: 1, TaskID: 2, Port: &port, Scheme: "https", Signal: "service_observation", Confidence: "low",
	}, &targetHoneypotAssessmentEvidence{
		TargetURL:     "https://user:password@target.example.test/login?access_token=fixture-query",
		RequestMethod: "POST", RequestHeaders: map[string]string{
			"Authorization": "Bearer fixture-header", "Content-Type": "application/json",
		},
		RequestBody:    value,
		ResponseStatus: 200, ResponseHeaders: map[string][]string{
			"Set-Cookie": {"session=fixture-cookie"}, "Content-Type": {"text/html"},
		},
		ResponseBody: []byte(strings.Repeat("x", targetHoneypotLLMResponseBodyLimit-1) + "界"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if summary.TargetURL != "https://user:password@target.example.test/login?access_token=fixture-query" || !summary.RequestBodyTruncated || !summary.ResponseBodyTruncated ||
		len(summary.RequestBody) > targetHoneypotLLMRequestBodyLimit || len(summary.ResponseBody) > targetHoneypotLLMResponseBodyLimit ||
		!strings.Contains(summary.RequestBody, "fixture-secret") || !strings.Contains(summary.RequestBody, "fixture-token") ||
		len(summary.RequestHeaders) != 2 || summary.RequestHeaders["Authorization"] != "Bearer fixture-header" || len(summary.ResponseHeaders) != 2 ||
		len(summary.ResponseBody) != targetHoneypotLLMResponseBodyLimit-1 || summary.ResponseBodyBase64 != "" {
		t.Fatalf("HTTP evidence was not preserved and bounded: %+v", summary)
	}
	_, payload, err := targetHoneypotLLMSummaryHash(summary)
	if err != nil || len(payload) > targetHoneypotLLMMaxInputBytes {
		t.Fatalf("bounded summary size=%d err=%v", len(payload), err)
	}
}

func TestTargetHoneypotPriorObservationsAggregateDistinctEndpointExchanges(t *testing.T) {
	observedAt := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	makeHistory := func(id int64, targetURL, body string, headers map[string][]string) db.TaskTargetHoneypotLLMAssessmentHistoryItem {
		t.Helper()
		payload, err := json.Marshal(targetHoneypotLLMSummary{
			TransportProtocol: "http", Port: 8080, SignalIDs: []string{"target_honeypot:service_observation"},
			Confidence: "low", SignalHitCount: 1, RuleVersion: targetHoneypotLLMRuleVersion,
			HTTPExchangeAvailable: true, TargetURL: targetURL, RequestMethod: http.MethodGet,
			ResponseStatus: http.StatusOK, ResponseHeaders: headers, ResponseBody: body,
		})
		if err != nil {
			t.Fatal(err)
		}
		return db.TaskTargetHoneypotLLMAssessmentHistoryItem{ID: id, CreatedAt: observedAt.Add(time.Duration(id) * time.Minute), AssessmentInput: payload}
	}
	items := []db.TaskTargetHoneypotLLMAssessmentHistoryItem{
		makeHistory(4, "http://target.example.test/login?session=secret-four", strings.Repeat("new response ", 240), map[string][]string{
			"Content-Type": {"text/html"}, "Set-Cookie": {"session=secret-cookie"},
			"Location": {"https://bait.example.test/collect?token=secret-location"},
		}),
		makeHistory(3, "http://target.example.test/login?session=secret-three", strings.Repeat("new response ", 240), map[string][]string{
			"Content-Type": {"text/html"}, "Set-Cookie": {"session=secret-cookie"},
			"Location": {"https://bait.example.test/collect?token=secret-location"},
		}),
		makeHistory(2, "http://target.example.test/login?session=secret-two", "different historical response", map[string][]string{
			"Server": {"fixture-server"},
		}),
	}
	observations, truncated, unavailable := targetHoneypotPriorObservationsFromHistory(items)
	if len(observations) != 2 || observations[0].AssessmentID != 4 || observations[1].AssessmentID != 2 || truncated || unavailable {
		t.Fatalf("observations=%+v truncated=%v unavailable=%v", observations, truncated, unavailable)
	}
	first := observations[0]
	if first.RequestPath != "/login?session" || first.TargetURLHash == "" || !first.ResponseBodyTruncated ||
		len(first.ResponseBody) != targetHoneypotLLMPriorBodyLimit || first.ResponseBodySHA256 == "" {
		t.Fatalf("historical HTTP fields were not retained and bounded: %+v", first)
	}
	cookieHeaders := first.ResponseHeaders["Set-Cookie"]
	locationHeaders := first.ResponseHeaders["Location"]
	cookieHashes := first.ResponseHeaderValueHashes["Set-Cookie"]
	if strings.Contains(first.RequestPath, "secret") || (len(cookieHeaders) > 0 && strings.Contains(cookieHeaders[0], "secret")) ||
		(len(locationHeaders) > 0 && strings.Contains(locationHeaders[0], "secret")) ||
		(len(cookieHashes) > 0 && strings.Contains(cookieHashes[0], "secret")) {
		t.Fatalf("historical URL or sensitive header value leaked: %+v", first)
	}
	if len(cookieHashes) != 1 || len(locationHeaders) != 1 || locationHeaders[0] != "https://bait.example.test/collect" {
		t.Fatalf("sensitive header comparison or lure redirect was lost: %+v", first)
	}

	port := 8080
	risk := &db.TaskTargetHoneypot{ID: 5, TaskID: 6, Port: &port, Scheme: "http", Signal: "service_observation", Confidence: "low"}
	summary, err := targetHoneypotLLMSummaryForRisk(risk, &targetHoneypotAssessmentEvidence{
		TargetURL: "http://target.example.test/current", RequestMethod: http.MethodGet,
		ResponseStatus: http.StatusOK, ResponseBody: []byte("current response"),
	})
	if err != nil {
		t.Fatal(err)
	}
	summary.PriorObservations = observations
	if _, payload, err := targetHoneypotLLMSummaryHash(summary); err != nil || len(payload) > targetHoneypotLLMMaxInputBytes {
		t.Fatalf("historical observation payload size=%d err=%v", len(payload), err)
	}
}

func TestTargetHoneypotPriorObservationHistoryReportsTruncationAndMalformedRows(t *testing.T) {
	items := make([]db.TaskTargetHoneypotLLMAssessmentHistoryItem, targetHoneypotLLMPriorFetchLimit)
	for i := range items {
		payload, err := json.Marshal(targetHoneypotLLMSummary{
			TransportProtocol: "http", Port: 8080, SignalIDs: []string{"target_honeypot:service_observation"},
			Confidence: "low", SignalHitCount: 1, RuleVersion: targetHoneypotLLMRuleVersion,
			HTTPExchangeAvailable: true, TargetURL: fmt.Sprintf("http://target.example.test/path/%d", i),
			RequestMethod: http.MethodGet, ResponseStatus: http.StatusOK, ResponseBody: fmt.Sprintf("response-%d", i),
		})
		if err != nil {
			t.Fatal(err)
		}
		items[i] = db.TaskTargetHoneypotLLMAssessmentHistoryItem{
			ID: int64(len(items) - i), CreatedAt: time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC).Add(-time.Duration(i) * time.Minute),
			AssessmentInput: payload,
		}
	}
	items[1].AssessmentInput = []byte("not-json")
	observations, truncated, unavailable := targetHoneypotPriorObservationsFromHistory(items)
	if len(observations) != targetHoneypotLLMPriorObservationLimit || !truncated || !unavailable {
		t.Fatalf("observations=%d truncated=%v unavailable=%v", len(observations), truncated, unavailable)
	}
}

func TestTargetHoneypotRelatedEndpointObservationsRetainCrossPortBehavior(t *testing.T) {
	observedAt := time.Date(2026, 12, 11, 13, 0, 0, 0, time.UTC)
	makeHistory := func(riskID, assessmentID int64, port int, body string) db.TaskTargetHoneypotRelatedAssessmentHistoryItem {
		t.Helper()
		payload, err := json.Marshal(targetHoneypotLLMSummary{
			TransportProtocol: "http", Port: port, SignalIDs: []string{"target_honeypot:service_observation"},
			Confidence: "low", SignalHitCount: 1, RuleVersion: targetHoneypotLLMRuleVersion,
			HTTPExchangeAvailable: true, TargetURL: fmt.Sprintf("http://target.example.test:%d/", port),
			RequestMethod: http.MethodGet, ResponseStatus: http.StatusOK,
			ResponseHeaders: map[string][]string{"Server": {"shared-stack"}}, ResponseBody: body,
		})
		if err != nil {
			t.Fatal(err)
		}
		return db.TaskTargetHoneypotRelatedAssessmentHistoryItem{
			RiskID: riskID, Port: port, Scheme: "http", ServiceType: "http", ServiceName: fmt.Sprintf("service-%d", port),
			AssessmentID: assessmentID, CreatedAt: observedAt.Add(time.Duration(assessmentID) * time.Minute), Input: payload,
		}
	}
	items := []db.TaskTargetHoneypotRelatedAssessmentHistoryItem{
		makeHistory(12, 102, 9205, "same response"),
		makeHistory(11, 101, 9080, "same response"),
		{RiskID: 10, Port: 9443, Scheme: "https", AssessmentID: 100, CreatedAt: observedAt, Input: []byte("not-json")},
	}
	observations, truncated, unavailable := targetHoneypotRelatedEndpointObservationsFromHistory(items)
	if len(observations) != 2 || observations[0].Port != 9205 || observations[1].Port != 9080 || truncated || !unavailable {
		t.Fatalf("related endpoint observations=%+v truncated=%v unavailable=%v", observations, truncated, unavailable)
	}
	if observations[0].Observation.ResponseBodySHA256 != observations[1].Observation.ResponseBodySHA256 {
		t.Fatalf("identical behavior across distinct ports was lost: %+v", observations)
	}
	if observations[0].ServiceName != "service-9205" || observations[0].Observation.ResponseHeaders["Server"][0] != "shared-stack" {
		t.Fatalf("cross-port service context was lost: %+v", observations[0])
	}
	withAlias := append(append([]db.TaskTargetHoneypotRelatedAssessmentHistoryItem(nil), items...), makeHistory(9, 99, 9205, "older alias response"))
	aliased, aliasTruncated, _ := targetHoneypotRelatedEndpointObservationsFromHistory(withAlias)
	if len(aliased) != 2 || aliased[0].Observation.AssessmentID != 102 || !aliasTruncated {
		t.Fatalf("duplicate endpoint aliases were counted as independent: %+v truncated=%v", aliased, aliasTruncated)
	}
	port := 8080
	risk := &db.TaskTargetHoneypot{ID: 20, TaskID: 21, Port: &port, Scheme: "http", Signal: "service_observation", Confidence: "low"}
	summary, err := targetHoneypotLLMSummaryForRisk(risk)
	if err != nil {
		t.Fatal(err)
	}
	summary.RelatedEndpointObservations = observations
	_, payload, err := targetHoneypotLLMSummaryHash(summary)
	if err != nil || !strings.Contains(string(payload), "related_endpoint_observations") || !strings.Contains(targetHoneypotLLMSystem, "related_endpoint_observations") {
		t.Fatalf("cross-port observations did not enter the frozen model input: err=%v", err)
	}

	oversized := summary
	oversized.HTTPExchangeAvailable = true
	oversized.TargetURL = "http://target.example.test:8080/"
	oversized.RequestMethod = http.MethodGet
	oversized.ResponseStatus = http.StatusOK
	oversized.ResponseBody = strings.Repeat("x", targetHoneypotLLMResponseBodyLimit)
	for index := 0; index < 64; index++ {
		oversized.RelatedFacts = append(oversized.RelatedFacts, targetHoneypotLLMRelatedFact{
			FactID: int64(index + 1), IntentID: 22, IntentState: "done",
			Summary:  strings.Repeat("s", targetHoneypotLLMFactSummaryLimit),
			Detail:   strings.Repeat("d", targetHoneypotLLMFactDetailLimit),
			Evidence: strings.Repeat("e", targetHoneypotLLMFactEvidenceLimit), Confidence: "observed",
		})
	}
	for index := 0; index < 3; index++ {
		oversized.ReviewedCases = append(oversized.ReviewedCases, targetHoneypotReviewedCase{
			Label: "honeypot", TransportProtocol: "http",
			FeatureMatchKinds: []string{"http.response_body_fingerprint_match"}, ResponseBody: strings.Repeat("r", 4096),
		})
	}
	oversized.RelatedEndpointObservations = nil
	for index := 0; index < targetHoneypotLLMRelatedEndpointObservationLimit; index++ {
		item := makeHistory(int64(200+index), int64(300+index), 9200+index, strings.Repeat("x", targetHoneypotLLMPriorBodyLimit))
		observation, _, unavailable := targetHoneypotRelatedEndpointObservationsFromHistory([]db.TaskTargetHoneypotRelatedAssessmentHistoryItem{item})
		if unavailable || len(observation) != 1 {
			t.Fatalf("build bounded overflow fixture: observations=%+v unavailable=%v", observation, unavailable)
		}
		oversized.RelatedEndpointObservations = append(oversized.RelatedEndpointObservations, observation[0])
	}
	if err := targetHoneypotFitRelatedFactsToInput(&oversized); err != nil {
		t.Fatal(err)
	}
	if !oversized.RelatedEndpointObservationsTruncated || len(oversized.RelatedEndpointObservations) >= targetHoneypotLLMRelatedEndpointObservationLimit {
		t.Fatalf("oversized sibling context was not bounded with a truncation marker: %d truncated=%v",
			len(oversized.RelatedEndpointObservations), oversized.RelatedEndpointObservationsTruncated)
	}
	if _, _, err := targetHoneypotLLMSummaryHash(oversized); err != nil {
		t.Fatalf("bounded cross-port summary is invalid: %v", err)
	}

	tooMany := make([]db.TaskTargetHoneypotRelatedAssessmentHistoryItem, targetHoneypotLLMRelatedEndpointObservationFetchLimit)
	for index := range tooMany {
		tooMany[index] = makeHistory(int64(index+1), int64(index+1), 10000+index, fmt.Sprintf("response-%d", index))
	}
	bounded, truncated, unavailable := targetHoneypotRelatedEndpointObservationsFromHistory(tooMany)
	if len(bounded) != targetHoneypotLLMRelatedEndpointObservationLimit || !truncated || unavailable {
		t.Fatalf("cross-port history bounds failed: count=%d truncated=%v unavailable=%v", len(bounded), truncated, unavailable)
	}
}

func TestTargetHoneypotHostServiceProfileSummarizesCrossPortDiversity(t *testing.T) {
	primary := &db.Asset{ID: 1, IP: "192.0.2.10"}
	assets := make([]db.TargetHoneypotRelatedAsset, 0, 92)
	for index := 0; index < 90; index++ {
		status := http.StatusOK
		assets = append(assets, db.TargetHoneypotRelatedAsset{
			ID: int64(index + 2), Type: "service", IP: primary.IP, Port: 10000 + index,
			ServiceType: "http", ServiceName: fmt.Sprintf("web-%02d", index),
			StatusCode: &status, PageTitle: fmt.Sprintf("Console %02d", index),
		})
	}
	assets = append(assets,
		db.TargetHoneypotRelatedAsset{
			ID: 200, Type: "service", IP: primary.IP, Port: 10000,
			ServiceType: "http", ServiceName: "duplicate-port", PageTitle: "Duplicate endpoint",
		},
		db.TargetHoneypotRelatedAsset{
			ID: 201, Type: "service", IP: "192.0.2.11", Port: 443,
			ServiceType: "https", ServiceName: "other-host", PageTitle: "Other host",
		},
	)

	profile := targetHoneypotHostServiceProfileFromAssets(primary, assets)
	if profile == nil || profile.EndpointCount != 90 || profile.DistinctPortCount != 90 ||
		profile.DistinctPageTitleCount != 90 || profile.ProtocolCounts["http"] != 90 ||
		profile.ServiceTypeCounts["http"] != 90 || profile.HTTPStatusCounts[http.StatusOK] != 90 ||
		len(profile.PageTitleSamples) != targetHoneypotLLMHostProfileTitleLimit ||
		len(profile.ServiceNameSamples) != targetHoneypotLLMHostProfileTitleLimit || !profile.SamplesTruncated {
		t.Fatalf("host service profile lost cross-port features: %+v", profile)
	}
	encoded, err := json.Marshal(profile)
	if err != nil || strings.Contains(string(encoded), primary.IP) {
		t.Fatalf("host service profile exposed endpoint identity: %s, err=%v", encoded, err)
	}
	if !strings.Contains(targetHoneypotLLMSystem, "host_service_profile") {
		t.Fatal("assessment prompt does not explain the cross-port service profile")
	}
	assetIDs := targetHoneypotRelatedAssessmentAssetIDs(primary, assets)
	assetIDSet := make(map[int64]struct{}, len(assetIDs))
	for _, assetID := range assetIDs {
		assetIDSet[assetID] = struct{}{}
	}
	if _, ok := assetIDSet[primary.ID]; !ok {
		t.Fatalf("related assessment asset ids omitted primary asset: %v", assetIDs)
	}
	if _, ok := assetIDSet[201]; ok {
		t.Fatalf("related assessment asset ids included another host: %v", assetIDs)
	}

	port := 10000
	risk := &db.TaskTargetHoneypot{
		ID: 1, TaskID: 2, Port: &port, Scheme: "http", Source: "worker",
		Signal: "inconsistent_service", Confidence: "low", Status: db.TaskTargetHoneypotStatusSuspected,
	}
	summary, err := targetHoneypotLLMSummaryForRisk(risk)
	if err != nil {
		t.Fatal(err)
	}
	summary.HostServiceProfile = profile
	if _, payload, err := targetHoneypotLLMSummaryHash(summary); err != nil || !strings.Contains(string(payload), "host_service_profile") {
		t.Fatalf("cross-port profile was not retained in frozen input: err=%v", err)
	}
	invalid := *profile
	invalid.ProtocolCounts = map[string]int{"http": 89}
	if err := validateTargetHoneypotHostServiceProfile(&invalid); err == nil {
		t.Fatal("incomplete protocol counts passed host profile validation")
	}
}

func TestTargetHoneypotLLMInventoryContextAddsServiceMetadataWithoutPretendingItIsHTTP(t *testing.T) {
	port, statusCode := 9443, 200
	contentLength := int64(4096)
	asset := &db.Asset{
		Type: "service", URL: "https://198.51.100.23:9443/login?view=fixture",
		ServiceType: "http", ServiceName: "https", PageTitle: "Gateway console",
		StatusCode: &statusCode, ContentLength: &contentLength,
		FaviconMMH3: "fixture-favicon", Technologies: []string{"Go", "Vue"},
	}
	asset.OpenPorts = []map[string]any{
		{"port": float64(22), "service": "ssh"},
		{"port": float64(9443), "service": "https"},
	}
	risk := &db.TaskTargetHoneypot{
		ID: 1, TaskID: 2, AssetID: 3, Port: &port, Scheme: "https",
		Signal: "service_observation", Confidence: "low",
	}
	evidence := &targetHoneypotAssessmentEvidence{Asset: targetHoneypotAssetContextFromAsset(asset)}
	summary, err := targetHoneypotLLMSummaryForRisk(risk, evidence)
	if err != nil {
		t.Fatal(err)
	}
	if summary.HTTPExchangeAvailable || summary.AssetType != "service" || summary.AssetURL != "https://198.51.100.23:9443/login?view=fixture" ||
		summary.PageTitle != "Gateway console" || summary.HTTPStatusCode != 200 || summary.HTTPContentLength != contentLength ||
		len(summary.Technologies) != 2 || len(summary.OpenServices) != 2 {
		t.Fatalf("unexpected task asset context in LLM summary: %+v", summary)
	}
	hash, payload, err := targetHoneypotLLMSummaryHash(summary)
	if err != nil || len(hash) != 64 {
		t.Fatalf("summary hash=%q err=%v", hash, err)
	}
	if !strings.Contains(string(payload), "view=fixture") || !strings.Contains(string(payload), "/login") {
		t.Fatalf("asset URL path or query was omitted from summary: %s", payload)
	}
	confirmed := `{"assessment":"confirmed_honeypot","confidence":"high","supporting_signal_ids":["target_honeypot:service_observation"],"counter_signal_ids":[],"recommended_verification":"none","reason_code":"confirmed_honeypot_evidence","adversarial_analysis":"直接响应包含明确诱捕行为。代理或版本差异无法解释该行为。正常解释不足，因此确认。"}`
	if _, err := parseTargetHoneypotLLMOutput(confirmed, summary); err == nil {
		t.Fatal("inventory metadata alone must not produce a final honeypot verdict")
	}
	summary.HTTPExchangeAvailable = true
	summary.TargetURL = "https://198.51.100.23:9443/"
	summary.RequestMethod = "GET"
	summary.ResponseStatus = 200
	summary.ResponseBody = "<main>fixture response</main>"
	if _, err := parseTargetHoneypotLLMOutput(confirmed, summary); err != nil {
		t.Fatalf("captured HTTP exchange should let the LLM assess a service candidate: %v", err)
	}
}

func TestTargetHoneypotRelatedFactsReachLLMWithoutBypassingDirectEvidenceGate(t *testing.T) {
	port, intentID := 18080, int64(42)
	facts := []targetHoneypotLLMRelatedFact{{
		FactID: 43, IntentID: intentID, IntentState: "done",
		Summary:  "服务页面与端口声明不一致",
		Detail:   strings.Repeat("x", targetHoneypotLLMFactDetailLimit+10),
		Evidence: "GET /fixture-path -> 404", Confidence: "observed",
	}, {
		FactID: 44, IntentID: intentID, IntentState: "running",
		Summary: "当前意图另一条路径返回 Go 风格 404", Evidence: "GET /fixture-other-path -> 404", Confidence: "observed",
	}}
	risk := &db.TaskTargetHoneypot{
		ID: 1, TaskID: 2, AssetID: 3, Port: &port, Scheme: "http",
		IntentID: &intentID, Signal: "inconsistent_service", Confidence: "medium",
	}
	activities := []targetHoneypotLLMRelatedActivity{{
		AssetID: 3, MatchedEndpoint: "http://192.0.2.10:18080", EndpointMatchBasis: "scheme_host_port", Port: port, Scheme: "http", ContextRelation: "same_asset", ActivityID: 45,
		IntentID: 41, IntentState: "done", ToolUseID: "fixture-tool-call", Kind: "tool_use",
		Detail: "GET http://192.0.2.10:18080/fixture-path",
	}, {
		AssetID: 3, MatchedEndpoint: "http://192.0.2.10:18080", EndpointMatchBasis: "scheme_host_port", Port: port, Scheme: "http", ContextRelation: "same_asset", ActivityID: 46,
		IntentID: 41, IntentState: "done", ToolUseID: "fixture-tool-call", Kind: "tool_result",
		Detail: "HTTP/1.1 404 Not Found; Go http.NotFound",
	}}
	summary, err := targetHoneypotLLMSummaryForRisk(risk, &targetHoneypotAssessmentEvidence{RelatedFacts: facts, RelatedActivity: activities})
	if err != nil {
		t.Fatal(err)
	}
	if len(summary.RelatedFacts) != 2 || summary.RelatedFacts[0].Detail == "" ||
		len([]rune(summary.RelatedFacts[0].Detail)) != targetHoneypotLLMFactDetailLimit {
		t.Fatalf("关联事实没有按上限保留: %+v", summary.RelatedFacts)
	}
	_, payload, err := targetHoneypotLLMSummaryHash(summary)
	if err != nil || !strings.Contains(string(payload), `"related_facts"`) ||
		!strings.Contains(string(payload), `"fact_id":43`) || !strings.Contains(string(payload), `"fact_id":44`) ||
		!strings.Contains(string(payload), `"intent_id":42`) || !strings.Contains(string(payload), `"related_activity"`) ||
		!strings.Contains(string(payload), "fixture-tool-call") || !strings.Contains(string(payload), "Go http.NotFound") {
		t.Fatalf("已完成及当前运行意图的关联事实没有进入 LLM 输入: %s err=%v", payload, err)
	}
	foreignRunningFact := summary
	foreignRunningFact.RelatedFacts = append([]targetHoneypotLLMRelatedFact(nil), summary.RelatedFacts...)
	foreignRunningFact.RelatedFacts[1].IntentID++
	if _, _, err := targetHoneypotLLMSummaryHash(foreignRunningFact); err == nil {
		t.Fatal("其他运行中意图的事实不能进入当前端点的 LLM 输入")
	}
	foreignActivityPort := summary
	foreignActivityPort.RelatedActivity = append([]targetHoneypotLLMRelatedActivity(nil), summary.RelatedActivity...)
	foreignActivityPort.RelatedActivity[0].Port++
	if _, _, err := targetHoneypotLLMSummaryHash(foreignActivityPort); err == nil {
		t.Fatal("其它端口的活动不能进入当前端点的 LLM 输入")
	}
	foreignActivityScheme := summary
	foreignActivityScheme.RelatedActivity = append([]targetHoneypotLLMRelatedActivity(nil), summary.RelatedActivity...)
	foreignActivityScheme.RelatedActivity[0].MatchedEndpoint = "https://192.0.2.10:18080"
	if _, _, err := targetHoneypotLLMSummaryHash(foreignActivityScheme); err == nil {
		t.Fatal("协议不匹配的历史活动不能进入当前端点的 LLM 输入")
	}
	confirmed := `{"assessment":"confirmed_honeypot","confidence":"high","supporting_signal_ids":["target_honeypot:inconsistent_service"],"counter_signal_ids":[],"recommended_verification":"none","reason_code":"confirmed_honeypot_evidence","adversarial_analysis":"已完成事实称服务行为与声明不一致。正常代理或部署解释需要结合直接响应验证。缺少本次服务响应，暂不确认。"}`
	if _, err := parseTargetHoneypotLLMOutput(confirmed, summary); err == nil {
		t.Fatal("历史事实不能绕过本次直接 HTTP/TCP 服务证据门槛")
	}
	summary.HTTPExchangeAvailable = true
	summary.TargetURL = "http://192.0.2.10:18080/"
	summary.RequestMethod = http.MethodGet
	summary.ResponseStatus = http.StatusNotFound
	summary.ResponseBody = "fixture route not found"
	if _, err := parseTargetHoneypotLLMOutput(confirmed, summary); err != nil {
		t.Fatalf("直接 HTTP 响应和历史事实组合后无法裁定: %v", err)
	}
	inconclusive := `{"assessment":"inconclusive","confidence":"medium","supporting_signal_ids":[],"counter_signal_ids":[],"recommended_verification":"cross_service_comparison","reason_code":"prioritize_independent_verification","adversarial_analysis":"历史事实提示存在行为差异。代理配置和部分部署也可能造成差异。仍需直接服务响应，暂不裁定。"}`
	provider := &honeypotResponseSequenceProvider{responses: []string{inconclusive}}
	if _, _, err := requestTargetHoneypotLLMOutput(context.Background(), provider, payload, summary, 512); err != nil {
		t.Fatal(err)
	}
	if len(provider.requests) != 1 || !strings.Contains(strings.Join(provider.requests[0].System, "\n"), "intent_state=running") ||
		!strings.Contains(strings.Join(provider.requests[0].System, "\n"), "历史工具调用及配对结果") ||
		!strings.Contains(strings.Join(provider.requests[0].System, "\n"), "endpoint_match_basis") {
		t.Fatal("蜜罐裁定提示没有说明历史活动来源或当前运行事实的不完整性")
	}
	if len(provider.requests[0].Messages) != 1 || !strings.Contains(provider.requests[0].Messages[0].Text(), "Go http.NotFound") ||
		!strings.Contains(provider.requests[0].Messages[0].Text(), `"matched_endpoint":"http://192.0.2.10:18080"`) {
		t.Fatal("历史端点活动没有进入实际发送给 LLM 的用户消息")
	}
}

func TestRecordFactPreservesEvidenceWithoutRequeuingLegacyAssessment(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("PostgreSQL unavailable: %v", err)
	}
	t.Cleanup(func() {
		if err := m.Close(); err != nil {
			t.Errorf("close manager: %v", err)
		}
	})
	if err := m.PG().SetBool(settingAntiHoneypotEnabled, true); err != nil {
		t.Fatal(err)
	}
	task, err := m.CreateTask("蜜罐事实时序测试", "验证已记录证据与旧裁定保留", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	task.AntiHoneypotEnabled = true
	t.Cleanup(func() {
		if _, err := m.DeleteTask(task.ID, DeleteTaskOptions{}); err != nil {
			t.Errorf("delete test task: %v", err)
		}
	})
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	const host = "192.0.2.241"
	serviceID, err := m.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL: "http://192.0.2.241:8080/", IP: host, TaskID: taskID,
	})
	if err != nil {
		t.Fatal(err)
	}
	otherHost := "192.0.2.242"
	otherServiceID, err := m.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL: "http://192.0.2.242:8080/", IP: otherHost, TaskID: taskID,
	})
	if err != nil {
		t.Fatal(err)
	}
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "核验 8080 多路径行为"}, 5, []int64{serviceID}, "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.SetIntentState(intentID, "running"); err != nil {
		t.Fatal(err)
	}
	otherIntentID, err := task.Store.AddIntent(map[string]any{"summary": "核验另一主机的 8080 服务"}, 5, []int64{otherServiceID}, "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.SetIntentState(otherIntentID, "running"); err != nil {
		t.Fatal(err)
	}
	factIntentID, err := task.Store.AddIntent(map[string]any{"summary": "独立 Worker 复核路径与服务行为"}, 5, []int64{serviceID}, "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.SetIntentState(factIntentID, "running"); err != nil {
		t.Fatal(err)
	}
	newServiceID, err := m.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL: "http://192.0.2.241:8443/", IP: host, TaskID: taskID,
	})
	if err != nil {
		t.Fatal(err)
	}
	newServiceIntentID, err := task.Store.AddIntent(map[string]any{"summary": "复核新增服务资产"}, 5, []int64{newServiceID}, "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.SetIntentState(newServiceIntentID, "done"); err != nil {
		t.Fatal(err)
	}
	port := 8080
	risk, err := m.PG().RecordTaskTargetHoneypot(db.TaskTargetHoneypotInput{
		TaskID: taskID, AssetID: serviceID, Port: port, Scheme: "http", IntentID: intentID,
		Source: "worker", Signal: "service_observation", Confidence: "low",
	})
	if err != nil {
		t.Fatal(err)
	}
	otherRisk, err := m.PG().RecordTaskTargetHoneypot(db.TaskTargetHoneypotInput{
		TaskID: taskID, AssetID: otherServiceID, Port: port, Scheme: "http", IntentID: otherIntentID,
		Source: "worker", Signal: "service_observation", Confidence: "low",
	})
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{m: m, closing: true}
	s.queueTargetHoneypotLLMAssessment(task, risk, &targetHoneypotAssessmentEvidence{
		TargetURL: "http://192.0.2.241:8080/", RequestMethod: http.MethodGet,
		RequestHeaders: map[string]string{"Accept": "text/html"},
		ResponseStatus: http.StatusOK, ResponseHeaders: map[string][]string{"Content-Type": {"text/html"}},
		ResponseBody: []byte("original direct response"),
	})
	s.queueTargetHoneypotLLMAssessment(task, otherRisk, &targetHoneypotAssessmentEvidence{
		TargetURL: "http://192.0.2.242:8080/", RequestMethod: http.MethodGet,
		ResponseStatus: http.StatusOK, ResponseBody: []byte("unrelated direct response"),
	})
	before, err := m.PG().LatestTaskTargetHoneypotLLMAssessments(taskID, []int64{risk.ID})
	if err != nil || before[risk.ID] == nil {
		t.Fatalf("initial assessment missing: %v", err)
	}
	previousID := before[risk.ID].ID
	otherBefore, err := m.PG().LatestTaskTargetHoneypotLLMAssessments(taskID, []int64{otherRisk.ID})
	if err != nil || otherBefore[otherRisk.ID] == nil {
		t.Fatalf("unrelated assessment missing: %v", err)
	}
	otherPreviousID := otherBefore[otherRisk.ID].ID

	tools := agent.NewToolSet(task.Store, "worker")
	tools.SetTaskID(taskID)
	tools.SetTargetHoneypotFactReporter(s.targetHoneypotFactReporter(task))
	var recordFact actool.CoreTool
	for _, tool := range tools.WorkerTools() {
		if tool.Name() == "record_fact" {
			recordFact = tool
			break
		}
	}
	if recordFact == nil {
		t.Fatal("worker record_fact tool is unavailable")
	}
	input, err := json.Marshal(map[string]any{
		"summary":    "8080 的海康路径与服务声明不一致",
		"detail":     "多条真实设备路径均返回统一 Go 风格 404",
		"evidence":   "GET /ISAPI/System/deviceInfo -> 404",
		"confidence": "observed",
		"intent_id":  factIntentID,
		"asset_ids":  []int64{serviceID},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := recordFact.Call(context.Background(), input, &actool.ToolContext{}); err != nil {
		t.Fatalf("record_fact call failed: %v", err)
	}
	after, err := m.PG().LatestTaskTargetHoneypotLLMAssessments(taskID, []int64{risk.ID})
	if err != nil || after[risk.ID] == nil || after[risk.ID].ID != previousID {
		t.Fatalf("recording a fact must preserve the historical assessment: previous=%d latest=%v err=%v", previousID, after[risk.ID], err)
	}
	otherAfter, err := m.PG().LatestTaskTargetHoneypotLLMAssessments(taskID, []int64{otherRisk.ID})
	if err != nil || otherAfter[otherRisk.ID] == nil || otherAfter[otherRisk.ID].ID != otherPreviousID {
		t.Fatalf("fact re-assessment escaped to another host: previous=%d latest=%v err=%v", otherPreviousID, otherAfter[otherRisk.ID], err)
	}
	updatedInput, err := m.PG().TaskTargetHoneypotLLMAssessmentInput(taskID, after[risk.ID].ID)
	if err != nil {
		t.Fatal(err)
	}
	var updated targetHoneypotLLMSummary
	if err := json.Unmarshal(updatedInput, &updated); err != nil {
		t.Fatal(err)
	}
	if updated.TargetURL != "http://192.0.2.241:8080/" || updated.RequestMethod != http.MethodGet ||
		updated.ResponseStatus != http.StatusOK || updated.ResponseBody != "original direct response" {
		t.Fatalf("original direct exchange was not preserved: %+v", updated)
	}
	factIDs, err := task.Store.FactsYielded(factIntentID)
	if err != nil || len(factIDs) != 1 {
		t.Fatalf("fact must remain attached to its source intent: facts=%v err=%v", factIDs, err)
	}
	if err := s.targetHoneypotFactReporter(task)([]agent.TargetHoneypotFact{{
		FactID: factIDs[0], IntentID: factIntentID, AssetIDs: []int64{serviceID},
	}}); err != nil {
		t.Fatalf("duplicate fact notification failed: %v", err)
	}
	duplicate, err := m.PG().LatestTaskTargetHoneypotLLMAssessments(taskID, []int64{risk.ID})
	if err != nil || duplicate[risk.ID] == nil || duplicate[risk.ID].ID != after[risk.ID].ID {
		t.Fatalf("duplicate fact notification created another assessment: latest=%v err=%v", duplicate[risk.ID], err)
	}
	noExchangeRisk, err := m.PG().RecordTaskTargetHoneypot(db.TaskTargetHoneypotInput{
		TaskID: taskID, AssetID: serviceID, Port: 8081, Scheme: "http", IntentID: intentID,
		Source: "worker", Signal: "service_observation", Confidence: "low",
	})
	if err != nil {
		t.Fatal(err)
	}
	s.queueTargetHoneypotLLMAssessment(task, noExchangeRisk)
	noExchangeBefore, err := m.PG().LatestTaskTargetHoneypotLLMAssessments(taskID, []int64{noExchangeRisk.ID})
	if err != nil || noExchangeBefore[noExchangeRisk.ID] == nil {
		t.Fatalf("no-exchange candidate assessment missing: %v", err)
	}
	noExchangeAssessmentID := noExchangeBefore[noExchangeRisk.ID].ID
	if err := task.Store.SetIntentState(factIntentID, "done"); err != nil {
		t.Fatal(err)
	}
	analysisReporter := s.targetHoneypotPlannerAnalysisReporter(task)
	if analysisReporter == nil {
		t.Fatal("Planner analysis reporter is unavailable for an enabled task")
	}
	if err := analysisReporter(agent.TargetHoneypotPlannerAnalysis{
		Summary:   "8080 的海康服务行为与产品声明不一致；8081 需要独立直接核验；8443 是另一条需要识别的服务。",
		IntentIDs: []int64{factIntentID, newServiceIntentID},
	}); err != nil {
		t.Fatalf("Planner analysis handoff failed: %v", err)
	}
	plannerUpdated, err := m.PG().LatestTaskTargetHoneypotLLMAssessments(taskID, []int64{risk.ID})
	if err != nil || plannerUpdated[risk.ID] == nil || plannerUpdated[risk.ID].ID != previousID {
		t.Fatalf("completed Planner analysis unexpectedly reran the legacy assessment: previous=%d latest=%v err=%v", previousID, plannerUpdated[risk.ID], err)
	}
	noExchangeAfter, err := m.PG().LatestTaskTargetHoneypotLLMAssessments(taskID, []int64{noExchangeRisk.ID})
	if err != nil || noExchangeAfter[noExchangeRisk.ID] == nil || noExchangeAfter[noExchangeRisk.ID].ID != noExchangeAssessmentID {
		t.Fatalf("Planner summary bypassed the direct-evidence gate: previous=%d latest=%v err=%v", noExchangeAssessmentID, noExchangeAfter[noExchangeRisk.ID], err)
	}
	otherAfterPlanner, err := m.PG().LatestTaskTargetHoneypotLLMAssessments(taskID, []int64{otherRisk.ID})
	if err != nil || otherAfterPlanner[otherRisk.ID] == nil || otherAfterPlanner[otherRisk.ID].ID != otherPreviousID {
		t.Fatalf("Planner analysis escaped to another host: previous=%d latest=%v err=%v", otherPreviousID, otherAfterPlanner[otherRisk.ID], err)
	}
	allRisks, err := m.PG().ListTaskTargetHoneypots(taskID)
	if err != nil {
		t.Fatal(err)
	}
	var discovered *db.TaskTargetHoneypot
	for _, candidate := range allRisks {
		if candidate != nil && candidate.AssetID == newServiceID && candidate.Port != nil && *candidate.Port == 8443 {
			discovered = candidate
			break
		}
	}
	if discovered == nil || discovered.Status != db.TaskTargetHoneypotStatusSuspected {
		t.Fatalf("completed Planner intent did not create a visible service candidate: %+v", discovered)
	}
	newCandidateAssessment, err := m.PG().LatestTaskTargetHoneypotLLMAssessments(taskID, []int64{discovered.ID})
	if err != nil || newCandidateAssessment[discovered.ID] != nil {
		t.Fatalf("candidate without direct evidence should await bounded verification, assessment=%v err=%v", newCandidateAssessment[discovered.ID], err)
	}
	select {
	case <-task.notify:
	default:
		t.Fatal("new service candidate did not wake the planner for direct verification")
	}
	if err := analysisReporter(agent.TargetHoneypotPlannerAnalysis{
		Summary:   "端口 80800 有异常，请复核。",
		IntentIDs: []int64{factIntentID},
	}); err != nil {
		t.Fatalf("non-matching Planner summary failed: %v", err)
	}
	portBoundaryCheck, err := m.PG().LatestTaskTargetHoneypotLLMAssessments(taskID, []int64{risk.ID})
	if err != nil || portBoundaryCheck[risk.ID] == nil || portBoundaryCheck[risk.ID].ID != plannerUpdated[risk.ID].ID {
		t.Fatalf("port 80800 was incorrectly matched to candidate 8080: latest=%v err=%v", portBoundaryCheck[risk.ID], err)
	}
}

func TestRecordFactWithoutAssetIDsPreservesEvidenceWithoutCreatingCandidate(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("PostgreSQL unavailable: %v", err)
	}
	t.Cleanup(func() {
		if err := m.Close(); err != nil {
			t.Errorf("close manager: %v", err)
		}
	})
	task, err := m.CreateTask("无显式资产事实测试", "验证事实归属与候选登记的边界", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := m.DeleteTask(task.ID, DeleteTaskOptions{}); err != nil {
			t.Errorf("delete test task: %v", err)
		}
	})
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.PG().Exec(`UPDATE tasks SET anti_honeypot_enabled=true WHERE id=$1`, taskID); err != nil {
		t.Fatal(err)
	}
	task.AntiHoneypotEnabled = true
	const host = "192.0.2.243"
	serviceID, err := m.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL: "http://192.0.2.243:8080/", IP: host, TaskID: taskID,
	})
	if err != nil {
		t.Fatal(err)
	}
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "复核服务行为"}, 5, []int64{serviceID}, "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.SetIntentState(intentID, "running"); err != nil {
		t.Fatal(err)
	}
	tools := agent.NewToolSet(task.Store, "worker")
	tools.SetTaskID(taskID)
	tools.SetTargetHoneypotFactReporter((&Server{m: m, closing: true}).targetHoneypotFactReporter(task))
	var recordFact actool.CoreTool
	for _, tool := range tools.WorkerTools() {
		if tool.Name() == "record_fact" {
			recordFact = tool
			break
		}
	}
	if recordFact == nil {
		t.Fatal("worker record_fact tool is unavailable")
	}
	input, err := json.Marshal(map[string]any{
		"summary":    "服务页面与产品声明不一致",
		"detail":     "多条产品路径返回相同框架风格的 404",
		"evidence":   "GET /ISAPI/System/deviceInfo -> 404",
		"confidence": "observed",
		"intent_id":  intentID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := recordFact.Call(context.Background(), input, &actool.ToolContext{}); err != nil {
		t.Fatalf("record_fact call failed: %v", err)
	}
	risks, err := m.PG().ListTaskTargetHoneypots(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(risks) != 0 {
		t.Fatalf("a fact without explicit endpoint evidence must not create a candidate: %+v", risks)
	}
	factIDs, err := task.Store.FactsYielded(intentID)
	if err != nil || len(factIDs) != 1 {
		t.Fatalf("fact must remain attached to its source intent: facts=%v err=%v", factIDs, err)
	}
}

func TestHoneypotFactReassessmentRequiresDirectResponse(t *testing.T) {
	port, intentID := 8080, int64(42)
	risk := &db.TaskTargetHoneypot{
		ID: 1, TaskID: 2, AssetID: 3, Port: &port, Scheme: "http", IntentID: &intentID,
		Signal: "service_observation", Confidence: "low",
	}
	summary, err := targetHoneypotLLMSummaryForRisk(risk)
	if err != nil {
		t.Fatal(err)
	}
	if evidence, hasDirect, err := targetHoneypotAssessmentEvidenceFromSummary(summary); err != nil || hasDirect || evidence != nil {
		t.Fatalf("inventory-only assessment was treated as direct response: evidence=%+v direct=%v err=%v", evidence, hasDirect, err)
	}
}

func TestHoneypotFactReassessmentRestoresBinaryTCPResponse(t *testing.T) {
	port, intentID := 18888, int64(42)
	risk := &db.TaskTargetHoneypot{
		ID: 1, TaskID: 2, AssetID: 3, Port: &port, Scheme: "tcp", IntentID: &intentID,
		Signal: "service_observation", Confidence: "low",
	}
	raw := []byte{0x00, 0xff, 'A'}
	summary, err := targetHoneypotLLMSummaryForRisk(risk, &targetHoneypotAssessmentEvidence{
		TCPProbeAvailable: true, TCPProbeKind: "banner", TCPProbeResponse: raw, TCPProbeTruncated: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	evidence, hasDirect, err := targetHoneypotAssessmentEvidenceFromSummary(summary)
	if err != nil || !hasDirect || evidence == nil {
		t.Fatalf("binary TCP evidence was not restored: evidence=%+v direct=%v err=%v", evidence, hasDirect, err)
	}
	if !bytes.Equal(evidence.TCPProbeResponse, raw) || !evidence.TCPProbeTruncated || evidence.TCPProbeKind != "banner" {
		t.Fatalf("restored TCP evidence differs: %+v", evidence)
	}
}

func TestTargetHoneypotLLMPayloadLoadsEighteenServiceFactsAndSSHControlFromTaskGraph(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("PostgreSQL unavailable: %v", err)
	}
	t.Cleanup(func() { m.Close() })

	task, err := m.CreateTask("蜜罐事实交接测试", "只验证已完成的授权端点事实进入评估输入", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := m.DeleteTask(task.ID, DeleteTaskOptions{}); err != nil {
			t.Errorf("delete test task: %v", err)
		}
	})
	taskID, err := parseTaskID(task.ID)
	if err != nil {
		t.Fatal(err)
	}

	const host = "192.0.2.209"
	serviceIDs := make([]int64, 0, 18)
	anchorIDs := make([]int64, 0, 21)
	wantEvidence := make([]string, 0, 21)
	aliasHost := fmt.Sprintf("camera-%d.invalid", taskID)
	ipID, err := m.Assets().UpsertIP(db.UpsertIPReq{IP: host, BoundDomains: []string{aliasHost}, TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}
	anchorIDs = append(anchorIDs, ipID)
	for i := 0; i < 18; i++ {
		port := 8080 + i
		serviceID, err := m.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
			URL: fmt.Sprintf("http://%s:%d/", host, port), IP: host, TaskID: taskID,
		})
		if err != nil {
			t.Fatal(err)
		}
		serviceIDs = append(serviceIDs, serviceID)
		anchorIDs = append(anchorIDs, serviceID)
	}
	aliasServiceID, err := m.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL: "http://" + aliasHost + ":8080/", IP: host, TaskID: taskID,
	})
	if err != nil {
		t.Fatal(err)
	}
	anchorIDs = append(anchorIDs, aliasServiceID)
	endpointID, err := m.Assets().UpsertEndpoint(db.UpsertEndpointReq{
		URL: "http://192.0.2.209:8080/device/fixture", Method: http.MethodGet, IP: host, TaskID: taskID,
	})
	if err != nil {
		t.Fatal(err)
	}
	sshID, err := m.Assets().UpsertOtherService(db.UpsertOtherServiceReq{
		IP: host, Port: 22, ServiceName: "ssh", TaskID: taskID,
	})
	if err != nil {
		t.Fatal(err)
	}
	anchorIDs = append(anchorIDs, sshID, endpointID)
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "比较同主机服务行为和正常 SSH 对照"}, 1, anchorIDs, "test")
	if err != nil {
		t.Fatal(err)
	}
	activityNodeID := intentID
	for _, activity := range []db.Activity{
		{NodeID: &activityNodeID, Worker: "worker", Kind: "tool_use", Tool: "Bash", ToolUseID: "fixture-call-8080", Summary: "请求设备路径", Detail: "curl -i http://192.0.2.209:8080/device/config"},
		{NodeID: &activityNodeID, Worker: "worker", Kind: "tool_result", Tool: "Bash", ToolUseID: "fixture-call-8080", Summary: "统一 Go 风格 404", Detail: "HTTP/1.1 404 Not Found\nContent-Type: text/plain\n404 page not found"},
		{NodeID: &activityNodeID, Worker: "worker", Kind: "tool_use", Tool: "Bash", ToolUseID: "fixture-call-8081", Summary: "其他端口请求", Detail: "curl -i http://192.0.2.209:8081/device/config"},
		{NodeID: &activityNodeID, Worker: "worker", Kind: "tool_result", Tool: "Bash", ToolUseID: "fixture-call-8081", Summary: "其他端口响应", Detail: "HTTP/1.1 200 OK"},
		{NodeID: &activityNodeID, Worker: "worker", Kind: "tool_use", Tool: "Bash", ToolUseID: "fixture-call-ip-alias", Summary: "请求 IP 资产绑定域名的管理路径", Detail: fmt.Sprintf("curl -i http://%s:8080/admin", aliasHost)},
		{NodeID: &activityNodeID, Worker: "worker", Kind: "tool_result", Tool: "Bash", ToolUseID: "fixture-call-ip-alias", Summary: "绑定域名管理路径响应", Detail: "HTTP/1.1 404 Not Found\n404 page not found"},
	} {
		if _, err := task.Store.AppendActivity(activity); err != nil {
			t.Fatal(err)
		}
	}
	for i, serviceID := range serviceIDs {
		port := 8080 + i
		evidence := fmt.Sprintf("GET /fixture -> 404; port=%d", port)
		factID, err := task.Store.AddNode(db.KindFact, map[string]any{
			"summary":    fmt.Sprintf("端口 %d 服务响应与登记能力不一致", port),
			"detail":     fmt.Sprintf("已完成核验发现，端口 %d 的 HTTP 服务返回统一 404，未提供页面声称的功能。", port),
			"evidence":   evidence,
			"confidence": "observed",
		}, 5, "confirmed", "worker", []int64{serviceID})
		if err != nil {
			t.Fatal(err)
		}
		if err := task.Store.Link(intentID, db.RelYields, factID); err != nil {
			t.Fatal(err)
		}
		wantEvidence = append(wantEvidence, evidence)
	}
	sshFactID, err := task.Store.AddNode(db.KindFact, map[string]any{
		"summary":    "SSH 对照服务行为完整",
		"detail":     "SSH 握手返回与登记协议一致的 banner，作为同主机正常服务对照。",
		"evidence":   "SSH-2.0-OpenSSH_fixture",
		"confidence": "observed",
	}, 5, "confirmed", "worker", []int64{sshID})
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.Link(intentID, db.RelYields, sshFactID); err != nil {
		t.Fatal(err)
	}
	wantEvidence = append(wantEvidence, "SSH-2.0-OpenSSH_fixture")
	endpointFactID, err := task.Store.AddNode(db.KindFact, map[string]any{
		"summary":    "设备登录路径不可用",
		"detail":     "已完成的路径核验发现，设备登录页面声明的服务路径返回 404。",
		"evidence":   "GET /device/fixture -> 404",
		"confidence": "observed",
	}, 5, "confirmed", "worker", []int64{endpointID})
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.Link(intentID, db.RelYields, endpointFactID); err != nil {
		t.Fatal(err)
	}
	wantEvidence = append(wantEvidence, "GET /device/fixture -> 404")
	ipFactID, err := task.Store.AddNode(db.KindFact, map[string]any{
		"summary":    "Planner 汇总记录同主机服务能力与响应存在系统性差异",
		"detail":     "跨端口比较显示多项已声明的 HTTP 能力未在对应路径上实现。",
		"evidence":   "主机级汇总引用 18 个服务端点的完成事实",
		"confidence": "inferred",
	}, 5, "confirmed", "planner", []int64{ipID})
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.Link(intentID, db.RelYields, ipFactID); err != nil {
		t.Fatal(err)
	}
	wantEvidence = append(wantEvidence, "主机级汇总引用 18 个服务端点的完成事实")
	ipEndpointFactID, err := task.Store.AddNode(db.KindFact, map[string]any{
		"summary":    "绑定域名的管理路径返回统一 404",
		"detail":     fmt.Sprintf("对当前授权服务执行路径核验，GET http://%s:8080/admin 返回 404。", aliasHost),
		"evidence":   fmt.Sprintf("GET http://%s:8080/admin -> 404", aliasHost),
		"confidence": "observed",
	}, 5, "confirmed", "worker", []int64{ipID})
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.Link(intentID, db.RelYields, ipEndpointFactID); err != nil {
		t.Fatal(err)
	}
	wantEvidence = append(wantEvidence, fmt.Sprintf("GET http://%s:8080/admin -> 404", aliasHost))
	if err := task.Store.SetIntentState(intentID, "done"); err != nil {
		t.Fatal(err)
	}

	port, riskIntentID := 8080, intentID
	risk := &db.TaskTargetHoneypot{
		ID: 1, TaskID: taskID, AssetID: ipID, Port: &port, Scheme: "http",
		IntentID: &riskIntentID, Signal: "service_observation", Confidence: "low",
	}
	related, err := m.Assets().TargetHoneypotRelatedAssets(taskID, host, port, "http")
	if err != nil {
		t.Fatal(err)
	}
	facts, err := targetHoneypotRelatedFacts(task.Store, &db.Asset{
		ID: ipID, Type: "ip", IP: host,
	}, related, risk)
	if err != nil {
		t.Fatal(err)
	}
	if len(facts) != len(serviceIDs)+4 {
		t.Fatalf("loaded related fact count=%d, want 22 (18 HTTP services, SSH control, endpoint path and two IP-anchored facts)", len(facts))
	}
	factByAsset := make(map[int64]targetHoneypotLLMRelatedFact, len(facts))
	factByID := make(map[int64]targetHoneypotLLMRelatedFact, len(facts))
	for _, fact := range facts {
		factByAsset[fact.AssetID] = fact
		factByID[fact.FactID] = fact
	}
	for _, serviceID := range serviceIDs {
		if _, ok := factByAsset[serviceID]; !ok {
			t.Errorf("same-host service fact missing for asset %d", serviceID)
		}
	}
	if factByID[ipFactID].ContextRelation != "same_host_asset" || factByID[ipFactID].Port != 0 || factByID[ipFactID].Scheme != "" ||
		factByID[ipEndpointFactID].ContextRelation != "same_host_asset" || factByID[ipEndpointFactID].Port != 0 || factByID[ipEndpointFactID].Scheme != "" ||
		factByAsset[serviceIDs[0]].ContextRelation != "same_endpoint_port" || factByAsset[sshID].ContextRelation != "same_host_service" ||
		factByAsset[endpointID].ContextRelation != "same_endpoint_port" {
		t.Fatalf("service, SSH control or endpoint facts lost asset provenance: %+v", facts)
	}

	services := targetHoneypotRelatedServicesFromAssets(&db.Asset{ID: ipID, Type: "ip", IP: host}, related)
	if len(services) != len(serviceIDs)+1 {
		t.Fatalf("related service count=%d, want 19 including SSH control", len(services))
	}
	serviceByAsset := make(map[int64]targetHoneypotLLMRelatedService, len(services))
	for _, service := range services {
		serviceByAsset[service.AssetID] = service
	}
	for _, serviceID := range serviceIDs {
		if _, ok := serviceByAsset[serviceID]; !ok {
			t.Errorf("LLM service context missing asset %d", serviceID)
		}
	}
	activities, err := targetHoneypotRelatedActivity(task.Store, &db.Asset{ID: ipID, Type: "ip", IP: host}, related, risk)
	if err != nil {
		t.Fatal(err)
	}
	if len(activities) != 2 || activities[0].IntentID != intentID || activities[0].IntentState != "done" ||
		activities[0].AssetID != serviceIDs[0] || activities[0].ContextRelation != "same_endpoint_port" || activities[0].ToolUseID != activities[1].ToolUseID ||
		activities[0].Kind != "tool_use" || activities[1].Kind != "tool_result" ||
		activities[0].MatchedEndpoint != "http://192.0.2.209:8080" || activities[0].EndpointMatchBasis != "scheme_host_port" {
		t.Fatalf("8080 historical request/response provenance mismatch: %+v", activities)
	}
	if serviceByAsset[sshID].ServiceName != "ssh" {
		t.Fatalf("SSH normal control metadata missing: %+v", serviceByAsset[sshID])
	}
	aliasRelated, err := m.Assets().TargetHoneypotRelatedAssets(taskID, aliasHost, 8080, "http")
	if err != nil {
		t.Fatal(err)
	}
	if !targetHoneypotFactTouchesCandidate(aliasServiceID, aliasRelated, map[int64]struct{}{ipID: {}}) {
		t.Fatalf("same-task bound IP asset was not related to the domain service: %+v", aliasRelated)
	}
	aliasRisk := &db.TaskTargetHoneypot{
		ID: 2, TaskID: taskID, AssetID: aliasServiceID, Port: &port, Scheme: "http",
		IntentID: &riskIntentID, Signal: "service_observation", Confidence: "low",
	}
	aliasAsset := &db.Asset{ID: aliasServiceID, Type: "service", Domain: aliasHost, IP: host, URL: "http://" + aliasHost + ":8080/"}
	aliasFacts, err := targetHoneypotRelatedFacts(task.Store, aliasAsset, aliasRelated, aliasRisk)
	if err != nil {
		t.Fatal(err)
	}
	var matchedIPFact *targetHoneypotLLMRelatedFact
	for i := range aliasFacts {
		if aliasFacts[i].FactID == ipEndpointFactID {
			matchedIPFact = &aliasFacts[i]
			break
		}
	}
	if matchedIPFact == nil || matchedIPFact.ContextRelation != "same_endpoint_port" || matchedIPFact.Port != port || matchedIPFact.Scheme != "http" {
		t.Fatalf("exact IP-anchored path fact was not attributed to the bound domain endpoint: %+v", aliasFacts)
	}
	aliasActivities, err := targetHoneypotRelatedActivity(task.Store, aliasAsset, aliasRelated, aliasRisk)
	if err != nil {
		t.Fatal(err)
	}
	matchedAliasActivity := false
	for _, activity := range aliasActivities {
		if activity.ToolUseID == "fixture-call-ip-alias" && activity.ContextRelation == "same_asset" &&
			activity.MatchedEndpoint == fmt.Sprintf("http://%s:8080", aliasHost) {
			matchedAliasActivity = true
			break
		}
	}
	if !matchedAliasActivity {
		t.Fatalf("IP-anchored historical activity did not reach the domain endpoint: %+v", aliasActivities)
	}
	aliasSummary, err := targetHoneypotLLMSummaryForRisk(aliasRisk, &targetHoneypotAssessmentEvidence{
		Asset: &targetHoneypotAssetContext{
			AssetType: "service", AssetURL: aliasAsset.URL,
			AssetIPs: targetHoneypotAssetIPs(aliasAsset, aliasRelated),
		},
		RelatedFacts: aliasFacts, RelatedActivity: aliasActivities,
		TargetURL: fmt.Sprintf("http://%s:8080/", aliasHost), RequestMethod: http.MethodGet,
		ResponseStatus: http.StatusNotFound, ResponseBody: []byte("fixture route not found"),
	})
	if err != nil {
		t.Fatal(err)
	}
	_, aliasPayload, err := targetHoneypotLLMSummaryHash(aliasSummary)
	if err != nil {
		t.Fatal(err)
	}
	aliasInconclusive := `{"assessment":"inconclusive","confidence":"medium","supporting_signal_ids":[],"counter_signal_ids":[],"recommended_verification":"cross_service_comparison","reason_code":"prioritize_independent_verification","adversarial_analysis":"历史活动显示该路径返回 404。本次直接响应同样返回 404，但认证或部分部署仍可能解释该行为。还需要更多同端口路径证据。"}`
	aliasProvider := &honeypotResponseSequenceProvider{responses: []string{aliasInconclusive}}
	if _, _, err := requestTargetHoneypotLLMOutput(context.Background(), aliasProvider, aliasPayload, aliasSummary, 512); err != nil {
		t.Fatalf("submit bound IP evidence to LLM: %v", err)
	}
	aliasInput := aliasProvider.requests[0].Messages[0].Text()
	wantAliasEvidence := fmt.Sprintf("GET http://%s:8080/admin -> 404", aliasHost)
	var submitted targetHoneypotLLMSummary
	if err := json.Unmarshal([]byte(aliasInput), &submitted); err != nil {
		t.Fatalf("decode LLM request: %v", err)
	}
	matchedAliasEvidence, matchedAliasActivity := false, false
	for _, fact := range submitted.RelatedFacts {
		matchedAliasEvidence = matchedAliasEvidence || fact.Evidence == wantAliasEvidence
	}
	for _, activity := range submitted.RelatedActivity {
		matchedAliasActivity = matchedAliasActivity || activity.ToolUseID == "fixture-call-ip-alias"
	}
	if !matchedAliasEvidence || !matchedAliasActivity || len(submitted.AssetIPs) != 1 || submitted.AssetIPs[0] != "192.0.2.209" {
		t.Fatalf("LLM request omitted task-bound IP facts, activities, or host alias metadata: evidence=%t activity=%t ips=%v",
			matchedAliasEvidence, matchedAliasActivity, submitted.AssetIPs)
	}
	summary, err := targetHoneypotLLMSummaryForRisk(risk, &targetHoneypotAssessmentEvidence{
		RelatedServices: services, RelatedFacts: facts, RelatedActivity: activities,
		TargetURL: "http://192.0.2.209:8080/", RequestMethod: http.MethodGet,
		ResponseStatus: http.StatusNotFound, ResponseBody: []byte("fixture route not found"),
	})
	if err != nil {
		t.Fatal(err)
	}
	_, payload, err := targetHoneypotLLMSummaryHash(summary)
	if err != nil {
		t.Fatal(err)
	}
	if !summary.HTTPExchangeAvailable {
		t.Fatal("direct HTTP exchange missing from service assessment")
	}
	llmFactEvidence := make(map[string]struct{}, len(summary.RelatedFacts))
	for _, fact := range summary.RelatedFacts {
		llmFactEvidence[fact.Evidence] = struct{}{}
	}
	for _, value := range wantEvidence {
		if _, ok := llmFactEvidence[value]; !ok {
			t.Errorf("LLM assessment payload omitted completed evidence %q", value)
		}
	}
	for _, value := range []string{
		`"related_facts"`, `"related_services"`, `"related_activity"`, `"service_name":"ssh"`,
		`"context_relation":"same_host_service"`, `"context_relation":"same_host_asset"`,
		`"http_exchange_available":true`, `fixture-call-8080`, `/device/config`, `404 page not found`,
	} {
		if !strings.Contains(string(payload), value) {
			t.Errorf("LLM payload omitted cross-service or host-level provenance %q", value)
		}
	}
	inconclusive := `{"assessment":"inconclusive","confidence":"medium","supporting_signal_ids":[],"counter_signal_ids":[],"recommended_verification":"cross_service_comparison","reason_code":"prioritize_independent_verification","adversarial_analysis":"历史端点活动显示 8080 的设备路径返回统一 404。本次直接响应也返回 404，但认证或部分部署仍可能解释路径不可用。需要更多路径和服务对照后再裁定。"}`
	provider := &honeypotResponseSequenceProvider{responses: []string{inconclusive}}
	if _, _, err := requestTargetHoneypotLLMOutput(context.Background(), provider, payload, summary, 512); err != nil {
		t.Fatalf("submit graph activity evidence to LLM: %v", err)
	}
	if len(provider.requests) != 1 || len(provider.requests[0].Messages) != 1 {
		t.Fatalf("LLM request count=%d; want one evidence request", len(provider.requests))
	}
	llmInput := provider.requests[0].Messages[0].Text()
	if !strings.Contains(llmInput, "fixture-call-8080") || !strings.Contains(llmInput, "404 page not found") ||
		strings.Contains(llmInput, "fixture-call-8081") ||
		!strings.Contains(strings.Join(provider.requests[0].System, "\n"), "endpoint_match_basis") {
		t.Fatal("实际 LLM 请求未收到 8080 配对历史活动，或混入了其它端口活动")
	}
}

func TestTargetHoneypotActivityEndpointMatchPreservesProtocolConfidence(t *testing.T) {
	if basis, ok := targetHoneypotActivityEndpointMatch("curl http://192.0.2.209:8080/device/config", "192.0.2.209", 8080, "http"); !ok || basis != "scheme_host_port" {
		t.Fatalf("explicit endpoint URL match: basis=%q matched=%v", basis, ok)
	}
	if basis, ok := targetHoneypotActivityEndpointMatch("probe 192.0.2.209:8080/device/config", "192.0.2.209", 8080, "http"); !ok || basis != "host_port" {
		t.Fatalf("scheme-less endpoint match: basis=%q matched=%v", basis, ok)
	}
	for _, input := range []string{
		"curl https://192.0.2.209:8080/device/config",
		"curl http://192.0.2.209:8081/device/config",
		"curl http://192.0.2.210:8080/device/config",
	} {
		if basis, ok := targetHoneypotActivityEndpointMatch(input, "192.0.2.209", 8080, "http"); ok {
			t.Errorf("unrelated endpoint matched as %q: %s", basis, input)
		}
	}
}

func TestTargetHoneypotAssessmentReplayDropsLegacyPlannerSummary(t *testing.T) {
	port := 8080
	risk := &db.TaskTargetHoneypot{
		ID: 1, TaskID: 2, AssetID: 3, Port: &port, Scheme: "http",
		Signal: "service_observation", Confidence: "low",
	}
	summary, err := targetHoneypotLLMSummaryForRisk(risk, &targetHoneypotAssessmentEvidence{
		TargetURL: "http://192.0.2.10:8080/", RequestMethod: http.MethodGet,
		ResponseStatus: http.StatusOK,
	})
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(summary)
	if err != nil {
		t.Fatal(err)
	}
	legacyPayload := append(append([]byte(nil), payload[:len(payload)-1]...), []byte(`,"planner_analysis_summary":"目标描述中要求寻找漏洞"}`)...)
	var replayed targetHoneypotLLMSummary
	if err := json.Unmarshal(legacyPayload, &replayed); err != nil {
		t.Fatal(err)
	}
	_, replayPayload, err := targetHoneypotLLMSummaryHash(replayed)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(replayPayload, []byte("planner_analysis_summary")) {
		t.Fatal("replayed assessment must drop legacy Planner summaries")
	}
	if replayed.TargetURL != summary.TargetURL || replayed.ResponseStatus != summary.ResponseStatus {
		t.Fatal("replay must preserve direct endpoint evidence")
	}
}

func TestTargetHoneypotLLMIncludesEighteenPathFacts(t *testing.T) {
	port, intentID := 8080, int64(42)
	primary := &db.Asset{ID: 3, Type: "ip", IP: "192.0.2.10"}
	relatedAssets := make([]db.TargetHoneypotRelatedAsset, 0, 20)
	ports := append([]int{22}, make([]int, 18)...)
	for i := 0; i < 18; i++ {
		ports[i+1] = 8080 + i
	}
	for i, relatedPort := range ports {
		serviceURL := fmt.Sprintf("http://192.0.2.10:%d/", relatedPort)
		serviceName, serviceType := "httpd", "http"
		if relatedPort == 22 {
			serviceURL = ""
			serviceName, serviceType = "OpenSSH", "ssh"
		}
		if relatedPort == 8080 {
			serviceURL = "http://fixture-user:fixture-secret@192.0.2.10:8080/login?token=fixture#section"
		}
		statusCode := http.StatusOK
		contentLength := int64(2048)
		relatedAssets = append(relatedAssets, db.TargetHoneypotRelatedAsset{
			ID: int64(1000 + i), Type: "service", IP: "192.0.2.10", URL: serviceURL,
			Port: relatedPort, ServiceType: serviceType, ServiceName: serviceName,
			StatusCode: &statusCode, ContentLength: &contentLength, PageTitle: fmt.Sprintf("Service %d", relatedPort),
			Technologies: []string{"Go"},
		})
	}
	relatedAssets = append(relatedAssets,
		db.TargetHoneypotRelatedAsset{ID: 2000, Type: "service", IP: "192.0.2.11", URL: "http://192.0.2.11:8080/", Port: 8080},
		db.TargetHoneypotRelatedAsset{ID: 2001, Type: "endpoint", IP: "192.0.2.10", URL: "http://192.0.2.10:8080/login", Port: 8080},
	)
	services := targetHoneypotRelatedServicesFromAssets(primary, relatedAssets)
	if len(services) != 19 {
		t.Fatalf("related service count=%d, want 19 (18 web services and SSH)", len(services))
	}
	if services[1].URL != "http://192.0.2.10:8080/login" {
		t.Fatalf("service URL retained credentials, query, or fragment: %q", services[1].URL)
	}
	facts := make([]targetHoneypotLLMRelatedFact, 18)
	for i := range facts {
		facts[i] = targetHoneypotLLMRelatedFact{
			AssetID: services[1].AssetID, AssetURL: services[1].URL, Port: port, Scheme: "http",
			ServiceType: "http", ServiceName: "httpd", ContextRelation: "same_endpoint_port",
			FactID: int64(100 + i), IntentID: intentID, IntentState: "done",
			Summary:    "同一服务路径核验",
			Evidence:   fmt.Sprintf("GET /fixture/routes/%02d status 404", i+1),
			Confidence: "observed",
		}
	}
	risk := &db.TaskTargetHoneypot{
		ID: 1, TaskID: 2, AssetID: 3, Port: &port, Scheme: "http",
		IntentID: &intentID, Signal: "service_observation", Confidence: "low",
	}
	summary, err := targetHoneypotLLMSummaryForRisk(risk, &targetHoneypotAssessmentEvidence{
		Asset: targetHoneypotAssetContextFromAsset(primary), RelatedServices: services, RelatedFacts: facts,
		TargetURL: "http://192.0.2.10:8080/", RequestMethod: http.MethodGet,
		ResponseStatus: http.StatusNotFound, ResponseBody: []byte("fixture route not found"),
	})
	if err != nil {
		t.Fatal(err)
	}
	_, payload, err := targetHoneypotLLMSummaryHash(summary)
	if err != nil {
		t.Fatalf("serialize complete route evidence: %v", err)
	}
	if len(summary.RelatedFacts) != len(facts) || len(payload) > targetHoneypotLLMMaxInputBytes {
		t.Fatalf("related fact count=%d payload=%d; want all %d facts within %d bytes", len(summary.RelatedFacts), len(payload), len(facts), targetHoneypotLLMMaxInputBytes)
	}
	if len(summary.RelatedServices) != 19 || !strings.Contains(string(payload), `"port":22`) || !strings.Contains(string(payload), `"service_name":"OpenSSH"`) {
		t.Fatalf("LLM payload omitted the normal SSH comparison service: %s", payload)
	}
	if strings.Contains(string(payload), "planner_analysis_summary") {
		t.Fatal("LLM payload must not include Planner analysis that may reflect task wording")
	}
	for i := range facts {
		route := fmt.Sprintf("GET /fixture/routes/%02d status 404", i+1)
		if !strings.Contains(string(payload), route) {
			t.Errorf("LLM input omitted path evidence %q", route)
		}
	}
	for _, service := range services {
		if !strings.Contains(string(payload), fmt.Sprintf(`"asset_id":%d`, service.AssetID)) {
			t.Errorf("LLM input omitted service asset %d on port %d", service.AssetID, service.Port)
		}
	}
	inconclusive := `{"assessment":"inconclusive","confidence":"medium","supporting_signal_ids":[],"counter_signal_ids":[],"recommended_verification":"cross_service_comparison","reason_code":"prioritize_independent_verification","adversarial_analysis":"多条路径均返回 404，提示服务行为需要核验。认证、部分部署或默认路由也可能造成该结果。应结合本次直接响应继续比较，暂不确认。"}`
	provider := &honeypotResponseSequenceProvider{responses: []string{inconclusive}}
	if _, _, err := requestTargetHoneypotLLMOutput(context.Background(), provider, payload, summary, 512); err != nil {
		t.Fatalf("submit path matrix to LLM: %v", err)
	}
	if len(provider.requests) != 1 {
		t.Fatalf("LLM request count=%d; want 1", len(provider.requests))
	}
	llmInput := provider.requests[0].Messages[0].Text()
	for i := range facts {
		route := fmt.Sprintf("GET /fixture/routes/%02d status 404", i+1)
		if !strings.Contains(llmInput, route) {
			t.Errorf("actual LLM request omitted path evidence %q", route)
		}
	}
	if !strings.Contains(llmInput, `"related_services"`) || !strings.Contains(llmInput, `"service_name":"OpenSSH"`) {
		t.Fatal("actual LLM request omitted the same-host service inventory")
	}
	llmSystem := strings.Join(provider.requests[0].System, "\n")
	if strings.Contains(llmInput, "planner_analysis_summary") {
		t.Fatal("actual LLM request must not include Planner analysis that may reflect task wording")
	}
	if !strings.Contains(targetHoneypotLLMRelatedFactsSystem, "逐项比较") || !strings.Contains(targetHoneypotLLMSystem, "related_services") {
		t.Fatal("LLM instructions must require a route-by-route comparison")
	}
	for _, rule := range []string{"confidence=observed", "至少两个不同路径", "具体请求方法、路径和响应结果", "单纯“可能如此”不能抵消"} {
		if !strings.Contains(llmSystem, rule) {
			t.Errorf("actual LLM request omitted evidence-weighting rule %q", rule)
		}
	}
}

func TestTargetHoneypotLLMCountsPathsInsideAggregatedObservedFact(t *testing.T) {
	port, intentID := 8080, int64(42)
	routes := []string{
		`GET /api/v1/device/info returns 404 (404 page not found)`,
		`GET /api/v1/system/status returns 404 (404 page not found)`,
		`POST /api/v1/auth/session returns 404 (404 page not found)`,
	}
	fact := targetHoneypotLLMRelatedFact{
		AssetID: 17, AssetURL: "http://192.0.2.10:8080/", Port: port, Scheme: "http",
		ServiceType: "http", ServiceName: "httpd", ContextRelation: "same_endpoint_port",
		FactID: 101, IntentID: intentID, IntentState: "done", Summary: "多个声明能力路径统一返回未实现响应",
		Detail: strings.Join(routes, "; "), Evidence: strings.Join(routes, "; "), Confidence: "observed",
	}
	risk := &db.TaskTargetHoneypot{
		ID: 1, TaskID: 2, AssetID: 3, Port: &port, Scheme: "http",
		IntentID: &intentID, Signal: "service_observation", Confidence: "low",
	}
	summary, err := targetHoneypotLLMSummaryForRisk(risk, &targetHoneypotAssessmentEvidence{
		RelatedFacts: []targetHoneypotLLMRelatedFact{fact},
		TargetURL:    "http://192.0.2.10:8080/", RequestMethod: http.MethodGet,
		ResponseStatus: http.StatusNotFound, ResponseBody: []byte("404 page not found"),
	})
	if err != nil {
		t.Fatal(err)
	}
	_, payload, err := targetHoneypotLLMSummaryHash(summary)
	if err != nil {
		t.Fatalf("serialize aggregated route evidence: %v", err)
	}
	response := `{"assessment":"inconclusive","confidence":"medium","supporting_signal_ids":[],"counter_signal_ids":[],"recommended_verification":"cross_service_comparison","reason_code":"prioritize_independent_verification","adversarial_analysis":"多条路径表现出一致的未实现响应，需要与服务声明核对；认证、代理或部分部署仍需结合输入事实验证。"}`
	provider := &honeypotResponseSequenceProvider{responses: []string{response}}
	if _, _, err := requestTargetHoneypotLLMOutput(context.Background(), provider, payload, summary, 512); err != nil {
		t.Fatalf("submit aggregated route evidence to LLM: %v", err)
	}
	if len(provider.requests) != 1 {
		t.Fatalf("LLM request count=%d; want 1", len(provider.requests))
	}
	llmInput := provider.requests[0].Messages[0].Text()
	for _, route := range routes {
		if !strings.Contains(llmInput, route) {
			t.Errorf("LLM input omitted route observation %q", route)
		}
	}
	llmSystem := strings.Join(provider.requests[0].System, "\n")
	for _, rule := range []string{"不按 fact 对象数量计算", "一条 confidence=observed 的事实", "汇总判断拆成多条证据"} {
		if !strings.Contains(llmSystem, rule) {
			t.Errorf("LLM instructions omitted aggregated-fact route rule %q", rule)
		}
	}
}

func TestTargetHoneypotLLMIPAnchoredFactsNeedExactEndpointAndAcceptKnownIPAlias(t *testing.T) {
	port, intentID := 8080, int64(42)
	risk := &db.TaskTargetHoneypot{
		ID: 1, TaskID: 2, AssetID: 3, Port: &port, Scheme: "http",
		IntentID: &intentID, Signal: "service_observation", Confidence: "low",
	}
	fact := targetHoneypotLLMRelatedFact{
		AssetID: 3, ContextRelation: "same_host_asset", FactID: 100, IntentID: intentID,
		IntentState: "done", Summary: "主机级事实提到 22 与 8080 端口", Confidence: "observed",
	}
	summary, err := targetHoneypotLLMSummaryForRisk(risk, &targetHoneypotAssessmentEvidence{
		RelatedFacts: []targetHoneypotLLMRelatedFact{fact},
	})
	if err != nil {
		t.Fatal(err)
	}
	if summary.RelatedFacts[0].ContextRelation != "same_host_asset" || summary.RelatedFacts[0].Port != 0 || summary.RelatedFacts[0].Scheme != "" {
		t.Fatalf("IP-anchored fact was attributed to a service endpoint: %+v", summary.RelatedFacts[0])
	}
	aliasHost := fmt.Sprintf("camera-%d.invalid", risk.ID)
	if targetHoneypotFactExplicitlyMatchesEndpoint(fact, []string{aliasHost, "192.0.2.40"}, risk) {
		t.Fatal("host-level fact without an exact endpoint must not be upgraded")
	}
	exactEndpointFact := fact
	exactEndpointFact.Summary = "GET http://192.0.2.40:8080/admin returned 404"
	if !targetHoneypotFactExplicitlyMatchesEndpoint(exactEndpointFact, []string{aliasHost, "192.0.2.40"}, risk) {
		t.Fatal("explicit same-scheme, same-host, same-port observation should match")
	}
	wrongPortFact := exactEndpointFact
	wrongPortFact.Summary = "GET http://192.0.2.40:9000/admin returned 404"
	if targetHoneypotFactExplicitlyMatchesEndpoint(wrongPortFact, []string{aliasHost, "192.0.2.40"}, risk) {
		t.Fatal("different-port observation must remain host-level context")
	}
	wrongSchemeFact := exactEndpointFact
	wrongSchemeFact.Summary = "GET https://192.0.2.40:8080/admin returned 404"
	if targetHoneypotFactExplicitlyMatchesEndpoint(wrongSchemeFact, []string{aliasHost, "192.0.2.40"}, risk) {
		t.Fatal("different-scheme observation must remain host-level context")
	}
	if _, _, err := targetHoneypotLLMSummaryHash(summary); err != nil {
		t.Fatalf("host-level provenance should be valid: %v", err)
	}
	activity := targetHoneypotLLMRelatedActivity{
		AssetID: 3, MatchedEndpoint: "http://192.0.2.40:8080", EndpointMatchBasis: "scheme_host_port",
		ContextRelation: "same_host_asset", ActivityID: 10, IntentID: 11, IntentState: "done",
		ToolUseID: "use-1", Kind: "tool_use", Summary: "GET http://192.0.2.40:8080/admin",
	}
	aliasedSummary, err := targetHoneypotLLMSummaryForRisk(risk, &targetHoneypotAssessmentEvidence{
		Asset: &targetHoneypotAssetContext{
			AssetURL: fmt.Sprintf("http://%s:8080", aliasHost), AssetIPs: []string{"192.0.2.40"},
		},
		RelatedActivity: []targetHoneypotLLMRelatedActivity{activity},
	})
	if err != nil {
		t.Fatalf("known task IP alias should validate as a matched endpoint: %v", err)
	}
	if _, _, err := targetHoneypotLLMSummaryHash(aliasedSummary); err != nil {
		t.Fatalf("known task IP alias should be serializable to the LLM: %v", err)
	}
	aliasedSummary.AssetIPs = nil
	if _, _, err := targetHoneypotLLMSummaryHash(aliasedSummary); err == nil {
		t.Fatal("an unregistered IP host must not be accepted as a hostname alias")
	}
	confirmed := `{"assessment":"confirmed_honeypot","confidence":"high","supporting_signal_ids":["target_honeypot:service_observation"],"counter_signal_ids":[],"recommended_verification":"none","reason_code":"confirmed_honeypot_evidence","adversarial_analysis":"主机级事实记录了端口行为差异。代理或部分部署也可能解释该现象。没有当前端口直接响应，暂不确认。"}`
	if _, err := parseTargetHoneypotLLMOutput(confirmed, summary); err == nil {
		t.Fatal("host-level historical facts cannot bypass the direct endpoint evidence gate")
	}
}

func TestTargetHoneypotLLMBoundsLargeRelatedFactsWithoutDroppingRoutes(t *testing.T) {
	port, intentID := 8080, int64(42)
	facts := make([]targetHoneypotLLMRelatedFact, targetHoneypotLLMRelatedFactLimit)
	for i := range facts {
		facts[i] = targetHoneypotLLMRelatedFact{
			FactID: int64(200 + i), IntentID: intentID, IntentState: "done",
			Summary: strings.Repeat("路径核验", targetHoneypotLLMFactSummaryLimit/4),
			Detail:  strings.Repeat("部署行为观测", targetHoneypotLLMFactDetailLimit/6),
			Evidence: fmt.Sprintf("GET /fixture/routes/%02d status 404 %s", i+1,
				strings.Repeat("响应片段", targetHoneypotLLMFactEvidenceLimit/4)),
			Confidence: "observed",
		}
	}
	risk := &db.TaskTargetHoneypot{
		ID: 2, TaskID: 2, AssetID: 3, Port: &port, Scheme: "http",
		IntentID: &intentID, Signal: "service_observation", Confidence: "low",
	}
	summary, err := targetHoneypotLLMSummaryForRisk(risk, &targetHoneypotAssessmentEvidence{
		RelatedFacts: facts, TargetURL: "http://fixture.example.test/", RequestMethod: http.MethodPost,
		RequestBody:    strings.Repeat("q", targetHoneypotLLMRequestBodyLimit),
		ResponseStatus: http.StatusNotFound, ResponseBody: []byte(strings.Repeat("r", targetHoneypotLLMResponseBodyLimit)),
	})
	if err != nil {
		t.Fatalf("fit maximum-size evidence: %v", err)
	}
	_, payload, err := targetHoneypotLLMSummaryHash(summary)
	if err != nil || len(payload) > targetHoneypotLLMMaxInputBytes || len(summary.RelatedFacts) != len(facts) {
		t.Fatalf("bounded payload=%d facts=%d err=%v", len(payload), len(summary.RelatedFacts), err)
	}
	for i := range facts {
		route := fmt.Sprintf("GET /fixture/routes/%02d status 404", i+1)
		if !strings.Contains(string(payload), route) {
			t.Errorf("bounded LLM input omitted route evidence %q", route)
		}
	}
}

func TestTargetHoneypotLLMIncludesTCPProtocolAndTLSEvidence(t *testing.T) {
	port, intentID := 6379, int64(42)
	risk := &db.TaskTargetHoneypot{
		ID: 7, TaskID: 2, AssetID: 3, Port: &port, Scheme: "tcp", ApplicationProtocol: "redis",
		IntentID: &intentID, Signal: "service_observation", Confidence: "low",
	}
	evidence := &targetHoneypotAssessmentEvidence{
		TCPProbeAvailable: true, TCPProbeKind: "banner",
		TCPProbeResponse: []byte{0x00, 0xff, 'R', 'E', 'D', 'I', 'S'}, TCPProbeTruncated: true,
		TCPProbeTLS: &targetHoneypotTLSObservation{
			Version: "TLS 1.3", Subject: "CN=fixture", DNSNames: []string{"fixture.internal"},
			SHA256Fingerprint: strings.Repeat("a", 64),
		},
	}
	summary, err := targetHoneypotLLMSummaryForRisk(risk, evidence)
	if err != nil {
		t.Fatal(err)
	}
	if !summary.TCPProbeAvailable || summary.TCPProbeKind != "banner" || summary.TCPResponse != "" ||
		summary.TCPResponseBase64 != base64.StdEncoding.EncodeToString(evidence.TCPProbeResponse) ||
		!summary.TCPResponseTruncated || summary.TCPProbeTLS == nil || summary.TCPProbeTLS.Version != "TLS 1.3" {
		t.Fatalf("TCP/TLS evidence was not retained: %+v", summary)
	}
	_, payload, err := targetHoneypotLLMSummaryHash(summary)
	if err != nil || !strings.Contains(string(payload), "tcp_response_base64") || !strings.Contains(string(payload), "sha256_fingerprint") {
		t.Fatalf("TCP/TLS evidence was not included in bounded LLM input: %s err=%v", payload, err)
	}
	confirmed := `{"assessment":"confirmed_honeypot","confidence":"high","supporting_signal_ids":["target_honeypot:service_observation"],"counter_signal_ids":[],"recommended_verification":"none","reason_code":"confirmed_honeypot_evidence","adversarial_analysis":"直接协议响应包含明确诱捕行为。仅凭代理或版本差异不能解释。蜜罐解释更符合直接证据，因此确认。"}`
	if _, err := parseTargetHoneypotLLMOutput(confirmed, summary); err != nil {
		t.Fatalf("direct TCP evidence should be assessable: %v", err)
	}
}

func TestTargetHoneypotLLMIncludesHTTPFallbackAlongsideTCPEvidence(t *testing.T) {
	port, intentID := 8792, int64(42)
	risk := &db.TaskTargetHoneypot{
		ID: 17, TaskID: 2, AssetID: 3, Port: &port, Scheme: "tcp",
		IntentID: &intentID, Signal: "service_observation", Confidence: "low",
	}
	evidence := &targetHoneypotAssessmentEvidence{
		TargetURL: "https://192.0.2.15:8792/", RequestMethod: http.MethodGet,
		RequestHeaders: map[string]string{"Accept": "text/html,application/json"},
		ResponseStatus: http.StatusOK, ResponseHeaders: map[string][]string{"Content-Type": {"text/html"}},
		ResponseBody:       []byte("<title>Device Console</title>"),
		HTTPProbeAttempted: true, HTTPAllowInvalidTLSCert: true,
		TCPProbeAvailable: true, TCPProbeKind: "tls", TCPProbeError: "TLS 握手未完成",
		TCPProbeTLS: &targetHoneypotTLSObservation{Version: "TLS 1.3", ALPN: "http/1.1", Subject: "CN=fixture.internal"},
	}
	summary, err := targetHoneypotLLMSummaryForRisk(risk, evidence)
	if err != nil {
		t.Fatal(err)
	}
	if !summary.HTTPExchangeAvailable || !summary.HTTPProbeAttempted || summary.HTTPProbeFailed || !summary.HTTPAllowInvalidTLSCert ||
		summary.TargetURL != evidence.TargetURL || summary.RequestMethod != http.MethodGet ||
		summary.RequestHeaders["Accept"] != evidence.RequestHeaders["Accept"] ||
		summary.ResponseStatus != http.StatusOK || summary.ResponseBody != string(evidence.ResponseBody) ||
		summary.TCPProbeTLS == nil || summary.TCPProbeTLS.ALPN != "http/1.1" ||
		!summary.TCPProbeAvailable || summary.TCPProbeError != evidence.TCPProbeError {
		t.Fatalf("combined HTTP/TCP evidence was not retained: %+v", summary)
	}
	_, payload, err := targetHoneypotLLMSummaryHash(summary)
	if err != nil || !strings.Contains(string(payload), "http_exchange_available") || !strings.Contains(string(payload), "http_allow_invalid_tls_cert") ||
		!strings.Contains(string(payload), "tcp_probe_error") {
		t.Fatalf("combined evidence was not included in bounded LLM input: %s err=%v", payload, err)
	}
}

func TestTargetHoneypotLLMProbeFailureAndTLSMetadataCannotProduceFinalVerdict(t *testing.T) {
	port := 6379
	risk := &db.TaskTargetHoneypot{
		ID: 7, TaskID: 2, AssetID: 3, Port: &port, Scheme: "tcp", ApplicationProtocol: "redis",
		Signal: "service_observation", Confidence: "low",
	}
	summary, err := targetHoneypotLLMSummaryForRisk(risk, &targetHoneypotAssessmentEvidence{
		TCPProbeAvailable: true, TCPProbeKind: "auto", TCPProbeError: "TLS 握手未完成",
		TCPProbeTLS:        &targetHoneypotTLSObservation{Version: "TLS 1.3", Subject: "CN=unverified.fixture"},
		HTTPProbeAttempted: true, HTTPProbeFailed: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !summary.HTTPProbeAttempted || !summary.HTTPProbeFailed || summary.HTTPExchangeAvailable {
		t.Fatalf("failed HTTP probe was not kept distinct from response evidence: %+v", summary)
	}
	_, payload, err := targetHoneypotLLMSummaryHash(summary)
	if err != nil || !strings.Contains(string(payload), `"http_probe_failed":true`) {
		t.Fatalf("failed HTTP probe state missing from LLM evidence: %s err=%v", payload, err)
	}
	confirmed := `{"assessment":"confirmed_honeypot","confidence":"high","supporting_signal_ids":["target_honeypot:service_observation"],"counter_signal_ids":[],"recommended_verification":"none","reason_code":"confirmed_honeypot_evidence","adversarial_analysis":"直接响应包含明确诱捕行为。普通服务解释无法说明状态变化。蜜罐解释胜出，因此确认。"}`
	normal := `{"assessment":"normal","confidence":"high","supporting_signal_ids":[],"counter_signal_ids":["target_honeypot:service_observation"],"recommended_verification":"none","reason_code":"normal_behavior_explained","adversarial_analysis":"表面不一致可由虚拟主机配置解释。直接响应符合该服务的认证边界，没有诱捕行为。正常服务解释胜出，因此解除。"}`
	inconclusive := `{"assessment":"inconclusive","confidence":"medium","supporting_signal_ids":[],"counter_signal_ids":[],"recommended_verification":"cross_service_comparison","reason_code":"prioritize_independent_verification","adversarial_analysis":"当前只有有限的服务响应。代理配置和伪装实现都可能造成该现象。缺少跨服务对照，暂不裁定。"}`
	for _, raw := range []string{confirmed, normal} {
		if _, err := parseTargetHoneypotLLMOutput(raw, summary); err == nil {
			t.Fatalf("probe error without response produced final verdict: %s", raw)
		}
	}
	tlsOnlySummary := summary
	tlsOnlySummary.TCPProbeKind = "tls"
	tlsOnlySummary.TCPProbeError = ""
	tlsOnlySummary.HTTPProbeAttempted = false
	tlsOnlySummary.HTTPProbeFailed = false
	if tlsOnlySummary.TCPProbeTLS == nil || tlsOnlySummary.TCPResponse != "" || tlsOnlySummary.TCPResponseBase64 != "" {
		t.Fatalf("expected TLS metadata without raw service response: %+v", tlsOnlySummary)
	}
	for _, raw := range []string{confirmed, normal} {
		if _, err := parseTargetHoneypotLLMOutput(raw, tlsOnlySummary); err == nil {
			t.Fatalf("TLS metadata alone produced final verdict: %s", raw)
		}
	}
	if _, err := parseTargetHoneypotLLMOutput(inconclusive, summary); err != nil {
		t.Fatalf("probe error should allow inconclusive result: %v", err)
	}
}

func TestTargetHoneypotLLMOutputFailureReasonCodes(t *testing.T) {
	summary := targetHoneypotLLMSummary{
		SignalIDs: []string{"target_honeypot:service_observation"}, HTTPExchangeAvailable: true,
	}
	summaryWithoutDirectEvidence := targetHoneypotLLMSummary{
		SignalIDs: []string{"target_honeypot:service_observation"},
	}
	valid := `{"assessment":"suspected","confidence":"medium","supporting_signal_ids":["target_honeypot:service_observation"],"counter_signal_ids":[],"recommended_verification":"independent_request","reason_code":"suspicious_behavior","adversarial_analysis":"直接响应存在可疑行为。正常部署差异无法解释该特征。结论为疑似，建议独立复核。"}`
	changed := func(from, to string) string { return strings.Replace(valid, from, to, 1) }
	inconclusiveHigh := strings.Replace(strings.Replace(strings.Replace(valid,
		`"assessment":"suspected"`, `"assessment":"inconclusive"`, 1),
		`"confidence":"medium"`, `"confidence":"high"`, 1),
		`"reason_code":"suspicious_behavior"`, `"reason_code":"evidence_inconclusive"`, 1)
	cases := []struct {
		name    string
		text    string
		summary targetHoneypotLLMSummary
		want    string
	}{
		{name: "invalid JSON", text: "not-json", summary: summary, want: db.TaskTargetHoneypotLLMFailureReasonInvalidJSON},
		{name: "ambiguous JSON", text: valid + "\n" + changed("建议独立复核", "需要跨服务对照"), summary: summary, want: db.TaskTargetHoneypotLLMFailureReasonAmbiguousJSON},
		{name: "invalid fields", text: changed(`,"counter_signal_ids":[]`, ""), summary: summary, want: db.TaskTargetHoneypotLLMFailureReasonInvalidFields},
		{name: "invalid enum", text: changed(`"assessment":"suspected"`, `"assessment":"unknown"`), summary: summary, want: db.TaskTargetHoneypotLLMFailureReasonInvalidEnums},
		{name: "invalid signal reference", text: changed("target_honeypot:service_observation", "target_honeypot:unknown"), summary: summary, want: db.TaskTargetHoneypotLLMFailureReasonInvalidSignalReferences},
		{name: "inconsistent decision", text: changed(`"recommended_verification":"independent_request"`, `"recommended_verification":"none"`), summary: summary, want: db.TaskTargetHoneypotLLMFailureReasonInconsistentDecision},
		{name: "insufficient direct evidence", text: valid, summary: summaryWithoutDirectEvidence, want: db.TaskTargetHoneypotLLMFailureReasonInsufficientDirectEvidence},
		{name: "high confidence inconclusive verdict", text: inconclusiveHigh, summary: summary, want: db.TaskTargetHoneypotLLMFailureReasonInsufficientDirectEvidence},
		{name: "oversized response", text: strings.Repeat("x", 16<<10+1), summary: summary, want: db.TaskTargetHoneypotLLMFailureReasonEmptyOrOversized},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseTargetHoneypotLLMOutput(tc.text, tc.summary)
			if err == nil {
				t.Fatal("invalid assessment output was accepted")
			}
			if got := targetHoneypotLLMOutputFailureReason(err); got != tc.want {
				t.Fatalf("failure reason=%q want=%q err=%v", got, tc.want, err)
			}
		})
	}
}

func TestParseTargetHoneypotLLMOutputRejectsUnboundedValues(t *testing.T) {
	summary := targetHoneypotLLMSummary{
		TransportProtocol: "https", Port: 443, SignalIDs: []string{"target_honeypot:interaction_trap"},
		Confidence: "medium", SignalHitCount: 1, RuleVersion: targetHoneypotLLMRuleVersion,
		HTTPExchangeAvailable: true, TargetURL: "https://target.example.test/", RequestMethod: "GET",
	}
	valid := `{"assessment":"inconclusive","confidence":"medium","supporting_signal_ids":["target_honeypot:interaction_trap"],"counter_signal_ids":[],"recommended_verification":"independent_request","reason_code":"prioritize_independent_verification","adversarial_analysis":"该响应表现出可疑特征。正常代理或错误处理也可能产生相同结果。尚无独立请求证据，暂不裁定。"}`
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
	extendedFields := strings.TrimSuffix(valid, "}") + `,"provider_metadata":{"finish_reason":"stop"}}`
	if parsed, err := parseTargetHoneypotLLMOutput(extendedFields, summary); err != nil || parsed.Assessment != "inconclusive" {
		t.Fatalf("valid assessment with harmless provider metadata rejected: assessment=%q err=%v", parsed.Assessment, err)
	}
	missingField := strings.Replace(valid, `,"counter_signal_ids":[]`, "", 1)
	if _, err := parseTargetHoneypotLLMOutput(missingField, summary); err == nil || !strings.Contains(err.Error(), "字段不完整") {
		t.Fatalf("parse error should preserve the actionable field failure, got %v", err)
	} else if feedback := targetHoneypotLLMFormatRetryFeedback(err).Text(); !strings.Contains(feedback, "全部规定字段") {
		t.Fatalf("retry feedback should identify the missing field, got %q", feedback)
	}
	confirmed := `{"assessment":"confirmed_honeypot","confidence":"high","supporting_signal_ids":["target_honeypot:interaction_trap"],"counter_signal_ids":[],"recommended_verification":"none","reason_code":"confirmed_honeypot_evidence","adversarial_analysis":"直接交互呈现明确诱捕行为。维护不完整或代理差异无法解释该行为。蜜罐解释胜出，因此确认。"}`
	parsed, err := parseTargetHoneypotLLMOutput(confirmed, summary)
	if err != nil || parsed.Assessment != "confirmed_honeypot" || parsed.Confidence != "high" {
		t.Fatalf("confirmed honeypot output=%+v err=%v", parsed, err)
	}
	normal := `{"assessment":"normal","confidence":"high","supporting_signal_ids":[],"counter_signal_ids":["target_honeypot:interaction_trap"],"recommended_verification":"none","reason_code":"normal_behavior_explained","adversarial_analysis":"响应差异可由认证后路由解释。当前直接响应符合受限接口行为。正常服务解释胜出，因此解除。"}`
	if _, err := parseTargetHoneypotLLMOutput(normal, summary); err != nil {
		t.Fatalf("high-confidence normal output rejected: %v", err)
	}
	inconclusive := `{"assessment":"inconclusive","confidence":"medium","supporting_signal_ids":[],"counter_signal_ids":[],"recommended_verification":"independent_request","reason_code":"prioritize_independent_verification","adversarial_analysis":"现有证据既可能来自诱捕，也可能来自部署或代理问题。缺少第二次独立响应。当前证据不足，暂不裁定。"}`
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
		strings.Replace(valid, `,"adversarial_analysis":"该响应表现出可疑特征。正常代理或错误处理也可能产生相同结果。尚无独立请求证据，暂不裁定。"`, "", 1),
		strings.Replace(valid, `"adversarial_analysis":"该响应表现出可疑特征。正常代理或错误处理也可能产生相同结果。尚无独立请求证据，暂不裁定。"`, `"adversarial_analysis":""`, 1),
		strings.Replace(valid, `"adversarial_analysis":"该响应表现出可疑特征。正常代理或错误处理也可能产生相同结果。尚无独立请求证据，暂不裁定。"`, `"adversarial_analysis":"`+strings.Repeat("反", 1001)+`"`, 1),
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
	valid := `{"assessment":"confirmed_honeypot","confidence":"high","supporting_signal_ids":["target_honeypot:interaction_trap"],"counter_signal_ids":[],"recommended_verification":"none","reason_code":"confirmed_honeypot_evidence","adversarial_analysis":"直接交互包含明确诱捕行为。认证、代理或版本差异无法解释它。蜜罐解释胜出，因此确认。"}`
	provider := &honeypotResponseSequenceProvider{
		toolInputs: map[int][]byte{0: []byte(`{"assessment":"suspected"}`), 1: []byte(valid)},
	}
	output, _, err := requestTargetHoneypotLLMOutput(context.Background(), provider, []byte(`{"fixture":true}`), summary, 512)
	if err != nil || output.Assessment != "confirmed_honeypot" || len(provider.requests) != 2 {
		t.Fatalf("retried output=%+v calls=%d err=%v", output, len(provider.requests), err)
	}
	if len(provider.requests[0].System) != 11 || provider.requests[0].System[1] != targetHoneypotLLMAdversarialSystem ||
		provider.requests[0].System[2] != targetHoneypotLLMRelatedFactsSystem ||
		provider.requests[0].System[3] != targetHoneypotLLMBehaviorEvidenceSystem ||
		provider.requests[0].System[4] != targetHoneypotLLMRelatedActivitySystem ||
		provider.requests[0].System[5] != targetHoneypotLLMActivityEndpointSystem ||
		provider.requests[0].System[6] != targetHoneypotLLMActivityMatchBasisSystem ||
		provider.requests[0].System[7] != targetHoneypotLLMRelatedEndpointBehaviorSystem ||
		provider.requests[0].System[8] != targetHoneypotLLMAssetAnchorSystem ||
		provider.requests[0].System[9] != targetHoneypotLLMIPAssetSystem ||
		provider.requests[0].System[10] != targetHoneypotLLMToolSystem ||
		len(provider.requests[1].System) != 11 || provider.requests[1].System[2] != targetHoneypotLLMRelatedFactsSystem ||
		provider.requests[1].System[3] != targetHoneypotLLMBehaviorEvidenceSystem ||
		provider.requests[1].System[4] != targetHoneypotLLMRelatedActivitySystem ||
		provider.requests[1].System[5] != targetHoneypotLLMActivityEndpointSystem ||
		provider.requests[1].System[6] != targetHoneypotLLMActivityMatchBasisSystem ||
		provider.requests[1].System[7] != targetHoneypotLLMRelatedEndpointBehaviorSystem ||
		provider.requests[1].System[8] != targetHoneypotLLMAssetAnchorSystem ||
		provider.requests[1].System[9] != targetHoneypotLLMIPAssetSystem ||
		provider.requests[1].System[10] != targetHoneypotLLMToolSystem ||
		len(provider.requests[0].Tools) != 1 || len(provider.requests[1].Tools) != 1 ||
		len(provider.requests[1].Messages) != 2 ||
		provider.requests[1].Messages[0].Text() != provider.requests[0].Messages[0].Text() ||
		!strings.Contains(provider.requests[1].Messages[1].Text(), "上一轮输出未通过格式校验") {
		t.Fatalf("format retry system/evidence mismatch: first_system=%d second_system=%d", len(provider.requests[0].System), len(provider.requests[1].System))
	}
	if !strings.Contains(targetHoneypotLLMSystem, "adversarial_analysis") ||
		!strings.Contains(targetHoneypotLLMAdversarialSystem, "认证与权限边界") ||
		!strings.Contains(targetHoneypotLLMAdversarialSystem, "正常解释") {
		t.Fatal("LLM prompt must require a structured, two-sided service analysis")
	}

	provider = &honeypotResponseSequenceProvider{responses: []string{"<svg></svg>", "<svg></svg>", valid}}
	if _, _, err := requestTargetHoneypotLLMOutput(context.Background(), provider, []byte(`{"fixture":true}`), summary, 512); err == nil ||
		!strings.Contains(err.Error(), errTargetHoneypotLLMInvalidOutput.Error()) || len(provider.requests) != 2 {
		t.Fatalf("repeated malformed output must fail after one retry: calls=%d err=%v", len(provider.requests), err)
	}

	provider = &honeypotResponseSequenceProvider{
		responses: []string{"", "<svg></svg>", valid},
		failures:  map[int]error{0: fmt.Errorf("status 400: tools are unsupported")},
	}
	output, _, err = requestTargetHoneypotLLMOutput(context.Background(), provider, []byte(`{"fixture":true}`), summary, 512)
	if err != nil || output.Assessment != "confirmed_honeypot" || len(provider.requests) != 3 ||
		len(provider.requests[0].Tools) != 1 || len(provider.requests[1].Tools) != 0 || len(provider.requests[2].Tools) != 0 ||
		provider.requests[1].System[len(provider.requests[1].System)-1] != targetHoneypotLLMTextFormatRetrySystem ||
		provider.requests[2].System[len(provider.requests[2].System)-1] != targetHoneypotLLMTextFormatRetrySystem {
		t.Fatalf("tool-incompatible model did not fall back to JSON output: output=%+v calls=%d err=%v", output, len(provider.requests), err)
	}

	provider = &honeypotResponseSequenceProvider{
		toolInputs: map[int][]byte{0: []byte(valid)},
		toolText:   map[int]string{0: "分析已完成，提交受限裁定。"},
	}
	output, _, err = requestTargetHoneypotLLMOutput(context.Background(), provider, []byte(`{"fixture":true}`), summary, 512)
	if err != nil || output.Assessment != "confirmed_honeypot" || len(provider.requests) != 1 {
		t.Fatalf("text accompanying a valid structured tool result was rejected: output=%+v calls=%d err=%v", output, len(provider.requests), err)
	}
}

func TestRequestTargetHoneypotLLMOutputPreservesFailureReasonAfterRetry(t *testing.T) {
	summary := targetHoneypotLLMSummary{
		TransportProtocol: "https", Port: 443, SignalIDs: []string{"target_honeypot:interaction_trap"},
		Confidence: "high", SignalHitCount: 1, RuleVersion: targetHoneypotLLMRuleVersion,
		HTTPExchangeAvailable: true, TargetURL: "https://target.example.test/", RequestMethod: "GET",
	}
	provider := &honeypotResponseSequenceProvider{
		toolInputs: map[int][]byte{0: []byte(`{"assessment":"suspected"}`), 1: []byte("not-json")},
	}
	_, _, err := requestTargetHoneypotLLMOutput(context.Background(), provider, []byte(`{"fixture":true}`), summary, 512)
	if err == nil {
		t.Fatal("expected invalid output after the retry")
	}
	if got := targetHoneypotLLMOutputFailureReason(err); got != db.TaskTargetHoneypotLLMFailureReasonInvalidJSON {
		t.Fatalf("failure reason=%q want=%q err=%v", got, db.TaskTargetHoneypotLLMFailureReasonInvalidJSON, err)
	}
}

func TestTargetHoneypotLLMAssessmentFailureClass(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want string
	}{
		{name: "invalid output", err: fmt.Errorf("%w: malformed response", errTargetHoneypotLLMInvalidOutput), want: "invalid_output"},
		{name: "timeout", err: context.DeadlineExceeded, want: "timeout"},
		{name: "provider error", err: fmt.Errorf("connection failed"), want: "provider_error"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := targetHoneypotLLMAssessmentFailureClass(context.Background(), tt.err); got != tt.want {
				t.Fatalf("failure class = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestTargetHoneypotLLMAssessmentRetryable(t *testing.T) {
	risk := &db.TaskTargetHoneypot{Status: db.TaskTargetHoneypotStatusSuspected}
	for _, version := range []string{"target-honeypot-assessment-v2", "target-honeypot-assessment-v32", "target-honeypot-assessment-v33"} {
		legacy := &db.TaskTargetHoneypotLLMAssessment{
			State: db.TaskTargetHoneypotLLMAssessmentFailed, PromptVersion: version,
		}
		if !targetHoneypotLLMAssessmentRetryable(true, risk, legacy) {
			t.Fatalf("failed assessment at %s should be retryable", version)
		}
	}
	legacy := &db.TaskTargetHoneypotLLMAssessment{
		State: db.TaskTargetHoneypotLLMAssessmentFailed, PromptVersion: "target-honeypot-assessment-v33",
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
