package server

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/wpsec/ARTEX-local/agent"
	"github.com/wpsec/ARTEX-local/db"
)

func TestTargetHoneypotFeatureSnapshotKeepsReusableFeaturesWithoutRawEvidence(t *testing.T) {
	t.Parallel()
	signal := agent.TargetHoneypotSignal{
		TaskID: 41, IntentID: 72, AssetID: 9, Port: 8443, Scheme: "HTTPS",
		Signal: "inconsistent_service", Confidence: "medium",
	}
	evidence := &targetHoneypotAssessmentEvidence{
		TargetURL:     "https://url-user:url-password@secret-host.invalid/api/orders/42/550e8400-e29b-41d4-a716-446655440000/abcdef012345?token=query-secret&key=query-value",
		RequestMethod: "post",
		RequestHeaders: map[string]string{
			"Authorization": "Bearer request-secret", "Cookie": "session=cookie-secret", "Content-Type": "application/json",
		},
		RequestBody:    "request-body-secret",
		ResponseStatus: 200,
		ResponseHeaders: map[string][]string{
			"Server": {"Cowrie 1.0"}, "X-Powered-By": {"PHP/8.3"}, "Content-Type": {"text/html; charset=utf-8"},
			"Set-Cookie": {"session=response-cookie-secret"}, "Location": {"/redirect?token=location-secret"},
			"WWW-Authenticate": {"Basic realm=\"realm-secret\""},
		},
		ResponseBody:          []byte("response-body-secret-unique-content"),
		ResponseBodyTruncated: false,
		HTTPProbeAttempted:    true,
		TCPProbeAvailable:     true,
		TCPProbeKind:          "redis_ping",
		TCPProbeResponse:      []byte("+PONG\r\n"),
		TCPProbeError:         "error-details-secret",
		TCPProbeTLS: &targetHoneypotTLSObservation{
			Version: "TLS 1.3", CipherSuite: "TLS_AES_128_GCM_SHA256", ALPN: "http/1.1",
			Subject: "CN=subject-secret", Issuer: "issuer-secret", DNSNames: []string{"private.internal.invalid"},
			SHA256Fingerprint: strings.Repeat("a", 64),
		},
		Asset: &targetHoneypotAssetContext{
			AssetType: "service", AssetURL: "https://secret-host.invalid/", AssetIPs: []string{"192.0.2.44"},
			ServiceType: "web", ServiceName: "service-name-secret", PageTitle: "page-title-secret",
			HTTPStatusCode: 200, HTTPContentLength: 2048, FaviconMMH3: "1234567890",
			Technologies: []string{"technology-secret"},
			OpenServices: []targetHoneypotObservedService{{Port: 8443, Service: "https"}},
		},
		RelatedServices: []targetHoneypotLLMRelatedService{{}},
		RelatedFacts:    []targetHoneypotLLMRelatedFact{{}},
		RelatedActivity: []targetHoneypotLLMRelatedActivity{{}},
	}

	first, err := targetHoneypotFeatureSnapshot("WORKER", signal, evidence)
	if err != nil {
		t.Fatalf("create feature snapshot: %v", err)
	}
	second, err := targetHoneypotFeatureSnapshot("worker", signal, evidence)
	if err != nil {
		t.Fatalf("repeat feature snapshot: %v", err)
	}
	if !bytes.Equal(first, second) {
		t.Fatalf("feature snapshot is not deterministic:\nfirst:  %s\nsecond: %s", first, second)
	}
	var snapshot targetHoneypotFeatureVector
	if err := json.Unmarshal(first, &snapshot); err != nil {
		t.Fatalf("decode feature snapshot: %v", err)
	}
	if snapshot.SchemaVersion != targetHoneypotFeatureSchemaVersion || snapshot.Source != "worker" || snapshot.Signal != "inconsistent_service" || snapshot.Confidence != "medium" {
		t.Fatalf("unexpected fixed labels: %+v", snapshot)
	}
	if snapshot.Endpoint.Port != 8443 || snapshot.Endpoint.Scheme != "https" || snapshot.Endpoint.ApplicationProtocol != "" {
		t.Fatalf("unexpected endpoint fields: %+v", snapshot.Endpoint)
	}
	if snapshot.HTTP == nil || snapshot.HTTP.Method != "POST" || snapshot.HTTP.ResponseStatus != 200 || !snapshot.HTTP.QueryPresent || snapshot.HTTP.QueryKeyCount != 2 {
		t.Fatalf("HTTP behavior features missing: %+v", snapshot.HTTP)
	}
	wantShapes := []string{"literal", "literal", "numeric", "uuid", "hex"}
	if snapshot.HTTP.PathSegmentCount != len(wantShapes) || strings.Join(snapshot.HTTP.PathSegmentShapes, ",") != strings.Join(wantShapes, ",") {
		t.Fatalf("unexpected path shape: %+v", snapshot.HTTP)
	}
	if snapshot.HTTP.ResponseContentType != "text/html" || snapshot.HTTP.ServerHeaderSHA256 == "" || snapshot.HTTP.ResponseBodySHA256 == "" || !snapshot.HTTP.ResponseBodyHashIsComplete {
		t.Fatalf("HTTP fingerprints missing or not normalized: %+v", snapshot.HTTP)
	}
	if snapshot.TCP == nil || snapshot.TCP.ResponseSHA256 == "" || !snapshot.TCP.Failed || snapshot.TCP.TLSVersion != "TLS_1.3" || snapshot.TCP.TLSALPN != "http/1.1" {
		t.Fatalf("TCP/TLS behavior features missing: %+v", snapshot.TCP)
	}
	if snapshot.Asset == nil || snapshot.Asset.PageTitleSHA256 == "" || len(snapshot.Asset.TechnologiesSHA256) != 1 || snapshot.Asset.RelatedServiceCount != 1 {
		t.Fatalf("asset fingerprints missing: %+v", snapshot.Asset)
	}

	encoded := string(first)
	for _, raw := range []string{
		"secret-host.invalid", "url-user", "url-password", "api/orders/42", "query-secret", "query-value", "request-secret",
		"cookie-secret", "request-body-secret", "response-body-secret", "response-cookie-secret", "location-secret",
		"realm-secret", "subject-secret", "issuer-secret", "private.internal.invalid", "service-name-secret", "page-title-secret",
		"technology-secret", "192.0.2.44", "error-details-secret", "Cowrie 1.0", "PHP/8.3",
	} {
		if strings.Contains(encoded, raw) {
			t.Errorf("feature snapshot contains raw evidence value %q", raw)
		}
	}
	if strings.Contains(encoded, `"decision"`) || strings.Contains(encoded, `"classification"`) {
		t.Fatalf("feature snapshot must not contain an online verdict: %s", encoded)
	}
}

func TestTargetHoneypotFeatureSnapshotAcceptsBoundedUnlistedProtocol(t *testing.T) {
	t.Parallel()
	signal := agent.TargetHoneypotSignal{
		TaskID: 41, IntentID: 72, AssetID: 9, Port: 5683, Scheme: "tcp",
		ApplicationProtocol: " CoAP v2/custom ", Signal: "service_observation", Confidence: "low",
	}
	encoded, err := targetHoneypotFeatureSnapshot("worker", signal, nil)
	if err != nil {
		t.Fatalf("create feature snapshot for an unlisted protocol: %v", err)
	}
	var snapshot targetHoneypotFeatureVector
	if err := json.Unmarshal(encoded, &snapshot); err != nil {
		t.Fatalf("decode feature snapshot: %v", err)
	}
	if snapshot.Endpoint.ApplicationProtocol != "coap_v2/custom" {
		t.Fatalf("application protocol=%q, want normalized generic token", snapshot.Endpoint.ApplicationProtocol)
	}

	signal.ApplicationProtocol = "redis://user:secret@host"
	encoded, err = targetHoneypotFeatureSnapshot("worker", signal, nil)
	if err != nil {
		t.Fatalf("unsafe optional protocol metadata should not reject the snapshot: %v", err)
	}
	if strings.Contains(string(encoded), "secret") || strings.Contains(string(encoded), "host") {
		t.Fatalf("unsafe protocol metadata was persisted: %s", encoded)
	}
	snapshot = targetHoneypotFeatureVector{}
	if err := json.Unmarshal(encoded, &snapshot); err != nil {
		t.Fatalf("decode sanitized feature snapshot: %v", err)
	}
	if snapshot.Endpoint.ApplicationProtocol != "" {
		t.Fatalf("unsafe protocol metadata should be omitted, got %q", snapshot.Endpoint.ApplicationProtocol)
	}
}

func TestTargetHoneypotFeatureHeaderNamesAreSortedAndBounded(t *testing.T) {
	t.Parallel()
	got := targetHoneypotFeatureHeaderNames(map[string]string{
		"X-Test": "value", "authorization": "secret", "Cookie": "secret", "Bad Header": "ignored",
	})
	if strings.Join(got, ",") != "authorization,cookie,x-test" {
		t.Fatalf("unexpected request header features: %#v", got)
	}
	if got := targetHoneypotFeatureProtocolToken("TLS 1.3", 32); got != "TLS_1.3" {
		t.Fatalf("TLS version token=%q", got)
	}
}

func TestTargetHoneypotFeatureBodyStructureMatchesDynamicJSONAndHTML(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name        string
		contentType string
		first       string
		second      string
	}{
		{
			name:        "json values",
			contentType: "application/json",
			first:       `{"session":"abc123","user":{"id":101,"name":"alice"},"state":"running"}`,
			second:      `{"session":"xyz789","user":{"id":902,"name":"bob"},"state":"done"}`,
		},
		{
			name:        "html text and attributes",
			contentType: "text/html",
			first:       `<html><head><title>alpha</title></head><body><form action="/a"><input name="user" value="alice"><button>enter</button></form></body></html>`,
			second:      `<html><head><title>beta</title></head><body><form action="/b"><input name="user" value="bob"><button>continue</button></form></body></html>`,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			first := targetHoneypotFeatureHTTPBodyForTest(t, test.contentType, test.first)
			second := targetHoneypotFeatureHTTPBodyForTest(t, test.contentType, test.second)
			firstHash := first.HTTP.ResponseBodyStructureSHA256
			secondHash := second.HTTP.ResponseBodyStructureSHA256
			if firstHash == "" || firstHash != secondHash {
				t.Fatalf("dynamic values changed structural signature: first=%q second=%q", firstHash, secondHash)
			}
			if first.HTTP.ResponseBodySHA256 == second.HTTP.ResponseBodySHA256 {
				t.Fatal("exact body fingerprints unexpectedly matched for different bodies")
			}
			kinds, score := targetHoneypotFeatureSnapshotSimilarity(*first, *second)
			if score < 3 || !containsTestString(kinds, "http.response_body_structure_match") {
				t.Fatalf("dynamic body structure was not reusable: kinds=%v score=%d", kinds, score)
			}
			encoded, err := json.Marshal(first)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(encoded), test.first) || strings.Contains(string(encoded), "alice") || strings.Contains(string(encoded), "abc123") {
				t.Fatalf("feature snapshot retained raw response values: %s", encoded)
			}
		})
	}
}

func TestTargetHoneypotFeatureBodyStructureSeparatesJSONShapes(t *testing.T) {
	t.Parallel()
	first := targetHoneypotFeatureHTTPBodyForTest(t, "application/json", `{"session":"abc123","user":{"id":101,"name":"alice"}}`)
	second := targetHoneypotFeatureHTTPBodyForTest(t, "application/json", `{"session":"xyz789","users":[{"id":902,"name":"bob"}]}`)
	if first.HTTP.ResponseBodyStructureSHA256 == "" || second.HTTP.ResponseBodyStructureSHA256 == "" {
		t.Fatal("JSON structure signature was not generated")
	}
	if first.HTTP.ResponseBodyStructureSHA256 == second.HTTP.ResponseBodyStructureSHA256 {
		t.Fatal("different JSON key and nesting shapes received the same signature")
	}
}

func TestTargetHoneypotHTMLStructureSimilarityIsWeakAndPrivacyPreserving(t *testing.T) {
	t.Parallel()
	first := targetHoneypotFeatureHTTPBodyForTest(t, "text/html", `<html><head><title>alpha</title></head><body><main class="wrap"><form action="/first"><input type="text" name="user"><button>enter</button></form></main></body></html>`)
	second := targetHoneypotFeatureHTTPBodyForTest(t, "text/html", `<html><head><title>beta</title></head><body><main id="wrap"><form action="/second"><input type="password" name="user"><button>open</button></form><footer data-status="ready">status</footer></main></body></html>`)
	if first.HTTP.ResponseBodyStructureSHA256 == "" || first.HTTP.ResponseBodyStructureSHA256 == second.HTTP.ResponseBodyStructureSHA256 {
		t.Fatal("slightly different HTML structures should not share the exact structure fingerprint")
	}
	if len(first.HTTP.ResponseBodyStructureTokensSHA256) < 5 || len(second.HTTP.ResponseBodyStructureTokensSHA256) < 5 {
		t.Fatal("bounded HTML structure tokens were not extracted")
	}
	for _, token := range append(first.HTTP.ResponseBodyStructureTokensSHA256, second.HTTP.ResponseBodyStructureTokensSHA256...) {
		if !validTargetHoneypotSHA256(token) {
			t.Fatalf("HTML structure token is not a SHA-256 fingerprint: %q", token)
		}
	}
	kinds, score := targetHoneypotFeatureSnapshotSimilarity(*first, *second)
	if !containsTestString(kinds, "http.response_body_structure_similar") || containsTestString(kinds, "http.response_body_structure_match") || score < 4 {
		t.Fatalf("near-match did not produce only a weak structure clue plus same exchange context: kinds=%v score=%d", kinds, score)
	}
	if !targetHoneypotReviewedFeatureHasAnchor(kinds) {
		t.Fatalf("HTML near-match plus matching status and MIME type should be usable for reviewed-case retrieval: %v", kinds)
	}

	unrelated := targetHoneypotFeatureHTTPBodyForTest(t, "text/html", `<html><body><article><table><tr><td><pre>other</pre></td></tr></table></article></body></html>`)
	if targetHoneypotFeatureHashListsSimilar(first.HTTP.ResponseBodyStructureTokensSHA256, unrelated.HTTP.ResponseBodyStructureTokensSHA256) {
		t.Fatal("different HTML structures were treated as a near-match")
	}
	encoded, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"alpha", "/first", "/second", "enter", "open"} {
		if strings.Contains(string(encoded), value) {
			t.Fatalf("raw HTML content leaked into structure features: %s", encoded)
		}
	}
}

func TestTargetHoneypotReviewedFeatureRequiresReusableAnchor(t *testing.T) {
	t.Parallel()
	if targetHoneypotReviewedFeatureHasAnchor([]string{"http.response_header_shape_similar", "http.content_type_match"}) {
		t.Fatal("generic header and content-type overlap alone qualified a reviewed sample")
	}
	if !targetHoneypotReviewedFeatureHasAnchor([]string{"http.response_body_structure_match"}) {
		t.Fatal("dynamic body structure did not qualify as a reusable feature anchor")
	}
	if targetHoneypotReviewedFeatureHasAnchor([]string{"http.response_body_structure_similar"}) {
		t.Fatal("HTML near-match alone qualified as a reviewed sample anchor")
	}
	if targetHoneypotReviewedFeatureHasAnchor([]string{"http.response_body_structure_similar", "http.response_status_match"}) ||
		targetHoneypotReviewedFeatureHasAnchor([]string{"http.response_body_structure_similar", "http.content_type_match"}) {
		t.Fatal("HTML near-match qualified without both matching status and MIME type")
	}
	if !targetHoneypotReviewedFeatureHasAnchor([]string{"http.response_body_structure_similar", "http.response_status_match", "http.content_type_match"}) {
		t.Fatal("HTML near-match with matching status and MIME type was not recognized as a composite anchor")
	}
}

func targetHoneypotFeatureHTTPBodyForTest(t *testing.T, contentType, body string) *targetHoneypotFeatureVector {
	t.Helper()
	port := 8080
	risk := &db.TaskTargetHoneypot{
		ID: 1, TaskID: 2, Port: &port, Scheme: "http",
		Signal: "service_observation", Confidence: "low",
	}
	summary, err := targetHoneypotLLMSummaryForRisk(risk, &targetHoneypotAssessmentEvidence{
		TargetURL: "http://target.example.test/", RequestMethod: "GET", ResponseStatus: 200,
		ResponseHeaders: map[string][]string{"Content-Type": {contentType}}, ResponseBody: []byte(body),
	})
	if err != nil {
		t.Fatal(err)
	}
	snapshot := targetHoneypotFeatureSnapshotFromSummary(summary)
	if snapshot == nil || snapshot.HTTP == nil {
		t.Fatal("response did not produce HTTP feature snapshot")
	}
	return snapshot
}

func TestTargetHoneypotReviewedFeatureMatchesAcrossPorts(t *testing.T) {
	t.Parallel()
	port := 10000
	risk := &db.TaskTargetHoneypot{
		ID: 1, TaskID: 2, Port: &port, Scheme: "http",
		Signal: "service_observation", Confidence: "low",
	}
	evidence := &targetHoneypotAssessmentEvidence{
		TargetURL: "http://target.example.test/", RequestMethod: "GET",
		ResponseStatus: 200, ResponseHeaders: map[string][]string{
			"Content-Type": {"text/html; charset=utf-8"}, "Server": {"generic-server"},
		},
		ResponseBody: []byte("same normalized behavior"),
	}
	current, err := targetHoneypotLLMSummaryForRisk(risk, evidence)
	if err != nil {
		t.Fatal(err)
	}
	baseSnapshot := targetHoneypotFeatureSnapshotFromSummary(current)
	if baseSnapshot == nil {
		t.Fatal("current summary did not produce a reusable feature snapshot")
	}
	baseSnapshot.Endpoint.Port = 9200
	baseSnapshot.Source = "planner"
	baseSnapshot.Signal = "inconsistent_service"
	baseSnapshot.Confidence = "high"
	firstPortSnapshot, err := json.Marshal([]targetHoneypotFeatureVector{*baseSnapshot})
	if err != nil {
		t.Fatal(err)
	}
	kinds, score := targetHoneypotReviewedFeatureMatches(current, firstPortSnapshot)
	if score < 5 || !containsTestString(kinds, "http.response_body_fingerprint_match") {
		t.Fatalf("matching behavior was not found across ports: kinds=%v score=%d", kinds, score)
	}

	baseSnapshot.Endpoint.Port = port
	secondPortSnapshot, err := json.Marshal([]targetHoneypotFeatureVector{*baseSnapshot})
	if err != nil {
		t.Fatal(err)
	}
	kindsSamePort, scoreSamePort := targetHoneypotReviewedFeatureMatches(current, secondPortSnapshot)
	if scoreSamePort != score || !reflect.DeepEqual(kindsSamePort, kinds) {
		t.Fatalf("port changed feature similarity: different-port=%v/%d same-port=%v/%d", kinds, score, kindsSamePort, scoreSamePort)
	}

	baseSnapshot.SchemaVersion = 1
	legacySnapshot, err := json.Marshal([]targetHoneypotFeatureVector{*baseSnapshot})
	if err != nil {
		t.Fatal(err)
	}
	if kinds, score := targetHoneypotReviewedFeatureMatches(current, legacySnapshot); score != scoreSamePort || !reflect.DeepEqual(kinds, kindsSamePort) {
		t.Fatalf("legacy v1 snapshot was not reused: kinds=%v score=%d", kinds, score)
	}

	baseSnapshot.SchemaVersion = 2
	legacyV2Snapshot, err := json.Marshal([]targetHoneypotFeatureVector{*baseSnapshot})
	if err != nil {
		t.Fatal(err)
	}
	if kinds, score := targetHoneypotReviewedFeatureMatches(current, legacyV2Snapshot); score != scoreSamePort || !reflect.DeepEqual(kinds, kindsSamePort) {
		t.Fatalf("legacy v2 snapshot was not reused: kinds=%v score=%d", kinds, score)
	}

	baseSnapshot.SchemaVersion = 3
	legacyV3Snapshot, err := json.Marshal([]targetHoneypotFeatureVector{*baseSnapshot})
	if err != nil {
		t.Fatal(err)
	}
	if kinds, score := targetHoneypotReviewedFeatureMatches(current, legacyV3Snapshot); score != scoreSamePort || !reflect.DeepEqual(kinds, kindsSamePort) {
		t.Fatalf("legacy v3 snapshot was not reused: kinds=%v score=%d", kinds, score)
	}

	baseSnapshot.SchemaVersion = 5
	unsupportedSnapshot, err := json.Marshal([]targetHoneypotFeatureVector{*baseSnapshot})
	if err != nil {
		t.Fatal(err)
	}
	if kinds, score := targetHoneypotReviewedFeatureMatches(current, unsupportedSnapshot); score != 0 || len(kinds) != 0 {
		t.Fatalf("unsupported feature version was used: kinds=%v score=%d", kinds, score)
	}

	risk.ApplicationProtocol = "redis"
	protocolSummary, err := targetHoneypotLLMSummaryForRisk(risk)
	if err != nil {
		t.Fatal(err)
	}
	protocolOnly := targetHoneypotFeatureVector{
		SchemaVersion: targetHoneypotFeatureSchemaVersion,
		Endpoint:      targetHoneypotFeatureEndpoint{Scheme: "http", ApplicationProtocol: "redis"},
	}
	protocolOnlyJSON, err := json.Marshal([]targetHoneypotFeatureVector{protocolOnly})
	if err != nil {
		t.Fatal(err)
	}
	if kinds, score := targetHoneypotReviewedFeatureMatches(protocolSummary, protocolOnlyJSON); score != 0 || len(kinds) != 0 {
		t.Fatalf("protocol-only example was treated as learned similarity: kinds=%v score=%d", kinds, score)
	}
}

func TestTargetHoneypotSetCookieShapesOmitCookieValues(t *testing.T) {
	t.Parallel()
	firstValue := "abcdef0123456789abcdef0123456789"
	secondValue := "0123456789abcdef0123456789abcdef"
	first := targetHoneypotSetCookieShapes(map[string][]string{
		"Set-Cookie": {"session=" + firstValue + "; Path=/private; HttpOnly; Secure; SameSite=Lax"},
	})
	second := targetHoneypotSetCookieShapes(map[string][]string{
		"set-cookie": {"session=" + secondValue + "; Path=/different; Secure; SameSite=Strict; HttpOnly"},
	})
	if !reflect.DeepEqual(first, second) || len(first) != 1 {
		t.Fatalf("randomized cookie values or attribute values changed the structural feature: first=%v second=%v", first, second)
	}
	if first[0] != "value=hex:32-63;attrs=httponly,path,samesite,secure;other_attributes=0" {
		t.Fatalf("unexpected cookie shape: %q", first[0])
	}
	encoded, err := json.Marshal(first)
	if err != nil {
		t.Fatalf("marshal cookie shape: %v", err)
	}
	if strings.Contains(string(encoded), firstValue) || strings.Contains(string(encoded), secondValue) ||
		strings.Contains(string(encoded), "/private") || strings.Contains(string(encoded), "/different") {
		t.Fatalf("cookie values or attribute values leaked into the feature: %s", encoded)
	}
	if !validTargetHoneypotSetCookieShape(first[0]) ||
		validTargetHoneypotSetCookieShape("value=hex:32-63;attrs=instruction;other_attributes=0") {
		t.Fatal("cookie shape validation accepted an unsafe or malformed value")
	}
}

func TestTargetHoneypotCookieShapeIsWeakAndNotAnAnchor(t *testing.T) {
	t.Parallel()
	makeSnapshot := func(cookie string) *targetHoneypotFeatureVector {
		port := 18001
		risk := &db.TaskTargetHoneypot{
			ID: 1, TaskID: 2, Port: &port, Scheme: "http",
			Signal: "service_observation", Confidence: "low",
		}
		summary, err := targetHoneypotLLMSummaryForRisk(risk, &targetHoneypotAssessmentEvidence{
			TargetURL: "http://target.example.test/", RequestMethod: "GET", ResponseStatus: 200,
			ResponseHeaders: map[string][]string{
				"Set-Cookie":   {cookie},
				"Content-Type": {"text/plain"},
			},
			ResponseBody: []byte("same body"),
		})
		if err != nil {
			t.Fatalf("create cookie assessment summary: %v", err)
		}
		return targetHoneypotFeatureSnapshotFromSummary(summary)
	}

	first := makeSnapshot("sid=abcdef0123456789abcdef0123456789; HttpOnly; Secure")
	second := makeSnapshot("sid=0123456789abcdef0123456789abcdef; Secure; HttpOnly")
	if first == nil || second == nil || first.HTTP == nil || second.HTTP == nil ||
		!reflect.DeepEqual(first.HTTP.SetCookieShapeSHA256, second.HTTP.SetCookieShapeSHA256) {
		t.Fatal("randomized cookie values did not produce a reusable hashed shape")
	}
	encoded, err := json.Marshal(first)
	if err != nil {
		t.Fatalf("marshal reusable features: %v", err)
	}
	if strings.Contains(string(encoded), "abcdef0123456789abcdef0123456789") {
		t.Fatalf("raw cookie value was persisted: %s", encoded)
	}

	onlyCookie := func(source targetHoneypotFeatureVector) targetHoneypotFeatureVector {
		return targetHoneypotFeatureVector{HTTP: &targetHoneypotHTTPFeatureSnapshot{
			SetCookieShapeSHA256: source.HTTP.SetCookieShapeSHA256,
		}}
	}
	kinds, score := targetHoneypotFeatureSnapshotSimilarity(onlyCookie(*first), onlyCookie(*second))
	if score != 1 || !containsTestString(kinds, "http.set_cookie_shape_match") ||
		targetHoneypotReviewedFeatureHasAnchor(kinds) {
		t.Fatalf("cookie shape must remain weak and non-anchor: kinds=%v score=%d", kinds, score)
	}
}

func TestTargetHoneypotFeatureListOverlapUsesUniqueValues(t *testing.T) {
	if targetHoneypotFeatureStringListsOverlap([]string{"server", "server", "server"}, []string{"server", "server"}) {
		t.Fatal("duplicate values must not satisfy the minimum distinct overlap")
	}
	if !targetHoneypotFeatureStringListsOverlap([]string{"server", "content-type"}, []string{"server", "content-type"}) {
		t.Fatal("matching distinct values should overlap")
	}
}

func containsTestString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
