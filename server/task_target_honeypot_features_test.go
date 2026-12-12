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
	var snapshot targetHoneypotFeatureSnapshotV1
	if err := json.Unmarshal(first, &snapshot); err != nil {
		t.Fatalf("decode feature snapshot: %v", err)
	}
	if snapshot.SchemaVersion != 1 || snapshot.Source != "worker" || snapshot.Signal != "inconsistent_service" || snapshot.Confidence != "medium" {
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
	var snapshot targetHoneypotFeatureSnapshotV1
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
	snapshot = targetHoneypotFeatureSnapshotV1{}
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
	firstPortSnapshot, err := json.Marshal([]targetHoneypotFeatureSnapshotV1{*baseSnapshot})
	if err != nil {
		t.Fatal(err)
	}
	kinds, score := targetHoneypotReviewedFeatureMatches(current, firstPortSnapshot)
	if score < 5 || !containsTestString(kinds, "http.response_body_fingerprint_match") {
		t.Fatalf("matching behavior was not found across ports: kinds=%v score=%d", kinds, score)
	}

	baseSnapshot.Endpoint.Port = port
	secondPortSnapshot, err := json.Marshal([]targetHoneypotFeatureSnapshotV1{*baseSnapshot})
	if err != nil {
		t.Fatal(err)
	}
	kindsSamePort, scoreSamePort := targetHoneypotReviewedFeatureMatches(current, secondPortSnapshot)
	if scoreSamePort != score || !reflect.DeepEqual(kindsSamePort, kinds) {
		t.Fatalf("port changed feature similarity: different-port=%v/%d same-port=%v/%d", kinds, score, kindsSamePort, scoreSamePort)
	}

	baseSnapshot.SchemaVersion = 2
	unsupportedSnapshot, err := json.Marshal([]targetHoneypotFeatureSnapshotV1{*baseSnapshot})
	if err != nil {
		t.Fatal(err)
	}
	if kinds, score := targetHoneypotReviewedFeatureMatches(current, unsupportedSnapshot); score != 0 || len(kinds) != 0 {
		t.Fatalf("unsupported feature version was used: kinds=%v score=%d", kinds, score)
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
