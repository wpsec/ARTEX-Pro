package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"mime"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/wpsec/ARTEX-local/agent"
	"github.com/wpsec/ARTEX-local/db"
)

const (
	targetHoneypotFeatureVersion       = "v1"
	targetHoneypotFeatureHashByteLimit = 64 << 10
	targetHoneypotFeatureHeaderLimit   = 64
	targetHoneypotFeatureListLimit     = 64
)

type targetHoneypotFeatureSnapshotV1 struct {
	SchemaVersion int                                 `json:"schema_version"`
	Source        string                              `json:"source"`
	Signal        string                              `json:"signal"`
	Confidence    string                              `json:"confidence"`
	Endpoint      targetHoneypotFeatureEndpoint       `json:"endpoint"`
	HTTP          *targetHoneypotHTTPFeatureSnapshot  `json:"http,omitempty"`
	TCP           *targetHoneypotTCPFeatureSnapshot   `json:"tcp,omitempty"`
	Asset         *targetHoneypotAssetFeatureSnapshot `json:"asset,omitempty"`
}

type targetHoneypotFeatureEndpoint struct {
	Port                int    `json:"port"`
	Scheme              string `json:"scheme"`
	ApplicationProtocol string `json:"application_protocol,omitempty"`
}

type targetHoneypotHTTPFeatureSnapshot struct {
	Attempted                  bool     `json:"attempted"`
	Failed                     bool     `json:"failed"`
	Method                     string   `json:"method,omitempty"`
	PathSegmentCount           int      `json:"path_segment_count"`
	PathSegmentShapes          []string `json:"path_segment_shapes,omitempty"`
	PathHasTrailingSlash       bool     `json:"path_has_trailing_slash"`
	QueryPresent               bool     `json:"query_present"`
	QueryKeyCount              int      `json:"query_key_count"`
	RequestBodyBytes           int      `json:"request_body_bytes"`
	RequestHeaderNames         []string `json:"request_header_names,omitempty"`
	ResponseStatus             int      `json:"response_status,omitempty"`
	ResponseHeaderNames        []string `json:"response_header_names,omitempty"`
	ResponseContentType        string   `json:"response_content_type,omitempty"`
	ResponseLocationPresent    bool     `json:"response_location_present"`
	ResponseBodyBytes          int      `json:"response_body_bytes"`
	ResponseBodySHA256         string   `json:"response_body_sha256,omitempty"`
	ResponseBodyHashIsComplete bool     `json:"response_body_hash_is_complete"`
	ServerHeaderSHA256         string   `json:"server_header_sha256,omitempty"`
	PoweredByHeaderSHA256      string   `json:"powered_by_header_sha256,omitempty"`
	AuthChallengeSchemes       []string `json:"auth_challenge_schemes,omitempty"`
}

type targetHoneypotTCPFeatureSnapshot struct {
	Available        bool   `json:"available"`
	ProbeKind        string `json:"probe_kind,omitempty"`
	ResponseBytes    int    `json:"response_bytes"`
	ResponseSHA256   string `json:"response_sha256,omitempty"`
	ResponseHashFull bool   `json:"response_hash_is_complete"`
	Failed           bool   `json:"failed"`
	TLSVersion       string `json:"tls_version,omitempty"`
	TLSCipherSuite   string `json:"tls_cipher_suite,omitempty"`
	TLSALPN          string `json:"tls_alpn,omitempty"`
	TLSCertSHA256    string `json:"tls_certificate_sha256,omitempty"`
}

type targetHoneypotAssetFeatureSnapshot struct {
	AssetTypeSHA256        string   `json:"asset_type_sha256,omitempty"`
	ServiceTypeSHA256      string   `json:"service_type_sha256,omitempty"`
	ServiceNameSHA256      string   `json:"service_name_sha256,omitempty"`
	PageTitleSHA256        string   `json:"page_title_sha256,omitempty"`
	FaviconMMH3            string   `json:"favicon_mmh3,omitempty"`
	TechnologyCount        int      `json:"technology_count"`
	TechnologiesSHA256     []string `json:"technology_sha256,omitempty"`
	OpenServiceCount       int      `json:"open_service_count"`
	OpenServicesSHA256     string   `json:"open_services_sha256,omitempty"`
	RelatedServiceCount    int      `json:"related_service_count"`
	RelatedFactCount       int      `json:"related_fact_count"`
	RelatedActivityCount   int      `json:"related_activity_count"`
	ObservedHTTPStatus     int      `json:"observed_http_status,omitempty"`
	ObservedHTTPContentLen int64    `json:"observed_http_content_length,omitempty"`
}

func targetHoneypotFeatureSnapshot(source string, signal agent.TargetHoneypotSignal, evidence *targetHoneypotAssessmentEvidence) ([]byte, error) {
	source = strings.ToLower(strings.TrimSpace(source))
	signal.Signal = strings.ToLower(strings.TrimSpace(signal.Signal))
	signal.Confidence = strings.ToLower(strings.TrimSpace(signal.Confidence))
	signal.Scheme = strings.ToLower(strings.TrimSpace(signal.Scheme))
	signal.ApplicationProtocol = strings.ToLower(strings.TrimSpace(signal.ApplicationProtocol))
	if signal.Scheme == "" {
		signal.Scheme = "unknown"
	}
	if signal.TaskID <= 0 || signal.IntentID <= 0 || signal.AssetID <= 0 ||
		!validTargetHoneypotFeatureLabel(source, "operator", "detector", "worker", "planner", "aggregator") ||
		!validTargetHoneypotFeatureLabel(signal.Signal, "deception_fingerprint", "interaction_trap", "inconsistent_service", "malicious_file_delivery", "service_observation", "corroborated_behavior", "operator_review") ||
		!validTargetHoneypotFeatureLabel(signal.Confidence, "low", "medium", "high") || signal.Port < 0 || signal.Port > 65535 {
		return nil, db.ErrTaskTargetHoneypotInvalid
	}
	if !validTargetHoneypotFeatureLabel(signal.Scheme, "http", "https", "tcp", "unknown") ||
		!validTargetHoneypotFeatureLabel(signal.ApplicationProtocol, "", "redis", "mysql", "postgresql", "mongodb", "mssql", "ssh", "smtp", "ftp", "telnet", "dns", "ldap", "amqp", "memcached", "kafka", "mqtt") {
		return nil, db.ErrTaskTargetHoneypotInvalid
	}

	snapshot := targetHoneypotFeatureSnapshotV1{
		SchemaVersion: 1,
		Source:        source,
		Signal:        signal.Signal,
		Confidence:    signal.Confidence,
		Endpoint: targetHoneypotFeatureEndpoint{
			Port: signal.Port, Scheme: signal.Scheme, ApplicationProtocol: signal.ApplicationProtocol,
		},
	}
	if evidence != nil {
		if features := targetHoneypotHTTPFeatures(evidence); features != nil {
			snapshot.HTTP = features
		}
		if features := targetHoneypotTCPFeatures(evidence); features != nil {
			snapshot.TCP = features
		}
		if features := targetHoneypotAssetFeatures(evidence); features != nil {
			snapshot.Asset = features
		}
	}
	return json.Marshal(snapshot)
}

func validTargetHoneypotFeatureLabel(value string, allowed ...string) bool {
	for _, candidate := range allowed {
		if value == candidate {
			return true
		}
	}
	return false
}

func targetHoneypotHTTPFeatures(evidence *targetHoneypotAssessmentEvidence) *targetHoneypotHTTPFeatureSnapshot {
	if !evidence.HTTPProbeAttempted && !evidence.HTTPProbeFailed && evidence.TargetURL == "" && evidence.ResponseStatus == 0 && len(evidence.ResponseHeaders) == 0 && len(evidence.ResponseBody) == 0 {
		return nil
	}
	features := &targetHoneypotHTTPFeatureSnapshot{
		Attempted:                  evidence.HTTPProbeAttempted,
		Failed:                     evidence.HTTPProbeFailed,
		Method:                     targetHoneypotFeatureMethod(evidence.RequestMethod),
		RequestBodyBytes:           len(evidence.RequestBody),
		RequestHeaderNames:         targetHoneypotFeatureHeaderNames(evidence.RequestHeaders),
		ResponseStatus:             evidence.ResponseStatus,
		ResponseHeaderNames:        targetHoneypotFeatureResponseHeaderNames(evidence.ResponseHeaders),
		ResponseContentType:        targetHoneypotFeatureContentType(evidence.ResponseHeaders),
		ResponseLocationPresent:    targetHoneypotFeatureHasHeader(evidence.ResponseHeaders, "location"),
		ResponseBodyBytes:          len(evidence.ResponseBody),
		ResponseBodyHashIsComplete: !evidence.ResponseBodyTruncated && len(evidence.ResponseBody) <= targetHoneypotFeatureHashByteLimit,
		ServerHeaderSHA256:         targetHoneypotFeatureHeaderValueHash(evidence.ResponseHeaders, "server"),
		PoweredByHeaderSHA256:      targetHoneypotFeatureHeaderValueHash(evidence.ResponseHeaders, "x-powered-by"),
		AuthChallengeSchemes:       targetHoneypotFeatureAuthSchemes(evidence.ResponseHeaders),
	}
	if len(evidence.ResponseBody) > 0 {
		features.ResponseBodySHA256 = targetHoneypotFeatureBytesHash(evidence.ResponseBody)
	}
	if targetURL, err := url.Parse(strings.TrimSpace(evidence.TargetURL)); err == nil {
		path := targetURL.Path
		features.PathHasTrailingSlash = len(path) > 1 && strings.HasSuffix(path, "/")
		for _, segment := range strings.Split(strings.Trim(path, "/"), "/") {
			if segment == "" {
				continue
			}
			features.PathSegmentCount++
			features.PathSegmentShapes = append(features.PathSegmentShapes, targetHoneypotPathSegmentShape(segment))
		}
		query := targetURL.Query()
		features.QueryPresent = targetURL.RawQuery != ""
		features.QueryKeyCount = len(query)
	}
	return features
}

func targetHoneypotTCPFeatures(evidence *targetHoneypotAssessmentEvidence) *targetHoneypotTCPFeatureSnapshot {
	if !evidence.TCPProbeAvailable && evidence.TCPProbeKind == "" && len(evidence.TCPProbeResponse) == 0 && evidence.TCPProbeError == "" && evidence.TCPProbeTLS == nil {
		return nil
	}
	features := &targetHoneypotTCPFeatureSnapshot{
		Available: evidence.TCPProbeAvailable, ProbeKind: targetHoneypotFeatureSafeToken(evidence.TCPProbeKind, 64),
		ResponseBytes: len(evidence.TCPProbeResponse), ResponseHashFull: !evidence.TCPProbeTruncated && len(evidence.TCPProbeResponse) <= targetHoneypotFeatureHashByteLimit,
		Failed: evidence.TCPProbeError != "",
	}
	if len(evidence.TCPProbeResponse) > 0 {
		features.ResponseSHA256 = targetHoneypotFeatureBytesHash(evidence.TCPProbeResponse)
	}
	if tls := evidence.TCPProbeTLS; tls != nil {
		features.TLSVersion = targetHoneypotFeatureProtocolToken(tls.Version, 32)
		features.TLSCipherSuite = targetHoneypotFeatureProtocolToken(tls.CipherSuite, 64)
		features.TLSALPN = targetHoneypotFeatureProtocolToken(tls.ALPN, 64)
		features.TLSCertSHA256 = targetHoneypotFeatureFingerprint(tls.SHA256Fingerprint)
	}
	return features
}

func targetHoneypotAssetFeatures(evidence *targetHoneypotAssessmentEvidence) *targetHoneypotAssetFeatureSnapshot {
	asset := evidence.Asset
	if asset == nil && len(evidence.RelatedServices) == 0 && len(evidence.RelatedFacts) == 0 && len(evidence.RelatedActivity) == 0 {
		return nil
	}
	features := &targetHoneypotAssetFeatureSnapshot{
		RelatedServiceCount: len(evidence.RelatedServices), RelatedFactCount: len(evidence.RelatedFacts),
		RelatedActivityCount: len(evidence.RelatedActivity),
	}
	if asset == nil {
		return features
	}
	features.AssetTypeSHA256 = targetHoneypotFeatureStringHash(asset.AssetType)
	features.ServiceTypeSHA256 = targetHoneypotFeatureStringHash(asset.ServiceType)
	features.ServiceNameSHA256 = targetHoneypotFeatureStringHash(asset.ServiceName)
	features.PageTitleSHA256 = targetHoneypotFeatureStringHash(asset.PageTitle)
	features.FaviconMMH3 = targetHoneypotFeatureSafeToken(asset.FaviconMMH3, 64)
	features.TechnologyCount = len(asset.Technologies)
	features.TechnologiesSHA256 = targetHoneypotFeatureStringHashes(asset.Technologies)
	features.OpenServiceCount = len(asset.OpenServices)
	openServices := make([]string, 0, len(asset.OpenServices))
	for _, service := range asset.OpenServices {
		if service.Port > 0 && service.Port <= 65535 {
			openServices = append(openServices, strconv.Itoa(service.Port)+":"+strings.ToLower(strings.TrimSpace(service.Service)))
		}
	}
	features.OpenServicesSHA256 = targetHoneypotFeatureStringsHash(openServices)
	features.ObservedHTTPStatus = asset.HTTPStatusCode
	features.ObservedHTTPContentLen = asset.HTTPContentLength
	return features
}

func targetHoneypotFeatureHeaderNames(headers map[string]string) []string {
	values := make([]string, 0, len(headers))
	for name := range headers {
		if name = strings.ToLower(strings.TrimSpace(name)); targetHoneypotFeatureSafeToken(name, 128) != "" {
			values = append(values, name)
		}
	}
	return targetHoneypotFeatureUniqueStrings(values, targetHoneypotFeatureHeaderLimit)
}

func targetHoneypotFeatureResponseHeaderNames(headers map[string][]string) []string {
	values := make([]string, 0, len(headers))
	for name := range headers {
		if name = strings.ToLower(strings.TrimSpace(name)); targetHoneypotFeatureSafeToken(name, 128) != "" {
			values = append(values, name)
		}
	}
	return targetHoneypotFeatureUniqueStrings(values, targetHoneypotFeatureHeaderLimit)
}

func targetHoneypotFeatureHasHeader(headers map[string][]string, want string) bool {
	for name := range headers {
		if strings.EqualFold(strings.TrimSpace(name), want) {
			return true
		}
	}
	return false
}

func targetHoneypotFeatureHeaderValueHash(headers map[string][]string, want string) string {
	var values []string
	for name, entries := range headers {
		if !strings.EqualFold(strings.TrimSpace(name), want) {
			continue
		}
		for _, value := range entries {
			if normalized := targetHoneypotFeatureNormalizeText(value); normalized != "" {
				values = append(values, normalized)
			}
		}
	}
	return targetHoneypotFeatureStringsHash(values)
}

func targetHoneypotFeatureContentType(headers map[string][]string) string {
	for name, values := range headers {
		if !strings.EqualFold(strings.TrimSpace(name), "content-type") {
			continue
		}
		for _, value := range values {
			mediaType, _, err := mime.ParseMediaType(value)
			if err == nil {
				return strings.ToLower(mediaType)
			}
		}
	}
	return ""
}

func targetHoneypotFeatureAuthSchemes(headers map[string][]string) []string {
	var schemes []string
	for name, values := range headers {
		if !strings.EqualFold(strings.TrimSpace(name), "www-authenticate") {
			continue
		}
		for _, value := range values {
			fields := strings.Fields(value)
			if len(fields) > 0 {
				if scheme := targetHoneypotFeatureSafeToken(fields[0], 32); scheme != "" {
					schemes = append(schemes, strings.ToLower(scheme))
				}
			}
		}
	}
	return targetHoneypotFeatureUniqueStrings(schemes, 8)
}

func targetHoneypotFeatureMethod(method string) string {
	method = strings.ToUpper(strings.TrimSpace(method))
	if len(method) == 0 || len(method) > 32 {
		return ""
	}
	return targetHoneypotFeatureSafeToken(method, 32)
}

func targetHoneypotPathSegmentShape(segment string) string {
	if targetHoneypotFeatureAllDigits(segment) {
		return "numeric"
	}
	if targetHoneypotFeatureUUID(segment) {
		return "uuid"
	}
	if len(segment) >= 8 && targetHoneypotFeatureAllHex(segment) {
		return "hex"
	}
	return "literal"
}

func targetHoneypotFeatureAllDigits(value string) bool {
	if value == "" {
		return false
	}
	for _, char := range value {
		if char < '0' || char > '9' {
			return false
		}
	}
	return true
}

func targetHoneypotFeatureAllHex(value string) bool {
	if value == "" {
		return false
	}
	for _, char := range value {
		if !(char >= '0' && char <= '9') && !(char >= 'a' && char <= 'f') && !(char >= 'A' && char <= 'F') {
			return false
		}
	}
	return true
}

func targetHoneypotFeatureUUID(value string) bool {
	if len(value) != 36 {
		return false
	}
	for index, char := range value {
		if index == 8 || index == 13 || index == 18 || index == 23 {
			if char != '-' {
				return false
			}
			continue
		}
		if !((char >= '0' && char <= '9') || (char >= 'a' && char <= 'f') || (char >= 'A' && char <= 'F')) {
			return false
		}
	}
	return true
}

func targetHoneypotFeatureSafeToken(value string, limit int) string {
	value = strings.TrimSpace(value)
	if len(value) == 0 || len(value) > limit {
		return ""
	}
	for _, char := range value {
		if !(char >= 'a' && char <= 'z') && !(char >= 'A' && char <= 'Z') && !(char >= '0' && char <= '9') && !strings.ContainsRune("!#$%&'*+-.^_`|~", char) {
			return ""
		}
	}
	return value
}

func targetHoneypotFeatureProtocolToken(value string, limit int) string {
	value = strings.Join(strings.Fields(strings.TrimSpace(value)), "_")
	if len(value) == 0 || len(value) > limit {
		return ""
	}
	for _, char := range value {
		if !(char >= 'a' && char <= 'z') && !(char >= 'A' && char <= 'Z') && !(char >= '0' && char <= '9') && !strings.ContainsRune("._/+-", char) {
			return ""
		}
	}
	return value
}

func targetHoneypotFeatureFingerprint(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if len(value) != 64 {
		return ""
	}
	if _, err := hex.DecodeString(value); err != nil {
		return ""
	}
	return value
}

func targetHoneypotFeatureBytesHash(value []byte) string {
	if len(value) > targetHoneypotFeatureHashByteLimit {
		value = value[:targetHoneypotFeatureHashByteLimit]
	}
	hash := sha256.Sum256(value)
	return hex.EncodeToString(hash[:])
}

func targetHoneypotFeatureStringHash(value string) string {
	value = targetHoneypotFeatureNormalizeText(value)
	if value == "" {
		return ""
	}
	return targetHoneypotFeatureBytesHash([]byte(value))
}

func targetHoneypotFeatureStringsHash(values []string) string {
	values = targetHoneypotFeatureUniqueStrings(values, targetHoneypotFeatureListLimit)
	if len(values) == 0 {
		return ""
	}
	return targetHoneypotFeatureStringHash(strings.Join(values, "\x00"))
}

func targetHoneypotFeatureStringHashes(values []string) []string {
	hashes := make([]string, 0, len(values))
	for _, value := range values {
		if fingerprint := targetHoneypotFeatureStringHash(value); fingerprint != "" {
			hashes = append(hashes, fingerprint)
		}
	}
	sort.Strings(hashes)
	if len(hashes) > targetHoneypotFeatureListLimit {
		hashes = hashes[:targetHoneypotFeatureListLimit]
	}
	return hashes
}

func targetHoneypotFeatureUniqueStrings(values []string, limit int) []string {
	if len(values) == 0 {
		return nil
	}
	sort.Strings(values)
	result := make([]string, 0, min(len(values), limit))
	previous := ""
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || value == previous {
			continue
		}
		result = append(result, value)
		previous = value
		if len(result) == limit {
			break
		}
	}
	return result
}

func targetHoneypotFeatureNormalizeText(value string) string {
	return strings.ToLower(strings.Join(strings.Fields(value), " "))
}

func (s *Server) persistTargetHoneypotFeatureSnapshot(taskID, riskID int64, source string, signal agent.TargetHoneypotSignal, evidence *targetHoneypotAssessmentEvidence) error {
	if s == nil || s.m == nil || s.m.pg == nil || taskID <= 0 || riskID <= 0 {
		return db.ErrTaskTargetHoneypotInvalid
	}
	if signal.TaskID != taskID {
		return db.ErrTaskTargetHoneypotInvalid
	}
	features, err := targetHoneypotFeatureSnapshot(source, signal, evidence)
	if err != nil {
		return err
	}
	_, err = s.m.pg.CreateTaskTargetHoneypotFeatureSnapshot(db.TaskTargetHoneypotFeatureSnapshotInput{
		TaskID: taskID, RiskID: riskID, IntentID: signal.IntentID,
		FeatureVersion: targetHoneypotFeatureVersion, Features: features,
	})
	return err
}

func targetHoneypotFeatureSignalForRisk(signal agent.TargetHoneypotSignal, risk *db.TaskTargetHoneypot) agent.TargetHoneypotSignal {
	if risk == nil {
		return signal
	}
	signal.TaskID = risk.TaskID
	signal.AssetID = risk.AssetID
	if risk.Port != nil {
		signal.Port = *risk.Port
	}
	signal.Scheme = risk.Scheme
	signal.ApplicationProtocol = risk.ApplicationProtocol
	return signal
}
