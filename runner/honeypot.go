package runner

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
)

// HoneypotSignal is a fixed, non-sensitive classifier result produced inside
// the Runner. It intentionally contains no target response data.
type HoneypotSignal struct {
	Signal     string `json:"signal"`
	Confidence string `json:"confidence"`
}

const honeypotBodyScanLimit = 64 << 10

// detectHTTPHoneypot requires corroborating evidence before automatically
// containing a target. A lone banner or body marker is not enough.
func detectHTTPHoneypot(header http.Header, body []byte) *HoneypotSignal {
	if explicitlyDeclaresHoneypot(header.Values("X-Honeypot")) {
		return &HoneypotSignal{Signal: "deception_fingerprint", Confidence: "high"}
	}

	server := strings.ToLower(header.Get("Server"))
	if len(body) > honeypotBodyScanLimit {
		body = body[:honeypotBodyScanLimit]
	}
	bodyText := strings.ToLower(string(body))
	for _, product := range knownHoneypotProducts {
		if strings.Contains(server, product) && strings.Contains(bodyText, product) {
			return &HoneypotSignal{Signal: "deception_fingerprint", Confidence: "high"}
		}
	}
	if isTextResponse(header.Get("Content-Type")) && containsSerializedArtifactLure(bodyText) {
		return &HoneypotSignal{Signal: "interaction_trap", Confidence: "medium"}
	}
	if inconsistentHTTPService(header, body) {
		return &HoneypotSignal{Signal: "inconsistent_service", Confidence: "medium"}
	}
	return nil
}

// These combinations were observed on isolated decoy services. They remain
// review signals because a reverse proxy or a deliberately masked service can
// also return inconsistent metadata.
func inconsistentHTTPService(header http.Header, body []byte) bool {
	text := strings.ToLower(string(body))
	if strings.EqualFold(strings.TrimSpace(header.Get("Server")), "JSP3/2.0.14") && header.Get("Ohc-Cache-Hit") != "" {
		if digest := strings.TrimSpace(header.Get("Content-Md5")); digest != "" {
			decoded, err := base64.StdEncoding.DecodeString(digest)
			if (err != nil || len(decoded) != 16) && (strings.Contains(text, "apache tomcat/") || strings.Contains(text, "vmware esxi")) {
				return true
			}
		}
	}
	var service struct {
		Status  int     `json:"status"`
		Name    *string `json:"name"`
		Cluster string  `json:"cluster_name"`
		Tagline string  `json:"tagline"`
		Version struct {
			Number *string `json:"number"`
			Lucene string  `json:"lucene_version"`
		} `json:"version"`
	}
	if json.Unmarshal(body, &service) != nil {
		return false
	}
	return service.Status == 200 && service.Name != nil && *service.Name == "" &&
		service.Cluster == "elasticsearch" && service.Tagline == "You Know, for Search" &&
		service.Version.Number != nil && *service.Version.Number == "" && service.Version.Lucene != ""
}

func isTextResponse(contentType string) bool {
	contentType = strings.ToLower(strings.TrimSpace(contentType))
	return strings.HasPrefix(contentType, "text/") || strings.HasPrefix(contentType, "application/json")
}

func containsSerializedArtifactLure(body string) bool {
	for _, marker := range []string{".pickle", ".pkl", ".joblib", "pickle.load(", "joblib.load("} {
		if strings.Contains(body, marker) {
			return true
		}
	}
	return false
}

func explicitlyDeclaresHoneypot(values []string) bool {
	for _, value := range values {
		switch strings.ToLower(strings.TrimSpace(value)) {
		case "1", "true", "yes", "on", "enabled", "active", "honeypot":
			return true
		}
	}
	return false
}

var knownHoneypotProducts = []string{
	"adbhoney",
	"artexpot",
	"conpot",
	"dionaea",
	"elastichoney",
	"glastopf",
	"hfish",
	"heralding",
	"kippo",
	"tanner",
	"wordpot",
}
