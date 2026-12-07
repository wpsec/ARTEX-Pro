package db

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

type TaskTargetHoneypotProbeTarget struct {
	RiskID              int64
	AssetID             int64
	Host                string
	Port                int
	Scheme              string
	ApplicationProtocol string
	TargetURL           string
}

// EnsureTaskTargetHoneypotProbeCandidates turns task-authorized service inventory
// already anchored to an intent into review candidates. It also covers assets that
// were imported before automatic candidate creation was available.
func (s *AssetStore) EnsureTaskTargetHoneypotProbeCandidates(taskID, intentID int64) (int, error) {
	if s == nil || s.db == nil || taskID <= 0 || intentID <= 0 {
		return 0, fmt.Errorf("task, intent and asset store are required")
	}
	rows, err := s.db.Query(`
		SELECT asset.id, asset.type, COALESCE(asset.ip,''), COALESCE(asset.domain,''),
		       COALESCE(asset.url,''), COALESCE(asset.port,0), COALESCE(asset.service_type,''),
		       COALESCE(asset.service_name,''),
	       COALESCE((SELECT json_agg(port_entry) FROM unnest(asset.open_ports) AS ports(port_entry)), '[]'::json)
		FROM tasks task
		JOIN exploration_nodes intent
		  ON intent.id=$2 AND intent.exploration_id=task.exploration_id AND intent.kind='intent'
		JOIN exploration_anchors anchor ON anchor.node_id=intent.id
		JOIN assets asset ON asset.id=anchor.asset_id AND task.id=ANY(asset.task_ids)
		WHERE task.id=$1 AND task.deleted_at IS NULL AND task.anti_honeypot_enabled
		  AND asset.type IN ('ip','service','endpoint')
		ORDER BY asset.id`, taskID, intentID)
	if err != nil {
		return 0, err
	}
	defer rows.Close()

	pending := make([]TaskTargetHoneypotInput, 0)
	created := 0
	for rows.Next() {
		var assetID int64
		var assetType, ip, domain, assetURL, serviceType, serviceName string
		var assetPort int
		var openPortsJSON []byte
		if err := rows.Scan(&assetID, &assetType, &ip, &domain, &assetURL, &assetPort,
			&serviceType, &serviceName, &openPortsJSON); err != nil {
			return created, err
		}
		host := normalizeHoneypotTargetHost(ip)
		if host == "" {
			host = normalizeHoneypotTargetHost(domain)
		}
		if parsed, parseErr := url.Parse(strings.TrimSpace(assetURL)); parseErr == nil && parsed.Hostname() != "" {
			host = normalizeHoneypotTargetHost(parsed.Hostname())
		}
		if host == "" {
			continue
		}

		candidates := make([]TaskTargetHoneypotInput, 0)
		if assetType == "ip" {
			var openPorts []PortService
			if err := json.Unmarshal(openPortsJSON, &openPorts); err != nil {
				return created, fmt.Errorf("decode task asset open ports: %w", err)
			}
			for _, openPort := range openPorts {
				candidates = append(candidates, TaskTargetHoneypotInput{
					TaskID: taskID, AssetID: assetID, IntentID: intentID,
					Port: openPort.Port, Scheme: targetHoneypotServiceScheme("", openPort.Service),
					ApplicationProtocol: targetHoneypotApplicationProtocol("", openPort.Service),
					Source:              "worker", Signal: "service_observation", Confidence: "low",
				})
			}
		} else {
			port, scheme := assetPort, targetHoneypotServiceScheme(serviceType, serviceName)
			if parsed, parseErr := url.Parse(strings.TrimSpace(assetURL)); parseErr == nil && parsed.Hostname() != "" && (parsed.Scheme == "http" || parsed.Scheme == "https") {
				scheme = parsed.Scheme
				if parsedPort := parsed.Port(); parsedPort != "" {
					port, _ = strconv.Atoi(parsedPort)
				} else if scheme == "https" {
					port = 443
				} else {
					port = 80
				}
			}
			candidates = append(candidates, TaskTargetHoneypotInput{
				TaskID: taskID, AssetID: assetID, IntentID: intentID,
				Port: port, Scheme: scheme,
				ApplicationProtocol: targetHoneypotApplicationProtocol(serviceType, serviceName),
				Source:              "worker", Signal: "service_observation", Confidence: "low",
			})
		}
		for _, candidate := range candidates {
			if candidate.Port < 1 || candidate.Port > 65535 {
				continue
			}
			pending = append(pending, candidate)
		}
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	for _, candidate := range pending {
		_, wasCreated, err := s.db.RecordTaskTargetHoneypotCandidate(candidate)
		if err != nil {
			return created, err
		}
		if wasCreated {
			created++
		}
	}
	return created, nil
}

func targetHoneypotServiceScheme(serviceType, serviceName string) string {
	serviceType = strings.ToLower(strings.TrimSpace(serviceType))
	serviceName = strings.ToLower(strings.TrimSpace(serviceName))
	if strings.Contains(serviceName, "https") || strings.Contains(serviceName, "tls") || strings.Contains(serviceName, "ssl") {
		return "https"
	}
	if serviceType == "http" || strings.Contains(serviceName, "http") {
		return "http"
	}
	return "tcp"
}

// ListTaskTargetHoneypotProbeTargets returns only suspected engine candidates
// whose assets are anchored to the current intent.
func (s *AssetStore) ListTaskTargetHoneypotProbeTargets(taskID, intentID int64, limit int) ([]TaskTargetHoneypotProbeTarget, error) {
	if s == nil || s.db == nil || taskID <= 0 || intentID <= 0 {
		return nil, fmt.Errorf("task, intent and asset store are required")
	}
	if limit <= 0 || limit > 64 {
		limit = 64
	}
	rows, err := s.db.Query(`
		SELECT risk.id, asset.id, COALESCE(asset.url,''), COALESCE(asset.domain,''), COALESCE(asset.ip,''),
		       risk.target_port, risk.target_scheme, risk.application_protocol
		FROM tasks task
		JOIN exploration_nodes intent
		  ON intent.id=$2 AND intent.exploration_id=task.exploration_id AND intent.kind='intent'
		JOIN exploration_anchors anchor ON anchor.node_id=intent.id
		JOIN assets asset ON asset.id=anchor.asset_id AND task.id=ANY(asset.task_ids)
		JOIN task_target_honeypots risk ON risk.task_id=task.id AND risk.asset_id=asset.id
		WHERE task.id=$1 AND task.deleted_at IS NULL
		  AND task.anti_honeypot_enabled AND risk.status='suspected' AND risk.signal='service_observation'
		  AND risk.target_port BETWEEN 1 AND 65535
		  AND (intent.payload->>'target_honeypot_risk_id' IS NULL
		       OR intent.payload->>'target_honeypot_risk_id'=risk.id::text)
		ORDER BY risk.id
		LIMIT $3`, taskID, intentID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	targets := make([]TaskTargetHoneypotProbeTarget, 0)
	seen := make(map[string]struct{})
	for rows.Next() {
		var target TaskTargetHoneypotProbeTarget
		var assetURL, domain, ip string
		if err := rows.Scan(&target.RiskID, &target.AssetID, &assetURL, &domain, &ip,
			&target.Port, &target.Scheme, &target.ApplicationProtocol); err != nil {
			return nil, err
		}
		if target.Scheme != "http" && target.Scheme != "https" && target.Scheme != "tcp" {
			continue
		}
		if parsed, parseErr := url.Parse(strings.TrimSpace(assetURL)); parseErr == nil &&
			(parsed.Scheme == "http" || parsed.Scheme == "https") && parsed.Hostname() != "" {
			target.Host = normalizeHoneypotTargetHost(parsed.Hostname())
			parsedPort := 0
			if rawPort := parsed.Port(); rawPort != "" {
				parsedPort, _ = strconv.Atoi(rawPort)
			} else if parsed.Scheme == "https" {
				parsedPort = 443
			} else {
				parsedPort = 80
			}
			if target.Scheme == parsed.Scheme && target.Port == parsedPort {
				target.TargetURL = assetURL
			}
		}
		if target.Host == "" {
			target.Host = normalizeHoneypotTargetHost(domain)
		}
		if target.Host == "" {
			target.Host = normalizeHoneypotTargetHost(ip)
		}
		if target.Host == "" {
			continue
		}
		if target.TargetURL == "" && (target.Scheme == "http" || target.Scheme == "https") {
			target.TargetURL = (&url.URL{
				Scheme: target.Scheme,
				Host:   net.JoinHostPort(target.Host, strconv.Itoa(target.Port)),
				Path:   "/",
			}).String()
		}
		key := fmt.Sprintf("%d:%s:%d:%s", target.AssetID, target.Host, target.Port, target.Scheme)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		targets = append(targets, target)
	}
	return targets, rows.Err()
}

// MatchIntentTargetURL resolves a Runner request only to an asset that is both
// task-local and anchored to the current intent. Ambiguous matches deliberately
// return false so an automatic stop-loss can never expand to a guessed asset.
func (s *AssetStore) MatchIntentTargetURL(taskID, intentID int64, rawURL string) (int64, bool, error) {
	if s == nil || s.db == nil || taskID <= 0 || intentID <= 0 {
		return 0, false, fmt.Errorf("task, intent and asset store are required")
	}
	target, err := parseHoneypotTargetURL(rawURL)
	if err != nil {
		return 0, false, err
	}
	rows, err := s.db.Query(`
	SELECT asset.id, COALESCE(asset.url,''), COALESCE(asset.domain,''), COALESCE(asset.ip,'')
	FROM tasks task
	JOIN exploration_nodes intent
	  ON intent.id=$2 AND intent.exploration_id=task.exploration_id AND intent.kind='intent'
	JOIN exploration_anchors anchor ON anchor.node_id=intent.id
	JOIN assets asset ON asset.id=anchor.asset_id AND task.id=ANY(asset.task_ids)
	WHERE task.id=$1 AND task.deleted_at IS NULL`, taskID, intentID)
	if err != nil {
		return 0, false, err
	}
	defer rows.Close()

	bestID, bestScore, bestCount := int64(0), 0, 0
	for rows.Next() {
		var assetID int64
		var assetURL, domain, ip string
		if err := rows.Scan(&assetID, &assetURL, &domain, &ip); err != nil {
			return 0, false, err
		}
		score := honeypotTargetMatchScore(target, assetURL, domain, ip)
		if score > bestScore {
			bestID, bestScore, bestCount = assetID, score, 1
		} else if score > 0 && score == bestScore {
			bestCount++
		}
	}
	if err := rows.Err(); err != nil {
		return 0, false, err
	}
	return bestID, bestScore > 0 && bestCount == 1, nil
}

// MatchTaskTargetAuthority resolves a proxy-level signal only when one task asset
// is the unique best match for the observed origin. It deliberately needs no URL
// path or request contents because a shared authority alone can be ambiguous.
func (s *AssetStore) MatchTaskTargetAuthority(taskID int64, rawURL string) (int64, bool, error) {
	if s == nil || s.db == nil || taskID <= 0 {
		return 0, false, fmt.Errorf("task and asset store are required")
	}
	target, err := parseHoneypotTargetURL(rawURL)
	if err != nil {
		return 0, false, err
	}
	rows, err := s.db.Query(`
	SELECT asset.id, COALESCE(asset.url,''), COALESCE(asset.domain,''), COALESCE(asset.ip,'')
	FROM tasks task
	JOIN assets asset ON task.id=ANY(asset.task_ids)
	WHERE task.id=$1 AND task.deleted_at IS NULL`, taskID)
	if err != nil {
		return 0, false, err
	}
	defer rows.Close()

	bestID, bestScore, bestCount := int64(0), 0, 0
	for rows.Next() {
		var assetID int64
		var assetURL, domain, ip string
		if err := rows.Scan(&assetID, &assetURL, &domain, &ip); err != nil {
			return 0, false, err
		}
		score := honeypotTargetMatchScore(target, assetURL, domain, ip)
		if score > bestScore {
			bestID, bestScore, bestCount = assetID, score, 1
		} else if score > 0 && score == bestScore {
			bestCount++
		}
	}
	if err := rows.Err(); err != nil {
		return 0, false, err
	}
	return bestID, bestScore > 0 && bestCount == 1, nil
}

type honeypotTargetURL struct {
	full   string
	origin string
	host   string
}

func parseHoneypotTargetURL(raw string) (honeypotTargetURL, error) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed == nil || parsed.Hostname() == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return honeypotTargetURL{}, fmt.Errorf("target URL must be absolute http or https")
	}
	parsed.Fragment = ""
	scheme := strings.ToLower(parsed.Scheme)
	host := normalizeHoneypotTargetHost(parsed.Hostname())
	port := parsed.Port()
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	hostPort := honeypotTargetHostPort(host, port)
	parsed.Scheme = scheme
	parsed.Host = hostPort
	return honeypotTargetURL{full: parsed.String(), origin: scheme + "://" + hostPort, host: host}, nil
}

func honeypotTargetHostPort(host, port string) string {
	if port != "" {
		return net.JoinHostPort(host, port)
	}
	if parsed := net.ParseIP(host); parsed != nil && strings.Contains(host, ":") {
		return "[" + host + "]"
	}
	return host
}

func honeypotTargetMatchScore(target honeypotTargetURL, assetURL, domain, ip string) int {
	if asset, err := parseHoneypotTargetURL(assetURL); err == nil {
		switch {
		case asset.full == target.full:
			return 3
		case asset.origin == target.origin:
			return 2
		}
	}
	if host := normalizeHoneypotTargetHost(domain); host != "" && host == target.host {
		return 1
	}
	if host := normalizeHoneypotTargetHost(ip); host != "" && host == target.host {
		return 1
	}
	return 0
}

func normalizeHoneypotTargetHost(value string) string {
	value = strings.TrimSuffix(strings.TrimSpace(strings.ToLower(value)), ".")
	if parsed := net.ParseIP(value); parsed != nil {
		return parsed.String()
	}
	return value
}
