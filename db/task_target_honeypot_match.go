package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

type TaskTargetHoneypotProbeTarget struct {
	RiskID              int64
	CoverageRiskIDs     []int64
	AssetID             int64
	Host                string
	Port                int
	Scheme              string
	ApplicationProtocol string
	TargetURL           string
}

// EnsureTaskTargetHoneypotProbeCandidates creates neutral candidates for
// authorized services anchored to this intent. A candidate is an observation
// target, not a honeypot verdict.
func (s *AssetStore) EnsureTaskTargetHoneypotProbeCandidates(taskID, intentID int64) (int, error) {
	if s == nil || s.db == nil || taskID <= 0 || intentID <= 0 {
		return 0, fmt.Errorf("task, intent and asset store are required")
	}
	rows, err := s.db.Query(`
		SELECT asset.id, asset.type, COALESCE(asset.url,''), COALESCE(asset.domain,''),
		       COALESCE(asset.ip,''), COALESCE(asset.port,0), COALESCE(asset.service_type,''),
		       COALESCE(asset.service_name,''), COALESCE(array_to_json(asset.open_ports)::text,'[]')
		FROM tasks task
		JOIN exploration_nodes intent
		  ON intent.id=$2 AND intent.exploration_id=task.exploration_id AND intent.kind='intent'
		JOIN exploration_anchors anchor ON anchor.node_id=intent.id
		JOIN assets asset ON asset.id=anchor.asset_id AND task.id=ANY(asset.task_ids)
		WHERE task.id=$1 AND task.deleted_at IS NULL AND task.anti_honeypot_enabled
		ORDER BY asset.id`, taskID, intentID)
	if err != nil {
		return 0, err
	}
	type anchoredAsset struct {
		id, port                 int64
		typ, rawURL, domain, ip  string
		serviceType, serviceName string
		openPortsJSON            string
	}
	assets := make([]anchoredAsset, 0)
	for rows.Next() {
		var asset anchoredAsset
		if err := rows.Scan(&asset.id, &asset.typ, &asset.rawURL, &asset.domain, &asset.ip, &asset.port,
			&asset.serviceType, &asset.serviceName, &asset.openPortsJSON); err != nil {
			rows.Close()
			return 0, err
		}
		assets = append(assets, asset)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	blockRules, err := s.ListAssetInterceptRules()
	if err != nil {
		return 0, fmt.Errorf("load global asset block rules: %w", err)
	}
	taskBlockRules, allowRules, err := s.TaskInterceptRulesSplit(taskID)
	if err != nil {
		return 0, fmt.Errorf("load task asset gate rules: %w", err)
	}
	blockRules = append(blockRules, taskBlockRules...)
	applyAssetGate := len(blockRules) > 0 || hasEnabledRule(allowRules)

	type candidate struct {
		assetID             int64
		port                int
		scheme              string
		applicationProtocol string
	}
	candidates := make([]candidate, 0)
	seen := make(map[string]struct{})
	add := func(asset anchoredAsset, port int, scheme, serviceType, serviceName string) {
		if asset.id <= 0 || port < 1 || port > 65535 || (scheme != "http" && scheme != "https" && scheme != "tcp") {
			return
		}
		if applyAssetGate {
			probeAsset := Asset{
				Type: "service", URL: asset.rawURL, Domain: asset.domain, IP: asset.ip,
			}
			probePort := port
			probeAsset.Port = &probePort
			domains, ips, urls := probeAsset.interceptCandidates()
			hosts := []string{asset.ip, asset.domain}
			if parsed, err := url.Parse(strings.TrimSpace(asset.rawURL)); err == nil && parsed != nil {
				hosts = append(hosts, parsed.Hostname())
			}
			seenHosts := make(map[string]struct{}, len(hosts))
			for _, host := range hosts {
				host = normalizeHoneypotTargetHost(host)
				if host == "" {
					continue
				}
				if _, exists := seenHosts[host]; exists {
					continue
				}
				seenHosts[host] = struct{}{}
				urls = append(urls, "tcp://"+net.JoinHostPort(host, strconv.Itoa(port)))
				if scheme == "http" || scheme == "https" {
					urls = append(urls, (&url.URL{
						Scheme: scheme,
						Host:   net.JoinHostPort(host, strconv.Itoa(port)),
					}).String())
				}
			}
			if decision := EvaluateAssetGate(blockRules, allowRules, domains, ips, urls); !decision.Allowed {
				return
			}
		}
		key := fmt.Sprintf("%d:%d:%s", asset.id, port, scheme)
		if _, exists := seen[key]; exists {
			return
		}
		seen[key] = struct{}{}
		candidates = append(candidates, candidate{
			assetID: asset.id, port: port, scheme: scheme,
			applicationProtocol: targetHoneypotApplicationProtocol(serviceType, serviceName),
		})
	}
	addURL := func(asset anchoredAsset, rawURL string, serviceType, serviceName string) {
		parsed, err := url.Parse(strings.TrimSpace(rawURL))
		if err != nil || parsed == nil || parsed.Hostname() == "" {
			return
		}
		scheme := strings.ToLower(parsed.Scheme)
		if scheme != "http" && scheme != "https" {
			return
		}
		port := 80
		if scheme == "https" {
			port = 443
		}
		if portText := parsed.Port(); portText != "" {
			parsedPort, err := strconv.Atoi(portText)
			if err != nil {
				return
			}
			port = parsedPort
		}
		asset.rawURL = rawURL
		add(asset, port, scheme, serviceType, serviceName)
	}

	for _, asset := range assets {
		switch asset.typ {
		case "ip":
			var ports []PortService
			if err := json.Unmarshal([]byte(asset.openPortsJSON), &ports); err != nil {
				return 0, fmt.Errorf("decode anchored IP asset %d open ports: %w", asset.id, err)
			}
			for _, port := range ports {
				add(asset, port.Port, targetHoneypotServiceScheme("", port.Service), "", port.Service)
			}
		case "service":
			if strings.TrimSpace(asset.rawURL) != "" {
				addURL(asset, asset.rawURL, asset.serviceType, asset.serviceName)
				continue
			}
			add(asset, int(asset.port), targetHoneypotServiceScheme(asset.serviceType, asset.serviceName), asset.serviceType, asset.serviceName)
		case "endpoint":
			addURL(asset, asset.rawURL, asset.serviceType, asset.serviceName)
		}
	}

	created := 0
	for _, candidate := range candidates {
		_, inserted, err := s.db.RecordTaskTargetHoneypotCandidate(TaskTargetHoneypotInput{
			TaskID: taskID, AssetID: candidate.assetID, IntentID: intentID,
			Port: candidate.port, Scheme: candidate.scheme, ApplicationProtocol: candidate.applicationProtocol,
			Source: "worker", Signal: "service_observation", Confidence: "low",
		})
		if err != nil {
			return created, fmt.Errorf("register anchored service candidate for asset %d port %d: %w", candidate.assetID, candidate.port, err)
		}
		if inserted {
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

// ListTaskTargetHoneypotProbeTargets returns bounded service candidates whose
// assets are anchored to the current intent, including neutral observations
// waiting for their first read-only probe.
func (s *AssetStore) ListTaskTargetHoneypotProbeTargets(taskID, intentID int64, limit int) ([]TaskTargetHoneypotProbeTarget, error) {
	targets, _, err := s.ListTaskTargetHoneypotProbeTargetsAfter(taskID, intentID, 0, limit)
	return targets, err
}

// TaskTargetHoneypotProbeTargetForActiveAttempt resolves one claimed probe by
// its risk id. The normal candidate list deliberately omits fresh running rows,
// so reporters must use this exact lookup after ClaimTaskTargetHoneypotProbe.
func (s *AssetStore) TaskTargetHoneypotProbeTargetForActiveAttempt(taskID, intentID, riskID int64) (TaskTargetHoneypotProbeTarget, bool, error) {
	if s == nil || s.db == nil || taskID <= 0 || intentID <= 0 || riskID <= 0 {
		return TaskTargetHoneypotProbeTarget{}, false, fmt.Errorf("task, intent, risk and asset store are required")
	}
	var target TaskTargetHoneypotProbeTarget
	var assetURL, domain, ip string
	err := s.db.QueryRow(`
		SELECT risk.id, asset.id, COALESCE(asset.url,''), COALESCE(asset.domain,''), COALESCE(asset.ip,''),
		       risk.target_port, risk.target_scheme, risk.application_protocol
		FROM tasks task
		JOIN exploration_nodes intent
		  ON intent.id=$2 AND intent.exploration_id=task.exploration_id AND intent.kind='intent'
		JOIN exploration_anchors anchor ON anchor.node_id=intent.id
		JOIN assets asset ON asset.id=anchor.asset_id AND task.id=ANY(asset.task_ids)
		JOIN task_target_honeypots risk ON risk.task_id=task.id AND risk.asset_id=asset.id
		WHERE task.id=$1 AND task.deleted_at IS NULL AND task.anti_honeypot_enabled
		  AND risk.id=$3 AND risk.status='suspected' AND risk.signal='service_observation'
		  AND risk.probe_status='running' AND risk.probe_attempts BETWEEN 1 AND 2
		  AND risk.probe_started_at >= NOW()-INTERVAL '5 minutes'`, taskID, intentID, riskID).
		Scan(&target.RiskID, &target.AssetID, &assetURL, &domain, &ip,
			&target.Port, &target.Scheme, &target.ApplicationProtocol)
	if err == sql.ErrNoRows {
		return TaskTargetHoneypotProbeTarget{}, false, nil
	}
	if err != nil {
		return TaskTargetHoneypotProbeTarget{}, false, err
	}
	if target.Scheme != "http" && target.Scheme != "https" && target.Scheme != "tcp" {
		return TaskTargetHoneypotProbeTarget{}, false, nil
	}
	setTaskTargetHoneypotProbeURL(&target, assetURL)
	if target.Host == "" {
		target.Host = normalizeHoneypotTargetHost(domain)
	}
	if target.Host == "" {
		target.Host = normalizeHoneypotTargetHost(ip)
	}
	if target.Host == "" {
		return TaskTargetHoneypotProbeTarget{}, false, nil
	}
	if target.TargetURL == "" && (target.Scheme == "http" || target.Scheme == "https") {
		target.TargetURL = taskTargetHoneypotOriginURL(target.Host, target.Port, target.Scheme)
	}
	target.CoverageRiskIDs = []int64{target.RiskID}
	return target, true, nil
}

func setTaskTargetHoneypotProbeURL(target *TaskTargetHoneypotProbeTarget, rawURL string) {
	if target == nil || (target.Scheme != "http" && target.Scheme != "https") {
		return
	}
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || parsed == nil || parsed.Hostname() == "" ||
		(!strings.EqualFold(parsed.Scheme, "http") && !strings.EqualFold(parsed.Scheme, "https")) {
		return
	}
	parsedPort := 0
	if rawPort := parsed.Port(); rawPort != "" {
		parsedPort, _ = strconv.Atoi(rawPort)
	} else if strings.EqualFold(parsed.Scheme, "https") {
		parsedPort = 443
	} else {
		parsedPort = 80
	}
	if target.Scheme != strings.ToLower(parsed.Scheme) || target.Port != parsedPort {
		return
	}
	target.Host = normalizeHoneypotTargetHost(parsed.Hostname())
	if target.Host == "" {
		return
	}
	parsed.Scheme = target.Scheme
	parsed.Host = net.JoinHostPort(target.Host, strconv.Itoa(target.Port))
	parsed.User = nil
	// Keep the registered route while dropping request-specific query state.
	parsed.RawQuery = ""
	parsed.ForceQuery = false
	parsed.Fragment = ""
	parsed.RawFragment = ""
	if parsed.Path == "" {
		parsed.Path = "/"
	}
	target.TargetURL = parsed.String()
}

func taskTargetHoneypotOriginURL(host string, port int, scheme string) string {
	return (&url.URL{
		Scheme: scheme,
		Host:   net.JoinHostPort(host, strconv.Itoa(port)),
		Path:   "/",
	}).String()
}

// ListTaskTargetHoneypotProbeTargetsAfter returns one keyset-paginated batch.
// The cursor advances over raw rows so malformed or duplicate assets cannot
// keep later authorized candidates out of the scan.
func (s *AssetStore) ListTaskTargetHoneypotProbeTargetsAfter(taskID, intentID, afterRiskID int64, limit int) ([]TaskTargetHoneypotProbeTarget, int64, error) {
	if s == nil || s.db == nil || taskID <= 0 || intentID <= 0 || afterRiskID < 0 {
		return nil, afterRiskID, fmt.Errorf("task, intent, cursor and asset store are required")
	}
	if limit <= 0 || limit > 64 {
		limit = 64
	}
	if _, err := s.db.Exec(`
		UPDATE task_target_honeypots risk
		SET probe_status='failed', probe_completed_at=NOW(), probe_error_class=$3
		FROM tasks task
		JOIN exploration_nodes intent ON intent.id=$2 AND intent.exploration_id=task.exploration_id AND intent.kind='intent'
		JOIN exploration_anchors anchor ON anchor.node_id=intent.id
		JOIN assets asset ON asset.id=anchor.asset_id AND task.id=ANY(asset.task_ids)
		WHERE task.id=$1 AND task.deleted_at IS NULL AND task.anti_honeypot_enabled
		  AND risk.task_id=task.id AND risk.asset_id=asset.id
		  AND risk.signal='service_observation' AND risk.probe_status='running'
		  AND risk.probe_attempts >= 2 AND risk.probe_started_at < NOW()-INTERVAL '5 minutes'`,
		taskID, intentID, TaskTargetHoneypotProbeErrorInterrupted); err != nil {
		return nil, afterRiskID, err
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
		  AND task.anti_honeypot_enabled AND risk.status='suspected'
		  AND risk.target_port BETWEEN 1 AND 65535
		  AND risk.id > $3
		  AND ((intent.payload->>'target_honeypot_risk_id' IS NOT NULL
		        AND intent.payload->>'target_honeypot_risk_id'=risk.id::text)
		       OR (intent.payload->>'target_honeypot_risk_id' IS NULL
		           AND risk.signal='service_observation' AND risk.probe_attempts < 2
		           AND (risk.probe_status IN ('pending','failed')
		                OR (risk.probe_status='running' AND risk.probe_started_at < NOW()-INTERVAL '5 minutes'))))
		ORDER BY risk.id
		LIMIT $4`, taskID, intentID, afterRiskID, limit)
	if err != nil {
		return nil, afterRiskID, err
	}
	defer rows.Close()

	targets := make([]TaskTargetHoneypotProbeTarget, 0)
	nextRiskID := afterRiskID
	for rows.Next() {
		var target TaskTargetHoneypotProbeTarget
		var assetURL, domain, ip string
		if err := rows.Scan(&target.RiskID, &target.AssetID, &assetURL, &domain, &ip,
			&target.Port, &target.Scheme, &target.ApplicationProtocol); err != nil {
			return nil, nextRiskID, err
		}
		nextRiskID = target.RiskID
		if target.Scheme != "http" && target.Scheme != "https" && target.Scheme != "tcp" {
			continue
		}
		setTaskTargetHoneypotProbeURL(&target, assetURL)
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
			target.TargetURL = taskTargetHoneypotOriginURL(target.Host, target.Port, target.Scheme)
		}
		target.CoverageRiskIDs = []int64{target.RiskID}
		targets = append(targets, target)
	}
	return targets, nextRiskID, rows.Err()
}

// ClaimTaskTargetHoneypotProbe acquires one durable probe attempt for an anchored
// neutral service candidate. The returned attempt number is a completion token.
func (s *AssetStore) ClaimTaskTargetHoneypotProbe(taskID, intentID, riskID int64) (int, error) {
	if s == nil || s.db == nil || taskID <= 0 || intentID <= 0 || riskID <= 0 {
		return 0, fmt.Errorf("task, intent, risk and asset store are required")
	}
	var attempt int
	err := s.db.QueryRow(`
		WITH candidate AS (
			SELECT risk.id
			FROM tasks task
			JOIN exploration_nodes intent
			  ON intent.id=$2 AND intent.exploration_id=task.exploration_id AND intent.kind='intent'
			JOIN exploration_anchors anchor ON anchor.node_id=intent.id
			JOIN assets asset ON asset.id=anchor.asset_id AND task.id=ANY(asset.task_ids)
			JOIN task_target_honeypots risk ON risk.task_id=task.id AND risk.asset_id=asset.id
			WHERE task.id=$1 AND task.deleted_at IS NULL AND task.anti_honeypot_enabled
			  AND risk.id=$3 AND risk.status='suspected' AND risk.signal='service_observation'
			  AND risk.probe_attempts < 2
			  AND (risk.probe_status IN ('pending','failed')
			       OR (risk.probe_status='running' AND risk.probe_started_at < NOW()-INTERVAL '5 minutes'))
			FOR UPDATE OF risk SKIP LOCKED
		), claimed AS (
			UPDATE task_target_honeypots risk
			SET probe_status='running', probe_attempts=risk.probe_attempts+1,
			    probe_started_at=NOW(), probe_completed_at=NULL, probe_error_class=''
			FROM candidate
			WHERE risk.id=candidate.id
			RETURNING risk.probe_attempts
		)
		SELECT probe_attempts FROM claimed`, taskID, intentID, riskID).Scan(&attempt)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	return attempt, err
}

// FinishTaskTargetHoneypotProbe stores only a fixed coverage result. The attempt
// token prevents a stale Runner response from overwriting a later retry.
func (s *AssetStore) FinishTaskTargetHoneypotProbe(taskID, intentID, riskID int64, attempt int, status, errorClass string) error {
	if s == nil || s.db == nil || taskID <= 0 || intentID <= 0 || riskID <= 0 || attempt < 1 || attempt > 2 {
		return fmt.Errorf("task, intent, risk, attempt and asset store are required")
	}
	if status != "observed" && status != "no_response" && status != "failed" {
		return fmt.Errorf("invalid service probe result")
	}
	if status == "failed" {
		if errorClass == "" {
			errorClass = TaskTargetHoneypotProbeErrorRunnerError
		}
		if !validTaskTargetHoneypotProbeErrorClass(errorClass) {
			return fmt.Errorf("invalid service probe error class")
		}
	} else if errorClass != "" {
		return fmt.Errorf("service probe error class requires failed status")
	}
	result, err := s.db.Exec(`
		UPDATE task_target_honeypots risk
		SET probe_status=$5, probe_completed_at=NOW(), probe_error_class=$6
		WHERE risk.id=$3 AND risk.task_id=$1 AND risk.signal='service_observation'
		  AND risk.probe_status='running' AND risk.probe_attempts=$4
		  AND EXISTS (
			SELECT 1 FROM tasks task
			JOIN exploration_nodes intent
			  ON intent.id=$2 AND intent.exploration_id=task.exploration_id AND intent.kind='intent'
			JOIN exploration_anchors anchor ON anchor.node_id=intent.id
			JOIN assets asset ON asset.id=anchor.asset_id AND task.id=ANY(asset.task_ids)
			WHERE task.id=$1 AND task.deleted_at IS NULL
			  AND risk.asset_id=asset.id
		  )`, taskID, intentID, riskID, attempt, status, errorClass)
	if err != nil {
		return err
	}
	updated, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if updated == 0 {
		return sql.ErrNoRows
	}
	return nil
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
