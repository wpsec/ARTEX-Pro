package db

import (
	"database/sql"
	"fmt"
	"net"
	"strings"
	"time"
)

// TaskTargetHoneypotPlannerCandidate carries only the endpoint metadata needed
// to schedule a bounded verification intent.
type TaskTargetHoneypotPlannerCandidate struct {
	RiskID                  int64  `json:"risk_id"`
	AssetID                 int64  `json:"asset_id"`
	Port                    int    `json:"port"`
	Scheme                  string `json:"scheme"`
	Source                  string `json:"source"`
	Signal                  string `json:"signal"`
	Confidence              string `json:"confidence"`
	NeedsDirectProbe        bool   `json:"needs_direct_probe"`
	IntentID                *int64 `json:"intent_id,omitempty"`
	VerificationIntentID    *int64 `json:"verification_intent_id,omitempty"`
	VerificationIntentState string `json:"verification_intent_state,omitempty"`
	VerificationAttempts    int    `json:"verification_attempts"`
}

type TaskTargetHoneypotVerificationEndpoint struct {
	Host   string
	Port   int
	Scheme string
}

// TaskTargetHoneypotAvoidedEndpoint is a task-local authority excluded after
// automatic avoidance. HostWide is set only after cross-service evidence agrees.
type TaskTargetHoneypotAvoidedEndpoint struct {
	RiskID     int64  `json:"risk_id"`
	AssetID    int64  `json:"asset_id"`
	Host       string `json:"host"`
	HostWide   bool   `json:"host_wide,omitempty"`
	Port       int    `json:"port"`
	Scheme     string `json:"scheme"`
	Signal     string `json:"signal"`
	Confidence string `json:"confidence"`
	Status     string `json:"status"`
}

// ListAvoidedTargetHoneypots supplies endpoint exclusions and any corroborated
// host-wide verdicts to the planner.
func (s *ExplorationStore) ListAvoidedTargetHoneypots(limit int) ([]TaskTargetHoneypotAvoidedEndpoint, error) {
	if s == nil || s.db == nil || s.expID <= 0 {
		return nil, fmt.Errorf("exploration store is required")
	}
	if limit <= 0 {
		limit = 30
	}
	if limit > 1000 {
		limit = 1000
	}
	rows, err := s.db.Query(`
		SELECT risk.task_id, risk.id, risk.asset_id, risk.target_port, risk.target_scheme,
	       risk.signal, risk.confidence, risk.status,
	       COALESCE(asset.url,''), COALESCE(asset.domain,''), COALESCE(asset.ip,'')
	FROM task_target_honeypots risk
	JOIN tasks task ON task.id=risk.task_id
	 AND task.exploration_id=$1 AND task.deleted_at IS NULL AND task.anti_honeypot_enabled
	JOIN assets asset ON asset.id=risk.asset_id AND task.id=ANY(asset.task_ids)
	WHERE risk.status IN ('avoided','isolated') AND risk.target_port IS NOT NULL
	  AND risk.target_scheme IN ('http','https','tcp')
	ORDER BY COALESCE(risk.avoided_at,risk.isolated_at) DESC, risk.id DESC
	LIMIT $2`, s.expID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	type avoidedCandidate struct {
		taskID   int64
		endpoint TaskTargetHoneypotAvoidedEndpoint
	}
	candidates := make([]avoidedCandidate, 0)
	for rows.Next() {
		var endpoint TaskTargetHoneypotAvoidedEndpoint
		var taskID int64
		var assetURL, domain, ip string
		if err := rows.Scan(
			&taskID, &endpoint.RiskID, &endpoint.AssetID, &endpoint.Port, &endpoint.Scheme,
			&endpoint.Signal, &endpoint.Confidence, &endpoint.Status,
			&assetURL, &domain, &ip,
		); err != nil {
			return nil, err
		}
		endpoint.Host = targetHoneypotAssetHostKey(assetURL, domain, ip)
		if endpoint.Host == "" || strings.HasPrefix(endpoint.Host, "asset:") {
			continue
		}
		candidates = append(candidates, avoidedCandidate{taskID: taskID, endpoint: endpoint})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	out := make([]TaskTargetHoneypotAvoidedEndpoint, 0, len(candidates))
	hostWideByHost := make(map[string]bool)
	for _, candidate := range candidates {
		endpoint := candidate.endpoint
		corroborated, cached := hostWideByHost[endpoint.Host]
		if !cached {
			var err error
			corroborated, err = taskTargetHoneypotAssetClusterCorroborated(s.db, candidate.taskID, endpoint.Host)
			if err != nil {
				return nil, err
			}
			hostWideByHost[endpoint.Host] = corroborated
		}
		endpoint.HostWide = corroborated
		out = append(out, endpoint)
	}
	return out, nil
}

// AvoidedTargetHoneypotsForAssets rejects task-scoped endpoint or host verdicts,
// including path-level assets under the same service origin.
func (s *ExplorationStore) AvoidedTargetHoneypotsForAssets(assetIDs []int64) ([]TaskTargetHoneypotAvoidedEndpoint, error) {
	if s == nil || s.db == nil || s.expID <= 0 {
		return nil, fmt.Errorf("exploration store is required")
	}
	unique := make([]int64, 0, len(assetIDs))
	seen := make(map[int64]struct{}, len(assetIDs))
	for _, assetID := range assetIDs {
		if assetID <= 0 {
			continue
		}
		if _, exists := seen[assetID]; exists {
			continue
		}
		seen[assetID] = struct{}{}
		unique = append(unique, assetID)
	}
	if len(unique) == 0 {
		return nil, nil
	}

	args := []any{s.expID}
	placeholders := make([]string, 0, len(unique))
	for _, assetID := range unique {
		args = append(args, assetID)
		placeholders = append(placeholders, fmt.Sprintf("$%d", len(args)))
	}
	query := fmt.Sprintf(`
		SELECT risk.task_id, risk.id, risk.asset_id, risk.target_port, risk.target_scheme,
	       risk.signal, risk.confidence, risk.status,
	       COALESCE(risk_asset.url,''), COALESCE(risk_asset.domain,''), COALESCE(risk_asset.ip,''),
	       anchor.id, COALESCE(anchor.url,''), COALESCE(anchor.domain,''), COALESCE(anchor.ip,'')
	FROM task_target_honeypots risk
	JOIN tasks task ON task.id=risk.task_id
	 AND task.exploration_id=$1 AND task.deleted_at IS NULL AND task.anti_honeypot_enabled
	JOIN assets risk_asset ON risk_asset.id=risk.asset_id AND task.id=ANY(risk_asset.task_ids)
	JOIN assets anchor ON anchor.id IN (%s) AND task.id=ANY(anchor.task_ids)
	WHERE risk.status IN ('avoided','isolated') AND risk.target_port IS NOT NULL
	  AND risk.target_scheme IN ('http','https','tcp')`, strings.Join(placeholders, ","))
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	type assetCandidate struct {
		taskID       int64
		endpoint     TaskTargetHoneypotAvoidedEndpoint
		anchorID     int64
		anchorURL    string
		anchorDomain string
		anchorIP     string
	}
	candidates := make([]assetCandidate, 0)
	for rows.Next() {
		var endpoint TaskTargetHoneypotAvoidedEndpoint
		var taskID int64
		var riskURL, riskDomain, riskIP string
		var anchorID int64
		var anchorURL, anchorDomain, anchorIP string
		if err := rows.Scan(
			&taskID, &endpoint.RiskID, &endpoint.AssetID, &endpoint.Port, &endpoint.Scheme,
			&endpoint.Signal, &endpoint.Confidence, &endpoint.Status,
			&riskURL, &riskDomain, &riskIP,
			&anchorID, &anchorURL, &anchorDomain, &anchorIP,
		); err != nil {
			return nil, err
		}
		endpoint.Host = targetHoneypotAssetHostKey(riskURL, riskDomain, riskIP)
		candidates = append(candidates, assetCandidate{
			taskID: taskID, endpoint: endpoint, anchorID: anchorID,
			anchorURL: anchorURL, anchorDomain: anchorDomain, anchorIP: anchorIP,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	out := make([]TaskTargetHoneypotAvoidedEndpoint, 0)
	seenRisk := make(map[int64]struct{})
	hostWideByHost := make(map[string]bool)
	for _, candidate := range candidates {
		endpoint := candidate.endpoint
		if endpoint.Host != "" {
			corroborated, cached := hostWideByHost[endpoint.Host]
			if !cached {
				var err error
				corroborated, err = taskTargetHoneypotAssetClusterCorroborated(s.db, candidate.taskID, endpoint.Host)
				if err != nil {
					return nil, err
				}
				hostWideByHost[endpoint.Host] = corroborated
			}
			endpoint.HostWide = corroborated
		}
		matched := endpoint.AssetID == candidate.anchorID
		if !matched && endpoint.HostWide {
			anchorHost := targetHoneypotAssetHostKey(candidate.anchorURL, candidate.anchorDomain, candidate.anchorIP)
			matched = anchorHost != "" && anchorHost == endpoint.Host
		}
		if !matched && endpoint.Host != "" && (endpoint.Scheme == "http" || endpoint.Scheme == "https") {
			target, targetErr := parseHoneypotTargetURL(endpoint.Scheme + "://" + net.JoinHostPort(endpoint.Host, fmt.Sprint(endpoint.Port)))
			anchor, anchorErr := parseHoneypotTargetURL(candidate.anchorURL)
			matched = targetErr == nil && anchorErr == nil && target.origin == anchor.origin
		}
		if !matched {
			continue
		}
		if _, exists := seenRisk[endpoint.RiskID]; exists {
			continue
		}
		seenRisk[endpoint.RiskID] = struct{}{}
		out = append(out, endpoint)
	}
	return out, nil
}

// TargetHoneypotAvoidedAtEndpoint is the execution-boundary check. It uses the
// stored task-local authority, not an asset label or a planner-supplied rule.
func (s *AssetStore) TargetHoneypotAvoidedAtEndpoint(taskID int64, host string, port int, scheme string) (bool, error) {
	if s == nil || s.db == nil || taskID <= 0 || port < 1 || port > 65535 {
		return false, fmt.Errorf("task endpoint and asset store are required")
	}
	host = normalizeHoneypotTargetHost(host)
	scheme = strings.ToLower(strings.TrimSpace(scheme))
	if host == "" || (scheme != "http" && scheme != "https" && scheme != "tcp") {
		return false, fmt.Errorf("target endpoint is invalid")
	}
	rows, err := s.db.Query(`
	SELECT COALESCE(asset.url,''), COALESCE(asset.domain,''), COALESCE(asset.ip,'')
	FROM task_target_honeypots risk
	JOIN tasks task ON task.id=risk.task_id AND task.deleted_at IS NULL AND task.anti_honeypot_enabled
	JOIN assets asset ON asset.id=risk.asset_id AND task.id=ANY(asset.task_ids)
	WHERE risk.task_id=$1 AND risk.status IN ('avoided','isolated')
	  AND risk.target_port=$2 AND risk.target_scheme=$3`, taskID, port, scheme)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var assetURL, domain, ip string
		if err := rows.Scan(&assetURL, &domain, &ip); err != nil {
			return false, err
		}
		if targetHoneypotAssetHostKey(assetURL, domain, ip) == host {
			return true, nil
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return false, err
	}
	if err := rows.Close(); err != nil {
		return false, err
	}
	return taskTargetHoneypotAssetClusterCorroborated(s.db, taskID, host)
}

// ListSuspectedTargetHoneypots returns exact, unresolved endpoints belonging to
// this exploration, including inventoried services with a completed neutral probe.
func (s *ExplorationStore) ListSuspectedTargetHoneypots(limit int) ([]TaskTargetHoneypotPlannerCandidate, error) {
	if s == nil || s.db == nil || s.expID <= 0 {
		return nil, fmt.Errorf("exploration store is required")
	}
	if limit <= 0 {
		limit = 30
	} else if limit > 1000 {
		limit = 1000
	}
	rows, err := s.db.Query(`
		SELECT risk.id, risk.asset_id, risk.target_port, risk.target_scheme,
		       risk.source, risk.signal, risk.confidence, risk.intent_id,
		       COALESCE(verifier.id,0), COALESCE(verifier.state,''), COALESCE(verifier.attempts,0)
	FROM task_target_honeypots risk
	JOIN tasks task ON task.id=risk.task_id
	 AND task.exploration_id=$1 AND task.deleted_at IS NULL AND task.anti_honeypot_enabled
	LEFT JOIN LATERAL (
	 SELECT node.id, node.state, count(*) OVER() AS attempts
	 FROM exploration_nodes node
	 WHERE node.exploration_id=task.exploration_id AND node.kind='intent'
	   AND node.payload->>'target_honeypot_risk_id'=risk.id::text
	 ORDER BY node.id DESC LIMIT 1
	) verifier ON true
		WHERE risk.status='suspected' AND risk.target_port IS NOT NULL
	  AND risk.target_scheme IN ('http','https','tcp')
		  AND (risk.signal <> 'service_observation'
		       OR (risk.probe_attempts > 0 AND risk.probe_status IN ('observed','no_response')))
	ORDER BY risk.updated_at DESC, risk.id DESC
	LIMIT $2`, s.expID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]TaskTargetHoneypotPlannerCandidate, 0)
	for rows.Next() {
		var candidate TaskTargetHoneypotPlannerCandidate
		var intentID sql.NullInt64
		var verifierID int64
		if err := rows.Scan(
			&candidate.RiskID, &candidate.AssetID, &candidate.Port, &candidate.Scheme,
			&candidate.Source, &candidate.Signal, &candidate.Confidence, &intentID,
			&verifierID, &candidate.VerificationIntentState, &candidate.VerificationAttempts,
		); err != nil {
			return nil, err
		}
		candidate.NeedsDirectProbe = true
		if intentID.Valid {
			candidate.IntentID = &intentID.Int64
		}
		if verifierID > 0 {
			candidate.VerificationIntentID = &verifierID
		}
		out = append(out, candidate)
	}
	return out, rows.Err()
}

// TargetHoneypotVerificationAllowed binds a planner-created verifier to the
// suspected endpoint in this exact task, so a risk id cannot expand target scope.
func (s *ExplorationStore) TargetHoneypotVerificationAllowed(riskID, assetID int64) (bool, error) {
	if s == nil || s.db == nil || s.expID <= 0 || riskID <= 0 || assetID <= 0 {
		return false, fmt.Errorf("task, risk and asset are required")
	}
	var allowed bool
	err := s.db.QueryRow(`
	SELECT EXISTS (
		SELECT 1
		FROM task_target_honeypots risk
		JOIN tasks task ON task.id=risk.task_id
		 AND task.exploration_id=$1 AND task.deleted_at IS NULL AND task.anti_honeypot_enabled
		JOIN assets asset ON asset.id=risk.asset_id AND task.id=ANY(asset.task_ids)
		WHERE risk.id=$2 AND risk.asset_id=$3 AND risk.status='suspected'
		  AND risk.target_port IS NOT NULL AND risk.target_scheme IN ('http','https','tcp')
	)`, s.expID, riskID, assetID).Scan(&allowed)
	return allowed, err
}

// TargetHoneypotVerificationIntentExists prevents duplicate planner retries for
// an endpoint whose bounded verification intent has already been created.
func (s *ExplorationStore) TargetHoneypotVerificationIntentExists(riskID int64) (bool, error) {
	if s == nil || s.db == nil || s.expID <= 0 || riskID <= 0 {
		return false, fmt.Errorf("exploration and risk are required")
	}
	var exists bool
	err := s.db.QueryRow(`
	SELECT EXISTS (
	 SELECT 1 FROM exploration_nodes
	 WHERE exploration_id=$1 AND kind='intent'
	   AND payload->>'target_honeypot_risk_id'=$2
	)`, s.expID, fmt.Sprint(riskID)).Scan(&exists)
	return exists, err
}

// TargetHoneypotEndpointVerificationExists prevents separate asset records for
// one physical service from scheduling duplicate verification. A completed check
// remains current until a suspected clue for that endpoint is updated afterward.
func (s *ExplorationStore) TargetHoneypotEndpointVerificationExists(taskID int64, endpoint TaskTargetHoneypotVerificationEndpoint) (bool, error) {
	if s == nil || s.db == nil || s.expID <= 0 || taskID <= 0 || endpoint.Host == "" || endpoint.Port < 1 || endpoint.Port > 65535 ||
		(endpoint.Scheme != "http" && endpoint.Scheme != "https" && endpoint.Scheme != "tcp") {
		return false, fmt.Errorf("task and exact honeypot endpoint are required")
	}
	rows, err := s.db.Query(`
		SELECT risk.status, risk.signal, risk.updated_at,
		       COALESCE(asset.url,''), COALESCE(asset.domain,''), COALESCE(asset.ip,''),
		       COALESCE(verifier.state,''), verifier.created_at, verifier.completed_at, verifier.updated_at
		FROM task_target_honeypots risk
		JOIN tasks task ON task.id=risk.task_id AND task.exploration_id=$1
		  AND task.deleted_at IS NULL AND task.anti_honeypot_enabled
		JOIN assets asset ON asset.id=risk.asset_id AND task.id=ANY(asset.task_ids)
		LEFT JOIN LATERAL (
			SELECT node.state, node.created_at, node.completed_at, node.updated_at
			FROM exploration_nodes node
			WHERE node.exploration_id=task.exploration_id AND node.kind='intent'
			  AND node.payload->>'target_honeypot_risk_id'=risk.id::text
			ORDER BY CASE WHEN node.state IN ('open','running','paused') THEN 0 ELSE 1 END, node.id DESC
			LIMIT 1
		) verifier ON true
		WHERE risk.task_id=$2 AND risk.target_port=$3 AND risk.target_scheme=$4
		ORDER BY risk.updated_at DESC, risk.id DESC`, s.expID, taskID, endpoint.Port, endpoint.Scheme)
	if err != nil {
		return false, err
	}
	defer rows.Close()

	latestClue := time.Time{}
	latestVerification := time.Time{}
	for rows.Next() {
		var status, signal, assetURL, domain, ip, verifierState string
		var riskUpdatedAt time.Time
		var verifierCreatedAt, verifierCompletedAt, verifierUpdatedAt sql.NullTime
		if err := rows.Scan(&status, &signal, &riskUpdatedAt, &assetURL, &domain, &ip,
			&verifierState, &verifierCreatedAt, &verifierCompletedAt, &verifierUpdatedAt); err != nil {
			return false, err
		}
		if targetHoneypotAssetHostKey(assetURL, domain, ip) != normalizeHoneypotTargetHost(endpoint.Host) {
			continue
		}
		if status == TaskTargetHoneypotStatusSuspected && signal != "service_observation" && riskUpdatedAt.After(latestClue) {
			latestClue = riskUpdatedAt
		}
		switch verifierState {
		case "open", "running", "paused":
			return true, nil
		}
		verifiedAt := verifierCompletedAt
		if !verifiedAt.Valid {
			verifiedAt = verifierUpdatedAt
		}
		if !verifiedAt.Valid {
			verifiedAt = verifierCreatedAt
		}
		if verifiedAt.Valid && verifiedAt.Time.After(latestVerification) {
			latestVerification = verifiedAt.Time
		}
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	return !latestVerification.IsZero() && !latestVerification.Before(latestClue), nil
}

// TargetHoneypotVerificationEndpoint returns the current exact endpoint for a
// verifier intent. It fails closed if the risk or task asset is no longer valid.
func (s *AssetStore) TargetHoneypotVerificationEndpoint(taskID, riskID int64) (TaskTargetHoneypotVerificationEndpoint, error) {
	if s == nil || s.db == nil || taskID <= 0 || riskID <= 0 {
		return TaskTargetHoneypotVerificationEndpoint{}, fmt.Errorf("task and risk are required")
	}
	var endpoint TaskTargetHoneypotVerificationEndpoint
	var assetID int64
	err := s.db.QueryRow(`
	SELECT risk.asset_id, risk.target_port, risk.target_scheme
	FROM task_target_honeypots risk
	JOIN tasks task ON task.id=risk.task_id
	 AND task.deleted_at IS NULL AND task.anti_honeypot_enabled
	JOIN assets asset ON asset.id=risk.asset_id AND task.id=ANY(asset.task_ids)
	WHERE task.id=$1 AND risk.id=$2 AND risk.status='suspected'
		  AND risk.target_port IS NOT NULL AND risk.target_scheme IN ('http','https','tcp')`, taskID, riskID).
		Scan(&assetID, &endpoint.Port, &endpoint.Scheme)
	if err != nil {
		return TaskTargetHoneypotVerificationEndpoint{}, fmt.Errorf("suspected endpoint is no longer available: %w", err)
	}
	endpoint.Host, err = taskTargetHoneypotAssetHostKey(s.db, taskID, assetID)
	if err != nil {
		return TaskTargetHoneypotVerificationEndpoint{}, err
	}
	if endpoint.Host == "" || strings.HasPrefix(endpoint.Host, "asset:") {
		return TaskTargetHoneypotVerificationEndpoint{}, fmt.Errorf("suspected endpoint host is unavailable")
	}
	return endpoint, nil
}
