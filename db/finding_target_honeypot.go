package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

var (
	ErrFindingTargetEndpointInvalid    = errors.New("漏洞目标端点无效")
	ErrFindingTargetHoneypotSuppressed = errors.New("漏洞目标端点已确认蜜罐风险，交付已阻止")
	ErrFindingTargetHoneypotAvoided    = ErrFindingTargetHoneypotSuppressed
)

// FindingTargetEndpoint preserves the service-level provenance needed to keep a
// finding independent from other services on the same asset.
type FindingTargetEndpoint struct {
	AssetID int64  `json:"asset_id"`
	Port    int    `json:"port"`
	Scheme  string `json:"scheme"`
}

func normalizeFindingTargetEndpoint(endpoint *FindingTargetEndpoint) (*FindingTargetEndpoint, error) {
	if endpoint == nil {
		return nil, nil
	}
	copy := *endpoint
	copy.Scheme = strings.ToLower(strings.TrimSpace(copy.Scheme))
	if copy.AssetID <= 0 || copy.Port < 1 || copy.Port > 65535 {
		return nil, fmt.Errorf("%w: asset_id 和 port 必须为正数且端口不超过 65535", ErrFindingTargetEndpointInvalid)
	}
	switch copy.Scheme {
	case "http", "https", "tcp":
	default:
		return nil, fmt.Errorf("%w: scheme 必须是 http、https 或 tcp", ErrFindingTargetEndpointInvalid)
	}
	return &copy, nil
}

func findingEndpointInAssets(endpoint *FindingTargetEndpoint, assetIDs []int64) bool {
	if endpoint == nil {
		return true
	}
	for _, assetID := range assetIDs {
		if assetID == endpoint.AssetID {
			return true
		}
	}
	return false
}

type findingTargetHoneypotQueryer interface {
	QueryRow(query string, args ...any) *sql.Row
}

// findingTargetHoneypotSuppressedSQL hides findings only after the exact
// endpoint has been confirmed for avoidance or isolation. A suspected endpoint
// remains deliverable with an explicit warning so its evidence can be reviewed.
const findingTargetHoneypotSuppressedSQL = `EXISTS (
	SELECT 1
	FROM task_target_honeypots risk
	JOIN exploration_nodes node ON node.id=f.node_id
	WHERE risk.task_id=f.task_id
	  AND risk.status IN ('avoided','isolated')
	  AND risk.asset_id::text=(node.payload #>> '{target_endpoint,asset_id}')
	  AND risk.target_port::text=(node.payload #>> '{target_endpoint,port}')
	  AND risk.target_scheme=(node.payload #>> '{target_endpoint,scheme}')
)`

const findingTargetHoneypotNotSuppressedSQL = `NOT ` + findingTargetHoneypotSuppressedSQL

// A routine service observation is not a warning unless the endpoint has an
// explicit containment decision. Both report paths use the same predicate.
const findingTargetHoneypotWarningSQL = `(risk.signal <> 'service_observation'
	AND (risk.status IN ('avoided','isolated') OR risk.status='suspected'))`

func findingTargetEndpointAvoided(queryer findingTargetHoneypotQueryer, taskID int64, endpoint *FindingTargetEndpoint) (bool, error) {
	if taskID <= 0 || endpoint == nil {
		return false, nil
	}
	var avoided bool
	err := queryer.QueryRow(`SELECT EXISTS(
		SELECT 1
		FROM task_target_honeypots
		WHERE task_id=$1 AND asset_id=$2 AND target_port=$3 AND target_scheme=$4
		  AND status IN ('avoided','isolated')
	)`, taskID, endpoint.AssetID, endpoint.Port, endpoint.Scheme).Scan(&avoided)
	return avoided, err
}

func findingTargetEndpointSuppressed(queryer findingTargetHoneypotQueryer, taskID int64, endpoint *FindingTargetEndpoint) (bool, error) {
	if taskID <= 0 || endpoint == nil {
		return false, nil
	}
	var suppressed bool
	err := queryer.QueryRow(`SELECT EXISTS(
		SELECT 1
		FROM task_target_honeypots
		WHERE task_id=$1 AND asset_id=$2 AND target_port=$3 AND target_scheme=$4
		  AND status IN ('avoided','isolated')
	)`, taskID, endpoint.AssetID, endpoint.Port, endpoint.Scheme).Scan(&suppressed)
	return suppressed, err
}

func findingTargetEndpointSuspected(queryer findingTargetHoneypotQueryer, taskID int64, endpoint *FindingTargetEndpoint) (bool, error) {
	if taskID <= 0 || endpoint == nil {
		return false, nil
	}
	var suspected bool
	err := queryer.QueryRow(`SELECT EXISTS(
		SELECT 1
		FROM task_target_honeypots risk
		WHERE risk.task_id=$1 AND risk.asset_id=$2 AND risk.target_port=$3 AND risk.target_scheme=$4
		  AND `+findingTargetHoneypotWarningSQL+`
	)`, taskID, endpoint.AssetID, endpoint.Port, endpoint.Scheme).Scan(&suspected)
	return suspected, err
}

func findingTargetHostBehaviorCorroborated(queryer findingTargetHoneypotQueryer, taskID int64, endpoint *FindingTargetEndpoint) (bool, error) {
	if taskID <= 0 || endpoint == nil {
		return false, nil
	}
	rowsQueryer, ok := queryer.(interface {
		Query(string, ...any) (*sql.Rows, error)
	})
	if !ok {
		return false, errors.New("蜜罐行为聚集查询不可用")
	}
	hostKey, err := taskTargetHoneypotAssetHostKey(queryer, taskID, endpoint.AssetID)
	if err != nil {
		return false, err
	}
	return taskTargetHoneypotAssetClusterCorroborated(rowsQueryer, taskID, hostKey)
}

func findingTargetEndpointForFinding(queryer findingTargetHoneypotQueryer, findingID int64) (int64, *FindingTargetEndpoint, error) {
	var taskID sql.NullInt64
	var payload []byte
	err := queryer.QueryRow(`SELECT f.task_id, n.payload
		FROM findings f
		LEFT JOIN exploration_nodes n ON n.id=f.node_id
		WHERE f.id=$1`, findingID).Scan(&taskID, &payload)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil, nil
	}
	if err != nil || !taskID.Valid || len(payload) == 0 {
		return 0, nil, err
	}
	var data struct {
		TargetEndpoint *FindingTargetEndpoint `json:"target_endpoint"`
	}
	if err := json.Unmarshal(payload, &data); err != nil {
		return 0, nil, fmt.Errorf("%w: 解析漏洞目标端点: %v", ErrFindingTargetEndpointInvalid, err)
	}
	endpoint, err := normalizeFindingTargetEndpoint(data.TargetEndpoint)
	if err != nil {
		return 0, nil, err
	}
	return taskID.Int64, endpoint, nil
}

func findingTargetHoneypotAvoided(queryer findingTargetHoneypotQueryer, findingID int64) (bool, error) {
	taskID, endpoint, err := findingTargetEndpointForFinding(queryer, findingID)
	if err != nil || endpoint == nil {
		return false, err
	}
	return findingTargetEndpointAvoided(queryer, taskID, endpoint)
}

func findingTargetHoneypotSuppressed(queryer findingTargetHoneypotQueryer, findingID int64) (bool, error) {
	taskID, endpoint, err := findingTargetEndpointForFinding(queryer, findingID)
	if err != nil || endpoint == nil {
		return false, err
	}
	suppressed, err := findingTargetEndpointSuppressed(queryer, taskID, endpoint)
	if err != nil || suppressed {
		return suppressed, err
	}
	return findingTargetHostBehaviorCorroborated(queryer, taskID, endpoint)
}

func findingTargetHoneypotSuspected(queryer findingTargetHoneypotQueryer, findingID int64) (bool, error) {
	taskID, endpoint, err := findingTargetEndpointForFinding(queryer, findingID)
	if err != nil || endpoint == nil {
		return false, err
	}
	return findingTargetEndpointSuspected(queryer, taskID, endpoint)
}

// FindingTargetHoneypotAvoided reports whether this finding's recorded endpoint
// is currently avoided or isolated. Legacy findings without endpoint provenance
// deliberately remain readable rather than being guessed from asset membership.
func (d *DB) FindingTargetHoneypotAvoided(findingID int64) (bool, error) {
	if findingID <= 0 {
		return false, fmt.Errorf("%w: finding_id 必须为正整数", ErrFindingTargetEndpointInvalid)
	}
	return findingTargetHoneypotAvoided(d, findingID)
}

// FindingTargetHoneypotSuppressed reports an avoided or isolated endpoint, or
// a corroborated multi-service honeypot verdict for the task-scoped host.
func (d *DB) FindingTargetHoneypotSuppressed(findingID int64) (bool, error) {
	if findingID <= 0 {
		return false, fmt.Errorf("%w: finding_id 必须为正整数", ErrFindingTargetEndpointInvalid)
	}
	return findingTargetHoneypotSuppressed(d, findingID)
}

// FindingTargetHoneypotSuspected reports whether this finding's exact endpoint
// is suspected, avoided, or isolated as a honeypot.
func (d *DB) FindingTargetHoneypotSuspected(findingID int64) (bool, error) {
	if findingID <= 0 {
		return false, fmt.Errorf("%w: finding_id 必须为正整数", ErrFindingTargetEndpointInvalid)
	}
	return findingTargetHoneypotSuspected(d, findingID)
}

// TaskTargetHoneypotReportSuppressed keeps endpoint-less legacy findings out of
// reports after a confirmed target-honeypot assessment. Legacy nodes lack the
// provenance required for a safe endpoint match, so they cannot be separated
// safely once the task has an avoided or isolated target.
func (d *DB) TaskTargetHoneypotReportSuppressed(taskID int64) (bool, error) {
	if taskID <= 0 {
		return false, fmt.Errorf("%w: task_id 必须为正整数", ErrFindingTargetEndpointInvalid)
	}
	var suppressed bool
	err := d.QueryRow(`SELECT EXISTS(
		SELECT 1 FROM task_target_honeypots
		WHERE task_id=$1 AND status IN ('avoided','isolated')
	)`, taskID).Scan(&suppressed)
	return suppressed, err
}

// FindingHoneypotWarningSignals returns the signal for each finding with an
// exact-endpoint warning, including findings hidden after avoidance or isolation.
func (d *DB) FindingHoneypotWarningSignals(taskID int64) (map[int64]string, error) {
	result := map[int64]string{}
	if taskID <= 0 {
		return result, nil
	}
	rows, err := d.Query(`SELECT f.node_id, risk.signal
		FROM findings f
		JOIN exploration_nodes node ON node.id=f.node_id
		JOIN task_target_honeypots risk ON risk.task_id=f.task_id
		  AND risk.asset_id::text=(node.payload #>> '{target_endpoint,asset_id}')
		  AND risk.target_port::text=(node.payload #>> '{target_endpoint,port}')
		  AND risk.target_scheme=(node.payload #>> '{target_endpoint,scheme}')
		WHERE f.task_id=$1 AND `+findingTargetHoneypotWarningSQL, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var nodeID int64
		var signal string
		if err := rows.Scan(&nodeID, &signal); err != nil {
			return nil, err
		}
		result[nodeID] = signal
	}
	return result, rows.Err()
}

// FindingHoneypotWarningLabels separates directly confirmed endpoints from
// clues that still need review, while excluding routine service inventory.
func (d *DB) FindingHoneypotWarningLabels(taskID int64) (map[int64]string, error) {
	result := map[int64]string{}
	if taskID <= 0 {
		return result, nil
	}
	rows, err := d.Query(`SELECT f.node_id, risk.signal, risk.confidence, risk.status,
		COALESCE(assessment.assessment,'')
		FROM findings f
		JOIN exploration_nodes node ON node.id=f.node_id
		JOIN task_target_honeypots risk ON risk.task_id=f.task_id
		  AND risk.asset_id::text=(node.payload #>> '{target_endpoint,asset_id}')
		  AND risk.target_port::text=(node.payload #>> '{target_endpoint,port}')
		  AND risk.target_scheme=(node.payload #>> '{target_endpoint,scheme}')
		LEFT JOIN LATERAL (
			SELECT assessment
			FROM task_target_honeypot_llm_assessments
			WHERE task_id=risk.task_id AND risk_id=risk.id
			ORDER BY created_at DESC, id DESC LIMIT 1
		) assessment ON true
		WHERE f.task_id=$1 AND `+findingTargetHoneypotWarningSQL, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var nodeID int64
		var signal, confidence, status, assessment string
		if err := rows.Scan(&nodeID, &signal, &confidence, &status, &assessment); err != nil {
			return nil, err
		}
		label := "【疑似蜜罐】"
		if status == "avoided" || status == "isolated" || assessment == "confirmed_honeypot" || confidence == "high" {
			label = "【蜜罐】"
		}
		if result[nodeID] != "【蜜罐】" {
			result[nodeID] = label
		}
	}
	return result, rows.Err()
}

// ReportableFindingNodeIDs returns findings that may appear in a task report.
// Findings without endpoint provenance are deliberately handled by callers as
// legacy records, because asset-only matching would hide unrelated services.
func (d *DB) ReportableFindingNodeIDs(taskID int64) (map[int64]struct{}, error) {
	result := map[int64]struct{}{}
	if taskID <= 0 {
		return result, nil
	}
	rows, err := d.Query(`SELECT f.id, f.node_id
		FROM findings f
		WHERE f.task_id=$1 AND f.node_id IS NOT NULL AND `+findingTargetHoneypotNotSuppressedSQL, taskID)
	if err != nil {
		return nil, err
	}
	type findingNode struct {
		findingID int64
		nodeID    int64
	}
	findings := make([]findingNode, 0)
	for rows.Next() {
		var finding findingNode
		if err := rows.Scan(&finding.findingID, &finding.nodeID); err != nil {
			rows.Close()
			return nil, err
		}
		findings = append(findings, finding)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	for _, finding := range findings {
		taskID, endpoint, err := findingTargetEndpointForFinding(d, finding.findingID)
		if err != nil {
			return nil, err
		}
		corroborated, err := findingTargetHostBehaviorCorroborated(d, taskID, endpoint)
		if err != nil {
			return nil, err
		}
		if !corroborated {
			result[finding.nodeID] = struct{}{}
		}
	}
	return result, nil
}
