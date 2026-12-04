package db

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	TaskTargetHoneypotStatusSuspected = "suspected"
	TaskTargetHoneypotStatusAvoided   = "avoided"
	TaskTargetHoneypotStatusIsolated  = "isolated"
	TaskTargetHoneypotStatusResolved  = "resolved"

	IntentBlockedTargetHoneypot = "target_honeypot_avoided"
)

var (
	ErrTaskTargetHoneypotInvalid  = errors.New("invalid task target honeypot")
	ErrTaskTargetHoneypotNotFound = errors.New("task target honeypot not found")
)

// TaskTargetHoneypot is a task-private assessment for one asset. It deliberately
// stores only fixed classifications; target responses and command output belong in
// the existing evidence flow and must not become an execution-control side channel.
type TaskTargetHoneypot struct {
	ID          int64      `json:"id"`
	TaskID      int64      `json:"task_id"`
	AssetID     int64      `json:"asset_id"`
	Port        *int       `json:"port,omitempty"`
	IntentID    *int64     `json:"intent_id,omitempty"`
	Source      string     `json:"source"`
	Signal      string     `json:"signal"`
	Confidence  string     `json:"confidence"`
	Status      string     `json:"status"`
	BlockRuleID *int64     `json:"block_rule_id,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
	AvoidedAt   *time.Time `json:"avoided_at,omitempty"`
	IsolatedAt  *time.Time `json:"isolated_at,omitempty"`
	ResolvedAt  *time.Time `json:"resolved_at,omitempty"`
}

// TaskTargetHoneypotInput accepts fixed labels and an optional target port. The
// caller must not pass raw target content because this record appears in task details.
type TaskTargetHoneypotInput struct {
	TaskID     int64
	AssetID    int64
	Port       int
	IntentID   int64
	Source     string
	Signal     string
	Confidence string
}

// TaskTargetHoneypotIsolation describes the work affected by an asset-local
// avoidance or an operator-confirmed isolation. Running intents are settled by
// Engine after this DB transaction commits.
type TaskTargetHoneypotIsolation struct {
	Risk             *TaskTargetHoneypot
	BlockedIntentIDs []int64
	RunningIntentIDs []int64
	AvoidanceApplied bool
}

func validTargetHoneypotSource(value string) bool {
	return value == "operator" || value == "detector"
}

func validTargetHoneypotSignal(value string) bool {
	switch value {
	case "operator_review", "deception_fingerprint", "interaction_trap", "inconsistent_service":
		return true
	default:
		return false
	}
}

func validTargetHoneypotConfidence(value string) bool {
	return value == "low" || value == "medium" || value == "high"
}

func normalizeTaskTargetHoneypotInput(input TaskTargetHoneypotInput) (TaskTargetHoneypotInput, error) {
	input.Source = strings.TrimSpace(input.Source)
	input.Signal = strings.TrimSpace(input.Signal)
	input.Confidence = strings.TrimSpace(input.Confidence)
	if input.TaskID <= 0 || input.AssetID <= 0 || input.IntentID < 0 {
		return TaskTargetHoneypotInput{}, fmt.Errorf("%w: task, asset and intent ids must be positive", ErrTaskTargetHoneypotInvalid)
	}
	if !validTargetHoneypotSource(input.Source) || !validTargetHoneypotSignal(input.Signal) || !validTargetHoneypotConfidence(input.Confidence) {
		return TaskTargetHoneypotInput{}, fmt.Errorf("%w: unsupported source, signal or confidence", ErrTaskTargetHoneypotInvalid)
	}
	if input.Port < 0 || input.Port > 65535 {
		return TaskTargetHoneypotInput{}, fmt.Errorf("%w: port must be omitted or between 1 and 65535", ErrTaskTargetHoneypotInvalid)
	}
	return input, nil
}

func scanTaskTargetHoneypot(row interface{ Scan(...any) error }) (*TaskTargetHoneypot, error) {
	var risk TaskTargetHoneypot
	var intentID, blockRuleID, port sql.NullInt64
	var avoidedAt, isolatedAt, resolvedAt sql.NullTime
	if err := row.Scan(
		&risk.ID, &risk.TaskID, &risk.AssetID, &intentID, &risk.Source, &risk.Signal,
		&risk.Confidence, &risk.Status, &blockRuleID, &risk.CreatedAt, &risk.UpdatedAt,
		&avoidedAt, &isolatedAt, &resolvedAt, &port,
	); err != nil {
		return nil, err
	}
	if intentID.Valid {
		risk.IntentID = &intentID.Int64
	}
	if port.Valid {
		value := int(port.Int64)
		risk.Port = &value
	}
	if blockRuleID.Valid {
		risk.BlockRuleID = &blockRuleID.Int64
	}
	if avoidedAt.Valid {
		risk.AvoidedAt = &avoidedAt.Time
	}
	if isolatedAt.Valid {
		risk.IsolatedAt = &isolatedAt.Time
	}
	if resolvedAt.Valid {
		risk.ResolvedAt = &resolvedAt.Time
	}
	return &risk, nil
}

const taskTargetHoneypotCols = `id, task_id, asset_id, intent_id, source, signal, confidence, status, block_rule_id, created_at, updated_at, avoided_at, isolated_at, resolved_at, target_port`

const taskTargetHoneypotRiskCols = `risk.id, risk.task_id, risk.asset_id, risk.intent_id, risk.source, risk.signal, risk.confidence, risk.status, risk.block_rule_id, risk.created_at, risk.updated_at, risk.avoided_at, risk.isolated_at, risk.resolved_at, risk.target_port`

// ListTaskTargetHoneypots returns task-local risk assessments. Shared assets are
// intentionally not queried outside the task because an assessment is contextual.
func (d *DB) ListTaskTargetHoneypots(taskID int64) ([]*TaskTargetHoneypot, error) {
	if taskID <= 0 {
		return nil, fmt.Errorf("%w: task id must be positive", ErrTaskTargetHoneypotInvalid)
	}
	rows, err := d.Query(`SELECT `+taskTargetHoneypotCols+`
		FROM task_target_honeypots WHERE task_id=$1 ORDER BY updated_at DESC, id DESC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]*TaskTargetHoneypot, 0)
	for rows.Next() {
		risk, err := scanTaskTargetHoneypot(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, risk)
	}
	return out, rows.Err()
}

type taskTargetHoneypotQueryer interface {
	QueryRow(string, ...any) *sql.Row
}

// RecordTaskTargetHoneypot records or refreshes a reviewable signal. It proves the
// asset belongs to the task in the INSERT itself, avoiding accidental global labels.
// A completed avoidance or isolation retains its original trigger classification,
// so lower-confidence follow-up signals cannot downgrade an applied stop-loss.
// Callers that must stop work should use RecordAndAvoidTaskTargetHoneypot instead.
func (d *DB) RecordTaskTargetHoneypot(input TaskTargetHoneypotInput) (*TaskTargetHoneypot, error) {
	input, err := normalizeTaskTargetHoneypotInput(input)
	if err != nil {
		return nil, err
	}
	return recordTaskTargetHoneypot(d, input)
}

func recordTaskTargetHoneypot(queryer taskTargetHoneypotQueryer, input TaskTargetHoneypotInput) (*TaskTargetHoneypot, error) {
	risk, err := scanTaskTargetHoneypot(queryer.QueryRow(`
	INSERT INTO task_target_honeypots(task_id, asset_id, intent_id, source, signal, confidence, target_port)
	SELECT task.id, asset.id, NULLIF($3, 0), $4, $5, $6, NULLIF($7, 0)
	FROM tasks task
	JOIN assets asset ON asset.id=$2 AND task.id=ANY(asset.task_ids)
	WHERE task.id=$1 AND task.deleted_at IS NULL
	  AND ($3=0 OR EXISTS (
		SELECT 1
		FROM exploration_nodes intent
		JOIN exploration_anchors anchor ON anchor.node_id=intent.id AND anchor.asset_id=asset.id
		WHERE intent.id=$3 AND intent.exploration_id=task.exploration_id AND intent.kind='intent'
	  ))
	ON CONFLICT (task_id, asset_id) DO UPDATE
	SET intent_id=CASE WHEN task_target_honeypots.status IN ('avoided','isolated')
	                       THEN task_target_honeypots.intent_id
	                       ELSE COALESCE(EXCLUDED.intent_id, task_target_honeypots.intent_id) END,
	    source=CASE WHEN task_target_honeypots.status IN ('avoided','isolated')
	                  THEN task_target_honeypots.source ELSE EXCLUDED.source END,
	    signal=CASE WHEN task_target_honeypots.status IN ('avoided','isolated')
	                  THEN task_target_honeypots.signal ELSE EXCLUDED.signal END,
	    confidence=CASE WHEN task_target_honeypots.status IN ('avoided','isolated')
	                      THEN task_target_honeypots.confidence ELSE EXCLUDED.confidence END,
	    target_port=CASE WHEN task_target_honeypots.status IN ('avoided','isolated')
	                       THEN task_target_honeypots.target_port
	                       ELSE EXCLUDED.target_port END,
	    status=CASE WHEN task_target_honeypots.status='resolved' THEN 'suspected' ELSE task_target_honeypots.status END,
	    block_rule_id=CASE WHEN task_target_honeypots.status='resolved' THEN NULL ELSE task_target_honeypots.block_rule_id END,
	    avoided_at=CASE WHEN task_target_honeypots.status='resolved' THEN NULL ELSE task_target_honeypots.avoided_at END,
	    resolved_at=CASE WHEN task_target_honeypots.status='resolved' THEN NULL ELSE task_target_honeypots.resolved_at END
	RETURNING `+taskTargetHoneypotCols,
		input.TaskID, input.AssetID, input.IntentID, input.Source, input.Signal, input.Confidence, input.Port))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("%w: task or task asset does not exist", ErrTaskTargetHoneypotNotFound)
	}
	return risk, err
}

// RecordAndAvoidTaskTargetHoneypot makes a valid signal and its exact task-local
// stop-loss one transaction. A signal that cannot produce an exact rule rolls back
// instead of leaving a review record that falsely appears to have stopped work.
func (d *DB) RecordAndAvoidTaskTargetHoneypot(input TaskTargetHoneypotInput) (*TaskTargetHoneypotIsolation, error) {
	input, err := normalizeTaskTargetHoneypotInput(input)
	if err != nil {
		return nil, err
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	risk, err := recordTaskTargetHoneypot(tx, input)
	if err != nil {
		return nil, err
	}
	result, err := containTaskTargetHoneypotTx(tx, input.TaskID, risk.ID, automaticTargetHoneypotAvoidance)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return result, nil
}

func targetHoneypotExactRule(url, domain, ip string) (kind, pattern string, err error) {
	if value := strings.TrimSpace(url); value != "" {
		return "exact_url", value, nil
	}
	if value := strings.TrimSpace(domain); value != "" {
		return "exact_domain", value, nil
	}
	if value := strings.TrimSpace(ip); value != "" {
		return "exact_ip", value, nil
	}
	return "", "", fmt.Errorf("%w: asset has no exact URL, domain or IP target", ErrTaskTargetHoneypotInvalid)
}

type targetHoneypotAsset struct {
	URL    string
	Domain string
	IP     string
}

type targetHoneypotContainment struct {
	status        string
	blockNote     string
	blockedReason string
}

var (
	automaticTargetHoneypotAvoidance = targetHoneypotContainment{
		status:        TaskTargetHoneypotStatusAvoided,
		blockNote:     "蜜罐识别与规避：明确蜜罐自动止损",
		blockedReason: IntentBlockedTargetHoneypot,
	}
	operatorTargetHoneypotIsolation = targetHoneypotContainment{
		status:        TaskTargetHoneypotStatusIsolated,
		blockNote:     "蜜罐识别与规避：操作员确认的目标资产隔离",
		blockedReason: IntentBlockedTargetHoneypot,
	}
)

// AvoidTaskTargetHoneypot applies an immediate, task-local stop-loss after a
// valid structured signal. The operator can later confirm isolation or lift the
// avoidance; neither action restarts work implicitly.
func (d *DB) AvoidTaskTargetHoneypot(taskID, riskID int64) (*TaskTargetHoneypotIsolation, error) {
	return d.containTaskTargetHoneypot(taskID, riskID, automaticTargetHoneypotAvoidance)
}

// IsolateTaskTargetHoneypot confirms the operator review. It strengthens an
// existing automatic avoidance without creating a second task-local block rule.
func (d *DB) IsolateTaskTargetHoneypot(taskID, riskID int64) (*TaskTargetHoneypotIsolation, error) {
	return d.containTaskTargetHoneypot(taskID, riskID, operatorTargetHoneypotIsolation)
}

// containTaskTargetHoneypot creates one exact task-local block rule and blocks
// related work. Running work is returned only after the transaction is durable.
func (d *DB) containTaskTargetHoneypot(taskID, riskID int64, mode targetHoneypotContainment) (*TaskTargetHoneypotIsolation, error) {
	if taskID <= 0 || riskID <= 0 {
		return nil, fmt.Errorf("%w: task and risk ids must be positive", ErrTaskTargetHoneypotInvalid)
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	result, err := containTaskTargetHoneypotTx(tx, taskID, riskID, mode)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return result, nil
}

func containTaskTargetHoneypotTx(tx *sql.Tx, taskID, riskID int64, mode targetHoneypotContainment) (*TaskTargetHoneypotIsolation, error) {
	var asset targetHoneypotAsset
	risk, err := scanTaskTargetHoneypot(tx.QueryRow(`
	SELECT `+taskTargetHoneypotRiskCols+`
	FROM task_target_honeypots risk
	JOIN tasks task ON task.id=risk.task_id AND task.deleted_at IS NULL
	JOIN assets asset ON asset.id=risk.asset_id AND task.id=ANY(asset.task_ids)
	WHERE risk.id=$1 AND risk.task_id=$2
	FOR UPDATE`, riskID, taskID))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("%w: risk or task asset does not exist", ErrTaskTargetHoneypotNotFound)
		}
		return nil, err
	}
	// Keep asset coordinates out of the risk DTO: this table is task-private audit
	// state, whereas the asset remains the authoritative target descriptor.
	if err := tx.QueryRow(`SELECT COALESCE(url,''), COALESCE(domain,''), COALESCE(ip,'') FROM assets WHERE id=$1`, risk.AssetID).
		Scan(&asset.URL, &asset.Domain, &asset.IP); err != nil {
		return nil, err
	}
	if risk.Status == TaskTargetHoneypotStatusResolved {
		return nil, fmt.Errorf("%w: resolved risk must be reviewed again before containment", ErrTaskTargetHoneypotInvalid)
	}
	if risk.Status == TaskTargetHoneypotStatusIsolated {
		return &TaskTargetHoneypotIsolation{Risk: risk}, nil
	}
	if risk.Status == TaskTargetHoneypotStatusAvoided {
		if mode.status == TaskTargetHoneypotStatusAvoided {
			return &TaskTargetHoneypotIsolation{Risk: risk}, nil
		}
		if !risk.BlockRuleIDValid() {
			return nil, fmt.Errorf("%w: avoided risk has no block rule", ErrTaskTargetHoneypotInvalid)
		}
		if _, err := tx.Exec(`UPDATE task_intercept_rules SET enabled=true, note=$3 WHERE id=$1 AND task_id=$2`, *risk.BlockRuleID, taskID, mode.blockNote); err != nil {
			return nil, err
		}
		risk, err = scanTaskTargetHoneypot(tx.QueryRow(`
		UPDATE task_target_honeypots
		SET status='isolated', isolated_at=now(), resolved_at=NULL
		WHERE id=$1 AND task_id=$2
		RETURNING `+taskTargetHoneypotCols, riskID, taskID))
		if err != nil {
			return nil, err
		}
		return &TaskTargetHoneypotIsolation{Risk: risk}, nil
	}

	kind, pattern, err := targetHoneypotExactRule(asset.URL, asset.Domain, asset.IP)
	if err != nil {
		return nil, err
	}
	var blockRuleID int64
	if err := tx.QueryRow(`
	INSERT INTO task_intercept_rules(task_id, enabled, action, kind, pattern, note)
	VALUES ($1, true, 'block', $2, $3, $4)
	RETURNING id`, taskID, kind, pattern, mode.blockNote).Scan(&blockRuleID); err != nil {
		return nil, err
	}
	if mode.status == TaskTargetHoneypotStatusAvoided {
		risk, err = scanTaskTargetHoneypot(tx.QueryRow(`
		UPDATE task_target_honeypots
		SET status='avoided', block_rule_id=$3, avoided_at=now(), isolated_at=NULL, resolved_at=NULL
		WHERE id=$1 AND task_id=$2
		RETURNING `+taskTargetHoneypotCols, riskID, taskID, blockRuleID))
	} else {
		risk, err = scanTaskTargetHoneypot(tx.QueryRow(`
		UPDATE task_target_honeypots
		SET status='isolated', block_rule_id=$3, isolated_at=now(), resolved_at=NULL
		WHERE id=$1 AND task_id=$2
		RETURNING `+taskTargetHoneypotCols, riskID, taskID, blockRuleID))
	}
	if err != nil {
		return nil, err
	}

	rows, err := tx.Query(`
	UPDATE exploration_nodes intent
	SET state='blocked', blocked_reason=$1, completed_at=now()
	FROM exploration_anchors anchor
	JOIN tasks task ON task.id=$2
	WHERE intent.id=anchor.node_id
	  AND intent.exploration_id=task.exploration_id
	  AND intent.kind='intent'
	  AND anchor.asset_id=$3
	  AND intent.state IN ('open','paused')
	RETURNING intent.id`, mode.blockedReason, taskID, risk.AssetID)
	if err != nil {
		return nil, err
	}
	blocked := make([]int64, 0)
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		blocked = append(blocked, id)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}

	runningRows, err := tx.Query(`
	SELECT DISTINCT intent.id
	FROM exploration_nodes intent
	JOIN exploration_anchors anchor ON anchor.node_id=intent.id
	JOIN tasks task ON task.id=$1 AND task.exploration_id=intent.exploration_id
	WHERE intent.kind='intent' AND intent.state='running' AND anchor.asset_id=$2`, taskID, risk.AssetID)
	if err != nil {
		return nil, err
	}
	running := make([]int64, 0)
	for runningRows.Next() {
		var id int64
		if err := runningRows.Scan(&id); err != nil {
			runningRows.Close()
			return nil, err
		}
		running = append(running, id)
	}
	if err := runningRows.Close(); err != nil {
		return nil, err
	}
	return &TaskTargetHoneypotIsolation{
		Risk:             risk,
		BlockedIntentIDs: blocked,
		RunningIntentIDs: running,
		AvoidanceApplied: mode.status == TaskTargetHoneypotStatusAvoided,
	}, nil
}

// ResolveTaskTargetHoneypot stops only the rule created for this assessment. It
// intentionally leaves blocked intents untouched so prior high-risk work is never
// resumed implicitly.
func (d *DB) ResolveTaskTargetHoneypot(taskID, riskID int64) (*TaskTargetHoneypot, error) {
	if taskID <= 0 || riskID <= 0 {
		return nil, fmt.Errorf("%w: task and risk ids must be positive", ErrTaskTargetHoneypotInvalid)
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	var blockRuleID sql.NullInt64
	if err := tx.QueryRow(`SELECT block_rule_id FROM task_target_honeypots WHERE id=$1 AND task_id=$2 FOR UPDATE`, riskID, taskID).
		Scan(&blockRuleID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("%w: risk does not exist", ErrTaskTargetHoneypotNotFound)
		}
		return nil, err
	}
	if blockRuleID.Valid {
		if _, err := tx.Exec(`UPDATE task_intercept_rules SET enabled=false WHERE id=$1 AND task_id=$2`, blockRuleID.Int64, taskID); err != nil {
			return nil, err
		}
	}
	risk, err := scanTaskTargetHoneypot(tx.QueryRow(`
	UPDATE task_target_honeypots
	SET status='resolved', resolved_at=now()
	WHERE id=$1 AND task_id=$2
	RETURNING `+taskTargetHoneypotCols, riskID, taskID))
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return risk, nil
}

// TaskTargetHoneypotIntentAvoided is an execution-time guard against an intent
// being claimed between automatic stop-loss or operator isolation and startup.
func (d *DB) TaskTargetHoneypotIntentAvoided(taskID, intentID int64) (bool, error) {
	if taskID <= 0 || intentID <= 0 {
		return false, fmt.Errorf("%w: task and intent ids must be positive", ErrTaskTargetHoneypotInvalid)
	}
	var isolated bool
	err := d.QueryRow(`
	SELECT EXISTS(
		SELECT 1
		FROM task_target_honeypots risk
		JOIN tasks task ON task.id=risk.task_id AND task.deleted_at IS NULL
		JOIN exploration_nodes intent ON intent.id=$2 AND intent.exploration_id=task.exploration_id
		JOIN exploration_anchors anchor ON anchor.node_id=intent.id AND anchor.asset_id=risk.asset_id
		WHERE risk.task_id=$1 AND risk.status IN ('avoided','isolated')
	)`, taskID, intentID).Scan(&isolated)
	return isolated, err
}

// BlockRuleIDValid keeps a containment invariant explicit at the status
// transition boundary instead of treating a missing rule as an implicit allow.
func (risk *TaskTargetHoneypot) BlockRuleIDValid() bool {
	return risk != nil && risk.BlockRuleID != nil && *risk.BlockRuleID > 0
}
