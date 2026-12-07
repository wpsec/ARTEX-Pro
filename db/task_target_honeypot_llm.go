package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	TaskTargetHoneypotLLMAssessmentShadow    = "shadow"
	TaskTargetHoneypotLLMAssessmentDisplayed = "displayed"
	TaskTargetHoneypotLLMAssessmentAccepted  = "accepted"
	TaskTargetHoneypotLLMAssessmentRejected  = "rejected"
	TaskTargetHoneypotLLMAssessmentExpired   = "expired"
	TaskTargetHoneypotLLMAssessmentFailed    = "failed"
)

// TaskTargetHoneypotLLMAssessment exposes the bounded result while keeping the
// original model input in a separate task-scoped database column.
type TaskTargetHoneypotLLMAssessment struct {
	ID                      int64     `json:"id"`
	RiskID                  int64     `json:"risk_id"`
	TaskID                  int64     `json:"task_id"`
	Assessment              string    `json:"assessment,omitempty"`
	Confidence              string    `json:"confidence,omitempty"`
	SupportingSignalIDs     []string  `json:"supporting_signal_ids"`
	CounterSignalIDs        []string  `json:"counter_signal_ids"`
	RecommendedVerification string    `json:"recommended_verification,omitempty"`
	ReasonCode              string    `json:"reason_code,omitempty"`
	AdversarialAnalysis     string    `json:"adversarial_analysis,omitempty"`
	SummaryHash             string    `json:"summary_hash"`
	RuleVersion             string    `json:"rule_version"`
	PromptVersion           string    `json:"prompt_version"`
	ModelID                 string    `json:"model_id,omitempty"`
	State                   string    `json:"state"`
	LatencyMS               int       `json:"latency_ms,omitempty"`
	FailureClass            string    `json:"failure_class,omitempty"`
	CreatedAt               time.Time `json:"created_at"`
	UpdatedAt               time.Time `json:"updated_at"`
}

type TaskTargetHoneypotLLMAssessmentInput struct {
	RiskID          int64
	TaskID          int64
	SummaryHash     string
	RuleVersion     string
	PromptVersion   string
	AssessmentInput []byte
}

type TaskTargetHoneypotLLMAssessmentResult struct {
	Assessment              string
	Confidence              string
	SupportingSignalIDs     []string
	CounterSignalIDs        []string
	RecommendedVerification string
	ReasonCode              string
	AdversarialAnalysis     string
	ModelID                 string
	LatencyMS               int
}

const taskTargetHoneypotLLMAssessmentCols = `id, risk_id, task_id,
COALESCE(assessment,''), COALESCE(confidence,''), supporting_signal_ids, counter_signal_ids,
	COALESCE(recommended_verification,''), COALESCE(reason_code,''), COALESCE(adversarial_analysis,''), summary_hash, rule_version,
prompt_version, COALESCE(model_id,''), state, COALESCE(latency_ms,0), COALESCE(failure_class,''),
created_at, updated_at`

func scanTaskTargetHoneypotLLMAssessment(row interface{ Scan(...any) error }) (*TaskTargetHoneypotLLMAssessment, error) {
	var assessment TaskTargetHoneypotLLMAssessment
	var supporting, counter []byte
	if err := row.Scan(
		&assessment.ID, &assessment.RiskID, &assessment.TaskID,
		&assessment.Assessment, &assessment.Confidence, &supporting, &counter,
		&assessment.RecommendedVerification, &assessment.ReasonCode, &assessment.AdversarialAnalysis, &assessment.SummaryHash,
		&assessment.RuleVersion, &assessment.PromptVersion, &assessment.ModelID, &assessment.State,
		&assessment.LatencyMS, &assessment.FailureClass, &assessment.CreatedAt, &assessment.UpdatedAt,
	); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(supporting, &assessment.SupportingSignalIDs); err != nil {
		return nil, fmt.Errorf("decode supporting signal ids: %w", err)
	}
	if err := json.Unmarshal(counter, &assessment.CounterSignalIDs); err != nil {
		return nil, fmt.Errorf("decode counter signal ids: %w", err)
	}
	return &assessment, nil
}

func validTaskTargetHoneypotLLMAssessmentState(value string) bool {
	switch value {
	case TaskTargetHoneypotLLMAssessmentShadow, TaskTargetHoneypotLLMAssessmentDisplayed,
		TaskTargetHoneypotLLMAssessmentAccepted, TaskTargetHoneypotLLMAssessmentRejected,
		TaskTargetHoneypotLLMAssessmentExpired, TaskTargetHoneypotLLMAssessmentFailed:
		return true
	default:
		return false
	}
}

func normalizeTaskTargetHoneypotLLMAssessmentInput(input TaskTargetHoneypotLLMAssessmentInput) (TaskTargetHoneypotLLMAssessmentInput, error) {
	input.SummaryHash = strings.TrimSpace(input.SummaryHash)
	input.RuleVersion = strings.TrimSpace(input.RuleVersion)
	input.PromptVersion = strings.TrimSpace(input.PromptVersion)
	var inputFields map[string]json.RawMessage
	if input.RiskID <= 0 || input.TaskID <= 0 || len(input.SummaryHash) != 64 || input.RuleVersion == "" || input.PromptVersion == "" ||
		len(input.AssessmentInput) == 0 || len(input.AssessmentInput) > 32<<20 || json.Unmarshal(input.AssessmentInput, &inputFields) != nil || inputFields == nil {
		return TaskTargetHoneypotLLMAssessmentInput{}, fmt.Errorf("%w: invalid LLM assessment input", ErrTaskTargetHoneypotInvalid)
	}
	for _, value := range input.SummaryHash {
		if !(value >= '0' && value <= '9') && !(value >= 'a' && value <= 'f') {
			return TaskTargetHoneypotLLMAssessmentInput{}, fmt.Errorf("%w: invalid LLM assessment summary hash", ErrTaskTargetHoneypotInvalid)
		}
	}
	return input, nil
}

// CreateTaskTargetHoneypotLLMAssessment stores the exact model input once per
// versioned evidence hash. Returning created=false avoids duplicate requests.
func (d *DB) CreateTaskTargetHoneypotLLMAssessment(input TaskTargetHoneypotLLMAssessmentInput) (*TaskTargetHoneypotLLMAssessment, bool, error) {
	input, err := normalizeTaskTargetHoneypotLLMAssessmentInput(input)
	if err != nil {
		return nil, false, err
	}
	assessment, err := scanTaskTargetHoneypotLLMAssessment(d.QueryRow(`
		INSERT INTO task_target_honeypot_llm_assessments(
			risk_id, task_id, summary_hash, rule_version, prompt_version, assessment_input, state
		)
			SELECT risk.id, risk.task_id, $3, $4, $5, $6::text, 'shadow'
		FROM task_target_honeypots risk
		JOIN tasks task ON task.id=risk.task_id AND task.deleted_at IS NULL
		WHERE risk.id=$1 AND risk.task_id=$2 AND risk.status='suspected'
		ON CONFLICT (risk_id, summary_hash) DO NOTHING
		RETURNING `+taskTargetHoneypotLLMAssessmentCols, input.RiskID, input.TaskID,
		input.SummaryHash, input.RuleVersion, input.PromptVersion, string(input.AssessmentInput)))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return assessment, true, nil
}

// TaskTargetHoneypotLLMAssessmentInput returns the exact task-owned input for
// an authorized offline replay. It is intentionally separate from list DTOs.
func (d *DB) TaskTargetHoneypotLLMAssessmentInput(taskID, assessmentID int64) ([]byte, error) {
	if taskID <= 0 || assessmentID <= 0 {
		return nil, fmt.Errorf("%w: invalid LLM assessment replay key", ErrTaskTargetHoneypotInvalid)
	}
	var input []byte
	err := d.QueryRow(`SELECT assessment_input FROM task_target_honeypot_llm_assessments WHERE task_id=$1 AND id=$2`, taskID, assessmentID).Scan(&input)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrTaskTargetHoneypotNotFound
	}
	return input, err
}

func marshalTaskTargetHoneypotLLMSignalIDs(ids []string) ([]byte, error) {
	if len(ids) > 8 {
		return nil, fmt.Errorf("%w: too many LLM assessment signal ids", ErrTaskTargetHoneypotInvalid)
	}
	if ids == nil {
		ids = []string{}
	}
	seen := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		if !strings.HasPrefix(id, "target_honeypot:") || !validTargetHoneypotSignal(strings.TrimPrefix(id, "target_honeypot:")) {
			return nil, fmt.Errorf("%w: invalid LLM assessment signal id", ErrTaskTargetHoneypotInvalid)
		}
		if _, exists := seen[id]; exists {
			return nil, fmt.Errorf("%w: duplicate LLM assessment signal id", ErrTaskTargetHoneypotInvalid)
		}
		seen[id] = struct{}{}
	}
	return json.Marshal(ids)
}

func normalizeTaskTargetHoneypotLLMAssessmentResult(result TaskTargetHoneypotLLMAssessmentResult) (TaskTargetHoneypotLLMAssessmentResult, error) {
	result.Assessment = strings.TrimSpace(result.Assessment)
	result.Confidence = strings.TrimSpace(result.Confidence)
	result.RecommendedVerification = strings.TrimSpace(result.RecommendedVerification)
	result.ReasonCode = strings.TrimSpace(result.ReasonCode)
	result.ModelID = strings.TrimSpace(result.ModelID)
	if result.Assessment != "normal" && result.Assessment != "suspected" && result.Assessment != "needs_verification" &&
		result.Assessment != "confirmed_honeypot" && result.Assessment != "inconclusive" {
		return TaskTargetHoneypotLLMAssessmentResult{}, fmt.Errorf("%w: invalid LLM assessment", ErrTaskTargetHoneypotInvalid)
	}
	if result.Confidence != "low" && result.Confidence != "medium" && result.Confidence != "high" {
		return TaskTargetHoneypotLLMAssessmentResult{}, fmt.Errorf("%w: invalid LLM assessment confidence", ErrTaskTargetHoneypotInvalid)
	}
	switch result.RecommendedVerification {
	case "none", "independent_request", "cross_service_comparison":
	default:
		return TaskTargetHoneypotLLMAssessmentResult{}, fmt.Errorf("%w: invalid LLM verification recommendation", ErrTaskTargetHoneypotInvalid)
	}
	switch result.ReasonCode {
	case "fixed_signals_support_suspicion", "fixed_signals_inconclusive", "fixed_signals_conflict", "prioritize_independent_verification",
		"confirmed_honeypot_evidence", "normal_behavior_explained", "evidence_inconclusive":
	default:
		return TaskTargetHoneypotLLMAssessmentResult{}, fmt.Errorf("%w: invalid LLM reason code", ErrTaskTargetHoneypotInvalid)
	}
	if (result.Assessment == "needs_verification" || result.Assessment == "inconclusive") && result.RecommendedVerification == "none" {
		return TaskTargetHoneypotLLMAssessmentResult{}, fmt.Errorf("%w: verification assessment needs a recommendation", ErrTaskTargetHoneypotInvalid)
	}
	if result.Assessment != "needs_verification" && result.Assessment != "inconclusive" && result.RecommendedVerification != "none" {
		return TaskTargetHoneypotLLMAssessmentResult{}, fmt.Errorf("%w: non-verification assessment cannot request verification", ErrTaskTargetHoneypotInvalid)
	}
	if result.LatencyMS < 0 || result.LatencyMS > 120000 || len(result.ModelID) > 256 || len([]rune(result.AdversarialAnalysis)) > 1000 {
		return TaskTargetHoneypotLLMAssessmentResult{}, fmt.Errorf("%w: invalid LLM assessment metadata", ErrTaskTargetHoneypotInvalid)
	}
	if _, err := marshalTaskTargetHoneypotLLMSignalIDs(result.SupportingSignalIDs); err != nil {
		return TaskTargetHoneypotLLMAssessmentResult{}, err
	}
	if _, err := marshalTaskTargetHoneypotLLMSignalIDs(result.CounterSignalIDs); err != nil {
		return TaskTargetHoneypotLLMAssessmentResult{}, err
	}
	if result.Assessment == "confirmed_honeypot" && (result.Confidence != "high" || len(result.SupportingSignalIDs) == 0) {
		return TaskTargetHoneypotLLMAssessmentResult{}, fmt.Errorf("%w: confirmed honeypot needs high confidence and supporting signals", ErrTaskTargetHoneypotInvalid)
	}
	if result.Assessment == "normal" && (result.Confidence != "high" || len(result.CounterSignalIDs) == 0) {
		return TaskTargetHoneypotLLMAssessmentResult{}, fmt.Errorf("%w: normal assessment needs high confidence and counter signals", ErrTaskTargetHoneypotInvalid)
	}
	if (result.Assessment == "inconclusive" || result.Assessment == "needs_verification") && result.Confidence == "high" {
		return TaskTargetHoneypotLLMAssessmentResult{}, fmt.Errorf("%w: inconclusive or verification assessment cannot have high confidence", ErrTaskTargetHoneypotInvalid)
	}
	if result.Assessment == "confirmed_honeypot" && result.ReasonCode != "confirmed_honeypot_evidence" ||
		result.Assessment == "normal" && result.ReasonCode != "normal_behavior_explained" ||
		result.Assessment == "inconclusive" && result.ReasonCode != "evidence_inconclusive" && result.ReasonCode != "prioritize_independent_verification" {
		return TaskTargetHoneypotLLMAssessmentResult{}, fmt.Errorf("%w: LLM reason code does not match assessment", ErrTaskTargetHoneypotInvalid)
	}
	return result, nil
}

func (d *DB) CompleteTaskTargetHoneypotLLMAssessment(id int64, result TaskTargetHoneypotLLMAssessmentResult) (*TaskTargetHoneypotLLMAssessment, *TaskTargetHoneypotIsolation, error) {
	result, err := normalizeTaskTargetHoneypotLLMAssessmentResult(result)
	if err != nil {
		return nil, nil, err
	}
	supporting, err := marshalTaskTargetHoneypotLLMSignalIDs(result.SupportingSignalIDs)
	if err != nil {
		return nil, nil, err
	}
	counter, err := marshalTaskTargetHoneypotLLMSignalIDs(result.CounterSignalIDs)
	if err != nil {
		return nil, nil, err
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	assessment, err := scanTaskTargetHoneypotLLMAssessment(tx.QueryRow(`
		UPDATE task_target_honeypot_llm_assessments
			SET assessment=$2, confidence=$3, supporting_signal_ids=$4::jsonb, counter_signal_ids=$5::jsonb,
				recommended_verification=$6, reason_code=$7, adversarial_analysis=$8, model_id=$9, latency_ms=$10,
			failure_class='', state='displayed'
		WHERE id=$1 AND state='shadow'
		RETURNING `+taskTargetHoneypotLLMAssessmentCols,
		id, result.Assessment, result.Confidence, string(supporting), string(counter),
		result.RecommendedVerification, result.ReasonCode, result.AdversarialAnalysis, result.ModelID, result.LatencyMS))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, ErrTaskTargetHoneypotNotFound
	}
	if err != nil {
		return nil, nil, err
	}
	isolation, _, err := applyTaskTargetHoneypotLLMVerdictTx(tx, assessment.TaskID, assessment.RiskID, assessment.ID)
	if err != nil {
		return nil, nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, nil, err
	}
	return assessment, isolation, nil
}

// applyTaskTargetHoneypotLLMVerdictTx keeps the model result and its exact endpoint
// action in the same transaction so a confirmed verdict cannot be stored without
// its corresponding isolation rule.
func applyTaskTargetHoneypotLLMVerdictTx(tx *sql.Tx, taskID, riskID, assessmentID int64) (*TaskTargetHoneypotIsolation, bool, error) {
	var riskStatus, assessment, confidence, assessmentState string
	var enabled bool
	err := tx.QueryRow(`
		SELECT risk.status, task.anti_honeypot_enabled, llm.assessment, llm.confidence, llm.state
		FROM task_target_honeypots risk
		JOIN tasks task ON task.id=risk.task_id AND task.deleted_at IS NULL
		JOIN task_target_honeypot_llm_assessments llm ON llm.task_id=risk.task_id AND llm.risk_id=risk.id
		WHERE task.id=$1 AND risk.id=$2 AND llm.id=$3
		  AND llm.id=(
			SELECT latest.id FROM task_target_honeypot_llm_assessments latest
			WHERE latest.task_id=task.id AND latest.risk_id=risk.id
			ORDER BY latest.created_at DESC, latest.id DESC LIMIT 1
		  )
		FOR UPDATE OF task, risk, llm`, taskID, riskID, assessmentID).
		Scan(&riskStatus, &enabled, &assessment, &confidence, &assessmentState)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if !enabled || riskStatus != TaskTargetHoneypotStatusSuspected || assessmentState != TaskTargetHoneypotLLMAssessmentDisplayed {
		return nil, false, nil
	}

	var result *TaskTargetHoneypotIsolation
	if assessment == "confirmed_honeypot" && confidence == "high" {
		result, err = containTaskTargetHoneypotTx(tx, taskID, riskID, llmConfirmedTargetHoneypotIsolation)
	} else if assessment == "normal" && confidence == "high" {
		_, err = tx.Exec(`
			UPDATE task_target_honeypots
			SET status='resolved', resolved_at=now(), verified_at=NULL, verification_basis=''
			WHERE id=$1 AND task_id=$2 AND status='suspected'`, riskID, taskID)
	}
	if err != nil {
		return nil, false, err
	}
	return result, result != nil, nil
}

func (d *DB) FailTaskTargetHoneypotLLMAssessment(id int64, failureClass string, latencyMS int) error {
	failureClass = strings.TrimSpace(failureClass)
	if id <= 0 || latencyMS < 0 || latencyMS > 120000 {
		return fmt.Errorf("%w: invalid LLM assessment failure", ErrTaskTargetHoneypotInvalid)
	}
	switch failureClass {
	case "provider_unavailable", "timeout", "provider_error", "invalid_output", "verdict_action_failed":
	default:
		return fmt.Errorf("%w: invalid LLM assessment failure class", ErrTaskTargetHoneypotInvalid)
	}
	_, err := d.Exec(`UPDATE task_target_honeypot_llm_assessments
		SET state='failed', failure_class=$2, latency_ms=$3
		WHERE id=$1 AND state='shadow'`, id, failureClass, latencyMS)
	return err
}

// LatestTaskTargetHoneypotLLMAssessments returns one latest result per supplied
// task-local risk. Failed calls are intentionally returned too, making the lack
// of an LLM suggestion auditable without exposing provider error text.
func (d *DB) LatestTaskTargetHoneypotLLMAssessments(taskID int64, riskIDs []int64) (map[int64]*TaskTargetHoneypotLLMAssessment, error) {
	out := make(map[int64]*TaskTargetHoneypotLLMAssessment)
	if taskID <= 0 || len(riskIDs) == 0 {
		return out, nil
	}
	args := []any{taskID}
	placeholders := make([]string, 0, len(riskIDs))
	seen := make(map[int64]struct{}, len(riskIDs))
	for _, riskID := range riskIDs {
		if riskID <= 0 {
			return nil, fmt.Errorf("%w: invalid LLM assessment risk id", ErrTaskTargetHoneypotInvalid)
		}
		if _, exists := seen[riskID]; exists {
			continue
		}
		seen[riskID] = struct{}{}
		args = append(args, riskID)
		placeholders = append(placeholders, fmt.Sprintf("$%d", len(args)))
	}
	if len(placeholders) == 0 {
		return out, nil
	}
	rows, err := d.Query(`SELECT DISTINCT ON (risk_id) `+taskTargetHoneypotLLMAssessmentCols+`
		FROM task_target_honeypot_llm_assessments
		WHERE task_id=$1 AND risk_id IN (`+strings.Join(placeholders, ",")+`)
		ORDER BY risk_id, created_at DESC, id DESC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		assessment, err := scanTaskTargetHoneypotLLMAssessment(rows)
		if err != nil {
			return nil, err
		}
		out[assessment.RiskID] = assessment
	}
	return out, rows.Err()
}

// SetTaskTargetHoneypotLLMAssessmentFeedback mirrors a final operator action
// into the latest usable suggestion; it does not alter the fixed-rule verdict.
func (d *DB) SetTaskTargetHoneypotLLMAssessmentFeedback(taskID, riskID int64, state string) error {
	if taskID <= 0 || riskID <= 0 || (state != TaskTargetHoneypotLLMAssessmentAccepted && state != TaskTargetHoneypotLLMAssessmentRejected) {
		return fmt.Errorf("%w: invalid LLM assessment feedback", ErrTaskTargetHoneypotInvalid)
	}
	_, err := d.Exec(`UPDATE task_target_honeypot_llm_assessments
		SET state=$3
		WHERE id=(
			SELECT id FROM task_target_honeypot_llm_assessments
			WHERE task_id=$1 AND risk_id=$2 AND state IN ('shadow','displayed')
			ORDER BY created_at DESC, id DESC LIMIT 1
		)`, taskID, riskID, state)
	return err
}
