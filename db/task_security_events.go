package db

import (
	"database/sql"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	// SecurityEventRunnerIntegrity indicates the disposable runner observed a
	// boundary or self-integrity anomaly. It is deliberately broad until the
	// runner protocol has stable, separately versioned classifiers.
	SecurityEventRunnerIntegrity = "runner_integrity"
	maxSecurityEventSource       = 80
	maxSecurityEventType         = 80
	maxSecurityEventDetail       = 640
	maxTaskSecurityEvents        = 100
)

var securityEventLabel = regexp.MustCompile(`^[A-Za-z0-9._:=/-]*$`)

// TaskSecurityEvent is a classified task-level security event. Egress denials
// may include a normalized destination host and port, but never a URL path,
// tool output, environment variables, request headers, or response bodies.
type TaskSecurityEvent struct {
	ID         int64     `json:"id"`
	TaskID     int64     `json:"task_id"`
	IntentID   *int64    `json:"intent_id,omitempty"`
	Source     string    `json:"source"`
	EventType  string    `json:"event_type"`
	Severity   string    `json:"severity"`
	Detail     string    `json:"detail,omitempty"`
	Category   string    `json:"category,omitempty"`
	TargetHost string    `json:"target_host,omitempty"`
	TargetPort int       `json:"target_port,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
}

// TaskSecurityEventInput is intentionally small because it crosses an
// execution-boundary audit path. Egress events may add only normalized host and
// port labels; callers cannot attach arbitrary execution data.
type TaskSecurityEventInput struct {
	TaskID    int64
	IntentID  int64
	Source    string
	EventType string
	Severity  string
	Detail    string
}

func normalizeSecurityEventText(value string, max int) string {
	value = strings.TrimSpace(strings.ToValidUTF8(value, ""))
	runes := []rune(value)
	if len(runes) <= max {
		return value
	}
	return string(runes[:max])
}

func validateTaskSecurityEvent(input TaskSecurityEventInput) (TaskSecurityEventInput, error) {
	if input.TaskID <= 0 {
		return TaskSecurityEventInput{}, fmt.Errorf("task id must be positive")
	}
	if input.IntentID < 0 {
		return TaskSecurityEventInput{}, fmt.Errorf("intent id must not be negative")
	}
	input.Source = normalizeSecurityEventText(input.Source, maxSecurityEventSource)
	input.EventType = normalizeSecurityEventText(input.EventType, maxSecurityEventType)
	input.Severity = normalizeSecurityEventText(input.Severity, 16)
	input.Detail = normalizeSecurityEventText(input.Detail, maxSecurityEventDetail)
	if input.Source == "" {
		return TaskSecurityEventInput{}, fmt.Errorf("security event source is required")
	}
	if input.EventType == "" {
		return TaskSecurityEventInput{}, fmt.Errorf("security event type is required")
	}
	if !securityEventLabel.MatchString(input.Source) || !securityEventLabel.MatchString(input.EventType) ||
		(input.Detail != "" && !securityEventLabel.MatchString(input.Detail)) {
		return TaskSecurityEventInput{}, fmt.Errorf("security event fields must be classifier labels")
	}
	if input.Severity != "info" && input.Severity != "warning" && input.Severity != "critical" {
		return TaskSecurityEventInput{}, fmt.Errorf("invalid security event severity")
	}
	return input, nil
}

func scanTaskSecurityEvent(sc interface{ Scan(...any) error }) (*TaskSecurityEvent, error) {
	var event TaskSecurityEvent
	var intentID sql.NullInt64
	if err := sc.Scan(&event.ID, &event.TaskID, &intentID, &event.Source, &event.EventType, &event.Severity, &event.Detail, &event.CreatedAt); err != nil {
		return nil, err
	}
	if intentID.Valid {
		event.IntentID = &intentID.Int64
	}
	populateSandboxEgressEventFields(&event)
	return &event, nil
}

func populateSandboxEgressEventFields(event *TaskSecurityEvent) {
	if event == nil || event.Source != "sandbox_egress" || event.EventType != "sandbox_egress_denied" {
		return
	}
	for _, field := range strings.Split(event.Detail, "/") {
		key, value, ok := strings.Cut(field, "=")
		if !ok {
			continue
		}
		switch key {
		case "category":
			if value == "scope" || value == "intercept" || value == "protected_destination" {
				event.Category = value
			}
		case "host":
			if value != "" && len(value) <= 253 && securityEventLabel.MatchString(value) {
				event.TargetHost = value
			}
		case "port":
			port, err := strconv.Atoi(value)
			if err == nil && port >= 1 && port <= 65535 {
				event.TargetPort = port
			}
		}
	}
}

// AppendTaskSecurityEvent stores a classified security event. It intentionally
// accepts no arbitrary metadata so a compromised runner cannot turn the audit
// table into a second channel for secrets, commands, or response data.
func (d *DB) AppendTaskSecurityEvent(input TaskSecurityEventInput) (*TaskSecurityEvent, error) {
	input, err := validateTaskSecurityEvent(input)
	if err != nil {
		return nil, err
	}
	return scanTaskSecurityEvent(d.QueryRow(`
	INSERT INTO task_security_events(task_id, intent_id, source, event_type, severity, detail)
	VALUES ($1, NULLIF($2, 0), $3, $4, $5, $6)
	RETURNING id, task_id, intent_id, source, event_type, severity, detail, created_at`,
		input.TaskID, input.IntentID, input.Source, input.EventType, input.Severity, input.Detail))
}

// ListTaskSecurityEventsPage returns one newest-first page and the matching total.
func (d *DB) ListTaskSecurityEventsPage(taskID int64, offset, limit int) ([]*TaskSecurityEvent, int64, error) {
	return d.listTaskSecurityEventsPage(taskID, offset, limit, false)
}

// ListTaskEnvironmentSecurityEventsPage excludes target-side events so an
// execution-boundary view is not mixed with target assessment records.
func (d *DB) ListTaskEnvironmentSecurityEventsPage(taskID int64, offset, limit int) ([]*TaskSecurityEvent, int64, error) {
	return d.listTaskSecurityEventsPage(taskID, offset, limit, true)
}

func (d *DB) listTaskSecurityEventsPage(taskID int64, offset, limit int, environmentOnly bool) ([]*TaskSecurityEvent, int64, error) {
	if taskID <= 0 {
		return nil, 0, fmt.Errorf("task id must be positive")
	}
	if limit <= 0 || limit > maxTaskSecurityEvents {
		limit = maxTaskSecurityEvents
	}
	if offset < 0 {
		return nil, 0, fmt.Errorf("event offset must not be negative")
	}
	where := "task_id=$1"
	if environmentOnly {
		where += " AND source <> 'target_asset'"
	}
	var total int64
	if err := d.QueryRow("SELECT COUNT(*) FROM task_security_events WHERE "+where, taskID).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := d.Query(`
	SELECT id, task_id, intent_id, source, event_type, severity, detail, created_at
	FROM task_security_events
		WHERE `+where+`
	ORDER BY created_at DESC, id DESC
		LIMIT $2 OFFSET $3`, taskID, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	events := make([]*TaskSecurityEvent, 0)
	for rows.Next() {
		event, err := scanTaskSecurityEvent(rows)
		if err != nil {
			return nil, 0, err
		}
		events = append(events, event)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return events, total, nil
}

// ListTaskSecurityEvents preserves the bounded newest-first query used by
// internal callers that do not need a total.
func (d *DB) ListTaskSecurityEvents(taskID int64, limit int) ([]*TaskSecurityEvent, error) {
	events, _, err := d.ListTaskSecurityEventsPage(taskID, 0, limit)
	return events, err
}
