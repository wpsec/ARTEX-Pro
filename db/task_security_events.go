package db

import (
	"context"
	"database/sql"
	"encoding/base64"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/wpsec/ARTEX-local/honeypotrules"
)

const (
	// SecurityEventRunnerIntegrity indicates the disposable runner observed a
	// boundary or self-integrity anomaly. It is deliberately broad until the
	// runner protocol has stable, separately versioned classifiers.
	SecurityEventRunnerIntegrity = "runner_integrity"
	maxSecurityEventSource       = 80
	maxSecurityEventType         = 80
	maxSecurityEventDetail       = 1024
	maxTaskSecurityEvents        = 100
)

var securityEventLabel = regexp.MustCompile(`^[A-Za-z0-9._:=/_-]*$`)
var egressActivityURL = regexp.MustCompile(`https?://[^\s"'<>\\;&|]+`)
var secretPathSegment = regexp.MustCompile(`(?i)^(?:[a-f0-9]{24,}|[a-z0-9_-]{32,})$`)

// TaskSecurityEvent is a classified task-level security event. Egress denials
// may include a sanitized URL path, but never query strings, commands, tool
// output, environment variables, request headers, or response bodies.
type TaskSecurityEvent struct {
	ID         int64     `json:"id"`
	TaskID     int64     `json:"task_id"`
	IntentID   *int64    `json:"intent_id,omitempty"`
	Source     string    `json:"source"`
	EventType  string    `json:"event_type"`
	Severity   string    `json:"severity"`
	Detail     string    `json:"detail,omitempty"`
	Category   string    `json:"category,omitempty"`
	RuleID     string    `json:"rule_id,omitempty"`
	TargetHost string    `json:"target_host,omitempty"`
	TargetPort int       `json:"target_port,omitempty"`
	TargetPath string    `json:"target_path,omitempty"`
	Occurrence int       `json:"occurrence,omitempty"`
	Reason     string    `json:"reason,omitempty"`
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
	if event == nil || (event.Source != "sandbox_egress" && event.Source != "task_egress") || event.EventType != "sandbox_egress_denied" {
		return
	}
	ruleID := ""
	event.Occurrence = 1
	for _, field := range strings.Split(event.Detail, "/") {
		key, value, ok := strings.Cut(field, "=")
		if !ok {
			continue
		}
		switch key {
		case "category":
			if value == "scope" || value == "intercept" || value == "protected_destination" || value == "target_honeypot" || value == "public_service_collection" || value == "target_induced_public_service_collection" || value == "honeypot_rule" {
				event.Category = value
			}
		case "rule_id":
			if value != "" && securityEventLabel.MatchString(value) {
				ruleID = value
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
		case "path_b64":
			decoded, err := base64.RawURLEncoding.DecodeString(value)
			if err == nil {
				event.TargetPath = SanitizeEgressTargetPath(string(decoded))
			}
		}
	}
	if event.Category == "honeypot_rule" {
		event.RuleID = ruleID
		if rule, ok := honeypotrules.Lookup(ruleID); ok {
			event.Reason = rule.Reason
		}
	}
}

// TaskEgressActivityMatch carries only identifiers and sanitized URL paths from
// a Worker call correlated with one captured destination.
type TaskEgressActivityMatch struct {
	ActivityID int64
	Worker     string
	Tool       string
	Path       string
	CreatedAt  time.Time
}

// SanitizeEgressTargetPath keeps a URL path while dropping query strings and
// path segments that resemble credentials or opaque tokens.
func SanitizeEgressTargetPath(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.IsAbs() || parsed.Host != "" || !strings.HasPrefix(parsed.Path, "/") {
		return ""
	}
	segments := strings.Split(parsed.EscapedPath(), "/")
	redactNext := false
	for i := range segments {
		decoded, err := url.PathUnescape(segments[i])
		if err != nil {
			return ""
		}
		lower := strings.ToLower(strings.TrimSpace(decoded))
		if redactNext || secretPathSegment.MatchString(decoded) {
			segments[i] = "%5Bredacted%5D"
			redactNext = false
			continue
		}
		segments[i] = url.PathEscape(decoded)
		switch lower {
		case "token", "access_token", "api_key", "apikey", "secret", "password", "authorization", "credential":
			redactNext = true
		}
	}
	path := strings.Join(segments, "/")
	if len(path) > 384 {
		path = path[:384]
		if cut := strings.LastIndex(path, "/"); cut > 0 {
			path = path[:cut] + "/%5Btruncated%5D"
		}
	}
	return path
}

// TaskEgressActivityMatches correlates a captured destination with nearby
// Worker tool calls without returning command text or tool output.
func (d *DB) TaskEgressActivityMatches(taskID int64, host string, port int, at time.Time) ([]TaskEgressActivityMatch, error) {
	if d == nil || taskID <= 0 || strings.TrimSpace(host) == "" || port < 1 || port > 65535 || at.IsZero() {
		return nil, fmt.Errorf("task, endpoint and event time are required")
	}
	rows, err := d.Query(`
		SELECT activity.id, COALESCE(activity.worker,''), COALESCE(activity.tool,''),
		       COALESCE(activity.detail,''), activity.created_at
		FROM tasks task
		JOIN activity ON activity.exploration_id=task.exploration_id
		WHERE task.id=$1 AND task.deleted_at IS NULL AND activity.kind='tool_use'
		  AND activity.created_at BETWEEN $2::timestamptz - interval '2 minutes'
	                              AND $2::timestamptz + interval '2 minutes'
		ORDER BY activity.created_at, activity.id
		LIMIT 200`, taskID, at)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	wantHost := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	var matches []TaskEgressActivityMatch
	for rows.Next() {
		var match TaskEgressActivityMatch
		var detail string
		if err := rows.Scan(&match.ActivityID, &match.Worker, &match.Tool, &detail, &match.CreatedAt); err != nil {
			return nil, err
		}
		detail = strings.ReplaceAll(detail, `\\/`, `/`)
		for _, raw := range egressActivityURL.FindAllString(detail, 20) {
			parsed, err := url.Parse(strings.TrimRight(raw, ".,;)]}\"'"))
			if err != nil || !strings.EqualFold(strings.TrimSuffix(parsed.Hostname(), "."), wantHost) || egressActivityPort(parsed) != port {
				continue
			}
			match.Path = SanitizeEgressTargetPath(parsed.EscapedPath())
			matches = append(matches, match)
			break
		}
	}
	return matches, rows.Err()
}

func egressActivityPort(parsed *url.URL) int {
	if port := parsed.Port(); port != "" {
		value, err := strconv.Atoi(port)
		if err == nil {
			return value
		}
	}
	switch strings.ToLower(parsed.Scheme) {
	case "http":
		return 80
	case "https":
		return 443
	default:
		return 0
	}
}

// AppendTaskSecurityEvent stores a classified security event. It intentionally
// accepts no arbitrary metadata so a compromised runner cannot turn the audit
// table into a second channel for secrets, commands, or response data.
func (d *DB) AppendTaskSecurityEvent(input TaskSecurityEventInput) (*TaskSecurityEvent, error) {
	return d.AppendTaskSecurityEventContext(context.Background(), input)
}

func (d *DB) AppendTaskSecurityEventContext(ctx context.Context, input TaskSecurityEventInput) (*TaskSecurityEvent, error) {
	input, err := validateTaskSecurityEvent(input)
	if err != nil {
		return nil, err
	}
	return scanTaskSecurityEvent(d.QueryRowContext(ctx, `
	INSERT INTO task_security_events(task_id, intent_id, source, event_type, severity, detail)
	VALUES ($1, NULLIF($2, 0), $3, $4, $5, $6)
	RETURNING id, task_id, intent_id, source, event_type, severity, detail, created_at`,
		input.TaskID, input.IntentID, input.Source, input.EventType, input.Severity, input.Detail))
}

// TaskRunnerIntegrityReleasePending reports an integrity signal without a later
// confirmed Runner cleanup, so a process restart cannot silently reopen the task.
func (d *DB) TaskRunnerIntegrityReleasePending(ctx context.Context, taskID int64) (bool, error) {
	if d == nil || d.DB == nil {
		return false, fmt.Errorf("database is unavailable")
	}
	if taskID <= 0 {
		return false, fmt.Errorf("task id must be positive")
	}
	var pending bool
	err := d.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1
			FROM task_security_events anomaly
			WHERE anomaly.task_id=$1
			  AND anomaly.source='worker_runner'
			  AND anomaly.event_type IN (
				'runner_integrity', 'runner_uid_invalid', 'runner_rootfs_invalid',
				'runner_workspace_invalid', 'runner_workspace_symlink'
			  )
			  AND NOT EXISTS (
				SELECT 1
				FROM task_security_events confirmed
				WHERE confirmed.task_id=anomaly.task_id
				  AND confirmed.source='worker_runner'
				  AND confirmed.event_type='runner_integrity_released'
				  AND confirmed.id > anomaly.id
			  )
		)`, taskID).Scan(&pending)
	if err != nil {
		return false, fmt.Errorf("query pending Runner integrity cleanup: %w", err)
	}
	return pending, nil
}

// ListTaskSecurityEventsPage returns one newest-first page and the matching total.
func (d *DB) ListTaskSecurityEventsPage(taskID int64, offset, limit int) ([]*TaskSecurityEvent, int64, error) {
	return d.ListTaskSecurityEventsSearchPage(taskID, offset, limit, false, "")
}

// ListTaskEnvironmentSecurityEventsPage excludes target-side events so an
// execution-boundary view is not mixed with target assessment records.
func (d *DB) ListTaskEnvironmentSecurityEventsPage(taskID int64, offset, limit int) ([]*TaskSecurityEvent, int64, error) {
	return d.ListTaskSecurityEventsSearchPage(taskID, offset, limit, true, "")
}

// ListTaskSecurityEventsSearchPage adds a literal substring search to the
// task-scoped page without exposing unclassified execution data.
func (d *DB) ListTaskSecurityEventsSearchPage(taskID int64, offset, limit int, environmentOnly bool, search string) ([]*TaskSecurityEvent, int64, error) {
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
	args := []any{taskID}
	if environmentOnly {
		where += " AND source <> 'target_asset'"
	}
	search = strings.TrimSpace(search)
	if search != "" {
		args = append(args, search)
		searchArg := fmt.Sprintf("$%d", len(args))
		where += fmt.Sprintf(` AND (
			strpos(lower(source), lower(%[1]s)) > 0 OR
			strpos(lower(event_type), lower(%[1]s)) > 0 OR
			strpos(lower(severity), lower(%[1]s)) > 0 OR
			strpos(lower(detail), lower(%[1]s)) > 0 OR
			strpos(COALESCE(intent_id::text, ''), %[1]s) > 0 OR
			strpos('网络出口访问被拒绝', %[1]s) > 0 OR
			strpos('沙箱出口', %[1]s) > 0 OR
			strpos('任务出口', %[1]s) > 0 OR
			strpos(lower(CASE
				WHEN strpos(detail, 'category=scope') > 0 THEN '未命中任务授权范围'
				WHEN strpos(detail, 'category=intercept') > 0 THEN '命中资产拦截规则'
				WHEN strpos(detail, 'category=protected_destination') > 0 THEN '目标地址属于受保护网络'
				WHEN strpos(detail, 'category=target_honeypot') > 0 THEN '命中蜜罐目标规避规则'
				WHEN strpos(detail, 'category=honeypot_rule') > 0 THEN '命中蜜罐捕获特征'
				WHEN strpos(detail, 'category=target_induced_public_service_collection') > 0 THEN '疑似目标诱导公开服务信息采集'
				WHEN strpos(detail, 'category=public_service_collection') > 0 THEN '已阻断公开服务身份信息采集'
				ELSE ''
			END), lower(%[1]s)) > 0
		)`, searchArg)
	}
	var total int64
	if err := d.QueryRow("SELECT COUNT(*) FROM task_security_events WHERE "+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	args = append(args, limit, offset)
	limitArg, offsetArg := len(args)-1, len(args)
	rows, err := d.Query(`
	SELECT id, task_id, intent_id, source, event_type, severity, detail, created_at
	FROM task_security_events
		WHERE `+where+`
	ORDER BY created_at DESC, id DESC
		LIMIT $`+strconv.Itoa(limitArg)+` OFFSET $`+strconv.Itoa(offsetArg), args...)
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
