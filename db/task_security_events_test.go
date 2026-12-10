package db

import (
	"strings"
	"testing"
)

func TestValidateTaskSecurityEventClassifiesAndBoundsText(t *testing.T) {
	input, err := validateTaskSecurityEvent(TaskSecurityEventInput{
		TaskID: 7, IntentID: 3, Source: " worker_runner ", EventType: SecurityEventRunnerIntegrity,
		Severity: "critical", Detail: strings.Repeat("a", maxSecurityEventDetail+1),
	})
	if err != nil {
		t.Fatal(err)
	}
	if input.Source != "worker_runner" {
		t.Fatalf("source=%q", input.Source)
	}
	if len([]rune(input.Detail)) != maxSecurityEventDetail {
		t.Fatalf("detail rune length=%d, want %d", len([]rune(input.Detail)), maxSecurityEventDetail)
	}
}

func TestValidateTaskSecurityEventRejectsRawDetail(t *testing.T) {
	if _, err := validateTaskSecurityEvent(TaskSecurityEventInput{
		TaskID: 7, Source: "worker_runner", EventType: SecurityEventRunnerIntegrity,
		Severity: "critical", Detail: "response body must not be stored",
	}); err == nil {
		t.Fatal("expected raw detail to be rejected")
	}
}

func TestValidateTaskSecurityEventRejectsUnclassifiedInput(t *testing.T) {
	if _, err := validateTaskSecurityEvent(TaskSecurityEventInput{TaskID: 7, Severity: "critical"}); err == nil {
		t.Fatal("expected missing source/type validation error")
	}
	if _, err := validateTaskSecurityEvent(TaskSecurityEventInput{
		TaskID: 7, Source: "worker_runner", EventType: SecurityEventRunnerIntegrity, Severity: "unknown",
	}); err == nil {
		t.Fatal("expected severity validation error")
	}
}

func TestPopulateTaskEgressEventFieldsForTargetInducedCollection(t *testing.T) {
	event := &TaskSecurityEvent{
		Source:    "task_egress",
		EventType: "sandbox_egress_denied",
		Detail:    "category=target_induced_public_service_collection/host=www.xiaohongshu.com/port=443",
	}
	populateSandboxEgressEventFields(event)
	if event.Category != "target_induced_public_service_collection" || event.TargetHost != "www.xiaohongshu.com" || event.TargetPort != 443 {
		t.Fatalf("parsed task egress event = %+v", event)
	}
}

func TestPopulateSandboxManagementDenialFields(t *testing.T) {
	event := &TaskSecurityEvent{
		Source:    "sandbox_egress",
		EventType: "sandbox_egress_denied",
		Detail:    "category=protected_management_port/host=fixture.example.test/port=22",
	}
	populateSandboxEgressEventFields(event)
	if event.Category != "protected_management_port" || event.TargetPort != 22 {
		t.Fatalf("parsed sandbox management denial = %+v", event)
	}
}
