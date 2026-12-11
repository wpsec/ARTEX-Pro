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

func TestSanitizeEgressTargetPath(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{name: "query removed", input: "/repos/apache/couchdb/git/trees/main?token=private", want: "/repos/apache/couchdb/git/trees/main"},
		{name: "credential path segment redacted", input: "/repos/private/token/sensitive-value/contents", want: "/repos/private/token/%5Bredacted%5D/contents"},
		{name: "absolute URL rejected", input: "https://api.github.com/private", want: ""},
		{name: "relative path rejected", input: "private/path", want: ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := SanitizeEgressTargetPath(test.input); got != test.want {
				t.Fatalf("SanitizeEgressTargetPath(%q)=%q, want %q", test.input, got, test.want)
			}
		})
	}
}

func TestTaskResponseMentionsEgressDestinationRequiresExactPath(t *testing.T) {
	for _, test := range []struct {
		name   string
		detail string
		want   bool
	}{
		{name: "exact path", detail: `redirect to https://api.example.test/v1/collect`, want: true},
		{name: "query is not retained", detail: `redirect to https://api.example.test/v1/collect?key=secret`, want: true},
		{name: "different path", detail: `redirect to https://api.example.test/v1/search`, want: false},
		{name: "host only", detail: `service api.example.test is available`, want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := taskResponseMentionsEgressDestination(test.detail, "api.example.test", 443, "/v1/collect"); got != test.want {
				t.Fatalf("taskResponseMentionsEgressDestination()=%t, want %t", got, test.want)
			}
		})
	}
}

func TestEgressActivityURLStopsAtCommandBoundaries(t *testing.T) {
	detail := `curl https://api.github.com/repos/apache/couchdb?token=private && echo done; curl https://api.github.com/repos/apache/another;echo hidden`
	got := egressActivityURL.FindAllString(detail, -1)
	want := []string{"https://api.github.com/repos/apache/couchdb?token=private", "https://api.github.com/repos/apache/another"}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("extracted URLs=%q, want %q", got, want)
	}
}
