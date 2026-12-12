package llmrec

import (
	"context"
	"errors"
	"iter"
	"os"
	"testing"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
	"github.com/google/uuid"
	"github.com/wpsec/ARTEX-local/db"
)

type completeProvider struct{}

func (completeProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(func(llm.StreamEvent, error) bool) {}
}

func (completeProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{
		Role: llm.RoleAssistant,
		Content: []llm.ContentBlock{
			{Type: llm.BlockThinking, Thinking: "reasoning"},
			llm.TextBlock("answer"),
		},
	}, "stop", llm.Usage{InputTokens: 7, OutputTokens: 3}, nil
}

func TestTaskIDContextUsesExplicitRegistryID(t *testing.T) {
	ctx := WithTaskID(context.Background(), " 42 ")
	if got := TaskIDFrom(ctx); got != "42" {
		t.Fatalf("TaskIDFrom()=%q want 42", got)
	}
	if got := TaskIDFrom(WithTaskID(ctx, "   ")); got != "42" {
		t.Fatalf("blank task id should preserve parent context, got %q", got)
	}
	if got := TaskIDFrom(nil); got != "" {
		t.Fatalf("nil context returned %q", got)
	}
}

func TestParseSessionFallbackIsExplorationScoped(t *testing.T) {
	taskID, worker := parseSession("exp12-worker-i99")
	if taskID != "12" || worker != "worker" {
		t.Fatalf("parseSession()=(%q,%q)", taskID, worker)
	}
	if taskID, worker := parseSession("not-a-task"); taskID != "" || worker != "" {
		t.Fatalf("unexpected non-session parse: (%q,%q)", taskID, worker)
	}
}

func TestCompleteForwardsAtomicResponse(t *testing.T) {
	recorder := Wrap(completeProvider{}, nil, "model", "profile", "", "", func() bool { return false })
	msg, stopReason, usage, err := recorder.Complete(context.Background(), llm.CompletionRequest{})
	if err != nil {
		t.Fatalf("Complete() error: %v", err)
	}
	if got := msg.Text(); got != "answer" {
		t.Fatalf("Complete() text=%q want answer", got)
	}
	if stopReason != "stop" {
		t.Fatalf("Complete() stop reason=%q want stop", stopReason)
	}
	if usage.InputTokens != 7 || usage.OutputTokens != 3 {
		t.Fatalf("Complete() usage=%+v", usage)
	}
}

type admissionCountingProvider struct {
	completeProvider
	streamCalls   int
	completeCalls int
}

func (p *admissionCountingProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.streamCalls++
	return func(func(llm.StreamEvent, error) bool) {}
}

func (p *admissionCountingProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.completeCalls++
	return p.completeProvider.Complete(ctx, req)
}

func TestTaskAdmissionRejectsCallsBeforeProvider(t *testing.T) {
	provider := &admissionCountingProvider{}
	denied := errors.New("task token limit reached")
	var admittedTaskIDs []string
	recorder := WrapWithUsageObserverAndAdmission(provider, nil, "model", "profile", "", "", func() bool { return false }, nil, func(_ context.Context, taskID string) (func(), error) {
		admittedTaskIDs = append(admittedTaskIDs, taskID)
		return nil, denied
	})
	ctx := WithTaskID(context.Background(), "task-42")

	if _, _, _, err := recorder.Complete(ctx, llm.CompletionRequest{}); !errors.Is(err, denied) {
		t.Fatalf("Complete() error=%v want admission error", err)
	}
	for _, err := range recorder.Stream(ctx, llm.CompletionRequest{}) {
		if !errors.Is(err, denied) {
			t.Fatalf("Stream() error=%v want admission error", err)
		}
	}
	if provider.completeCalls != 0 || provider.streamCalls != 0 {
		t.Fatalf("provider received denied calls: complete=%d stream=%d", provider.completeCalls, provider.streamCalls)
	}
	if len(admittedTaskIDs) != 2 || admittedTaskIDs[0] != "task-42" || admittedTaskIDs[1] != "task-42" {
		t.Fatalf("admission task ids=%v want two task-42 entries", admittedTaskIDs)
	}
}

func TestTaskAdmissionSkipsNonTaskCalls(t *testing.T) {
	provider := &admissionCountingProvider{}
	admissionCalls := 0
	recorder := WrapWithUsageObserverAndAdmission(provider, nil, "model", "profile", "", "", func() bool { return false }, nil, func(context.Context, string) (func(), error) {
		admissionCalls++
		return nil, errors.New("unexpected admission")
	})
	if _, _, _, err := recorder.Complete(context.Background(), llm.CompletionRequest{}); err != nil {
		t.Fatalf("Complete() error: %v", err)
	}
	for _, err := range recorder.Stream(context.Background(), llm.CompletionRequest{}) {
		if err != nil {
			t.Fatalf("Stream() error: %v", err)
		}
	}
	if admissionCalls != 0 || provider.completeCalls != 1 || provider.streamCalls != 1 {
		t.Fatalf("admission=%d provider complete=%d stream=%d", admissionCalls, provider.completeCalls, provider.streamCalls)
	}
}

type meteredStreamProvider struct{ completeProvider }

func (meteredStreamProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		if !yield(llm.StreamEvent{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: 23}}, nil) {
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SEMessageDelta, Usage: llm.Usage{OutputTokens: 5}}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func TestSideUsageRecordedOnceOnConsumerCancellation(t *testing.T) {
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("requires isolated ARTEX_PG_DSN")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	for _, early := range []bool{false, true} {
		profile := "btw-metering-" + uuid.NewString()
		ctx, cancel := context.WithCancel(transcript.WithSessionID(t.Context(), "exp0-btw-test"))
		recorder := Wrap(meteredStreamProvider{}, pg, "fixture", profile, "", "", func() bool { return false })
		for event, err := range recorder.Stream(ctx, llm.CompletionRequest{}) {
			if err != nil {
				t.Fatal(err)
			}
			if early && event.Type == llm.SEMessageDelta {
				cancel()
				break // Consumer exits before the provider can return a cancellation event.
			}
		}
		cancel()
		var count, input, output int
		var worker, status string
		err = pg.QueryRow(`SELECT count(*),max(input_tokens),max(output_tokens),max(worker),max(status)
FROM llm_usage WHERE profile_name=$1`, profile).Scan(&count, &input, &output, &worker, &status)
		_, _ = pg.Exec(`DELETE FROM llm_usage WHERE profile_name=$1`, profile)
		if err != nil {
			t.Fatal(err)
		}
		wantStatus := "ok"
		if early {
			wantStatus = "error"
		}
		if count != 1 || input != 23 || output != 5 || worker != "btw" || status != wantStatus {
			t.Fatalf("early=%v: count=%d usage=%d/%d worker=%q status=%q", early, count, input, output, worker, status)
		}
	}
}

func TestUsageObserverRunsAfterTaskUsageIsPersisted(t *testing.T) {
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("requires isolated ARTEX_PG_DSN")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	if err := pg.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}

	taskID := "usage-observer-" + uuid.NewString()
	profile := "usage-observer-" + uuid.NewString()
	defer func() {
		if _, err := pg.Exec(`DELETE FROM llm_usage WHERE profile_name=$1`, profile); err != nil {
			t.Errorf("delete observer usage row: %v", err)
		}
	}()

	observed := false
	recorder := WrapWithUsageObserver(completeProvider{}, pg, "fixture", profile, "", "", func() bool { return false }, func(id string, recordErr error) {
		observed = true
		if id != taskID || recordErr != nil {
			t.Errorf("observer received task=%q err=%v", id, recordErr)
			return
		}
		total, err := pg.TaskLLMTokenTotal(id)
		if err != nil {
			t.Errorf("read usage from observer: %v", err)
		} else if total != 10 {
			t.Errorf("observer ran before usage was persisted: total=%d want 10", total)
		}
	})
	if _, _, _, err := recorder.Complete(WithTaskID(context.Background(), taskID), llm.CompletionRequest{}); err != nil {
		t.Fatal(err)
	}
	if !observed {
		t.Fatal("usage observer was not called")
	}
}
