package agent

import "testing"

func TestNormalizeTargetHoneypotSignalInput(t *testing.T) {
	tests := []struct {
		name    string
		input   targetHoneypotSignalInput
		wantErr bool
	}{
		{
			name:  "允许固定自动线索",
			input: targetHoneypotSignalInput{AssetID: 7, Signal: " interaction_trap ", Confidence: " high "},
		},
		{
			name:    "拒绝操作员专用分类",
			input:   targetHoneypotSignalInput{AssetID: 7, Signal: "operator_review", Confidence: "medium"},
			wantErr: true,
		},
		{
			name:    "拒绝WAF分类",
			input:   targetHoneypotSignalInput{AssetID: 7, Signal: "waf_detected", Confidence: "medium"},
			wantErr: true,
		},
		{
			name:    "拒绝缺少资产",
			input:   targetHoneypotSignalInput{Signal: "deception_fingerprint", Confidence: "low"},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := normalizeTargetHoneypotSignalInput(tt.input)
			if (err != nil) != tt.wantErr {
				t.Fatalf("normalizeTargetHoneypotSignalInput(%+v) error = %v, wantErr %v", tt.input, err, tt.wantErr)
			}
			if !tt.wantErr && (got.Signal != "interaction_trap" || got.Confidence != "high") {
				t.Fatalf("normalized input = %+v", got)
			}
		})
	}
}

func TestAutomaticTargetHoneypotAvoidanceApplies(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		confidence string
		want       bool
	}{
		{confidence: "high", want: true},
		{confidence: "medium", want: false},
		{confidence: "low", want: false},
	} {
		t.Run(tt.confidence, func(t *testing.T) {
			if got := AutomaticTargetHoneypotAvoidanceApplies(tt.confidence); got != tt.want {
				t.Fatalf("AutomaticTargetHoneypotAvoidanceApplies(%q) = %v, want %v", tt.confidence, got, tt.want)
			}
		})
	}
}

func TestWorkerToolsOnlyExposeTargetHoneypotReporterWhenWired(t *testing.T) {
	tools := NewToolSet(nil, "worker")
	if containsWorkerTool(toolNames(tools.WorkerTools()), "report_target_honeypot_signal") {
		t.Fatal("worker without reporter must not expose target honeypot signal tool")
	}
	tools.SetTargetHoneypotReporter(func(TargetHoneypotSignal) error { return nil })
	if !containsWorkerTool(toolNames(tools.WorkerTools()), "report_target_honeypot_signal") {
		t.Fatal("worker with reporter must expose target honeypot signal tool")
	}
}
