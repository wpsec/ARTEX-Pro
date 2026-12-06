package agent

import (
	"strings"
	"testing"
)

func TestNormalizeTargetHoneypotSignalInput(t *testing.T) {
	port := 8443
	invalidPort := 65536
	zeroPort := 0
	tests := []struct {
		name    string
		input   targetHoneypotSignalInput
		wantErr bool
	}{
		{
			name:  "接受完整的服务端点线索",
			input: targetHoneypotSignalInput{AssetID: 7, Port: &port, Scheme: " HTTPS ", Signal: " interaction_trap ", Confidence: " high "},
		},
		{
			name:  "允许已确认的服务端口",
			input: targetHoneypotSignalInput{AssetID: 7, Port: &port, Scheme: "https", Signal: "interaction_trap", Confidence: "high"},
		},
		{
			name:    "拒绝超范围端口",
			input:   targetHoneypotSignalInput{AssetID: 7, Port: &invalidPort, Scheme: "https", Signal: "interaction_trap", Confidence: "high"},
			wantErr: true,
		},
		{
			name:    "拒绝零端口",
			input:   targetHoneypotSignalInput{AssetID: 7, Port: &zeroPort, Scheme: "https", Signal: "interaction_trap", Confidence: "high"},
			wantErr: true,
		},
		{
			name:    "拒绝操作员专用分类",
			input:   targetHoneypotSignalInput{AssetID: 7, Port: &port, Scheme: "https", Signal: "operator_review", Confidence: "medium"},
			wantErr: true,
		},
		{
			name:    "拒绝WAF分类",
			input:   targetHoneypotSignalInput{AssetID: 7, Port: &port, Scheme: "https", Signal: "waf_detected", Confidence: "medium"},
			wantErr: true,
		},
		{
			name:    "拒绝缺少资产",
			input:   targetHoneypotSignalInput{Port: &port, Scheme: "https", Signal: "deception_fingerprint", Confidence: "low"},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := normalizeTargetHoneypotSignalInput(tt.input)
			if (err != nil) != tt.wantErr {
				t.Fatalf("normalizeTargetHoneypotSignalInput(%+v) error = %v, wantErr %v", tt.input, err, tt.wantErr)
			}
			if !tt.wantErr {
				if got.Signal != "interaction_trap" || got.Confidence != "high" {
					t.Fatalf("normalized input = %+v", got)
				}
				if got.Port == nil || got.Scheme != "https" {
					t.Fatalf("normalized endpoint = %v/%q", got.Port, got.Scheme)
				}
				if tt.input.Port != nil && (got.Port == nil || *got.Port != *tt.input.Port) {
					t.Fatalf("normalized port = %v, want %d", got.Port, *tt.input.Port)
				}
			}
		})
	}
	maliciousFile := targetHoneypotSignalInput{
		AssetID: 7, Port: &port, Scheme: "https", Signal: "malicious_file_delivery", Confidence: "high",
	}
	if got, err := normalizeTargetHoneypotSignalInput(maliciousFile); err != nil || got.Signal != "malicious_file_delivery" {
		t.Fatalf("malicious-file delivery signal was rejected: input=%+v output=%+v err=%v", maliciousFile, got, err)
	}
}

func TestAutomaticTargetHoneypotAvoidanceApplies(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		signal     string
		confidence string
		want       bool
	}{
		{signal: "interaction_trap", confidence: "high", want: true},
		{signal: "malicious_file_delivery", confidence: "high", want: true},
		{signal: "deception_fingerprint", confidence: "high", want: false},
		{signal: "interaction_trap", confidence: "medium", want: false},
		{signal: "interaction_trap", confidence: "low", want: false},
	} {
		t.Run(tt.signal+"/"+tt.confidence, func(t *testing.T) {
			if got := AutomaticTargetHoneypotAvoidanceApplies(tt.signal, tt.confidence); got != tt.want {
				t.Fatalf("AutomaticTargetHoneypotAvoidanceApplies(%q, %q) = %v, want %v", tt.signal, tt.confidence, got, tt.want)
			}
		})
	}
}

func TestTargetHoneypotWorkerGuidanceDistinguishesStrongAndAmbiguousClues(t *testing.T) {
	for _, phrase := range []string{
		"保持完整测试能力",
		"读取 Worker 环境",
		"不把产品名列表作为结论",
		"单个产品标识",
		"不足以确认蜜罐",
		"单一线索一律先记录为 suspected",
		"交叉验证",
		"automatic_avoidance_applied",
		"同一资产其他未规避服务继续测试",
	} {
		if !strings.Contains(targetHoneypotWorkerGuidance, phrase) {
			t.Errorf("蜜罐识别提示缺少规则 %q", phrase)
		}
	}
}

func TestWorkerToolsOnlyExposeTargetHoneypotReporterWhenWired(t *testing.T) {
	tools := NewToolSet(nil, "worker")
	if containsWorkerTool(toolNames(tools.WorkerTools()), "report_target_honeypot_signal") {
		t.Fatal("worker without reporter must not expose target honeypot signal tool")
	}
	tools.SetTargetHoneypotReporter(func(TargetHoneypotSignal) (TargetHoneypotReportResult, error) {
		return TargetHoneypotReportResult{Status: "suspected"}, nil
	})
	if !containsWorkerTool(toolNames(tools.WorkerTools()), "report_target_honeypot_signal") {
		t.Fatal("worker with reporter must expose target honeypot signal tool")
	}
}
