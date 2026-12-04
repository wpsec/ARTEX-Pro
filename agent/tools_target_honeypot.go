package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

type targetHoneypotSignalInput struct {
	AssetID    int64  `json:"asset_id"`
	Port       *int   `json:"port,omitempty"`
	Signal     string `json:"signal"`
	Confidence string `json:"confidence"`
}

func normalizeTargetHoneypotSignalInput(input targetHoneypotSignalInput) (targetHoneypotSignalInput, error) {
	input.Signal = strings.TrimSpace(input.Signal)
	input.Confidence = strings.TrimSpace(input.Confidence)
	if input.AssetID <= 0 {
		return targetHoneypotSignalInput{}, fmt.Errorf("asset_id 必须为正整数")
	}
	if input.Port != nil && (*input.Port < 1 || *input.Port > 65535) {
		return targetHoneypotSignalInput{}, fmt.Errorf("port 必须省略或为 1 到 65535 之间的整数")
	}
	switch input.Signal {
	case "deception_fingerprint", "interaction_trap", "inconsistent_service":
	default:
		return targetHoneypotSignalInput{}, fmt.Errorf("signal 必须是 deception_fingerprint、interaction_trap 或 inconsistent_service")
	}
	switch input.Confidence {
	case "low", "medium", "high":
	default:
		return targetHoneypotSignalInput{}, fmt.Errorf("confidence 必须是 low、medium 或 high")
	}
	return input, nil
}

// reportTargetHoneypotSignal lets a worker submit a bounded, reviewable clue.
// It deliberately excludes free text so a target cannot inject its content into
// the operator view. Only a clear high-confidence signal stops this asset; lower
// confidence signals remain reports for the operator to decide.
func (t *ToolSet) reportTargetHoneypotSignal() actool.CoreTool {
	return t.writeExpTool(
		"report_target_honeypot_signal",
		"登记目标侧疑似蜜罐的结构化线索。仅在出现诱饵指纹、交互陷阱或服务行为矛盾时调用；WAF、限流、普通错误页和其他正常防护产品均不是蜜罐证据。port 可选，仅在确认线索对应具体服务端口时填写，不得猜测。high 表示明确结论：系统自动规避当前任务内的该资产并停止关联工作，无需人工确认；medium/low 仅上报给操作员复核，不会自动中断任务。不得尝试绕过防护。",
		obj(map[string]any{
			"asset_id":   idp("当前意图锚定的目标资产 id"),
			"port":       intp("确认线索发生的目标服务端口；无法确认时省略，不要猜测"),
			"signal":     map[string]any{"type": "string", "enum": []string{"deception_fingerprint", "interaction_trap", "inconsistent_service"}, "description": "固定线索分类"},
			"confidence": map[string]any{"type": "string", "enum": []string{"low", "medium", "high"}, "description": "线索置信度"},
		}, "asset_id", "signal", "confidence"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.targetHoneypotReporter == nil || t.taskID <= 0 || t.ownerNode <= 0 {
				return actool.Errorf("目标侧蜜罐线索上报未启用"), nil
			}
			var input targetHoneypotSignalInput
			if err := json.Unmarshal(in, &input); err != nil {
				return actool.Errorf("请求格式无效"), nil
			}
			input, err := normalizeTargetHoneypotSignalInput(input)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			port := 0
			if input.Port != nil {
				port = *input.Port
			}
			if err := t.targetHoneypotReporter(TargetHoneypotSignal{
				TaskID: t.taskID, IntentID: t.ownerNode, AssetID: input.AssetID,
				Port:   port,
				Signal: input.Signal, Confidence: input.Confidence,
			}); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			automaticAvoidance := AutomaticTargetHoneypotAvoidanceApplies(input.Confidence)
			status := "suspected"
			if automaticAvoidance {
				status = "avoided"
			}
			return jsonResult(map[string]any{
				"asset_id":                    input.AssetID,
				"status":                      status,
				"operator_review_required":    !automaticAvoidance,
				"automatic_avoidance_applied": automaticAvoidance,
			})
		},
	)
}
