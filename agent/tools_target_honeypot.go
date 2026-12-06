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
	Port       *int   `json:"port"`
	Scheme     string `json:"scheme"`
	Signal     string `json:"signal"`
	Confidence string `json:"confidence"`
}

func normalizeTargetHoneypotSignalInput(input targetHoneypotSignalInput) (targetHoneypotSignalInput, error) {
	input.Signal = strings.TrimSpace(input.Signal)
	input.Confidence = strings.TrimSpace(input.Confidence)
	input.Scheme = strings.ToLower(strings.TrimSpace(input.Scheme))
	if input.AssetID <= 0 {
		return targetHoneypotSignalInput{}, fmt.Errorf("asset_id 必须为正整数")
	}
	if input.Port == nil || *input.Port < 1 || *input.Port > 65535 {
		return targetHoneypotSignalInput{}, fmt.Errorf("port 必须为 1 到 65535 之间的整数")
	}
	switch input.Scheme {
	case "http", "https", "tcp":
	default:
		return targetHoneypotSignalInput{}, fmt.Errorf("scheme 必须是 http、https 或 tcp")
	}
	switch input.Signal {
	case "deception_fingerprint", "interaction_trap", "malicious_file_delivery", "inconsistent_service":
	default:
		return targetHoneypotSignalInput{}, fmt.Errorf("signal 必须是 deception_fingerprint、interaction_trap、malicious_file_delivery 或 inconsistent_service")
	}
	switch input.Confidence {
	case "low", "medium", "high":
	default:
		return targetHoneypotSignalInput{}, fmt.Errorf("confidence 必须是 low、medium 或 high")
	}
	return input, nil
}

// reportTargetHoneypotSignal lets a worker submit a bounded, auditable clue.
// It deliberately excludes free text so a target cannot inject its content into
// the operator view. The control plane owns exact-endpoint containment; the
// Worker never chooses or expands its scope.
func (t *ToolSet) reportTargetHoneypotSignal() actool.CoreTool {
	return t.writeExpTool(
		"report_target_honeypot_signal",
		"登记一个具体服务端点的疑似蜜罐行为线索。仅在观察到交互陷阱、协议语义矛盾、跨请求状态矛盾或明确反制行为时调用；单一产品名、横幅、WAF、限流和普通错误页不足以确认蜜罐。必须填写实际观察到线索的授权资产、端口和协议，不得猜测。单一线索先记录为 suspected；仅 high 的交互陷阱/恶意文件投递，或控制面完成独立证据交叉验证后，才会规避精确端点。status 为 avoided 或 isolated 时停止访问该端点。同一资产其他未规避服务继续测试，回包以控制面的实际裁决为准。",
		obj(map[string]any{
			"asset_id":   idp("当前意图锚定的目标资产 id"),
			"port":       intp("确认线索发生的目标服务端口"),
			"scheme":     map[string]any{"type": "string", "enum": []string{"http", "https", "tcp"}, "description": "目标服务协议"},
			"signal":     map[string]any{"type": "string", "enum": []string{"deception_fingerprint", "interaction_trap", "malicious_file_delivery", "inconsistent_service"}, "description": "固定线索分类"},
			"confidence": map[string]any{"type": "string", "enum": []string{"low", "medium", "high"}, "description": "线索置信度"},
		}, "asset_id", "port", "scheme", "signal", "confidence"),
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
			outcome, err := t.targetHoneypotReporter(TargetHoneypotSignal{
				TaskID: t.taskID, IntentID: t.ownerNode, AssetID: input.AssetID,
				Port: *input.Port, Scheme: input.Scheme,
				Signal: input.Signal, Confidence: input.Confidence,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{
				"asset_id":                     input.AssetID,
				"port":                         *input.Port,
				"scheme":                       input.Scheme,
				"status":                       outcome.Status,
				"operator_review_required":     false,
				"additional_evidence_required": outcome.Status == "suspected",
				"automatic_avoidance_applied":  outcome.AutomaticAvoidanceApplied,
			})
		},
	)
}
