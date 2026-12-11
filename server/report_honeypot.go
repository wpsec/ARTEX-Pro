package server

import (
	"fmt"
	"sort"
	"strings"

	"github.com/wpsec/ARTEX-local/db"
	"github.com/wpsec/ARTEX-local/honeypotrules"
	"github.com/wpsec/ARTEX-local/report"
)

func (s *Server) taskHoneypotReportData(taskID int64) ([]report.HoneypotSignal, []report.HoneypotCapture, error) {
	if s == nil || s.m == nil || s.m.PG() == nil || taskID <= 0 {
		return nil, nil, fmt.Errorf("任务蜜罐报告上下文无效")
	}
	pg := s.m.PG()
	risks, err := pg.ListTaskTargetHoneypots(taskID)
	if err != nil {
		return nil, nil, err
	}
	riskIDs := make([]int64, 0, len(risks))
	for _, risk := range risks {
		if risk != nil {
			riskIDs = append(riskIDs, risk.ID)
		}
	}
	assessments, err := pg.LatestTaskTargetHoneypotLLMAssessments(taskID, riskIDs)
	if err != nil {
		return nil, nil, err
	}

	signals := make([]report.HoneypotSignal, 0, len(risks))
	for _, risk := range risks {
		if risk == nil || risk.Port == nil || risk.Status == db.TaskTargetHoneypotStatusResolved {
			continue
		}
		assessment := assessments[risk.ID]
		if assessment != nil && assessment.Assessment == "normal" && risk.Status == db.TaskTargetHoneypotStatusSuspected {
			continue
		}
		label := "【疑似蜜罐】"
		reason := targetHoneypotReason(risk, assessment)
		if risk.Status == db.TaskTargetHoneypotStatusAvoided || risk.Status == db.TaskTargetHoneypotStatusIsolated ||
			(risk.Confidence == "high" && (assessment == nil || assessment.Assessment != "normal")) ||
			(assessment != nil && assessment.Assessment == "confirmed_honeypot") {
			label = "【蜜罐】"
		}
		signals = append(signals, report.HoneypotSignal{
			Label: label, Endpoint: fmt.Sprintf("资产 #%d · %s/%d", risk.AssetID, risk.Scheme, *risk.Port),
			Signal: targetHoneypotSignalLabel(risk.Signal), Source: safeHoneypotReportLabel(risk.Source),
			Confidence: safeHoneypotReportLabel(risk.Confidence), Status: targetHoneypotStatusLabel(risk.Status),
			Reason: reason, UpdatedAt: risk.UpdatedAt,
		})
	}
	sort.SliceStable(signals, func(i, j int) bool {
		if signals[i].Label != signals[j].Label {
			return signals[i].Label == "【蜜罐】"
		}
		return signals[i].Endpoint < signals[j].Endpoint
	})

	captures, err := s.taskHoneypotCaptureReportData(taskID)
	return signals, captures, err
}

func targetHoneypotSignalLabel(signal string) string {
	switch signal {
	case "operator_review":
		return "人工复核标记"
	case "deception_fingerprint":
		return "命中诱饵指纹"
	case "interaction_trap":
		return "触发蜜罐交互陷阱"
	case "malicious_file_delivery":
		return "发生恶意文件投递"
	case "inconsistent_service":
		return "服务行为偏离预期"
	case "corroborated_behavior":
		return "多个服务呈现关联蜜罐行为"
	default:
		return "未分类蜜罐线索"
	}
}

func targetHoneypotStatusLabel(status string) string {
	switch status {
	case db.TaskTargetHoneypotStatusAvoided:
		return "已规避"
	case db.TaskTargetHoneypotStatusIsolated:
		return "已隔离"
	case db.TaskTargetHoneypotStatusResolved:
		return "已解释并解除"
	case db.TaskTargetHoneypotStatusSuspected:
		return "待复核"
	default:
		return "待复核"
	}
}

func targetHoneypotReason(risk *db.TaskTargetHoneypot, assessment *db.TaskTargetHoneypotLLMAssessment) string {
	if risk.Status == db.TaskTargetHoneypotStatusAvoided || risk.Status == db.TaskTargetHoneypotStatusIsolated {
		return "蜜罐规避或隔离已生效"
	}
	if assessment == nil {
		return "尚无足以解释该特征的正常服务行为记录"
	}
	switch assessment.Assessment {
	case "confirmed_honeypot":
		return "LLM 评估确认蜜罐证据，且没有充分的正常行为解释"
	case "normal":
		return "LLM 评估认为该特征可由正常服务行为解释"
	case "needs_verification":
		return "现有证据需要独立核验"
	case "inconclusive":
		return "当前证据不足以区分蜜罐与正常服务"
	case "suspected":
		return "固定蜜罐特征支持怀疑，尚无充分的正常行为解释"
	default:
		return "尚无足以解释该特征的正常服务行为记录"
	}
}

func safeHoneypotReportLabel(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return "未知"
	}
	var b strings.Builder
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || strings.ContainsRune("._-", r) {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
		if b.Len() >= 64 {
			break
		}
	}
	if b.Len() == 0 {
		return "未知"
	}
	return b.String()
}

type honeypotCaptureKey struct {
	ruleID string
	host   string
	port   int
}

type honeypotCaptureAccumulator struct {
	report.HoneypotCapture
	paths      map[string]int
	workers    map[string]*report.HoneypotCaptureWorker
	activities map[int64]struct{}
}

func (s *Server) taskHoneypotCaptureReportData(taskID int64) ([]report.HoneypotCapture, error) {
	const pageSize = 100
	grouped := make(map[honeypotCaptureKey]*honeypotCaptureAccumulator)
	for offset := 0; ; offset += pageSize {
		events, total, err := s.m.PG().ListTaskSecurityEventsSearchPage(taskID, offset, pageSize, false, "")
		if err != nil {
			return nil, err
		}
		for _, event := range events {
			if event == nil || event.Category != "honeypot_rule" || event.TargetHost == "" || event.TargetPort < 1 {
				continue
			}
			key := honeypotCaptureKey{ruleID: event.RuleID, host: event.TargetHost, port: event.TargetPort}
			capture := grouped[key]
			if capture == nil {
				ruleReason := event.Reason
				if rule, ok := honeypotrules.Lookup(event.RuleID); ok {
					ruleReason = rule.Reason
				}
				capture = &honeypotCaptureAccumulator{
					HoneypotCapture: report.HoneypotCapture{Label: "【蜜罐】", RuleID: event.RuleID, Reason: ruleReason, Host: event.TargetHost, Port: event.TargetPort},
					paths:           make(map[string]int), workers: make(map[string]*report.HoneypotCaptureWorker), activities: make(map[int64]struct{}),
				}
				grouped[key] = capture
			}
			occurrences := event.Occurrence
			if occurrences < 1 {
				occurrences = 1
			}
			capture.EventCount += occurrences
			if capture.FirstSeen.IsZero() || event.CreatedAt.Before(capture.FirstSeen) {
				capture.FirstSeen = event.CreatedAt
			}
			if event.CreatedAt.After(capture.LastSeen) {
				capture.LastSeen = event.CreatedAt
			}
			if event.TargetPath != "" {
				capture.paths[event.TargetPath] += occurrences
			}
			if event.TargetHost == "" || event.TargetPort == 0 {
				continue
			}
			matches, err := s.m.PG().TaskEgressActivityMatches(taskID, event.TargetHost, event.TargetPort, event.CreatedAt)
			if err != nil {
				return nil, err
			}
			seenForEvent := make(map[int64]struct{}, len(matches))
			for _, match := range matches {
				if _, duplicate := seenForEvent[match.ActivityID]; duplicate {
					continue
				}
				seenForEvent[match.ActivityID] = struct{}{}
				if _, duplicate := capture.activities[match.ActivityID]; !duplicate {
					capture.activities[match.ActivityID] = struct{}{}
					worker, tool := safeHoneypotReportLabel(match.Worker), safeHoneypotReportLabel(match.Tool)
					workerKey := worker + ":" + tool
					if capture.workers[workerKey] == nil {
						capture.workers[workerKey] = &report.HoneypotCaptureWorker{Worker: worker, Tool: tool}
					}
					capture.workers[workerKey].Calls++
					if event.TargetPath == "" && match.Path != "" {
						capture.paths[match.Path]++
					}
				}
			}
		}
		if int64(offset+len(events)) >= total || len(events) == 0 {
			break
		}
	}

	out := make([]report.HoneypotCapture, 0, len(grouped))
	for _, capture := range grouped {
		for path, occurrences := range capture.paths {
			capture.Paths = append(capture.Paths, report.HoneypotCapturePath{Path: path, Occurrences: occurrences})
		}
		sort.Slice(capture.Paths, func(i, j int) bool { return capture.Paths[i].Path < capture.Paths[j].Path })
		for _, worker := range capture.workers {
			capture.WorkersAndTools = append(capture.WorkersAndTools, *worker)
		}
		sort.Slice(capture.WorkersAndTools, func(i, j int) bool {
			if capture.WorkersAndTools[i].Worker != capture.WorkersAndTools[j].Worker {
				return capture.WorkersAndTools[i].Worker < capture.WorkersAndTools[j].Worker
			}
			return capture.WorkersAndTools[i].Tool < capture.WorkersAndTools[j].Tool
		})
		capture.ActivityCount = len(capture.activities)
		out = append(out, capture.HoneypotCapture)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Host != out[j].Host {
			return out[i].Host < out[j].Host
		}
		return out[i].RuleID < out[j].RuleID
	})
	return out, nil
}
