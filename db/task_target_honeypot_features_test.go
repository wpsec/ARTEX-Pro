package db

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestNormalizeTaskTargetHoneypotFeatureSnapshotInput(t *testing.T) {
	t.Parallel()
	base := TaskTargetHoneypotFeatureSnapshotInput{
		TaskID: 1, RiskID: 2, IntentID: 3, FeatureVersion: " v1 ",
		Features: []byte(`{"z":{"y":2,"x":1},"a":1}`),
	}
	first, firstHash, err := normalizeTaskTargetHoneypotFeatureSnapshotInput(base)
	if err != nil {
		t.Fatalf("normalize valid snapshot: %v", err)
	}
	base.Features = []byte(`{"a":1,"z":{"x":1,"y":2}}`)
	second, secondHash, err := normalizeTaskTargetHoneypotFeatureSnapshotInput(base)
	if err != nil {
		t.Fatalf("normalize reordered snapshot: %v", err)
	}
	if firstHash != secondHash || string(first.Features) != string(second.Features) || first.FeatureVersion != "v1" {
		t.Fatalf("snapshot canonicalization differs: first=%s/%s second=%s/%s", first.Features, firstHash, second.Features, secondHash)
	}
	var decoded map[string]any
	if err := json.Unmarshal(first.Features, &decoded); err != nil || decoded["z"] == nil {
		t.Fatalf("canonical snapshot is not a JSON object: %s, err=%v", first.Features, err)
	}

	invalid := []TaskTargetHoneypotFeatureSnapshotInput{
		{TaskID: 0, RiskID: 2, IntentID: 3, FeatureVersion: "v1", Features: []byte(`{}`)},
		{TaskID: 1, RiskID: 0, IntentID: 3, FeatureVersion: "v1", Features: []byte(`{}`)},
		{TaskID: 1, RiskID: 2, IntentID: 0, FeatureVersion: "v1", Features: []byte(`{}`)},
		{TaskID: 1, RiskID: 2, IntentID: 3, FeatureVersion: "V1", Features: []byte(`{}`)},
		{TaskID: 1, RiskID: 2, IntentID: 3, FeatureVersion: "v1", Features: []byte(`[]`)},
		{TaskID: 1, RiskID: 2, IntentID: 3, FeatureVersion: "v1", Features: []byte(`{"x":1} {"y":2}`)},
		{TaskID: 1, RiskID: 2, IntentID: 3, FeatureVersion: "v1", Features: []byte(strings.Repeat("x", maxTaskTargetHoneypotFeatureSnapshotBytes+1))},
	}
	for _, input := range invalid {
		if _, _, err := normalizeTaskTargetHoneypotFeatureSnapshotInput(input); !errors.Is(err, ErrTaskTargetHoneypotInvalid) {
			t.Fatalf("invalid feature snapshot accepted or misclassified: %+v, err=%v", input, err)
		}
	}
}

func TestCreateTaskTargetHoneypotFeatureSnapshotIsScopedIdempotentAndBounded(t *testing.T) {
	d, assets, _ := testSetup(t)
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})
	task, err := d.CreateTaskWithOptions("蜜罐特征快照测试", "检查快照边界", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	domain := fmt.Sprintf("honeypot-features-%d.example.test", time.Now().UnixNano())
	assetID, err := assets.UpsertRootDomain(UpsertRootDomainReq{Domain: domain, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	intentID, err := d.Exploration(task.ExplorationID).AddIntent(map[string]any{"description": "检查目标服务"}, 1, []int64{assetID}, "test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID); err != nil {
			t.Errorf("delete fixture task: %v", err)
		}
		if _, err := d.Exec(`DELETE FROM assets WHERE id=$1`, assetID); err != nil {
			t.Errorf("delete fixture asset: %v", err)
		}
	})
	risk, err := d.RecordTaskTargetHoneypot(TaskTargetHoneypotInput{
		TaskID: task.ID, AssetID: assetID, IntentID: intentID, Port: 8443, Scheme: "https",
		Source: "worker", Signal: "inconsistent_service", Confidence: "medium",
	})
	if err != nil {
		t.Fatal(err)
	}
	input := TaskTargetHoneypotFeatureSnapshotInput{
		TaskID: task.ID, RiskID: risk.ID, IntentID: intentID, FeatureVersion: "v1", Features: []byte(`{"status":200}`),
	}
	created, err := d.CreateTaskTargetHoneypotFeatureSnapshot(input)
	if err != nil || !created {
		t.Fatalf("create snapshot created=%t, err=%v", created, err)
	}
	created, err = d.CreateTaskTargetHoneypotFeatureSnapshot(input)
	if err != nil || created {
		t.Fatalf("duplicate snapshot created=%t, err=%v", created, err)
	}
	wrongIntent := input
	wrongIntent.IntentID++
	if _, err := d.CreateTaskTargetHoneypotFeatureSnapshot(wrongIntent); !errors.Is(err, ErrTaskTargetHoneypotNotFound) {
		t.Fatalf("mismatched intent was not rejected: %v", err)
	}
	wrongTask := input
	wrongTask.TaskID++
	if _, err := d.CreateTaskTargetHoneypotFeatureSnapshot(wrongTask); !errors.Is(err, ErrTaskTargetHoneypotNotFound) {
		t.Fatalf("mismatched task was not rejected: %v", err)
	}

	for index := 0; index < maxTaskTargetHoneypotFeatureSnapshotsRisk; index++ {
		features := []byte(fmt.Sprintf(`{"observation":%d}`, index))
		if _, err := d.CreateTaskTargetHoneypotFeatureSnapshot(TaskTargetHoneypotFeatureSnapshotInput{
			TaskID: task.ID, RiskID: risk.ID, IntentID: intentID, FeatureVersion: "v1", Features: features,
		}); err != nil {
			t.Fatalf("add bounded snapshot %d: %v", index, err)
		}
	}
	var count int
	if err := d.QueryRow(`SELECT count(*) FROM task_target_honeypot_feature_snapshots WHERE risk_id=$1`, risk.ID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != maxTaskTargetHoneypotFeatureSnapshotsRisk {
		t.Fatalf("snapshot count=%d, want cap %d", count, maxTaskTargetHoneypotFeatureSnapshotsRisk)
	}
}

func TestReviewedTaskTargetHoneypotCasesReturnsOnlyHumanReviewedFeatureSnapshots(t *testing.T) {
	d, assets, _ := testSetup(t)
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})

	trainingTask, err := d.CreateTaskWithOptions("蜜罐复核特征查询测试", "验证跨任务复核样例", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	targetTask, err := d.CreateTaskWithOptions("蜜罐复核特征查询目标", "排除当前任务", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	domain := fmt.Sprintf("reviewed-honeypot-features-%d.example.test", time.Now().UnixNano())
	assetID, err := assets.UpsertRootDomain(UpsertRootDomainReq{Domain: domain, TaskID: trainingTask.ID})
	if err != nil {
		t.Fatal(err)
	}
	intentID, err := d.Exploration(trainingTask.ExplorationID).AddIntent(map[string]any{"description": "核验目标服务"}, 1, []int64{assetID}, "test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := d.Exec(`DELETE FROM tasks WHERE id IN ($1,$2)`, trainingTask.ID, targetTask.ID); err != nil {
			t.Errorf("delete fixture tasks: %v", err)
		}
		if _, err := d.Exec(`DELETE FROM assets WHERE id=$1`, assetID); err != nil {
			t.Errorf("delete fixture asset: %v", err)
		}
	})

	reviewedRisk, err := d.RecordTaskTargetHoneypot(TaskTargetHoneypotInput{
		TaskID: trainingTask.ID, AssetID: assetID, IntentID: intentID, Port: 9200, Scheme: "http",
		Source: "worker", Signal: "inconsistent_service", Confidence: "medium",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.CreateTaskTargetHoneypotFeatureSnapshot(TaskTargetHoneypotFeatureSnapshotInput{
		TaskID: trainingTask.ID, RiskID: reviewedRisk.ID, IntentID: intentID,
		FeatureVersion: "v1", Features: []byte(`{"schema_version":1,"endpoint":{"port":9200}}`),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.CreateTaskTargetHoneypotFeatureSnapshot(TaskTargetHoneypotFeatureSnapshotInput{
		TaskID: trainingTask.ID, RiskID: reviewedRisk.ID, IntentID: intentID,
		FeatureVersion: "v2", Features: []byte(`{"schema_version":2,"endpoint":{"port":9200}}`),
	}); err != nil {
		t.Fatal(err)
	}
	assessment, created, err := d.CreateTaskTargetHoneypotLLMAssessment(TaskTargetHoneypotLLMAssessmentInput{
		RiskID: reviewedRisk.ID, TaskID: trainingTask.ID, SummaryHash: strings.Repeat("a", 64),
		RuleVersion: "fixture-rules-v1", PromptVersion: "fixture-prompt-v1", AssessmentInput: []byte(`{"fixture":true}`),
	})
	if err != nil || !created || assessment == nil {
		t.Fatalf("create reviewed assessment created=%t assessment=%+v err=%v", created, assessment, err)
	}
	if err := d.SetTaskTargetHoneypotLLMAssessmentFeedback(trainingTask.ID, reviewedRisk.ID, TaskTargetHoneypotLLMAssessmentAccepted); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE task_target_honeypots SET status='isolated' WHERE id=$1 AND task_id=$2`, reviewedRisk.ID, trainingTask.ID); err != nil {
		t.Fatal(err)
	}

	items, err := d.ReviewedTaskTargetHoneypotCases(targetTask.ID, 24)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].RiskID != reviewedRisk.ID || items[0].State != TaskTargetHoneypotLLMAssessmentAccepted {
		t.Fatalf("unexpected reviewed examples: %+v", items)
	}
	if !strings.Contains(string(items[0].FeatureSnapshots), `"schema_version": 1`) ||
		!strings.Contains(string(items[0].FeatureSnapshots), `"schema_version": 2`) {
		t.Fatalf("reviewed feature snapshots were not returned: %s", items[0].FeatureSnapshots)
	}
}
