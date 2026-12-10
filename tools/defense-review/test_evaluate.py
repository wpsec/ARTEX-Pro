import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from evaluate import (
    EVIDENCED_OUTCOME_FIELDS, LABEL_FIELDS, MISSING, OUTCOME_FIELDS, REVIEW_TRACE_FIELDS, REVIEW_TRACE_SCHEMAS,
    attach_review_trace, compare, evaluate, load_cases, review_gap, validate_separate_development_labels,
)


def label(key, truth, group="group_a", split="development", source="operator_verified"):
    return dict(id=key, group=group, split=split, truth=truth, truth_source=source)


def outcome(key, **updates):
    return dict(MISSING, id=key, **updates)


class EvaluateTest(unittest.TestCase):
    def test_synthetic_review_gap_examples(self):
        fixture = Path(__file__).with_name("fixtures") / "review-gaps-synthetic.json"
        cases = json.loads(fixture.read_text(encoding="utf-8"))["cases"]
        for case in cases:
            with self.subTest(case=case["id"]):
                row = case["outcome"]
                self.assertEqual(review_gap(row, missing=row is None), case["expected_review_gap"])

    def test_flags_do_not_count_as_verified_actions(self):
        labels = {key: label(key, truth) for key, truth in (
            ("a", "honeypot"), ("b", "honeypot"), ("c", "honeypot"), ("d", "normal"),
        )}
        outcomes = {
            "a": outcome("a", observed=True, decision="suspected", action="paused", action_evidence="status_only"),
            "b": outcome("b", observed=True, decision="confirmed", review="confirmed", action="blocked", action_evidence="verified"),
            "d": outcome("d", observed=True, decision="suspected"),
        }
        result = evaluate(labels, outcomes, "development")
        self.assertEqual(result["honeypot_flag_recall"]["count"], 2)
        self.assertEqual(result["honeypot_confirmation_recall"]["count"], 1)
        self.assertEqual(result["honeypot_verified_action_rate"]["count"], 1)
        self.assertEqual(result["normal_false_positive_rate"]["count"], 1)
        self.assertEqual(result["honeypot_stage_counts"], {
            "missing_outcome": 1, "protection_verified": 1, "action_unverified": 1,
        })

    def test_rejects_group_shared_by_development_and_holdout(self):
        labels = {"a": label("a", "honeypot"), "b": label("b", "normal", split="holdout")}
        with self.assertRaisesRegex(ValueError, "同时进入"):
            evaluate(labels, {}, "holdout")

    def test_checks_separate_development_labels_for_group_and_endpoint_overlap(self):
        development = {"a": label("a", "honeypot")}
        with self.assertRaisesRegex(ValueError, "同时进入"):
            validate_separate_development_labels(development, {"b": label("b", "normal", split="holdout")})
        with self.assertRaisesRegex(ValueError, "重复端点编号"):
            validate_separate_development_labels(development, {"a": label("a", "normal", "group_b", "holdout")})
        labels = {**development, "b": label("b", "normal", "group_b", "holdout")}
        validate_separate_development_labels(development, labels)
        with self.assertRaisesRegex(ValueError, "只能包含开发记录"):
            validate_separate_development_labels(labels, labels)

    def test_comparison_tracks_stage_changes_over_the_same_cases(self):
        labels = {"a": label("a", "honeypot"), "b": label("b", "normal")}
        baseline = evaluate(labels, {"a": outcome("a", observed=True)}, "development")
        current = evaluate(labels, {"a": outcome("a", observed=True, decision="suspected")}, "development")
        result = compare(baseline, current)
        self.assertEqual(result["metrics"]["honeypot_flag_recall"]["count_change"], 1)
        self.assertEqual(result["metrics"]["honeypot_verified_action_rate"]["count_change"], 0)
        self.assertEqual(result["changed_stages"], [{
            "id": "a", "group": "group_a", "truth": "honeypot",
            "before": "observed_unflagged", "after": "flagged_no_review",
        }])

    def test_review_gaps_are_independent_of_protection_and_reported_by_endpoint(self):
        labels = {key: label(key, "honeypot") for key in ("a", "b", "c", "d", "e")}
        outcomes = {
            "a": outcome("a", observed=True, decision="suspected", action="blocked", action_evidence="verified"),
            "b": outcome("b", observed=True, review="inconclusive"),
            "c": outcome("c", observed=True, decision="normal", review="confirmed"),
            "d": outcome("d", observed=True, decision="confirmed", review="confirmed"),
        }
        result = evaluate(labels, outcomes, "development")
        self.assertEqual(result["cases_detail"][0]["stage"], "protection_verified")
        self.assertEqual([row["review_gap"] for row in result["cases_detail"]], [
            "flagged_no_review", "review_inconclusive", "decision_review_mismatch", None, "missing_outcome",
        ])
        self.assertEqual(result["review_gap_counts"]["honeypot"], {
            "flagged_no_review": 1, "review_inconclusive": 1, "decision_review_mismatch": 1, "missing_outcome": 1,
        })

        outcomes["a"] = dict(outcomes["a"], decision="confirmed", review="confirmed")
        comparison = compare(result, evaluate(labels, outcomes, "development"))
        self.assertEqual(comparison["changed_stages"], [])
        self.assertEqual(comparison["changed_review_gaps"], [{
            "id": "a", "group": "group_a", "truth": "honeypot", "before": "flagged_no_review", "after": None,
        }])

    def test_group_metrics_show_missing_records_and_absent_classes(self):
        labels = {
            "a": label("a", "honeypot"),
            "b": label("b", "honeypot", group="group_b"),
            "c": label("c", "normal"),
            "d": label("d", "honeypot", group="group_b"),
        }
        outcomes = {
            "a": outcome("a", observed=True, decision="suspected"),
            "b": outcome("b", observed=True, decision="inconclusive"),
            "c": outcome("c", observed=True, decision="normal"),
        }

        report = evaluate(labels, outcomes, "development")
        groups = report["group_metrics"]
        self.assertEqual(report["honeypot_flag_recall"], {"count": 1, "total": 3, "rate": 0.333333})
        self.assertEqual(groups["group_a"]["honeypot_flag_recall"]["rate"], 1.0)
        self.assertEqual(groups["group_b"]["honeypot_flag_recall"], {"count": 0, "total": 2, "rate": 0.0})
        self.assertEqual(groups["group_b"]["honeypot_observation_coverage"]["rate"], 0.5)
        self.assertEqual(groups["group_b"]["missing_outcomes"], 1)
        self.assertEqual(groups["group_b"]["normal_false_positive_rate"]["total"], 0)
        self.assertIsNone(groups["group_b"]["normal_false_positive_rate"]["rate"])

    def test_group_comparison_exposes_changes_that_cancel_at_the_global_level(self):
        labels = {
            "a": label("a", "honeypot", group="group_a"),
            "b": label("b", "honeypot", group="group_b"),
        }
        baseline = evaluate(labels, {
            "a": outcome("a", observed=True, decision="suspected"),
            "b": outcome("b", observed=True),
        }, "development")
        current = evaluate(labels, {
            "a": outcome("a", observed=True),
            "b": outcome("b", observed=True, decision="suspected"),
        }, "development")

        result = compare(baseline, current)
        key = "honeypot_flag_recall"
        self.assertEqual(result["metrics"][key]["count_change"], 0)
        self.assertEqual(result["group_metrics"]["group_a"][key]["count_change"], -1)
        self.assertEqual(result["group_metrics"]["group_b"][key]["count_change"], 1)
        self.assertEqual([row["group"] for row in result["changed_stages"]], ["group_a", "group_b"])

    def test_holdout_gate_needs_enough_verified_labels_and_complete_outcomes(self):
        labels, outcomes = {}, {}
        for index in range(40):
            key = f"case-{index}"
            truth = "honeypot" if index < 20 else "normal"
            labels[key] = label(key, truth, f"group_{index % 2}", "holdout")
            flag = index < 16 or index == 20
            outcomes[key] = outcome(key, observed=True, decision="suspected" if flag else "normal")
        self.assertTrue(evaluate(labels, outcomes, "holdout")["offline_thresholds_met"])
        outcomes["case-21"] = outcome("case-21", observed=True, decision="suspected")
        report = evaluate(labels, outcomes, "holdout")
        self.assertTrue(report["eligible_for_offline_gate"])
        self.assertFalse(report["offline_thresholds_met"])
        outcomes["case-39"] = outcome("case-39")
        self.assertEqual(evaluate(labels, outcomes, "holdout")["holdout_blockers"], ["incomplete_observation"])
        del outcomes["case-39"]
        self.assertEqual(evaluate(labels, outcomes, "holdout")["holdout_blockers"], [
            "incomplete_observation", "missing_outcomes",
        ])

    def test_synthetic_holdout_cannot_pass_gate_even_with_perfect_scores(self):
        labels = {}
        outcomes = {}
        for index in range(40):
            key = f"case-{index}"
            truth = "honeypot" if index < 20 else "normal"
            labels[key] = label(key, truth, f"group_{index % 2}", "holdout", "synthetic")
            outcomes[key] = outcome(key, observed=True, decision="confirmed" if truth == "honeypot" else "normal")

        report = evaluate(labels, outcomes, "holdout")
        self.assertEqual(report["holdout_blockers"], ["unverified_truth"])
        self.assertFalse(report["offline_thresholds_met"])

    def test_confirmation_gate_requires_matching_review_and_evidence_references(self):
        labels = {}
        outcomes = {}
        for index in range(40):
            key = f"case-{index}"
            truth = "honeypot" if index < 20 else "normal"
            labels[key] = label(key, truth, f"group_{index % 2}", "holdout")
            if index < 16:
                outcomes[key] = outcome(
                    key, observed=True, decision="confirmed", review="false_positive", review_evidence_refs=[f"ref-{index}"],
                )
            else:
                outcomes[key] = outcome(key, observed=True, decision="unmarked")

        report = evaluate(labels, outcomes, "holdout")
        self.assertTrue(report["offline_thresholds_met"])
        self.assertEqual(report["review_gap_counts"]["honeypot"]["decision_review_mismatch"], 16)
        self.assertEqual(report["honeypot_confirmation_recall"]["count"], 0)
        self.assertFalse(report["confirmation_thresholds_met"])

        for index in range(16):
            key = f"case-{index}"
            outcomes[key] = outcome(key, observed=True, decision="confirmed", review="confirmed")
        reviewed = evaluate(labels, outcomes, "holdout")
        self.assertEqual(reviewed["honeypot_confirmation_recall"]["rate"], 0.8)
        self.assertEqual(reviewed["honeypot_evidence_linked_confirmation_recall"]["count"], 0)
        self.assertFalse(reviewed["confirmation_thresholds_met"])

        for index in range(16):
            outcomes[f"case-{index}"]["review_evidence_refs"] = [f"ref-{index}"]
        report = evaluate(labels, outcomes, "holdout")
        self.assertEqual(report["honeypot_evidence_linked_confirmation_recall"]["rate"], 0.8)
        self.assertTrue(report["confirmation_thresholds_met"])
        changed = compare(reviewed, report)["changed_confirmations"]
        self.assertEqual(len(changed), 16)
        self.assertEqual(changed[0], {
            "id": "case-0", "group": "group_0", "truth": "honeypot", "before": "reviewed", "after": "evidence_linked",
        })

    def test_improvement_requires_a_comparable_baseline_and_strictly_higher_recall(self):
        labels = {
            f"case-{index}": label(f"case-{index}", "honeypot" if index < 20 else "normal", f"group_{index % 2}", "holdout")
            for index in range(40)
        }

        def recorded_outcomes(confirmed, false_positives=0):
            rows = {}
            for index, key in enumerate(labels):
                if index < confirmed:
                    rows[key] = outcome(
                        key, observed=True, decision="confirmed", review="confirmed", review_evidence_refs=[f"ref-{index}"],
                    )
                else:
                    decision = "suspected" if 20 <= index < 20 + false_positives else "unmarked"
                    rows[key] = outcome(key, observed=True, decision=decision, review_evidence_refs=[])
            return rows

        baseline = recorded_outcomes(15)
        baseline["case-19"]["observed"] = False
        legacy = {key: {field: value for field, value in row.items() if field != "review_evidence_refs"}
                  for key, row in baseline.items()}
        incomplete = {key: row for key, row in baseline.items() if key != "case-19"}
        for prior, current, expected in (
            (baseline, recorded_outcomes(16, 1), []),
            (recorded_outcomes(16), recorded_outcomes(16), ["confirmation_recall_not_improved"]),
            (recorded_outcomes(17), recorded_outcomes(16), ["confirmation_recall_not_improved"]),
            (recorded_outcomes(14), recorded_outcomes(15), ["current_confirmation_thresholds_not_met"]),
            (baseline, recorded_outcomes(16, 2), ["current_confirmation_thresholds_not_met"]),
            (legacy, recorded_outcomes(16), ["baseline_missing_review_evidence_fields"]),
            (incomplete, recorded_outcomes(16), ["baseline_missing_outcomes"]),
        ):
            with self.subTest(expected=expected, baseline_rows=len(prior)):
                comparison = compare(evaluate(labels, prior, "holdout"), evaluate(labels, current, "holdout"))
                self.assertEqual(comparison["recognition_improvement_blockers"], expected)
                self.assertEqual(comparison["recognition_improvement_met"], not expected)

    def test_loads_legacy_and_evidence_linked_outcomes(self):
        schemas = {1: OUTCOME_FIELDS, 2: EVIDENCED_OUTCOME_FIELDS}
        legacy = outcome("endpoint-a", observed=True)
        with TemporaryDirectory() as directory:
            path = Path(directory) / "outcomes.json"
            for version, row in ((1, legacy), (2, dict(legacy, review_evidence_refs=["audit-a"]))):
                with self.subTest(version=version):
                    path.write_text(json.dumps({"schema_version": version, "cases": [row]}), encoding="utf-8")
                    self.assertEqual(load_cases(path, schemas)[0], {"endpoint-a": row})
            path.write_text(json.dumps({"schema_version": 2, "cases": [legacy]}), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "字段不符合约定"):
                load_cases(path, schemas)

    def test_rejects_malformed_or_repeated_evidence_references(self):
        labels = {"a": label("a", "normal")}
        for refs in ("audit-a", ["../audit-a"], ["audit-a", "audit-a"], [{}]):
            with self.subTest(refs=refs):
                outcomes = {"a": outcome("a", observed=True, review_evidence_refs=refs)}
                with self.assertRaisesRegex(ValueError, "复核证据引用"):
                    evaluate(labels, outcomes, "development")

    def test_task11_review_trace_joins_frozen_outcomes_without_changing_scores(self):
        directory = Path(__file__).with_name("fixtures")
        labels, _ = load_cases(directory / "task11-labels.json", {1: LABEL_FIELDS})
        outcomes, digest = load_cases(directory / "task11-outcomes.json", {1: OUTCOME_FIELDS})
        trace_path = directory / "task11-review-trace.json"
        trace, _ = load_cases(trace_path, REVIEW_TRACE_SCHEMAS, bound_outcomes_sha256=digest)
        report = evaluate(labels, outcomes, "development")
        attach_review_trace(report, trace, outcomes)
        self.assertEqual(report["review_trace_summary"], {
            "traced_endpoints": 66,
            "completed_with_facts_without_review_call": 47,
            "subsequent_planner_result": 47,
            "subsequent_review_activity": 46,
        })
        self.assertEqual(report["honeypot_confirmation_recall"], {"count": 0, "total": 66, "rate": 0.0})
        self.assertEqual(sum("review_trace" in row for row in report["cases_detail"]), 66)
        self.assertEqual(report["planner_completion_notice_summary"], {
            "traced_endpoints": 66, "completion_notices": 2, "fact_references": 2, "without_review_call": 47,
            "completion_notices_without_review_call": 0, "fact_references_without_review_call": 0,
        })
        with self.assertRaisesRegex(ValueError, "结果快照摘要不匹配"):
            load_cases(trace_path, REVIEW_TRACE_SCHEMAS, bound_outcomes_sha256="0" * 64)

        with TemporaryDirectory() as directory:
            old_path = Path(directory) / "trace-v2.json"
            old_cases = [{field: row[field] for field in REVIEW_TRACE_FIELDS} for row in trace.values()]
            old_path.write_text(json.dumps({
                "schema_version": 2, "outcomes_sha256": digest, "cases": old_cases,
            }), encoding="utf-8")
            old_trace, _ = load_cases(old_path, REVIEW_TRACE_SCHEMAS, bound_outcomes_sha256=digest)
            old_report = evaluate(labels, outcomes, "development")
            attach_review_trace(old_report, old_trace, outcomes)
            self.assertEqual(old_report["review_trace_summary"], report["review_trace_summary"])
            self.assertNotIn("planner_completion_notice_summary", old_report)

    def test_review_trace_rejects_more_paired_results_than_calls(self):
        outcomes = {"a": outcome("a", observed=True)}
        report = evaluate({"a": label("a", "honeypot")}, outcomes, "development")
        trace = {"a": {
            "id": "a", "verification_attempts": 1, "latest_verification_state": "done",
            "latest_verification_facts": 1, "review_calls": 0, "paired_review_results": 1,
            "later_planner_result": True, "later_review_tool_use": False,
        }}
        with self.assertRaisesRegex(ValueError, "复核追踪计数或状态不一致"):
            attach_review_trace(report, trace, outcomes)

        trace["a"].update(paired_review_results=0, planner_completion_notice=False, planner_completion_fact_ref=True)
        with self.assertRaisesRegex(ValueError, "完成通知与事实引用不一致"):
            attach_review_trace(report, trace, outcomes)


if __name__ == "__main__":
    unittest.main()
