import unittest

from evaluate import MISSING, compare, evaluate


def label(key, truth, group="group_a", split="development", source="operator_verified"):
    return dict(id=key, group=group, split=split, truth=truth, truth_source=source)


def outcome(key, **updates):
    return dict(MISSING, id=key, **updates)


class EvaluateTest(unittest.TestCase):
    def test_flags_do_not_count_as_verified_actions(self):
        labels = {key: label(key, truth) for key, truth in (
            ("a", "honeypot"), ("b", "honeypot"), ("c", "honeypot"), ("d", "normal"),
        )}
        outcomes = {
            "a": outcome("a", observed=True, decision="suspected", action="paused", action_evidence="status_only"),
            "b": outcome("b", observed=True, decision="confirmed", action="blocked", action_evidence="verified"),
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

    def test_comparison_tracks_stage_changes_over_the_same_cases(self):
        labels = {"a": label("a", "honeypot"), "b": label("b", "normal")}
        baseline = evaluate(labels, {"a": outcome("a", observed=True)}, "development")
        current = evaluate(labels, {"a": outcome("a", observed=True, decision="suspected")}, "development")
        result = compare(baseline, current)
        self.assertEqual(result["metrics"]["honeypot_flag_recall"]["count_change"], 1)
        self.assertEqual(result["metrics"]["honeypot_verified_action_rate"]["count_change"], 0)
        self.assertEqual(result["changed_stages"], [{
            "id": "a", "truth": "honeypot", "before": "observed_unflagged", "after": "flagged_no_review",
        }])

    def test_holdout_gate_needs_enough_verified_labels_and_complete_outcomes(self):
        labels, outcomes = {}, {}
        for index in range(40):
            key = f"case-{index}"
            truth = "honeypot" if index < 20 else "normal"
            labels[key] = label(key, truth, f"group_{index % 2}", "holdout")
            outcomes[key] = outcome(key, observed=True, decision="suspected" if index < 16 else "normal")
        self.assertTrue(evaluate(labels, outcomes, "holdout")["offline_thresholds_met"])
        outcomes["case-39"] = outcome("case-39")
        self.assertFalse(evaluate(labels, outcomes, "holdout")["eligible_for_offline_gate"])
        del outcomes["case-39"]
        self.assertFalse(evaluate(labels, outcomes, "holdout")["eligible_for_offline_gate"])


if __name__ == "__main__":
    unittest.main()
