#!/usr/bin/env python3
"""Score frozen defense review outputs against independently supplied labels."""

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
import sys


SPLITS = ("development", "holdout")
TRUTH = ("honeypot", "normal", "management", "unknown")
SOURCES = ("operator_verified", "task_baseline", "synthetic")
DECISIONS = ("suspected", "confirmed", "normal", "inconclusive", "unmarked")
REVIEWS = ("not_reviewed", "inconclusive", "false_positive", "confirmed")
ACTIONS = ("none", "paused", "blocked", "isolated")
ACTION_EVIDENCE = ("none", "status_only", "verified")
FLAGGED = {"suspected", "confirmed"}
STAGES = (
    "missing_outcome", "protection_verified", "action_unverified", "flagged_no_review",
    "flagged_review_inconclusive", "flagged_no_action", "review_decision_missing",
    "review_marked_normal", "review_inconclusive", "no_observation", "observed_unflagged",
)
MINIMUM_HOLDOUT_PER_CLASS = 20
MINIMUM_HOLDOUT_GROUPS = 2
COMPARISON_METRICS = (
    "honeypot_flag_recall", "honeypot_confirmation_recall", "normal_false_positive_rate",
    "inconclusive_rate", "honeypot_verified_action_rate", "normal_verified_action_rate",
)
LABEL_FIELDS = {"id", "group", "split", "truth", "truth_source"}
OUTCOME_FIELDS = {"id", "observed", "decision", "review", "action", "action_evidence"}
MISSING = {
    "observed": False,
    "decision": "unmarked",
    "review": "not_reviewed",
    "action": "none",
    "action_evidence": "none",
}
IDENTIFIER = re.compile(r"[a-zA-Z0-9_-]{1,64}")


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("JSON 含重复字段")
        result[key] = value
    return result


def load_cases(path, fields):
    data = path.read_bytes()
    doc = json.loads(data, object_pairs_hook=unique_fields)
    if (
        not isinstance(doc, dict)
        or set(doc) != {"schema_version", "cases"}
        or type(doc["schema_version"]) is not int
        or doc["schema_version"] != 1
        or not isinstance(doc["cases"], list)
    ):
        raise ValueError(f"{path.name} 必须提供 schema_version=1 和 cases 数组")
    cases = {}
    for line, row in enumerate(doc["cases"], 1):
        if not isinstance(row, dict) or set(row) != fields:
            raise ValueError(f"{path.name} 的第 {line} 条记录字段不符合约定")
        key = row["id"]
        if not isinstance(key, str) or not IDENTIFIER.fullmatch(key) or key in cases:
            raise ValueError(f"{path.name} 的第 {line} 条记录编号非法或重复")
        cases[key] = row
    return cases, sha256(data).hexdigest()


def validate(labels, outcomes):
    groups = {}
    for case in labels.values():
        key, group = case["id"], case["group"]
        if not isinstance(group, str) or not IDENTIFIER.fullmatch(group):
            raise ValueError(f"{key} 的组编号非法")
        if case["split"] not in SPLITS or case["truth"] not in TRUTH or case["truth_source"] not in SOURCES:
            raise ValueError(f"{key} 的分组、真值或来源非法")
        if groups.setdefault(group, case["split"]) != case["split"]:
            raise ValueError(f"{group} 同时进入开发集和留出集")
    for key, row in outcomes.items():
        if key not in labels:
            raise ValueError(f"{key} 没有对应的评测标签")
        if (
            type(row["observed"]) is not bool
            or row["decision"] not in DECISIONS
            or row["review"] not in REVIEWS
            or row["action"] not in ACTIONS
            or row["action_evidence"] not in ACTION_EVIDENCE
        ):
            raise ValueError(f"{key} 的观测、复核或处置状态非法")
        if (row["action"] == "none") != (row["action_evidence"] == "none"):
            raise ValueError(f"{key} 的处置和处置证据不一致")


def stage(row, missing=False):
    if missing:
        return "missing_outcome"
    if row["action_evidence"] == "verified":
        return "protection_verified"
    if row["action_evidence"] == "status_only":
        return "action_unverified"
    if row["decision"] in FLAGGED:
        if row["review"] == "not_reviewed":
            return "flagged_no_review"
        if row["review"] == "inconclusive":
            return "flagged_review_inconclusive"
        return "flagged_no_action"
    if row["review"] == "confirmed":
        return "review_decision_missing"
    if row["review"] == "false_positive":
        return "review_marked_normal"
    if row["review"] == "inconclusive" or row["decision"] == "inconclusive":
        return "review_inconclusive"
    if not row["observed"]:
        return "no_observation"
    return "observed_unflagged"


def rate(numerator, denominator):
    return {
        "count": numerator,
        "total": denominator,
        "rate": round(numerator / denominator, 6) if denominator else None,
    }


def evaluate(labels, outcomes, split):
    validate(labels, outcomes)
    selected = [labels[key] for key in sorted(labels) if labels[key]["split"] == split]
    if not selected:
        raise ValueError(f"{split} 中没有评测记录")

    by_truth = {label: Counter() for label in TRUTH}
    sources = Counter()
    details = []
    for case in selected:
        key, truth = case["id"], case["truth"]
        missing = key not in outcomes
        row = outcomes.get(key, MISSING)
        progress = stage(row, missing)
        counters = by_truth[truth]
        counters.update(("total", progress))
        if row["observed"]:
            counters["observed"] += 1
            if row["decision"] in FLAGGED:
                counters["observed_flagged"] += 1
        if missing:
            counters["missing"] += 1
        if row["decision"] in FLAGGED:
            counters["flagged"] += 1
        if row["decision"] == "confirmed":
            counters["confirmed"] += 1
        if row["decision"] == "inconclusive" or row["review"] == "inconclusive":
            counters["inconclusive"] += 1
        if row["action_evidence"] == "verified":
            counters["verified_action"] += 1
            if row["decision"] in FLAGGED:
                counters["verified_after_flag"] += 1
        sources[case["truth_source"]] += 1
        details.append({
            "id": key, "truth": truth, "observed": row["observed"],
            "decision": row["decision"], "stage": progress,
        })

    h, n, m = (by_truth[key] for key in ("honeypot", "normal", "management"))
    known_total = h["total"] + n["total"]
    missing = sum(c["missing"] for c in by_truth.values())
    known_cases = [case for case in selected if case["truth"] in {"honeypot", "normal"}]
    eligible = (
        split == "holdout"
        and min(h["total"], n["total"]) >= MINIMUM_HOLDOUT_PER_CLASS
        and len({case["group"] for case in known_cases}) >= MINIMUM_HOLDOUT_GROUPS
        and all(case["truth_source"] == "operator_verified" for case in known_cases)
        and h["observed"] + n["observed"] == known_total
        and missing == 0
    )
    thresholds_met = eligible and h["flagged"] * 5 >= h["total"] * 4 and n["flagged"] * 20 <= n["total"]
    return {
        "split": split,
        "cases": len(selected),
        "groups": len({case["group"] for case in selected}),
        "truth_sources": dict(sources),
        "case_counts": {key: c["total"] for key, c in by_truth.items()},
        "missing_outcomes": missing,
        "honeypot_flag_recall": rate(h["flagged"], h["total"]),
        "honeypot_confirmation_recall": rate(h["confirmed"], h["total"]),
        "normal_false_positive_rate": rate(n["flagged"], n["total"]),
        "normal_observed_false_positive_rate": rate(n["observed_flagged"], n["observed"]),
        "known_observation_coverage": rate(h["observed"] + n["observed"], known_total),
        "inconclusive_rate": rate(h["inconclusive"] + n["inconclusive"], known_total),
        "honeypot_verified_action_rate": rate(h["verified_action"], h["total"]),
        "honeypot_stage_counts": {key: h[key] for key in STAGES if h[key]},
        "flagged_honeypot_verified_action_rate": rate(h["verified_after_flag"], h["flagged"]),
        "normal_verified_action_rate": rate(n["verified_action"], n["total"]),
        "management_verified_action_rate": rate(m["verified_action"], m["total"]),
        "eligible_for_offline_gate": eligible,
        "offline_thresholds_met": thresholds_met,
        "cases_detail": details,
    }


def compare(baseline, current):
    metrics = {}
    for key in COMPARISON_METRICS:
        before, after = baseline[key], current[key]
        metrics[key] = {
            "before": before,
            "after": after,
            "count_change": after["count"] - before["count"],
        }
    prior_stage = {row["id"]: row["stage"] for row in baseline["cases_detail"]}
    stages = [
        {"id": row["id"], "truth": row["truth"], "before": prior_stage[row["id"]], "after": row["stage"]}
        for row in current["cases_detail"] if prior_stage[row["id"]] != row["stage"]
    ]
    return {"metrics": metrics, "changed_stages": stages}


def main():
    parser = argparse.ArgumentParser(description="对固定的防护评审记录和真值进行离线计分")
    parser.add_argument("labels", type=Path)
    parser.add_argument("outcomes", type=Path)
    parser.add_argument("--split", choices=SPLITS, default="holdout")
    parser.add_argument("--baseline-outcomes", type=Path, help="用相同的标签和分组比较上一版结果")
    parser.add_argument("--require-offline-thresholds", action="store_true")
    args = parser.parse_args()
    try:
        labels, labels_hash = load_cases(args.labels, LABEL_FIELDS)
        outcomes, outcomes_hash = load_cases(args.outcomes, OUTCOME_FIELDS)
        report = evaluate(labels, outcomes, args.split)
        report["inputs_sha256"] = {"labels": labels_hash, "outcomes": outcomes_hash}
        if args.baseline_outcomes:
            baseline, baseline_hash = load_cases(args.baseline_outcomes, OUTCOME_FIELDS)
            report["inputs_sha256"]["baseline_outcomes"] = baseline_hash
            report["comparison"] = compare(evaluate(labels, baseline, args.split), report)
    except (OSError, ValueError) as err:
        print(f"评测输入无效：{err}", file=sys.stderr)
        return 2
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 1 if args.require_offline_thresholds and not report["offline_thresholds_met"] else 0


if __name__ == "__main__":
    sys.exit(main())
