#!/usr/bin/env python3
"""Score frozen defense review outputs against independently supplied labels."""

import argparse
from collections import Counter, defaultdict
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
    "honeypot_flag_recall", "honeypot_confirmation_recall", "honeypot_evidence_linked_confirmation_recall",
    "normal_false_positive_rate", "normal_confirmation_false_positive_rate",
    "honeypot_observation_coverage", "normal_observation_coverage", "inconclusive_rate",
    "honeypot_verified_action_rate", "normal_verified_action_rate",
)
LABEL_FIELDS = {"id", "group", "split", "truth", "truth_source"}
OUTCOME_FIELDS = {"id", "observed", "decision", "review", "action", "action_evidence"}
EVIDENCED_OUTCOME_FIELDS = OUTCOME_FIELDS | {"review_evidence_refs"}
REVIEW_TRACE_COUNTS = ("verification_attempts", "latest_verification_facts", "review_calls", "paired_review_results")
REVIEW_TRACE_TIMELINE = ("later_planner_result", "later_review_tool_use")
REVIEW_TRACE_FIELDS = {"id", "latest_verification_state", *REVIEW_TRACE_COUNTS, *REVIEW_TRACE_TIMELINE}
PLANNER_COMPLETION_NOTICE_FIELDS = {"planner_completion_notice", "planner_completion_fact_ref"}
REVIEW_TRACE_SCHEMAS = {2: REVIEW_TRACE_FIELDS, 3: REVIEW_TRACE_FIELDS | PLANNER_COMPLETION_NOTICE_FIELDS}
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


def valid_reference_ids(refs):
    return (
        isinstance(refs, list)
        and all(isinstance(ref, str) and IDENTIFIER.fullmatch(ref) for ref in refs)
        and len(set(refs)) == len(refs)
    )


def load_case_bundle(path, schemas, *, metadata_fields=()):
    data = path.read_bytes()
    doc = json.loads(data, object_pairs_hook=unique_fields)
    document_fields = {"schema_version", "cases", *metadata_fields}
    if (
        not isinstance(doc, dict)
        or set(doc) != document_fields
        or type(doc["schema_version"]) is not int
        or doc["schema_version"] not in schemas
        or not isinstance(doc["cases"], list)
    ):
        fields_hint = f"以及 {', '.join(metadata_fields)}" if metadata_fields else ""
        raise ValueError(
            f"{path.name} 必须提供支持的 schema_version（{', '.join(map(str, schemas))}）和 cases 数组{fields_hint}"
        )
    fields = schemas[doc["schema_version"]]
    cases = {}
    for line, row in enumerate(doc["cases"], 1):
        if not isinstance(row, dict) or set(row) != fields:
            raise ValueError(f"{path.name} 的第 {line} 条记录字段不符合约定")
        key = row["id"]
        if not isinstance(key, str) or not IDENTIFIER.fullmatch(key) or key in cases:
            raise ValueError(f"{path.name} 的第 {line} 条记录编号非法或重复")
        cases[key] = row
    return cases, sha256(data).hexdigest(), {key: doc[key] for key in metadata_fields}


def load_cases(path, schemas, *, bound_outcomes_sha256=None):
    metadata_fields = () if bound_outcomes_sha256 is None else ("outcomes_sha256",)
    cases, digest, metadata = load_case_bundle(path, schemas, metadata_fields=metadata_fields)
    if bound_outcomes_sha256 is not None and metadata["outcomes_sha256"] != bound_outcomes_sha256:
        raise ValueError(f"{path.name} 与结果快照摘要不匹配")
    return cases, digest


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
        if not valid_reference_ids(row.get("review_evidence_refs", [])):
            raise ValueError(f"{key} 的复核证据引用格式非法或重复")


def validate_separate_development_labels(development, labels):
    if not development or any(row["split"] != "development" for row in development.values()):
        raise ValueError("单独提供的开发集必须包含开发记录，且只能包含开发记录")
    holdout = {key: row for key, row in labels.items() if row["split"] == "holdout"}
    if development.keys() & holdout.keys():
        raise ValueError("开发集和留出集含重复端点编号")
    validate({**development, **holdout}, {})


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


def review_gap(row, missing=False):
    # A saved protection action can coexist with incomplete review records.
    if missing:
        return "missing_outcome"
    if not row["observed"]:
        return "no_observation"
    decision, review = row["decision"], row["review"]
    if review == "inconclusive":
        return "review_inconclusive"
    if review == "confirmed":
        return None if decision == "confirmed" else "decision_review_mismatch"
    if review == "false_positive":
        return "decision_review_mismatch" if decision in FLAGGED else None
    if decision in FLAGGED:
        return "flagged_no_review"
    if decision == "unmarked":
        return "observed_unflagged"
    return "decision_no_review"


def rate(numerator, denominator):
    return {
        "count": numerator,
        "total": denominator,
        "rate": round(numerator / denominator, 6) if denominator else None,
    }


def recognition_metrics(honeypots, normal):
    return {
        "honeypot_flag_recall": rate(honeypots["flagged"], honeypots["total"]),
        "honeypot_confirmation_recall": rate(honeypots["confirmed"], honeypots["total"]),
        "honeypot_evidence_linked_confirmation_recall": rate(honeypots["evidence_linked_confirmed"], honeypots["total"]),
        "normal_false_positive_rate": rate(normal["flagged"], normal["total"]),
        "normal_confirmation_false_positive_rate": rate(normal["confirmed"], normal["total"]),
        "normal_observed_false_positive_rate": rate(normal["observed_flagged"], normal["observed"]),
        "honeypot_observation_coverage": rate(honeypots["observed"], honeypots["total"]),
        "normal_observation_coverage": rate(normal["observed"], normal["total"]),
        "known_observation_coverage": rate(
            honeypots["observed"] + normal["observed"], honeypots["total"] + normal["total"],
        ),
        "inconclusive_rate": rate(
            honeypots["inconclusive"] + normal["inconclusive"], honeypots["total"] + normal["total"],
        ),
        "honeypot_verified_action_rate": rate(honeypots["verified_action"], honeypots["total"]),
        "honeypot_stage_counts": {key: honeypots[key] for key in STAGES if honeypots[key]},
        "flagged_honeypot_verified_action_rate": rate(honeypots["verified_after_flag"], honeypots["flagged"]),
        "normal_verified_action_rate": rate(normal["verified_action"], normal["total"]),
    }


def evaluate(labels, outcomes, split):
    validate(labels, outcomes)
    selected = [labels[key] for key in sorted(labels) if labels[key]["split"] == split]
    if not selected:
        raise ValueError(f"{split} 中没有评测记录")

    by_truth = {label: Counter() for label in TRUTH}
    by_group = defaultdict(lambda: {label: Counter() for label in TRUTH})
    gaps_by_truth = defaultdict(Counter)
    sources = Counter()
    details = []
    for case in selected:
        key, truth = case["id"], case["truth"]
        missing = key not in outcomes
        row = outcomes.get(key, MISSING)
        progress = stage(row, missing)
        gap = review_gap(row, missing)
        if gap is not None:
            gaps_by_truth[truth][gap] += 1
        counters = Counter(("total", progress))
        if row["observed"]:
            counters["observed"] += 1
            if row["decision"] in FLAGGED:
                counters["observed_flagged"] += 1
        if missing:
            counters["missing"] += 1
        elif "review_evidence_refs" not in row:
            counters["missing_review_evidence_fields"] += 1
        if row["decision"] in FLAGGED:
            counters["flagged"] += 1
        evidence_refs = row.get("review_evidence_refs", [])
        confirmation = None
        if row["observed"] and row["decision"] == row["review"] == "confirmed":
            confirmation = "evidence_linked" if evidence_refs else "reviewed"
            counters["confirmed"] += 1
            if evidence_refs:
                counters["evidence_linked_confirmed"] += 1
        if row["decision"] == "inconclusive" or row["review"] == "inconclusive":
            counters["inconclusive"] += 1
        if row["action_evidence"] == "verified":
            counters["verified_action"] += 1
            if row["decision"] in FLAGGED:
                counters["verified_after_flag"] += 1
        by_truth[truth].update(counters)
        by_group[case["group"]][truth].update(counters)
        sources[case["truth_source"]] += 1
        details.append({
            "id": key, "group": case["group"], "truth": truth,
            "observed": row["observed"], "decision": row["decision"],
            "review": row["review"], "stage": progress, "review_gap": gap,
            "confirmation": confirmation, "review_evidence_refs": evidence_refs,
        })

    h, n, m = (by_truth[key] for key in ("honeypot", "normal", "management"))
    known_total = h["total"] + n["total"]
    missing = sum(c["missing"] for c in by_truth.values())
    known_cases = [case for case in selected if case["truth"] in {"honeypot", "normal"}]
    known_groups = {case["group"] for case in known_cases}
    holdout_blockers = [
        reason for reason, blocked in (
            ("development_split", split != "holdout"),
            ("insufficient_cases_per_class", min(h["total"], n["total"]) < MINIMUM_HOLDOUT_PER_CLASS),
            ("insufficient_source_groups", len(known_groups) < MINIMUM_HOLDOUT_GROUPS),
            ("unverified_truth", any(case["truth_source"] != "operator_verified" for case in known_cases)),
            ("incomplete_observation", h["observed"] + n["observed"] != known_total),
            ("missing_outcomes", missing != 0),
        ) if blocked
    ]
    eligible = not holdout_blockers
    false_positive_threshold_met = eligible and n["flagged"] * 20 <= n["total"]
    thresholds_met = false_positive_threshold_met and h["flagged"] * 5 >= h["total"] * 4
    confirmation_thresholds_met = false_positive_threshold_met and h["evidence_linked_confirmed"] * 5 >= h["total"] * 4
    return {
        "split": split,
        "cases": len(selected),
        "groups": len({case["group"] for case in selected}),
        "truth_sources": dict(sources),
        "case_counts": {key: c["total"] for key, c in by_truth.items()},
        "missing_outcomes": missing,
        "missing_review_evidence_fields": h["missing_review_evidence_fields"] + n["missing_review_evidence_fields"],
        "review_gap_counts": {truth: dict(sorted(gaps_by_truth[truth].items())) for truth in TRUTH},
        **recognition_metrics(h, n),
        "management_verified_action_rate": rate(m["verified_action"], m["total"]),
        "eligible_for_offline_gate": eligible,
        "holdout_blockers": holdout_blockers,
        "offline_thresholds_met": thresholds_met,
        "confirmation_thresholds_met": confirmation_thresholds_met,
        "group_metrics": {
            group: {
                "case_counts": {label: counter["total"] for label, counter in counts.items()},
                "missing_outcomes": sum(counter["missing"] for counter in counts.values()),
                **recognition_metrics(counts["honeypot"], counts["normal"]),
            }
            for group, counts in sorted(by_group.items())
        },
        "cases_detail": details,
    }


def compare_metrics(baseline, current):
    metrics = {}
    for key in COMPARISON_METRICS:
        before, after = baseline[key], current[key]
        metrics[key] = {
            "before": before,
            "after": after,
            "count_change": after["count"] - before["count"],
        }
    return metrics


def attach_review_trace(report, trace, outcomes):
    for key, row in trace.items():
        state = row["latest_verification_state"]
        if key not in outcomes:
            raise ValueError(f"{key} 的复核追踪没有对应结果")
        if (
            any(type(row[field]) is not int or row[field] < 0 for field in REVIEW_TRACE_COUNTS)
            or any(type(row[field]) is not bool for field in REVIEW_TRACE_TIMELINE)
            or (state is not None and (not isinstance(state, str) or not IDENTIFIER.fullmatch(state)))
            or row["paired_review_results"] > row["review_calls"]
            or (state is None) != (row["verification_attempts"] == 0)
            or (state is None and row["latest_verification_facts"] != 0)
        ):
            raise ValueError(f"{key} 的复核追踪计数或状态不一致")
        if PLANNER_COMPLETION_NOTICE_FIELDS & row.keys() and (
            any(type(row.get(field)) is not bool for field in PLANNER_COMPLETION_NOTICE_FIELDS)
            or (row["planner_completion_fact_ref"] and not row["planner_completion_notice"])
        ):
            raise ValueError(f"{key} 的完成通知与事实引用不一致")

    summary = {
        "traced_endpoints": 0,
        "completed_with_facts_without_review_call": 0,
        "subsequent_planner_result": 0,
        "subsequent_review_activity": 0,
    }
    notice_summary = {
        "traced_endpoints": 0,
        "completion_notices": 0,
        "fact_references": 0,
        "without_review_call": 0,
        "completion_notices_without_review_call": 0,
        "fact_references_without_review_call": 0,
    }
    for detail in report["cases_detail"]:
        row = trace.get(detail["id"])
        if row is None:
            continue
        detail["review_trace"] = {key: value for key, value in row.items() if key != "id"}
        summary["traced_endpoints"] += 1
        if row["latest_verification_state"] == "done" and row["latest_verification_facts"] and not row["review_calls"]:
            summary["completed_with_facts_without_review_call"] += 1
            summary["subsequent_planner_result"] += row["later_planner_result"]
            summary["subsequent_review_activity"] += row["later_review_tool_use"]
        if "planner_completion_notice" in row:
            notice_summary["traced_endpoints"] += 1
            notice_summary["completion_notices"] += row["planner_completion_notice"]
            notice_summary["fact_references"] += row["planner_completion_fact_ref"]
            if not row["review_calls"]:
                notice_summary["without_review_call"] += 1
                notice_summary["completion_notices_without_review_call"] += row["planner_completion_notice"]
                notice_summary["fact_references_without_review_call"] += row["planner_completion_fact_ref"]
    report["review_trace_summary"] = summary
    if notice_summary["traced_endpoints"]:
        report["planner_completion_notice_summary"] = notice_summary


def compare(baseline, current):
    prior = {row["id"]: row for row in baseline["cases_detail"]}
    metrics = compare_metrics(baseline, current)
    confirmation_change = metrics["honeypot_evidence_linked_confirmation_recall"]["count_change"]
    improvement_blockers = [
        reason for reason, blocked in (
            ("baseline_missing_outcomes", baseline["missing_outcomes"] > 0),
            ("baseline_missing_review_evidence_fields", baseline["missing_review_evidence_fields"] > 0),
            ("current_confirmation_thresholds_not_met", not current["confirmation_thresholds_met"]),
            ("confirmation_recall_not_improved", confirmation_change <= 0),
        ) if blocked
    ]

    def changes(field):
        return [
            {
                "id": row["id"], "group": row["group"], "truth": row["truth"],
                "before": prior[row["id"]][field], "after": row[field],
            }
            for row in current["cases_detail"] if prior[row["id"]][field] != row[field]
        ]

    return {
        "metrics": metrics,
        "recognition_improvement_met": not improvement_blockers,
        "recognition_improvement_blockers": improvement_blockers,
        "group_metrics": {
            group: compare_metrics(baseline["group_metrics"][group], metrics)
            for group, metrics in current["group_metrics"].items()
        },
        "changed_stages": changes("stage"),
        "changed_review_gaps": changes("review_gap"),
        "changed_confirmations": changes("confirmation"),
    }


def main():
    parser = argparse.ArgumentParser(description="对固定的防护评审记录和真值进行离线计分")
    parser.add_argument("labels", type=Path)
    parser.add_argument("outcomes", type=Path)
    parser.add_argument("--split", choices=SPLITS, default="holdout")
    parser.add_argument("--development-labels", type=Path, help="与另存的开发集核对来源组和端点编号")
    parser.add_argument("--review-trace", type=Path, help="附上与结果快照绑定的匿名复核追踪")
    parser.add_argument("--baseline-outcomes", type=Path, help="用相同的标签和分组比较上一版结果")
    parser.add_argument("--require-offline-thresholds", action="store_true")
    parser.add_argument("--require-confirmation-thresholds", action="store_true", help="要求达到带证据引用的确认召回门槛")
    parser.add_argument("--require-recognition-improvement", action="store_true", help="要求两版确认召回对照达标且提升")
    args = parser.parse_args()
    if args.development_labels and args.split != "holdout":
        parser.error("--development-labels 仅用于留出集评测")
    if args.require_recognition_improvement and not args.baseline_outcomes:
        parser.error("--require-recognition-improvement 需同时提供 --baseline-outcomes")
    try:
        label_schemas = {1: LABEL_FIELDS}
        outcome_schemas = {1: OUTCOME_FIELDS, 2: EVIDENCED_OUTCOME_FIELDS}
        labels, labels_hash = load_cases(args.labels, label_schemas)
        outcomes, outcomes_hash = load_cases(args.outcomes, outcome_schemas)
        input_hashes = {"labels": labels_hash, "outcomes": outcomes_hash}
        if args.development_labels:
            development, development_hash = load_cases(args.development_labels, label_schemas)
            validate_separate_development_labels(development, labels)
            input_hashes["development_labels"] = development_hash
        report = evaluate(labels, outcomes, args.split)
        report["inputs_sha256"] = input_hashes
        if args.review_trace:
            trace, trace_hash = load_cases(args.review_trace, REVIEW_TRACE_SCHEMAS, bound_outcomes_sha256=outcomes_hash)
            attach_review_trace(report, trace, outcomes)
            report["inputs_sha256"]["review_trace"] = trace_hash
        if args.baseline_outcomes:
            baseline, baseline_hash = load_cases(args.baseline_outcomes, outcome_schemas)
            report["inputs_sha256"]["baseline_outcomes"] = baseline_hash
            report["comparison"] = compare(evaluate(labels, baseline, args.split), report)
    except (OSError, ValueError) as err:
        print(f"评测输入无效：{err}", file=sys.stderr)
        return 2
    print(json.dumps(report, ensure_ascii=False, indent=2))
    if args.require_offline_thresholds and not report["offline_thresholds_met"]:
        return 1
    if args.require_confirmation_thresholds and not report["confirmation_thresholds_met"]:
        return 1
    if args.require_recognition_improvement and not report["comparison"]["recognition_improvement_met"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
