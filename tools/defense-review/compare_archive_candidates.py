#!/usr/bin/env python3
"""Compare two defender-side archive predictions against the same frozen inputs."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys

from evaluate import IDENTIFIER, LABEL_FIELDS, compare, evaluate, load_cases, validate_separate_development_labels
from export_archive_outcomes import export_outcomes, load_candidate
from review_archive import load_archive, load_reviews, reconcile


def score_candidate(labels, predictions, reviewed_cases):
    outcomes = export_outcomes(predictions, reviewed_cases)
    return evaluate(labels, {row["id"]: row for row in outcomes["cases"]}, "holdout")


def prediction_summary(prediction):
    return {key: prediction[key] for key in ("verdict", "reason", "evidence_refs")}


def main():
    parser = argparse.ArgumentParser(description="对同一份留出归档上的两版候选结果验收计分")
    parser.add_argument("archive", type=Path)
    parser.add_argument("events", type=Path)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("current", type=Path)
    parser.add_argument("reviews", type=Path)
    parser.add_argument("labels", type=Path)
    parser.add_argument("--baseline-version", required=True)
    parser.add_argument("--current-version", required=True)
    parser.add_argument("--development-labels", type=Path)
    args = parser.parse_args()
    versions = {"baseline": args.baseline_version, "current": args.current_version}
    if len(set(versions.values())) != 2 or not all(IDENTIFIER.fullmatch(version) for version in versions.values()):
        parser.error("需提供两个不同的版本编号，由 1 至 64 个英文字母、数字、下划线或连字符组成")

    try:
        archive, archive_digest, snapshot_id = load_archive(args.archive)
        events_digest = sha256(args.events.read_bytes()).hexdigest()
        baseline, baseline_digest = load_candidate(args.baseline, archive_digest, snapshot_id, events_digest=events_digest)
        current, current_digest = load_candidate(args.current, archive_digest, snapshot_id, events_digest=events_digest)
        reviews, reviews_digest = load_reviews(args.reviews, archive_digest)
        reviewed_cases = reconcile(archive, reviews)["cases"]
        labels, labels_digest = load_cases(args.labels, {1: LABEL_FIELDS})
        if archive.keys() != {key for key, row in labels.items() if row["split"] == "holdout"}:
            raise ValueError("归档端点清单与留出集标签不一致")

        inputs = {
            "archive": archive_digest, "events": events_digest, "baseline": baseline_digest,
            "current": current_digest, "reviews": reviews_digest, "labels": labels_digest,
        }
        if args.development_labels:
            development, inputs["development_labels"] = load_cases(args.development_labels, {1: LABEL_FIELDS})
            validate_separate_development_labels(development, labels)

        prior = score_candidate(labels, baseline, reviewed_cases)
        report = score_candidate(labels, current, reviewed_cases)
        report["comparison"] = compare(prior, report)
        report["snapshot_id"] = snapshot_id
        report["versions"] = versions
        report["inputs_sha256"] = inputs
        for row in report["cases_detail"]:
            key = row["id"]
            row["baseline_candidate"] = prediction_summary(baseline[key])
            row["current_candidate"] = prediction_summary(current[key])
    except (OSError, ValueError) as err:
        print(f"归档对照输入无效：{err}", file=sys.stderr)
        return 2

    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["comparison"]["recognition_improvement_met"] else 1


if __name__ == "__main__":
    sys.exit(main())
