#!/usr/bin/env python3
"""Prepare evaluation outcomes from frozen candidate outputs and operator reviews."""

import argparse
import json
from pathlib import Path
import sys

from evaluate import IDENTIFIER, MISSING, load_case_bundle, valid_reference_ids
from review_archive import load_archive, load_reviews, reconcile


CANDIDATE_FIELDS = {"id", "observed", "verdict", "reason", "evidence_refs"}
DECISIONS = {"suspected": "suspected", "confirmed": "confirmed", "excluded": "normal", "inconclusive": "inconclusive"}
REVIEW_STATUS = {
    "pending": "not_reviewed", "suspected": "not_reviewed", "confirmed": "confirmed",
    "excluded": "false_positive", "inconclusive": "inconclusive",
}


def load_candidate(path, archive_digest, snapshot_id, *, events_digest=None):
    candidate, digest, metadata = load_case_bundle(
        path, {1: CANDIDATE_FIELDS}, metadata_fields=("snapshot_id", "inputs_sha256", "counts"),
    )
    hashes = metadata["inputs_sha256"]
    if metadata["snapshot_id"] != snapshot_id or not isinstance(hashes, dict) or hashes.get("archive") != archive_digest:
        raise ValueError("候选报告与归档快照摘要不匹配")
    if events_digest is not None and hashes.get("events") != events_digest:
        raise ValueError("候选报告与控制面记录摘要不匹配")
    return candidate, digest


def export_outcomes(candidate, reviewed_cases):
    if candidate.keys() != {row["id"] for row in reviewed_cases}:
        raise ValueError("候选报告的端点清单与归档快照不一致")

    outcomes = []
    for row in reviewed_cases:
        key = row["id"]
        prediction = candidate[key]
        verdict, reason, refs = prediction["verdict"], prediction["reason"], prediction["evidence_refs"]
        if (
            prediction["observed"] is not row["observed"]
            or not isinstance(verdict, str) or verdict not in DECISIONS
            or not isinstance(reason, str) or not IDENTIFIER.fullmatch(reason)
            or not valid_reference_ids(refs)
            or (verdict != "inconclusive" and (not row["observed"] or not refs))
        ):
            raise ValueError(f"端点 {key} 的候选观察、判定或证据格式无效")
        if not set(refs).issubset(row["archive_evidence_refs"]):
            raise ValueError(f"端点 {key} 的候选引用未归属该端点")

        decision, review = DECISIONS[verdict], REVIEW_STATUS[row["verdict"]]
        accepted_refs = []
        if decision == review == "confirmed":
            # Scoring credits the candidate's own citations after review.
            accepted_refs = sorted(set(refs).intersection(row["verdict_evidence_refs"]))
            if not accepted_refs:
                review = "inconclusive"
        outcomes.append(dict(
            MISSING, id=key, observed=row["observed"], decision=decision,
            review=review, review_evidence_refs=accepted_refs,
        ))
    return {"schema_version": 2, "cases": outcomes}


def main():
    parser = argparse.ArgumentParser(description="将冻结的离线判定和独立证据复核转换为评测输入")
    parser.add_argument("archive", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("reviews", type=Path)
    args = parser.parse_args()
    try:
        archive, digest, snapshot_id = load_archive(args.archive)
        candidate, _ = load_candidate(args.candidate, digest, snapshot_id)
        reviews, _ = load_reviews(args.reviews, digest)
        report = export_outcomes(candidate, reconcile(archive, reviews)["cases"])
    except (OSError, ValueError) as err:
        print(f"评测结果导出失败：{err}", file=sys.stderr)
        return 2
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
