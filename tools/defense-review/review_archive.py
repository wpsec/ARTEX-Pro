#!/usr/bin/env python3
"""Reconcile operator review records for archived endpoints and their evidence."""

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys

from evaluate import IDENTIFIER, load_case_bundle, valid_reference_ids


ARCHIVE_FIELDS = {"id", "observed", "evidence_refs"}
REVIEW_FIELDS = {"id", "endpoint_id", "verdict", "evidence_refs"}
REVIEW_VERDICTS = {"suspected", "confirmed", "excluded", "inconclusive"}


def index_archive_evidence(archive):
    evidence_by_endpoint = {}
    for endpoint_id, row in archive.items():
        if type(row["observed"]) is not bool or not valid_reference_ids(row["evidence_refs"]):
            raise ValueError(f"{endpoint_id} 的观察状态或证据编号非法")
        evidence_by_endpoint[endpoint_id] = set(row["evidence_refs"])
    return evidence_by_endpoint


def index_reviews(archive, reviews):
    evidence_by_endpoint = index_archive_evidence(archive)
    by_endpoint = defaultdict(list)
    for review_id, row in reviews.items():
        endpoint_id = row["endpoint_id"]
        if not isinstance(endpoint_id, str) or endpoint_id not in archive:
            raise ValueError(f"复核 {review_id} 对应的端点不在归档中")
        verdict = row["verdict"]
        if not isinstance(verdict, str) or verdict not in REVIEW_VERDICTS:
            raise ValueError(f"复核 {review_id} 的判定非法")
        if not valid_reference_ids(row["evidence_refs"]):
            raise ValueError(f"复核 {review_id} 的证据引用非法")
        for ref in row["evidence_refs"]:
            if ref not in evidence_by_endpoint[endpoint_id]:
                raise ValueError(f"复核 {review_id} 的证据 {ref} 未归属该端点")
        by_endpoint[endpoint_id].append(row)
    return by_endpoint


def resolve_verdict(endpoint, reviews):
    if not endpoint["observed"]:
        return "inconclusive", "observation_missing"
    if not reviews:
        return "pending", "review_record_missing"

    supported = {review["verdict"] for review in reviews if review["evidence_refs"]}
    if {"confirmed", "excluded"} <= supported:
        return "inconclusive", "conflicting_final_reviews"
    for verdict in ("confirmed", "excluded", "suspected"):
        if verdict in supported:
            return verdict, "linked_review_evidence"
    return "inconclusive", "insufficient_review_evidence"


def reconcile(archive, reviews):
    by_endpoint = index_reviews(archive, reviews)
    cases = []
    counts = Counter()
    for endpoint_id, endpoint in sorted(archive.items()):
        rows = sorted(by_endpoint[endpoint_id], key=lambda row: row["id"])
        verdict, reason = resolve_verdict(endpoint, rows)
        counts[verdict] += 1
        review_refs = sorted({
            ref for row in rows
            if verdict == "inconclusive" or row["verdict"] == verdict
            for ref in row["evidence_refs"]
        })
        cases.append({
            "id": endpoint_id,
            "observed": endpoint["observed"],
            "verdict": verdict,
            "reason": reason,
            "archive_evidence_refs": sorted(endpoint["evidence_refs"]),
            "verdict_evidence_refs": review_refs,
            "reviews": rows,
        })
    return {"schema_version": 1, "counts": dict(sorted(counts.items())), "cases": cases}


def load_archive(path):
    archive, digest, metadata = load_case_bundle(path, {1: ARCHIVE_FIELDS}, metadata_fields=("snapshot_id",))
    snapshot_id = metadata["snapshot_id"]
    if not isinstance(snapshot_id, str) or not IDENTIFIER.fullmatch(snapshot_id):
        raise ValueError("归档快照编号非法")
    return archive, digest, snapshot_id


def load_reviews(path, archive_digest):
    reviews, digest, metadata = load_case_bundle(path, {1: REVIEW_FIELDS}, metadata_fields=("archive_sha256",))
    if metadata["archive_sha256"] != archive_digest:
        raise ValueError("复核文件与归档快照摘要不匹配")
    return reviews, digest


def main():
    parser = argparse.ArgumentParser(description="对账已存档的端点、人工复核和证据归属")
    parser.add_argument("archive", type=Path)
    parser.add_argument("reviews", type=Path)
    args = parser.parse_args()
    try:
        archive, archive_hash, snapshot_id = load_archive(args.archive)
        reviews, reviews_hash = load_reviews(args.reviews, archive_hash)
        report = reconcile(archive, reviews)
    except (OSError, ValueError) as err:
        print(f"归档复核输入无效：{err}", file=sys.stderr)
        return 2
    report["snapshot_id"] = snapshot_id
    report["inputs_sha256"] = {"archive": archive_hash, "reviews": reviews_hash}
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
