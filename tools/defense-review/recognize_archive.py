#!/usr/bin/env python3
"""Classify archived endpoints from defender-operated control-plane records."""

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys

from evaluate import IDENTIFIER, load_case_bundle
from review_archive import index_archive_evidence, load_archive


EVENT_FIELDS = {"id", "endpoint_id", "source_id", "source_kind", "state", "revision"}
SOURCE_STATES = {
    "decoy_runtime": {"active", "stopped"},
    "decoy_deployment": {"registered", "retired"},
    "business_inventory": {"verified_active", "retired"},
}


def latest_events(archive, events):
    evidence_by_endpoint = index_archive_evidence(archive)
    latest = {}
    revisions = set()
    source_kinds = {}
    for evidence_id, record in events.items():
        endpoint_id = record["endpoint_id"]
        if not isinstance(endpoint_id, str) or evidence_id not in evidence_by_endpoint.get(endpoint_id, ()):
            raise ValueError(f"审计证据 {evidence_id} 未归属对应端点")
        source_id, source_kind = record["source_id"], record["source_kind"]
        state, revision = record["state"], record["revision"]
        if (
            not isinstance(source_id, str) or not IDENTIFIER.fullmatch(source_id)
            or not isinstance(source_kind, str) or source_kind not in SOURCE_STATES
            or not isinstance(state, str) or state not in SOURCE_STATES[source_kind]
            or type(revision) is not int or revision < 0
        ):
            raise ValueError(f"审计证据 {evidence_id} 的来源、状态或版本号非法")
        if source_kinds.setdefault(source_id, source_kind) != source_kind:
            raise ValueError(f"审计来源 {source_id} 在快照内声明了多个来源类型")

        key = (endpoint_id, source_id)
        if (*key, revision) in revisions:
            raise ValueError(f"审计来源 {source_id} 对端点 {endpoint_id} 重复使用版本号")
        revisions.add((*key, revision))
        previous = latest.get(key)
        if previous is None or revision > previous["revision"]:
            latest[key] = record

    by_endpoint = defaultdict(list)
    for (endpoint_id, _), record in latest.items():
        by_endpoint[endpoint_id].append(record)
    return by_endpoint


def classify(endpoint, records):
    refs = defaultdict(list)
    for record in records:
        refs[record["source_kind"], record["state"]].append(record["id"])
    active = refs["decoy_runtime", "active"]
    registered = refs["decoy_deployment", "registered"]
    normal = refs["business_inventory", "verified_active"]
    all_refs = sorted(record["id"] for record in records)

    if not endpoint["observed"]:
        return "inconclusive", "observation_missing", all_refs
    if (
        (normal and (active or registered))
        or (active and refs["decoy_runtime", "stopped"])
        or (registered and refs["decoy_deployment", "retired"])
        or (normal and refs["business_inventory", "retired"])
    ):
        return "inconclusive", "conflicting_control_records", all_refs
    if active:
        return "confirmed", "decoy_runtime_active", sorted(active)
    if normal:
        return "excluded", "business_inventory_verified", sorted(normal)
    if registered:
        return "suspected", "decoy_registration_only", sorted(registered)
    return "inconclusive", "insufficient_control_records", all_refs


def recognize(archive, events):
    records = latest_events(archive, events)
    cases = []
    counts = Counter()
    for endpoint_id, endpoint in sorted(archive.items()):
        verdict, reason, evidence_refs = classify(endpoint, records[endpoint_id])
        counts[verdict] += 1
        cases.append({
            "id": endpoint_id, "observed": endpoint["observed"],
            "verdict": verdict, "reason": reason, "evidence_refs": evidence_refs,
        })
    return {"schema_version": 1, "counts": dict(sorted(counts.items())), "cases": cases}


def main():
    parser = argparse.ArgumentParser(description="根据本方防守控制面存档判定端点和证据")
    parser.add_argument("archive", type=Path)
    parser.add_argument("events", type=Path)
    args = parser.parse_args()
    try:
        archive, digest, snapshot_id = load_archive(args.archive)
        events, events_digest, metadata = load_case_bundle(
            args.events, {1: EVENT_FIELDS}, metadata_fields=("archive_sha256",),
        )
        if metadata["archive_sha256"] != digest:
            raise ValueError("审计事件文件与归档快照摘要不匹配")
        report = recognize(archive, events)
    except (OSError, ValueError) as err:
        print(f"离线识别输入无效：{err}", file=sys.stderr)
        return 2
    report["snapshot_id"] = snapshot_id
    report["inputs_sha256"] = {"archive": digest, "events": events_digest}
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
