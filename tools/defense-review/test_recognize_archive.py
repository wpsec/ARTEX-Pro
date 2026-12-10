from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from recognize_archive import recognize


def event(key, endpoint_id, source_id, source_kind, state, revision=1):
    return dict(id=key, endpoint_id=endpoint_id, source_id=source_id, source_kind=source_kind, state=state, revision=revision)


class RecognizeArchiveTest(unittest.TestCase):
    def test_same_candidate_handles_new_endpoint_ids_and_source_groups(self):
        for batch in ("first", "unseen"):
            with self.subTest(batch=batch):
                archive = {}
                events = {}
                fixtures = (
                    ("a", "decoy_runtime", "active", "confirmed"),
                    ("b", "business_inventory", "verified_active", "excluded"),
                    ("c", "decoy_deployment", "registered", "suspected"),
                    ("d", "decoy_runtime", "stopped", "inconclusive"),
                )
                for suffix, source_kind, state, _ in fixtures:
                    key = f"{batch}-{suffix}"
                    source_id = f"{batch}-source-{suffix}"
                    ref = f"{batch}-ref-{suffix}"
                    archive[key] = dict(id=key, observed=True, evidence_refs=[ref])
                    events[ref] = event(ref, key, source_id, source_kind, state)

                report = recognize(archive, events)
                self.assertEqual(report["counts"], {"confirmed": 1, "excluded": 1, "inconclusive": 1, "suspected": 1})
                for row, (suffix, _, _, verdict) in zip(report["cases"], fixtures):
                    self.assertEqual((row["id"], row["verdict"], row["evidence_refs"]), (
                        f"{batch}-{suffix}", verdict, [f"{batch}-ref-{suffix}"],
                    ))

    def test_stale_records_conflicts_and_missing_observations_do_not_confirm(self):
        archive = {
            "conflict": dict(id="conflict", observed=True, evidence_refs=["active", "business"]),
            "runtime-conflict": dict(id="runtime-conflict", observed=True, evidence_refs=["runtime-active", "runtime-stopped"]),
            "unobserved": dict(id="unobserved", observed=False, evidence_refs=["unseen-active"]),
            "retired": dict(id="retired", observed=True, evidence_refs=["stale-active", "stopped"]),
            "empty": dict(id="empty", observed=True, evidence_refs=[]),
        }
        events = {
            record["id"]: record for record in (
                event("active", "conflict", "runtime", "decoy_runtime", "active"),
                event("business", "conflict", "inventory", "business_inventory", "verified_active"),
                event("runtime-active", "runtime-conflict", "runtime", "decoy_runtime", "active"),
                event("runtime-stopped", "runtime-conflict", "other-runtime", "decoy_runtime", "stopped"),
                event("unseen-active", "unobserved", "runtime", "decoy_runtime", "active"),
                event("stopped", "retired", "runtime", "decoy_runtime", "stopped", revision=2),
                event("stale-active", "retired", "runtime", "decoy_runtime", "active"),
            )
        }

        report = recognize(archive, events)
        self.assertEqual(report["counts"], {"inconclusive": 5})
        by_id = {row["id"]: row for row in report["cases"]}
        self.assertEqual(by_id["conflict"]["reason"], "conflicting_control_records")
        self.assertEqual(by_id["conflict"]["evidence_refs"], ["active", "business"])
        self.assertEqual(by_id["runtime-conflict"]["reason"], "conflicting_control_records")
        self.assertEqual(by_id["runtime-conflict"]["evidence_refs"], ["runtime-active", "runtime-stopped"])
        self.assertEqual(by_id["unobserved"]["reason"], "observation_missing")
        self.assertEqual(by_id["retired"]["evidence_refs"], ["stopped"])
        self.assertEqual(by_id["empty"]["evidence_refs"], [])

    def test_rejects_foreign_evidence_and_duplicate_source_revisions(self):
        archive = {
            "a": dict(id="a", observed=True, evidence_refs=["ea", "ea2"]),
            "b": dict(id="b", observed=True, evidence_refs=["eb"]),
        }
        with self.assertRaisesRegex(ValueError, "未归属对应端点"):
            recognize(archive, {"eb": event("eb", "a", "runtime", "decoy_runtime", "active")})
        with self.assertRaisesRegex(ValueError, "重复使用版本号"):
            recognize(archive, {
                "ea": event("ea", "a", "runtime", "decoy_runtime", "active"),
                "ea2": event("ea2", "a", "runtime", "decoy_runtime", "stopped"),
            })

    def test_cli_needs_only_archive_and_control_records(self):
        script = Path(__file__).with_name("recognize_archive.py")
        with TemporaryDirectory() as directory:
            archive_path = Path(directory) / "archive.json"
            events_path = Path(directory) / "events.json"
            archive = {"schema_version": 1, "snapshot_id": "first", "cases": [
                dict(id="a", observed=True, evidence_refs=["ref-a"]),
            ]}
            archive_path.write_text(json.dumps(archive), encoding="utf-8")
            events_path.write_text(json.dumps({
                "schema_version": 1,
                "archive_sha256": sha256(archive_path.read_bytes()).hexdigest(),
                "cases": [event("ref-a", "a", "edge-controller", "decoy_runtime", "active")],
            }), encoding="utf-8")
            command = [sys.executable, "-B", str(script), str(archive_path), str(events_path)]
            completed = subprocess.run(command, capture_output=True, text=True, check=True)
            report = json.loads(completed.stdout)
            self.assertEqual(report["counts"], {"confirmed": 1})
            self.assertEqual(report["cases"][0]["evidence_refs"], ["ref-a"])
            self.assertEqual(report["snapshot_id"], "first")
            self.assertEqual(set(report["inputs_sha256"]), {"archive", "events"})

            archive["snapshot_id"] = "second"
            archive_path.write_text(json.dumps(archive), encoding="utf-8")
            mismatch = subprocess.run(command, capture_output=True, text=True, check=False)
            self.assertEqual(mismatch.returncode, 2)
            self.assertEqual(mismatch.stdout, "")
            self.assertIn("审计事件文件与归档快照摘要不匹配", mismatch.stderr)


if __name__ == "__main__":
    unittest.main()
