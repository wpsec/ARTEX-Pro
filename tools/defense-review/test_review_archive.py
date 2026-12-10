from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from review_archive import reconcile


def endpoint(key, *refs, observed=True):
    return dict(id=key, observed=observed, evidence_refs=list(refs))


def verdict(key, endpoint_id, state, *refs):
    return dict(id=key, endpoint_id=endpoint_id, verdict=state, evidence_refs=list(refs))


class ArchiveReviewTest(unittest.TestCase):
    def test_review_requires_observation_and_evidence_for_final_verdict(self):
        archive = {
            row["id"]: row for row in (
                endpoint("a", "ea"), endpoint("b", "eb"), endpoint("c", "ec"),
                endpoint("d", "ed"), endpoint("e", "ee", observed=False), endpoint("f", "ef"),
            )
        }
        reviews = {
            row["id"]: row for row in (
                verdict("ra", "a", "confirmed", "ea"), verdict("rb", "b", "excluded", "eb"),
                verdict("rc", "c", "suspected", "ec"), verdict("rd", "d", "confirmed"),
                verdict("re", "e", "confirmed", "ee"),
            )
        }

        report = reconcile(archive, reviews)
        self.assertEqual(report["counts"], {"confirmed": 1, "excluded": 1, "suspected": 1, "inconclusive": 2, "pending": 1})
        self.assertEqual(
            [(row["id"], row["verdict"], row["reason"], row["verdict_evidence_refs"]) for row in report["cases"]],
            [
                ("a", "confirmed", "linked_review_evidence", ["ea"]),
                ("b", "excluded", "linked_review_evidence", ["eb"]),
                ("c", "suspected", "linked_review_evidence", ["ec"]),
                ("d", "inconclusive", "insufficient_review_evidence", []),
                ("e", "inconclusive", "observation_missing", ["ee"]),
                ("f", "pending", "review_record_missing", []),
            ],
        )

    def test_conflicting_final_reviews_remain_visible(self):
        archive = {"a": endpoint("a", "ea", "eb")}
        reviews = {
            "r2": verdict("r2", "a", "excluded", "eb"),
            "r1": verdict("r1", "a", "confirmed", "ea"),
        }

        row = reconcile(archive, reviews)["cases"][0]
        self.assertEqual(row["verdict"], "inconclusive")
        self.assertEqual(row["reason"], "conflicting_final_reviews")
        self.assertEqual(row["verdict_evidence_refs"], ["ea", "eb"])
        self.assertEqual([review["id"] for review in row["reviews"]], ["r1", "r2"])

    def test_rejects_foreign_and_unknown_evidence_refs(self):
        archive = {"a": endpoint("a", "ea"), "b": endpoint("b", "eb")}
        for ref in ("eb", "missing"):
            with self.subTest(ref=ref), self.assertRaisesRegex(ValueError, "未归属该端点"):
                reconcile(archive, {"r1": verdict("r1", "a", "confirmed", ref)})

    def test_cli_writes_audit_and_rejects_truth_in_archive(self):
        script = Path(__file__).with_name("review_archive.py")
        with TemporaryDirectory() as directory:
            archive_path = Path(directory) / "archive.json"
            review_path = Path(directory) / "reviews.json"
            archive_row = endpoint("a", "ea")
            archive = {"schema_version": 1, "snapshot_id": "snapshot-a", "cases": [archive_row]}
            archive_path.write_text(json.dumps(archive), encoding="utf-8")
            review_path.write_text(json.dumps({
                "schema_version": 1, "archive_sha256": sha256(archive_path.read_bytes()).hexdigest(),
                "cases": [verdict("r1", "a", "confirmed", "ea")],
            }), encoding="utf-8")
            command = [sys.executable, "-B", str(script), str(archive_path), str(review_path)]
            valid = subprocess.run(command, capture_output=True, text=True, check=True)
            report = json.loads(valid.stdout)
            self.assertEqual(report["counts"], {"confirmed": 1})
            self.assertEqual(report["snapshot_id"], "snapshot-a")
            self.assertEqual(set(report["inputs_sha256"]), {"archive", "reviews"})

            archive_row["truth"] = "honeypot"
            archive_path.write_text(json.dumps(archive), encoding="utf-8")
            invalid = subprocess.run(command, capture_output=True, text=True, check=False)
            self.assertEqual(invalid.returncode, 2)
            self.assertEqual(invalid.stdout, "")
            self.assertIn("记录字段不符合约定", invalid.stderr)

    def test_cli_rejects_reviews_from_another_snapshot_with_same_endpoint_and_evidence_refs(self):
        script = Path(__file__).with_name("review_archive.py")
        with TemporaryDirectory() as directory:
            archive_path = Path(directory) / "archive.json"
            review_path = Path(directory) / "reviews.json"
            archive = {"schema_version": 1, "snapshot_id": "first-snapshot", "cases": [endpoint("a", "ea")]}
            first_bytes = json.dumps(archive).encode("utf-8")
            review_path.write_text(json.dumps({
                "schema_version": 1, "archive_sha256": sha256(first_bytes).hexdigest(),
                "cases": [verdict("r1", "a", "confirmed", "ea")],
            }), encoding="utf-8")

            archive["snapshot_id"] = "second-snapshot"
            archive_path.write_text(json.dumps(archive), encoding="utf-8")
            result = subprocess.run(
                [sys.executable, "-B", str(script), str(archive_path), str(review_path)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, "")
            self.assertIn("复核文件与归档快照摘要不匹配", result.stderr)


if __name__ == "__main__":
    unittest.main()
