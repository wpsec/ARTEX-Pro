from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest


def write_json(path, value):
    path.write_text(json.dumps(value), encoding="utf-8")


def run_command(script, *args, check=True):
    path = Path(__file__).with_name(script)
    return subprocess.run(
        [sys.executable, "-B", str(path), *map(str, args)], capture_output=True, text=True, check=check,
    )


class ExportArchiveOutcomesTest(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        directory = Path(temporary.name)
        self.archive = directory / "archive.json"
        self.candidate = directory / "candidate.json"
        self.reviews = directory / "reviews.json"
        self.outcomes = directory / "outcomes.json"
        self.labels = directory / "labels.json"
        events = directory / "controller-events.json"
        fixtures = (
            ("linked", "decoy_runtime", "active"),
            ("disjoint", "decoy_runtime", "active"),
            ("missed", "business_inventory", "verified_active"),
            ("flagged", "decoy_deployment", "registered"),
        )
        write_json(self.archive, {"schema_version": 1, "snapshot_id": "test-snapshot", "cases": [
            {"id": key, "observed": True, "evidence_refs": [f"event-{key}", f"review-{key}"]}
            for key, _, _ in fixtures
        ]})
        digest = sha256(self.archive.read_bytes()).hexdigest()
        write_json(events, {"schema_version": 1, "archive_sha256": digest, "cases": [
            {"id": f"event-{key}", "endpoint_id": key, "source_id": kind,
             "source_kind": kind, "state": state, "revision": 1}
            for key, kind, state in fixtures
        ]})
        output = run_command("recognize_archive.py", self.archive, events)
        self.candidate.write_text(output.stdout, encoding="utf-8")
        write_json(self.reviews, {"schema_version": 1, "archive_sha256": digest, "cases": [
            {"id": "r1", "endpoint_id": "linked", "verdict": "confirmed", "evidence_refs": ["event-linked"]},
            {"id": "r2", "endpoint_id": "disjoint", "verdict": "confirmed", "evidence_refs": ["review-disjoint"]},
            {"id": "r3", "endpoint_id": "missed", "verdict": "confirmed", "evidence_refs": ["review-missed"]},
            {"id": "r4", "endpoint_id": "flagged", "verdict": "excluded", "evidence_refs": ["review-flagged"]},
        ]})

    def export(self, *, check=True):
        return run_command("export_archive_outcomes.py", self.archive, self.candidate, self.reviews, check=check)

    def test_frozen_predictions_are_scored_only_with_shared_confirmation_evidence(self):
        output = self.export().stdout
        self.outcomes.write_text(output, encoding="utf-8")
        outcomes = json.loads(output)
        rows = {row["id"]: row for row in outcomes["cases"]}
        self.assertEqual(rows["linked"]["review_evidence_refs"], ["event-linked"])
        self.assertEqual((rows["disjoint"]["decision"], rows["disjoint"]["review"]), ("confirmed", "inconclusive"))
        self.assertEqual(rows["disjoint"]["review_evidence_refs"], [])
        self.assertEqual((rows["missed"]["decision"], rows["missed"]["review"]), ("normal", "confirmed"))
        self.assertEqual((rows["flagged"]["decision"], rows["flagged"]["review"]), ("suspected", "false_positive"))
        self.assertTrue(all((row["action"], row["action_evidence"]) == ("none", "none") for row in rows.values()))

        write_json(self.labels, {"schema_version": 1, "cases": [
            {"id": key, "group": "synthetic-group", "split": "development", "truth_source": "synthetic",
             "truth": "normal" if key == "flagged" else "honeypot"}
            for key in rows
        ]})
        command = run_command("evaluate.py", self.labels, self.outcomes, "--split", "development")
        report = json.loads(command.stdout)
        self.assertEqual(report["honeypot_evidence_linked_confirmation_recall"], {"count": 1, "total": 3, "rate": 0.333333})
        self.assertEqual(report["normal_false_positive_rate"], {"count": 1, "total": 1, "rate": 1.0})
        self.assertIn("unverified_truth", report["holdout_blockers"])

    def test_rejects_reports_from_another_snapshot_or_for_incomplete_cohort(self):
        original = self.candidate.read_text(encoding="utf-8")
        for change, message in (
            ({"snapshot_id": "different"}, "候选报告与归档快照摘要不匹配"),
            ({"inputs_sha256": {"archive": "0" * 64}}, "候选报告与归档快照摘要不匹配"),
            ({"cases": []}, "候选报告的端点清单与归档快照不一致"),
        ):
            with self.subTest(change=change):
                write_json(self.candidate, dict(json.loads(original), **change))
                result = self.export(check=False)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")
                self.assertIn(message, result.stderr)

    def test_rejects_foreign_evidence_invalid_observation_and_missing_citations(self):
        original = self.candidate.read_text(encoding="utf-8")
        for change, message in (
            ({"evidence_refs": ["event-flagged"]}, "候选引用未归属该端点"),
            ({"observed": 1}, "候选观察、判定或证据格式无效"),
            ({"evidence_refs": []}, "候选观察、判定或证据格式无效"),
        ):
            with self.subTest(change=change):
                report = json.loads(original)
                row = next(row for row in report["cases"] if row["id"] == "linked")
                row.update(change)
                write_json(self.candidate, report)
                result = self.export(check=False)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")
                self.assertIn(message, result.stderr)


if __name__ == "__main__":
    unittest.main()
