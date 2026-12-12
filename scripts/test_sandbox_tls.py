#!/usr/bin/env python3
import hashlib
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
GENERATOR = ROOT / "scripts" / "generate-sandbox-tls.sh"


def run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(GENERATOR), *args],
        check=True,
        capture_output=True,
        text=True,
    )


def fingerprint(path: Path) -> str:
    return subprocess.run(
        ["openssl", "x509", "-in", str(path), "-noout", "-fingerprint", "-sha256"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout


def file_hash(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class SandboxTLSGeneratorTest(unittest.TestCase):
    def test_initialize_reuse_and_repair(self) -> None:
        with tempfile.TemporaryDirectory(prefix="artex-sandbox-tls-") as temp_dir:
            host_dir = Path(temp_dir) / "sandbox state"
            shared_marker = host_dir / "shared" / "keep.txt"
            snapshot_marker = host_dir / "snapshots" / "keep.txt"
            shared_marker.parent.mkdir(parents=True)
            snapshot_marker.parent.mkdir(parents=True)
            shared_marker.write_text("shared", encoding="utf-8")
            snapshot_marker.write_text("snapshot", encoding="utf-8")

            missing = subprocess.run(
                [str(GENERATOR), "--check", str(host_dir)],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(0, missing.returncode)

            run("--ensure", str(host_dir))
            run("--check", str(host_dir))

            ca_before = fingerprint(host_dir / "certs" / "internal-ca.crt")
            token_before = file_hash(host_dir / "secrets" / "policy.token")
            run("--ensure", str(host_dir))
            self.assertEqual(ca_before, fingerprint(host_dir / "certs" / "internal-ca.crt"))
            self.assertEqual(token_before, file_hash(host_dir / "secrets" / "policy.token"))

            (host_dir / "certs" / "supervisor-server.crt").write_text("invalid", encoding="utf-8")
            run("--ensure", str(host_dir))
            run("--check", str(host_dir))

            self.assertNotEqual(ca_before, fingerprint(host_dir / "certs" / "internal-ca.crt"))
            self.assertNotEqual(token_before, file_hash(host_dir / "secrets" / "policy.token"))
            self.assertEqual("shared", shared_marker.read_text(encoding="utf-8"))
            self.assertEqual("snapshot", snapshot_marker.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
