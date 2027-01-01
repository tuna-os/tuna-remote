#!/usr/bin/env python3
"""Tests for cargo-sources.py."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("cargo-sources.py")
ROOT = SCRIPT.parent.parent
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"


def lock(version, source=REGISTRY):
    return (
        'version = 4\n\n[[package]]\nname = "app"\nversion = "0.1.0"\n\n'
        f'[[package]]\nname = "dep"\nversion = "{version}"\n'
        f'source = "{source}"\nchecksum = "{"a" * 64}"\n'
    )


class CargoSources(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.lock = Path(tmp.name, "Cargo.lock")
        self.out = Path(tmp.name, "cargo-sources.json")
        self.lock.write_text(lock("1.0.0"))

    def run_script(self, *args):
        return subprocess.run(
            [sys.executable, SCRIPT, *args, self.lock, self.out],
            capture_output=True,
            check=False,
            text=True,
        )

    def test_generates_the_registry_crates(self):
        self.assertEqual(self.run_script().returncode, 0)
        archive, checksum, config = json.loads(self.out.read_text())
        self.assertEqual(
            archive["url"], "https://static.crates.io/crates/dep/dep-1.0.0.crate"
        )
        self.assertEqual(archive["sha256"], "a" * 64)
        self.assertEqual(checksum["dest"], "cargo/vendor/dep-1.0.0")
        self.assertEqual(config["dest-filename"], "config.toml")
        self.assertEqual(self.run_script("--check").returncode, 0)

    def test_check_fails_on_a_stale_file_and_leaves_it(self):
        self.run_script()
        before = self.out.read_text()
        self.lock.write_text(lock("1.0.1"))
        result = self.run_script("--check")
        self.assertEqual(result.returncode, 1)
        self.assertIn("scripts/cargo-sources.py", result.stderr)
        self.assertEqual(self.out.read_text(), before)

    def test_refuses_a_source_it_cannot_vendor(self):
        self.lock.write_text(lock("1.0.0", "git+https://example.invalid/dep#abc"))
        result = self.run_script()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("dep", result.stderr)
        self.assertFalse(self.out.exists())

    def test_committed_file_matches_cargo_lock(self):
        self.lock = ROOT / "Cargo.lock"
        self.out = ROOT / "packaging/flatpak/cargo-sources.json"
        result = self.run_script("--check")
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
