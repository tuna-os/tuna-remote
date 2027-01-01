#!/usr/bin/env python3
"""Write packaging/flatpak/cargo-sources.json from Cargo.lock.

The Flatpak build is offline and gets its crates only from that file. Run this
after every change to Cargo.lock; with --check it writes nothing and fails if
the file is out of date.

usage: cargo-sources.py [--check] [Cargo.lock [cargo-sources.json]]
"""

import argparse
import json
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
CONFIG = (
    '[source.crates-io]\nreplace-with = "vendored-sources"\n\n'
    '[source.vendored-sources]\ndirectory = "cargo/vendor"\n'
)


def sources(lock):
    entries = []
    for package in sorted(lock["package"], key=lambda p: (p["name"], p["version"])):
        # Workspace members have no source.
        if "source" not in package:
            continue
        name, version = package["name"], package["version"]
        if package["source"] != REGISTRY:
            sys.exit(
                f"{name} {version}: only crates.io is supported, not {package['source']}"
            )
        checksum = package["checksum"]
        dest = f"cargo/vendor/{name}-{version}"
        entries.append(
            {
                "type": "archive",
                "archive-type": "tar-gzip",
                "url": f"https://static.crates.io/crates/{name}/{name}-{version}.crate",
                "sha256": checksum,
                "dest": dest,
            }
        )
        entries.append(
            {
                "type": "inline",
                "contents": json.dumps({"package": checksum, "files": {}}),
                "dest": dest,
                "dest-filename": ".cargo-checksum.json",
            }
        )
    entries.append(
        {
            "type": "inline",
            "contents": CONFIG,
            "dest": ".cargo",
            "dest-filename": "config.toml",
        }
    )
    return json.dumps(entries, indent=2) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("lock", nargs="?", type=Path, default=ROOT / "Cargo.lock")
    parser.add_argument(
        "out",
        nargs="?",
        type=Path,
        default=ROOT / "packaging/flatpak/cargo-sources.json",
    )
    args = parser.parse_args()

    expected = sources(tomllib.loads(args.lock.read_text()))
    if not args.check:
        args.out.write_text(expected)
    elif not args.out.is_file() or args.out.read_text() != expected:
        sys.exit(
            f"{args.out.name} does not match {args.lock.name}. "
            "Run scripts/cargo-sources.py and commit the result."
        )


if __name__ == "__main__":
    main()
