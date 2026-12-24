#!/usr/bin/env python3
"""Check that the workspace builds with the oldest Rust it declares, Cargo.toml's `rust-version`.

Usage: msrv.py version|targets|check

`version` prints that version, and `targets` the targets it is checked for, comma-separated: ci.yaml's `msrv` job
installs both. `check` runs `cargo check` with that version for each target; the `msrv-check` prek hook runs it. Needs
Python 3.11 or newer.
"""

import os
import subprocess
import sys
import tomllib
from pathlib import Path

def manifest() -> dict:
    return tomllib.loads(Path("Cargo.toml").read_text(encoding="utf-8"))


def declared_version() -> str:
    return manifest()["workspace"]["package"]["rust-version"]


def declared_targets() -> list[str]:
    # docs.rs's list: a check, like a docs build, compiles `cfg(target_os)` code only for its own target, so both need
    # one target per OS.
    return manifest()["package"]["metadata"]["docs"]["rs"]["targets"]


def check(version: str, targets: list[str]) -> int:
    command = ["cargo", f"+{version}", "check", "--workspace", "--all-targets", "--all-features", "--locked"]
    for target in targets:
        command += ["--target", target]
    # The dependency tree's one C code is the SQLite that skuld's `rusqlite` bundles. Told to link a system one instead
    # (a check never links), its build script compiles nothing, so no target needs a C cross-compiler.
    env = {**os.environ, "LIBSQLITE3_SYS_USE_PKG_CONFIG": "1"}
    return subprocess.run(command, env=env).returncode


def main() -> int:
    match sys.argv[1:]:
        case ["version"]:
            print(declared_version())
            return 0
        case ["targets"]:
            print(",".join(declared_targets()))
            return 0
        case ["check"]:
            return check(declared_version(), declared_targets())
        case _:
            print("usage: msrv.py version|targets|check", file=sys.stderr)
            return 2


if __name__ == "__main__":
    sys.exit(main())
