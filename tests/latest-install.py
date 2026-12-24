#!/usr/bin/env python3
"""Check that the latest installer selects a version from the signed catalog."""

from pathlib import Path
import runpy
import subprocess

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts/install-latest.sh"
fixture = runpy.run_path(str(ROOT / "tests/ssh-install.py"))["fixture"]

subprocess.run(["sh", "-n", str(SCRIPT)], check=True)
for series in ("25.7", "26.1", "26.7"):
    for arch in ("amd64", "aarch64"):
        fixture(series=series, arch=arch, latest=True)
fixture(corrupt=True, latest=True)
print("Latest SSH installer verified signed catalog selection and signing-key rejection.")
