"""Run pip-audit with only the documented upstream-blocked exceptions."""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
IGNORE_FILE = Path(__file__).with_name("pip_audit_ignore.txt")


def main() -> int:
    ids = [line.strip() for line in IGNORE_FILE.read_text(encoding="utf-8").splitlines()
           if line.strip() and not line.lstrip().startswith("#")]
    command = [sys.executable, "-m", "pip_audit", "--format", "columns"]
    for advisory in ids:
        command.extend(["--ignore-vuln", advisory])
    print("pip-audit exceptions: " + ", ".join(ids), flush=True)
    return subprocess.call(command, cwd=ROOT)


if __name__ == "__main__":
    raise SystemExit(main())
