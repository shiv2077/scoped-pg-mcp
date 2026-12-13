#!/usr/bin/env python3
"""Apply every drift of tests/test_privilege_audit.py to the server of an
older commit and record whether it still started.

Writes results/audit_before.json. It needs the git history, so it is run by
hand and is not part of `make all`.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
COMMIT = "06ff1eb"  # the last commit before the audit denied by default

sys.path.insert(0, str(ROOT / "tests"))

from conftest import PROFILE_DSNS, failed_checks  # noqa: E402
from test_privilege_audit import ANALYST_DSN, DRIFTS, superuser  # noqa: E402


def main() -> None:
    cases = []
    with tempfile.TemporaryDirectory() as tmp:
        archive = subprocess.run(["git", "-C", str(ROOT), "archive", COMMIT, "src"], capture_output=True, check=True)
        subprocess.run(["tar", "-x", "-C", tmp], input=archive.stdout, check=True)
        env = {**os.environ, "PYTHONPATH": f"{tmp}/src", ANALYST_DSN: PROFILE_DSNS["analyst"]}
        for drift, _check, apply_sql, undo_sql in DRIFTS:
            superuser(apply_sql)
            try:
                proc = subprocess.run([sys.executable, "-m", "scoped_pg_mcp", "--profile", "analyst"],
                                      input="", capture_output=True, text=True, env=env, cwd=tmp)
            finally:
                superuser(undo_sql)
            cases.append({"drift": drift, "exit_code": proc.returncode, "failed_checks": failed_checks(proc.stderr)})
    out = ROOT / "results" / "audit_before.json"
    out.write_text(json.dumps({"cases": cases, "commit": COMMIT}, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
