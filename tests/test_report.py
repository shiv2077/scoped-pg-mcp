"""report.py must regenerate RESULTS.md from committed results alone, even
with results/timing/ absent, and be byte-identical across runs."""

import shutil
import subprocess
import sys
from pathlib import Path

from conftest import ROOT, VENV_PY, requires_db


def run_report() -> str:
    proc = subprocess.run(
        [str(VENV_PY), str(ROOT / "scripts" / "report.py")],
        capture_output=True, text=True, timeout=60, cwd=ROOT,
    )
    assert proc.returncode == 0, proc.stderr
    return (ROOT / "RESULTS.md").read_text()


def test_report_deterministic_without_timing_dir(tmp_path):
    timing = ROOT / "results" / "timing"
    hidden = None
    if timing.exists():
        hidden = tmp_path / "timing_backup"
        shutil.move(str(timing), str(hidden))
    try:
        first = run_report()
        second = run_report()
        assert first == second
        assert "results/timing" not in first
    finally:
        if hidden is not None:
            shutil.move(str(hidden), str(timing))
