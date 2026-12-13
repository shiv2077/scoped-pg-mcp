#!/usr/bin/env python3
"""Measure the server's peak memory for one huge value (ADR-007).

Writes results/memory.json. The numbers differ between machines, so this is
run by hand and is not part of `make all`.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

sys.path.insert(0, str(ROOT / "tests"))

from conftest import modern_req, server_cmd  # noqa: E402


def peak_mb(characters: int) -> dict:
    cmd, env = server_cmd()
    sql = f"SELECT repeat('x', {characters})"
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env=env)
    proc.stdin.write(modern_req(1, "tools/call", {"name": "query", "arguments": {"sql": sql}}) + "\n")
    proc.stdin.close()
    reply = json.loads(proc.stdout.readline())["result"]["structuredContent"]
    _pid, _status, usage = os.wait4(proc.pid, 0)
    return {"query": sql, "plan_cost": reply["plan_cost"], "rows_returned": reply["row_count"],
            "peak_memory_mb": round(usage.ru_maxrss / 1024)}


def main() -> None:
    text = json.dumps({"runs": [peak_mb(1), peak_mb(200_000_000)]}, indent=2, sort_keys=True) + "\n"
    (ROOT / "results" / "memory.json").write_text(text)
    print(text)


if __name__ == "__main__":
    main()
