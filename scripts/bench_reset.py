#!/usr/bin/env python3
"""Measure what one connection per tool call costs (ADR-013).

Writes results/session_reset.json. Timings differ between runs, so this is
run by hand and is not part of `make all`.
"""

from __future__ import annotations

import json
import statistics
import time
from collections.abc import Callable
from pathlib import Path

import psycopg

ROOT = Path(__file__).resolve().parent.parent
DSN = "postgresql://scoped_analyst:analyst_pw@127.0.0.1:55432/pagila"
CALLS = 500
QUERY = "SELECT title FROM film LIMIT 3"


def median_ms(call: Callable[[], None]) -> float:
    call()  # warm-up
    times = []
    for _ in range(CALLS):
        start = time.perf_counter()
        call()
        times.append((time.perf_counter() - start) * 1000)
    return round(statistics.median(times), 2)


def fresh() -> None:
    with psycopg.connect(DSN) as conn:
        conn.execute(QUERY).fetchall()


def main() -> None:
    with psycopg.connect(DSN, autocommit=True) as shared:
        def reused() -> None:
            shared.execute(QUERY).fetchall()

        def reused_with_discard() -> None:
            # prepare=False: DISCARD ALL drops server-side statements that
            # psycopg's cache would still try to reuse.
            shared.execute(QUERY, prepare=False).fetchall()
            shared.execute("DISCARD ALL", prepare=False)

        result = {
            "calls": CALLS,
            "query": QUERY,
            "median_ms": {
                "fresh_connection": median_ms(fresh),
                "shared_connection": median_ms(reused),
                "shared_connection_discard_all": median_ms(reused_with_discard),
            },
        }
    out = ROOT / "results" / "session_reset.json"
    out.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(out.read_text())


if __name__ == "__main__":
    main()
