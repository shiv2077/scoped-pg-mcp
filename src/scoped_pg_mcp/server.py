"""Entry point: python -m scoped_pg_mcp --profile analyst

Reads newline-delimited JSON-RPC from stdin, writes responses to stdout,
logs to stderr (R1). Exits on stdin EOF (R2). With --profile fixed at
startup, the privilege audit runs before any request is read (added with
the profiles step); a failed audit exits with code 3.
"""

from __future__ import annotations

import argparse
import os
import sys

from . import db, jsonrpc, protocol, tools
from .profiles import PROFILES


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="scoped_pg_mcp")
    parser.add_argument("--profile", required=True, choices=["reader", "analyst", "auditor"])
    parser.add_argument("--no-sqlguard", action="store_true")
    parser.add_argument("--audit-log", default=None)
    args = parser.parse_args(argv)

    profile = PROFILES[args.profile]
    dsn = os.environ.get(profile.dsn_env_var)
    if not dsn:
        print(f"error: {profile.dsn_env_var} is not set", file=sys.stderr)
        return 3
    # Fail-closed privilege audit: refuse to serve any request on drift.
    try:
        failures = db.run_privilege_audit(dsn, profile)
    except Exception as exc:
        print(f"privilege audit could not run: {exc}", file=sys.stderr)
        return 3
    if failures:
        for failure in failures:
            print(f"privilege audit failed: {failure}", file=sys.stderr)
        return 3

    proto = protocol.Protocol(
        list_tools=lambda: tools.list_tools(args.profile),
        call_tool=lambda name, arguments: tools.call_tool(args.profile, name, arguments),
    )

    out = sys.stdout
    for line in sys.stdin:
        line = line.rstrip("\n")
        if not line.strip():
            continue
        response = proto.handle_line(line)
        if response is not None:
            out.write(response + "\n")
            out.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
