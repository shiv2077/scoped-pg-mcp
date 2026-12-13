"""Entry point: python -m scoped_pg_mcp --profile analyst

Reads newline-delimited JSON-RPC from stdin, writes responses to stdout,
logs to stderr (R1). Exits on stdin EOF (R2). The profile is fixed at
startup; the DSN comes from SCOPED_PG_MCP_DSN_<PROFILE>. The fail-closed
privilege audit runs before any request is read; on drift the server prints
each failed check to stderr and exits with code 3.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone

from . import db, protocol, tools
from .profiles import PROFILES


class AuditLog:
    def __init__(self, path: str) -> None:
        # The log holds SQL text, so only its owner may read a new file.
        self._fh = open(os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600), "a", encoding="utf-8")

    def write(self, record: dict) -> None:
        """A failed write raises, and the client gets -32603 instead of the
        result: no data leaves without a log line."""
        record = dict(record)
        record["ts"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        self._fh.write(json.dumps(record, sort_keys=True) + "\n")
        self._fh.flush()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="scoped_pg_mcp")
    parser.add_argument("--profile", required=True, choices=sorted(PROFILES))
    parser.add_argument("--no-sqlguard", action="store_true")
    # Ablation flags for the attack suite only. Never use these in production.
    parser.add_argument("--no-cost-gate", action="store_true")
    parser.add_argument("--no-driver-single-statement", action="store_true")
    parser.add_argument("--audit-log", default=None)
    args = parser.parse_args(argv)

    profile = PROFILES[args.profile]
    dsn = os.environ.get(profile.dsn_env_var)
    if not dsn:
        print(f"error: {profile.dsn_env_var} is not set", file=sys.stderr)
        return 3
    try:
        failures = db.run_privilege_audit(dsn, profile)
    except Exception as exc:
        print(f"privilege audit could not run: {exc}", file=sys.stderr)
        return 3
    if failures:
        for failure in failures:
            print(f"privilege audit failed [{failure.check}]: {failure.message}", file=sys.stderr)
        return 3

    try:
        audit_log = AuditLog(args.audit_log) if args.audit_log else None
    except OSError as exc:
        print(f"error: cannot open the audit log: {exc.strerror}", file=sys.stderr)
        return 2
    ctx = tools.ToolContext(
        dsn=dsn, profile=profile, use_sqlguard=not args.no_sqlguard,
        use_cost_gate=not args.no_cost_gate,
        use_driver_single_statement=not args.no_driver_single_statement,
        audit_sink=audit_log.write if audit_log else None,
    )

    proto = protocol.Protocol(
        list_tools=lambda: tools.list_tools(ctx),
        call_tool=lambda name, arguments: _call(proto, ctx, name, arguments),
    )

    sys.stdin.reconfigure(encoding="utf-8", errors="replace")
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


def _call(proto: protocol.Protocol, ctx: tools.ToolContext, name: str, arguments: dict) -> tuple[dict, bool]:
    result = tools.call_tool(ctx, name, arguments, revision=proto.last_revision)
    return result.payload, result.is_error


if __name__ == "__main__":
    raise SystemExit(main())
