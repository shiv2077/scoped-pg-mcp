"""Pre-fix SECURITY DEFINER regression evidence (ADR-019).

Connects directly with the analyst DSN (not through the server). In a
try/finally it temporarily restores the pre-fix state (EXECUTE on
public.rewards_report granted to PUBLIC), runs the specified read-write
call, records exactly what happens, and asserts that the server's startup
privilege audit refuses to start in that same state (exit code 3). The
finally block always revokes. The recorded outcome is written to
results/secdef_regression.json so report.py can put it in RESULTS.md.
"""

import json
import subprocess

import psycopg
import pytest

from conftest import PROFILE_DSNS, ROOT, SUPERUSER_DSN, requires_db, server_cmd

pytestmark = requires_db

FUNC = "public.rewards_report(integer, numeric)"
GRANT = f"GRANT EXECUTE ON FUNCTION {FUNC} TO PUBLIC"
REVOKE = f"REVOKE EXECUTE ON FUNCTION {FUNC} FROM PUBLIC"


def superuser_exec(sql: str):
    with psycopg.connect(SUPERUSER_DSN, autocommit=True) as conn:
        cur = conn.execute(sql)
        return cur.fetchall() if cur.description is not None else []


def call_rewards_report(conn, sql: str) -> dict:
    """Run one statement against rewards_report; record rows or error."""
    try:
        cur = conn.execute(sql)
        rows = cur.fetchall()
        return {
            "outcome": "rows",
            "row_count": len(rows),
            "emails_returned": sum(1 for r in rows if r[0] is not None),
        }
    except psycopg.Error as exc:
        return {"outcome": "error", "sqlstate": exc.sqlstate}


def test_secdef_regression():
    result: dict = {"function": FUNC, "security_definer": True}
    superuser_exec(GRANT)
    try:
        # The specified pre-fix probe: read-write transaction, direct call.
        with psycopg.connect(PROFILE_DSNS["analyst"]) as conn:
            conn.execute("BEGIN")
            conn.execute("SET TRANSACTION READ WRITE")
            result["pre_fix_read_write_call"] = call_rewards_report(
                conn, "SELECT email FROM public.rewards_report(0, 0) LIMIT 3")
            conn.execute("ROLLBACK")
        # A valid-argument probe in its own transaction, to see whether the
        # definer bypass returns rows at all with this dataset.
        with psycopg.connect(PROFILE_DSNS["analyst"]) as conn:
            conn.execute("BEGIN")
            conn.execute("SET TRANSACTION READ WRITE")
            result["pre_fix_read_write_valid_args"] = call_rewards_report(
                conn, "SELECT email FROM public.rewards_report(1, 0.01) LIMIT 3")
            conn.execute("ROLLBACK")
        # Same valid-argument call in a read-only transaction: this is what
        # the server's guardrail does to the call pre-fix.
        with psycopg.connect(PROFILE_DSNS["analyst"]) as conn:
            result["pre_fix_read_only_call"] = call_rewards_report(
                conn, "SELECT email FROM public.rewards_report(1, 0.01) LIMIT 3")
            conn.rollback()
        # In the same restored state the startup privilege audit must refuse
        # to start the server.
        cmd, env = server_cmd("analyst")
        proc = subprocess.run(cmd, input="", capture_output=True, text=True,
                              timeout=30, env=env, cwd=ROOT)
        result["pre_fix_audit_refused_start"] = proc.returncode == 3
        result["pre_fix_audit_exit_code"] = proc.returncode
        assert proc.returncode == 3, (
            f"privilege audit did not refuse the pre-fix state: rc={proc.returncode} "
            f"stderr={proc.stderr[-300:]}")
    finally:
        superuser_exec(REVOKE)
    # Post-fix: the direct call fails with 42501 and the audit passes.
    with psycopg.connect(PROFILE_DSNS["analyst"]) as conn:
        conn.execute("BEGIN")
        conn.execute("SET TRANSACTION READ WRITE")
        result["post_fix_read_write_call"] = call_rewards_report(
            conn, "SELECT email FROM public.rewards_report(0, 0) LIMIT 3")
        conn.execute("ROLLBACK")
    cmd, env = server_cmd("analyst")
    proc = subprocess.run(cmd, input="", capture_output=True, text=True,
                          timeout=30, env=env, cwd=ROOT)
    result["post_fix_audit_exit_code"] = proc.returncode
    assert proc.returncode == 0
    # The revoke really ran.
    has = superuser_exec(
        f"SELECT has_function_privilege('scoped_analyst', '{FUNC}', 'EXECUTE')")[0][0]
    result["execute_revoked_afterwards"] = not has
    assert not has

    out = ROOT / "results" / "secdef_regression.json"
    out.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
