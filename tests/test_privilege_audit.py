"""Fail-closed startup privilege audit. Each drift is applied, the server is
started, and its exit code and failed check IDs are recorded in
results/privilege_audit.json."""

import json

import psycopg

from conftest import (PROFILE_DSNS, ROOT, SUPERUSER_DSN, failed_checks, requires_db,
                      run_server_env)

pytestmark = requires_db

ANALYST_DSN = "SCOPED_PG_MCP_DSN_ANALYST"
REWARDS = "FUNCTION public.rewards_report(integer, numeric)"

# drift, expected check ID, SQL that applies it, SQL that undoes it
DRIFTS = [
    ("INSERT granted on a table", "extra_write_grant",
     "GRANT INSERT ON film TO scoped_analyst", "REVOKE INSERT ON film FROM scoped_analyst"),
    ("INSERT granted on a view", "extra_write_grant",
     "GRANT INSERT ON film_list TO scoped_analyst",
     "REVOKE INSERT ON film_list FROM scoped_analyst"),
    ("UPDATE granted on one column", "column_write_grant",
     "GRANT UPDATE (title) ON film TO scoped_analyst",
     "REVOKE UPDATE (title) ON film FROM scoped_analyst"),
    ("Membership in another role", "role_membership",
     "GRANT scoped_auditor TO scoped_analyst", "REVOKE scoped_auditor FROM scoped_analyst"),
    ("Read-only default switched off", "read_only_default",
     "ALTER ROLE scoped_analyst SET default_transaction_read_only = off",
     "ALTER ROLE scoped_analyst SET default_transaction_read_only = on"),
    ("SELECT missing on a declared table", "select_drift",
     "REVOKE SELECT ON film FROM scoped_analyst", "GRANT SELECT ON film TO scoped_analyst"),
    ("EXECUTE on a SECURITY DEFINER function", "secdef_execute",
     f"GRANT EXECUTE ON {REWARDS} TO scoped_analyst",
     f"REVOKE EXECUTE ON {REWARDS} FROM scoped_analyst"),
    ("SELECT on a view that reads a denied column", "dangerous_view",
     "GRANT SELECT ON customer_list TO scoped_analyst",
     "REVOKE SELECT ON customer_list FROM scoped_analyst"),
]


def superuser(sql: str) -> None:
    with psycopg.connect(SUPERUSER_DSN, autocommit=True) as conn:
        conn.execute(sql)


def start(dsn: str) -> dict:
    _msgs, stderr, code = run_server_env({ANALYST_DSN: dsn})
    return {"exit_code": code, "failed_checks": failed_checks(stderr)}


def test_drift_refuses_to_start():
    results = [{"drift": "None", **start(PROFILE_DSNS["analyst"])},
               {"drift": "DSN of a superuser", **start(SUPERUSER_DSN)}]
    expected = [(0, []), (3, ["superuser"])]
    for drift, check, apply_sql, undo_sql in DRIFTS:
        superuser(apply_sql)
        try:
            results.append({"drift": drift, **start(PROFILE_DSNS["analyst"])})
        finally:
            superuser(undo_sql)
        expected.append((3, [check]))
    assert [(r["exit_code"], r["failed_checks"]) for r in results] == expected
    assert start(PROFILE_DSNS["analyst"])["exit_code"] == 0  # every drift was undone
    out = ROOT / "results" / "privilege_audit.json"
    out.write_text(json.dumps({"cases": results}, indent=2, sort_keys=True) + "\n")


def test_correct_profiles_start():
    for profile, dsn in PROFILE_DSNS.items():
        _msgs, stderr, code = run_server_env({f"SCOPED_PG_MCP_DSN_{profile.upper()}": dsn},
                                             profile=profile)
        assert code == 0, f"{profile}: {stderr}"


def test_missing_dsn_refused():
    assert start("")["exit_code"] == 3


def test_new_functions_start_without_public_execute():
    with psycopg.connect(SUPERUSER_DSN) as conn:
        conn.execute("CREATE FUNCTION public.probe() RETURNS int LANGUAGE sql AS 'SELECT 1'")
        can_execute = conn.execute(
            "SELECT has_function_privilege('scoped_analyst', 'public.probe()', 'EXECUTE')"
        ).fetchone()[0]
        conn.rollback()
    assert can_execute is False
