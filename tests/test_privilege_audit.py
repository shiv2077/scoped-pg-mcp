"""Fail-closed startup privilege audit. Each drift is applied, the server is
started, and its exit code and failed check IDs are recorded in
results/privilege_audit.json."""

import json
import re

import psycopg

from conftest import (PROFILE_DSNS, ROOT, SUPERUSER_DSN, failed_checks, requires_db,
                      run_server_env)
from scoped_pg_mcp import db

pytestmark = requires_db

ANALYST_DSN = "SCOPED_PG_MCP_DSN_ANALYST"
REWARDS = "FUNCTION public.rewards_report(integer, numeric)"

# drift, expected check ID, SQL that applies it, SQL that undoes it
DRIFTS = [
    ("INSERT granted on a table", "undeclared_privilege",
     "GRANT INSERT ON film TO scoped_analyst", "REVOKE INSERT ON film FROM scoped_analyst"),
    ("INSERT granted on a view", "undeclared_privilege",
     "GRANT INSERT ON film_list TO scoped_analyst",
     "REVOKE INSERT ON film_list FROM scoped_analyst"),
    ("UPDATE granted on one column", "undeclared_privilege",
     "GRANT UPDATE (title) ON film TO scoped_analyst",
     "REVOKE UPDATE (title) ON film FROM scoped_analyst"),
    ("MAINTAIN granted on a table", "undeclared_privilege",
     "GRANT MAINTAIN ON film TO scoped_analyst", "REVOKE MAINTAIN ON film FROM scoped_analyst"),
    ("UPDATE granted on a sequence", "undeclared_privilege",
     "GRANT UPDATE ON SEQUENCE film_film_id_seq TO scoped_analyst",
     "REVOKE UPDATE ON SEQUENCE film_film_id_seq FROM scoped_analyst"),
    ("SELECT on an undeclared view", "undeclared_privilege",
     "GRANT SELECT ON film_list TO scoped_analyst", "REVOKE SELECT ON film_list FROM scoped_analyst"),
    ("SELECT on a view that reads a denied column", "undeclared_privilege",
     "GRANT SELECT ON customer_list TO scoped_analyst",
     "REVOKE SELECT ON customer_list FROM scoped_analyst"),
    ("SELECT on one column of a view", "undeclared_privilege",
     "CREATE VIEW drift AS SELECT email FROM customer; GRANT SELECT (email) ON drift TO scoped_analyst",
     "DROP VIEW drift"),
    ("SELECT on a view over a view", "undeclared_privilege",
     "CREATE VIEW drift AS SELECT email AS e FROM customer; CREATE VIEW drift_outer AS SELECT e FROM drift; "
     "GRANT SELECT ON drift_outer TO scoped_analyst",
     "DROP VIEW drift_outer, drift"),
    ("SELECT and INSERT on a table in another schema", "undeclared_privilege",
     "CREATE SCHEMA drift; CREATE TABLE drift.t (id int PRIMARY KEY); GRANT USAGE ON SCHEMA drift TO scoped_analyst; "
     "GRANT SELECT, INSERT ON drift.t TO scoped_analyst",
     "DROP SCHEMA drift CASCADE"),
    ("SELECT granted to PUBLIC", "undeclared_privilege",
     "GRANT SELECT ON staff TO PUBLIC", "REVOKE SELECT ON staff FROM PUBLIC"),
    ("CREATE on the schema", "undeclared_privilege",
     "GRANT CREATE ON SCHEMA public TO scoped_analyst", "REVOKE CREATE ON SCHEMA public FROM scoped_analyst"),
    ("CREATE on the database", "undeclared_privilege",
     "GRANT CREATE ON DATABASE pagila TO scoped_analyst", "REVOKE CREATE ON DATABASE pagila FROM scoped_analyst"),
    ("TEMP on the database", "undeclared_privilege",
     "GRANT TEMP ON DATABASE pagila TO PUBLIC", "REVOKE TEMP ON DATABASE pagila FROM PUBLIC"),
    ("SELECT missing on a declared table", "missing_privilege",
     "REVOKE SELECT ON film FROM scoped_analyst", "GRANT SELECT ON film TO scoped_analyst"),
    ("Ownership of a table, own privileges revoked", "object_ownership",
     "CREATE TABLE drift (id int PRIMARY KEY); ALTER TABLE drift OWNER TO scoped_analyst; "
     "REVOKE ALL ON drift FROM scoped_analyst", "DROP TABLE drift"),
    ("SELECT on the password catalog", "system_grant",
     "GRANT SELECT ON pg_catalog.pg_authid TO scoped_analyst",
     "REVOKE SELECT ON pg_catalog.pg_authid FROM scoped_analyst"),
    ("Membership in another role", "role_membership",
     "GRANT scoped_auditor TO scoped_analyst", "REVOKE scoped_auditor FROM scoped_analyst"),
    ("Read-only default switched off", "read_only_default",
     "ALTER ROLE scoped_analyst SET default_transaction_read_only = off",
     "ALTER ROLE scoped_analyst SET default_transaction_read_only = on"),
    ("EXECUTE on a SECURITY DEFINER function", "secdef_execute",
     f"GRANT EXECUTE ON {REWARDS} TO scoped_analyst",
     f"REVOKE EXECUTE ON {REWARDS} FROM scoped_analyst"),
    ("SECURITY DEFINER function in another schema", "secdef_execute",
     "CREATE SCHEMA drift; CREATE FUNCTION drift.f() RETURNS SETOF text LANGUAGE sql SECURITY DEFINER "
     "AS 'SELECT email FROM public.customer'; GRANT USAGE ON SCHEMA drift TO scoped_analyst; "
     "GRANT EXECUTE ON FUNCTION drift.f() TO scoped_analyst",
     "DROP SCHEMA drift CASCADE"),
] + [
    (f"EXECUTE on `{function.split('(')[0]}`", "catalog_side_effect",
     f"GRANT EXECUTE ON FUNCTION {function} TO PUBLIC", f"REVOKE EXECUTE ON FUNCTION {function} FROM PUBLIC")
    for function in ["lo_from_bytea(oid, bytea)", "pg_terminate_backend(int, bigint)", "pg_advisory_lock(bigint)",
                     "pg_notify(text, text)", "pg_logical_emit_message(boolean, text, text, boolean)",
                     "pg_export_snapshot()", "pg_current_xact_id()"]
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


def test_side_effect_list_matches_roles_sql():
    listed = re.search(r"side_effect_functions text\[\] := ARRAY\[(.*?)\];", (ROOT / "db" / "roles.sql").read_text(), re.S)
    assert re.findall(r"'(\w+)'", listed[1]) == db.SIDE_EFFECT_FUNCTIONS


def test_every_catalog_function_open_to_public_was_reviewed():
    """A Postgres upgrade that adds a function fails here until someone decides
    whether it belongs on the list."""
    reviewed = json.loads((ROOT / "results" / "catalog_functions.json").read_text())
    with psycopg.connect(SUPERUSER_DSN) as conn:
        def signatures(condition: str) -> list[str]:
            return [f for f, in conn.execute(
                "SELECT oid::regprocedure::text FROM pg_proc WHERE pronamespace = 'pg_catalog'::regnamespace "
                f"AND provolatile <> 'i' AND {condition} ORDER BY oid::regprocedure::text COLLATE \"C\"",
                {"listed": db.SIDE_EFFECT_FUNCTIONS})]
        assert signatures("has_function_privilege('public', oid, 'EXECUTE')") == reviewed["kept"]
        assert signatures("proname = ANY(%(listed)s) AND proname NOT IN ('lo_import', 'lo_export')") == reviewed["revoked"]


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
