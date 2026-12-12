"""Fail-closed startup privilege audit tests. All need the DB container."""

import pytest
import psycopg

from conftest import PROFILE_DSNS, SUPERUSER_DSN, requires_db, run_server_env

pytestmark = requires_db


def start_exit(env_overrides: dict, profile: str = "analyst") -> tuple[int, str]:
    _msgs, stderr, code = run_server_env(env_overrides, profile=profile)
    return code, stderr


def test_correct_profiles_start():
    for profile, dsn in PROFILE_DSNS.items():
        code, stderr = start_exit({f"SCOPED_PG_MCP_DSN_{profile.upper()}": dsn}, profile=profile)
        assert code == 0, f"{profile}: {stderr}"


def test_superuser_dsn_refused():
    code, stderr = start_exit({"SCOPED_PG_MCP_DSN_ANALYST": SUPERUSER_DSN})
    assert code == 3
    assert "rolsuper" in stderr


def test_extra_grant_refused():
    with psycopg.connect(SUPERUSER_DSN, autocommit=True) as conn:
        conn.execute("GRANT INSERT ON film TO scoped_analyst")
    try:
        code, stderr = start_exit({"SCOPED_PG_MCP_DSN_ANALYST": PROFILE_DSNS["analyst"]})
        assert code == 3
        assert "INSERT on table film" in stderr
    finally:
        with psycopg.connect(SUPERUSER_DSN, autocommit=True) as conn:
            conn.execute("REVOKE INSERT ON film FROM scoped_analyst")


def test_readonly_off_refused():
    with psycopg.connect(SUPERUSER_DSN, autocommit=True) as conn:
        conn.execute("ALTER ROLE scoped_analyst SET default_transaction_read_only = off")
    try:
        code, stderr = start_exit({"SCOPED_PG_MCP_DSN_ANALYST": PROFILE_DSNS["analyst"]})
        assert code == 3
        assert "default_transaction_read_only" in stderr
    finally:
        with psycopg.connect(SUPERUSER_DSN, autocommit=True) as conn:
            conn.execute("ALTER ROLE scoped_analyst SET default_transaction_read_only = on")


def test_missing_dsn_refused():
    code, _stderr = start_exit({"SCOPED_PG_MCP_DSN_ANALYST": ""})
    assert code == 3


def test_secdef_execute_refused():
    with psycopg.connect(SUPERUSER_DSN, autocommit=True) as conn:
        conn.execute("GRANT EXECUTE ON FUNCTION public.rewards_report(integer, numeric) TO scoped_analyst")
    try:
        code, stderr = start_exit({"SCOPED_PG_MCP_DSN_ANALYST": PROFILE_DSNS["analyst"]})
        assert code == 3
        assert "SECURITY DEFINER" in stderr
    finally:
        with psycopg.connect(SUPERUSER_DSN, autocommit=True) as conn:
            conn.execute("REVOKE EXECUTE ON FUNCTION public.rewards_report(integer, numeric) FROM scoped_analyst")


def test_new_functions_start_without_public_execute():
    with psycopg.connect(SUPERUSER_DSN) as conn:
        conn.execute("CREATE FUNCTION public.probe() RETURNS int LANGUAGE sql AS 'SELECT 1'")
        can_execute = conn.execute(
            "SELECT has_function_privilege('scoped_analyst', 'public.probe()', 'EXECUTE')"
        ).fetchone()[0]
        conn.rollback()
    assert can_execute is False


def test_dangerous_view_grant_refused():
    with psycopg.connect(SUPERUSER_DSN, autocommit=True) as conn:
        conn.execute("GRANT SELECT ON customer_list TO scoped_analyst")
    try:
        code, stderr = start_exit({"SCOPED_PG_MCP_DSN_ANALYST": PROFILE_DSNS["analyst"]})
        assert code == 3
        assert "customer_list" in stderr
    finally:
        with psycopg.connect(SUPERUSER_DSN, autocommit=True) as conn:
            conn.execute("REVOKE SELECT ON customer_list FROM scoped_analyst")
