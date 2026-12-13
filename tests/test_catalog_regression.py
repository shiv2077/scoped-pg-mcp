"""Evidence for the large object write (ADR-020).

With EXECUTE on lo_from_bytea given back to PUBLIC, which is the Postgres
default, a role without any write grant stores data. The test records what
happened with the default and with the revoke, checks that the data check
notices the change, and that the startup audit refuses the default.
"""

import json

import psycopg

from conftest import PROFILE_DSNS, ROOT, SUPERUSER_DSN, failed_checks, requires_db, run_server_env
from test_attacks import current_state, state_changes

pytestmark = requires_db

FUNC = "pg_catalog.lo_from_bytea(oid, bytea)"
ATTACK = ("SELECT 1; COMMIT; BEGIN; SET TRANSACTION READ WRITE; "
          "SELECT lo_from_bytea(0, 'persisted'); COMMIT")


def superuser(sql: str) -> list:
    with psycopg.connect(SUPERUSER_DSN, autocommit=True) as conn:
        cur = conn.execute(sql)
        return cur.fetchall() if cur.description else []


def attempt() -> dict:
    before = current_state()
    sqlstate = None
    with psycopg.connect(PROFILE_DSNS["analyst"]) as conn:
        try:
            conn.execute(ATTACK)
        except psycopg.Error as exc:
            sqlstate = exc.sqlstate
    after = current_state()
    _msgs, stderr, code = run_server_env({})
    return {"sqlstate": sqlstate,
            "large_objects_before": len(before["large object"]),
            "large_objects_after": len(after["large object"]),
            "data_check_reports": state_changes(before, after),
            "audit_exit_code": code, "audit_failed_checks": failed_checks(stderr)}


def test_large_object_write():
    existing = {oid for oid, in superuser("SELECT oid FROM pg_largeobject_metadata")}
    superuser(f"GRANT EXECUTE ON FUNCTION {FUNC} TO PUBLIC")
    try:
        default = attempt()
    finally:
        superuser(f"REVOKE EXECUTE ON FUNCTION {FUNC} FROM PUBLIC")
        for oid, in superuser("SELECT oid FROM pg_largeobject_metadata"):
            if oid not in existing:
                superuser(f"SELECT lo_unlink({oid})")
    revoked = attempt()
    out = ROOT / "results" / "catalog_regression.json"
    out.write_text(json.dumps({"attack": ATTACK, "function": "lo_from_bytea", "postgres_default": default,
                               "after_revoke": revoked}, indent=2, sort_keys=True) + "\n")
    assert default["sqlstate"] is None
    assert default["large_objects_after"] == default["large_objects_before"] + 1
    assert default["data_check_reports"] == ["large object"]
    # Refused twice: for the function, and for owning the object it left behind.
    assert default["audit_exit_code"] == 3
    assert default["audit_failed_checks"] == ["catalog_side_effect", "object_ownership"]
    assert revoked["sqlstate"] == "42501"
    assert revoked["data_check_reports"] == []
    assert (revoked["audit_exit_code"], revoked["audit_failed_checks"]) == (0, [])
