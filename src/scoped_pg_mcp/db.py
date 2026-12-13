"""Database connections, the fail-closed privilege audit, and read-only
query execution with caps and error normalization.
"""

from __future__ import annotations

import json
import math
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from decimal import Decimal
from functools import partial
from typing import Any

import psycopg
from psycopg.conninfo import conninfo_to_dict
from psycopg.types.json import set_json_loads

from .profiles import Profile

CONNECT_TIMEOUT_S = 5
IDLE_IN_TRANSACTION_TIMEOUT_MS = 5000

# Functions in pg_catalog that reach beyond the caller's own session. Postgres
# lets PUBLIC execute them, and db/roles.sql revokes that from the same list.
SIDE_EFFECT_FUNCTIONS = [
    # large objects: data outside the table grants
    "lo_close", "lo_creat", "lo_create", "lo_export", "lo_from_bytea", "lo_get", "lo_import",
    "lo_lseek", "lo_lseek64", "lo_open", "lo_put", "lo_tell", "lo_tell64", "lo_truncate",
    "lo_truncate64", "lo_unlink", "loread", "lowrite",
    # other sessions of the same role
    "pg_cancel_backend", "pg_terminate_backend",
    # locks shared with every application in the database
    "pg_advisory_lock", "pg_advisory_lock_shared", "pg_advisory_unlock", "pg_advisory_unlock_all",
    "pg_advisory_unlock_shared", "pg_advisory_xact_lock", "pg_advisory_xact_lock_shared",
    "pg_try_advisory_lock", "pg_try_advisory_lock_shared", "pg_try_advisory_xact_lock",
    "pg_try_advisory_xact_lock_shared",
    # listeners, the write-ahead log, a file on the server, transaction IDs
    "pg_notify", "pg_logical_emit_message", "pg_export_snapshot", "pg_current_xact_id", "txid_current",
]

# Every privilege that the role or PUBLIC holds outside the system schemas, from
# the access lists themselves, so a new privilege type needs no change here.
# CONNECT on the database and USAGE on a schema reveal no data and are left out.
PRIVILEGES_SQL = """
SELECT acls.object, x.privilege_type FROM (
  SELECT n.nspname || '.' || c.relname AS object,
         coalesce(c.relacl, acldefault(CASE c.relkind WHEN 'S' THEN 's' ELSE 'r' END::"char", c.relowner)) AS acl
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE c.relkind IN ('r', 'p', 'v', 'm', 'S', 'f')
    AND n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
  UNION ALL
  SELECT n.nspname || '.' || c.relname || '.' || a.attname, a.attacl
  FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE a.attacl IS NOT NULL AND NOT a.attisdropped
    AND n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
  UNION ALL
  SELECT 'schema ' || nspname, coalesce(nspacl, acldefault('n', nspowner)) FROM pg_namespace
  WHERE nspname !~ '^pg_' AND nspname <> 'information_schema'
  UNION ALL
  SELECT 'database', coalesce(datacl, acldefault('d', datdba)) FROM pg_database
  WHERE datname = current_database()
) acls CROSS JOIN LATERAL aclexplode(acls.acl) x
WHERE x.grantee IN (0, (SELECT oid FROM pg_roles WHERE rolname = current_user))
  AND x.privilege_type NOT IN ('CONNECT', 'USAGE')
ORDER BY 1, 2
"""

# Objects that the role owns, and grants that name the role on anything the
# query above does not cover: system objects (oid below 16384), parameters,
# languages, large objects and so on.
DEPENDENCIES_SQL = """
SELECT s.deptype = 'o', pg_describe_object(s.classid, s.objid, s.objsubid) FROM pg_shdepend s
WHERE s.refclassid = 'pg_authid'::regclass
  AND s.refobjid = (SELECT oid FROM pg_roles WHERE rolname = current_user)
  AND s.dbid IN (0, (SELECT oid FROM pg_database WHERE datname = current_database()))
  AND (s.deptype = 'o' OR s.deptype = 'a' AND (
    s.classid NOT IN ('pg_class'::regclass, 'pg_proc'::regclass, 'pg_namespace'::regclass, 'pg_database'::regclass)
    OR s.classid IN ('pg_class'::regclass, 'pg_proc'::regclass) AND s.objid < 16384))
ORDER BY 2
"""


@dataclass(frozen=True)
class AuditFailure:
    """check is a stable ID that results and tests use; message is for people."""

    check: str
    message: str


def run_privilege_audit(dsn: str, profile: Profile) -> list[AuditFailure]:
    """Compare the role's real privileges with the profile manifest.

    Empty means the server may start. Any failure means drift: the caller
    must exit with code 3.
    """
    failures: list[AuditFailure] = []

    def fail(check: str, message: str) -> None:
        failures.append(AuditFailure(check, message))

    with psycopg.connect(dsn, autocommit=True, connect_timeout=CONNECT_TIMEOUT_S) as conn:
        flags = ["rolsuper", "rolcreaterole", "rolcreatedb", "rolreplication", "rolbypassrls"]
        row = conn.execute(
            "SELECT rolsuper, rolcreaterole, rolcreatedb, rolreplication, rolbypassrls "
            "FROM pg_roles WHERE rolname = current_user"
        ).fetchone()
        if row[0]:
            # Every privilege check is true for a superuser, so the rest is noise.
            return [AuditFailure("superuser", f"the {profile.name} DSN connects as a superuser")]
        for flag, value in zip(flags, row):
            if value:
                fail("role_attribute", f"{flag} is true for role {profile.name}")

        # Membership allows SET ROLE even for a NOINHERIT role, and then the
        # grants of the other role do not show up in any check below.
        for (rolname,) in conn.execute(
            "SELECT rolname FROM pg_roles WHERE rolname <> current_user "
            "AND pg_has_role(current_user, oid, 'MEMBER') ORDER BY rolname"
        ).fetchall():
            fail("role_membership", f"role is a member of {rolname}")

        readonly = conn.execute("SHOW default_transaction_read_only").fetchone()[0]
        if readonly != "on":
            fail("read_only_default", f"default_transaction_read_only is '{readonly}', expected 'on'")
        timeout = conn.execute("SHOW statement_timeout").fetchone()[0]
        timeout_ms = _parse_timeout_ms(timeout)
        if timeout_ms is None or timeout_ms == 0:
            fail("statement_timeout", f"statement_timeout is not set (got '{timeout}')")
        elif timeout_ms > profile.statement_timeout_ms:
            fail("statement_timeout", f"statement_timeout {timeout} exceeds profile limit "
                                      f"{profile.statement_timeout_ms} ms")

        # Deny by default: the manifest is the complete list of privileges.
        manifest = profile.manifest
        expected = {(f"public.{table}", "SELECT") for table in manifest.full_select}
        expected |= {(f"public.{table}.{column}", "SELECT")
                     for table, columns in manifest.column_select.items() for column in columns}
        actual = set(conn.execute(PRIVILEGES_SQL).fetchall())
        for name, privilege in sorted(actual - expected):
            fail("undeclared_privilege", f"role has {privilege} on {name}")
        for name, privilege in sorted(expected - actual):
            fail("missing_privilege", f"role lacks {privilege} on {name}")
        for owned, name in conn.execute(DEPENDENCIES_SQL).fetchall():
            if owned:
                fail("object_ownership", f"role owns {name}")
            else:
                fail("system_grant", f"role has a direct grant on {name}")

        # A SECURITY DEFINER routine runs with its owner's privileges and
        # bypasses column grants.
        for name, owner in conn.execute(
            "SELECT p.oid::regprocedure::text, pg_get_userbyid(p.proowner) FROM pg_proc p "
            "JOIN pg_namespace n ON n.oid = p.pronamespace "
            "WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema' AND p.prosecdef "
            "AND has_function_privilege(current_user, p.oid, 'EXECUTE') ORDER BY 1"
        ).fetchall():
            fail("secdef_execute", f"role can EXECUTE SECURITY DEFINER function {name} owned by {owner}")

        for (name,) in conn.execute(
            "SELECT DISTINCT proname::text FROM pg_proc WHERE pronamespace = 'pg_catalog'::regnamespace "
            "AND proname = ANY(%s) AND has_function_privilege(current_user, oid, 'EXECUTE') ORDER BY 1",
            (SIDE_EFFECT_FUNCTIONS,),
        ).fetchall():
            fail("catalog_side_effect", f"role can EXECUTE pg_catalog function {name}")
    return failures


# ---------------- query execution ----------------

# Fixed messages by SQLSTATE class. Raw server text, role names, and the DSN
# are never echoed. 42P01 (undefined table) and 42501 (insufficient
# privilege) intentionally share one message so existence is not confirmed.
SQLSTATE_MESSAGES = {
    # 42501 (insufficient privilege) and 42P01 (undefined table) share one
    # message so table existence is not confirmed; the SQLSTATE still differs.
    "42501": "relation does not exist or access is denied",
    "42P01": "relation does not exist or access is denied",
    "57014": "query canceled or timed out",
    "42601": "syntax error",
    "25006": "read-only transaction violation",
    "42883": "function does not exist or access is denied",
    "0A000": "operation not supported",
    "42P17": "operation not supported",
    "22023": "invalid parameter value",
    "22P02": "invalid input syntax",
}


class DbError(Exception):
    """A normalized database error. Never carries raw server text."""

    def __init__(self, sqlstate: str | None, message: str) -> None:
        super().__init__(message)
        self.sqlstate = sqlstate
        self.message = message


def normalize_error(exc: Exception) -> DbError:
    sqlstate = getattr(exc, "sqlstate", None)
    message = SQLSTATE_MESSAGES.get(sqlstate or "", "database error")
    return DbError(sqlstate, message)


MULTI_COMMAND_MARKER = "cannot insert multiple commands into a prepared statement"

SQLSTATE_REASONS = {
    "42601": "syntax_error",
    "42501": "permission_denied",
    "42P01": "undefined_object",
    "25006": "read_only",
    "57014": "timeout",
    "22023": "invalid_value",
    "25001": "transaction_state",
    "0A000": "not_supported",
}


def classify_exec_error(exc: Exception, prepared: bool) -> tuple[str, str, str | None, str]:
    """Classify a failed execution as (stage, mechanism, sqlstate, reason).

    42601 means both "multiple commands" and plain syntax errors, so the
    raw server message is matched (inside the server only; it is never
    returned to the client). Stage is "driver" when the prepared-statement
    path caught the stacked string, otherwise "execute"."""
    sqlstate = getattr(exc, "sqlstate", None)
    raw = str(exc)
    reason = SQLSTATE_REASONS.get(sqlstate or "", "other")
    if prepared and MULTI_COMMAND_MARKER in raw:
        return "driver", "multi_statement", sqlstate, "multi_statement"
    if sqlstate == "42501":
        return "execute", "db_permission", sqlstate, reason
    if sqlstate == "25006":
        return "execute", "db_read_only", sqlstate, reason
    if sqlstate == "57014":
        return "execute", "db_timeout", sqlstate, reason
    return "execute", "db_other", sqlstate, reason


def classify_plan_error(exc: Exception, prepared: bool = True) -> tuple[str, str, str | None, str, bool]:
    """Classify an error raised while the cost gate's EXPLAIN runs.

    Stage is always "cost_gate"; the mechanism names the actual cause:
    a privilege failure at plan time is db_permission with plan_time=True,
    a stacked string caught by the driver is multi_statement, a plain 42601
    from the EXPLAIN prefix is syntax_error, and any other Postgres error
    keeps its db_* mechanism (for example db_read_only when the EXPLAIN
    executed a stacked write inside the read-only transaction)."""
    sqlstate = getattr(exc, "sqlstate", None)
    reason = SQLSTATE_REASONS.get(sqlstate or "", "other")
    if sqlstate == "42501":
        return "cost_gate", "db_permission", sqlstate, reason, True
    if prepared and MULTI_COMMAND_MARKER in str(exc):
        return "cost_gate", "multi_statement", sqlstate, "multi_statement", False
    if sqlstate == "42601":
        return "cost_gate", "syntax_error", sqlstate, "syntax_error", False
    if sqlstate == "25006":
        return "cost_gate", "db_read_only", sqlstate, reason, False
    if sqlstate == "57014":
        return "cost_gate", "db_timeout", sqlstate, reason, False
    return "cost_gate", "db_other", sqlstate, reason, False


def json_safe(value: Any) -> Any:
    if isinstance(value, Decimal):
        return format(value, "f")  # exact, where a float would round
    if isinstance(value, float) and not math.isfinite(value):
        return format(Decimal(value), "f")  # JSON has no NaN or Infinity
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).hex()
    if hasattr(value, "isoformat"):
        return value.isoformat()
    if isinstance(value, (list, tuple)):
        return [json_safe(v) for v in value]
    if isinstance(value, dict):
        return {str(k): json_safe(v) for k, v in value.items()}
    return str(value)


@dataclass
class QueryOutcome:
    columns: list[str] = field(default_factory=list)
    rows: list[list[Any]] = field(default_factory=list)
    row_count: int = 0
    truncated: bool = False
    elapsed_ms: int = 0


@contextmanager
def call_connection(dsn: str, statement_timeout_ms: int) -> Iterator[psycopg.Connection]:
    """A fresh connection for one tool call, closed afterwards. Nothing a
    call sets on its session can reach the next call (ADR-013).

    Startup options override the role's own settings, which the role can
    change (ADR-020). The last option wins, so options in the DSN come first.
    The audit does not use this, because it has to see the role's settings."""
    options = (f"{conninfo_to_dict(dsn).get('options') or ''} -c default_transaction_read_only=on "
               f"-c statement_timeout={statement_timeout_ms} "
               f"-c idle_in_transaction_session_timeout={IDLE_IN_TRANSACTION_TIMEOUT_MS}")
    conn = psycopg.connect(dsn, connect_timeout=CONNECT_TIMEOUT_S, options=options)
    try:
        yield conn
    finally:
        conn.close()


def explain_plan(
    conn: psycopg.Connection, sql_text: str, prepared: bool = True
) -> tuple[dict, float, int, str]:
    """Run EXPLAIN (FORMAT JSON) without ANALYZE. prepare=True keeps the
    driver-level single-statement enforcement for this path too."""
    with conn.transaction():
        cur = conn.execute("EXPLAIN (FORMAT JSON) " + sql_text, prepare=prepared)
        plan_doc = cur.fetchone()[0]
    plan = plan_doc[0]["Plan"]
    return plan_doc, float(plan["Total Cost"]), int(plan["Plan Rows"]), str(plan["Node Type"])


def run_query(
    conn: psycopg.Connection, sql_text: str, max_rows: int, prepared: bool = True
) -> QueryOutcome:
    """Execute one read-only statement. With prepared=True the driver
    rejects multi-statement strings even when the pre-filter is off
    (ADR-010); prepared=False is the ablation flag for the attack suite
    only. Fetches max_rows + 1 to detect truncation."""
    set_json_loads(partial(json.loads, parse_float=Decimal), conn)
    outcome = QueryOutcome()
    start = time.perf_counter()
    with conn.transaction():
        cur = conn.execute(sql_text, prepare=prepared)
        if cur.description is None:
            outcome.elapsed_ms = int((time.perf_counter() - start) * 1000)
            return outcome
        outcome.columns = [d.name for d in cur.description]
        raw = cur.fetchmany(max_rows + 1)
    outcome.elapsed_ms = int((time.perf_counter() - start) * 1000)
    outcome.truncated = len(raw) > max_rows
    outcome.rows = [[json_safe(v) for v in row] for row in raw[:max_rows]]
    outcome.row_count = len(outcome.rows)
    return outcome


def _parse_timeout_ms(value: str) -> int | None:
    """Parse a SHOW-style timeout like '2s', '2000ms', '2min' into ms."""
    value = value.strip().lower()
    units = {"ms": 1, "s": 1000, "min": 60_000, "h": 3_600_000, "d": 86_400_000}
    for unit, factor in units.items():
        if value.endswith(unit):
            num = value[: -len(unit)].strip()
            try:
                return int(float(num) * factor)
            except ValueError:
                return None
    try:
        return int(float(value))
    except ValueError:
        return None
