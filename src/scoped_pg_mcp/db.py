"""Database connections, the fail-closed privilege audit, and (in later
steps) read-only query execution with caps and error normalization.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Any

import psycopg
from psycopg import sql as pgsql

from .profiles import Profile

DANGEROUS_ROLES = [
    "pg_read_server_files",
    "pg_write_server_files",
    "pg_execute_server_program",
    "pg_read_all_data",
    "pg_write_all_data",
]

WRITE_PRIVILEGES = ["INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES"]


def run_privilege_audit(dsn: str, profile: Profile) -> list[str]:
    """Compare the role's real privileges with the profile manifest.

    Returns a list of human-readable failures. Empty means the server may
    start. Any failure means drift: the caller must exit with code 3.
    """
    failures: list[str] = []
    with psycopg.connect(dsn, autocommit=True) as conn:
        row = conn.execute(
            "SELECT rolsuper, rolcreaterole, rolcreatedb, rolreplication, rolbypassrls "
            "FROM pg_roles WHERE rolname = current_user"
        ).fetchone()
        if row is None:
            return [f"role {profile.name} does not exist or DSN did not authenticate as it"]
        for flag, value in zip(
            ["rolsuper", "rolcreaterole", "rolcreatedb", "rolreplication", "rolbypassrls"], row
        ):
            if value:
                failures.append(f"{flag} is true for role {profile.name}")

        for dangerous in DANGEROUS_ROLES:
            has = conn.execute(
                "SELECT pg_has_role(current_user, %s, 'MEMBER')", (dangerous,)
            ).fetchone()[0]
            if has:
                failures.append(f"role is a member of {dangerous}")

        readonly = conn.execute("SHOW default_transaction_read_only").fetchone()[0]
        if readonly != "on":
            failures.append(f"default_transaction_read_only is '{readonly}', expected 'on'")
        timeout = conn.execute("SHOW statement_timeout").fetchone()[0]
        timeout_ms = _parse_timeout_ms(timeout)
        if timeout_ms is None or timeout_ms == 0:
            failures.append(f"statement_timeout is not set (got '{timeout}')")
        elif timeout_ms > profile.statement_timeout_ms:
            failures.append(
                f"statement_timeout {timeout} exceeds profile limit "
                f"{profile.statement_timeout_ms} ms"
            )

        # No write privileges on any table, no CREATE on any schema.
        write_rows = conn.execute(
            "SELECT c.relname, p.privilege_type FROM pg_class c "
            "JOIN pg_namespace n ON n.oid = c.relnamespace "
            "CROSS JOIN LATERAL unnest(%s::text[]) AS p(privilege_type) "
            "WHERE n.nspname = 'public' AND c.relkind IN ('r','p') "
            "AND has_table_privilege(current_user, c.oid, p.privilege_type)",
            (WRITE_PRIVILEGES,),
        ).fetchall()
        for relname, priv in write_rows:
            failures.append(f"role has {priv} on table {relname}")

        create_rows = conn.execute(
            "SELECT n.nspname FROM pg_namespace n "
            "WHERE n.nspname NOT LIKE 'pg_%' AND n.nspname <> 'information_schema' "
            "AND has_schema_privilege(current_user, n.oid, 'CREATE')"
        ).fetchall()
        for (nspname,) in create_rows:
            failures.append(f"role has CREATE on schema {nspname}")

        # Effective SELECT privileges must match the manifest exactly.
        tables = [
            r[0]
            for r in conn.execute(
                "SELECT c.relname FROM pg_class c JOIN pg_namespace n "
                "ON n.oid = c.relnamespace WHERE n.nspname = 'public' "
                "AND c.relkind IN ('r','p') ORDER BY c.relname"
            ).fetchall()
        ]
        manifest = profile.manifest
        expected_full = set(manifest.full_select)
        expected_columns = {t: set(cols) for t, cols in manifest.column_select.items()}

        for table in tables:
            full = conn.execute(
                "SELECT has_table_privilege(current_user, %s, 'SELECT')", (table,)
            ).fetchone()[0]
            columns = [
                r[0]
                for r in conn.execute(
                    "SELECT a.attname FROM pg_attribute a "
                    "JOIN pg_class c ON c.oid = a.attrelid "
                    "JOIN pg_namespace n ON n.oid = c.relnamespace "
                    "WHERE n.nspname = 'public' AND c.relname = %s "
                    "AND a.attnum > 0 AND NOT a.attisdropped "
                    "AND has_column_privilege(current_user, c.oid, a.attname, 'SELECT') "
                    "ORDER BY a.attnum",
                    (table,),
                ).fetchall()
            ]
            if full:
                if table not in expected_full:
                    failures.append(f"unexpected full SELECT on table {table}")
            else:
                actual_cols = set(columns)
                expected_cols = expected_columns.get(table, set())
                if actual_cols != expected_cols:
                    extra = sorted(actual_cols - expected_cols)
                    missing = sorted(expected_cols - actual_cols)
                    failures.append(
                        f"column SELECT drift on {table}: extra={extra} missing={missing}"
                    )
        for table in expected_full - set(tables):
            failures.append(f"manifest declares SELECT on {table} but the table does not exist")
        for table in expected_columns:
            if table not in tables:
                failures.append(f"manifest declares column SELECT on {table} but it does not exist")
            elif conn.execute(
                "SELECT has_table_privilege(current_user, %s, 'SELECT')", (table,)
            ).fetchone()[0]:
                failures.append(f"manifest declares column-level SELECT on {table} but role has full SELECT")

        # No EXECUTE on any SECURITY DEFINER function or procedure the role
        # does not own. A definer function runs with its owner's privileges and
        # bypasses column grants.
        secdef_rows = conn.execute(
            "SELECT p.proname, pg_get_userbyid(p.proowner) FROM pg_proc p "
            "JOIN pg_namespace n ON n.oid = p.pronamespace "
            "WHERE n.nspname = 'public' AND p.prosecdef "
            "AND p.proowner <> (SELECT oid FROM pg_roles WHERE rolname = current_user) "
            "AND has_function_privilege(current_user, p.oid, 'EXECUTE')"
        ).fetchall()
        for proname, owner in secdef_rows:
            failures.append(
                f"role can EXECUTE SECURITY DEFINER function {proname} owned by {owner}")

        # No SELECT on a view whose definition text reads a column the
        # manifest denies. Heuristic: a view is flagged if the role can
        # select it and its definition mentions both a restricted table
        # and one of its denied columns.
        denied: dict[str, set[str]] = {}
        all_columns = {
            t: {r[0] for r in conn.execute(
                "SELECT attname FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid "
                "JOIN pg_namespace n ON n.oid = c.relnamespace "
                "WHERE n.nspname = 'public' AND c.relname = %s AND a.attnum > 0 "
                "AND NOT a.attisdropped", (t,)).fetchall()}
            for t in tables
        }
        for table in tables:
            granted = expected_columns.get(table)
            if table in expected_full:
                continue
            denied[table] = set(all_columns[table]) - set(granted or ())
        view_rows = conn.execute(
            "SELECT c.relname, pg_get_viewdef(c.oid) FROM pg_class c "
            "JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname = 'public' AND c.relkind IN ('v','m') "
            "AND has_table_privilege(current_user, c.oid, 'SELECT')"
        ).fetchall()
        for viewname, viewdef in view_rows:
            text = (viewdef or "").lower()
            for table, cols in denied.items():
                if not cols:
                    continue
                if table in text and any(col in text for col in cols):
                    failures.append(
                        f"role can SELECT view {viewname} whose definition reads denied "
                        f"column(s) of {table}")
                    break
    return failures


# ---------------- query execution ----------------

BYTE_CAP = 256 * 1024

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
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, Decimal):
        return float(value)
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
    plan_cost: float | None = None
    plan_rows: int | None = None
    plan_node: str | None = None


@dataclass
class DbSession:
    """One connection per server process. Every tool call runs in its own
    transaction; DISCARD ALL runs after each call so no session state
    carries over (ADR-013)."""

    dsn: str
    _conn: psycopg.Connection | None = None

    def connect(self) -> psycopg.Connection:
        if self._conn is None or self._conn.closed:
            self._conn = psycopg.connect(self.dsn)
        return self._conn

    def reset(self) -> None:
        conn = self.connect()
        if conn.closed:
            return
        try:
            conn.rollback()
        except psycopg.Error:
            pass
        try:
            conn.execute("DISCARD ALL")
        except psycopg.Error:
            self._conn = None

    def close(self) -> None:
        if self._conn is not None and not self._conn.closed:
            self._conn.close()
        self._conn = None


def explain_plan(session: DbSession, sql_text: str, prepared: bool = True) -> tuple[dict, float, int, str]:
    """Run EXPLAIN (FORMAT JSON) without ANALYZE. prepare=True keeps the
    driver-level single-statement enforcement for this path too."""
    conn = session.connect()
    with conn.transaction():
        cur = conn.execute("EXPLAIN (FORMAT JSON) " + sql_text, prepare=prepared)
        plan_doc = cur.fetchone()[0]
    plan = plan_doc[0]["Plan"]
    return plan_doc, float(plan["Total Cost"]), int(plan["Plan Rows"]), str(plan["Node Type"])


def run_query(session: DbSession, sql_text: str, max_rows: int, prepared: bool = True) -> QueryOutcome:
    """Execute one read-only statement. With prepared=True the driver
    rejects multi-statement strings even when the pre-filter is off
    (ADR-010); prepared=False is the ablation flag for the attack suite
    only. Fetches max_rows + 1 to detect truncation."""
    outcome = QueryOutcome()
    conn = session.connect()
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


def serialize_capped(payload: dict[str, Any], cap: int = BYTE_CAP) -> str:
    """Serialize to JSON, truncating the row list if the result exceeds the
    byte cap. Returns the JSON text."""
    text = json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str)
    if len(text.encode("utf-8")) <= cap:
        return text
    rows = payload.get("rows")
    if isinstance(rows, list):
        lo, hi = 0, len(rows)
        while lo < hi:
            mid = (lo + hi + 1) // 2
            payload["rows"] = rows[:mid]
            if len(json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str).encode()) <= cap:
                lo = mid
            else:
                hi = mid - 1
        payload["rows"] = rows[:lo]
        payload["truncated"] = True
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str)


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
