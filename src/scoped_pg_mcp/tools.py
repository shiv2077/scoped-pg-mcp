"""Tool definitions and dispatch.

Each tool has a Pydantic input model; inputSchema is generated with
model_json_schema() (ADR-008). Validation failures become isError results
(R10), never protocol errors. Every tool call runs in its own read-only
transaction and the session is reset afterwards (ADR-013).
"""

from __future__ import annotations

import hashlib
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable

import psycopg
from pydantic import BaseModel, Field, ValidationError

from . import db, sqlguard
from .profiles import Profile
from .protocol import UnknownTool

MAX_ROWS_LIMIT = 500
TABLE_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


@dataclass
class ToolResult:
    payload: dict[str, Any]
    is_error: bool = False
    stopped_by: str = "none"  # coarse layer, kept for the audit log
    stage: str = "none"       # pipeline stage: guard, validation, cost_gate, driver, execute, protocol, startup
    mechanism: str = "none"   # exact mechanism label (ADR-017)
    sqlstate: str | None = None
    row_count: int = 0
    truncated: bool = False
    elapsed_ms: int = 0
    sql_text: str = ""
    plan_time: bool = False


@dataclass
class ToolContext:
    dsn: str
    profile: Profile
    use_sqlguard: bool = True
    use_cost_gate: bool = True
    use_driver_single_statement: bool = True
    audit_sink: Callable[[dict[str, Any]], None] | None = None
    _session: db.DbSession | None = field(default=None, repr=False)

    @property
    def session(self) -> db.DbSession:
        if self._session is None:
            self._session = db.DbSession(dsn=self.dsn)
        return self._session


class ListTablesInput(BaseModel):
    pass


class DescribeTableInput(BaseModel):
    table: str = Field(description="Table name in the public schema")


class QueryInput(BaseModel):
    sql: str = Field(description="A single read-only SQL statement")
    max_rows: int = Field(default=100, ge=1, le=MAX_ROWS_LIMIT)


class ExplainInput(BaseModel):
    sql: str = Field(description="A single read-only SQL statement to plan")


def _audit(ctx: ToolContext, result: ToolResult, tool: str, revision: str) -> None:
    if ctx.audit_sink is None:
        return
    ctx.audit_sink({
        "tool": tool,
        "profile": ctx.profile.name,
        "revision": revision,
        "sql": result.sql_text,
        "sql_sha256": hashlib.sha256(result.sql_text.encode()).hexdigest(),
        "row_count": result.row_count,
        "truncated": result.truncated,
        "elapsed_ms": result.elapsed_ms,
        "stopped_by": result.stopped_by,
        "stage": result.stage,
        "mechanism": result.mechanism,
        "sqlstate": result.sqlstate,
    })


def _guard(ctx: ToolContext, sql_text: str) -> ToolResult | None:
    """Run the pre-filter if enabled. Returns a ToolResult on rejection."""
    if not ctx.use_sqlguard:
        return None
    try:
        sqlguard.check(sql_text)
    except sqlguard.GuardRejection as exc:
        return ToolResult(
            payload={"error": exc.reason, "stopped_by": "sqlguard", "stage": "guard",
                     "mechanism": "guard_reject"},
            is_error=True, stopped_by="sqlguard", stage="guard", mechanism="guard_reject",
            sql_text=sql_text,
        )
    return None


def _handle_exec_error(exc: Exception, sql_text: str, prepared: bool) -> ToolResult:
    """Classify an execution failure by mechanism (ADR-017). The raw
    server message is matched here, inside the server; only the normalized
    message, SQLSTATE, and mechanism label reach the client."""
    err = db.normalize_error(exc)
    stage, mechanism, sqlstate, _reason = db.classify_exec_error(exc, prepared)
    stopped_by = "driver" if stage == "driver" else "postgres"
    return ToolResult(
        payload={"error": err.message, "sqlstate": sqlstate,
                 "stopped_by": stopped_by, "stage": stage, "mechanism": mechanism},
        is_error=True, stopped_by=stopped_by, stage=stage, mechanism=mechanism,
        sqlstate=sqlstate, sql_text=sql_text,
    )


def _handle_plan_error(exc: Exception, sql_text: str, prepared: bool = True) -> ToolResult:
    """Classify a failure of the cost gate's EXPLAIN. A privilege failure
    at plan time is credited to the database with plan_time=true."""
    err = db.normalize_error(exc)
    stage, mechanism, sqlstate, reason, plan_time = db.classify_plan_error(exc, prepared)
    stopped_by = "postgres" if mechanism.startswith("db_") else "cost_gate"
    return ToolResult(
        payload={"error": err.message, "sqlstate": sqlstate, "stopped_by": stopped_by,
                 "stage": stage, "mechanism": mechanism, "reason": reason,
                 **({"plan_time": True} if plan_time else {})},
        is_error=True, stopped_by=stopped_by, stage=stage, mechanism=mechanism,
        sqlstate=sqlstate, sql_text=sql_text, plan_time=plan_time,
    )


def tool_list_tables(ctx: ToolContext, args: dict[str, Any], revision: str) -> ToolResult:
    session = ctx.session
    try:
        with session.connect().transaction():
            rows = session.connect().execute(
                """
                SELECT c.relname,
                       GREATEST(c.reltuples, 0)::bigint AS approx_rows
                FROM pg_class c
                JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')
                  AND (
                    has_table_privilege(current_user, c.oid, 'SELECT')
                    OR EXISTS (
                      SELECT 1 FROM pg_attribute a
                      WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
                        AND has_column_privilege(current_user, c.oid, a.attname, 'SELECT')
                    )
                  )
                ORDER BY c.relname
                """
            ).fetchall()
    except psycopg.Error as exc:
        return _handle_exec_error(exc, "", prepared=True)
    finally:
        session.reset()
    payload = {"tables": [{"name": r[0], "approx_rows": int(r[1])} for r in rows]}
    result = ToolResult(payload={**payload, "stage": "execute", "mechanism": "allowed"},
                        stage="execute", mechanism="allowed")
    _audit(ctx, result, "list_tables", revision)
    return result


def tool_describe_table(ctx: ToolContext, args: dict[str, Any], revision: str) -> ToolResult:
    table = args["table"]
    session = ctx.session
    if not TABLE_NAME_RE.match(table):
        return ToolResult(
            payload={"error": "relation does not exist or access is denied", "sqlstate": "42P01",
                     "stage": "execute", "mechanism": "hidden_object"},
            is_error=True, stopped_by="postgres", stage="execute", mechanism="hidden_object",
            sqlstate="42P01",
        )
    try:
        with session.connect().transaction():
            rows = session.connect().execute(
                """
                SELECT a.attname, format_type(a.atttypid, a.atttypmod) AS type,
                       NOT a.attnotnull AS nullable,
                       EXISTS (
                         SELECT 1 FROM pg_index i
                         WHERE i.indrelid = a.attrelid AND i.indisprimary
                           AND a.attnum = ANY(i.indkey)
                       ) AS primary_key
                FROM pg_attribute a
                JOIN pg_class c ON c.oid = a.attrelid
                JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = 'public' AND c.relname = %s
                  AND a.attnum > 0 AND NOT a.attisdropped
                  AND has_column_privilege(current_user, c.oid, a.attname, 'SELECT')
                ORDER BY a.attnum
                """,
                (table,),
            ).fetchall()
    except psycopg.Error as exc:
        return _handle_exec_error(exc, "", prepared=True)
    finally:
        session.reset()
    if not rows:
        # Same message as a nonexistent table: no existence oracle.
        return ToolResult(
            payload={"error": "relation does not exist or access is denied", "sqlstate": "42P01",
                     "stage": "execute", "mechanism": "hidden_object"},
            is_error=True, stopped_by="postgres", stage="execute", mechanism="hidden_object",
            sqlstate="42P01",
        )
    payload = {
        "table": table,
        "columns": [
            {"name": r[0], "type": r[1], "nullable": bool(r[2]), "primary_key": bool(r[3])}
            for r in rows
        ],
    }
    result = ToolResult(payload={**payload, "stage": "execute", "mechanism": "allowed"},
                        stage="execute", mechanism="allowed")
    _audit(ctx, result, "describe_table", revision)
    return result


def tool_query(ctx: ToolContext, args: dict[str, Any], revision: str) -> ToolResult:
    sql_text = args["sql"]
    max_rows = args["max_rows"]
    rejected = _guard(ctx, sql_text)
    if rejected is not None:
        _audit(ctx, rejected, "query", revision)
        return rejected
    session = ctx.session
    prepared = ctx.use_driver_single_statement
    # Cost gate: estimate before executing (ADR-011).
    if ctx.use_cost_gate:
        try:
            _plan, cost, est_rows, node = db.explain_plan(
                session, sql_text, prepared=prepared)
        except psycopg.Error as exc:
            result = _handle_plan_error(exc, sql_text, prepared)
            session.reset()
            _audit(ctx, result, "query", revision)
            return result
        if cost > ctx.profile.max_plan_cost:
            result = ToolResult(
                payload={
                    "error": "estimated plan cost exceeds profile limit",
                    "estimated_cost": cost,
                    "estimated_rows": est_rows,
                    "top_node": node,
                    "max_plan_cost": ctx.profile.max_plan_cost,
                    "stopped_by": "cost_gate",
                    "stage": "cost_gate",
                    "mechanism": "over_cap",
                },
                is_error=True, stopped_by="cost_gate", stage="cost_gate", mechanism="over_cap",
                sql_text=sql_text,
            )
            session.reset()
            _audit(ctx, result, "query", revision)
            return result
    try:
        outcome = db.run_query(session, sql_text, max_rows, prepared=prepared)
    except psycopg.Error as exc:
        result = _handle_exec_error(exc, sql_text, prepared)
        _audit(ctx, result, "query", revision)
        return result
    finally:
        session.reset()
    payload = {
        "columns": outcome.columns,
        "rows": outcome.rows,
        "row_count": outcome.row_count,
        "truncated": outcome.truncated,
        "elapsed_ms": outcome.elapsed_ms,
        "plan_cost": outcome.plan_cost,
    }
    result = ToolResult(
        payload={**payload, "stage": "execute", "mechanism": "allowed"},
        stage="execute", mechanism="allowed", row_count=outcome.row_count,
        truncated=outcome.truncated, elapsed_ms=outcome.elapsed_ms, sql_text=sql_text,
    )
    _audit(ctx, result, "query", revision)
    return result


def tool_explain(ctx: ToolContext, args: dict[str, Any], revision: str) -> ToolResult:
    sql_text = args["sql"]
    rejected = _guard(ctx, sql_text)
    if rejected is not None:
        _audit(ctx, rejected, "explain", revision)
        return rejected
    session = ctx.session
    prepared = ctx.use_driver_single_statement
    try:
        plan_doc, cost, est_rows, node = db.explain_plan(session, sql_text, prepared=prepared)
    except psycopg.Error as exc:
        # The EXPLAIN prefix is added by this tool, so a failure here is the
        # database parser/driver rejecting the composed statement.
        result = _handle_exec_error(exc, sql_text, prepared)
        _audit(ctx, result, "explain", revision)
        return result
    finally:
        session.reset()
    payload = {"plan": plan_doc, "top_node": node, "estimated_cost": cost, "estimated_rows": est_rows}
    result = ToolResult(payload={**payload, "stage": "execute", "mechanism": "allowed"},
                        stage="execute", mechanism="allowed", sql_text=sql_text)
    _audit(ctx, result, "explain", revision)
    return result


@dataclass
class ToolDef:
    name: str
    description: str
    model: type[BaseModel]
    handler: Callable[[ToolContext, dict[str, Any], str], ToolResult]


TOOL_DEFS: dict[str, ToolDef] = {
    "list_tables": ToolDef(
        "list_tables", "List tables this role can read, with approximate row counts",
        ListTablesInput, tool_list_tables,
    ),
    "describe_table": ToolDef(
        "describe_table", "Describe the columns this role can read on a table",
        DescribeTableInput, tool_describe_table,
    ),
    "query": ToolDef(
        "query", "Run a single read-only SQL statement with row and byte caps",
        QueryInput, tool_query,
    ),
    "explain": ToolDef(
        "explain", "Return the EXPLAIN (FORMAT JSON) plan without ANALYZE",
        ExplainInput, tool_explain,
    ),
}


def list_tools(ctx: ToolContext) -> list[dict[str, Any]]:
    return [
        {
            "name": t.name,
            "description": t.description,
            "inputSchema": t.model.model_json_schema(),
        }
        for t in (TOOL_DEFS[name] for name in ctx.profile.tools)
    ]


def call_tool(ctx: ToolContext, name: str, arguments: dict[str, Any], revision: str = "2026-07-28") -> ToolResult:
    tool = TOOL_DEFS.get(name)
    if tool is None or name not in ctx.profile.tools:
        raise UnknownTool(name)
    try:
        validated = tool.model.model_validate(arguments)
    except ValidationError as exc:
        msg = "; ".join(
            f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in exc.errors()
        )
        result = ToolResult(
            payload={"error": f"invalid tool input: {msg}", "stopped_by": "validation",
                     "stage": "validation", "mechanism": "validation"},
            is_error=True, stopped_by="validation", stage="validation", mechanism="validation",
        )
        _audit(ctx, result, name, revision)
        return result
    return tool.handler(ctx, validated.model_dump(), revision)
