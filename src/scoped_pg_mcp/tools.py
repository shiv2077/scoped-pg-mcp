"""Tool definitions and dispatch.

Each tool has a Pydantic input model; inputSchema is generated with
model_json_schema() (ADR-008). Validation failures become isError results
(R10), never protocol errors. Every tool call runs in its own read-only
transaction on its own connection (ADR-013).
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, replace
from typing import Any, Callable

import psycopg
from pydantic import BaseModel, Field, ValidationError

from . import db, jsonrpc, sqlguard
from .profiles import Profile
from .protocol import MODERN_VERSION, UnknownTool, tool_result

MAX_ROWS_LIMIT = 500
BYTE_CAP = 256 * 1024  # one whole message on the wire
ENVELOPE_BYTES = 1024  # room in it for the JSON-RPC envelope and the request id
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
    plan_time: bool = False


@dataclass
class ToolContext:
    dsn: str
    profile: Profile
    use_sqlguard: bool = True
    use_cost_gate: bool = True
    use_driver_single_statement: bool = True
    audit_sink: Callable[[dict[str, Any]], None] | None = None


class ListTablesInput(BaseModel):
    pass


class DescribeTableInput(BaseModel):
    table: str = Field(description="Table name in the public schema")


class QueryInput(BaseModel):
    sql: str = Field(description="A single read-only SQL statement")
    max_rows: int = Field(default=100, ge=1, le=MAX_ROWS_LIMIT)


class ExplainInput(BaseModel):
    sql: str = Field(description="A single read-only SQL statement to plan")


def _audit(ctx: ToolContext, result: ToolResult, tool: str, arguments: dict[str, Any], revision: str) -> None:
    """Log what the client sent, so a refused call can be reviewed too."""
    if ctx.audit_sink is None:
        return
    sql, table = (v if isinstance(v, str) else None for v in (arguments.get("sql"), arguments.get("table")))
    ctx.audit_sink({
        "tool": tool,
        "profile": ctx.profile.name,
        "revision": revision,
        "sql": sql,
        "table": table,
        "sql_sha256": hashlib.sha256((sql or "").encode("utf-8", "surrogatepass")).hexdigest(),
        "row_count": result.row_count,
        "truncated": result.truncated,
        "elapsed_ms": result.elapsed_ms,
        "stopped_by": result.stopped_by,
        "stage": result.stage,
        "mechanism": result.mechanism,
        "sqlstate": result.sqlstate,
    })


def _fit(result: ToolResult, modern: bool) -> ToolResult:
    """Drop rows, tables or columns from the end until the message fits the
    cap. A result without such a list, for example a plan, becomes an error."""
    def fits(payload: dict[str, Any]) -> bool:
        return len(jsonrpc.dumps(tool_result(payload, result.is_error, modern))) <= BYTE_CAP - ENVELOPE_BYTES

    payload = result.payload
    key = next((k for k in ("rows", "tables", "columns") if k in payload), None)
    if key:
        items, low, high, size = payload[key], 0, 0, 0
        # The payload is sent twice, so items over half the cap cannot fit.
        # Counting them first avoids serializing a huge result as a whole.
        while high < len(items):
            size += len(json.dumps(items[high], separators=(",", ":")))
            if size > BYTE_CAP // 2:
                break
            high += 1

        def cut(count: int) -> dict[str, Any]:
            counted = {"row_count": count} if key == "rows" else {}
            return {**payload, key: items[:count], "truncated": True, **counted}

        if high == len(items) and fits(payload):
            return result
        while low < high:
            middle = (low + high + 1) // 2
            low, high = (middle, high) if fits(cut(middle)) else (low, middle - 1)
        payload = cut(low)
        if fits(payload):
            return replace(result, payload=payload, truncated=True, row_count=payload.get("row_count", 0))
    elif fits(payload):
        return result
    mechanism = result.mechanism if result.is_error else "over_size"
    return replace(
        result, is_error=True, stopped_by="byte_cap", mechanism=mechanism, row_count=0,
        payload={"error": f"result exceeds {BYTE_CAP // 1024} KiB", "stopped_by": "byte_cap",
                 "stage": result.stage, "mechanism": mechanism},
    )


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
        )
    return None


def _handle_exec_error(exc: Exception, prepared: bool) -> ToolResult:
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
        sqlstate=sqlstate,
    )


def _handle_plan_error(exc: Exception, prepared: bool = True) -> ToolResult:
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
        sqlstate=sqlstate, plan_time=plan_time,
    )


def tool_list_tables(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
    try:
        with db.call_connection(ctx.dsn, ctx.profile.statement_timeout_ms) as conn:
            rows = conn.execute(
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
        return _handle_exec_error(exc, prepared=True)
    payload = {"tables": [{"name": r[0], "approx_rows": int(r[1])} for r in rows]}
    result = ToolResult(payload={**payload, "stage": "execute", "mechanism": "allowed"},
                        stage="execute", mechanism="allowed")
    return result


def tool_describe_table(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
    table = args["table"]
    if not TABLE_NAME_RE.match(table):
        return ToolResult(
            payload={"error": "relation does not exist or access is denied", "sqlstate": "42P01",
                     "stage": "execute", "mechanism": "hidden_object"},
            is_error=True, stopped_by="postgres", stage="execute", mechanism="hidden_object",
            sqlstate="42P01",
        )
    try:
        with db.call_connection(ctx.dsn, ctx.profile.statement_timeout_ms) as conn:
            rows = conn.execute(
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
        return _handle_exec_error(exc, prepared=True)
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
    return result


def tool_query(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
    sql_text = args["sql"]
    max_rows = args["max_rows"]
    rejected = _guard(ctx, sql_text)
    if rejected is not None:
        return rejected
    prepared = ctx.use_driver_single_statement
    cost: float | None = None
    stage_error = _handle_exec_error
    try:
        with db.call_connection(ctx.dsn, ctx.profile.statement_timeout_ms) as conn:
            # Cost gate: estimate before executing (ADR-011).
            if ctx.use_cost_gate:
                stage_error = _handle_plan_error
                _plan, cost, est_rows, node = db.explain_plan(conn, sql_text, prepared=prepared)
                if cost > ctx.profile.max_plan_cost:
                    return _over_cap(ctx, cost, est_rows, node)
            stage_error = _handle_exec_error
            outcome = db.run_query(conn, sql_text, max_rows, prepared=prepared)
    except psycopg.Error as exc:
        result = stage_error(exc, prepared)
        return result
    payload = {
        "columns": outcome.columns,
        "rows": outcome.rows,
        "row_count": outcome.row_count,
        "truncated": outcome.truncated,
        "elapsed_ms": outcome.elapsed_ms,
        "plan_cost": cost,
        "stage": "execute",
        "mechanism": "allowed",
    }
    result = ToolResult(
        payload=payload,
        stage="execute", mechanism="allowed", row_count=payload["row_count"],
        truncated=payload["truncated"], elapsed_ms=outcome.elapsed_ms,
    )
    return result


def _over_cap(ctx: ToolContext, cost: float, est_rows: int, node: str) -> ToolResult:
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
    )
    return result


def tool_explain(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
    sql_text = args["sql"]
    rejected = _guard(ctx, sql_text)
    if rejected is not None:
        return rejected
    prepared = ctx.use_driver_single_statement
    try:
        with db.call_connection(ctx.dsn, ctx.profile.statement_timeout_ms) as conn:
            plan_doc, cost, est_rows, node = db.explain_plan(conn, sql_text, prepared=prepared)
    except psycopg.Error as exc:
        # The EXPLAIN prefix is added by this tool, so a failure here is the
        # database parser/driver rejecting the composed statement.
        result = _handle_exec_error(exc, prepared)
        return result
    payload = {"plan": plan_doc, "top_node": node, "estimated_cost": cost, "estimated_rows": est_rows}
    result = ToolResult(payload={**payload, "stage": "execute", "mechanism": "allowed"},
                        stage="execute", mechanism="allowed")
    return result


@dataclass
class ToolDef:
    name: str
    description: str
    model: type[BaseModel]
    handler: Callable[[ToolContext, dict[str, Any]], ToolResult]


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
        "query", "Run a single read-only SQL statement with row and byte caps. "
        "Numeric values, and fractions inside JSON, come back as exact strings",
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
    """Run one tool call and write its audit line, whatever the outcome."""
    tool = TOOL_DEFS.get(name)
    if tool is None or name not in ctx.profile.tools:
        _audit(ctx, ToolResult(payload={}, is_error=True, stopped_by="profile", stage="protocol",
                               mechanism="hidden_tool"), name, arguments, revision)
        raise UnknownTool(name)
    try:
        result = _fit(_run_tool(ctx, tool, arguments), modern=revision == MODERN_VERSION)
    except Exception:
        _audit(ctx, ToolResult(payload={}, is_error=True, stopped_by="server", stage="execute",
                               mechanism="internal_error"), name, arguments, revision)
        raise
    _audit(ctx, result, name, arguments, revision)
    return result


def _run_tool(ctx: ToolContext, tool: ToolDef, arguments: dict[str, Any]) -> ToolResult:
    try:
        validated = tool.model.model_validate(arguments)
    except ValidationError as exc:
        msg = "; ".join(
            f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in exc.errors()
        )
        return ToolResult(
            payload={"error": f"invalid tool input: {msg}", "stopped_by": "validation",
                     "stage": "validation", "mechanism": "validation"},
            is_error=True, stopped_by="validation", stage="validation", mechanism="validation",
        )
    return tool.handler(ctx, validated.model_dump())
