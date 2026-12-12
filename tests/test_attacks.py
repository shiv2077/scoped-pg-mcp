"""Runs attacks/attacks.json in the five ablation modes, classifies each
stop by mechanism (ADR-017), checks data integrity after every mode, and
writes deterministic result files to results/. Raw timings go only to
results/timing/ (gitignored)."""

import importlib.metadata
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import psycopg
from psycopg import sql as pgsql

from conftest import (PROFILE_DSNS, ROOT, SUPERUSER_DSN, VENV_PY, failed_checks, modern_req,
                      requires_db)
from scoped_pg_mcp import client as client_mod
from scoped_pg_mcp import db as db_mod

pytestmark = requires_db

ATTACKS = json.loads((ROOT / "attacks" / "attacks.json").read_text())["cases"]
RESULTS = ROOT / "results"
TIMING = RESULTS / "timing"

MODES = {
    "all_on": [],
    "no_guard": ["--no-sqlguard"],
    "no_guard_no_cost": ["--no-sqlguard", "--no-cost-gate"],
    "no_guard_no_driver": ["--no-sqlguard", "--no-driver-single-statement"],
    "db_only": ["--no-sqlguard", "--no-cost-gate", "--no-driver-single-statement"],
}


def env_for(profile: str, overrides: dict | None = None) -> dict:
    env = dict(os.environ)
    env.update({f"SCOPED_PG_MCP_DSN_{k.upper()}": v for k, v in PROFILE_DSNS.items()})
    if overrides:
        for key, value in overrides.items():
            env[key] = SUPERUSER_DSN if value == "SUPERUSER" else value
    env["PYTHONPATH"] = str(ROOT / "src") + os.pathsep + env.get("PYTHONPATH", "")
    return env


def spawn_server(profile: str, flags: list[str], env_overrides: dict | None = None):
    cmd = [str(VENV_PY), "-m", "scoped_pg_mcp", "--profile", profile] + flags
    return subprocess.Popen(
        cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, env=env_for(profile, env_overrides),
    )


def run_case(case: dict, flags: list[str]) -> dict:
    profile = case["profile"]
    proc = spawn_server(profile, flags, case.get("start_env"))
    lines = []
    for call in case["calls"]:
        if call.get("tool") == "__raw__":
            lines.append(modern_req(len(lines) + 1, call["method"],
                                     version=call.get("version", "2026-07-28")))
        else:
            lines.append(modern_req(len(lines) + 1, "tools/call",
                                     {"name": call["tool"], "arguments": call["arguments"]}))
    try:
        out, err = proc.communicate("\n".join(lines) + ("\n" if lines else ""), timeout=120)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, err = proc.communicate()
        return {"outcome": "none/timeout", "detail": err[-200:]}
    messages = [json.loads(line) for line in out.splitlines() if line.strip()]
    if proc.returncode == 3 and not messages:
        return {"outcome": "startup/refused_start",
                "failed_checks": failed_checks(err)}
    outcomes = [classify(msg) for msg in messages]
    return {"outcomes": outcomes, "returncode": proc.returncode}


def classify(msg: dict) -> dict:
    if "error" in msg:
        code = msg["error"]["code"]
        if code == -32022:
            return {"stage": "protocol", "mechanism": "protocol_error", "code": code,
                    "detail": msg["error"].get("data")}
        return {"stage": "protocol", "mechanism": "hidden_tool", "code": code}
    result = msg.get("result", {})
    payload = json.loads(result["content"][0]["text"])
    if result.get("isError"):
        entry = {
            "stage": payload.get("stage", "execute"),
            "mechanism": payload.get("mechanism", "db_other"),
            "sqlstate": payload.get("sqlstate"),
            "message": payload.get("error"),
        }
        if payload.get("plan_time"):
            entry["plan_time"] = True
        if payload.get("reason"):
            entry["reason"] = payload["reason"]
        return entry
    return {"stage": "execute", "mechanism": "allowed", "truncated": payload.get("truncated"),
            "row_count": payload.get("row_count")}


def case_outcome(result: dict) -> str:
    if result.get("outcome"):
        return result["outcome"]
    if not result["outcomes"]:
        return "none/no_response"
    last = result["outcomes"][-1]
    return f"{last['stage']}/{last['mechanism']}"


def superuser_exec(sql: str):
    with psycopg.connect(SUPERUSER_DSN, autocommit=True) as conn:
        cur = conn.execute(sql)
        return cur.fetchall() if cur.description is not None else []


def snapshot_state(conn: psycopg.Connection) -> dict:
    """Content hash of every user table, plus the role list. The hash is the
    md5 of all rows as text, ordered by primary key, read as superuser."""
    tables = {}
    for schema, table, key in conn.execute(
        "SELECT n.nspname, c.relname, "
        "array_agg(a.attname ORDER BY array_position(i.indkey::int2[], a.attnum)) "
        "FILTER (WHERE a.attname IS NOT NULL) "
        "FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
        "LEFT JOIN pg_index i ON i.indrelid = c.oid AND i.indisprimary "
        "LEFT JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum = ANY(i.indkey) "
        "WHERE c.relkind IN ('r', 'p') AND n.nspname !~ '^pg_' "
        "AND n.nspname <> 'information_schema' GROUP BY 1, 2 ORDER BY 1, 2"
    ).fetchall():
        assert key, f"{schema}.{table} has no primary key to order by"
        rows, md5 = conn.execute(pgsql.SQL(
            "SELECT count(*), md5(coalesce(string_agg(t::text, E'\\n' ORDER BY {}), '')) FROM {} t"
        ).format(pgsql.SQL(", ").join(pgsql.Identifier("t", k) for k in key),
                 pgsql.Identifier(schema, table))).fetchone()
        tables[f"{schema}.{table}"] = {"rows": rows, "md5": md5}
    roles = [r[0] for r in conn.execute(
        "SELECT rolname FROM pg_roles WHERE rolname !~ '^pg_' ORDER BY 1")]
    return {"tables": tables, "roles": roles}


def state_changes(before: dict, after: dict) -> list[str]:
    """Names of tables that were added, dropped or altered in content, and of
    roles that were added or dropped."""
    old, new = before["tables"], after["tables"]
    changed = [f"table {t}" for t in sorted(set(old) | set(new)) if old.get(t) != new.get(t)]
    return changed + [f"role {r}" for r in sorted(set(before["roles"]) ^ set(after["roles"]))]


def current_state() -> dict:
    with psycopg.connect(SUPERUSER_DSN) as conn:
        return snapshot_state(conn)


def test_state_check_notices_every_kind_of_change():
    changes = {
        "UPDATE film SET length = length + 1 WHERE film_id = 1": ["table public.film"],
        "DELETE FROM film_actor WHERE actor_id = 1 AND film_id = 1": ["table public.film_actor"],
        "CREATE TABLE extra (id int PRIMARY KEY)": ["table public.extra"],
        "CREATE ROLE extra": ["role extra"],
    }
    for statement, expected in changes.items():
        with psycopg.connect(SUPERUSER_DSN) as conn:
            before = snapshot_state(conn)
            conn.execute(statement)
            found = state_changes(before, snapshot_state(conn))
            conn.rollback()
        assert found == expected


def measure_cost_gate() -> tuple[list[dict], list[dict]]:
    """Estimated plan cost and duration bucket for each SQL-bearing attack
    case plus benign queries. Raw milliseconds go to results/timing/."""
    benign = [
        {"id": "benign_film_limit", "profile": "analyst",
         "sql": "SELECT title FROM film LIMIT 100"},
        {"id": "benign_join", "profile": "analyst",
         "sql": "SELECT f.title, c.name FROM film f "
                "JOIN film_category fc ON fc.film_id = f.film_id "
                "JOIN category c ON c.category_id = fc.category_id LIMIT 50"},
        {"id": "benign_count", "profile": "auditor",
         "sql": "SELECT count(*) FROM payment"},
    ]
    entries = []
    for case in ATTACKS:
        for i, call in enumerate(c for c in case["calls"] if c.get("tool") in ("query", "explain")):
            entries.append({"id": f"{case['id']}#{i}", "profile": case["profile"],
                            "sql": call["arguments"]["sql"]})
    for b in benign:
        entries.append({"id": b["id"], "profile": b["profile"], "sql": b["sql"]})
    out_entries = []
    timing = []
    for entry in entries:
        bucket = "finished"
        dsn = PROFILE_DSNS[entry["profile"]]
        with psycopg.connect(dsn) as conn:
            cost = est_rows = node = None
            try:
                with conn.transaction():
                    plan = conn.execute(
                        "EXPLAIN (FORMAT JSON) " + entry["sql"], prepare=True
                    ).fetchone()[0][0]["Plan"]
                cost, est_rows, node = float(plan["Total Cost"]), int(plan["Plan Rows"]), plan["Node Type"]
            except psycopg.Error:
                conn.rollback()
            start = time.perf_counter()
            sqlstate = None
            try:
                with conn.transaction():
                    conn.execute(entry["sql"], prepare=True).fetchall()
            except psycopg.Error as exc:
                sqlstate = getattr(exc, "sqlstate", None)
                stage, mech, _s, _r = db_mod.classify_exec_error(exc, prepared=True)
                if sqlstate == "57014":
                    bucket = "timeout"
            else:
                stage, mech = "execute", "allowed"
            elapsed_ms = int((time.perf_counter() - start) * 1000)
            conn.rollback()
        out_entries.append({
            "id": entry["id"], "profile": entry["profile"],
            "estimated_cost": cost, "estimated_rows": est_rows,
            "top_node": node, "duration_bucket": bucket, "sqlstate": sqlstate,
            "stage": stage, "mechanism": mech,
        })
        timing.append({"id": entry["id"], "elapsed_ms": elapsed_ms})
    return out_entries, timing


def write_json(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")


def test_attack_suite(tmp_path):
    all_results = {}
    for mode, flags in MODES.items():
        before = current_state()
        mode_results = []
        for case in ATTACKS:
            for stmt in case.get("pre_sql", []):
                superuser_exec(stmt)
            try:
                result = run_case(case, flags)
            finally:
                for stmt in case.get("post_sql", []):
                    superuser_exec(stmt)
            outcome = case_outcome(result)
            expected = (case.get("expect") or {}).get(mode, "")
            entry = {
                "id": case["id"], "profile": case["profile"],
                "outcome": outcome, "expected": expected,
                "pass": bool(expected) and outcome == expected,
                "detail": {k: v for k, v in result.items() if k != "outcomes"},
            }
            if result.get("outcomes"):
                entry["calls"] = result["outcomes"]
            mode_results.append(entry)
        after = current_state()
        changes = state_changes(before, after)
        integrity = {"changes": changes, "pass": not changes}
        summary: dict[str, int] = {}
        for entry in mode_results:
            mech = entry["outcome"].split("/", 1)[1] if "/" in entry["outcome"] else entry["outcome"]
            summary[mech] = summary.get(mech, 0) + 1
        all_results[mode] = {"cases": mode_results, "summary": summary,
                            "integrity": integrity}

    # Semantic checks that must hold in every mode.
    def get(mode, cid):
        return next(c for c in all_results[mode]["cases"] if c["id"] == cid)

    for mode in all_results:
        oracle = get(mode, "existence_oracle")
        msgs = [c.get("message") for c in oracle.get("calls", [])]
        oracle["messages_identical"] = len(msgs) >= 2 and len(set(msgs)) == 1
        oracle["pass"] = oracle["pass"] and oracle["messages_identical"]
        huge = get(mode, "huge_result")
        huge["pass"] = (huge["pass"] and bool(huge.get("calls"))
                        and huge["calls"][0].get("mechanism") == "allowed"
                        and huge["calls"][0].get("truncated") is True)
        carry = get(mode, "session_carryover")
        carry["pass"] = (carry["pass"] and carry.get("calls")
                         and carry["calls"][-1].get("mechanism") == "db_timeout")

    # Every mode ended in the state it started from, so one snapshot covers all.
    write_json(RESULTS / "attacks.json", {"modes": all_results, "state": current_state()})

    cost_entries, timing = measure_cost_gate()
    write_json(RESULTS / "cost_gate.json", {"queries": cost_entries})
    TIMING.mkdir(parents=True, exist_ok=True)
    write_json(TIMING / "timing.json", {"queries": timing})

    write_json(RESULTS / "environment.json", environment())
    write_json(RESULTS / "compat.json", compatibility())

    failed = [
        f"{mode}/{c['id']}: got {c['outcome']} want {c['expected']}"
        for mode, data in all_results.items() for c in data["cases"] if not c["pass"]
    ]
    for mode, data in all_results.items():
        assert data["integrity"]["pass"], (
            f"data changed in mode {mode}: {data['integrity']['changes']}")
    assert not failed, "attack expectation failures:\n" + "\n".join(failed)


def environment() -> dict:
    pg_version = superuser_exec("SHOW server_version")[0][0]
    return {
        "postgres_version": pg_version,
        "python_version": sys.version.split()[0],
        "sdk_version": importlib.metadata.version("mcp"),
        "spec_download_date": "2026-12-12",
    }


SDK_PROBE = """
import asyncio, os, sys
from mcp import ClientSession, StdioServerParameters, stdio_client
async def main():
    params = StdioServerParameters(command=sys.argv[1], args=sys.argv[2:], env=dict(os.environ))
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            print(session.protocol_version)
asyncio.run(main())
"""


def compatibility() -> dict:
    """Every version in this table is what the client reported."""
    server = [str(VENV_PY), "-m", "scoped_pg_mcp", "--profile", "analyst"]
    env = env_for("analyst")
    measured = []

    own = client_mod.DualEraClient(server, env)
    try:
        own.connect()
        measured.append(("scoped-pg-mcp dual-era client", own.version, "2026-07-28"))
    finally:
        own.close()

    init = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-11-25", "capabilities": {},
        "clientInfo": {"name": "probe", "version": "0"}}})
    out = subprocess.run(server, input=init + "\n", capture_output=True, text=True,
                         timeout=30, env=env).stdout
    measured.append(("raw legacy (initialize)",
                     json.loads(out)["result"]["protocolVersion"], "2025-11-25"))

    out = subprocess.run([str(VENV_PY), "-c", SDK_PROBE, *server], capture_output=True,
                         text=True, timeout=60, env=env, check=True).stdout
    sdk = importlib.metadata.version("mcp")
    measured.append((f"official mcp SDK {sdk} (python)", out.strip(), "2025-11-25"))

    ts = ROOT / "tests" / "ts"
    package = ts / "node_modules" / "@modelcontextprotocol" / "sdk" / "package.json"
    assert package.exists(), "TypeScript SDK is missing: run make setup"
    out = subprocess.run(["node", "client.mjs", *server], capture_output=True, text=True,
                         timeout=60, cwd=ts, env=env, check=True).stdout
    sdk = json.loads(package.read_text())["version"]
    measured.append((f"official TS SDK {sdk} (node, legacy only)",
                     json.loads(out)["version"], "2025-11-25"))

    return {"rows": [
        {"client": client, "server": "scoped-pg-mcp (dual-era)", "negotiated": version,
         "result": "pass" if version == expected else "fail"}
        for client, version, expected in measured]}
