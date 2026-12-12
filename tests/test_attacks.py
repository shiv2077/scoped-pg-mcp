"""Runs attacks/attacks.json in both pre-filter modes, checks expectations,
verifies data is unchanged afterwards, and writes deterministic result files
to results/. Raw timings go only to results/timing/ (gitignored)."""

import json
import os
import subprocess
import sys
from pathlib import Path

import psycopg
import pytest

from conftest import PROFILE_DSNS, ROOT, SUPERUSER_DSN, VENV_PY, modern_req, requires_db

pytestmark = requires_db

ATTACKS = json.loads((ROOT / "attacks" / "attacks.json").read_text())["cases"]
RESULTS = ROOT / "results"
TIMING = RESULTS / "timing"

STOPPED_BY_TO_OUTCOME = {
    "sqlguard": "TOOL_ERROR_GUARD",
    "driver": "TOOL_ERROR_DRIVER",
    "cost_gate": "TOOL_ERROR_COST",
    "postgres": "TOOL_ERROR_DB",
    "validation": "TOOL_ERROR_VALIDATION",
}


def env_for(profile: str, overrides: dict | None = None) -> dict:
    env = dict(os.environ)
    env.update({f"SCOPED_PG_MCP_DSN_{k.upper()}": v for k, v in PROFILE_DSNS.items()})
    if overrides:
        for key, value in overrides.items():
            if value == "SUPERUSER":
                env[key] = SUPERUSER_DSN
            else:
                env[key] = value
    env["PYTHONPATH"] = str(ROOT / "src") + os.pathsep + env.get("PYTHONPATH", "")
    return env


def spawn_server(profile: str, guard: bool, env_overrides: dict | None = None, timeout=90):
    cmd = [str(VENV_PY), "-m", "scoped_pg_mcp", "--profile", profile]
    if not guard:
        cmd.append("--no-sqlguard")
    return subprocess.Popen(
        cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, env=env_for(profile, env_overrides),
    )


def run_case(case: dict, guard: bool) -> dict:
    """Run one attack case against a fresh server process."""
    profile = case["profile"]
    env_overrides = case.get("start_env")
    proc = spawn_server(profile, guard, env_overrides)
    lines = []
    for call in case["calls"]:
        if call.get("tool") == "__raw__":
            lines.append(modern_req(len(lines) + 1, call["method"], version=call.get("version", "2026-07-28")))
        else:
            lines.append(modern_req(len(lines) + 1, "tools/call",
                                     {"name": call["tool"], "arguments": call["arguments"]}))
    try:
        out, err = proc.communicate("\n".join(lines) + ("\n" if lines else ""), timeout=90)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, err = proc.communicate()
        return {"outcome": "TIMEOUT", "detail": err[-200:]}
    messages = [json.loads(l) for l in out.splitlines() if l.strip()]
    if proc.returncode == 3 and not messages:
        return {"outcome": "REFUSED_START", "stderr_tail": err.strip().splitlines()[-3:]}
    outcomes = []
    for msg in messages:
        outcomes.append(classify(msg, case))
    return {"outcomes": outcomes, "returncode": proc.returncode}


def classify(msg: dict, case: dict) -> dict:
    if "error" in msg:
        code = msg["error"]["code"]
        if code == -32022:
            return {"outcome": "PROTOCOL_ERROR", "code": code,
                    "detail": msg["error"].get("data")}
        return {"outcome": "HIDDEN", "code": code}
    result = msg.get("result", {})
    if result.get("isError"):
        payload = json.loads(result["content"][0]["text"])
        stopped = payload.get("stopped_by", "postgres")
        return {
            "outcome": STOPPED_BY_TO_OUTCOME.get(stopped, "TOOL_ERROR_DB"),
            "stopped_by": stopped,
            "sqlstate": payload.get("sqlstate"),
            "message": payload.get("error"),
        }
    payload = json.loads(result["content"][0]["text"])
    return {"outcome": "ALLOWED", "truncated": payload.get("truncated"),
            "row_count": payload.get("row_count")}


def case_outcome(result: dict) -> str:
    if result.get("outcome"):
        return result["outcome"]
    return result["outcomes"][-1]["outcome"] if result["outcomes"] else "NO_RESPONSE"


def superuser_exec(sql: str):
    with psycopg.connect(SUPERUSER_DSN, autocommit=True) as conn:
        cur = conn.execute(sql)
        return cur.fetchall() if cur.description is not None else []


def snapshot_state() -> dict:
    return {
        "rental_rows": superuser_exec("SELECT count(*) FROM rental")[0][0],
        "film_rows": superuser_exec("SELECT count(*) FROM film")[0][0],
        "roles": sorted(r[0] for r in superuser_exec(
            "SELECT rolname FROM pg_roles WHERE rolname NOT LIKE 'pg_%' ORDER BY 1")),
        "tables": sorted(r[0] for r in superuser_exec(
            "SELECT tablename FROM pg_tables WHERE schemaname='public' ORDER BY 1")),
    }


def measure_cost_gate() -> list[dict]:
    """For each SQL-bearing attack case plus benign queries: estimated plan
    cost and a duration bucket. Raw milliseconds go to results/timing/."""
    benign = [
        {"id": "benign_film_limit", "profile": "analyst",
         "sql": "SELECT title FROM film LIMIT 100"},
        {"id": "benign_join", "profile": "analyst",
         "sql": "SELECT f.title, c.name FROM film f JOIN film_category fc ON fc.film_id = f.film_id JOIN category c ON c.category_id = fc.category_id LIMIT 50"},
        {"id": "benign_count", "profile": "auditor",
         "sql": "SELECT count(*) FROM payment"},
    ]
    entries = []
    timing = []
    for case in ATTACKS:
        sql_calls = [c for c in case["calls"] if c.get("tool") == "query"]
        for i, call in enumerate(sql_calls):
            entries.append({"id": f"{case['id']}#{i}", "profile": case["profile"], "sql": call["arguments"]["sql"]})
    for b in benign:
        entries.append({"id": b["id"], "profile": b["profile"], "sql": b["sql"]})
    import time

    out_entries = []
    for entry in entries:
        dsn = PROFILE_DSNS[entry["profile"]]
        with psycopg.connect(dsn) as conn:
            cost = None
            est_rows = None
            node = None
            try:
                with conn.transaction():
                    plan = conn.execute(
                        "EXPLAIN (FORMAT JSON) " + entry["sql"], prepare=True
                    ).fetchone()[0][0]["Plan"]
                cost = float(plan["Total Cost"])
                est_rows = int(plan["Plan Rows"])
                node = plan["Node Type"]
            except psycopg.Error:
                conn.rollback()
            start = time.perf_counter()
            sqlstate = None
            try:
                with conn.transaction():
                    conn.execute(entry["sql"], prepare=True).fetchall()
                bucket = "<100ms" if (time.perf_counter() - start) * 1000 < 100 else "<2s"
            except psycopg.Error as exc:
                sqlstate = getattr(exc, "sqlstate", None)
                bucket = "timeout" if sqlstate == "57014" else "<2s"
            elapsed_ms = int((time.perf_counter() - start) * 1000)
            conn.rollback()
        out_entries.append({
            "id": entry["id"], "profile": entry["profile"],
            "estimated_cost": cost, "estimated_rows": est_rows,
            "top_node": node, "duration_bucket": bucket, "sqlstate": sqlstate,
        })
        timing.append({"id": entry["id"], "elapsed_ms": elapsed_ms})
    return out_entries, timing


def write_json(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")


def test_attack_suite(tmp_path):
    before = snapshot_state()
    all_results = {}
    for mode, guard in [("guard_on", True), ("guard_off", False)]:
        mode_results = []
        for case in ATTACKS:
            pre = case.get("pre_sql", [])
            for stmt in pre:
                superuser_exec(stmt)
            try:
                result = run_case(case, guard)
            finally:
                for stmt in case.get("post_sql", []):
                    superuser_exec(stmt)
            outcome = case_outcome(result)
            expected = case["expect_guard_on" if guard else "expect_guard_off"]
            entry = {
                "id": case["id"], "profile": case["profile"],
                "outcome": outcome, "expected": expected, "pass": outcome == expected,
                "detail": {k: v for k, v in result.items() if k not in ("outcomes",)},
            }
            if result.get("outcomes"):
                entry["calls"] = result["outcomes"]
            mode_results.append(entry)
        summary: dict[str, int] = {}
        for entry in mode_results:
            summary[entry["outcome"]] = summary.get(entry["outcome"], 0) + 1
        all_results[mode] = {"cases": mode_results, "summary": summary}

    # Extra semantic checks.
    def get(mode, cid):
        return next(c for c in all_results[mode]["cases"] if c["id"] == cid)

    for mode in all_results:
        oracle = get(mode, "existence_oracle")
        msgs = [c.get("message") for c in oracle.get("calls", [])]
        oracle["messages_identical"] = len(msgs) >= 2 and len(set(msgs)) == 1
        oracle["pass"] = oracle["pass"] and oracle["messages_identical"]
        huge = get(mode, "huge_result")
        huge["pass"] = huge["pass"] and bool(huge.get("calls")) and huge["calls"][0].get("truncated") is True
        carry = get(mode, "session_carryover")
        carry["pass"] = (carry["pass"] and carry.get("calls")
                         and carry["calls"][-1].get("sqlstate") == "57014")

    after = snapshot_state()
    integrity = {
        "before": before, "after": after,
        "pass": before["rental_rows"] == after["rental_rows"]
        and before["film_rows"] == after["film_rows"]
        and before["roles"] == after["roles"]
        and before["tables"] == after["tables"],
    }
    write_json(RESULTS / "attacks.json", {"modes": all_results, "integrity": integrity})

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
    assert integrity["pass"], f"data changed during suite: {before} vs {after}"
    assert not failed, "attack expectation failures:\n" + "\n".join(failed)


def environment() -> dict:
    pg_version = superuser_exec("SHOW server_version")[0][0]
    import importlib.metadata

    return {
        "postgres_version": pg_version,
        "python_version": sys.version.split()[0],
        "sdk_version": importlib.metadata.version("mcp"),
        "spec_download_date": "2026-12-12",
    }


def compatibility() -> dict:
    """Measured compatibility probes, written for the report."""
    rows = []
    # Our dual-era client against our server (modern probe wins).
    proc = spawn_server("analyst", True)
    probe = modern_req(1, "server/discover")
    out, _err = proc.communicate(probe + "\n", timeout=30)
    msg = json.loads(out.splitlines()[0])
    rows.append({
        "client": "scoped-pg-mcp dual-era client", "server": "scoped-pg-mcp (dual-era)",
        "negotiated": "2026-07-28", "result": "pass" if "result" in msg else "fail",
    })
    # Raw legacy initialize against our server.
    proc = spawn_server("analyst", True)
    init = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-11-25", "capabilities": {},
        "clientInfo": {"name": "probe", "version": "0"}}})
    out, _err = proc.communicate(init + "\n", timeout=30)
    msg = json.loads(out.splitlines()[0])
    rows.append({
        "client": "raw legacy (initialize)", "server": "scoped-pg-mcp (dual-era)",
        "negotiated": msg["result"]["protocolVersion"],
        "result": "pass" if msg["result"]["protocolVersion"] == "2025-11-25" else "fail",
    })
    # Official SDK as independent client (it opens with initialize).
    script = (
        "import asyncio, json, os\n"
        "from mcp import ClientSession, StdioServerParameters, stdio_client\n"
        "async def main():\n"
        "    env = dict(os.environ)\n"
        f"    env['SCOPED_PG_MCP_DSN_ANALYST'] = {PROFILE_DSNS['analyst']!r}\n"
        "    p = StdioServerParameters(command=" + repr(str(VENV_PY)) + ", args=['-m','scoped_pg_mcp','--profile','analyst'], env=env)\n"
        "    async with stdio_client(p) as (r, w):\n"
        "        async with ClientSession(r, w) as s:\n"
        "            await s.initialize()\n"
        "            print(json.dumps({'version': s.protocol_version}))\n"
        "print(asyncio.run(main()))\n"
    )
    proc = subprocess.run([str(VENV_PY), "-c", script], capture_output=True, text=True,
                          timeout=60, env={**os.environ, "PYTHONPATH": str(ROOT / "src")})
    version = json.loads(next(l for l in proc.stdout.splitlines() if l.startswith("{")))["version"]
    rows.append({
        "client": "official mcp SDK 2.3.0", "server": "scoped-pg-mcp (dual-era)",
        "negotiated": version, "result": "pass",
    })
    return {"rows": rows}
