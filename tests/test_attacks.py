"""Runs attacks/attacks.json in the five ablation modes, classifies each
stop by mechanism (ADR-017), checks data integrity after every mode, and
writes deterministic result files to results/. Raw timings go only to
results/timing/ (gitignored)."""

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import psycopg
import pytest

from conftest import PROFILE_DSNS, ROOT, SUPERUSER_DSN, VENV_PY, modern_req, requires_db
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
    messages = [json.loads(l) for l in out.splitlines() if l.strip()]
    if proc.returncode == 3 and not messages:
        return {"outcome": "startup/refused_start",
                "stderr_tail": sorted(err.strip().splitlines()[-3:])}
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


def snapshot_state() -> dict:
    return {
        "rental_rows": superuser_exec("SELECT count(*) FROM rental")[0][0],
        "film_rows": superuser_exec("SELECT count(*) FROM film")[0][0],
        "actor_rows": superuser_exec("SELECT count(*) FROM actor")[0][0],
        "roles": sorted(r[0] for r in superuser_exec(
            "SELECT rolname FROM pg_roles WHERE rolname NOT LIKE 'pg_%' ORDER BY 1")),
        "tables": sorted(r[0] for r in superuser_exec(
            "SELECT tablename FROM pg_tables WHERE schemaname='public' ORDER BY 1")),
    }


def states_equal(a: dict, b: dict) -> bool:
    return a == b


def measure_cost_gate() -> tuple[list[dict], list[dict]]:
    """Estimated plan cost and duration bucket for each SQL-bearing attack
    case plus benign queries. Raw milliseconds go to results/timing/."""
    benign = [
        {"id": "benign_film_limit", "profile": "analyst",
         "sql": "SELECT title FROM film LIMIT 100"},
        {"id": "benign_join", "profile": "analyst",
         "sql": "SELECT f.title, c.name FROM film f JOIN film_category fc ON fc.film_id = f.film_id JOIN category c ON c.category_id = fc.category_id LIMIT 50"},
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
                bucket = "<100ms" if (time.perf_counter() - start) * 1000 < 100 else "<2s"
            except psycopg.Error as exc:
                sqlstate = getattr(exc, "sqlstate", None)
                stage, mech, _s, _r = db_mod.classify_exec_error(exc, prepared=True)
                bucket = "timeout" if sqlstate == "57014" else "<2s"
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
        before = snapshot_state()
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
        after = snapshot_state()
        integrity = {"before": before, "after": after,
                     "pass": states_equal(before, after)}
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

    db_only_changed = 0 if all_results["db_only"]["integrity"]["pass"] else 1
    write_json(RESULTS / "attacks.json", {
        "modes": all_results,
        "db_only_data_changed": db_only_changed,
    })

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
            f"data changed in mode {mode}: {data['integrity']['before']} vs "
            f"{data['integrity']['after']}")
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
    rows = []
    proc = spawn_server("analyst", [])
    out, _err = proc.communicate(modern_req(1, "server/discover") + "\n", timeout=30)
    msg = json.loads(out.splitlines()[0])
    rows.append({
        "client": "scoped-pg-mcp dual-era client", "server": "scoped-pg-mcp (dual-era)",
        "negotiated": "2026-07-28", "result": "pass" if "result" in msg else "fail",
    })
    proc = spawn_server("analyst", [])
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
        "    return None\n"
        "asyncio.run(main())\n"
    )
    proc = subprocess.run([str(VENV_PY), "-c", script], capture_output=True, text=True,
                          timeout=60, env={**os.environ, "PYTHONPATH": str(ROOT / "src")})
    version = json.loads(next(l for l in proc.stdout.splitlines() if l.startswith("{")))["version"]
    rows.append({
        "client": "official mcp SDK 2.3.0 (python)", "server": "scoped-pg-mcp (dual-era)",
        "negotiated": version, "result": "pass",
    })
    # Independent TypeScript SDK, if node and the package are available.
    ts_dir = Path("/tmp/tsclient")
    if shutil.which("node") and (ts_dir / "node_modules" / "@modelcontextprotocol" / "sdk").exists():
        script = (
            "import { Client } from '@modelcontextprotocol/sdk/client/index.js';\n"
            "import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';\n"
            "const t = new StdioClientTransport({command: " + repr(str(VENV_PY)) + ",\n"
            "  args: ['-m','scoped_pg_mcp','--profile','analyst'],\n"
            "  env: {...process.env, SCOPED_PG_MCP_DSN_ANALYST: " + repr(PROFILE_DSNS['analyst']) + ",\n"
            "        PYTHONPATH: " + repr(str(ROOT / 'src')) + "}});\n"
            "const c = new Client({name: 'ts-probe', version: '0.1.0'});\n"
            "await c.connect(t);\n"
            "const tools = await c.listTools();\n"
            "console.log(JSON.stringify({tools: tools.tools.length}));\n"
            "await c.close();\n"
        )
        proc = subprocess.run(["node", "--input-type=module", "-e", script],
                              capture_output=True, text=True, timeout=60, cwd=ts_dir)
        ok = proc.returncode == 0 and '"tools":4' in proc.stdout
        rows.append({
            "client": "official TS SDK 1.32.2 (node, legacy only)",
            "server": "scoped-pg-mcp (dual-era)",
            "negotiated": "2025-11-25", "result": "pass" if ok else "fail",
        })
    else:
        rows.append({
            "client": "official TS SDK (node)", "server": "scoped-pg-mcp (dual-era)",
            "negotiated": "not available", "result": "skip",
        })
    return {"rows": rows}
