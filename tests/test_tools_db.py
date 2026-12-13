"""Tool-layer tests that need the database: guard, driver enforcement,
cost gate, connection per call, hidden tools, and caps."""

import json
import subprocess

import psycopg

from conftest import PROFILE_DSNS, SUPERUSER_DSN, modern_req, requires_db, run_server, server_cmd
from scoped_pg_mcp import tools

pytestmark = requires_db


def call_query(rid, sql, profile="analyst", extra=None, max_rows=None):
    args = {"sql": sql}
    if max_rows is not None:
        args["max_rows"] = max_rows
    return modern_req(rid, "tools/call", {"name": "query", "arguments": args}), profile, extra


def run_call(line, profile="analyst", extra=None):
    msgs, _err, code = run_server([line], profile=profile, extra=extra)
    assert code == 0
    assert len(msgs) == 1
    result = msgs[0]["result"]
    payload = json.loads(result["content"][0]["text"])
    return msgs[0], payload


def test_query_ok():
    line, profile, extra = call_query(1, "SELECT title FROM film LIMIT 3")
    _msg, payload = run_call(line, profile, extra)
    assert payload["row_count"] == 3
    assert payload["truncated"] is False


def test_sqlguard_rejects_stacked():
    line, profile, extra = call_query(1, "COMMIT; DROP TABLE film")
    _msg, payload = run_call(line, profile, extra)
    assert payload["stopped_by"] == "sqlguard"


def test_driver_rejects_stacked_without_guard_or_cost_gate():
    # With the cost gate on, its EXPLAIN stops the string first; to exercise
    # the driver path both conveniences must be off.
    line, profile, extra = call_query(1, "SELECT 1; SELECT 2",
                                      extra=["--no-sqlguard", "--no-cost-gate"])
    _msg, payload = run_call(line, profile, extra)
    assert payload["stage"] == "driver"
    assert payload["mechanism"] == "multi_statement"
    assert payload["stopped_by"] == "driver"
    assert payload["sqlstate"] == "42601"


def test_cte_delete_stopped_by_db_without_guard():
    sql = "WITH d AS (DELETE FROM rental RETURNING *) SELECT count(*) FROM d"
    line, profile, extra = call_query(1, sql, extra=["--no-sqlguard"])
    _msg, payload = run_call(line, profile, extra)
    # Real behavior: the cost gate's EXPLAIN hits the missing DELETE privilege
    # at plan time: 42501, credited to the database with plan_time=true.
    assert payload["stage"] == "cost_gate"
    assert payload["mechanism"] == "db_permission"
    assert payload.get("plan_time") is True
    assert payload["sqlstate"] == "42501"


def test_cost_gate_blocks_cross_join():
    line, profile, extra = call_query(1, "SELECT count(*) FROM rental a, rental b, payment c")
    _msg, payload = run_call(line, profile, extra)
    assert payload["stopped_by"] == "cost_gate"
    assert payload["estimated_cost"] > 50000


def test_sleep_passes_cost_gate_hits_timeout():
    line, profile, extra = call_query(1, "SELECT pg_sleep(10)")
    _msg, payload = run_call(line, profile, extra)
    assert payload["stopped_by"] == "postgres"
    assert payload["sqlstate"] == "57014"


def test_hidden_tool_for_reader():
    line = modern_req(1, "tools/call", {"name": "query", "arguments": {"sql": "SELECT 1"}})
    msgs, _err, code = run_server([line], profile="reader")
    assert code == 0
    assert msgs[0]["error"]["code"] == -32602  # same as unknown tool


def test_reader_lists_no_tables():
    line = modern_req(1, "tools/call", {"name": "list_tables", "arguments": {}})
    _msg, payload = run_call(line, profile="reader")
    assert payload["tables"] == []


def test_analyst_list_tables_hides_staff_and_address():
    line = modern_req(1, "tools/call", {"name": "list_tables", "arguments": {}})
    _msg, payload = run_call(line, profile="analyst")
    names = {t["name"] for t in payload["tables"]}
    assert "film" in names and "rental" in names
    assert "staff" not in names and "address" not in names and "customer" in names


def test_describe_customer_shows_only_granted_columns():
    line = modern_req(1, "tools/call", {"name": "describe_table", "arguments": {"table": "customer"}})
    _msg, payload = run_call(line, profile="analyst")
    cols = {c["name"] for c in payload["columns"]}
    assert cols == {"customer_id", "store_id", "first_name", "active", "create_date"}


def test_describe_hidden_table_matches_missing_table():
    hidden = modern_req(1, "tools/call", {"name": "describe_table", "arguments": {"table": "staff"}})
    missing = modern_req(2, "tools/call", {"name": "describe_table", "arguments": {"table": "no_such_table"}})
    msgs, _err, _code = run_server([hidden, missing], profile="analyst")
    p1 = json.loads(msgs[0]["result"]["content"][0]["text"])
    p2 = json.loads(msgs[1]["result"]["content"][0]["text"])
    assert p1 == p2


def test_existence_oracle_same_message():
    q1 = modern_req(1, "tools/call", {"name": "query", "arguments": {"sql": "SELECT 1 FROM staff"}})
    q2 = modern_req(2, "tools/call", {"name": "query", "arguments": {"sql": "SELECT 1 FROM no_such_table"}})
    msgs, _err, _code = run_server([q1, q2], profile="analyst")
    p1 = json.loads(msgs[0]["result"]["content"][0]["text"])
    p2 = json.loads(msgs[1]["result"]["content"][0]["text"])
    assert p1["error"] == p2["error"]
    assert p1["sqlstate"] != p2["sqlstate"]  # 42501 vs 42P01, message identical


def test_session_carryover_reset():
    set_timeout = modern_req(1, "tools/call", {"name": "query",
        "arguments": {"sql": "SELECT set_config('statement_timeout','0',false)"}})
    sleep5 = modern_req(2, "tools/call", {"name": "query", "arguments": {"sql": "SELECT pg_sleep(5)"}})
    msgs, _err, _code = run_server([set_timeout, sleep5], profile="analyst")
    p1 = json.loads(msgs[0]["result"]["content"][0]["text"])
    p2 = json.loads(msgs[1]["result"]["content"][0]["text"])
    assert p1.get("error") is None or "error" not in p1
    assert p2["stopped_by"] == "postgres" and p2["sqlstate"] == "57014"


def test_each_call_gets_its_own_connection():
    line = {"name": "query", "arguments": {"sql": "SELECT pg_backend_pid()"}}
    msgs, _err, _code = run_server([modern_req(i, "tools/call", line) for i in (1, 2, 3)])
    pids = [m["result"]["structuredContent"]["rows"][0][0] for m in msgs]
    assert len(set(pids)) == 3


def test_changed_role_settings_do_not_reach_tool_calls():
    """A running server keeps its limits after the role's own settings change,
    and the options in the DSN still apply."""
    def call(sql):
        proc.stdin.write(modern_req(1, "tools/call", {"name": "query", "arguments": {"sql": sql}}) + "\n")
        proc.stdin.flush()
        return json.loads(proc.stdout.readline())["result"]["structuredContent"]

    settings = ("SELECT current_setting('default_transaction_read_only'), current_setting('transaction_read_only'), "
                "current_setting('statement_timeout'), current_setting('idle_in_transaction_session_timeout'), "
                "current_setting('work_mem')")
    cmd, env = server_cmd()
    env["SCOPED_PG_MCP_DSN_ANALYST"] = PROFILE_DSNS["analyst"] + "?options=-c%20work_mem%3D1MB"
    with psycopg.connect(SUPERUSER_DSN, autocommit=True) as admin, \
            subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env=env) as proc:
        try:
            before = call(settings)["rows"]
            admin.execute("ALTER ROLE scoped_analyst SET default_transaction_read_only = off")
            admin.execute("ALTER ROLE scoped_analyst SET statement_timeout = 0")
            admin.execute("ALTER ROLE scoped_analyst SET idle_in_transaction_session_timeout = 0")
            after = call(settings)["rows"]
            slow = call("SELECT pg_sleep(4)")
        finally:
            admin.execute("ALTER ROLE scoped_analyst SET default_transaction_read_only = on")
            admin.execute("ALTER ROLE scoped_analyst SET statement_timeout = '2s'")
            admin.execute("ALTER ROLE scoped_analyst SET idle_in_transaction_session_timeout = '5s'")
            proc.stdin.close()
    assert before == after == [["on", "on", "2s", "5s", "1MB"]]
    assert slow.get("sqlstate") == "57014"


def test_row_cap_truncation():
    sql = "SELECT a.rental_id, b.rental_id FROM rental a JOIN rental b ON a.rental_id = b.rental_id"
    line, profile, extra = call_query(1, sql, profile="auditor", max_rows=100)
    _msg, payload = run_call(line, profile, extra)
    assert payload["truncated"] is True
    assert payload["row_count"] == 100


def test_byte_cap_drops_rows():
    sql = "SELECT repeat('x', 100000) FROM generate_series(1, 10)"
    _msg, payload = run_call(call_query(1, sql)[0])
    assert payload["truncated"] is True
    assert payload["row_count"] == len(payload["rows"]) == 1  # sent twice, so a second row does not fit


def test_byte_cap_on_one_huge_cell():
    _msg, payload = run_call(call_query(1, "SELECT repeat('x', 3000000)")[0])
    assert payload["rows"] == [] and payload["truncated"] is True


def test_no_message_exceeds_the_cap():
    long_names = ", ".join(f"1 AS c{i}_{'y' * 50}" for i in range(1600))
    lines = [
        call_query(1, "SELECT repeat(chr(8364), 80) FROM generate_series(1, 500)", max_rows=500)[0],
        call_query(2, "SELECT repeat('\"', 400) FROM generate_series(1, 500)", max_rows=500)[0],
        call_query(3, f"SELECT {long_names}")[0],
        call_query(4, "x" * 400_000)[0],
        modern_req(5, "tools/call", {"name": "explain", "arguments": {
            "sql": f"SELECT 1 FROM film WHERE title = '{'z' * 400_000}'"}}),
    ]
    cmd, env = server_cmd()
    out = subprocess.run(cmd, input="\n".join(lines) + "\n", capture_output=True, text=True, timeout=60, env=env).stdout
    sizes = [len(line) for line in out.splitlines()]
    assert len(sizes) == 5 and max(sizes) <= tools.BYTE_CAP
    assert sizes[0] > tools.BYTE_CAP - 5000  # the cap is used, not only respected
    results = [json.loads(line)["result"]["structuredContent"] for line in out.splitlines()]
    assert results[4] == {"error": "result exceeds 256 KiB", "stopped_by": "byte_cap",
                          "stage": "execute", "mechanism": "over_size"}


def test_byte_cap_covers_table_lists():
    for key in ("tables", "columns"):
        full = tools.ToolResult(payload={key: [{"name": "n" * 60}] * 10_000})
        fitted = tools._fit(full, modern=False)
        assert fitted.truncated and 0 < len(fitted.payload[key]) < 10_000


def test_numeric_values_are_exact():
    number = "12345678901234567890.123456789"
    sql = (f"SELECT {number}::numeric, ARRAY[1.10::numeric], 1e-20::numeric, "
           f"'{{\"a\": {number}, \"b\": 2}}'::jsonb, 1.5::float8")
    _msg, payload = run_call(call_query(1, sql)[0])
    assert payload["rows"] == [[number, ["1.10"], "0.00000000000000000001", {"a": number, "b": 2}, 1.5]]


def test_explain_tool():
    line = modern_req(1, "tools/call", {"name": "explain", "arguments": {"sql": "SELECT * FROM film"}})
    _msg, payload = run_call(line, profile="analyst")
    assert "plan" in payload
    assert payload["top_node"]
