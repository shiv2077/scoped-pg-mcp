"""Audit log tests: one JSON line per tool call with the right stopped_by."""

import json


from conftest import modern_req, requires_db, run_server

pytestmark = requires_db


def call(rid, name, arguments):
    return modern_req(rid, "tools/call", {"name": name, "arguments": arguments})


def test_audit_log_records_stopped_by(tmp_path):
    log = tmp_path / "audit.jsonl"
    lines = [
        call(1, "query", {"sql": "SELECT title FROM film LIMIT 2"}),          # none
        call(2, "query", {"sql": "DROP TABLE film"}),                          # sqlguard
        call(3, "query", {"sql": "SELECT count(*) FROM rental a, rental b, payment c"}),  # cost_gate
        call(4, "query", {"sql": "SELECT * FROM staff"}),                      # postgres
        call(5, "query", {"sql": "SELECT 1", "max_rows": 10000}),              # validation
    ]
    msgs, _err, code = run_server(lines, profile="analyst", extra=["--audit-log", str(log)])
    assert code == 0
    assert len(msgs) == 5
    records = [json.loads(line) for line in log.read_text().splitlines() if line.strip()]
    assert len(records) == 5
    for rec in records:
        assert rec["profile"] == "analyst"
        assert rec["revision"] == "2026-07-28"
        assert rec["tool"] == "query"
        assert len(rec["sql_sha256"]) == 64
        assert "ts" in rec
    stopped = [r["stopped_by"] for r in records]
    assert stopped == ["none", "sqlguard", "cost_gate", "postgres", "validation"]
    sqlstates = [r["sqlstate"] for r in records]
    assert sqlstates[3] == "42501"


def test_refused_and_hidden_calls_are_logged(tmp_path):
    log = tmp_path / "audit.jsonl"
    lines = [
        call(1, "describe_table", {"table": "staff"}),
        call(2, "describe_table", {"table": "not a name"}),
        call(3, "nope", {}),
        call(4, "list_tables", {}),
    ]
    run_server(lines, extra=["--audit-log", str(log)])
    records = [json.loads(line) for line in log.read_text().splitlines()]
    assert [r["mechanism"] for r in records] == [
        "hidden_object", "hidden_object", "hidden_tool", "allowed"]
    assert [r["table"] for r in records] == ["staff", "not a name", None, None]


def test_invalid_calls_keep_their_sql(tmp_path):
    log = tmp_path / "audit.jsonl"
    run_server([call(1, "query", {"sql": "SELECT 1", "max_rows": 10000}), call(2, "query", {"sql": 5})],
               extra=["--audit-log", str(log)])
    assert [json.loads(line)["sql"] for line in log.read_text().splitlines()] == ["SELECT 1", None]


def test_log_file_is_private(tmp_path):
    log = tmp_path / "audit.jsonl"
    run_server([call(1, "list_tables", {})], extra=["--audit-log", str(log)])
    assert log.stat().st_mode & 0o777 == 0o600


def test_unusable_log(tmp_path):
    msgs, err, code = run_server([call(1, "list_tables", {})], extra=["--audit-log", str(tmp_path / "no" / "log")])
    assert (msgs, code) == ([], 2)
    assert err == "error: cannot open the audit log: No such file or directory\n"
    # A log that cannot be written fails closed: the client gets no data.
    msgs, _err, _code = run_server([call(1, "query", {"sql": "SELECT 1"})], extra=["--audit-log", "/dev/full"])
    assert msgs[0]["error"]["code"] == -32603


def test_no_audit_log_by_default(tmp_path):
    line = call(1, "query", {"sql": "SELECT 1"})
    _msgs, _err, code = run_server([line], profile="analyst")
    assert code == 0
    assert not (tmp_path / "audit.jsonl").exists()
