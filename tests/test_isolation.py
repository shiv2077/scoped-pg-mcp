"""What an MCP client can learn from errors, and what it cannot switch off."""

import json

from conftest import modern_req, requires_db, run_server

pytestmark = requires_db


def query(rid, sql):
    return modern_req(rid, "tools/call", {"name": "query", "arguments": {"sql": sql}})


def test_error_text_never_carries_server_details():
    statements = ["SELECT * FROM staff", "SELECT * FROM no_such_table", "SELECT nope FROM film",
                  "SELECT 1/0", "SELECT pg_read_file('/etc/passwd')", "SELECT pg_sleep(9)",
                  "SET ROLE scoped_auditor", "SELECT 'x'::int"]
    lines = [query(i, sql) for i, sql in enumerate(statements, 1)]
    msgs, _err, _code = run_server(lines, extra=["--no-sqlguard"])
    assert len(msgs) == len(statements)
    for msg in msgs:
        text = json.dumps(msg).lower()
        assert msg["result"]["isError"] is True
        for secret in ("scoped_", "postgresql://", "analyst_pw", "permission denied", "55432",
                       "staff", "passwd", "nope"):
            assert secret not in text


def test_ablation_flags_cannot_be_set_over_the_protocol():
    flags = {"use_sqlguard": False, "no_sqlguard": True, "--no-sqlguard": True}
    call = {"name": "query", "arguments": {"sql": "DROP TABLE film", **flags}, **flags}
    line = json.loads(modern_req(1, "tools/call", call))
    line["params"]["_meta"].update(flags)
    msgs, _err, _code = run_server([json.dumps(line)])
    assert msgs[0]["result"]["structuredContent"]["stopped_by"] == "sqlguard"
