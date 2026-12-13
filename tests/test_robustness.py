"""One bad request or a lost database must not end the server, and stdout
must stay valid JSON."""

import json
import socket
import subprocess
import time

from conftest import modern_meta, modern_req, req, requires_db, server_cmd
from scoped_pg_mcp import db, protocol, tools
from scoped_pg_mcp.profiles import PROFILES

pytestmark = requires_db


def query(rid, sql):
    return modern_req(rid, "tools/call", {"name": "query", "arguments": {"sql": sql}})


def strict_loads(line):
    def reject(name):
        raise AssertionError(f"{name} on stdout")
    return json.loads(line, parse_constant=reject)


def test_server_survives_bad_requests():
    legacy_init = {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {}}
    bad_version = {"_meta": {**modern_meta(), "io.modelcontextprotocol/protocolVersion": 1e999}}
    lines = [
        query(1, "SELECT '\ud800'"),
        modern_req(2, "\ud800"),
        req(3, "tools/list", bad_version).replace("Infinity", "1e999"),
        "[" * 100_000,
        req(5, "initialize", legacy_init),
        '{"jsonrpc":"2.0","id":6,"method":"tools/call","params":[1]}',
        req(7, "tools/list"),
    ]
    cmd, env = server_cmd()
    data = "\n".join(lines).encode() + b'\n{"\xff\n'
    proc = subprocess.run(cmd, input=data, capture_output=True, timeout=30, env=env)
    replies = [strict_loads(line) for line in proc.stdout.splitlines()]
    assert proc.returncode == 0
    codes = [(m.get("id"), m.get("error", {}).get("code")) for m in replies]
    assert codes == [(1, -32603), (2, -32601), (3, -32602), (None, -32700),
                     (5, None), (6, -32602), (7, None), (None, -32700)]


def test_non_finite_numbers_are_strings():
    cmd, env = server_cmd()
    sql = ("SELECT 'NaN'::float8, 'Infinity'::float8, '-Infinity'::float8, "
           "'NaN'::numeric, 'Infinity'::numeric, '-Infinity'::numeric")
    proc = subprocess.run(cmd, input=query(1, sql) + "\n", capture_output=True, text=True,
                          timeout=30, env=env)
    rows = strict_loads(proc.stdout)["result"]["structuredContent"]["rows"]
    assert rows == [["NaN", "Infinity", "-Infinity"] * 2]


def test_silent_database_host_gives_up(monkeypatch):
    monkeypatch.setattr(db, "CONNECT_TIMEOUT_S", 2)
    with socket.create_server(("127.0.0.1", 0)) as silent:
        dsn = f"postgresql://u:p@127.0.0.1:{silent.getsockname()[1]}/x"
        started = time.monotonic()
        result = tools.call_tool(tools.ToolContext(dsn=dsn, profile=PROFILES["analyst"]), "list_tables", {})
    assert result.is_error and time.monotonic() - started < 10


def test_lost_database_is_a_tool_error():
    ctx = tools.ToolContext(dsn="postgresql://u:p@127.0.0.1:1/x", profile=PROFILES["analyst"])
    for name, args in [("query", {"sql": "SELECT 1"}), ("explain", {"sql": "SELECT 1"}),
                       ("list_tables", {}), ("describe_table", {"table": "film"})]:
        result = tools.call_tool(ctx, name, args)
        assert result.is_error
        assert result.payload["error"] == "database error"


def test_handler_exception_becomes_internal_error():
    def boom(_name, _arguments):
        raise RuntimeError("secret detail")
    proto = protocol.Protocol(list_tools=list, call_tool=boom)
    reply = json.loads(proto.handle_line(modern_req(1, "tools/call", {"name": "query"})))
    assert reply["error"] == {"code": -32603, "message": "Internal error"}
