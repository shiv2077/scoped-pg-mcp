"""Legacy revision 2025-11-25 initialize flow, validated against the
official 2025-11-25 schema (R12-R15, R19)."""

import json

import pytest

from conftest import requires_db
from conftest import message_validator, req, run_server

pytestmark = requires_db

validate = message_validator("2025-11-25")

INITIALIZE = req(1, "initialize", {
    "protocolVersion": "2025-11-25",
    "capabilities": {},
    "clientInfo": {"name": "test", "version": "0.0.1"},
})
INITIALIZED = json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"})


def test_initialize_flow():
    lines = [
        INITIALIZE,
        INITIALIZED,
        req(2, "tools/list"),
        req(3, "tools/call", {"name": "query", "arguments": {"sql": "SELECT 2 AS two"}}),
        req(4, "ping"),
    ]
    msgs, _, code = run_server(lines)
    assert code == 0
    assert [m["id"] for m in msgs] == [1, 2, 3, 4]
    for m, kind in zip(msgs, ["InitializeResult", "ListToolsResult", "CallToolResult", "EmptyResult"]):
        validate(m, kind)
    init_result = msgs[0]["result"]
    assert init_result["protocolVersion"] == "2025-11-25"
    assert init_result["serverInfo"]["name"] == "scoped-pg-mcp"
    assert "resultType" not in init_result  # legacy has no resultType (R14)
    tools = msgs[1]["result"]["tools"]
    assert "query" in {t["name"] for t in tools}
    payload = json.loads(msgs[2]["result"]["content"][0]["text"])
    assert payload["rows"] == [[2]]


def test_initialize_selects_legacy_for_process():
    # After initialize, a request without modern _meta is served as legacy.
    lines = [INITIALIZE, INITIALIZED, req(9, "tools/list")]
    msgs, _, _ = run_server(lines)
    assert msgs[-1]["id"] == 9
    assert "tools" in msgs[-1]["result"]
    validate(msgs[-1])


def test_unknown_version_negotiates_to_supported():
    lines = [req(1, "initialize", {
        "protocolVersion": "2024-11-05",
        "capabilities": {},
        "clientInfo": {"name": "t", "version": "1"},
    })]
    msgs, _, _ = run_server(lines)
    validate(msgs[0])
    assert msgs[0]["result"]["protocolVersion"] == "2025-11-25"


def test_legacy_unknown_method():
    msgs, _, _ = run_server([INITIALIZE, INITIALIZED, req(2, "resources/list")])
    validate(msgs[-1])
    assert msgs[-1]["error"]["code"] == -32601


def test_legacy_tool_validation_error_is_tool_error():
    lines = [INITIALIZE, INITIALIZED,
             req(2, "tools/call", {"name": "query", "arguments": {"sql": "SELECT 1", "max_rows": 0}})]
    msgs, _, _ = run_server(lines)
    validate(msgs[-1], "CallToolResult")
    assert "error" not in msgs[-1]
    assert msgs[-1]["result"]["isError"] is True
