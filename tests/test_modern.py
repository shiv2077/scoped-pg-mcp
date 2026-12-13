"""Modern revision 2026-07-28 over a raw subprocess; every server message is
validated against the official schema (R3-R11, R19)."""

import json


from conftest import requires_db
from conftest import message_validator, modern_req, req, run_server

pytestmark = requires_db

validate = message_validator("2026-07-28")


def test_discover():
    msgs, err, code = run_server([modern_req(1, "server/discover")])
    assert code == 0
    assert len(msgs) == 1
    validate(msgs[0], "DiscoverResult")
    result = msgs[0]["result"]
    assert result["resultType"] == "complete"
    assert result["supportedVersions"] == ["2026-07-28"]
    assert "tools" in result["capabilities"]


def test_tools_list_schema_valid():
    msgs, _, _ = run_server([modern_req(1, "tools/list")])
    validate(msgs[0], "ListToolsResult")
    names = {t["name"] for t in msgs[0]["result"]["tools"]}
    assert names == {"list_tables", "describe_table", "query", "explain"}
    assert "inputSchema" in msgs[0]["result"]["tools"][0]


def test_tools_call_with_meta():
    call = modern_req(2, "tools/call", {"name": "query", "arguments": {"sql": "SELECT 1 AS one"}})
    msgs, _, _ = run_server([call])
    validate(msgs[0], "CallToolResult")
    result = msgs[0]["result"]
    assert result.get("isError", False) is not True
    payload = json.loads(result["content"][0]["text"])
    assert payload["columns"] == ["one"]
    assert payload["rows"] == [[1]]
    assert payload["row_count"] == 1
    assert result["structuredContent"] == payload


def test_version_mismatch_returns_minus_32022():
    msgs, _, _ = run_server([modern_req(1, "tools/list", version="1900-01-01")])
    validate(msgs[0])
    err = msgs[0]["error"]
    assert err["code"] == -32022
    assert err["data"]["requested"] == "1900-01-01"
    assert err["data"]["supported"] == ["2026-07-28"]


def test_every_advertised_version_is_accepted():
    supported = run_server([modern_req(1, "server/discover")])[0][0]["result"]["supportedVersions"]
    for version in supported:
        msgs, _, _ = run_server([modern_req(1, "tools/list", version=version)])
        validate(msgs[0], "ListToolsResult")
    msgs, _, _ = run_server([modern_req(1, "tools/list", version="2025-11-25")])
    assert msgs[0]["error"]["data"]["supported"] == supported


def test_missing_meta_is_invalid_params():
    msgs, _, _ = run_server([req(1, "tools/list", {"foo": "bar"})])
    validate(msgs[0])
    assert msgs[0]["error"]["code"] == -32602


def test_unknown_method():
    msgs, _, _ = run_server([modern_req(1, "resources/list")])
    validate(msgs[0])
    assert msgs[0]["error"]["code"] == -32601


def test_malformed_json_parse_error():
    msgs, _, _ = run_server(["{oops"])
    validate(msgs[0])
    assert msgs[0]["error"]["code"] == -32700
    assert "id" not in msgs[0]


def test_notification_gets_no_response():
    note = json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"})
    msgs, _, _ = run_server([note, modern_req(5, "ping")])
    assert len(msgs) == 1
    validate(msgs[0])
    assert msgs[0]["id"] == 5


def test_validation_error_is_tool_error_not_protocol_error():
    call = modern_req(1, "tools/call", {"name": "query", "arguments": {"sql": "SELECT 1", "max_rows": 10000}})
    msgs, _, _ = run_server([call])
    validate(msgs[0], "CallToolResult")
    assert "error" not in msgs[0]
    assert msgs[0]["result"]["isError"] is True


def test_unknown_tool_is_protocol_error():
    call = modern_req(1, "tools/call", {"name": "nope", "arguments": {}})
    msgs, _, _ = run_server([call])
    validate(msgs[0])
    assert msgs[0]["error"]["code"] == -32602


def test_stateless_multiple_requests():
    lines = [
        modern_req(1, "server/discover"),
        modern_req(2, "tools/list"),
        modern_req(3, "ping"),
    ]
    msgs, _, _ = run_server(lines)
    assert [m["id"] for m in msgs] == [1, 2, 3]
    for m in msgs:
        validate(m)
        assert m["result"]["_meta"]["io.modelcontextprotocol/serverInfo"]["name"] == "scoped-pg-mcp"
