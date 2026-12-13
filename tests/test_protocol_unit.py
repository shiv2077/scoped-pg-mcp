"""In-process protocol tests that need no database (run under `make test`).

The subprocess variants in test_modern.py and test_legacy.py exercise the
same paths over a real stdio child process and are marked db because the
startup audit needs the container.
"""

import json

from scoped_pg_mcp import protocol


def make_proto() -> protocol.Protocol:
    return protocol.Protocol(
        list_tools=lambda: [{"name": "echo", "description": "stub",
                             "inputSchema": {"type": "object"}}],
        call_tool=lambda name, args: ({"echo": args.get("text")}, False)
        if name == "echo" else (_ for _ in ()).throw(protocol.UnknownTool(name)),
    )


def call(proto, line):
    out = proto.handle_line(line)
    return json.loads(out) if out is not None else None


def test_modern_discover():
    p = make_proto()
    msg = call(p, json.dumps({
        "jsonrpc": "2.0", "id": 1, "method": "server/discover",
        "params": {"_meta": {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {},
        }},
    }))
    assert msg["result"]["supportedVersions"] == ["2026-07-28"]
    assert msg["result"]["resultType"] == "complete"


def test_modern_version_mismatch():
    p = make_proto()
    msg = call(p, json.dumps({
        "jsonrpc": "2.0", "id": 1, "method": "ping",
        "params": {"_meta": {
            "io.modelcontextprotocol/protocolVersion": "1900-01-01",
            "io.modelcontextprotocol/clientCapabilities": {},
        }},
    }))
    assert msg["error"]["code"] == -32022
    assert msg["error"]["data"]["requested"] == "1900-01-01"


def test_missing_meta_rejected():
    p = make_proto()
    msg = call(p, json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}))
    assert msg["error"]["code"] == -32602


def test_legacy_initialize_selects_legacy():
    p = make_proto()
    msg = call(p, json.dumps({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                   "clientInfo": {"name": "t", "version": "1"}},
    }))
    assert msg["result"]["protocolVersion"] == "2025-11-25"
    # Subsequent request without _meta is served as legacy.
    msg2 = call(p, json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}))
    assert "tools" in msg2["result"]
    assert "resultType" not in msg2["result"]


def test_both_eras_after_initialize():
    p = make_proto()
    call(p, json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}))
    meta = {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {}}
    for modern in (True, False, True):
        params = {"_meta": meta if modern else {"progressToken": 1}}
        msg = call(p, json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": params}))
        assert ("resultType" in msg["result"]) is modern
        assert p.last_revision == ("2026-07-28" if modern else "2025-11-25")


def test_notification_no_response():
    p = make_proto()
    assert p.handle_line(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"})) is None


def test_parse_error():
    p = make_proto()
    msg = call(p, "{bad json")
    assert msg["error"]["code"] == -32700


def test_unknown_method():
    p = make_proto()
    msg = call(p, json.dumps({
        "jsonrpc": "2.0", "id": 3, "method": "nope",
        "params": {"_meta": {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {},
        }},
    }))
    assert msg["error"]["code"] == -32601
