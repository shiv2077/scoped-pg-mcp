"""Unit tests for jsonrpc framing and envelope rules (R1, R19)."""

import pytest

from scoped_pg_mcp import jsonrpc


def test_dumps_single_line():
    line = jsonrpc.dumps({"jsonrpc": "2.0", "id": 1, "result": {"a": "x\ny"}})
    assert "\n" not in line


def test_parse_line_malformed():
    with pytest.raises(jsonrpc.ParseError):
        jsonrpc.parse_line("{not json")


def test_envelope_requires_jsonrpc_2():
    with pytest.raises(jsonrpc.InvalidRequest):
        jsonrpc.validate_envelope({"jsonrpc": "1.0", "method": "ping", "id": 1})


def test_envelope_rejects_responses():
    with pytest.raises(jsonrpc.InvalidRequest):
        jsonrpc.validate_envelope({"jsonrpc": "2.0", "id": 1, "result": {}})


def test_envelope_requires_method():
    with pytest.raises(jsonrpc.InvalidRequest):
        jsonrpc.validate_envelope({"jsonrpc": "2.0", "id": 1})


@pytest.mark.parametrize("rid", [True, False, None, 1.5, [1]])
def test_envelope_rejects_other_id_types(rid):
    with pytest.raises(jsonrpc.InvalidRequest, match="string or an integer"):
        jsonrpc.validate_envelope({"jsonrpc": "2.0", "method": "ping", "id": rid})


def test_notification_has_no_id():
    assert jsonrpc.is_notification({"jsonrpc": "2.0", "method": "notifications/initialized"})
    assert not jsonrpc.is_notification({"jsonrpc": "2.0", "method": "ping", "id": 1})


def test_error_message_shape():
    msg = jsonrpc.error_message(7, jsonrpc.METHOD_NOT_FOUND, "Method not found")
    assert msg == {"jsonrpc": "2.0", "id": 7,
                   "error": {"code": -32601, "message": "Method not found"}}


def test_error_message_with_data():
    msg = jsonrpc.error_message(7, -32022, "Unsupported protocol version",
                                {"supported": ["2026-07-28"], "requested": "x"})
    assert msg["error"]["data"] == {"supported": ["2026-07-28"], "requested": "x"}
