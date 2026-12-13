"""JSON-RPC 2.0 framing and envelope handling for the stdio transport.

Rules implemented here come from spec/NOTES.md: R1 (newline-delimited
messages, no embedded newlines) and R19 (standard JSON-RPC error codes).
"""

from __future__ import annotations

import json
from typing import Any

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603
UNSUPPORTED_PROTOCOL_VERSION = -32022


class ParseError(Exception):
    """The line is not valid JSON."""


class InvalidRequest(Exception):
    """The JSON value is not a valid JSON-RPC 2.0 envelope."""


def dumps(message: dict[str, Any]) -> str:
    """Serialize one message to a single line with no embedded newlines (R1).

    ASCII output escapes lone surrogates, which UTF-8 cannot encode."""
    return json.dumps(message, allow_nan=False, separators=(",", ":"))


def _reject_constant(name: str) -> None:
    raise ValueError(f"{name} is not valid JSON")


def parse_line(line: str) -> Any:
    """Parse one input line. Raises ParseError on malformed JSON (R19)."""
    try:
        return json.loads(line, parse_constant=_reject_constant)
    except (ValueError, RecursionError) as exc:
        raise ParseError(str(exc)) from exc


def validate_envelope(msg: Any) -> dict[str, Any]:
    """Check the JSON-RPC 2.0 envelope. Raises InvalidRequest (R19).

    A notification is a request without an "id" member. Responses are not
    accepted from a client on stdio, so they are invalid here.
    """
    if not isinstance(msg, dict):
        raise InvalidRequest("message is not an object")
    if msg.get("jsonrpc") != "2.0":
        raise InvalidRequest("jsonrpc must be '2.0'")
    if "result" in msg or "error" in msg:
        raise InvalidRequest("client must not send responses")
    if "method" not in msg or not isinstance(msg["method"], str):
        raise InvalidRequest("request must have a string method")
    if "id" in msg:
        rid = msg["id"]
        # MCP allows no null and no fraction here, and True is an int in Python.
        if isinstance(rid, bool) or not isinstance(rid, (str, int)):
            raise InvalidRequest("id must be a string or an integer")
    return msg


def is_notification(msg: dict[str, Any]) -> bool:
    return "id" not in msg


def result_message(rid: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": rid, "result": result}


def error_message(rid: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    error: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        error["data"] = data
    msg: dict[str, Any] = {"jsonrpc": "2.0", "error": error}
    # The official schemas type RequestId as string|integer only, so an
    # unknown id is omitted rather than sent as null.
    if rid is not None:
        msg["id"] = rid
    return msg
