"""Dual-era MCP protocol dispatch.

Implements the rules in spec/NOTES.md: R3-R11 (modern 2026-07-28, stateless,
per-request _meta, server/discover, -32022 on unsupported version), R12-R15
(legacy 2025-11-25 initialize handshake), R16-R17 (dual-era selection on one
stdio process), R18 is the client-side probe (see client.py), R19 envelope
errors are produced via jsonrpc.py.
"""

from __future__ import annotations

import json
import sys
from typing import Any, Callable

from . import jsonrpc
from .jsonrpc import (
    INTERNAL_ERROR,
    INVALID_PARAMS,
    INVALID_REQUEST,
    METHOD_NOT_FOUND,
    PARSE_ERROR,
    UNSUPPORTED_PROTOCOL_VERSION,
)

MODERN_VERSION = "2026-07-28"
LEGACY_VERSION = "2025-11-25"
# Versions accepted in _meta. The legacy version is reached through initialize
# only, so offering it here would send a client into a retry that fails.
SUPPORTED_VERSIONS = [MODERN_VERSION]

META_PROTOCOL_VERSION = "io.modelcontextprotocol/protocolVersion"
META_CLIENT_CAPABILITIES = "io.modelcontextprotocol/clientCapabilities"
META_SERVER_INFO = "io.modelcontextprotocol/serverInfo"

SERVER_INFO = {"name": "scoped-pg-mcp", "version": "0.1.0"}
INSTRUCTIONS = (
    "Read-only Postgres access with scoped roles. Use list_tables and "
    "describe_table to explore, query for SELECT statements, explain for "
    "plan costs."
)


class UnknownTool(Exception):
    pass


class Protocol:
    """Handles one JSON-RPC line and returns the response line, or None.

    list_tools() returns tool definition dicts for tools/list.
    call_tool(name, arguments) returns (payload_dict, is_error_bool) and
    raises UnknownTool for tools outside the profile.
    """

    def __init__(
        self,
        list_tools: Callable[[], list[dict[str, Any]]],
        call_tool: Callable[[str, dict[str, Any]], tuple[dict[str, Any], bool]],
    ) -> None:
        self._list_tools = list_tools
        self._call_tool = call_tool
        self._legacy_mode = False
        self.last_revision = MODERN_VERSION

    def handle_line(self, line: str) -> str | None:
        try:
            msg = jsonrpc.parse_line(line)
        except jsonrpc.ParseError:
            return jsonrpc.dumps(jsonrpc.error_message(None, PARSE_ERROR, "Parse error"))
        try:
            jsonrpc.validate_envelope(msg)
        except jsonrpc.InvalidRequest as exc:
            return jsonrpc.dumps(jsonrpc.error_message(None, INVALID_REQUEST, f"Invalid request: {exc}"))

        rid = msg.get("id")
        method = msg["method"]
        params = msg.get("params") or {}

        if jsonrpc.is_notification(msg):
            # Notifications get no response (R19). "initialize" is never a
            # notification, but notifications/initialized just marks legacy
            # readiness; nothing to do server-side.
            if method == "initialize":
                return jsonrpc.dumps(
                    jsonrpc.error_message(None, INVALID_REQUEST, "initialize must be a request")
                )
            return None

        try:
            return self._respond(rid, self._dispatch(rid, method, params))
        except Exception as exc:
            # One bad request must not end the process. Only the exception
            # type is logged: its text can hold SQL or server details.
            print(f"internal error: {type(exc).__name__}", file=sys.stderr)
            return self._respond(rid, ({}, INTERNAL_ERROR, "Internal error", None))

    def _dispatch(self, rid: Any, method: str, params: Any) -> tuple:
        if method == "initialize":
            self._legacy_mode = True
            self.last_revision = LEGACY_VERSION
            return self._handle_initialize(params)
        if not isinstance(params, dict):
            return ({}, INVALID_PARAMS, "params must be an object", None)
        meta = params.get("_meta")
        if self._legacy_mode and not (isinstance(meta, dict) and META_PROTOCOL_VERSION in meta):
            self.last_revision = LEGACY_VERSION
            return self._handle_legacy(rid, method, params)
        return self._handle_modern(rid, method, params)

    @staticmethod
    def _respond(rid: Any, outcome: tuple[dict[str, Any], int | None, str | None, Any]) -> str:
        result, code, message, data = outcome
        if code is None:
            return jsonrpc.dumps(jsonrpc.result_message(rid, result))
        return jsonrpc.dumps(jsonrpc.error_message(rid, code, message or "error", data))

    # ---------------- modern (2026-07-28) ----------------

    def _meta(self) -> dict[str, Any]:
        return {META_SERVER_INFO: SERVER_INFO}

    def _handle_modern(self, rid: Any, method: str, params: dict[str, Any]) -> tuple:
        meta = params.get("_meta")
        if not isinstance(meta, dict):
            return ({}, INVALID_PARAMS, "missing _meta with required protocol fields", None)
        if META_PROTOCOL_VERSION not in meta or META_CLIENT_CAPABILITIES not in meta:
            # R4: required per-request fields missing is -32602.
            return ({}, INVALID_PARAMS, "missing required _meta protocol fields", None)
        requested = meta[META_PROTOCOL_VERSION]
        if not isinstance(requested, str):
            return ({}, INVALID_PARAMS, "protocolVersion must be a string", None)
        self.last_revision = MODERN_VERSION
        if requested != MODERN_VERSION:
            # R5: unsupported version -> -32022 with supported/requested.
            return (
                {},
                UNSUPPORTED_PROTOCOL_VERSION,
                "Unsupported protocol version",
                {"supported": SUPPORTED_VERSIONS, "requested": requested},
            )
        if method == "server/discover":
            return (self._discover_result(), None, None, None)
        if method == "tools/list":
            return (self._tools_list_result(self._list_tools()), None, None, None)
        if method == "tools/call":
            return self._handle_tools_call(method, params, modern=True)
        if method == "ping":
            return ({"resultType": "complete", "_meta": self._meta()}, None, None, None)
        return ({}, METHOD_NOT_FOUND, f"Method not found: {method}", None)

    def _discover_result(self) -> dict[str, Any]:
        # R6, R8, R9.
        return {
            "resultType": "complete",
            "supportedVersions": SUPPORTED_VERSIONS,
            "capabilities": {"tools": {"listChanged": False}},
            "instructions": INSTRUCTIONS,
            "ttlMs": 0,
            "cacheScope": "private",
            "_meta": self._meta(),
        }

    def _tools_list_result(self, tools: list[dict[str, Any]]) -> dict[str, Any]:
        # R8, R9.
        return {
            "resultType": "complete",
            "tools": tools,
            "ttlMs": 0,
            "cacheScope": "private",
            "_meta": self._meta(),
        }

    def _handle_tools_call(self, method: str, params: dict[str, Any], modern: bool) -> tuple:
        name = params.get("name")
        arguments = params.get("arguments")
        if not isinstance(name, str):
            return ({}, INVALID_PARAMS, "tools/call params.name must be a string", None)
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            return ({}, INVALID_PARAMS, "tools/call params.arguments must be an object", None)
        try:
            payload, is_error = self._call_tool(name, arguments)
        except UnknownTool:
            return ({}, INVALID_PARAMS, "Unknown tool", None)
        result = self._call_tool_result(payload, is_error, modern)
        return (result, None, None, None)

    def _call_tool_result(self, payload: dict[str, Any], is_error: bool, modern: bool) -> dict[str, Any]:
        text = json.dumps(payload, ensure_ascii=False, sort_keys=True)
        content = [{"type": "text", "text": text}]
        result: dict[str, Any] = {}
        if modern:
            result["resultType"] = "complete"  # R8
        result["content"] = content
        if is_error:
            result["isError"] = True
        # R11: structuredContent plus the text block for compatibility.
        result["structuredContent"] = payload
        if modern:
            result["_meta"] = self._meta()  # R9
        return result

    # ---------------- legacy (2025-11-25) ----------------

    def _handle_initialize(self, params: Any) -> tuple:
        if not isinstance(params, dict):
            return ({}, INVALID_PARAMS, "initialize params must be an object", None)
        # R13: respond with the legacy version we support.
        return (
            {
                "protocolVersion": LEGACY_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": SERVER_INFO,
                "instructions": INSTRUCTIONS,
            },
            None,
            None,
            None,
        )

    def _handle_legacy(self, rid: Any, method: str, params: dict[str, Any]) -> tuple:
        if method == "tools/list":
            return ({"tools": self._list_tools()}, None, None, None)
        if method == "tools/call":
            return self._handle_tools_call(method, params, modern=False)
        if method == "ping":
            return ({}, None, None, None)
        return ({}, METHOD_NOT_FOUND, f"Method not found: {method}", None)
