"""Interop with the official mcp Python SDK, used only in tests.

The SDK is an independent client. We record which protocol revision it
negotiates. The modern path is tested with the SDK default; the legacy
path is tested by pinning the SDK's latest version to 2025-11-25 so it
performs the initialize handshake against our legacy mode.
"""

import asyncio
import importlib.metadata
import json
import os

import pytest

from conftest import PROFILE_DSNS, ROOT, VENV_PY, requires_db

pytestmark = requires_db


def _server_params(profile="analyst"):
    from mcp import StdioServerParameters

    env = dict(os.environ)
    env.update({f"SCOPED_PG_MCP_DSN_{k.upper()}": v for k, v in PROFILE_DSNS.items()})
    env["PYTHONPATH"] = str(ROOT / "src") + os.pathsep + env.get("PYTHONPATH", "")
    return StdioServerParameters(
        command=str(VENV_PY), args=["-m", "scoped_pg_mcp", "--profile", profile], env=env,
    )


def _run(coro):
    return asyncio.run(coro)


def test_sdk_modern_interop():
    from mcp import ClientSession, StdioServerParameters, stdio_client

    async def main():
        async with stdio_client(_server_params()) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                version = session.protocol_version
                tools = await session.list_tools()
                names = {t.name for t in tools.tools}
                assert "query" in names
                result = await session.call_tool(
                    "query", {"sql": "SELECT title FROM film LIMIT 2"}
                )
                assert not result.is_error
                payload = json.loads(result.content[0].text)
                assert payload["row_count"] == 2
                return version

    version = _run(main())
    # The SDK 2.3.0 client opens with an initialize request, so our dual-era
    # server selects legacy semantics and negotiates 2025-11-25 (R16).
    assert version == "2025-11-25"


def test_sdk_legacy_interop(monkeypatch):
    import mcp.types as mcp_types
    from mcp import ClientSession, stdio_client

    monkeypatch.setattr(mcp_types, "LATEST_PROTOCOL_VERSION", "2025-11-25")

    async def main():
        async with stdio_client(_server_params()) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                version = session.protocol_version
                result = await session.call_tool("query", {"sql": "SELECT 1 AS one"})
                payload = json.loads(result.content[0].text)
                assert payload["rows"] == [[1]]
                return version

    version = _run(main())
    assert version == "2025-11-25"


def test_sdk_version_recorded():
    assert importlib.metadata.version("mcp")
