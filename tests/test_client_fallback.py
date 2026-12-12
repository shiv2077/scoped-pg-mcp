"""Our dual-era client: stays modern against our server, falls back to
initialize against legacy-only stub servers (R18)."""

import os
import sys
from pathlib import Path

import pytest

from conftest import PROFILE_DSNS, ROOT, VENV_PY, requires_db
from scoped_pg_mcp import client as client_mod


def make_client(command, profile="analyst"):
    env = dict(os.environ)
    env.update({f"SCOPED_PG_MCP_DSN_{k.upper()}": v for k, v in PROFILE_DSNS.items()})
    env["PYTHONPATH"] = str(ROOT / "src") + os.pathsep + env.get("PYTHONPATH", "")
    return client_mod.DualEraClient(command, env)


@pytest.mark.db
def test_client_stays_modern_against_our_server():
    requires_db  # noqa: B018
    cmd = [str(VENV_PY), "-m", "scoped_pg_mcp", "--profile", "analyst"]
    c = make_client(cmd)
    try:
        c.connect()
        assert c.era == "modern"
        assert c.version == "2026-07-28"
        reply = c.list_tools()
        names = {t["name"] for t in reply["result"]["tools"]}
        assert "query" in names
    finally:
        c.close()


def test_client_falls_back_on_32601_stub():
    stub = ROOT / "tests" / "legacy_stub_32601.py"
    c = make_client([str(VENV_PY), str(stub)])
    try:
        c.connect()
        assert c.era == "legacy"
        assert c.version == "2025-11-25"
        reply = c.list_tools()
        assert reply["result"]["tools"] == []
    finally:
        c.close()


def test_client_falls_back_on_silent_stub(monkeypatch):
    monkeypatch.setattr(client_mod, "PROBE_TIMEOUT_S", 1.0)
    stub = ROOT / "tests" / "legacy_stub_silent.py"
    c = make_client([str(VENV_PY), str(stub)])
    try:
        c.connect()
        assert c.era == "legacy"
        assert c.version == "2025-11-25"
    finally:
        c.close()
