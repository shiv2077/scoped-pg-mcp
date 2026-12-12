import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
VENV_PY = ROOT / ".venv" / "bin" / "python"


def server_cmd(profile: str = "analyst", extra: list[str] | None = None) -> list[str]:
    cmd = [str(VENV_PY), "-m", "scoped_pg_mcp", "--profile", profile]
    if extra:
        cmd += extra
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src") + os.pathsep + env.get("PYTHONPATH", "")
    return cmd, env


def run_server(lines: list[str], profile: str = "analyst", extra: list[str] | None = None,
               timeout: float = 30.0) -> tuple[list[dict], str, int]:
    """Send lines to the server, collect stdout JSON messages until EOF."""
    cmd, env = server_cmd(profile, extra)
    proc = subprocess.run(
        cmd, input="\n".join(lines) + "\n", capture_output=True, text=True,
        timeout=timeout, env=env, cwd=ROOT,
    )
    messages = []
    for line in proc.stdout.splitlines():
        if line.strip():
            messages.append(json.loads(line))
    return messages, proc.stderr, proc.returncode


def load_schema(revision: str) -> dict:
    return json.loads((ROOT / "spec" / revision / "schema.json").read_text())


def message_validator(revision: str):
    """Return a callable validating one wire message against JSONRPCMessage."""
    import jsonschema

    schema = load_schema(revision)
    wrapper = {
        "$schema": schema["$schema"],
        "$ref": "#/$defs/JSONRPCMessage",
        "$defs": schema["$defs"],
    }
    jsonschema.Draft202012Validator.check_schema(wrapper)
    validator = jsonschema.Draft202012Validator(wrapper)

    def validate(message: dict) -> None:
        errors = list(validator.iter_errors(message))
        assert not errors, f"schema violations: {[e.message for e in errors]}"

    return validate


def modern_meta(version: str = "2026-07-28") -> dict:
    return {
        "io.modelcontextprotocol/protocolVersion": version,
        "io.modelcontextprotocol/clientCapabilities": {},
        "io.modelcontextprotocol/clientInfo": {"name": "test", "version": "0.0.1"},
    }


def req(rid, method: str, params: dict | None = None) -> str:
    msg = {"jsonrpc": "2.0", "id": rid, "method": method}
    if params is not None:
        msg["params"] = params
    return json.dumps(msg)


def modern_req(rid, method: str, params: dict | None = None, version: str = "2026-07-28") -> str:
    p = dict(params or {})
    p["_meta"] = modern_meta(version)
    return req(rid, method, p)
