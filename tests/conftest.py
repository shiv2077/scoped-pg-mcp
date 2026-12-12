import json
import os
import re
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
    # Give the server a valid DSN so the startup audit passes when the DB is up.
    for name, dsn in PROFILE_DSNS.items():
        env.setdefault(f"SCOPED_PG_MCP_DSN_{name.upper()}", dsn)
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


def failed_checks(stderr: str) -> list[str]:
    """Check IDs from a refused start, without the message text."""
    return sorted(set(re.findall(r"^privilege audit failed \[(\w+)\]", stderr, re.M)))


def load_schema(revision: str) -> dict:
    return json.loads((ROOT / "spec" / revision / "schema.json").read_text())


def message_validator(revision: str):
    """Return a callable validating one wire message against JSONRPCMessage,
    and its result against the named result type if one is given."""
    import jsonschema

    schema = load_schema(revision)

    def check(definition: str, value: dict) -> None:
        wrapper = {"$schema": schema["$schema"], "$ref": f"#/$defs/{definition}",
                   "$defs": schema["$defs"]}
        errors = list(jsonschema.Draft202012Validator(wrapper).iter_errors(value))
        assert not errors, f"{definition} violations: {[e.message for e in errors]}"

    def validate(message: dict, result_type: str | None = None) -> None:
        check("JSONRPCMessage", message)
        if result_type:
            check(result_type, message["result"])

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


SUPERUSER_DSN = "postgresql://postgres:postgres@127.0.0.1:55432/pagila"
PROFILE_DSNS = {
    "reader": "postgresql://scoped_reader:reader_pw@127.0.0.1:55432/pagila",
    "analyst": "postgresql://scoped_analyst:analyst_pw@127.0.0.1:55432/pagila",
    "auditor": "postgresql://scoped_auditor:auditor_pw@127.0.0.1:55432/pagila",
}


def db_is_up() -> bool:
    try:
        import psycopg

        with psycopg.connect(SUPERUSER_DSN, connect_timeout=2) as conn:
            conn.execute("SELECT 1")
        return True
    except Exception:
        return False


requires_db = pytest.mark.db(
    pytest.mark.skipif(not db_is_up(), reason="Postgres container is not up (make db-up)")
)


def run_server_env(env_overrides: dict, profile: str = "analyst",
                   lines: list[str] | None = None, timeout: float = 30.0):
    cmd, env = server_cmd(profile)
    env.update(env_overrides)
    proc = subprocess.run(
        cmd, input="\n".join(lines or []) + ("\n" if lines else ""),
        capture_output=True, text=True, timeout=timeout, env=env, cwd=ROOT,
    )
    messages = []
    for line in proc.stdout.splitlines():
        if line.strip():
            messages.append(json.loads(line))
    return messages, proc.stderr, proc.returncode
