"""Small dual-era stdio client, no SDK.

Era detection follows spec/NOTES.md R18 (spec/2026-07-28/stdio.md,
Backward Compatibility): probe with server/discover carrying the modern
version in _meta. A DiscoverResult or a recognized modern error (-32022)
means the server is modern; any other error, or silence within the probe
timeout, means legacy and the client falls back to the initialize
handshake. The fallback is not keyed to one specific error code.

Commands:
  python -m scoped_pg_mcp.client --profile analyst tools
  python -m scoped_pg_mcp.client --profile analyst call query '{"sql": "SELECT 1"}'
"""

from __future__ import annotations

import argparse
import json
import os
import select
import subprocess
import sys
import time

MODERN_VERSION = "2026-07-28"
LEGACY_VERSION = "2025-11-25"
PROBE_TIMEOUT_S = 5.0

META_PROTOCOL_VERSION = "io.modelcontextprotocol/protocolVersion"
META_CLIENT_CAPABILITIES = "io.modelcontextprotocol/clientCapabilities"
META_CLIENT_INFO = "io.modelcontextprotocol/clientInfo"

CLIENT_INFO = {"name": "scoped-pg-mcp-client", "version": "0.1.0"}


class ClientError(Exception):
    pass


class DualEraClient:
    def __init__(self, command: list[str], env: dict[str, str]) -> None:
        self.proc = subprocess.Popen(
            command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, text=True, env=env,
        )
        self._next_id = 0
        self.era: str | None = None
        self.version: str | None = None

    def _send(self, msg: dict) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()

    def _read_message(self, timeout: float) -> dict | None:
        assert self.proc.stdout is not None
        fd = self.proc.stdout.fileno()
        ready, _, _ = select.select([fd], [], [], timeout)
        if not ready:
            return None
        line = self.proc.stdout.readline()
        if not line:
            return None
        return json.loads(line)

    def request(self, method: str, params: dict | None = None, timeout: float = 30.0) -> dict:
        self._next_id += 1
        rid = self._next_id
        msg: dict = {"jsonrpc": "2.0", "id": rid, "method": method}
        params = dict(params or {})
        if self.era == "modern":
            params["_meta"] = {
                META_PROTOCOL_VERSION: self.version,
                META_CLIENT_CAPABILITIES: {},
                META_CLIENT_INFO: CLIENT_INFO,
            }
        msg["params"] = params
        self._send(msg)
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ClientError(f"timeout waiting for response to {method}")
            reply = self._read_message(remaining)
            if reply is None:
                raise ClientError(f"server closed or timed out on {method}")
            if reply.get("id") == rid:
                return reply

    def notify(self, method: str) -> None:
        self._send({"jsonrpc": "2.0", "method": method})

    def connect(self) -> None:
        """Probe server/discover; fall back to initialize if not modern."""
        self._next_id += 1
        rid = self._next_id
        probe = {
            "jsonrpc": "2.0", "id": rid, "method": "server/discover",
            "params": {"_meta": {
                META_PROTOCOL_VERSION: MODERN_VERSION,
                META_CLIENT_CAPABILITIES: {},
                META_CLIENT_INFO: CLIENT_INFO,
            }},
        }
        self._send(probe)
        reply = self._read_message(PROBE_TIMEOUT_S)
        if reply is not None and reply.get("id") == rid:
            if "result" in reply and isinstance(reply["result"], dict) \
                    and "supportedVersions" in reply["result"]:
                self.era = "modern"
                versions = reply["result"]["supportedVersions"]
                self.version = MODERN_VERSION if MODERN_VERSION in versions else versions[0]
                return
            error = reply.get("error") or {}
            if error.get("code") == -32022:
                # Recognized modern error: stay modern with a supported version.
                self.era = "modern"
                supported = (error.get("data") or {}).get("supported") or [MODERN_VERSION]
                self.version = MODERN_VERSION if MODERN_VERSION in supported else supported[0]
                return
        # Any other outcome: legacy server. Fall back to initialize.
        self.era = "legacy"
        self.version = LEGACY_VERSION
        reply = self.request("initialize", {
            "protocolVersion": LEGACY_VERSION,
            "capabilities": {},
            "clientInfo": CLIENT_INFO,
        })
        if "error" in reply:
            raise ClientError(f"initialize failed: {reply['error']}")
        self.version = reply["result"].get("protocolVersion", LEGACY_VERSION)
        self.notify("notifications/initialized")

    def call_tool(self, name: str, arguments: dict) -> dict:
        return self.request("tools/call", {"name": name, "arguments": arguments})

    def list_tools(self) -> dict:
        return self.request("tools/list")

    def close(self) -> None:
        try:
            if self.proc.stdin:
                self.proc.stdin.close()
            self.proc.wait(timeout=10)
        except Exception:
            self.proc.kill()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="scoped_pg_mcp.client")
    parser.add_argument("--profile", required=True, choices=["reader", "analyst", "auditor"])
    parser.add_argument("--probe-timeout", type=float, default=PROBE_TIMEOUT_S)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("tools")
    call_p = sub.add_parser("call")
    call_p.add_argument("tool")
    call_p.add_argument("arguments", help="JSON object of tool arguments")
    args = parser.parse_args(argv)

    env = dict(os.environ)
    from .profiles import PROFILES

    profile = PROFILES[args.profile]
    dsn = env.get(profile.dsn_env_var)
    if not dsn:
        print(f"error: {profile.dsn_env_var} is not set", file=sys.stderr)
        return 2
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    python = os.path.join(root, ".venv", "bin", "python")
    if not os.path.exists(python):
        python = sys.executable
    command = [python, "-m", "scoped_pg_mcp", "--profile", args.profile]

    client = DualEraClient(command, env)
    try:
        client.connect()
        if args.command == "tools":
            reply = client.list_tools()
            print(json.dumps(reply.get("result", reply), indent=2, sort_keys=True))
        else:
            arguments = json.loads(args.arguments)
            reply = client.call_tool(args.tool, arguments)
            print(json.dumps(reply.get("result", reply), indent=2, sort_keys=True))
    except ClientError as exc:
        print(f"client error: {exc}", file=sys.stderr)
        return 1
    finally:
        client.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
