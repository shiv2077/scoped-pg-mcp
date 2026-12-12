"""Legacy-only stub server for fallback tests: replies -32601 to
server/discover, then speaks the 2025-11-25 handshake. No SDK."""

import json
import sys

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    if "id" not in msg:
        continue
    method = msg.get("method")
    if method == "server/discover":
        resp = {"jsonrpc": "2.0", "id": msg["id"],
                "error": {"code": -32601, "message": "Method not found"}}
    elif method == "initialize":
        resp = {"jsonrpc": "2.0", "id": msg["id"], "result": {
            "protocolVersion": "2025-11-25",
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "stub", "version": "0"},
        }}
    elif method == "tools/list":
        resp = {"jsonrpc": "2.0", "id": msg["id"], "result": {"tools": []}}
    else:
        resp = {"jsonrpc": "2.0", "id": msg["id"],
                "error": {"code": -32601, "message": "Method not found"}}
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
