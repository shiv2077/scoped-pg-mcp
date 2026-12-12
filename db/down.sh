#!/usr/bin/env bash
set -euo pipefail
CONTAINER="scoped-pg-mcp-db"
if docker ps -a --format '{{.Names}}' | grep -qx "$CONTAINER"; then
  docker rm -f "$CONTAINER" >/dev/null
  echo "container $CONTAINER removed"
else
  echo "container $CONTAINER does not exist"
fi
