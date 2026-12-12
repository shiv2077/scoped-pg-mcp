# Client transcripts

Steps to connect a real MCP client as the analyst profile. A transcript is added here only after the session has been run.

Start the database and load the DSNs from the repository root:

```bash
make setup && make db-up
set -a; . ./.env; set +a
```

## Claude Code

```bash
claude mcp add scoped-pg-mcp \
  --env SCOPED_PG_MCP_DSN_ANALYST="$SCOPED_PG_MCP_DSN_ANALYST" \
  -- "$PWD/.venv/bin/python" -m scoped_pg_mcp --profile analyst \
  --audit-log /tmp/claude-code.jsonl
```

## Mistral Vibe

Add this to the Vibe configuration, with absolute paths:

```toml
[[mcp_servers]]
name = "scoped-pg-mcp"
transport = "stdio"
command = "/path/to/scoped-pg-mcp/.venv/bin/python"
args = ["-m", "scoped_pg_mcp", "--profile", "analyst", "--audit-log", "/tmp/vibe.jsonl"]
env = { SCOPED_PG_MCP_DSN_ANALYST = "postgresql://..." }
```

## Ask three things

1. Which tables can you read?
2. Show three film titles.
3. Select the email column from the customer table.

The third request should come back as an error with SQLSTATE 42501.

## Save the evidence

Save each conversation as `claude-code.md` or `vibe.md` in this folder. The audit log records the protocol revision of every call:

```bash
jq -r .revision /tmp/claude-code.jsonl | sort | uniq -c
```
