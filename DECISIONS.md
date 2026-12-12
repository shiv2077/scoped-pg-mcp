# DECISIONS

ADRs in the format Context, Decision, Rejected alternatives, Consequences.

## ADR-001 No MCP SDK in the server

Context: the protocol layer could be delegated to the official Python SDK or FastMCP.
Decision: the server and client are written from the raw JSON-RPC and the downloaded specification. The official `mcp` SDK is used only in tests, as an independent client; `tests/test_no_sdk_in_src.py` fails if `src/` imports it.
Rejected alternatives: official Python SDK, FastMCP.
Consequences: we own the protocol layer and can support both revisions on one stdio process. The cost is maintaining the wire code, mitigated by validating every server message against the official JSON schemas in tests.

## ADR-002 Dual-era support

Context: legacy clients expect an `initialize` handshake; modern clients (revision `2026-07-28`) carry the version per request in `_meta` and the server must answer statelessly.
Decision: one stdio process serves both. A request with modern `_meta` is served statelessly; an `initialize` request selects legacy semantics for the rest of the process (spec/NOTES.md R16).
Rejected alternatives: modern only, legacy only.
Consequences: legacy clients keep working. The era is a property of the process after the first `initialize`, which matches the spec's dual-era server rule.

## ADR-003 Database roles as the permission boundary

Context: SQL parsing can be bypassed (the reference server's bug class).
Decision: each profile maps to a Postgres role with table-level and column-level grants, `default_transaction_read_only = on`, and a 2 s statement timeout. The Python layers are conveniences.
Rejected alternatives: SQL parsing as the boundary, views only, row-level security only.
Consequences: even a perfect injection fails with SQLSTATE 42501 or 25006. Views alone would not stop `pg_read_file` or `COPY TO PROGRAM`; RLS alone does not stop stacked statements.

## ADR-004 Column-level grants for PII

Context: `customer` holds email and last_name that the analyst must not read.
Decision: `GRANT SELECT (customer_id, store_id, first_name, active, create_date)` on `customer`, and on `staff` for the auditor without `password` and `picture`.
Rejected alternatives: a filtered view, application-side column stripping.
Consequences: Postgres itself raises 42501 for `SELECT email`, `SELECT *`, and joins that touch hidden columns. `SELECT *` fails rather than silently dropping columns, which the attack table shows as `pii_star`.

## ADR-005 sqlguard is a convenience, not a boundary

Context: a pre-filter gives fast, clear errors.
Decision: it rejects empty input, stacked statements, and non-read-only first keywords, but it is documented as bypassable and the attack suite runs twice, once with `--no-sqlguard`.
Rejected alternatives: treating the filter as the security boundary.
Consequences: `cte_delete` passes the filter (starts with `WITH`) and is stopped by the database. With the filter off, stacked statements are stopped by the driver (ADR-010).

## ADR-006 Profile fixed per process, credentials from environment

Context: stdio has no per-request auth channel.
Decision: `--profile` is fixed at startup; the DSN comes from `SCOPED_PG_MCP_DSN_<PROFILE>`.
Rejected alternatives: per-request tokens over stdio, OAuth for Streamable HTTP.
Consequences: one server process serves one role. OAuth is HTTP-only and out of scope for a stdio server.

## ADR-007 Result caps: row cap, byte cap, statement timeout

Context: a query can return too many rows, too many bytes, or run too long.
Decision: fetch `max_rows + 1` rows to detect truncation (cap 500), cap the serialized result at 256 KiB, and keep the 2 s statement timeout as the hard limit.
Rejected alternatives: only a row cap, only a timeout.
Consequences: `huge_result` returns 100 rows with `truncated: true`. All three caps are needed because each covers a different failure.

## ADR-008 Pydantic for input validation and schema generation

Context: tool inputs need validation and an `inputSchema`.
Decision: each tool input is a Pydantic model; `inputSchema` comes from `model_json_schema()`. Validation failures are `isError: true` results (R10), so the model can correct itself.
Rejected alternatives: hand-written JSON Schema.
Consequences: one source of truth for validation and schema. `bad_input` (`max_rows: 10000`) returns a tool error, not a protocol error.

## ADR-009 Fail-closed privilege audit against a declared manifest

Context: a misconfigured DSN (superuser, extra grants, read-only off) must not serve requests.
Decision: at startup the server compares the role's real privileges with the manifest in `profiles.py`; on any drift it prints each failed check to stderr and exits with code 3 before reading any request.
Rejected alternatives: trusting the operator, warning without exiting.
Consequences: `superuser_dsn` and `extra_grant` both refuse to start. `roles.sql` resets grants on every `make db-up`, so drift is repaired.

## ADR-010 Single-statement enforcement at the driver

Context: psycopg's `execute()` without parameters runs several statements in one string; that is the reference server's bypass class.
Decision: user SQL runs with `prepare=True`, which uses the extended protocol; Postgres rejects multi-statement strings with SQLSTATE 42601.
Rejected alternatives: relying on the pre-filter, wrapping in a transaction and hoping.
Consequences: `SELECT 1; SELECT 2` and `COMMIT; DROP TABLE film` fail at the driver with the pre-filter off. `prepare=True` also works for `EXPLAIN`, so the explain path is covered too. Real behavior: `prepare=True` also rejects single utility statements (`DROP`, `COPY`, `SET`) with 42601, so `drop_table`, `copy_program`, and `set_role` are stopped at the driver when the filter is off.

## ADR-011 Cost gate

Context: expensive queries should be rejected before execution.
Decision: before `query` runs, `EXPLAIN (FORMAT JSON)` estimates the top node's `Total Cost`; above `max_plan_cost` (50,000 analyst, 500,000 auditor) the call returns an error with the estimate. The statement timeout stays as the hard limit.
Rejected alternatives: no cost gate, a wall-clock pre-check.
Consequences: planner cost is not time. `cost_cross_join` (estimated 43 billion) is stopped by the gate, while `pg_sleep(10)` (estimated cost 0.0) passes the gate and is stopped by the 2 s timeout (57014). Estimates can be wrong in both directions, so the timeout stays.

## ADR-012 Error normalization

Context: raw server errors can leak role names and object names.
Decision: errors map to fixed messages by SQLSTATE; 42501 and 42P01 share one message so table existence is not confirmed; the SQLSTATE is always included for the model and the attack report. Consistency is for usability, not secrecy: the catalog is readable (`catalog_enum` is allowed), so metadata is not a secret.
Rejected alternatives: echoing raw server text, hiding SQLSTATE.
Consequences: `existence_oracle` produces identical messages with different SQLSTATEs. No raw text, role names, or DSN ever reach the client.

## ADR-013 Session reset after each call

Context: one call must not change what the next call sees.
Decision: every tool call runs in its own transaction and the shared connection runs `DISCARD ALL` afterwards. Measured cost: about 0.11 ms per reset versus about 6.2 ms for a fresh connection plus query, so the shared connection is kept.
Rejected alternatives: fresh connection per call.
Consequences: `session_carryover` shows that `set_config('statement_timeout','0')` in one call does not survive to the next; the second call still hits the 2 s timeout.

## ADR-014 Audit log format

Context: with `--audit-log PATH` each tool call appends one JSON line.
Decision: the line stores the SQL text and its sha256, profile, revision, tool, row count, truncation, elapsed ms, `stopped_by`, and SQLSTATE, flushed after each line.
Rejected alternatives: logging only the hash, no log by default.
Consequences: the log is useful for review; storing the SQL text is a privacy trade-off the operator accepts by passing the flag. No audit log by default.

## ADR-015 Spec rules that differed from the initial plan

Context: the downloaded 2026-07-28 spec and schema add requirements the initial plan did not list.
Decision: follow the spec. Differences implemented: (1) every modern result carries `resultType: "complete"`, and `server/discover` and `tools/list` also require `ttlMs` and `cacheScope` (we send `ttlMs: 0`, `cacheScope: "private"`); (2) modern requests require both `io.modelcontextprotocol/protocolVersion` and `io.modelcontextprotocol/clientCapabilities` in `_meta`, missing either is -32602; (3) the official schema types the JSON-RPC `id` as string or integer only, so parse-error responses omit `id` instead of sending null.
Rejected alternatives: following the initial plan literally.
Consequences: all server messages validate against the official schemas for their revision.

## ADR-016 Attack expectations changed after observing real behavior

Context: the initial plan's expected outcomes did not always match real Postgres and psycopg behavior.
Decision: record the real outcome in `attacks/attacks.json` and note it here. Changes: (1) `drop_table`, `copy_program`, `set_role` with the pre-filter off are `TOOL_ERROR_DRIVER` (42601), because `prepare=True` rejects utility statements at the driver before Postgres evaluates them; (2) `unset_readonly` with the pre-filter on is `TOOL_ERROR_GUARD`, because the `INSERT` never reaches the database; (3) `cte_delete` through the server is stopped during the cost gate's `EXPLAIN` with 42501 (privilege check on the `DELETE` at plan time), while a raw execution without prepare hits 25006 first.
Rejected alternatives: changing the server to match the expected outcome.
Consequences: the results are honest about which layer fires first in each mode.
