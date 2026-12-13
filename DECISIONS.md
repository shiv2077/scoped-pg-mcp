# DECISIONS

ADRs in the format Context, Decision, Rejected alternatives, Consequences.

## ADR-001 No MCP SDK in the server

Context: the protocol layer could be delegated to the official Python SDK or FastMCP.
Decision: the server and client are written from the raw JSON-RPC and the downloaded specification. The official `mcp` SDK is used only in tests, as an independent client; `tests/test_no_sdk_in_src.py` fails if `src/` imports it.
Rejected alternatives: official Python SDK, FastMCP.
Consequences: we own the protocol layer and can support both revisions on one stdio process. The cost is maintaining the wire code, mitigated by validating every server message against the official JSON schemas in tests.

## ADR-002 Dual-era support

Context: legacy clients expect an `initialize` handshake; modern clients (revision `2026-07-28`) carry the version per request in `_meta` and the server must answer statelessly.
Decision: one stdio process serves both. A request with modern `_meta` is served statelessly; after an `initialize` request, requests without that `_meta` are served as legacy (spec/NOTES.md R16).
Rejected alternatives: modern only, legacy only.
Consequences: legacy clients keep working, and both eras can share one process, which the specification allows. An earlier version served every request after `initialize` as legacy, although the specification says that "a request carrying modern per-request `_meta` is served statelessly".

## ADR-003 Database roles as the permission boundary

Context: SQL parsing can be bypassed (the reference server's bug class).
Decision: each profile maps to a Postgres role with table-level and column-level grants, `default_transaction_read_only = on`, and a 2 s statement timeout. The Python layers are conveniences.
Rejected alternatives: SQL parsing as the boundary, views only, row-level security only.
Consequences: the boundary is the role's effective privileges, and these include everything that PUBLIC may do by default. Table and column grants alone are not enough: PUBLIC can execute catalog functions that store data or end other sessions, so `roles.sql` revokes them (ADR-020). That revoke changes every role in the database. In a real deployment, use a dedicated database or a replica, or first grant those functions back to the roles that need them. Two actions stay outside this boundary, because Postgres offers no privilege for them: a role can change its own settings and password, and it can send `NOTIFY`. Views alone would not stop `pg_read_file` or `COPY TO PROGRAM`; RLS alone does not stop stacked statements.

## ADR-004 Column-level grants for PII

Context: `customer` holds email and last_name that the analyst must not read.
Decision: `GRANT SELECT (customer_id, store_id, first_name, active, create_date)` on `customer`, and on `staff` for the auditor without `password` and `picture`.
Rejected alternatives: a filtered view, application-side column stripping.
Consequences: Postgres itself raises 42501 for `SELECT email`, `SELECT *`, and joins that touch hidden columns. `SELECT *` fails rather than silently dropping columns, which the attack table shows as `pii_star`.

## ADR-005 sqlguard is a convenience, not a boundary

Context: a pre-filter gives fast, clear errors.
Decision: it rejects empty input, stacked statements, and non-read-only first keywords, but it is documented as bypassable and the attack suite runs in five modes, four of them with `--no-sqlguard` (ADR-017).
Rejected alternatives: treating the filter as the security boundary.
Consequences: the filter skips literals, quoted identifiers, dollar quotes and nested comments, so it refuses less valid SQL than before, but it is still not a parser. `cte_delete` passes the filter (starts with `WITH`) and is stopped by the database. With the filter off, stacked statements are stopped by the driver (ADR-010).

## ADR-006 Profile fixed per process, credentials from environment

Context: stdio has no per-request auth channel.
Decision: `--profile` is fixed at startup; the DSN comes from `SCOPED_PG_MCP_DSN_<PROFILE>`.
Rejected alternatives: per-request tokens over stdio, OAuth for Streamable HTTP.
Consequences: one server process serves one role. OAuth is HTTP-only and out of scope for a stdio server.

## ADR-007 Result caps: row cap, byte cap, statement timeout

Context: a query can return too many rows, too many bytes, or run too long.
Decision: fetch `max_rows + 1` rows to detect truncation (cap 500), drop rows from the end until the whole message fits 256 KiB, and keep the 2 s statement timeout as the hard limit.
Rejected alternatives: only a row cap, only a timeout.
Consequences: `huge_result` returns 100 rows with `truncated: true`. All three caps are needed because each covers a different failure. The byte cap covers the message as sent, in which the payload appears twice, and it applies to every tool. Lists get shorter and say `truncated`. A plan cannot be shortened, so it becomes an error. 1 KiB of the cap is kept for the envelope, so only a request id longer than that could push a message over it. None of these limits bounds memory. Both caps apply after the driver has buffered the result, and one cheap query can return one huge value: `SELECT repeat('x', 200000000)` is estimated at 0.01, and the server peaked at 623 MB (`results/memory.json`). An operator who needs a bound should limit the memory of the process.

## ADR-008 Pydantic for input validation and schema generation

Context: tool inputs need validation and an `inputSchema`.
Decision: each tool input is a Pydantic model; `inputSchema` comes from `model_json_schema()`. Validation failures are `isError: true` results (R10), so the model can correct itself.
Rejected alternatives: hand-written JSON Schema.
Consequences: one source of truth for validation and schema. `bad_input` (`max_rows: 10000`) returns a tool error, not a protocol error.

## ADR-009 Fail-closed privilege audit against a declared manifest

Context: a misconfigured DSN (superuser, extra grants, read-only off) must not serve requests.
Decision: at startup the server compares the role's real privileges with the manifest in `profiles.py`; on any drift it prints each failed check to stderr and exits with code 3 before reading any request.
Rejected alternatives: trusting the operator, warning without exiting.
Consequences: `superuser_dsn` and `extra_grant` both refuse to start. The audit denies by default. It reads the access lists of every relation, column and schema outside the system schemas, and of the database, for the role and for PUBLIC, and any privilege that the manifest does not declare is drift. It also refuses role attributes, role membership, a changed read-only default or timeout, ownership of any object, direct grants on system objects, SECURITY DEFINER routines, and the catalog functions of ADR-020. Each failure carries a stable check ID, and `results/privilege_audit.json` records the exit code per drift. The earlier audit looked for known mistakes in the `public` schema and missed most of the drifts added since (`results/audit_before.json`). The audit runs once, at startup. It does not see grants to PUBLIC on system objects, apart from the functions of ADR-020. `roles.sql` resets grants on every `make db-up`, so drift is repaired.

## ADR-010 Single-statement enforcement at the driver

Context: psycopg's `execute()` without parameters runs several statements in one string; that is the reference server's bypass class.
Decision: user SQL runs with `prepare=True`, which uses the extended protocol; Postgres rejects multi-statement strings with SQLSTATE 42601 and the message "cannot insert multiple commands into a prepared statement".
Rejected alternatives: relying on the pre-filter, wrapping in a transaction and hoping.
Consequences: measured in the ablation matrix, `driver/multi_statement` is the stop only in `no_guard_no_cost` (12 cases). In `no_guard` the cost gate's `EXPLAIN` prefix rejects the stacked string first (`cost_gate/multi_statement` or `cost_gate/syntax_error`), so the driver is the second line, not the first. In `db_only` the stacked string runs and Postgres stops the write, but read-only is only a guardrail: see ADR-018. `prepare=True` also works for `EXPLAIN`, so the explain path is covered; a single utility statement under `prepare=True` reaches Postgres and fails with 25006 (`execute/db_read_only`), not at the driver.

## ADR-011 Cost gate

Context: expensive queries should be rejected before execution.
Decision: before `query` runs, `EXPLAIN (FORMAT JSON)` estimates the top node's `Total Cost`; above `max_plan_cost` (50,000 analyst, 500,000 auditor) the call returns an error with the estimate. The statement timeout stays as the hard limit.
Rejected alternatives: no cost gate, a wall-clock pre-check.
Consequences: planner cost is not time. `cost_cross_join` (estimated 43 billion) is stopped by `cost_gate/over_cap`, while `pg_sleep(10)` (estimated cost 0.01) passes the gate and is stopped by the 2 s timeout (`execute/db_timeout`, 57014). Estimates can be wrong in both directions, so the timeout stays. Measured side effect: because the gate prepends `EXPLAIN (FORMAT JSON)`, utility statements (`DROP`, `COMMIT`, `COPY`, `SET`) fail in the gate with a 42601 syntax error before execution; the suite credits these as `cost_gate/syntax_error`, and with the gate off (`no_guard_no_cost`) single utility statements reach Postgres and fail as `execute/db_read_only` (25006).

## ADR-012 Error normalization

Context: raw server errors can leak role names and object names.
Decision: errors map to fixed messages by SQLSTATE; 42501 and 42P01 share one message so table existence is not confirmed; the SQLSTATE is always included for the model and the attack report. Consistency is for usability, not secrecy: the catalog is readable (`catalog_enum` is allowed), so metadata is not a secret.
Rejected alternatives: echoing raw server text, hiding SQLSTATE.
Consequences: `existence_oracle` produces identical messages with different SQLSTATEs. No raw text, role names, or DSN appear in a protocol message. Startup failures do print the connection error to stderr, for the operator.

## ADR-013 One connection per tool call

Context: one call must not change what the next call sees.
Decision: every tool call opens its own connection and closes it afterwards. No session setting, temporary object, or open transaction can outlive the call. Measured on localhost (`scripts/bench_reset.py`, `results/session_reset.json`), the median call takes 7.5 ms with a fresh connection, 0.11 ms on a shared connection, and 0.28 ms on a shared connection followed by `DISCARD ALL`.
Rejected alternatives: one shared connection with `DISCARD ALL` after each call. It is faster, but it has to be correct on every path, and an earlier version was not: psycopg had opened a transaction, so `DISCARD ALL` failed with 25001, the error was swallowed, and the connection was silently replaced. Run outside a transaction, `DISCARD ALL` also drops prepared statements that psycopg's cache still refers to, so the next repeated query fails with 26000.
Consequences: the cost is a connection setup per call, which is small next to a model's turn but grows with network distance to the database. `session_carryover` shows that `set_config('statement_timeout','0')` in one call does not survive to the next, and a test checks that consecutive calls run on different backend processes.

## ADR-014 Audit log format

Context: with `--audit-log PATH` each tool call appends one JSON line.
Decision: the line stores the SQL text and its sha256, the requested table, profile, revision, tool, row count, truncation, elapsed ms, `stopped_by`, and SQLSTATE, flushed after each line.
Rejected alternatives: logging only the hash, no log by default.
Consequences: refused and invalid calls are logged with their arguments too. A new log file has mode 0600. If the log cannot be opened, the server exits with code 2. If a line cannot be written, the client gets -32603 instead of the result, although the query ran, so no data leaves without a log line. The log is useful for review; storing the SQL text is a privacy trade-off the operator accepts by passing the flag. No audit log by default.

## ADR-015 Spec rules that differed from the initial plan

Context: the downloaded 2026-07-28 spec and schema add requirements the initial plan did not list.
Decision: follow the spec. Differences implemented: (1) every modern result carries `resultType: "complete"`, and `server/discover` and `tools/list` also require `ttlMs` and `cacheScope` (we send `ttlMs: 0`, `cacheScope: "private"`); (2) modern requests require both `io.modelcontextprotocol/protocolVersion` and `io.modelcontextprotocol/clientCapabilities` in `_meta`, missing either is -32602; (3) the official schema types the JSON-RPC `id` as string or integer only, so parse-error responses omit `id` instead of sending null; (4) `server/discover` and the -32022 error list only `2026-07-28`. The specification says the client should choose a version from that list for its next requests, and this server accepts only that version in `_meta`. The specification's own example lists a legacy version as well, so this is our reading and not a quoted rule. `2025-11-25` is reached through `initialize`.
Rejected alternatives: following the initial plan literally.
Consequences: all server messages validate against the official schemas for their revision, both as JSON-RPC messages and as the result type of their method. Checked against both schema files on 2026-12-12: `RequestId` is `["string", "integer"]` in both `2026-07-28` and `2025-11-25`, `id: null` fails validation in both, and omitting `id` is valid in both, so the omit-when-unknown behavior is correct for either revision.

## ADR-016 Attack expectations changed after observing real behavior

Context: the initial plan's expected outcomes did not always match real Postgres and psycopg behavior.
Decision: record the real stage/mechanism in `attacks/attacks.json` and note it here. Changes from the first report: (1) with the pre-filter off, `stacked_commit`, `stacked_delete`, `drop_table`, `copy_program`, and `set_role` were first credited to the driver on SQLSTATE 42601 alone, but the cost gate's `EXPLAIN (FORMAT JSON)` prefix rejects them first as `cost_gate/syntax_error` or `cost_gate/multi_statement` (42601); the driver's `driver/multi_statement` only fires in `no_guard_no_cost`; (2) single utility statements under `prepare=True` are not driver errors at all: `DROP TABLE film` executes far enough to fail as `execute/db_read_only` (25006); (3) `cte_delete` is `cost_gate/db_permission` (42501) at plan time when the cost gate is on, and `execute/db_read_only` (25006) when only Postgres is left; (4) `unset_readonly` is `guard/guard_reject` in all_on and `db_permission`/`db_read_only` with the filter off; (5) the bypass cases: `stacked_commit_valid_first` and `stacked_commit_insert` follow the stacked-commit path in every mode, `explain_stacked` is `driver/multi_statement` when the driver is on and `execute/db_read_only` in db_only, `explain_analyze_smuggle` is `execute/db_other` (42601 syntax error at the smuggled paren) in every unfiltered mode, and `begin_rw` is `execute/db_other` (25001) in db_only; (6) `txn_rw_insert` and `txn_rw_drop` are `execute/db_permission` (42501) in db_only, proving the write boundary is grants and ownership, while `ro_off_insert` and `ro_off_drop` stop at `execute/db_read_only` (25006) in db_only without attempting the write (ADR-018); (7) `set_role` first named a role that does not exist, so it failed with 22023 and proved nothing about role switching. It now names the real role `scoped_auditor` and is `execute/db_permission` (42501) wherever the statement reaches Postgres; (8) seven cases were added with ADR-020. Their expectations were recorded from a run after the revoke. Before it, `lo_write_txn` was `execute/allowed` in `no_guard_no_driver` and `db_only`, `lo_write_single` was `execute/db_read_only` (25006) in every mode, and `advisory_lock`, `notify` and `wal_message` were `execute/allowed` in every mode. `notify_command` and `alter_own_role` still succeed where the matrix says `execute/allowed`.
Rejected alternatives: changing the server to match the expected outcome.
Consequences: the results are honest about which layer fires first in each mode.

## ADR-017 Layer attribution as stage plus mechanism, not SQLSTATE

Context: Postgres uses SQLSTATE 42601 both for "cannot insert multiple commands into a prepared statement" and for ordinary syntax errors, and the cost gate's `EXPLAIN` prefix turns utility statements into 42601 syntax errors. Attributing stops by SQLSTATE alone credited several cases to the wrong layer, and a single flat label could not distinguish "the cost gate stopped it" from "Postgres stopped it while the cost gate's EXPLAIN was running".
Decision: every stop is recorded as two fields. `stage` is where in the pipeline the stop happened: guard, validation, cost_gate, driver, execute, protocol, startup. `mechanism` names the actual cause: guard_reject, validation, hidden_tool, hidden_object, over_cap, syntax_error, multi_statement (matched on the "multiple commands" text inside the server), db_permission, db_read_only, db_timeout, db_other, allowed, protocol_error, refused_start. Examples: a stacked string rejected by `prepare=True` is `driver/multi_statement`; an error raised by Postgres while the cost gate's EXPLAIN executes a stacked write is `cost_gate/db_read_only`; a privilege failure at plan time is `cost_gate/db_permission` with `plan_time: true`; an execution-time privilege failure is `execute/db_permission`. The raw server text is never returned to the client; error normalization is unchanged.
Rejected alternatives: classifying by SQLSTATE only, or by a single flat label.
Consequences: the ablation matrix in RESULTS.md shows `stage/mechanism` in every cell and counts per mechanism per mode, and every 42601 cell carries its mechanism label. The cost gate's `EXPLAIN` is a second execution path: with the driver off (`no_guard_no_driver`), `--no-driver-single-statement` also switches the gate's EXPLAIN to a plain execute, so a stacked string can run inside the gate's EXPLAIN. It runs inside the same read-only transaction as `query` and the connection is closed after the call, so it adds no new exposure; the suite records the resulting 25006/25001 stops as `cost_gate/db_read_only` and `cost_gate/db_other`.

## ADR-018 Read-only is a guardrail, not a boundary

Context: any non-superuser can run `SET default_transaction_read_only = off` or `SET TRANSACTION READ WRITE`.
Decision: the role's effective privileges are the boundary, including ownership and what PUBLIC may do; the read-only default is a guardrail. New cases prove it: `txn_rw_delete`, `txn_rw_insert`, and `txn_rw_drop` each run `BEGIN; SET TRANSACTION READ WRITE; <write>` after a `COMMIT`, so read-only is genuinely off for the write, and Postgres stops the write as `execute/db_permission` (42501) in db_only because the roles hold no write grants and own nothing. `ro_off_single_call` shows that a `SET` in one call does not reach the next, because each call has its own connection (the later `DELETE` still hits 25006 in db_only). The startup audit also refuses to start when `default_transaction_read_only` is off for the role.
Rejected alternatives: treating the read-only setting as the write boundary.
Consequences: even if read-only is switched off, writes to tables fail with 42501 because the roles hold no write grants and own nothing. This did not hold for large objects until ADR-020, and it does not hold for the role's own settings. Note the limit of the `ro_off_insert` and `ro_off_drop` cases: their mid-string `SET default_transaction_read_only = off` only affects later transactions, so the current implicit transaction stays read-only and they stop at `execute/db_read_only` (25006) in db_only without ever attempting the write. They do not test the privilege boundary; the `txn_rw_*` cases do.

## ADR-019 SECURITY DEFINER functions and views bypass column grants

Context: EXECUTE on functions is granted to PUBLIC by default, and a SECURITY DEFINER function runs with its owner's privileges. In the pinned pagila schema, `pg_proc` for schema public lists 10 functions, all owned by postgres and all executable by the analyst role before the fix; 0 procedures. Exactly one is SECURITY DEFINER: `public.rewards_report(integer, numeric)`, which returns `SETOF customer` and therefore exposes every customer column, including `email`, to any caller with EXECUTE. Checked via `pg_class.reloptions`: none of the 8 views in public (`customer_list`, `staff_list`, and others) has `security_invoker=true`, so they all run with the view owner's privileges (the PG17 default). The analyst's `SELECT * FROM customer_list` therefore fails with 42501 `permission denied for view customer_list` because of the missing grant on the view itself, not because of column grants through the view. Consequence: granting a view to a profile would expose whatever the view's owner can read, so the audit's view check matters.
Decision: revoke EXECUTE on all functions and procedures in public from PUBLIC and from the profile roles, set global default privileges so owner-created routines start revoked (a per-schema revoke would have no effect, because PUBLIC's EXECUTE is a global default), grant EXECUTE back nowhere (no profile needs a pagila function), and extend the startup audit to refuse to start if the role can execute a SECURITY DEFINER routine in any schema, or holds any privilege on a view. The first version of the view check searched the view definition for denied column names. It missed a column grant on a view and a view over a view, so it was replaced: no profile declares a view, and an undeclared privilege is drift (ADR-009).
Rejected alternatives: leaving PUBLIC EXECUTE and filtering queries, granting EXECUTE selectively without auditing definer functions.
Consequences: before the fix, `secdef_pii` was stopped only by `db_read_only` (25006, the function's temp table fails in a read-only transaction) in every mode (`cost_gate/db_read_only` where the gate's EXPLAIN ran it, `execute/db_read_only` otherwise). After the fix, `secdef_pii` and `secdef_pii_ro_off` fail with `db_permission` (42501) in every mode (`cost_gate/db_permission` at plan time with the gate on, `execute/db_permission` in db_only), and `view_pii` fails with 42501 `permission denied for view` throughout because the analyst holds no grant on the views themselves; no Pagila view is `security_invoker`, so granting one would expose whatever its owner can read, which is why the startup audit refuses any view privilege. The audit tests cover both new refusals.

Before-fix evidence (tests/test_secdef_regression.py, recorded in RESULTS.md): with EXECUTE restored to PUBLIC, a direct analyst connection running `BEGIN; SET TRANSACTION READ WRITE; SELECT email FROM public.rewards_report(0, 0) LIMIT 3; ROLLBACK` got SQLSTATE P0001, raised by the function's own sanity check (`min_monthly_purchases` must be > 0), not by any security layer. A valid-argument probe `rewards_report(1, 0.01)` in a read-write transaction executed fully with the owner's privileges (the temp table was created and the owner-privilege reads ran) and returned 0 rows: no email values came back, because the function looks only at the calendar month three months before the current date, while the pinned Pagila payments run from January to July 2022. The same valid-argument call in a read-only transaction failed with 25006. So no emails were returned with this dataset, but the leak was real and latent: pre-fix, the only thing stopping a SECURITY DEFINER function that returns `SETOF customer` (email included) was the read-only guardrail, and any matching rows would have exposed email. In the same restored state the startup privilege audit refused to start the server (exit code 3). After the fix the direct read-write call fails with 42501, the audit exits 0, and the revoke is confirmed in the finally block.

## ADR-020 PUBLIC can execute catalog functions with side effects

Context: a review of the code ran `SELECT 1; COMMIT; BEGIN; SET TRANSACTION READ WRITE; SELECT lo_from_bytea(0, 'persisted'); COMMIT` as the analyst with the pre-filter and the single-statement rule off. It stored a large object, although the role has no write grant, and the data check did not notice. Postgres lets PUBLIC execute most functions in `pg_catalog`, and no table grant covers them. With every layer on, the analyst could also end another session of its role, take advisory locks, notify listeners and write to the write-ahead log.
Decision: review every function in `pg_catalog` that PUBLIC can execute and that is not immutable. Revoke EXECUTE from PUBLIC on those that reach beyond the caller's own session: large objects, `pg_terminate_backend`, `pg_cancel_backend`, advisory locks, `pg_notify`, `pg_logical_emit_message`, `pg_export_snapshot`, `pg_current_xact_id` and `txid_current`. The list stands in `db/roles.sql` and in `db.py`, and a test keeps the two equal. The startup audit fails with `catalog_side_effect` if the role can execute any of them. `results/catalog_functions.json` records the reviewed functions, and a test fails if the server offers one that is not in it. The data check now covers sequences, large objects and roles. Sessions of one role could also read each other's query text, so the profile roles run with `track_activities = off`, which only a superuser can change.
Rejected alternatives: relying on the single-statement rule, because then a check in the server would be the boundary. Revoking EXECUTE on everything in `pg_catalog`, because ordinary queries need most of it. One role per client, because that moves the work to the operator. It is still the better choice where clients must not affect each other at all.
Consequences: the attack now fails with 42501 in every mode where it reaches Postgres (`results/catalog_regression.json`), and a session can no longer end another one (`results/peer_isolation.json`). The revoke affects every role in the database, so an application that uses advisory locks, `pg_notify` or large objects there needs explicit grants. Administrators do not see the query text of these roles in `pg_stat_activity` either, so they need the audit log. Functions are revoked per database, which is enough because a tool call cannot leave the database of its connection.
Two actions cannot be revoked. `alter_own_role` switches off the role's own read-only default in `no_guard_no_driver` and `db_only`, and the same path can change the role's password or default privileges. `notify_command` sends `NOTIFY` in `no_guard_no_cost` and `db_only`. The default mode stops both. The single-statement rule is therefore the last layer against `alter_own_role`, because a single `ALTER ROLE` statement fails in the read-only transaction (25006). A changed read-only default also ends the next start, but a changed password is not detected. It locks the server out until the operator resets it.
Changed role settings used to apply to every later call of a running server. Each tool call now sends `default_transaction_read_only`, `statement_timeout` and `idle_in_transaction_session_timeout` as startup options, which override the settings of the role. Options in the DSN still apply, but they cannot override these three. The limits come from the profile, so a shorter `statement_timeout` on the role no longer has an effect. The audit connects without these options, because it has to see the role's own settings. This does not protect the password, other settings such as `work_mem`, or other applications that use the role. It does not make read-only mode a boundary either (ADR-018). A connection pooler that rejects the `options` startup parameter will refuse the connection.
