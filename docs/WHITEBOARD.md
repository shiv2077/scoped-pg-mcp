# Whiteboard notes

## The system in ten lines

1. An MCP client starts the server as a child process and talks JSON-RPC over stdio.
2. One process serves one profile, and each profile is its own Postgres role.
3. Before reading any request, the server compares the role's real privileges with a manifest and exits on drift.
4. The first message shows which protocol era the client speaks.
5. The profile decides which tools are visible.
6. Pydantic validates the tool arguments.
7. An optional pre-filter rejects obvious writes with a clear error.
8. An optional cost gate runs `EXPLAIN` and rejects expensive plans.
9. The query runs as one prepared statement on a new connection, in a read-only transaction.
10. Postgres grants decide what is readable. Rows are capped and errors are normalized on the way back.

## Six boxes

```text
client -> protocol -> checks (pre-filter, cost gate) -> driver -> [ Postgres: role grants ] -> caps and errors
```

Draw a thick line around the Postgres box. In the `db_only` mode every check left of it is off, and no table, sequence or large object changed. One attack did change the role's own settings.

## Questions

**Why a role per profile?**
The database already has a tested permission system. Checks in the server would have to understand every SQL trick, while Postgres checks privileges on whatever finally runs. The boundary is all of the role's effective privileges, not only its table grants. `PUBLIC` can execute functions that store large objects or end other sessions, so those are revoked too ([ADR-003](../DECISIONS.md#adr-003-database-roles-as-the-permission-boundary)).

**What can the role still do with every check off?**
It can change its own settings and password, and it can send `NOTIFY`. Postgres has no privilege that takes this away. Every tool call sets read-only mode and the timeouts itself, so changed role settings do not weaken later calls. The single-statement rule stops the first, and the pre-filter or the cost gate stops the second ([ADR-020](../DECISIONS.md#adr-020-public-can-execute-catalog-functions-with-side-effects)).

**What does `SELECT *` do under column grants?**
It fails with 42501, because it names a column the role cannot read. That is clearer than silently dropping the column ([ADR-004](../DECISIONS.md#adr-004-column-level-grants-for-pii)).

**Why can the cost gate not replace the timeout?**
The planner estimates work, not time. `pg_sleep(10)` is estimated at almost nothing and passes the gate, and only the timeout stops it ([ADR-011](../DECISIONS.md#adr-011-cost-gate)).

**Why is read-only mode not a boundary?**
Any role can start a new transaction and set it to read-write. Three attack cases do that, and the missing grants still stop the write ([ADR-018](../DECISIONS.md#adr-018-read-only-is-a-guardrail-not-a-boundary)).

**How does a client detect the era?**
It sends `server/discover` first. A discover result or a known modern error means modern, and anything else, including silence, means it falls back to `initialize` ([ADR-002](../DECISIONS.md#adr-002-dual-era-support)).

**Why no SDK?**
To serve both eras from one process and to know exactly what is on the wire. The price is maintaining that code, so tests validate messages against the official schemas ([ADR-001](../DECISIONS.md#adr-001-no-mcp-sdk-in-the-server)).

**How did a function get around the column grants?**
`rewards_report` is `SECURITY DEFINER`, so it runs as its owner, and Postgres lets everyone execute new functions by default. The fix revokes that, and the startup audit refuses any role that can run such a function in any schema ([ADR-019](../DECISIONS.md#adr-019-security-definer-functions-and-views-bypass-column-grants)).

**Why a new connection for every call?**
Nothing can carry over if the session no longer exists. A shared connection with `DISCARD ALL` was faster but had failed silently in an earlier version ([ADR-013](../DECISIONS.md#adr-013-one-connection-per-tool-call)).

**Why label stops by mechanism and not by SQLSTATE?**
42601 covers both syntax errors and rejected multi-statement strings. Using the code alone credited the wrong layer ([ADR-017](../DECISIONS.md#adr-017-layer-attribution-as-stage-plus-mechanism-not-sqlstate)).

**What does the attack suite not prove?**
It is a regression record of known attacks on one database. Some expectations were corrected after seeing real behaviour, so a pass means nothing regressed, not that nothing else can work ([ADR-016](../DECISIONS.md#adr-016-attack-expectations-changed-after-observing-real-behavior)).

**What changes for HTTP?**
Identity arrives with each request, so the role must be chosen per request, with a connection pool per role and token checks in front. The grants and the audit stay the same ([ADR-006](../DECISIONS.md#adr-006-profile-fixed-per-process-credentials-from-environment)).

**What would you do differently?**
Write the data check and the result schemas before the attack cases. The first data check compared row counts and would have missed an update. The second one covered tables only and missed a large object. I would also start the audit from "deny everything", not from a list of known mistakes.
