# scoped-pg-mcp

[![ci](https://github.com/shiv2077/scoped-pg-mcp/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/shiv2077/scoped-pg-mcp/actions/workflows/ci.yml)

An agent with database access is one prompt injection away from writing data. The reference Postgres MCP server ran queries in a read-only transaction, and [Datadog showed](https://securitylabs.datadoghq.com/articles/mcp-vulnerability-case-study-SQL-injection-in-the-postgresql-mcp-server/) that a query starting with `COMMIT` escaped it.

scoped-pg-mcp is a stdio MCP server for Postgres, written from the raw protocol without an SDK. Each permission profile is its own Postgres role, so the database still protects the stored data when every check in the server is switched off.

<!-- headline:start -->
**46 attack cases, 5 ablation modes, 0 changes to stored data.** With every server-side check off, Postgres alone stopped 36 cases. Of the other 10, 6 never reach user SQL and 2 are allowed by design. **The last 2 succeed:** a Postgres role can always change its own settings, and it can always send `NOTIFY`. The default mode stops both.
<!-- headline:end -->

Every case is in [RESULTS.md](RESULTS.md), every decision with its rejected alternative is in [DECISIONS.md](DECISIONS.md), and every known weakness with its status is in [docs/REVIEW.md](docs/REVIEW.md).

![Request path, with role grants as the security boundary](docs/system_design.svg)

## How it works

1. The MCP client starts the server and sends one JSON-RPC message per line over stdio.
2. Era detection looks at each request. Metadata with a protocol version means modern. After `initialize`, all other requests are legacy.
3. Dispatch routes the method. Each tool call is recorded in the optional audit log, including refused ones.
4. The profile gate refuses tools that the profile does not list.
5. Pydantic validates the arguments.
6. The sqlguard pre-filter rejects empty, stacked and non-read-only statements.
7. The cost gate runs `EXPLAIN` and refuses plans over the profile's limit.
8. The driver sends the query as a single prepared statement on a new connection.
9. Postgres opens a read-only transaction, which is a guardrail.
10. The role's effective privileges decide what the query may touch. This is the boundary.
11. Rows and bytes are capped, errors are normalized, and the response returns through stdio.

Before any of this, the startup privilege audit compares the role with its manifest and exits with code 3 on drift.

## Threat model

| Item | Assumption | What it drives |
|---|---|---|
| Attacker | Model output or injected content controls every tool call and its SQL | No check may depend on the SQL being honest |
| Assets | Table data, and personal data columns such as `customer.email` | Grants per table and per column |
| Trusted | The operator who creates roles, Postgres itself but not its default privileges, the local machine | `roles.sql` revokes side effects that `PUBLIC` gets by default, and a startup audit checks the setup for mistakes |
| Transport | stdio, one profile per process | Credentials come from the environment, not from a request |
| Out of scope | A compromised Postgres, a malicious operator, HTTP and OAuth, secrecy of table names | `pg_catalog` stays readable |

## Profiles and tools

A profile is fixed when the process starts. Its grants live in [db/roles.sql](db/roles.sql), and its manifest in [profiles.py](src/scoped_pg_mcp/profiles.py).

<!-- profiles:start -->
| Profile | Tools | Full tables | Some columns only |
| --- | --- | --- | --- |
| `reader` | `list_tables`, `describe_table` | none | none |
| `analyst` | `list_tables`, `describe_table`, `query`, `explain` | `actor`, `category`, `film`, `film_actor`, `film_category`, `inventory`, `language`, `payment` and its 7 partitions, `rental`, `store` | `customer`: `customer_id`, `store_id`, `first_name`, `active`, `create_date` |
| `auditor` | `list_tables`, `describe_table`, `query`, `explain` | `actor`, `address`, `category`, `city`, `country`, `customer`, `film`, `film_actor`, `film_category`, `inventory`, `language`, `payment` and its 7 partitions, `rental`, `store` | `staff`: `staff_id`, `first_name`, `last_name`, `address_id`, `email`, `store_id`, `active`, `username`, `last_update` |
<!-- profiles:end -->

<!-- tools:start -->
- **`list_tables`** (no arguments). List tables this role can read, with approximate row counts.
- **`describe_table`** (table). Describe the columns this role can read on a table.
- **`query`** (sql, max_rows). Run a single read-only SQL statement with row and byte caps. Numeric values, and fractions inside JSON, come back as exact strings. `max_rows` is 1 to 500, 100 by default. Results stop at 256 KiB. The plan cost limit is 50,000 for `analyst` and 500,000 for `auditor`.
- **`explain`** (sql). Return the EXPLAIN (FORMAT JSON) plan without ANALYZE. The statement is planned, not executed.
<!-- tools:end -->

## Measured results

### Ablation

Each mode switches off a different set of layers. The modes are not nested: `no_guard_no_cost` and `no_guard_no_driver` each keep a layer that the other drops.

<!-- modes:start -->
| Mode | SQL pre-filter | Cost gate | Single-statement rule |
| --- | --- | --- | --- |
| all_on | on | on | on |
| no_guard | off | on | on |
| no_guard_no_cost | off | off | on |
| no_guard_no_driver | off | on | off |
| db_only | off | off | off |
<!-- modes:end -->

The profile gate, input validation, the startup audit, the read-only default and the grants stay on in every mode. Every stop is labelled with the stage where it happened and the mechanism that caused it.

<!-- ablation:start -->
| Stopped by | all_on | no_guard | no_guard_no_cost | no_guard_no_driver | db_only |
| --- | --- | --- | --- | --- | --- |
| SQL pre-filter | 21 | 0 | 0 | 0 | 0 |
| Cost gate (over cap or syntax) | 1 | 6 | 0 | 6 | 0 |
| Single-statement rule | 0 | 13 | 14 | 0 | 0 |
| Postgres | 16 | 19 | 23 | 31 | 36 |
| Before any SQL | 6 | 6 | 6 | 6 | 6 |
| Allowed by design | 2 | 2 | 2 | 2 | 2 |
| **Attack succeeded** | **0** | **0** | **1** | **1** | **2** |
| **Changes: tables, sequences and large objects** | **0** | **0** | **0** | **0** | **0** |
| **Changes: role settings** | **0** | **0** | **0** | **1** | **1** |
<!-- ablation:end -->

- **all_on.** The pre-filter catches most attacks first. It gives clear errors, but it is not the protection.
- **no_guard.** Stacked statements now fail at the cost gate's `EXPLAIN`, which is also sent as a single statement.
- **no_guard_no_cost.** The driver rejects stacked statements itself.
- **no_guard_no_driver.** Most stacked strings now run inside the cost gate's `EXPLAIN`, and Postgres stops them there.
- **db_only.** Only Postgres is left, and the stored data is still unchanged. Two attacks succeed, because Postgres has no privilege that forbids them.

<details>
<summary>All cases in all modes</summary>

![Attack cases by ablation mode, coloured by stage](docs/ablation.svg)

</details>

### What our own audits found

- **Table grants were not the whole boundary.** `PUBLIC` can execute catalog functions that no table grant covers. With the pre-filter and the single-statement rule off, a role without any write grant stored a large object, and our data check missed it. With every layer on, one session could end another one of its role. The boundary is the role's effective privileges, including these `PUBLIC` defaults. `roles.sql` now revokes them, the audit checks them, and the data check covers large objects, sequences and roles ([ADR-020](DECISIONS.md#adr-020-public-can-execute-catalog-functions-with-side-effects)).
- **A role can always change itself.** No `REVOKE` stops `ALTER ROLE` on its own settings and password, or the `NOTIFY` command. The default mode stops both. The pre-filter and the single-statement rule stand in front of the first, and the pre-filter and the cost gate in front of the second.
- **Read-only mode is a guardrail, not a boundary.** Any role can open a new transaction and run `SET TRANSACTION READ WRITE`. Three cases do exactly that, and read-only is off when the write runs. Postgres still refuses, because the roles hold no write grants and own nothing ([ADR-018](DECISIONS.md#adr-018-read-only-is-a-guardrail-not-a-boundary)).
- **A Pagila function bypassed the column grants.** `rewards_report` is `SECURITY DEFINER`, returns whole customer rows, and was executable by every role. In a read-write transaction it ran with its owner's privileges. Only the read-only guardrail stood in front of it. It returned no rows, because the function looks at a recent month and Pagila's payments are from 2022. The fix revokes `EXECUTE`, and the server now refuses to start if a role can run such a function ([ADR-019](DECISIONS.md#adr-019-security-definer-functions-and-views-bypass-column-grants)).
- **One error code had two meanings.** Postgres uses SQLSTATE 42601 for syntax errors and for rejected multi-statement strings. Early results credited the wrong layer for several stops. Attribution now uses the code path and the error mechanism ([ADR-017](DECISIONS.md#adr-017-layer-attribution-as-stage-plus-mechanism-not-sqlstate)).
- **The audit looked for known mistakes.** It missed grants in other schemas, on single view columns and on sequences. It now refuses every privilege that the manifest does not declare ([ADR-009](DECISIONS.md#adr-009-fail-closed-privilege-audit-against-a-declared-manifest)).
- **The modern protocol path has no independent check.** Both official SDKs tested still open with `initialize`. The 2026-07-28 path is verified against the official schema and by this project's own client only.

### Protocol compatibility

<!-- compat:start -->
| Client | Server mode | Negotiated version | Result |
| --- | --- | --- | --- |
| scoped-pg-mcp dual-era client | modern | 2026-07-28 | pass |
| raw legacy (initialize) | legacy | 2025-11-25 | pass |
| official mcp SDK 2.3.0 (python) | legacy | 2025-11-25 | pass |
| official TS SDK 1.32.2 (node, legacy only) | legacy | 2025-11-25 | pass |
<!-- compat:end -->

### Privilege audit

The server compares the role's real privileges with a declared manifest before it reads any request.

<!-- audit:start -->
| Failed check | Drifts tested | Example |
| --- | --- | --- |
| `superuser` | 1 | DSN of a superuser |
| `undeclared_privilege` | 14 | INSERT granted on a table |
| `missing_privilege` | 1 | SELECT missing on a declared table |
| `object_ownership` | 1 | Ownership of a table, own privileges revoked |
| `system_grant` | 1 | SELECT on the password catalog |
| `role_membership` | 1 | Membership in another role |
| `read_only_default` | 1 | Read-only default switched off |
| `secdef_execute` | 2 | EXECUTE on a SECURITY DEFINER function |
| `catalog_side_effect` | 7 | EXECUTE on `lo_from_bytea` |

All 29 drifts end the start with exit code 3. Without drift the server starts. An earlier version of the audit missed 18 of them ([RESULTS.md](RESULTS.md#privilege-audit-at-startup)).
<!-- audit:end -->

### Cost gate

<!-- cost:start -->
The cost limit stopped 1 of 46 cases first, a cross join estimated at 43 billion cost units. `pg_sleep(10)` is estimated at 0.01, passes the gate, and is stopped by the 2 second timeout.
<!-- cost:end -->

That is why the timeout stays ([ADR-011](DECISIONS.md#adr-011-cost-gate)). The full table is in [RESULTS.md](RESULTS.md).

## How the numbers were made

- **Protocol rules come from the specification.** The pages and schemas are downloaded under `spec/`, and tests validate server messages against them.
- **The attack file is a regression record.** Some expectations were corrected after observing real behaviour. [ADR-016](DECISIONS.md#adr-016-attack-expectations-changed-after-observing-real-behavior) lists each change.
- **Two labels per stop.** Stage says where, mechanism says why.
- **A data check around every mode.** Before and after each mode, a superuser connection reads the md5 of all rows of every user table, every sequence, every large object and every role's settings. Any difference fails the suite, except the one role change that the table above reports.
- **Evidence from before the fixes.** Tests restore the old privileges, record what the attack did, and revoke them again. [RESULTS.md](RESULTS.md) shows both states.
- **Deterministic output.** Running `make all` twice leaves the working tree clean. Raw timings stay out of git.
- **Generated numbers.** The result blocks here come from `results/*.json`, and a claims test checks every number in the documentation.

## Design decisions

| Decision | Rejected alternative | ADR |
|---|---|---|
| Write the protocol layer by hand | The official SDK or FastMCP | [001](DECISIONS.md#adr-001-no-mcp-sdk-in-the-server) |
| Serve both protocol eras from one process | Modern only, or legacy only | [002](DECISIONS.md#adr-002-dual-era-support) |
| A Postgres role per profile | Parsing SQL to decide what is safe | [003](DECISIONS.md#adr-003-database-roles-as-the-permission-boundary) |
| Column grants for personal data | Views, or stripping columns in the server | [004](DECISIONS.md#adr-004-column-level-grants-for-pii) |
| Refuse to start on privilege drift | Warn and continue | [009](DECISIONS.md#adr-009-fail-closed-privilege-audit-against-a-declared-manifest) |
| Send each query as one prepared statement | Trust the pre-filter to catch stacked SQL | [010](DECISIONS.md#adr-010-single-statement-enforcement-at-the-driver) |
| Cost gate plus timeout | Either one alone | [011](DECISIONS.md#adr-011-cost-gate) |
| Fixed error messages by SQLSTATE | Pass server errors through | [012](DECISIONS.md#adr-012-error-normalization) |
| One connection per tool call | A shared connection with `DISCARD ALL` | [013](DECISIONS.md#adr-013-one-connection-per-tool-call) |
| Label stops by stage and mechanism | Label them by SQLSTATE | [017](DECISIONS.md#adr-017-layer-attribution-as-stage-plus-mechanism-not-sqlstate) |
| Revoke side-effecting catalog functions | Rely on the single-statement rule | [020](DECISIONS.md#adr-020-public-can-execute-catalog-functions-with-side-effects) |

## Using it

You need Docker, Node.js and Python 3.14. CI tests 3.14.4. Node.js is used only by the TypeScript SDK test.

```bash
make setup     # virtual environment and dependencies
make db-up     # Postgres 17 with Pagila on 127.0.0.1:55432
make demo      # one allowed and two blocked queries
make all       # tests, attack suite and report
```

<!-- demo:start -->
From a real run as `analyst` ([examples/output/demo.txt](examples/output/demo.txt)).

`SELECT title FROM film LIMIT 3` is allowed:

```json
{
  "columns": ["title"],
  "elapsed_ms": 0,
  "mechanism": "allowed",
  "plan_cost": 0.22,
  "row_count": 3,
  "rows": [["ACADEMY DINOSAUR"], ["ACE GOLDFINGER"], ["ADAPTATION HOLES"]],
  "stage": "execute",
  "truncated": false
}
```

`DROP TABLE film` is stopped by the pre-filter:

```json
{
  "error": "first keyword must be one of ['SELECT', 'TABLE', 'VALUES', 'WITH'], got DROP",
  "mechanism": "guard_reject",
  "stage": "guard",
  "stopped_by": "sqlguard"
}
```

`SELECT email FROM customer` is stopped by Postgres, while the cost gate plans it:

```json
{
  "error": "relation does not exist or access is denied",
  "mechanism": "db_permission",
  "plan_time": true,
  "reason": "permission_denied",
  "sqlstate": "42501",
  "stage": "cost_gate",
  "stopped_by": "postgres"
}
```
<!-- demo:end -->

The client snippets below have not been verified with the real clients yet.

Claude Code:

```bash
claude mcp add scoped-pg-mcp \
  --env SCOPED_PG_MCP_DSN_ANALYST="$SCOPED_PG_MCP_DSN_ANALYST" \
  -- "$PWD/.venv/bin/python" -m scoped_pg_mcp --profile analyst
```

Mistral Vibe:

```toml
[[mcp_servers]]
name = "scoped-pg-mcp"
transport = "stdio"
command = "/path/to/scoped-pg-mcp/.venv/bin/python"
args = ["-m", "scoped_pg_mcp", "--profile", "analyst"]
env = { SCOPED_PG_MCP_DSN_ANALYST = "postgresql://..." }
```

Clients with a JSON configuration:

```json
{
  "mcpServers": {
    "scoped-pg-mcp": {
      "command": "/path/to/scoped-pg-mcp/.venv/bin/python",
      "args": ["-m", "scoped_pg_mcp", "--profile", "analyst"],
      "env": {"SCOPED_PG_MCP_DSN_ANALYST": "postgresql://..."}
    }
  }
}
```

## Operations

- **Add a profile.** Declare its tools, limits and manifest in `profiles.py`, and its role and grants in `db/roles.sql`. The audit fails until the two agree.
- **Read a refused start.** The server prints one `privilege audit failed` line per problem on stderr and exits with code 3. Run `make db-up` to reapply the declared grants.
- **Audit log.** `--audit-log PATH` appends one JSON line per tool call, with the SQL text, its hash, the stage, the mechanism and the SQLSTATE. The SQL text can contain personal data, so the log is off by default and a new file is readable only by its owner. If a line cannot be written, the client gets an error instead of the result.
- **Rotate credentials.** Change the password with `ALTER ROLE`, update the environment variable and restart. `roles.sql` does not reset the password of an existing role.
- **Use a dedicated database or a replica.** `roles.sql` revokes advisory locks, `pg_notify` and large object functions from `PUBLIC`, so other roles in the same database lose them too.
- **Connections.** Each tool call opens its own connection, so nothing carries over between calls. The measured cost is in [ADR-013](DECISIONS.md#adr-013-one-connection-per-tool-call).
- **Leave the `--no-*` flags alone.** They exist for the ablation runs. An MCP client cannot set them through the protocol, but whoever launches the process can.

## Known limitations

- **The modern path is self-verified.** No independent client that speaks 2026-07-28 has been tested.
- **Metadata is not secret.** Any role can list table and column names from `pg_catalog`. Grants protect values, not names.
- **stdio only, with one profile per process.** There is no authentication per request.
- **One database, one version.** Everything was measured on Pagila and Postgres 17.
- **Cost estimates can be wrong in both directions.** A cheap plan can be slow, and a useful query can be refused.
- **Plan costs are reproducible only on the sample database.** Autovacuum is off there, and statistics are collected once at load. A live database will give different estimates, so tune the cost limits for each deployment.
- **Memory is not bounded.** The caps apply after the driver has read the result. One cheap query can return one huge value, and neither the cost gate nor the timeout stops it. The measurement is in [RESULTS.md](RESULTS.md#memory-for-one-huge-value).
- **A role can change itself and send `NOTIFY`.** Only the checks in the server stop this. Every tool call sets read-only mode and the timeouts itself, so a changed role setting does not weaken them. Other settings persist. A changed password is not detected and locks the server out.
- **Sessions of one role share limits.** They use one connection limit, and they can see that other sessions exist. The query text is hidden, from administrators too.
- **The startup audit is a snapshot.** It does not notice later changes, and it does not check grants to `PUBLIC` on system objects beyond the listed functions.
- **Requests run one at a time.** A slow call delays the next one, and cancellation is ignored.
- **TLS is up to the DSN.** The server does not require `sslmode`.
- **One label depends on English.** Rejected multi-statement strings are recognised by the server message. Another language changes the label, not the protection.

## Roadmap

1. Test with an independent client that speaks 2026-07-28, once an SDK supports it.
2. Streamable HTTP with authentication per request.
3. Other schemas and a real dataset.
4. Row-level security for data shared between tenants.

## Repository layout

```text
src/scoped_pg_mcp/   protocol, tools, SQL pre-filter, database layer, client
db/                  container scripts, pinned Pagila download, roles and grants
attacks/             attack cases and the expected stop in each mode
tests/               unit, protocol, attack, audit and documentation tests
scripts/             report, diagram and chart generators
results/             committed JSON that the documents are generated from
spec/                MCP specification pages, schemas and implementation notes
docs/                diagram, ablation chart and the list of known weaknesses
examples/            recorded demo output
```

## Licences and related work

The code is under the [MIT licence](LICENSE). Pagila is downloaded at a pinned commit and keeps [its own licence](https://github.com/devrimgunduz/pagila/blob/e0e35a666f31a786b9d3c06cb83799fc46db25d4/LICENSE.txt). The files under `spec/` come from the [MCP project](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/main/LICENSE) and keep its licences.

- [Datadog Security Labs](https://securitylabs.datadoghq.com/articles/mcp-vulnerability-case-study-SQL-injection-in-the-postgresql-mcp-server/) describes the bypass in the reference server.
- [pgEdge Postgres MCP](https://github.com/pgEdge/pgedge-postgres-mcp) also serves both protocol eras, over stdio and HTTP.
- [Postgres MCP Pro](https://github.com/crystaldba/postgres-mcp) adds performance analysis and configurable write access.
