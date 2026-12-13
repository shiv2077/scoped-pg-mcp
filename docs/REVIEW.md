# Known weaknesses

A review of commit `06ff1eb` found these weaknesses. Every fixed one was reproduced before the fix. The numbers are the sections of that review. `N1` to `N4` were found afterwards.

Severity is a judgement. "Documented limitation" means that the weakness is still there.

| ID | Severity | Finding | Status | Commit | Evidence |
| --- | --- | --- | --- | --- | --- |
| `12.1` | High | A role without write grants could store large objects, and the data check missed it | fixed | `8cb9d32`, `941dc14` | [test_catalog_regression.py](../tests/test_catalog_regression.py), [catalog_regression.json](../results/catalog_regression.json) |
| `12.2` | High | The startup audit missed grants on view columns, in other schemas, on sequences and on the database | fixed | `b10e1fd` | [test_privilege_audit.py](../tests/test_privilege_audit.py), [audit_before.json](../results/audit_before.json) |
| `12.3` | Medium | Sessions of one role could end each other and read each other's query text | fixed | `8cb9d32` | [test_peer_isolation.py](../tests/test_peer_isolation.py), [peer_isolation.json](../results/peer_isolation.json) |
| `12.4` | Medium | One cheap query can use a lot of server memory | documented limitation | `5171694` | [memory.json](../results/memory.json), ADR-007 |
| `12.5` | Medium | `numeric` values lost digits, also inside JSON | fixed | `b31f390` | `test_numeric_values_are_exact` |
| `12.6` | Medium | The server offered a protocol version that it then refused | fixed | `4ea6aae` | `test_every_advertised_version_is_accepted` |
| `12.7` | Low | Modern requests after `initialize` were served as legacy | fixed | `d4ccb45` | `test_both_eras_after_initialize` |
| `12.8` | Low | The byte cap ignored the second copy of the payload, and `explain` had no cap | fixed | `f25cb77` | `test_no_message_exceeds_the_cap` |
| `12.9` | Low | The pre-filter refused valid read-only SQL | fixed | `546eec0` | [test_sqlguard.py](../tests/test_sqlguard.py) |
| `12.10` | Low | Notifications, advisory locks and log messages worked in a read-only transaction | fixed for functions, see `N4` | `8cb9d32`, `c0e7778` | cases `notify`, `advisory_lock`, `wal_message` |
| `12.11` | Low | The auditor could read views that its manifest does not declare | fixed | `b10e1fd` | [test_privilege_audit.py](../tests/test_privilege_audit.py) |
| `12.12` | Low | The audit log missed arguments, was readable by others and ended in a traceback | fixed, failing closed is documented | `9395b08` | [test_audit_log.py](../tests/test_audit_log.py), ADR-014 |
| `12.13` ids | Low | A boolean request id was accepted, and the error message was wrong | fixed | `ef00596` | `test_envelope_rejects_other_id_types` |
| `12.13` comments | Low | Four attack comments described old behaviour | fixed | `c0e7778` | [attacks.json](../attacks/attacks.json) |
| `12.13` number test | Low | The documentation number test accepts a small number used for the wrong thing | won't fix | none | Result blocks are generated. The test is a safety net for the remaining text |
| `13.1` | Low | No connection timeout | fixed | `ce8ece5` | `test_silent_database_host_gives_up` |
| `13.2` | Medium | The audit is a snapshot taken at startup | documented limitation | `6db720d` | [Known limitations](../README.md#known-limitations) |
| `13.3` | Low | One request at a time, and no cancellation | documented limitation | `6db720d` | [Known limitations](../README.md#known-limitations) |
| `13.4` | Low | The cost gate and the query each have their own timeout, so a call can take twice the limit | won't fix | none | The total stays bounded |
| `13.5` | Medium | TLS depends on the DSN | documented limitation | `6db720d` | [Known limitations](../README.md#known-limitations) |
| `13.6` | Low | Planner estimates may reveal something about hidden columns | open, not tested | none | none |
| `13.7` | Medium | Returned data can contain prompt injection | won't fix | none | The server limits what an injected agent can do, not what it reads |
| `13.8` | Low | Multi-statement errors are recognised by an English message | documented limitation | `6db720d` | [Known limitations](../README.md#known-limitations) |
| `13.9` | Low | Runtime dependencies have lower bounds only, and CI actions are pinned by tag | open | none | none |
| `N1` | Medium | The cost measurement ran attacks outside the data check. A write that returns rows was committed | fixed | `941dc14` | `changes` in [cost_gate.json](../results/cost_gate.json) |
| `N2` | Medium | An internal error was counted as a hidden tool | fixed | `93e6734` | `test_only_an_unknown_tool_counts_as_hidden` |
| `N3` | High | A role can always change its own settings and password. No `REVOKE` stops it | partly fixed: settings pinned per connection, password change still possible. The default mode blocks both | `c0e7778`, `7fdfa75`, `6402fc9` | case `alter_own_role`, `test_changed_role_settings_do_not_reach_tool_calls`, ADR-020 |
| `N4` | Low | The `NOTIFY` command works without any privilege | documented limitation. The default mode blocks it | `c0e7778`, `7fdfa75` | case `notify_command`, ADR-020 |

## What the fixes do not prove

- The attack suite covers known attacks on one database and one Postgres version.
- `N3` works only when the pre-filter and the single-statement rule are both off. Otherwise the stacked form is refused, and the read-only transaction refuses a single `ALTER ROLE`.
- The review of the catalog functions is a manual judgement. [catalog_functions.json](../results/catalog_functions.json) lists every function that was kept, so that others can check it.
- The BRIN and GIN maintenance functions were kept without a test on a real index of that type.
