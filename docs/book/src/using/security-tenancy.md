# Tenancy and limits

This page says what keeps one tenant's data and activity from another, what one
identity or one tenant may take of the server, and what tenants still share. Read
it when you put more than one tenant on a server, or when a client is refused with
a limit's error.

A *realm* is a tenant. A *namespace* is one graph of it. Realm `0`, the *system
realm*, is the server's own: it holds the security catalogue and the
[shared namespaces](./shared-namespaces.md), and is no tenant.

## What keeps tenants apart

```mermaid
flowchart TD
    session["Session, bound to 7/1 at LOGON"] --> policy["Policy: does the identity belong to realm 7?"]
    policy --> view["Statement's view: 7/1, and namespaces it names with USE NAMESPACE"]
    view --> keys["Keys fetched for those namespaces only"]
    view --> rows["Rows whose key begins with that realm and namespace"]
```

- **Every key begins with a realm and a namespace**, so a scan stays inside one
  graph by construction.
- **A session is bound to one realm it belongs to.** Every statement stays inside
  that graph, and the namespaces it may read through `USE NAMESPACE`.
- **Every read, write and key is checked against that list**, on every thread the
  statement runs on. A refusal fails the statement: it never answers from another
  graph, and never reads as absent. A routing fault that sent a statement to
  another namespace's rows returns none of them.
- **Each namespace seals under a key of its own**, so what one sealed opens under
  no other's. See [Encryption](./encryption.md).
- **Files are bound to their graph.** An index or derived-structure file carries a
  check over its graph's key prefix, so one renamed or copied into another graph's
  place is refused and rebuilt. With encryption at rest the check is keyed, and an
  index file in the clear is refused. Without it the check catches a file moved to
  the wrong place, not one forged. Another tenant's writes do not make a graph's files be
  refused at a restart, with one exception: a compaction that merges the graph's rows with
  another tenant's newer ones has them refused until they are rewritten. See
  [Sidecars](../architecture/paged-mode-sidecars.md).
- **Work outside a statement is held the same way.** Administration reaches the
  security catalogue, and a column's work one graph and the catalogue. Opening a
  graph and its background passes reach that graph. Only recovery and compaction
  reach every tenant's rows. Once the server has started, a store access with no
  such scope is refused and counted
  (`engram_store_unviewed_accesses_refused_total`).

Nothing a refused statement built is kept for the statements after it.

## What one tenant can see of another

A tenant's own wire messages say nothing of another's activity:

- [Bookmarks](./security-access.md#bookmarks-and-change-feed-positions) are sealed
  and name the graph's own commits.
- A graph algorithm's `asOf` and `committedAt` count the graph's own commits, and a
  projection handle opens only in the statement and graph that built it.
- Connection ids are random (`bolt-` and 32 hex digits). The server's logs and audit
  records keep a sequential number of their own.
- What a graph keeps between statements is kept against that graph's own commits, so
  no tenant can time a rebuild to learn that another has committed.
- A role's name is its realm's, so a tenant cannot learn that another realm has a
  role of the same name.

A test replays one tenant's session with another tenant idle and then busy, and
requires the same bytes, apart from a reviewed list of fields that differ between
any two runs.

## When a key manager fails

A tenant's keys may be held by OpenBao, or by the tenant. A key manager that is slow
or down holds up its own tenant and no other:

- A statement's keys are fetched as it starts, before it touches the store. If one
  cannot be had, the statement is refused with `keys unavailable` and a reference to
  quote. The session goes on. What the key manager answered goes to the operator's
  log under that reference, never to the client.
- A key manager that is down when the server starts holds up no other tenant either.
- The keys held unwrapped (`max_resident_keys`) are shared out by tenant, so no tenant
  loses a key to make room for one holding as many or more.
- An administrative statement that needs a key is refused the same way. Three have the
  key manager wrap a new key as they run: `CREATE COLUMN KEY`, `ROTATE COLUMN KEY` and
  `ROTATE KEYS`.

[When a key cannot be had](./encryption-guarantees.md#when-a-key-cannot-be-had) and
[Keys in OpenBao](./encryption-openbao.md#what-needs-openbao-to-answer) have the rest.

## Limits

What one identity, and one tenant, may take of a server by default, and what a client
is told past each. Past a limit a request is refused at once and never made to wait,
except where the table says nothing is refused. The settings are under
[`[limits]`](../reference/configuration-limits.md#limits) unless a flag is named.

| what | default | past it |
|---|---|---|
| statements one identity starts | 1,000 a second, 2,000 at once from rest (`statements_per_second`, `statement_burst`) | `Neo.TransientError.General.RateLimitExceeded`, with `retry_after_ms` |
| rows one identity is returned | 10,000,000 a second, 50,000,000 held (`rows_per_second`, `rows_burst`), charged when a statement ends | the same, for its statements after the one that overdrew |
| statements one identity runs at once | 32 (`concurrent_statements`) | the same |
| all of one tenant's identities together | 4,000 statements a second, 8,000 at once from rest; 40,000,000 rows a second, 200,000,000 held; 128 running at once (`realm_statements_per_second`, `realm_statement_burst`, `realm_rows_per_second`, `realm_rows_burst`, `realm_concurrent_statements`) | the same; the message says the realm's limit was reached |
| connections one identity's sessions hold | 64 (`connections_per_principal`) | `Neo.TransientError.General.ConnectionLimitExceeded`, naming the cap; the connection closes |
| connections one tenant's sessions hold | half of `--max-connections` (`realm_connection_percent`, 50) | the same |
| connections in all | 512 (`--max-connections`) | the same, answered on one thread, one at a time, within two seconds of its turn. At most `unauthenticated_connections` refusals wait for it, `unauthenticated_per_source` from one address; one past those is closed unanswered |
| connections not yet logged on | 64, and 8 from one address (`unauthenticated_connections`, `unauthenticated_per_source` under [`[auth]`](../reference/configuration-auth.md#auth)) | the same |
| results one identity has built and not yet delivered | 1,024 MiB (`unpulled_results_mb`), and as much for every session that authenticates nobody, together. Pulled records count until they are written to the connection | `Neo.TransientError.General.MemoryPoolOutOfMemoryError` while its other results hold the room; `Neo.ClientError.Statement.ExecutionFailed` for one result larger than the whole |
| how long one statement runs | 1,800 s (`statement_timeout_seconds`), or a tenant's own under `[[limits.realm]]`; a driver's `tx_timeout` may shorten it, never lengthen it | `Neo.ClientError.Transaction.TransactionTimedOut`, or `Neo.ClientError.Transaction.TransactionTimedOutClientConfiguration` past a `tx_timeout` |
| engine workers one tenant's sessions run on | max(1, ⌊(`--workers` − 1) / (tenants − 1)⌋), `--workers` defaulting to one per CPU available | nothing is refused: a session passed over at its tenant's share is served first once the tenant is below it; with more tenants than workers they take turns |
| parallel workers one tenant holds | half (`realm_parallel_percent`, 50) | nothing is refused: the statement runs on its own thread |
| the process's memory | 90% of `--memory-max-mb` | `Neo.TransientError.General.MemoryPoolOutOfMemoryError`, with `retry_after_ms` 1,000 |
| working memory one statement holds | its share of what statements may hold: what is left under 90% of `--memory-max-mb` of what the process holds besides, never under a tenth of it, divided equally among the tenants with a statement running and then among their statements, never under 64 MiB. Past 90% with nothing left to give back, the largest holder of the tenant holding most is stopped, before anything it wrote took effect | `Neo.TransientError.General.MemoryPoolOutOfMemoryError`, naming what the statement held. A statement of a kind stopped three times in a minute is refused in its tenant for a minute with `Neo.ClientError.Statement.ExecutionFailed` |
| rows one statement materialises | `--row-budget` (by default a quarter of the memory ceiling at 96 bytes a row, from 1,000,000 to 4,000,000,000), divided among the realms holding a graph, a shared namespace's included, and then among a realm's own statements in flight | `Neo.ClientError.Statement.SemanticError`, naming the configured budget, never a share |
| logins waiting to be verified | 64 (`--auth-queue`), for 2 threads (`--auth-threads`), of which one address's logins may hold 8 (`unauthenticated_per_source`), never more than half | `Neo.TransientError.Request.NoThreadsAvailable`, with `retry_after_ms` 1,000, its message naming the source's share where that is what is full; the connection closes |
| requests out to identity providers | one fewer than `--auth-threads`, at least 1; after a failure, none for 1 s, doubling to 60 s; an introspection answer slower than 2 s counts as a failure | `Neo.TransientError.Security.AuthProviderFailed`, with `retry_after_ms` |
| failed logins | 3 free, then a wait from 250 ms, doubling to 5 minutes | `Neo.ClientError.Security.AuthenticationRateLimit` |
| a local account's failures in a row | 5 (`lockout_failures`), then locked for 15 minutes (`lockout_minutes`) | `Neo.ClientError.Security.Unauthorized`, as for any failure |
| a message before `LOGON` succeeds | 64 KiB, and 4,096 decoded values | `Neo.ClientError.Request.Invalid` past the values, and no answer past the bytes; the connection closes |
| records waiting for the audit trail | 4,096 (`[audit] queue`), shared among the tenants and, before login, among 64 groups of client addresses | `Neo.TransientError.General.AuditUnavailable`, for the full share's records alone |
| identities one tenant has in the audit subject table | 10,000 (`[audit] subjects_per_tenant`) | a new identity's login or grant of a role is refused by name |
| idle graphs held open | 1,024 (`--resident-graphs`), divided among the tenants | nothing is refused: the tenant's least recently used idle graph is dropped, and opened again when next named |

### When each limit applies

- **A tenant's limits and shares** apply once the server serves a second tenant. A
  realm a `CREATE NAMESPACE` declares counts from that statement on, and a dropped one
  stops counting at once. A server with one tenant holds each identity to its own limits
  alone.
- **The parallel share, and the row, adjacency and column budgets**, are divided by the
  realms with a graph open, a shared namespace's among them, not by the tenants served.
- **With `mode = "off"`** there are no rate or connection limits per identity. The
  statement timeout, the undelivered results (all sessions together), `list_values` and
  the parallel share still hold.
- **A denied statement counts** against its limits like any other. An identity in debt
  for its rows stays in debt when it logs off and on again.
- **A connection that logs off** keeps its place, counted for the identity that logged it
  on, until it logs on again or closes.
- **The server's own administrators**, bound to no graph and belonging to no tenant or to
  several, act in the system realm. Each identity is held to its own limits, not to one
  allowance together, so the operator's automation never refuses the security
  administrator's next statement. Their statements do run on an allowance of one worker
  while there are no more tenants than workers, so one can wait behind that automation.

A statement is **stopped** past its timeout, at `RESET` or a disconnect, when its
credential expires or its certificate is revoked, and when `REVOKE SESSIONS` names it.
Nothing it computed is answered.

### Weakened defaults

These settings turn a limit off. Each is reported at every boot and on the audit trail's
first record:

- `0` for `statements_per_second`, `rows_per_second`, `concurrent_statements`,
  `realm_statements_per_second`, `realm_rows_per_second`, `realm_concurrent_statements`,
  `connections_per_principal`, `unpulled_results_mb` or `statement_timeout_seconds`, the
  last also in a `[[limits.realm]]` table;
- `100` for `realm_connection_percent` or `realm_parallel_percent`;
- `list_values` at `0` or under 1,000,000;
- `lockout_minutes = 0` under `[auth]`;
- `--read-timeout-secs 0`, and no write timeout in a server a program configures;
- `realm_worker_share = false`, `realm_worker_reserve` and `audit_aggregation = false`, the
  [measurement levers](../reference/server-config.md#measurement-levers), which the
  production profile refuses;
- `--row-budget 0`, `--memory-max-mb 0`, a ceiling the process cannot enforce, and
  `--auth-threads 0`, which the production profile refuses.

[Weakened defaults](../reference/configuration.md#weakened-defaults) lists the rest.

## What is not isolated

- **No tenant has a memory pool of its own.** The row, adjacency and property-column budgets
  are divided, and each identity's undelivered results are capped. What running statements
  hold (rows, groups, sorts, lists) is metered as an estimate and shared out among the
  tenants with a statement running, but one may borrow what the others leave. The caches a
  tenant's statements fill are not charged to it. A tenant that mints identities multiplies
  its allowance of undelivered results. Replies a connection has not read, other than results, are not bounded. Where a
  tenant's own refusals begin moves when another tenant's first graph opens or its last
  idle one is dropped, though no refusal says so.
- **Tenants share one process, one store and its write path**, so one can slow another
  through memory, compactions and log syncs.
- **An address is shared by everyone behind it.** A neighbour can hold the connections and
  the logins waiting from that address, back a local account off there by guessing its
  password, and back a token's subject off there by sending tokens that name it, where the
  subject has not logged on from that address.
- **A local account can be locked out from any other address** than the 16 it logged on
  from most recently, by anyone who knows its name.

[Known limits](../known-limits.md#security) says how large each effect is.

## In the source

| What | Where |
|---|---|
| Rates, tenant allowances, connection caps | [`crates/engram-authz/src/limit.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-authz/src/limit.rs): `LimitConfig` |
| Settings and their defaults | [`crates/engram-server/src/config.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/config.rs): `LimitSettings` |
| The view a statement's reads, writes and keys are held to | [`crates/engram-store/src/key_view.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/key_view.rs): `KeyView`, `MaintenanceView` |
| Login threads and their queue | [`crates/engram-server/src/auth_pool.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/auth_pool.rs) |
| Undelivered results | [`crates/engram-bolt/src/results.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/results.rs) |
| Tests | [`a_tenant_observes_nothing_of_another_tenants_activity.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/a_tenant_observes_nothing_of_another_tenants_activity.rs), [`two_tenants_over_bolt_answer_exactly_as_each_does_alone.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/two_tenants_over_bolt_answer_exactly_as_each_does_alone.rs), [`one_realm_cannot_hold_every_connection_slot.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/one_realm_cannot_hold_every_connection_slot.rs) |
