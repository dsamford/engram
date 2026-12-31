# Running statements over Bolt

This page covers what happens around a statement on the wire: the extras that change how it runs, paging, how
it is stopped, what its summary says, and how to explain or trace it. [Bolt and PackStream](./bolt.md) has the
messages and states.

```text
RUN     "MATCH (p:Person) RETURN p.name"  {}  {mode: "r", tx_timeout: 5000}
PULL    {n: 1000}
```

This runs a read that may take five seconds and fetches up to 1,000 rows. Your driver sends these for you.

## Extras

Extras are the last map of `RUN`, `BEGIN` and `ROUTE`. A null value counts as absent.

| extra | on | meaning |
|---|---|---|
| `mode` | all | `"r"` holds the transaction or statement to reading. A write in it is refused with `Neo.ClientError.Statement.AccessMode`: any change to data or schema, a procedure that writes or that is unknown, or an administrative statement other than a listing. `"w"` or none does not restrict |
| `tx_timeout` | `RUN`, `BEGIN` | milliseconds. Bounds the transaction from its `BEGIN`, or one autocommit statement. It can shorten the server's statement timeout and never lengthen it. 0 sets no bound |
| `db` | all | the [database](../using/databases.md) to run on, in any case. None, or `neo4j`, is the session's home. One that does not exist, is stopped or is not the session's to open is refused with `Neo.ClientError.Database.DatabaseNotFound`. In an open transaction it can only name the transaction's own |
| `bookmarks` | `RUN`, `BEGIN` | with authentication on, each must be one this server issued in the session's realm. With it off, they are not checked. Those that `ROUTE` carries are never checked |
| `imp_user` | all | refused with `Neo.ClientError.Security.Forbidden`, and recorded as a denial. Impersonation is not supported |
| `engram.asOf` | `BEGIN` | a bookmark: a read-only transaction [at that point](./procedures-snapshots.md#a-point-in-time-transaction) |
| `engram.follower` | `BEGIN` | `{stream, seq}` or `{stream, seq, at}`: a [follower replay](./procedures-operations.md#follower-replays) |
| anything else | all | accepted and ignored, notification filters included |

`engram.asOf` and `engram.follower` may be given at the top of the extras or inside `tx_metadata`, the one map a
driver lets an application set. Given in both, they are refused. Nothing else in `tx_metadata` has an effect.

`engram.follower` needs an authenticated identity with the `follower:<realm>` role. It is refused with
`engram.asOf` or in read mode. A statement in the replay may not name another namespace or call an
`engram.follower.*` procedure.

A bad value is refused with `Neo.ClientError.Request.Invalid`. [Errors](./errors-conditions.md#sessions-and-requests)
lists every case.

## Paging with `PULL`

```text
PULL {n: 1000}          up to 1,000 records from the most recent result
PULL {n: -1}            all that remain
PULL {n: 1000, qid: 3}  from a named result
```

`n` is required: an integer of at least 1, or -1. `qid` names one of several open results in a transaction.
Leave it out, or send -1, for the most recent one.

The `SUCCESS` that ends the reply has one of these:

- `has_more: true`: records remain. Pull again.
- `bookmark`: the result is finished.

The rows are all built before the first is sent, so a small `n` does not reduce the server's memory. See
[Result paging](../using/result-paging.md).

### Bookmarks

A bookmark names your graph's latest commit that was visible when the statement was answered, not when its last
record was pulled.

| the server | form |
|---|---|
| authenticates | sealed: `eg3:…`. It opens only in its own realm |
| does not | `eg:<commit>` |
| authenticates, and its bookmark key is unavailable | an empty string |

A point-in-time transaction returns no bookmark, from its statements or its `COMMIT`. Neither does a session
bound to no graph, such as an administrator's. A driver then keeps the one it has. See
[Bookmarks](../using/result-paging-bookmarks.md#bookmarks).

## Stopping a running statement

Send `RESET`, close the connection, or let a timeout end it. The statement stops at its next check, answers
nothing it computed, and frees its worker. It checks as rows are read and written, between an algorithm's
iterations, and inside list expressions and `range()`.

| what stops it | failure |
|---|---|
| the server's statement timeout: `statement_timeout_seconds`, 30 minutes unless set, or the tenant's own under [`[[limits.realm]]`](configuration-limits.md#limitsrealm--one-tenants-own-statement-timeout) | `Neo.ClientError.Transaction.TransactionTimedOut` |
| the client's `tx_timeout` | `Neo.ClientError.Transaction.TransactionTimedOutClientConfiguration` |
| `RESET` | `Neo.ClientError.Transaction.Terminated`, then `SUCCESS` for the `RESET` |
| the client disconnected | nothing is sent |
| the credential expired | `Neo.ClientError.Security.TokenExpired` |
| `REVOKE SESSIONS` named the session's identity | `Neo.ClientError.Security.Unauthorized` |
| the server closed and its grace period ended | `Neo.TransientError.Transaction.Terminated` |

The `RUN` fails and the `PULL` behind it is `IGNORED`. In an explicit transaction the session fails, and
`RESET` rolls the transaction back.

Timeouts and expiries are checked every 100 ms. A `RESET` or a disconnect is seen as it arrives, and a
statement still waiting for a worker is then never run. An
[administrative statement](../using/administration.md#who-may-run-them) that rewrites a graph's values stops
between its batches. Its failure says what is left, and running it again, or the next start, finishes it.

## Autocommit retries

An autocommit statement that can write runs in a transaction of its own. If another commit gets in the way, the
server runs it again on the new state, up to 4,096 times (`--autocommit-retries`). If it loses every time, the
answer is `Neo.TransientError.Transaction.Outdated`. A statement that cannot write runs without a transaction.

A statement that keeps losing on a key it writes queues for that key and runs again holding its place, so the
losers stop competing. After 32 conflicts while queued, it goes back to plain retries. See
[Conflicts, retries and escalation](../using/transactions-retries.md#under-heavy-contention).

The counters `AUTOCOMMIT_RERUNS`, `WON_AT`, `MAX_ATTEMPTS`, `ESCALATIONS` and `ESCALATED_LOSSES` track this on
the server's counters line. `WON_AT` counts wins at the first, second, third to fourth, fifth to eighth, and
later attempts. `GET /metrics` also exports `engram_bolt_conflict_class_total`, whose `class` label says what
the conflicting key was: `0` a guard row, `1` a uniqueness marker, `2` adjacency, `3` label membership, `4` a
node or relationship record, `5` anything else. See [Observability](./observability.md).

## What a statement changed

The last `SUCCESS` of a statement carries `stats` when it changed anything, with `contains-updates: true` and
the counts that are not 0. A driver reads it as `summary.counters`.

| key | counts |
|---|---|
| `nodes-created`, `nodes-deleted` | nodes |
| `relationships-created`, `relationships-deleted` | relationships, those a `DETACH DELETE` took included |
| `properties-set` | each write of a property |
| `labels-added`, `labels-removed` | labels a node gained or lost. Setting one it has counts nothing |
| `indexes-added`, `indexes-removed` | indexes |
| `constraints-added`, `constraints-removed` | constraints. A constraint's own index is not counted |

How properties are counted, as Neo4j does:

| statement | `properties-set` |
|---|---|
| `SET n.a = n.a` | 1: any value written counts |
| `REMOVE n.a`, when `a` exists | 1 |
| `REMOVE n.a` or `SET n.a = null`, when it does not | 0 |
| `CREATE (n:X {a: 1, b: null})` | 1 |
| `SET n = {c: 1}` on a node with `id`, `a` and `b` | 4: three removed, one set |
| `SET n += {k: null}` | 1 if any property named `k` exists in the graph, else 0 |

- `FOREACH`, `CALL { }` and every batch of `CALL { } IN TRANSACTIONS` count toward the statement. A `MERGE`
  counts what it created or what `ON MATCH SET` wrote.
- A statement that ran again after a conflict is counted once. A failed one sends nothing.
- In a transaction, each statement has its own counts, whether or not the transaction commits. `COMMIT` sends
  none.
- `PROFILE` counts what the statement changed. `EXPLAIN` counts nothing. `IF [NOT] EXISTS` that does nothing
  counts nothing.
- A schema statement in a transaction is counted when it runs. If another transaction commits the same name
  first, the count can say 1 where Neo4j, which waits for a lock, says none.

The counts reveal nothing your rights hide. A statement that would remove a property you may not read, or a
relationship you may not see, is refused instead.

## `EXPLAIN` and `PROFILE`

Put either word first to see the plan.

| | `EXPLAIN` | `PROFILE` |
|---|---|---|
| runs the statement | no: no write, no lock, no index build | yes |
| returns records | none | as usual |
| last `SUCCESS` has | `type` and `plan` | `type` and `profile` |
| a write in read mode | is described | is refused |

`type` is `r`, `w`, `rw` or `s`. The statement is authorized and limited as if it ran. An administrative
statement has no plan and is refused with `Neo.ClientError.Statement.NotSupported`.

A plan is a map as Neo4j 5 sends it: `{operatorType, args, identifiers, children}`, starting at
`ProduceResults`.

- `args.Details` says what the operator does. `args.EstimatedRows` is given where there is an estimate.
- An anchor's `Details` lists its attempts in order: `NodeUniqueIndexSeek(…) else NodeIndexSeek(…) else
  NodeByLabelScan(…)`. The first that answers is used. See [the seed](../architecture/planner.md#the-seed).
- A profile adds `rows`, `dbHits`, `time` (nanoseconds), `pageCacheHits`, `pageCacheMisses` and
  `pageCacheHitRatio`. Engram fuses operators as it runs, so **only the root's figures are measured**. The
  others are zero.
- `args.Ran` at the root names the decisions the run made, and an anchor's `args.Won` says how often each kind
  of lookup answered.

A plan leaves out indexes and constraints on anything hidden from you, and gives no estimate when a label is
hidden. A profile then has rows and time only.

## Tracing one statement

Put the trace marker first to log one statement's engine counters:

```cypher
/* engram:trace */ MATCH (p:Person) RETURN count(p);
```

You need `TRACE` on the server or the `server_admin` role. With authentication off, the operator allows it for
everyone with `marker = true` under `[trace]`. Without permission the marker is an ordinary comment, and nothing
says so. This is cheaper than `trace_counters` under `[diagnostics]`, which traces every statement.

A traced statement is put on the [audit trail](configuration-audit.md#audit) first, as a `privileged` record with
the `op` `TRACE`. If the trail cannot take the record, the statement does not run and fails with
`Neo.TransientError.General.AuditUnavailable`.

## In the source

| What | Where |
|---|---|
| extras, paging, retries and the trace marker | [`crates/engram-bolt/src/server.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/server.rs): `extras_admit`, `as_of_named`, `follower_named`, `ESCALATED_LOSS_BOUND`, `TRACE_MARKER` |
| stopping | [`crates/engram-bolt/src/statements.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/statements.rs): `StopReason` |
| plans | [`crates/engram-graph/src/explain.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/explain.rs): `Plan`, `PlanOperator` |
| tests | [`a_statement_reports_what_it_changed_as_neo4j_does.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/tests/a_statement_reports_what_it_changed_as_neo4j_does.rs), [`a_pull_or_discard_of_no_records_is_refused.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/tests/a_pull_or_discard_of_no_records_is_refused.rs) |
