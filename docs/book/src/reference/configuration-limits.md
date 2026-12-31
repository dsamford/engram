# Limits, diagnostics and exports

These sections bound what one identity and one tenant may take of the server,
decide what statements write to its log, and say where it may write export files.
This page covers `[limits]`, `[[limits.realm]]`, `[trace]`, `[diagnostics]` and
`[export]`. Every key has a default, so a file needs only what it changes:

```toml
[limits]
statements_per_second     = 200
statement_burst           = 400
concurrent_statements     = 8
statement_timeout_seconds = 600

[[limits.realm]]
realm                     = 3
statement_timeout_seconds = 7200
```

## `[limits]`

### Rates and concurrency in `[limits]`

"Together" limits hold all of one tenant's identities, and apply once the server
serves a second tenant. `0` turns a limit off, a **weakened default**.

| key | type | default | effect |
|---|---|---|---|
| `statements_per_second` | integer | `1000` | statements one identity may start per second in one tenant |
| `statement_burst` | integer | `2000` | how many it may start at once, from rest |
| `rows_per_second` | integer | `10000000` | rows one identity may be returned per second in one tenant |
| `rows_burst` | integer | `50000000` | how many rows its allowance holds |
| `concurrent_statements` | integer | `32` | statements one identity may have running at once in one tenant |
| `realm_statements_per_second` | integer | `4000` | statements a tenant's identities may start per second, together |
| `realm_statement_burst` | integer | `8000` | how many they may start at once, from rest |
| `realm_rows_per_second` | integer | `40000000` | rows a tenant's identities may be returned per second, together |
| `realm_rows_burst` | integer | `200000000` | how many rows the tenant's allowance holds |
| `realm_concurrent_statements` | integer | `128` | statements a tenant's identities may have running at once, together |

A rate with a burst of `0` admits nothing from rest, and refuses the boot. Set a
burst, or set both to `0`.

### Connections and workers in `[limits]`

| key | type | default | accepted values | effect |
|---|---|---|---|---|
| `connections_per_principal` | integer | `64` | `0` is no cap, a **weakened default** | connections one identity's sessions may hold at once |
| `realm_connection_percent` | percent | `50` | 1 to 100. `100` is no share, a **weakened default** | the share of `--max-connections` one tenant's sessions may hold, once the server serves a second tenant |
| `realm_parallel_percent` | percent | `50` | 1 to 100. `100` is no share, a **weakened default** | the share of the parallel workers (the [query-parallelism](./cli-resources.md#workers-and-parallelism) width) one tenant may hold, while another tenant has a graph open |

### What one statement may take in `[limits]`

| key | type | default | accepted values | effect |
|---|---|---|---|---|
| `statement_timeout_seconds` | seconds | `1800` | `0` is no limit, a **weakened default** | how long one statement may run before it is cancelled with `Neo.ClientError.Transaction.TransactionTimedOut`. A driver's `tx_timeout` may shorten it for a transaction, never lengthen it |
| `unpulled_results_mb` | MiB | `1024` | `0` is no bound, a **weakened default** | results one identity's sessions may hold built and not yet delivered, together. See [Unpulled results](#unpulled-results) |
| `expired_stream_drain_secs` | seconds | `600` | 0 to 600. More refuses the boot | how long a result keeps streaming after its session's credential expires. See [Expired credentials](#results-after-a-credential-expires) |
| `snapshot_pin_max_secs` | seconds | `86400` | `0`: none is pinned | the longest a [snapshot may be pinned](./procedures-snapshots.md#pins). A longer `ttlSeconds` is refused |
| `list_values` | integer | none | `0` is no bound, a **weakened default**. Under 1,000,000 is one too | the most list values one evaluation of an expression may hold, strings counted at one value for each 64 bytes. Unset, it is `--row-budget`, never under 1,000,000 |

### Databases in `[limits]`

| key | type | default | effect |
|---|---|---|---|
| `databases_per_namespace` | integer, 0 to 10000 | `100` | how many [databases](../using/databases.md) a namespace may have beside its home. `0`: none can be made. Lowering it takes none away |
| `database_drops_per_day` | integer, 0 to 1000 | `100` | how many databases a tenant may drop in a day. A `CREATE OR REPLACE` over one that exists counts. `0`: a tenant drops none itself |
| `dropped_databases_purge_minutes` | integer, at least 1 | `60` | without encryption at rest, the minutes between purges of dropped databases. Until a purge, their rows can be read in the files |

### Bookkeeping in `[limits]`

| key | type | default | effect |
|---|---|---|---|
| `tracked_principals` | integer | `10000` | identities the server keeps a tally for, at least 1. Past it, the one least recently seen with no statement running and no rows owed is forgotten |
| `audit_every_seconds` | seconds | `60` | how often one identity's refusals reach the audit trail, at most. At least 1 |

### What a refused statement sees

A statement past a limit is refused at once with
`Neo.TransientError.General.RateLimitExceeded`. Its message says whether the
identity's limit or the tenant's was reached, and its `retry_after_ms` says when a
retry can succeed. Drivers retry it on their own. The server never makes a
statement wait for its turn, because waiting would hold a worker.

- **Rows are counted when a statement ends.** One that returns more than the
  allowance still finishes, bounded by `--row-budget`, and the identity's next
  statements are refused until the allowance has refilled. Logging off does not
  clear the debt.
- **Both limits must allow a statement** once there is a second tenant. Identities
  cost a tenant nothing to mint, so the tenant's allowance, four identities' worth
  by default, holds all of them. A statement its tenant's limit refuses costs the
  identity nothing.
- **A tenant counts from the moment the server serves it**, whether the file or a
  `CREATE NAMESPACE` declared it. A shared namespace's system realm is no tenant.

### Which tenant a session counts as

A session that binds no graph counts as its identity's tenant's when the identity
belongs to one tenant, and as the server's own (realm `0`) otherwise. That decides
its connection, its statements' limits, its timeout, its share of the audit trail and
its share of the workers. The server's own administrators are each held to their own
limits and `connections_per_principal`, and to no tenant's allowance.

### Connections

A `LOGON` past `connections_per_principal` or its tenant's share is refused with
`Neo.TransientError.General.ConnectionLimitExceeded`, whose message says which, and
the connection closes. A driver retries it. A session gives its place back when its
connection closes. One that logs off keeps it, and moves it to whoever it logs on as
next.

### Parallel workers

A statement that finds its tenant's share taken is given what is left of it, and runs
on its own thread at worst. It never waits. Each such run is counted by
`engram_server_parallel_grants_capped_at_a_realms_share_total`, and one its tenant's
own other statements left short, where no share binds, by
`engram_server_parallel_grants_short_of_their_realms_own_slots_total`.

### Statement timeouts

A running statement holds its engine worker until it ends. An
[administrative statement](../using/administration.md#who-may-run-them) is held to the
timeout too: one that rewrites a graph's values stops between two of the batches it
commits, keeps what they wrote and says what is left, which running it again or the
next start finishes.

### Unpulled results

A statement's whole result is built before its `RUN` is answered. It counts against
`unpulled_results_mb` until its records are written to the connection, pulled,
discarded or dropped, so a client that pulls and never reads its socket is held to the
allowance too. A client paging through a large result holds what it has not read, and
a few bytes for each record it has.

| a result past the allowance | answered |
|---|---|
| while the identity's other results hold it | `Neo.TransientError.General.MemoryPoolOutOfMemoryError` |
| larger than the allowance alone | `Neo.ClientError.Statement.ExecutionFailed` |
| of a writing statement | weighed before its commit, so a refused one writes nothing |
| of a writing statement under `--bulk-ingest`, or an administrative statement that changed something | weighed after, so the change stands. Answered `Neo.ClientError.Statement.ExecutionFailed`, saying what took effect, because a retry would do it twice ([Errors](errors-conditions.md#security)) |

### Results after a credential expires

When a token expires, or a client certificate reaches its notAfter, the session's next
statement is refused with `Neo.ClientError.Security.TokenExpired`. A result it opened
before then keeps streaming for `expired_stream_drain_secs`, because its rows were
authorized before the expiry and a cut result looks to a driver like a network fault.
A `PULL` past that is refused with the same code. A result its client has not read for
a minute is let go of sooner. `0` stops a result at the expiry. See
[Result paging](../using/result-paging.md).

### With authentication off

These limits need an identity, so with `mode = "off"` the rates, the row allowances,
the concurrency limits, `connections_per_principal` and `realm_connection_percent` do
not apply. These still do: `statement_timeout_seconds` and `[[limits.realm]]`,
`unpulled_results_mb` for all the server's sessions together, `list_values` and
`realm_parallel_percent`.

## `[[limits.realm]]` — one tenant's own statement timeout

| key | type | default | effect |
|---|---|---|---|
| `realm` | integer | required | the tenant's realm. `0`, the server's own, may be named. A realm named twice refuses the boot |
| `statement_timeout_seconds` | seconds | required | that tenant's timeout, in place of the server's: shorter, or longer. `0` is no limit, a **weakened default** |

## `[trace]`

| key | type | default | effect |
|---|---|---|---|
| `marker` | bool | `false` | with authentication off, honour the `/* engram:trace */` marker from any client. A **weakened default**, refused under [`"production"`](./configuration-profiles.md#profile) |

A traced statement costs up to an order of magnitude more, and is written to the
server's log. With authentication on this key is not consulted: the marker belongs to
the [`TRACE` privilege](./configuration-auth.md#tracing-is-a-privilege). The
`ENGRAM_TRACE_MARKER` environment variable is ignored, and the boot says so.

## `[diagnostics]`

| key | type | default | accepted values | effect |
|---|---|---|---|---|
| `trace_statements` | bool | `false` | | write every statement to the log as it is received, so the last line before a stall names the statement that stalled. **Weakened default** |
| `trace_counters` | bool | `false` | | trace every statement, and write its counters, largest first. **Weakened default** |
| `trace_plan` | bool | `false` | | write the plan each statement gets. **Weakened default** |
| `trace_statement_text` | bool | `false` | | write a traced statement's text instead of its shape. **Weakened default** |
| `slow_statement_ms` | milliseconds | `1000` | `0` names none | name in the log a statement that takes this long from its bytes queued to its reply released, with each phase's share. At most one line a second, saying how many were passed over. It carries a shape and no literal. See [Where a statement's time goes](observability-tracing.md#where-a-statements-time-goes) |
| `type_check` | string | `"refuse"` | `"refuse"`, `"report"`, `"off"` | `"refuse"` refuses a statement whose types cannot fit before it runs, as Neo4j does. `"report"` runs it, counts it, and logs it by digest. `"off"` checks nothing. See [Cypher support](../using/cypher-support-gaps.md#the-type-check-before-a-statement-runs) |

A log line never carries a statement's text by default. It carries the statement's
**shape**: keywords, names and parameters as written, every literal replaced by `?`, a
list of literals by `[?×n]`, and comments dropped. A parameter is shown by name, never
by value. Control characters are escaped, so a statement cannot rewrite the line an
operator reads:

```text
[bolt] conn 12 RUN MATCH (u:User {email: ?}) WHERE u.id IN [?×3] RETURN u.name
```

`trace_statement_text = true` writes the text in the lines `trace_statements`,
`trace_counters` and the trace marker write, so literals reach the log as the client
sent them. The report of a statement that [grows the process's
memory](observability-tracing.md#per-statement-tracing) always writes the shape.

Without `--config`, three variables of the same meaning work and are each reported as a
weakened default: `ENGRAM_TRACE_STATEMENTS`, `ENGRAM_TRACE_COUNTERS` and
`ENGRAM_TRACE_PLAN`. Under a configuration file they are ignored, and the boot names
each one it ignores. No variable switches on `trace_statement_text`.

## `[export]`

| key | type | default | effect |
|---|---|---|---|
| `dir` | path | none | where [`engram.export.file`](../using/security-access.md#exports) writes. Without it a file export is refused. An export to the client (`engram.export.nodes`, `engram.export.relationships`) needs no directory, but gathers every row in the server's memory before it answers the first one |

- The directory is created at boot, readable by its owner only. One already there is
  refused unless it is its owner's alone, by its mode on Unix and its access control
  list on Windows. If it is opened to others later, each file export into it is
  refused.
- It may not be the data directory or inside it.
- Each graph has a folder of its own: namespace 1 of realm 7 writes to `DIR/7/1/`. **Use the path the answer gives**, not one
  you put together.
- A file takes the plain name the call gives: no path, no `..`, and never over a file
  already there.
- It is sealed under the graph's own key unless the call asks `{cleartext: true}`. The
  `EXPORT` grant is needed either way.
- Under `"production"` the directory and each cleartext export are weakened defaults,
  reported in the log and on the audit trail.

## `[load_csv]`

| key | type | default | effect |
|---|---|---|---|
| `dir` | path | none | the folder [`LOAD CSV`](../using/bulk-loading.md#load-csv) reads from. Without it the clause is refused, and the server opens no file for a statement |
| `without_authentication` | boolean | `false` | serve the files off loopback with authentication off, where any client may read them. Reported at every boot |

- **Each graph has a folder of its own.** A statement on namespace 3 of realm 7 reads `dir/7/3/NAME` and nothing else.
  A [database](../using/databases.md) beside the home has `dir/7/DATABASEID/`.
  The server makes none of these folders.
- The boot is refused if `dir` is missing or if others than its owner may write to it. It may not be, hold or lie in one
  of the server's own directories, nor hold a file the server reads a secret from.
- `dir` and the two folders under it are checked again at each open: nobody but their owner may write to them. On Linux
  they may belong to any user, and `/proc` must be mounted. On other systems their owner is root or the data directory's
  owner. **Except under gVisor:** there `LOAD CSV` does not notice a folder swapped for a link, so leave `dir` unset.
- Put plain files there. Files with a second name (hard links), pipes and devices are not read.
- A statement needs the `IMPORT` grant on the graph, and each file opened is on the audit trail.

Let only people you trust write in these folders, and keep nothing in them but the files statements may read.

## In the source

| What | Where |
|---|---|
| The keys and checks | [`crates/engram-server/src/config.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/config.rs): `FileLimits`, `FileRealmLimits`, `FileDiagnostics`, `FileExportDir`, `LimitSettings` |
| The rates and their defaults | [`crates/engram-authz/src/limit.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-authz/src/limit.rs): `LimitConfig`, `Limiter`, `ConnectionCaps` |
| Draining an expired credential's results | [`crates/engram-bolt/src/results.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/results.rs): `EXPIRED_STREAM_DRAIN_MS` |
| Exports | [`crates/engram-server/src/export.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/export.rs) |
