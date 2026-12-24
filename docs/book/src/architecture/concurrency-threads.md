# Threads

This is the complete list of threads a database starts. Use it to read a thread dump, to size a machine, or to find the
flag that turns a thread off. The names are the ones the code gives them. Linux shows only the first 15 characters.

## Serving connections

| Thread | Name | Count | What it does |
|---|---|---|---|
| Accept loop | The process's main thread, or `accept-<address>` | 1 per listener | Accepts connections and enforces the limit on them |
| Reader | `conn-<id>-reader` | 1 per connection | Takes bytes from the socket, applies backpressure, stops a running statement on `RESET` or a disconnect |
| Writer | `conn-<id>-writer` | 1 per connection | Sends replies |
| Engine worker | `engine-<i>` | `--workers`, by default one per CPU the process may use | Serves sessions |
| Standby worker | `standby-<i>` | `--standby-workers`, by default as many as the workers; `0` for none | Parked until long statements hold the workers. See [Scheduling](./concurrency-scheduling.md#standby-workers). |
| Lane worker | `lane-<i>` | `lane_workers`, default 2 | Answers logins, transaction bounds and writes when no engine worker would. See [The lane](./concurrency-scheduling.md#the-lane). |
| Authentication | `auth-<i>` | `--auth-threads`, default 2, when authentication is on | Verifies credentials, so no worker waits for a password hash or an identity provider |
| Refusals | `refuse-connections` | 1 | Tells a connection that the limit refused why it was refused |
| Flusher | `flusher` | 1; none with `--no-group-commit` | Runs the group-commit `fsync`, releases replies, seals the tail |
| Morsel helper | `helper` | None between steps; bounded for the whole process | Works on one parallel step of one statement |

Each connection costs two threads. That is why `--max-connections` exists. An in-process session costs none.

## Background work

| Thread | Name | Count | What it does | Turned off by |
|---|---|---|---|---|
| Storage | `maintenance` | 1 | Spills segments to disk, compacts a store held in memory, releases the log, starts paged compactions | |
| Paged compaction | `engram-paged-compaction` | 0 or 1 | One compaction of segment files, so that spills go on beside it | `--no-background-compaction` runs it on the storage thread |
| Refresh | `derived-refresh` | 1 | Says when each tenant's derived structures are due for a refresh | `--no-split-maintenance` runs refreshes on the storage thread |
| Refresh pool | `derived-refresh-<i>` | Up to 2 to 4 | Runs the refreshes | As above |
| Sidecar pool | `derived-persist-<i>` | Up to 2 to 4, in paged mode | Writes derived structures to files | |
| Range fold | `range-fold`, `range-fold-<i>` | 1, and up to 2 | Merges recent changes into range indexes | `--no-range-fold-thread` |
| Adjacency build | `adjacency-build`, `adjacency-build-<i>` | 1, and up to 2 | Builds and repairs the adjacency tables that readers asked for | `--no-adjacency-build-thread` |
| Index build | `index-build`, `index-build-<i>` | 1, and up to 2; none by default | Builds the undeclared range indexes that statements seek | On only with `--index-build-thread` |
| Constraint build | `constraint-build-0` | 0 or 1 | Builds again, or drops, a constraint left half built | |
| Statement watchdog | `statement-watchdog` | 1 | Every 100 ms, stops statements that are past a timeout or whose login has expired or been revoked | |
| Counters | `stats` | 1 | Writes the counter and memory lines, when something changed | |
| Memory reclaim | `memory-reclaim` | 1, where a memory ceiling is governed | Gives back caches when memory is short, and restores them later | `--memory-max-mb 0` |
| Memory governor | `memory-governor` | 1, in the server program | Samples the process's memory every 100 ms and refuses new statements when it is short | `--memory-max-mb 0` |

A pool of "up to 2 to 4" has at most a quarter of the CPUs, at least 2 and at most 4.

## Only when configured or needed

| Thread | Name | Runs when |
|---|---|---|
| Audit trail | `audit` | An audit trail is configured |
| Audit export | `audit-syslog` | Records go to a syslog collector, one for each |
| Audit release | `audit-release` | An audit trail is configured: holds each reply until its records are durable |
| Key rotation | `key-rotation`, `root-rotation`, `column-key-rotation` | A rotation period is set |
| Column key moves | `column-key-moves` | Column keys are left to move to their namespace |
| Column backfill | `backfill-resume` | A column backfill, or the drop or reseal of a column key, was interrupted |
| Marker keying | `marker-keying` | Constraint markers of an older directory must be given their key |
| TLS reload | `tls-reload` | TLS is configured: loads replaced certificates, or renews from OpenBao |
| Metrics | `engram-metrics` | `--metrics-addr` or its setting is given |
| Local accounts | `local-account-sources` | Local accounts are configured: records the addresses they log in from |
| Backup | `engram-backup`, `engram-backup-schedule` | A backup runs, or a schedule is set |
| Signals | `stop` | The server program: waits for a termination signal |
| OpenBao token | `bao-renew` | OpenBao is configured: renews the login. Runs until the process ends. |
| Log callback | `engram-log-pump` | A C program has installed a log callback |

## Logins

The authentication threads take logins from a queue, so a slow identity provider holds no worker.

- **One thread is kept free of identity providers.** With N threads, at most N - 1 wait on a provider at once, and at least
  one may. So with two or more, a provider that stops answering still leaves a thread for passwords and certificates.
- **The queue holds 64 logins** (`--auth-queue`). One more is refused at once, with an error the client can retry. A login
  whose connection has closed is not verified, and keeps its place until a thread takes it.
- **One source cannot fill the queue.** It may hold as many places as the connections not yet logged on that one address
  may have (`unauthenticated_per_source`, 8 by default), and never more than half of the queue. A queue of one place is
  the exception. An IPv6 client is counted by its /64 network, as it is for the login throttle and for the limit on
  connections not yet logged on.
- A client that a program relays with `authenticate_from` is a source of its own. A program's own in-process logins are
  limited only by the length of the queue.

## Why background work is split

**The refresh is apart from storage.** The storage thread's work grows with the whole store, and a merge can run for
minutes. A refresh is as large as the recent changes. If it waited behind a merge, readers would find their structures
out of date and repair them themselves.

**A paged compaction is apart from spills.** For the same reason: a spill that waited behind a merge would let memory
grow.

**Pools are keyed by tenant.** A tenant's job of one kind runs on one thread, and never two at once. A tenant whose job
is long holds one thread, and the others go on. If there are more tenants than threads, they take turns in the order
their work fell due.

**Some work is serial while memory is short.** Each tenant's largest structure is copied while it is written or
folded. Over half the memory ceiling, sidecar writes, range folds and adjacency builds run for one tenant at a time. One
thread looks for range indexes that are due every 50 ms, and another for adjacency tables. A constraint build waits
while background work waits for memory. For each directory, one sidecar write runs at a time. A tenant that finds
another's write running tries at a later tick.

## The memory governor

The governor compares the process's memory with the ceiling:

| Memory | What happens |
|---|---|
| Above 90% | New statements are refused at once, with an error that says when to retry |
| At or below 80% | They are admitted again |
| At or above 80% | The reclaim gives back what the engine keeps for speed, at most once a second, down to 75% |
| At or below 75% for 5 seconds | The block cache may grow again into the room below that line |
| At or below 70% for 5 seconds | The other structures may come back |

A refusal does not hold a worker. If three seconds of refusals free less than 1% of the ceiling, one statement per
tenant is admitted at a time, so that work can finish. All are refused again once memory is at 90% and has risen 2% of
the ceiling above its lowest point since.

"Memory" is the resident set on Linux, the private commit on Windows and the physical footprint on macOS. The ceiling
defaults to what the platform lets the process use: the lower of the container's limit and the machine's memory on
Linux, the job object's limit or the machine's memory on Windows, and the machine's memory on macOS. On a platform where
the memory cannot be read, no governor runs, and boot reports the missing ceiling.

An embedded database has no governor. [Tuning](../reference/tuning-memory.md#statements-are-refused-for-memory) has the
operator's view.

## In the source

| What | Where |
|---|---|
| Every thread's start | [`crates/engram-server/src/control.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/control.rs): `spawn`, `spawn_sized`, `must_spawn` |
| Workers and background threads | [`crates/engram-server/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/lib.rs): `boot`, `spawn_flusher`, `spawn_sweep`, `spawn_statement_watchdog`, `spawn_audit_release` |
| The tenant-keyed pool | [`crates/engram-server/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/lib.rs): `RealmPool`, `maintenance_pool_threads` |
| Governor and reclaim | [`crates/engram-server/src/memory_reclaim.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/memory_reclaim.rs): `GovernorState`, `Admission` |
| Reading the process's memory | [`crates/engram-server/src/process_memory.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/process_memory.rs) |
| Authentication threads | [`crates/engram-server/src/auth_pool.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/auth_pool.rs): `AuthPool` |
| Rotation threads | [`crates/engram-server/src/at_rest.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/at_rest.rs) |
| Test: no thread is missing from the control | [`crates/engram-server/tests/every_thread_is_started_through_the_control_or_is_named_here.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/every_thread_is_started_through_the_control_or_is_named_here.rs) |

## Next

- [Scheduling](./concurrency-scheduling.md)
- [Request lifecycle](./request-lifecycle.md)
