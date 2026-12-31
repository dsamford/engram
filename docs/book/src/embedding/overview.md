# Embedding Engram

Engram is a server and also a library. Your program can open a database in its own process, run Cypher against
it without a network connection, and serve the same database to other programs over Bolt when you need that.
Read this page to decide whether to embed and what changes when you do.

```rust,ignore
use engram::{Database, Error, Options};

fn main() -> Result<(), Error> {
    let db = Database::open(Options::durable("./data"))?;
    let mut session = db.session()?;
    session.run("CREATE (:Person {name: $name})", [("name", "Ada")])?;
    db.close()?;
    Ok(())
}
```

| page | read it to |
|---|---|
| [The Rust library](./rust.md) | build your first program with the `engram` crate |
| [Rust API tour](./rust-api.md) | look up options, sessions, values, errors, administration and tools |
| [The C API](./c-api.md) | use Engram from C, or from any language that can call C |
| [C API functions](./c-api-functions.md) | look up a function, an option or the value encoding |
| [Serving an embedded database](./serving.md) | let drivers connect to your program's database |

## How it fits together

```mermaid
flowchart LR
    subgraph P[Your process]
        A[Your Rust code] --> L[engram crate]
        B[Your C code] --> C[engram_c] --> L
        L --> E[engine workers]
        S[Bolt listener, optional] --> E
        E --> D[store]
    end
    X[Bolt drivers] --> S
    D --> F[data directory]
```

An in-process session and a Bolt connection reach the same engine workers and the same store.

## You get the whole database

An in-process session is run by the same code as a Bolt connection. Only the network and the encoding of results
are missing. So these hold in both:

- **Authorization.** A session is who it logged in as and may do what its grants allow.
- **Limits.** Rate limits and the row budget apply.
- **Auditing.** What a session does is recorded, and no answer is given when its record cannot be made durable.
- **Automatic retries.** An autocommit write that loses a race is run again.
- **Durability.** A write is acknowledged once it is on disk, and a read is answered once every write it could
  have seen is.
- **Isolation of panics.** A statement that panics ends its session, not your process.

## Embedded or server?

| | embedded | `engram-server` |
|---|---|---|
| cost per statement | a hand-off to an engine thread | a network round trip as well |
| who shares the data | your process, and drivers if you serve it | anyone with access |
| process lifetime | yours | its own |
| the memory ceiling | none. The row budget counts a statement's rows, not its memory | `--memory-max-mb` |
| a failed disk | the database is [poisoned](#a-failed-disk-poisons-the-database), and your program goes on | the process stops with status 3 |

### What a statement may take

An embedded database bounds its caches and what one graph algorithm may need. It doesn't bound what one statement
holds: a query that gathers everything takes the memory of your program. On a server a statement has a share.

To bound the time instead, give a statement [a limit, or stop it](./rust-api.md#limit-or-stop-a-statement) from another
thread.

### What the hand-off costs

Measured on one in-memory database served both ways from one process, on a Windows host
([the in-process floor](../measurements/in-process-floor.md)), microseconds per statement at one client:

| statement | over Bolt, loopback | in-process |
|---|---:|---:|
| `RETURN 1` | 146 | 10 |
| a point read by an indexed property | 204 | 36 |
| a one-hop traversal | 266 | 56 |
| a node create, in memory | 292 | 92 |

Those are one machine's figures on one day. Embedding removes a fixed cost per statement, so small statements
gain the most. A durable write costs its `fsync` either way: on a durable store the same page measures 508 node
creates a second over Bolt and 555 in-process at one client, and 2,408 and 2,403 at eight clients, where the
ranges overlap. Both share the same group commit.

For bulk work, send many rows in one statement with `UNWIND $rows AS row …`.

**Tuning the hand-off.** A waiting thread looks for its reply a number of times before it sleeps, because
sleeping and waking cost more than a small statement. `Options::handoff_spin` sets the number: 4,000 by default
(`DEFAULT_HANDOFF_SPIN`), and 0 sleeps at once. At most half the machine's cores spin at a time, and on a
one-core machine none do. If you have a write-heavy program with more threads than cores, measure both. See
[Concurrency](../architecture/concurrency.md).

## What the library does to your process

| it does not | detail |
|---|---|
| end the process | no `exit`, and no `abort` unless you ask with `OnFatal::Abort` |
| install a signal handler or an allocator | in a static musl build, install an allocator such as mimalloc yourself. musl's own does not scale with threads |
| read environment variables | unless you call `Options::from_env`, which returns what it read |
| write to standard error, once you give it a log sink | until then its log lines go there. Rust's own panic hook still prints a panic |
| leave threads running after a close | except the OpenBao token renewal and a syslog audit exporter. See [Known limits](../known-limits.md#embedding) |

The log names a statement that grows the process's memory by 32 MiB or more. The settings
`statement_growth_report` and `statement_growth_exact` control this. By default memory is read again only after
a statement that ran for a millisecond or more, and compared with a reading at most 100 ms old. `true` for the
second setting reads it before and after every statement. `false` for the first reads nothing. See
[Observability](../reference/observability.md).

## A failed disk poisons the database

If the write-ahead log cannot be written or synced, the database is **poisoned**. From then on it answers
nothing, not even a read, because a read could show data that a restart will not have. Every session and
listener is refused with the reason (`Poisoned`, 9001).

Close the database and open it again. Everything that was acknowledged is recovered.

If your program is supervised, `OnFatal::Abort` ends the process at once instead. The next open recovers the
data and takes over the lock.

## One directory, one database

A durable database locks its data directory while it is open. A second open of the same directory, from this
process or another, is refused with `Locked` (6004), because two writers would corrupt the log.

- The operating system releases the lock when a process ends, and the next open takes it over and says so in
  its report. On a filesystem without file locks, a stale `LOCK` file is refused, and the error names the file
  to remove. See [the directory lock](../using/durability.md#the-directory-lock).
- A close releases the lock only when every thread has stopped. Otherwise it keeps the lock and says so.

**Several databases in one process** are fine when their directories differ. They share the process's counters,
log sink and parallelism budget. They do not share out memory: each sizes itself as if it were alone, and
nothing warns you. Give each its own figures:

| setting | controls |
|---|---|
| `budget_memory_mb` | the memory from which the row budget, the adjacency tables and the statement caches are sized |
| `prop_column_budget_mb` | the property column cache. Unless set, a sixteenth of the memory, at most 1 GiB |
| `row_budget` | the row budget alone |

The adjacency tables never go below a floor of 64 M entries, 1.5 GiB at 24 bytes each
(`ADJ_TABLE_MAX_ENTRIES` in [Constants](../reference/constants.md)). Any database given 24 GiB or less has that
floor.

## What is not there yet

| missing | what happens instead |
|---|---|
| streaming results | a result is complete before you get its first row. The row budget bounds it |
| prepared statements | a parse is cached by its text, for each graph |
| opening a session as someone without their credential | log in with a password or a bearer token |
| a memory ceiling for one statement or the process | see [what a statement may take](#what-a-statement-may-take). Set `budget_memory_mb` when your process may use less memory than the platform reports, as inside some Windows jobs |
| a release on crates.io | use a path or git dependency |

The plain offline export, import and restore refuse a directory or backup that is encrypted at rest. Use the
[keyed forms](./rust-api.md#offline-tools).

The library makes no [type check](../using/cypher-support-gaps.md#the-type-check-before-a-statement-runs) before a statement
runs.

## In the source

| What | Where |
|---|---|
| the Rust library | [`crates/engram/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/src/lib.rs) |
| open, close, locking and poisoning | [`crates/engram/src/database.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/src/database.rs): `Database` |
| the engine host both ways in share | [`crates/engram-server/src/host.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/host.rs): `Host` |
| tests | [`the_library_reads_no_environment_unless_it_is_asked.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/tests/the_library_reads_no_environment_unless_it_is_asked.rs), [`a_poisoned_database_answers_nothing_until_it_is_reopened.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/tests/a_poisoned_database_answers_nothing_until_it_is_reopened.rs), [`an_in_process_session_is_held_to_its_principals_grants.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/tests/an_in_process_session_is_held_to_its_principals_grants.rs) |
