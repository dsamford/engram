# Concurrency

Engram runs many threads over one shared, versioned store. This page gives the model in outline and links to the detail:
which threads exist, how sessions reach them, how one statement uses several, and what waits for what.

## In short

- **Readers and writers do not block each other.** A reader sees versions. A writer adds new ones.
- **Any idle worker can serve any session.** One session is served by one worker at a time, so its messages are answered
  in order.
- **A write that lost a race runs again.** Its commit is checked against what others committed meanwhile. A key with
  heavy contention gets a queue.
- **Background work has its own threads.** Compaction, refreshes and syncs do not run on a worker.
- **Tenants share the workers.** One tenant's long statements cannot hold them all.

```mermaid
flowchart LR
    R["Readers, one per connection"] --> Q["Queue of sessions"]
    Q --> W["Engine workers"]
    Q --> L["Lane: setup and writes"]
    W --> F["Flusher: fsync"]
    L --> F
    F --> Wr["Writers, one per connection"]
    W -.-> H["Morsel helpers"]
    B["Background threads"] --> S["Store and graphs"]
    W --> S
    L --> S
```

| Detail page | What it answers |
|---|---|
| [Threads](./concurrency-threads.md) | Every thread, how many, what it does, and which flag turns it off |
| [Scheduling](./concurrency-scheduling.md) | Which session runs next, tenant shares, the lane, standby workers, the in-process hand-off |
| [Parallelism inside a statement](./concurrency-parallelism.md) | How one statement uses several threads, and the limits |
| [Locks and conflicts](./concurrency-locks.md) | Every lock, the order they are taken in, commit checks, conflict escalation |

## The rule behind it

The engine crates start no thread. The server starts every one, in a place where a stop can join it. Parallelism
inside a statement enters through one trait, which the engine calls and the server implements.
[The three decisions](./three-decisions.md#d2-the-engine-never-starts-a-thread) explains why.

## What waits for what

| Who | Waits for | For how long |
|---|---|---|
| A client | A free worker, its statement, one shared `fsync`, and its audit records if the server authenticates | The statement timeout bounds each statement |
| A reader of data | Nothing, for sealed segments. A shard's latch, for recent writes. | Very short |
| A writer | The log latch at commit. An entity's lock, if it lost a race on that key. | Short, unless one key is very busy |
| A worker | Nothing on disk for a commit: the flusher syncs. Reads may wait for the disk in paged mode. | |
| A statement that needs a derived structure | The build or repair of it, if it must do that itself | Until its stop flag is set, at most |
| A seal | Every writer, for the time it takes to move the tail | Short |
| Compaction | Another compaction | |
| A stop | The grace period, then a cancel | Given by the caller |

## What is not concurrent

- **A statement in an open transaction** runs on one thread. The transaction's buffered writes and its record of reads
  belong to that thread. The graph algorithms are the exception: their kernels read a finished copy of the graph.
- **Sealing** takes the log latch and every shard's latch.
- **Commits** pass through the log latch one at a time. The work that can be done outside it, such as hashing the
  records, is.
- **Compaction** runs one at a time per store.
- **A tenant's background work** of one kind runs one job at a time for each tenant.

## What reads promise

Within a transaction that only reads, a statement sees one snapshot. An autocommit statement sees committed data, row by
row, so a commit that lands while it runs can be seen by later rows and not earlier ones. Splitting a statement over
threads changes which rows are later. It does not add a new kind of anomaly.
[Transactions and isolation](../using/transactions.md) has the guarantees.

## When something fails

| Failure | Effect |
|---|---|
| A panic in one session's statement | That session is answered with an error and closed. The worker goes on. |
| A panic in a background thread that the database needs | It is logged, counted and named by the health check. The thread is not restarted until the database is. |
| A failed `fsync` | The database stops answering. See [Durability failure](./request-lifecycle.md#durability-failure). |

## In the source

| What | Where |
|---|---|
| Starting and stopping threads | [`crates/engram-server/src/control.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/control.rs): `Control`, `must_spawn`, `ended_by_a_panic` |
| The queue and the workers | [`crates/engram-server/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/lib.rs): `Dispatch`, `DispatchState`, `Turn` |
| The parallelism trait | [`crates/engram-graph/src/scoped_exec.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/scoped_exec.rs): `ScopedExec` |
| The store's shared state | [`crates/engram-store/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/lib.rs): `StoreInner`, `LogState` |

## Next

- [Request lifecycle](./request-lifecycle.md)
- [The three decisions](./three-decisions.md)
