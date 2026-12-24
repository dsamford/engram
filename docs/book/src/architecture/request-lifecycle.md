# Request lifecycle

This page follows one connection and one statement from socket to socket: how the database starts, which thread does
what, when a reply is released, and how a stop ends it all. For what happens inside a statement, read
[The query path](./query-path.md).

## In short

A reader thread takes bytes from the socket. An idle worker takes everything the connection has queued, runs it, and
holds the replies. A flusher makes the writes durable with one `fsync` for many connections, then hands each reply to
the connection's writer thread.

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant R as Reader
    participant W as Worker
    participant B as BoltServer
    participant S as Store
    participant F as Flusher
    participant Wr as Writer
    C->>R: bytes
    R->>W: queued on the connection
    W->>B: feed(bytes)
    B->>S: run the statement
    S-->>B: rows
    B-->>W: reply bytes, held
    W->>F: replies of this turn
    F->>S: one fsync for every waiting turn
    F->>Wr: release the replies
    Wr->>C: bytes
```

## A statement, step by step

### The reader applies backpressure

Each connection may have 8 MiB of bytes queued and not yet taken by a worker (`max_inflight_bytes`). Past that, the
reader waits before it reads more. Without the limit, a fast client could fill memory ahead of a slow engine.

### A worker takes a turn

A *turn* is every message that has come for one session since its last turn. A worker serves one session per turn. It
does not go on to a neighbour, because the replies of a turn wait for the whole turn.

Sessions are not tied to workers. [Scheduling](./concurrency-scheduling.md) says which session goes next and how
tenants share the workers.

### The clock is set

The worker calls `graph.set_wall_ms(now)` and then `BoltServer::feed`. Everything below reads the time it was given.

### The session decides what may run

`feed` assembles the message, decodes it, and moves the protocol's state machine. For a `RUN` it then:

1. checks that the login is still valid and the transaction has time left;
2. reads an `EXPLAIN` or `PROFILE` prefix, if there is one;
3. finds the parsed statement in the [statement cache](./planner-statement-cache.md), or parses it;
4. checks the principal's rights and limits, and that any planner hint names an index that exists;
5. runs the statement.

A single statement that may write runs in a transaction of its own. If its commit finds that something it read or
wrote has changed, the session runs it again. See [Locks and conflicts](./concurrency-locks.md#conflict-escalation).

### A panic ends one session

The worker catches a panic around `feed`. The client is answered with a database error, which drivers do not retry,
and the session is then closed. The worker goes on to the next session. If there is no version negotiated yet, or the
database can no longer promise durability, there is no answer to send and the connection is only closed.

### The replies are held

The worker gives the turn's replies to the flusher. The flusher takes every turn waiting, runs one `fsync` that covers
all of them, and releases the replies. With one client that is one `fsync` per write. With many clients, the turns that
arrive during one `fsync` share the next.

The worker releases a turn itself when the log is already durable past everything the turn could have read and none of
the worker's earlier turns is still with the flusher. Replies are numbered per connection, so turns served by
different workers are still sent in order.

Without group commit (`--no-group-commit`), each write runs its own `fsync`.

On a server that authenticates, a reply may also have to wait for the audit records it follows. A separate thread
does that waiting. If a record does not become durable in time, the connection is closed without an answer, unless
the audit policy says otherwise. See [Security posture](../using/security.md).

### After the turn

| Check | When it triggers | Who acts |
|---|---|---|
| Refresh of derived structures | `--refresh-after-writes` commit stamps since the last request | The worker asks; the refresh thread runs it |
| Seal the tail | `--seal-after` versions in the tail | The flusher, after the replies have gone; the worker without group commit |
| Spill or compaction | Only after that seal: always in paged mode, otherwise past `--compact-after` segments or the tombstone ratio | The storage thread |

The storage thread also seals a tail that has stopped growing, or that has waited long, so that recent data reaches disk
under a light load.

The tombstone ratio also needs a minimum number of versions (`tombstone_min_versions`), so a very small store is not
compacted for a handful of deletes.

## What a client waits for

| A client waits for | A client does not wait for |
|---|---|
| A worker to become free | Sealing |
| Its own statement | Spilling to disk |
| One `fsync`, shared with other turns | Compaction |
| Its audit records, on a server that authenticates | The refresh of derived structures |
| | Truncating the log |

A reader can still do some of the background work itself, when a structure it needs is out of date and cheap to
repair. [Derived structures](./derived-structures.md) has the rules.

## An in-process session

A session opened through the library is served by the same workers and the same `BoltServer`. Its caller puts messages
in the same queue that a socket's reader does, and its replies come back on a channel.

One thing differs. A statement is sent as one `ToEngine::Run` message, which holds the `RUN` bytes and a typed call.
The call takes the result out of the session directly (`BoltServer::take_result`), so the rows are not encoded and then
decoded. The reply is held and released exactly as a socket's is.

## Startup

```mermaid
flowchart TD
    A["Lock the data directory"] --> B["Bind the listener"]
    B --> C["Open the keys and the store, replay the log"]
    C --> D["Start the audit trail"]
    D --> E["Seal the recovered tail"]
    E --> F["Start background threads"]
    F --> G["Warm the default graph"]
    G --> H["Start the flusher and the workers"]
    H --> I["Load TLS, accept connections"]
```

The lock and the bind belong to the server program. Everything from the store to the workers is one function, `boot`,
which an embedded database runs too, through `Host::start`. An embedded database has no listener until you call
`serve`.

Three parts of the order matter:

- **The lock comes before the bind.** A second server on the same data is refused without ever taking the port from
  the first.
- **The recovered tail is sealed.** Readers of the tail share latches with writers. Readers of a segment take none.
- **Warming comes before the first connection.** The first query does not pay to build the graph's basic structures.
  The setting `warm_caches` turns warming off.

The server program gives `boot` the process's `ENGRAM_*` variables. An embedded database gives it none.

If a thread the database needs cannot be started, `boot` fails and nothing is served.

## Durability failure

A failed `fsync` is fatal. The writes are already visible to other sessions and cannot be made durable, so no later
answer can be trusted to survive a restart.

| Where | What happens |
|---|---|
| The server program | It answers nothing more, stops in order, releases the directory's lock and exits with status 3. A restart recovers what was durable. |
| An embedded database | It is *poisoned*. The failed replies are withheld, their connections are closed, and every later statement is refused. Your process goes on. Close the database and open it again. |

A log that refuses a write behaves the same way. See
[A write-ahead log that refuses a write](../using/durability.md#a-write-ahead-log-that-refuses-a-write).

## Stopping

`Host::shutdown` is the one way to stop. The server program uses it for a termination signal and for a durability
failure.

1. No new connections. Listeners close and periodic threads end their waits. A reader waiting on a quiet socket
   notices within half a second.
2. The workers finish what they were already given.
3. After the grace period, statements still running are cancelled and answered as terminated by the close, which a
   client may retry.
4. Each socket's reading side is closed. Writers go on until the replies held for them are out.
5. The flusher, the audit-release thread and the background threads end, and every thread is joined.
6. The log is synced once more.
7. The audit trail is closed with its last beacon.
8. When every thread has ended, the graphs are dropped, the log is given up, the segment files are closed and the key
   table is released.

If a thread is still running at the end, the report names it and step 8 is not done. The caller must then keep the
directory's lock. A second call waits again.

## In the source

| What | Where |
|---|---|
| Boot, the worker loop, the flusher | [`crates/engram-server/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/lib.rs): `boot`, `spawn_flusher`, `Serving` |
| Accepting, readers, writers | [`crates/engram-server/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/lib.rs): `accept_loop`, `spawn_reader`, `spawn_writer` |
| The messages a worker takes | [`crates/engram-server/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/lib.rs): `ToEngine`, `Route` |
| TLS connections | [`crates/engram-server/src/tls.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/tls.rs) |
| Start, connect, serve, stop | [`crates/engram-server/src/host.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/host.rs): `Host`, `ShutdownReport` |
| Stop, thread list, durability policy | [`crates/engram-server/src/control.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/control.rs): `Control`, `FatalPolicy` |
| The program's own stop and exit codes | [`crates/engram-server/src/process.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/process.rs): `serve_until_stopped`, `Stopped` |
| The protocol state machine | [`crates/engram-bolt/src/server.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/server.rs): `BoltServer::feed`, `failure_after_a_panic` |
| The directory lock | [`crates/engram-store/src/dirlock.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/dirlock.rs): `DirLock` |
| Test: a panic is answered, then the session ends | [`crates/engram-server/tests/a_statement_a_panic_ends_is_answered_before_its_session_ends.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/a_statement_a_panic_ends_is_answered_before_its_session_ends.rs) |
| Test: replies keep their order | [`crates/engram-server/tests/replies_keep_their_order_beside_a_workers_audit_hold.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/replies_keep_their_order_beside_a_workers_audit_hold.rs) |
| Test: a stop releases everything | [`crates/engram-server/tests/a_stopped_database_releases_its_port_its_threads_and_its_data.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/a_stopped_database_releases_its_port_its_threads_and_its_data.rs) |

## Next

- [The query path](./query-path.md): inside a statement
- [The write path](./write-path.md): inside a commit
- [Concurrency](./concurrency.md): workers, locks and background threads
