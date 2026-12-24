# Architecture overview

Engram is one database: a set of threads over one shared, versioned store. It runs as a server that speaks Bolt, or
inside your own program through a library. Read this page first. It gives the whole system in outline, and links to
the page for each part.

## The layers

Each layer knows only the ones below it. The diagram shows the path a statement takes, top to bottom.

```mermaid
flowchart TB
    LIB["engram, engram-capi: library and C ABI"]
    SRV["engram-server: threads, sockets, clock"]
    BOLT["engram-bolt: the protocol and the session"]
    SEC["engram-authz, engram-audit: identity, policy, audit chain"]
    CY["engram-cypher: lexer, parser, evaluator"]
    GR["engram-graph: planner, execution, indexes"]
    ST["engram-store: versioned key-value store"]
    CR["engram-crypto: keys and sealing"]
    LOG["engram-log: write-ahead log"]

    LIB --> SRV --> BOLT
    BOLT --> SEC
    BOLT --> GR
    GR --> CY
    GR --> ST
    ST --> LOG
    ST --> CR
    SEC --> CR
```

| Layer | What it does | What it never does |
|---|---|---|
| `engram-server` | Starts every thread, owns the sockets and the clock, boots and stops the database | Decide an answer |
| `engram-bolt` | Turns bytes into statements and results into bytes, holds the session's state and its rights | Open a socket |
| `engram-cypher` | Turns text into a statement and evaluates expressions | Read the graph |
| `engram-graph` | Plans and runs statements, keeps the indexes and other derived structures | Start a thread |
| `engram-store` | Stores versioned keys and values in memory and on disk | Know what a node is |
| `engram-log` | Appends committed writes to one hash-chained log | Read a payload |

[Crate map](./crate-map.md) lists all 25 crates and the rules between them.

## The life of a read

`MATCH (p:Person {name: $name})-[:KNOWS]->(f) RETURN f.name`

1. A reader thread takes the bytes from the socket and queues them on the connection.
2. An idle engine worker takes the connection's queued messages as one *turn*.
3. The session decodes the message, checks what the principal may do, and looks up the parsed statement in a cache.
4. The planner picks where to start: here, an index on `Person(name)`.
5. The statement runs. A fast path claims it if one recognises its shape. Otherwise the interpreter runs it.
6. Reads look in the writable *tail* first, then in the immutable *segments*, newest first.
7. The reply is held until everything it could have seen is on disk, then the writer thread sends it.

Detail: [Request lifecycle](./request-lifecycle.md), [The query path](./query-path.md), [The planner](./planner.md).

## The life of a write

`MATCH (p:Person {name: $name}) SET p.age = 41`

1. Steps 1 to 5 are the same. The statement runs in a transaction, so its writes are buffered and its reads are
   recorded.
2. At commit, the store takes the log latch and checks that nothing the transaction read or wrote has changed. If
   something has, the statement runs again.
3. The writes get one commit timestamp, go into the log, and become visible to every reader.
4. A flusher thread runs one `fsync` for all the replies waiting, and only then releases them.
5. Later, background threads seal the tail into a segment, write segments to disk, merge them, and bring the
   indexes up to date.

Detail: [The write path](./write-path.md), [The commit log](./commit-log.md).

## Where state lives

| State | Where | Survives a restart |
|---|---|---|
| Committed writes | The write-ahead log, `engram.wal` | Yes, unless the store is memory only |
| Recent versions | The tail: 64 shards in memory | Rebuilt from the log |
| Older versions | Segments: in memory, or files on disk in [paged mode](./paged-mode.md) | Yes, in paged mode; otherwise rebuilt from the log |
| Indexes, label memberships, adjacency tables | [Derived structures](./derived-structures.md) in memory | Rebuilt, or adopted from sidecar files in paged mode |
| Tenant keys | The key table, wrapped by a root key | Yes |
| Roles, grants, bindings | Rows of the store, in the system realm | Yes, unless the store is memory only |
| Audit records | A log of their own, on a server with a data directory or one named in `[audit]` | Yes |
| Open sessions and results | The engine, per connection | No |

Everything a tenant owns sits under a *realm* and a *namespace*, which are the first two parts of every key. See
[Key encoding](./key-encoding.md).

## The invariants

These hold everywhere. Code that breaks one is wrong even if its tests pass.

1. **No reply leaves before what it could have read is durable.** This is true with group commit on, the default,
   and off.
2. **Log order is commit order.** Timestamps are allocated under the log latch.
3. **The log is written before the data is visible.** Recovery is a replay.
4. **A sealed segment never changes.** Readers need no lock on it.
5. **A derived structure is a cache.** It can be dropped and rebuilt from the store at any time, and one that cannot
   be shown to be current is not served as current.
6. **A fast path may decline, never differ.** Each one gives the answer the general path gives.
7. **The engine crates start no thread and read no clock to decide an answer.** The server gives them both.
   [The three decisions](./three-decisions.md) explains why.
8. **A statement reads and writes only the namespaces it was admitted for.** The store checks this again, below the
   session.

## Threads

A server runs one accept loop per listener, two threads per connection, `--workers` engine workers, and about a dozen
background threads. All of them are started by `engram-server`, which can stop and join them.
[Threads](./concurrency-threads.md) has the complete table.

## Where to go next

| You want to | Read |
|---|---|
| Find the file for a topic | [Source map](./source-map.md) |
| Know why the code is shaped this way | [The three decisions](./three-decisions.md) |
| Follow one request through the threads | [Request lifecycle](./request-lifecycle.md) |
| Understand how a query is answered | [The query path](./query-path.md), then [The planner](./planner.md) |
| Understand how a write is committed | [The write path](./write-path.md) |
| Know how data is stored | [The storage engine](./storage-engine.md), [Paged mode](./paged-mode.md) |
| Know what is cached and how it stays right | [Derived structures](./derived-structures.md), [Indexes](./indexes.md) |
| Understand locks, workers and tenant shares | [Concurrency](./concurrency.md) |
| Use or change an algorithm procedure | [Graph algorithms](./graph-algorithms.md) |
| Know what is built but not used yet | [Seams](./seams.md) |

## In the source

| What | Where |
|---|---|
| Boot: the store, the graphs, every thread | [`crates/engram-server/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/lib.rs): `boot`, `Booted` |
| A database held as a value: start, connect, serve, stop | [`crates/engram-server/src/host.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/host.rs): `Host` |
| The session's state machine | [`crates/engram-bolt/src/server.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/server.rs): `BoltServer::feed` |
| Running one statement | [`crates/engram-graph/src/interp.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp.rs): `run_stmt`, `run_single` |
| The graph over the store | [`crates/engram-graph/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/lib.rs): `Graph` |
| The store | [`crates/engram-store/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/lib.rs): `Store`, `Transaction` |
| The library | [`crates/engram/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/src/lib.rs): `Database`, `Session` |
