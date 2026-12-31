# How Engram is different

This page compares Engram's design with the systems you may already use, and says what each choice buys and costs. Read
it when you are choosing a database, or when you want to know why Engram behaves as it does.

In one sentence: Engram is a log-structured, multi-version key-value store with a graph model on top, run as one
process. That makes writes and point lookups cheap. A large traversal is fast when the planner can use one of the
batch operators.

## The comparison

| system | shape | storage | execution |
|---|---|---|---|
| **Neo4j** | JVM server, can be clustered | fixed-size records, linked relationship lists, page cache | a row at a time |
| **Kuzu / LadybugDB** | embedded library | columnar, with adjacency stored as compressed sparse rows (CSR) | vectorized and factorized, with worst-case-optimal joins |
| **DuckDB** | embedded library | columnar, multi-version | vectorized, parallel by morsel |
| **SQLite** | embedded library | B-tree pages, rows | a row at a time |
| **Engram** | one-process server, or embedded library | multi-version LSM: memory table and immutable segments | columnar batches, parallel by morsel, with a row-at-a-time fallback |

A **morsel** is a small batch of rows that one thread works on. LadybugDB is the community continuation of Kuzu, whose
repository Kùzu Inc. archived in October 2025.

## Which to choose

| choose | when |
|---|---|
| **Kuzu / LadybugDB or DuckDB** | your work is analytical and embedded, and you want the best vectorized execution |
| **Neo4j** | you need clustering, replication or a mature operational story |
| **Engram** | you want a graph over a network protocol with no JVM or cluster, or the same engine in your process; you write a lot or look up single records; your graph is larger than memory; or you value reproducible runs |

Engram is pre-release: one process, no replica, and no outside security test. Read
[Known limits](../known-limits.md) first.

## Server and library

Neo4j is a server. Kuzu, DuckDB and SQLite run inside your process. Engram does both, with one engine.

- **As a server** it suits several programs or machines sharing one graph, and a database that outlives any one
  program.
- **As a library** it removes the socket. A session still runs on the engine's own threads through the code a Bolt
  connection uses, so authorization, the audit trail and durability are the same. The cost is a hand-off between threads
  for each statement, and results are not handed over as Arrow buffers.

A program can embed the database and serve it over Bolt at the same time. See
[Embedding Engram](../embedding/overview.md).

## How the graph is stored

This choice has the most consequences.

- **Neo4j** links relationships in lists through both end nodes. A traversal follows pointers, at a low cost for each
  step.
- **Kuzu** stores each node's neighbours together in a sorted array. A hop is a slice of that array, which suits
  batches.
- **Engram** stores rows in key order. A relationship is a record and two index rows, one under each end:

```text
'O' ‖ src:u64 ‖ type:u32 ‖ dst:u64 ‖ rel:u64     out half-edge
'I' ‖ dst:u64 ‖ type:u32 ‖ src:u64 ‖ rel:u64     in  half-edge
'L' ‖ label:u32 ‖ node:u64                        label membership
```

Keys sort byte by byte, so "every outgoing relationship of node *n* with type *t*" is one contiguous range.

For fast traversal, Engram also builds adjacency tables in memory from those rows, much like Kuzu's. They are a
[derived structure](../architecture/derived-structures.md): a cache that can be rebuilt, and not the stored form.

| what follows | |
|---|---|
| **Writes are cheap** | Adding a relationship appends rows. Nothing is rewritten in place |
| **Reads pay for freshness** | After a burst of writes, the tables must catch up. Background threads do it, and the server builds the tables before it accepts connections |
| **The bad case is a slow first read** | If nothing reads during a long burst of writes, the next reader may find much to catch up on. `--refresh-after-writes` controls how often the background catches up. Answers are correct throughout |
| **Segments are immutable** | They are read without locks, and in [paged mode](../architecture/paged-mode.md) block by block from disk, so memory follows the working set |

## How a statement runs

Engram runs what it can in columnar batches and splits large batches across threads. Other shapes run a row at a time.

Two expensive operators have a fast and a general form. A statement gets the fast form only when it provably gives the
same answer:

| operation | fast form | otherwise |
|---|---|---|
| variable-length paths | breadth-first, reaching each node once | enumerates every path |
| `shortestPath` | breadth-first over visited nodes, from both ends when unbounded | enumerates |

[Fast operators](../known-limits-engine.md#fast-operators) lists the conditions. Widening them is on the
[Roadmap](../roadmap.md#execution-engine).

Engram also differs from Kuzu in two ways:

- It has no general factorization, which keeps a join's result compressed. It has a targeted form for `count`, where a
  folded hop multiplies a weight and creates no rows.
- It has no worst-case-optimal joins. They win on cyclic patterns and lose on acyclic ones, such as friends of friends,
  which are most common here.

### Parallelism is passed in

The engine never starts a thread. It asks an executor its host installs:

```rust
pub trait ScopedExec: Send + Sync {
    fn width(&self) -> usize;
    fn for_each(&self, n: usize, f: &(dyn Fn(usize) + Sync));
}
```

| installed | what runs |
|---|---|
| nothing (the engine's default, and the simulator) | serial code |
| `SerialExec` | the parallel code path, on one thread |
| the server's pool | real threads, as many as `--query-parallelism` says, by default every available CPU |

Results are joined in morsel order, so a parallel run gives exactly the serial answer. The middle row lets tests cover
the parallel code deterministically, which an engine that owns its threads cannot do.

Work is split only when an executor is installed, enough rows are waiting, and no transaction is active on the thread.
See [Concurrency](../architecture/concurrency.md).

## Transactions

| system | writers | isolation |
|---|---|---|
| Neo4j | several, with locks | read committed by default |
| DuckDB / Kuzu | effectively one | snapshot |
| Engram | several, optimistic | single statements read committed; a transaction that writes is validated at commit |

- **A transaction that writes is checked at commit.** If something it read or wrote has changed, it is refused, and a
  driver retries it. A single writing statement gets the same check, and the server retries it.
- **New rows count too, for the common forms.** The check covers rows that would now match a condition the transaction
  recorded, at the cost of more retries. Some forms record none, so a phantom is still possible there: see
  [Conditions that are recorded](../using/transactions-isolation.md#conditions-that-are-recorded). Use a constraint for
  what must hold. `--no-precision-locking` turns it off.
- **A read outside a transaction** can see part of a commit that lands while it runs. Use an explicit transaction for
  one consistent view.
- **Inside the store, `cas` takes its lock before it reads.** A compare-and-swap therefore sees the current value, and
  two contenders cannot both succeed.

See [Transactions and isolation](../using/transactions.md).

## Dependencies and safety

- **`unsafe` code** is allowed only in the C ABI crate and six platform files, and `cargo xtask unsafe-fence` fails on
  any elsewhere.
- **231 third-party crates** are in `Cargo.lock`, all permissively licensed. Authentication, TLS, key management, and
  Parquet and Arrow files use established crates.
- **A native dependency may need one C compiler call**, with no cmake, no bindgen and no shared library. The one recorded
  exception is the mimalloc allocator, linked only into musl builds of the server.
- **There is no JVM**, so there is no heap to size and no garbage-collection pause.

See [Memory safety and the supply chain](../using/security-hardening.md#memory-safety).

## The measured standing

> Engram's figures are from a build of 30 December 2026, two days before 0.3.2. Two defaults have changed since, and the queries
> [tried again](../measurements/three-engines-sf3-sf10.md#tried-again-after-two-defaults-changed) are up to 35 times faster.
> **0.3.2 itself has not been fully benchmarked.** That comes with 0.3.3.

Against Neo4j 5.26.31 Community and PostgreSQL 17.11, each alone in a 40-CPU, 140 GiB container on the same type of server:
<!-- publish:headline:BEGIN -->Engram answered every query it was given but BI 17 at SF10<!-- publish:headline:END -->.
[Three engines at SF1, SF3 and SF10](../measurements/three-engines-sf3-sf10.md) has the tables and the method.

Three results reflect the design:

- **Contended writes suit it.** At SF3 with 64 clients Engram completes 6,372 updates a second on one hot record, against
  713 on Neo4j and 744 on PostgreSQL. Plain inserts suit the others: 12,793 new rows a second on PostgreSQL and
  5,795 on Neo4j, against Engram's 3,470.
- **Short statements cost it.** Engram's losses concentrate where the work is interpreting each row and not
  traversing: BI 5, Interactive IC7 and IS2, and FinBench's transfer-path queries. PostgreSQL wins the heavy BI joins, where hash
  joins stream columns.
- **Parallelism was on.** Every figure ran with a query pool 40 wide, the container's CPU quota, which is the default.

What the figures do not say:

- At SF10 Engram and Neo4j had one start, so the spread between starts is not known there.
- SF10 is the largest size run. SF30 and SF100 have not been.
- Neo4j Community runs each query on one thread. Its Enterprise parallel runtime was not measured.
- Kuzu and LadybugDB are not in the comparison.
- These are not official LDBC results.

So, on these workloads and this machine, Engram leads Neo4j on most queries and PostgreSQL on a majority, and each of
them leads Engram somewhere. A plan matters as much as an operator: see [The planner](../architecture/planner.md).

## Reproducible runs

Time, randomness and scheduling are passed into the engine's logic. The same seed in two processes gives a
byte-identical trace of the simulated executor, and the simulation over the engine reproduces its trace within one
process. The store's file access is real, and is tested by injected crashes. See
[Deterministic simulation](../development/simulation.md).

## In the source

| what | where |
|---|---|
| The executor trait | [`crates/engram-graph/src/scoped_exec.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/scoped_exec.rs), `ScopedExec`, `SerialExec` |
| Columnar batches | [`crates/engram-graph/src/pipeline.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/pipeline.rs), `DataChunk` |
| Path operators | [`crates/engram-graph/src/interp.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp.rs), `expand_var_length_bfs`, `try_shortest_path_bfs` |
| Serial and parallel answers are the same | [`crates/engram-graph/tests/parallel_fold_is_byte_identical.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/parallel_fold_is_byte_identical.rs) |

## Next

- [Architecture overview](../architecture/overview.md)
- [Measurements](../measurements/index.md)
