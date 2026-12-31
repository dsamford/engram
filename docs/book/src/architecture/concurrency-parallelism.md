# Parallelism inside a statement

One statement can split a step into *morsels*, small groups of rows, and run them on several threads. The result is the
same, byte for byte, as on one thread. This page says which steps split, when, and what limits it.

## In short

- `--query-parallelism` sets how many threads one statement may use: every CPU the process may use, by default. Below 2,
  nothing splits. `ENGRAM_QUERY_PARALLELISM` sets it too.
- All statements share one budget of threads. A statement that finds it empty runs on its own thread and does not wait.
- A statement in an open transaction does not split, except for graph algorithms.

```mermaid
flowchart LR
    A["Rows of a step"] --> B["Cut into morsels"]
    B --> C["Calling thread"]
    B --> D["Helper"]
    B --> E["Helper"]
    C --> F["Join in morsel order"]
    D --> F
    E --> F
```

## How a step runs

1. The operator checks its own conditions (below) and asks for the executor.
2. It cuts its rows into morsels and gives each a place for its result.
3. The executor takes what the budget allows, and runs the morsels. The calling thread works too.
4. The operator joins the results in morsel order.

Step 4 is the operator's duty. The executor promises only that every morsel has run before it returns. It does not
promise which thread runs one, or when.

Workers carry the statement's context: its rights, its key view, its cancel flag, its memory count, its counters. So a
value built on a worker is held to the same rules, and a stop reaches every worker.

## Which steps split

| Step | Where | Smallest input |
|---|---|---|
| Expanding a hop | Pipeline | 256 rows |
| Walking a variable-length hop breadth first | Pipeline | 256 rows |
| The [count fold](./planner-count-fold.md) | Pipeline | 2 rows |
| Grouping | Pipeline and column scans | Depends on the shape |
| Input rows, seeds, a stage's continuation, an aggregate by its seed | [General path](./query-path-general.md#splitting-across-threads) | 256, or 2 when each row is heavy |
| PageRank, label propagation, triangles, clustering | [Graph algorithms](./graph-algorithms-running.md) | 65,536 nodes, or 1,048,576 edges |

Every one of them, except the algorithms, also needs:

- an installed executor;
- its switch on;
- no open transaction on the thread. A transaction's writes and its record of reads belong to one thread. A worker would
  read committed data and record nothing.

**Why the fold's minimum is 2.** A row of an expand is a cheap probe. A row of a fold is a whole nested walk. LSQB query
3 starts from countries, and the LDBC social network has 111 of them at every scale, so with a minimum of 256 it would
always run on one thread. The fold also cuts four morsels for each worker when it keeps no memo, because its rows are
very uneven. With a memo it cuts one per worker, since each morsel builds its own.
`Graph::set_parallel_fold_min_rows` changes the minimum in tests. There is no flag.

## The budget

`ENGRAM_PARALLEL_SLOTS` sets the number of threads that parallel steps may use across the whole process. It defaults
to the width of one statement.

| The step is granted | It runs |
|---|---|
| Two or more | On up to that many threads |
| One or none | On the calling thread alone |

**It never waits.** Waiting would turn a shortage of CPU into a queue, and slow the statements that are already the
slowest.

A step granted less than it asked for asks again between two of its parts, so one that began alone is joined as other
statements hand their threads back.

**It limits extra threads, not statements.** Ten statements always run on ten threads. The budget limits how many more
they may use.

Without a budget, C clients could start C times the width in threads. Under a CPU quota, that makes reads slower as
clients are added, not only less efficient.

**A tenant has a share of it.** Once the server serves a second realm, one realm may hold at most
`realm_parallel_percent` of the budget, 50 by default. This also never waits.

### Helpers start only when needed

Starting a thread costs more than a small step. So the calling thread starts at once, and one helper waits 250 µs
first. If the step ends before that, the helper goes home. Otherwise it joins, and helpers start two at a time
while there are more unclaimed morsels than helpers about to claim one. A short step pays for at most one thread it did
not use. A step with a few heavy morsels gets a thread for each, up to its grant.

## What does not change

- **The row budget.** Workers of one step share one count, and stop where the serial run would.
- **Read guarantees.** A worker reads committed data row by row, as the serial loop does.
- **Errors.** Which row raises an error may differ when several would.

## Turning it off

| To compare | Use |
|---|---|
| All parallelism with none | `--query-parallelism 1` |
| The parallel count fold alone | `ENGRAM_NO_PARALLEL_FOLD` |
| Parallel algorithms alone | `--no-algo-parallel` |
| With no shared budget | `ENGRAM_PARALLEL_SLOTS` set to the width times the number of clients |

## In the source

| What | Where |
|---|---|
| The trait | [`crates/engram-graph/src/scoped_exec.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/scoped_exec.rs): `ScopedExec`, `SerialExec` |
| The server's executor | [`crates/engram-server/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/lib.rs): `ThreadScopeExec`, `take_parallel_slots`, `RealmShares`, `RAMP_AFTER` |
| The context workers carry | [`crates/engram-graph/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/lib.rs): `exec`, `CarryShape` |
| Expand and fold | [`crates/engram-graph/src/pipeline.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/pipeline.rs): `expand_parallel`, `fold_tail`, `fold_groups_parallel` |
| The general path | [`crates/engram-graph/src/interp.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp.rs): `rows_exec`, `seed_exec`, `continuation_exec` |
| Test: a parallel expand is the serial one | [`crates/engram-graph/tests/parallel_expand.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/parallel_expand.rs) |
| Test: the general matcher | [`crates/engram-graph/tests/the_general_matcher_drives_in_parallel.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/the_general_matcher_drives_in_parallel.rs) |

## Next

- [Locks and conflicts](./concurrency-locks.md)
- [Environment variables](../reference/environment.md)
