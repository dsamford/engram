# Limits: engine and library

This page holds the detail behind the operations, Cypher, embedding and scale rows of
[Known limits](./known-limits.md). Read it when a statement is refused or slow, when you plan exports, or when you
embed the engine.

## Exports

`engram.export.nodes` and `engram.export.relationships` return rows to the client. They gather every row of the label
or type first, and are held to the row budget like any statement.

`engram.export.file` writes to a file, 4,096 ids at a time:

- It walks ids in parts of at most 16,384. A stretch of ids with none of the label still costs a part, which reads
  nothing.
- No index lists a relationship type's relationships. A relationship export reads the type's population from the
  graph's adjacency, one walk over every relationship's key, and keeps it for the next reader until the type changes.
  It takes about 28 bytes a relationship, or 60 while it is built.
- If the type's relationships do not fit the statement's share of the row budget, or the statement is inside a
  transaction with writes, it walks every relationship of the graph instead.
- **Parquet** reads the label or type twice, first to type its columns. A row written between the two reads that no
  longer fits its column ends the export, refused by name. A property named like one of the row's own columns is
  refused: `id`, `element_id` and `labels` for a node, and `id`, `element_id`, `type`, `start_id` and `end_id` for a
  relationship.

**A crash can leave a file with no audit record.** The file is made durable under its own name before its audit record
is. A crash in between leaves the file, sealed or in the clear, with nothing on the trail. If the trail refuses the
record, or the statement fails or panics, the file is removed.

## The replica primitive

There is no replication in service. The store has a library type, `Replica`, that consumes a commit log and verifies it.
Nothing ships logs to it, and there is no second node. What it does with a batch:

| the replica | the stream | what happens |
|---|---|---|
| holds the keys | a record breaks the hash chain | the whole batch is refused, with nothing applied |
| holds the keys | encrypted, with beacons | records a beacon covers are applied. Later ones wait for the next batch |
| holds the keys | a value in the clear, not covered by an adoption beacon | refused by name |
| holds the keys | sealed values from the first record, with no beacon | refused by name. This includes a primary that keeps its log in memory, which writes none |
| holds the keys | no beacon and no value marked sealed | held at every batch and neither applied nor refused. The caller sees the count in `AppliedReport::held` |
| holds the keys, but cannot get the integrity key | any | applies nothing, and is refused by that name |
| holds no keys | any | only the hash chain is checked, which anyone can recompute |

The fifth row covers a primary with no keys, and an encrypted stream whose beacons and seal marks were removed. The
replica cannot tell them apart. The log of a primary switched to encryption begins with its older records in the
clear, then an adoption beacon. A batch that ends before that beacon is held until the beacon arrives.

## Statement size

The parser estimates the stack a statement needs from its expressions, nested subqueries, clauses, paths and hops. It
refuses one past `MAX_STATEMENT_STACK_BYTES` (3 MiB) as a syntax error, since a stack overflow would end the whole process. The weights
are those of a debug build, so both builds accept the same language, and a release build has room to spare.

The most of one shape a statement may hold, with nothing else in it:

| shape | accepted |
|---|---:|
| `MATCH (n)` clauses, or node patterns in one `MATCH` | 57 |
| `MATCH (n:P {id: 0})` clauses | 54 |
| `MATCH (a)-[:T]->(b)` or `OPTIONAL MATCH (a)-[:T]->(b)` clauses | 44 |
| one-hop paths, separated by commas in one `MATCH` | 30 |
| hops in one path | 194 |
| `WITH` stages after the first | 147 |
| `UNWIND` clauses | 146 |
| `EXISTS { MATCH … }` inside one another | 19 |
| a property chain `a.b.c…` | 73 |
| nested lists, maps, parentheses, function calls and bare `CALL { }` | 63 (the nesting limit) |
| nested `CALL { }`, each followed by a `RETURN` | 46 |

An inline property map or a label lowers these numbers a little. The heaviest statements in the TCK and the benchmark
catalogues are estimated at a little over half of the budget.

Long flat statements are not limited this way. These are answered: operator chains of 200,000 terms, 20,000 `CREATE`,
`MERGE` or `SET` items, a 200,000-item `IN` list, literal map or `UNWIND` list, and 20,000 `UNION` arms.

A value a statement builds as it runs, such as a `reduce` that wraps its accumulator, may nest 128 deep
(`MAX_VALUE_DEPTH`). So may a document read by `apoc.convert.fromJsonList` or `fromJsonMap`.

## Transactions beside a busy writer

An explicit transaction reads its graph as it stood when it began, until its first write. Once another session
commits to that graph, the transaction's statements read a **view** of the past. Building the view has costs:

| the statement reads | cost |
|---|---|
| label memberships, range, trigram and full-text indexes, adjacency tables | taken from the graph and corrected for what changed since. The cost grows with those changes |
| the same, when the graph holds none, or too much has changed | built from stored versions. The cost grows with the label or the relationships |
| degrees and relationship counts | from the tables the view took |
| a relationship count for types with no adjacency table, and `db.labels` | a count of every node and relationship, once for the transaction |
| property columns, vector and sparse indexes | built from stored versions, once for each transaction |
| composite indexes | joined again from the range indexes the view took |
| an export to a file | always reads the view |

"Too much" is about an eighth of the structure plus a few dozen changes, counted in changes and not in nodes, so one
node written many times uses it up sooner.

A view keeps its copies of memberships and indexes as long as it lives, and no budget holds them. An adjacency table
the graph has since replaced counts against the view's sixteenth of the adjacency budget, and is let go past it.

A graph keeps at most 16 views at once, for transactions, point-in-time reads and pins, of which at most eight are
pins. One that would need another is refused with a transient error.

Some reads do not use the view. `USE NAMESPACE` reads the other namespace as it is then. A statement that calls
`engram.snapshot.*`, `db.cdc.*`, `engram.algo.result.stream` or `engram.algo.result.list` is read whole at the newest
committed versions. See [Transactions](./using/transactions.md).

## Memory in an embedded database

The memory governor belongs to the server binary, so nothing bounds an embedded database's process as a whole. The row
budget bounds how many rows a statement builds, and not the memory they take: a few very large values, or one list that
gathers everything, pass it.

**What the binary's ceiling is.** The governor compares its ceiling with the memory the platform holds against the
process:

| platform | memory measured | default ceiling |
|---|---|---|
| Linux | resident set | the smallest cgroup limit on the process's cgroup or any above it, or `MemTotal`, whichever is lower |
| Windows | private commit | the job object's memory limit, else physical memory |
| macOS | physical footprint | physical memory |

Where the server can read none of these, it enforces no ceiling. The boot reports that as a weakened default, and the
production profile refuses it.

**Windows jobs.** Windows does not report the limit of a job that encloses the process's own. A server in a job says so
on its `memory ceiling` and `row budget` lines, and an embedded database in its open report. Under a lower enclosing
limit, set `--memory-max-mb`, or `budget_memory_mb` in the library. The row budget, the adjacency budget and the
statement caches then follow it. Without it, one statement can allocate past the enclosing limit before anything
refuses it.

**Several databases in one process.** Each sizes its budgets from the whole container, its property-column
cache too: a sixteenth of the memory, at most 1 GiB. Set `budget_memory_mb` and the column cache on each. The adjacency budget never goes below
64 M entries (1.5 GiB at 24 bytes an entry), so for any figure of 24 GiB or less each database keeps that floor.
`Options::row_budget` alone bounds statements and leaves the other two budgets as they were.

**The allocator is yours.** The server binary installs mimalloc on musl, whose own allocator is one arena that slows
under concurrent allocation. A static musl build that embeds Engram should install one too.

## Stopping an embedded database

A close waits 30 seconds for running statements, unless you give another time, and then cancels them. If a thread has
still not stopped, the close says so and keeps the directory's lock. Closing again waits again, and releases the
directory once the thread has ended.

### Threads a close does not join

- **The OpenBao token renewal** runs for the life of the process once a database configured with OpenBao was opened.
- **A syslog audit exporter** ends once its collector has taken every line. With the collector down, it ends thirty
  seconds after it finds the trail stopped. Lines it still held are counted in
  `engram_audit_export_dropped_total`, and the next start sends them again from the chain. It looks for the stop between attempts, so one under way ends first, within ten
  seconds for each address, handshake and write. A name lookup is not cut short.

## Fast operators

Three operators avoid enumerating every path. A statement outside their conditions runs on the general path, which is
correct and slower.

| operator | conditions |
|---|---|
| Breadth-first variable-length expansion | one bounded hop with `min` 1 and a stated maximum, nothing else in the path, no relationship or path variable, no relationship-property test, and an end used only through `DISTINCT` |
| Breadth-first `shortestPath` | both ends bound, and a single hop |
| Multi-path chain, semijoin and count fold | the paths of one `MATCH` share no relationship type. Cypher keeps those relationships distinct across the clause, and these operators apply the rule for separate clauses. BI 14 is the measured case |

Some other shapes are answered one row at a time, and are slow over a large label:

- **An `EXISTS` of two or more hops** over many nodes. Start the pattern from an indexed node if you can.
- **A join whose condition is an `OR`**, such as `WHERE a.x = b.x OR a.y = b.y`. Where you
  return the pairs themselves, write two statements joined by `UNION`, which drops duplicate rows. It does not replace a
  count of the pairs, or an `OPTIONAL MATCH`.

`EXPLAIN` shows which plan a statement gets: see [Reading a plan](./architecture/planner-explain.md).

Parallel execution is on by default at every available CPU, and gives the same answers as one thread.
`--query-parallelism 1` turns it off. The number of parallel slots is one budget for the process, by default the
width. A statement that finds none free runs on one thread and does not queue. `ENGRAM_PARALLEL_SLOTS` sets the
budget. This is separate from `--workers`, which is how many sessions run at once.

The row budget defaults to a quarter of the memory the process may use, at an assumed 96 bytes a row: 391,468,373 rows
in a 140 GiB container.

## Measured weak spots

These come from the current comparison, [Three engines at SF1, SF3 and SF10](./measurements/three-engines-sf3-sf10.md).

- **Sizes.** Interactive was run at SF1, SF3 and SF10, FinBench at SF1 and SF10, the others at SF3 and SF10. SF30 and SF100 were not. Read
  throughput at SF10 is less than half of what it is at SF3, with 3.3 times the data.
- **Where Neo4j is faster.** BI 5 and BI 10, and BI 17 at SF3. Interactive IC7 and IS2, and IS3 at SF10. FinBench's transfer paths, large batches of
  keys, and most writes from 64 clients. Engram's rate on plain writes stops growing between 32 and 64 clients, and the cause is
  not known.
- **Where PostgreSQL is faster.** Most writes with many clients, and batches of keys. The heavy BI joins: BI 8, 11, 12, 15 and 17, and BI 9 and 16 at SF10.
  Interactive IC3 at every size, IC5 and IC7 at SF1 and SF3, IC10, IS2 and IS3 at SF1, and IC6 and IC11 at SF10. FinBench's transfer paths. Engram's
  common cost is interpretation for each row on short statements.
- **Two speeds.** In earlier runs BI 16 and BI 10 at SF10 each had two stable speeds that depended on the server's start. The cause is
  not known.
- **First writes.** In earlier runs writes took about a second each for roughly the first 40 seconds after a start at SF10. The cause
  is not known.

## In the source

| what | where |
|---|---|
| File exports | [`crates/engram-graph/src/export.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/export.rs), `EXPORT_CHUNK`, `EXPORT_PART_SPAN` |
| The replica | [`crates/engram-store/src/replica.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/replica.rs), `Replica`, `AppliedReport` |
| Statement size | [`crates/engram-cypher/src/stack.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/stack.rs), `MAX_STATEMENT_STACK_BYTES` |
| Every shape at its limit is answered | [`crates/engram-graph/tests/the_deepest_statement_of_every_shape_is_answered_not_a_crash.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/the_deepest_statement_of_every_shape_is_answered_not_a_crash.rs) |
| Views of the past | [`crates/engram-graph/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/lib.rs), `SNAPSHOT_VIEWS_MAX`, `SNAPSHOT_PIN_MAX` |
| Memory the platform reports | [`crates/engram-server/src/process_memory.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/process_memory.rs) |
| Closing a database | [`crates/engram/src/database.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/src/database.rs), `close_within`, `DEFAULT_CLOSE_GRACE` |
| Fast traversal operators | [`crates/engram-graph/src/interp.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp.rs), `expand_var_length_bfs`, `try_shortest_path_bfs` |
| Threads left running are named | [`crates/engram-server/tests/every_thread_is_started_through_the_control_or_is_named_here.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/every_thread_is_started_through_the_control_or_is_named_here.rs) |
