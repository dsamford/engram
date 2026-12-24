# The catalogue of derived structures

This page lists every structure the engine computes from its rows, what each one is for, and how it stays
current. It is a detail page of [Derived structures](./derived-structures.md), which explains the terms
*epoch*, *slot*, *catch up* and *fold*.

## At a glance

| Structure | Computed from | Serves | Stays current by |
|---|---|---|---|
| [Adjacency tables](#adjacency-tables) | outgoing and incoming relationship rows | every traversal | slot and change log |
| [Membership views](#membership-views) | label rows | `MATCH (n:Label)`, label tests | slot and change log |
| [Range and composite indexes](./indexes-range.md) | property values | equality, ranges, prefixes | slot and change log |
| [Trigram and full-text indexes](./indexes-text.md) | text properties | `CONTAINS`, `=~`, text search | slot and change log |
| [Vector](./indexes-vector.md) and [sparse](./indexes-text.md#sparse-indexes) indexes | an embedding or sparse property | similarity search | slot and change log |
| [Property columns](./derived-structures-property-columns.md) | one property of one label | filters and aggregates | epochs, or a commit count |
| [Degree tables](#degree-tables) | adjacency | counting relationships | rebuilt when their source moves |
| [Hop-count and path memos](#memos) | adjacency | cardinality estimates, repeated path searches | rebuilt when their source moves |
| [Algorithm projections](#algorithm-projections) | adjacency and weights | `engram.algo.*` | dropped by any commit |

## How many are kept

Each cache keeps a bounded number of entries. Past the bound, the entry that was used longest ago is let go.

| Cache | Entries |
|---|---|
| Adjacency tables | 512, one for each direction and set of types |
| Label memberships | 1,024 |
| Range indexes, undeclared | 256. Declared ones are not counted and never let go by this bound |
| Composite indexes, undeclared | 64. The same |
| Trigram indexes | 16 |
| Full-text term indexes | every one the graph declares, unless `--term-cache-max` sets a number. One that is being built is never let go |
| Vector indexes | 64, one for each index and queried dimension |
| Sparse indexes | 32 |
| Adjacency snapshots of single nodes, read to test a pair of nodes when no table answers | 65,536 |
| Relationship populations: ids, types and ends of every relationship of a set of types | 32 |

[Memory limits](./indexes-memory.md) are separate, and can let go of an entry sooner.

## Adjacency tables

An adjacency table lists, for one direction and one relationship type, the neighbours of every node, sorted,
in one array. The layout is called CSR. A **row directory** says where each node's part begins. An untyped
table covers all types.

The diagram shows how the neighbours of one node are found:

```mermaid
flowchart LR
    N["node 42"] --> D["row directory: a bitmap and ranks"]
    D --> E["entries of 42: neighbour, relationship"]
    O["overlay: repaired rows"] -->|looked at first| E
```

**The row directory is sparse.** It is a bitmap of the nodes that have a row, with running counts. A dense one
would cost an entry for every id in every table. With many relationship types, the directories would then be
far larger than the relationships they describe.

**Repairs go in an overlay.** The log says *which nodes* changed. A catch-up reads those nodes' rows again and
puts them in the overlay. A traversal then checks the overlay at each hop, so it is folded into the base once
it passes `--adj-overlay-fold` rows (4,096).

### When a table is behind

A reader that needs one node does not always wait for the whole table.

| Situation | Default | To compare |
|---|---|---|
| The table is behind | ask whether **this node** changed. If not, use its row | `--no-lazy-stale-serve` |
| Answering that | one memory read in a filter of 262,144 slots | `--no-adj-change-filter` |
| This node did change | read its own rows from the store | `--no-single-node-stale-walk` |
| Several readers find it behind | each repairs it | `--single-flight-repair` makes them queue |

Queueing looks better, because it removes the duplicated work. It is slower, because the readers wait on one
lock with the repair in every reader's way. It exists only for comparison.

A reader repairs a table on its own thread only up to 8,192 rows of work, about 256 changed nodes
(`--amortised-reader-repair` raises this). Past that it reads the rows it needs from the store.

### Who builds a table

On a server, **no query builds an adjacency table or waits for one**. A query that needs a missing table asks
a background thread (`adjacency-build`) and reads its nodes' rows from the store meanwhile. The rows are the
same.

- The thread catches a table up from its log when it can, and walks the relationships when it cannot.
- Tables of one direction that need a walk share it, as long as together they hold no more entries than one
  table may.
- Each tenant's builds run on one thread at a time, from a shared pool. One tenant's long build does not hold
  up another's. At SF10 such a walk takes minutes.
- On the counters line, `adj_asked`, `adj_repaired_thread` and `adj_built_thread` say how often each happened.

An embedded graph that no server runs has no such thread, and its reader builds. `--no-adjacency-build-thread`
gives a server that behaviour.

A paged server also gets adjacency tables from
[a fold](./paged-mode-spill-compaction.md#a-fold-also-builds-derived-structures), so its maintenance pass
leaves a table that would need a rebuild for one of those.

### Lookups of one pair do not ask for a table

A graph asks for a table once its statements have walked 1,024 hops. Looking up the relationship between two
nodes already found is not such a walk. `MERGE (a)-[:KNOWS]->(b)` does this, and so does a `MATCH` between two
bound nodes. Without a table, each lookup searches every segment of a paged store, so it slows down as segments
collect:

| 300 lookups in one batch | time |
|---|---|
| no table, 1 segment | 11 ms |
| no table, 14 segments | 22 ms |
| no table, 37 segments | 52 ms |
| with the table | 4 ms |

With many writers on the same pairs, waiting adds up: in one test the longest write went from about 1 second
to between 9 and 17.

If a workload mostly merges relationships, walk the type once in each direction after a start. The `UNWIND`
repeats the walk, so that a small graph passes 1,024 hops too:

```cypher
UNWIND range(1, 4) AS x MATCH (a:Person) MATCH (a)-[r:KNOWS]->(b) RETURN count(r);
UNWIND range(1, 4) AS x MATCH (a:Person) MATCH (a)<-[r:KNOWS]-(b) RETURN count(r);
```

The table is built in the background, so lookups become fast shortly after. A lower
[`--compact-after`](./paged-mode-spill-compaction.md#what-asks-for-a-compaction) keeps fewer segments, at the
price of more compaction.

## Membership views

A membership view holds the ids of a label's nodes: a sorted base, plus the ids added and removed since.

- A label test searches the base. After 4,096 tests of one base (`--members-bitmap-after`), it is answered
  from a bitmap. A bitmap is built only for a label of at least 4,096 ids that are dense enough, at most 4
  bytes for each id.
- A flat list is made when something needs one.

A fold copies every id, however small the overlay. So readers leave it to the maintenance pass:

| Who | Folds when the overlay passes |
|---|---|
| The maintenance pass | 4,096 entries (`MEMBERS_FOLD_AT`) |
| A reader | 16 times that (`READER_FOLD_FACTOR`). One reader for each label. Others use the overlay |

Readers may publish while the pass copies. The pass then puts the changes made since on top of the new base
before it publishes. `--no-deferred-members-fold` puts the fold back on readers, for comparison.

## Degree tables

A degree table answers "how many relationships of these types does this node have?".

A count such as `COUNT { (a)-[:KNOWS]->() }` for a known `a` is answered in this order:

1. from the length of the node's row in an **adjacency table**, if one is in memory. For both directions it
   adds the two rows and subtracts the relationships from the node to itself;
2. by counting the node's rows in the store;
3. after 1,024 such counts (`--degree-table-after`), from a degree table that is then built.

No adjacency table is built for a count, and no degree table is built while an adjacency table is there. A
transaction that has written something counts its rows directly, its own included.

> The counter behind step 3 starts again whenever **any** relationship is written. Under steady writes it may
> never reach 1,024. `--degree-table-after 0` builds at once.

## Memos

The hop-count memo holds how many steps a labelled hop takes on average, for the planner. The path memo holds
the result of a breadth-first search, for repeated shortest-path work. Both compare themselves with the epochs
of what they were computed from, and are computed again when it moved.

Two more are kept only while the graph's store has committed nothing since they were read: values of a
relationship property, and the messages of each creator in date order, which one query shape uses.

## Algorithm projections

A graph algorithm runs over a compact copy of the part of the graph it needs: nodes numbered from 0, their
neighbours, and weights if you name a weight property. Building it is often most of the cost.

| Kept | Until |
|---|---|
| Within one statement | the statement ends |
| Between statements, two for each graph | **any** commit to the store |

Checking the whole store's clock needs no change log, and works well for a run of algorithms over data that is
not changing. Under writes it never helps. A transaction with writes of its own neither uses nor keeps a
shared projection.

See [Graph algorithms](./graph-algorithms.md).

## In the source

| What | Where |
|---|---|
| Adjacency tables and repair | [`crates/engram-graph/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/lib.rs) (`AdjTable`, `ADJ_OVERLAY_FOLD`, `ADJ_READER_REPAIR_MAX_ROWS`) |
| The change filter, membership views, slot maps | [`crates/engram-graph/src/derived.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/derived.rs) (`AdjChangeFilter`, `MembersView`, `slot_in_keeping`) |
| Projections | [`crates/engram-graph/src/algo/cache.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/algo/cache.rs), [`crates/engram-graph/src/algo/graph.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/algo/graph.rs) |
| Tests | [`crates/engram-graph/tests/a_reader_asks_the_build_thread_for_an_adjacency_table.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_reader_asks_the_build_thread_for_an_adjacency_table.rs), [`crates/engram-graph/tests/adjacency_repair_agrees.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/adjacency_repair_agrees.rs), [`crates/engram-graph/tests/a_reader_leaves_the_membership_fold_to_the_maintenance_pass.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_reader_leaves_the_membership_fold_to_the_maintenance_pass.rs), [`crates/engram-graph/tests/a_projection_is_kept_while_nothing_commits.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_projection_is_kept_while_nothing_commits.rs) |
