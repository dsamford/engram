# The general path

The general path answers every statement that no recogniser claims. It works on rows of variables, so it can run any
clause. Read this page when a statement is slow and `EXPLAIN` names no recogniser, or before you change the matcher.

## Two ways to run

| | Streaming | Clause loop |
|---|---|---|
| Used for | Statements that only read and end in `RETURN` | Writes, `MERGE`, `FOREACH`, procedure calls, `shortestPath`, `RETURN *` |
| How | One row at a time is pushed through all the clauses of a *stage* | Each clause runs over all its rows, then the next clause runs |
| Memory | What the stage's end must keep: groups, a top-k, a sort | All the rows between two clauses |

A *stage* runs from one clause that must see every row to the next. A `WITH` that aggregates, sorts, pages or removes
duplicates ends a stage. A plain `WITH` does not.

A read-only `CALL { … }` directly before the final `RETURN` does not stop streaming.

The streaming path makes four more changes before it starts. None changes the rows:

| Change | Function |
|---|---|
| A `MATCH` of several bare nodes becomes one `MATCH` for each, so an equality between them can be looked up | `normalize_cartesian_matches` |
| `all(r IN relationships(p) WHERE …)` over a variable-length hop is tested as the path grows, not only at its end | `lift_rel_predicates` |
| A `WITH`'s `WHERE` that needs nothing the `WITH` creates moves into the `MATCH` before it | `push_with_filter_before_projection` |
| The paths of one `MATCH` are ordered so that each shares a variable with an earlier one, the cheapest first | `order_connected_paths` |

**A prefix can stream on its own.** One procedure call in the middle of a long read would send everything to the clause
loop. Instead, the statement is cut at its last `WITH` before the clause that cannot stream. The first part streams, and
the loop starts after it. This needs at least one `MATCH` in the first part. A statement that writes is never cut,
because the loop is where its reads are recorded. `--no-prefix-streaming` turns this off.

**A loop's `MATCH` can stop early.** When the next clause is a `WITH` that keeps only the first rows (`LIMIT` with no
`ORDER BY`, aggregate or `*`), the matcher stops once it has that many.

```cypher
MATCH (p:Person)-[:RESIDES_IN]->(c:City {name: 'Oslo'})
WITH DISTINCT p LIMIT 100
SET p.reviewed = true;
```

This reads about a page of people, not the whole label.

## Reading only what is used

A variable is read with the properties that later clauses use, not as a whole record. This holds through a `WITH`,
through `collect(x)` followed by `UNWIND`, and through `head(collect(x))`. These uses read the whole record:

- `RETURN x` and `properties(x)`;
- passing `x` to a subquery that needs it whole;
- a write that copies it;
- a test of a label that the pattern does not name.

## Independent `OPTIONAL MATCH` clauses

```cypher
MATCH (p:Person)
OPTIONAL MATCH (p)-[:KNOWS]->(f)
OPTIONAL MATCH (p)-[:LIKES]->(b:Book)
RETURN p.name, count(DISTINCT f), count(DISTINCT b);
```

Run as written, each person gives one row for every pair of friend and book. When the optional parts do not depend on
each other and no recogniser claimed the statement, the clause loop runs each one alone and aggregates it alone, so the
product is never built. (The columnar pipeline may claim a statement as simple as this one.)

This applies when all of these hold:

- the statement only reads;
- plain `MATCH` clauses are followed by two or more `OPTIONAL MATCH` clauses, and each of those reads only what the plain
  ones bound and what it binds itself;
- the clause after them is a `RETURN`, or a `WITH` with no `WHERE`;
- the grouping keys read only what the plain clauses bound;
- every aggregate is `min`, `max` or a `DISTINCT` one, over one optional part at most;
- no optional part and no returned item holds a subquery, a `shortestPath` or a call to `rand()` or `randomUUID()`.

`count(x)`, `count(*)`, `sum`, `avg` and `collect` without `DISTINCT` depend on the product, so a statement with one runs
as written. So does one whose grouping key or `DISTINCT` aggregate meets a NaN.

## Which end a path runs from

The matcher may turn a path round. The rows are the same.

| Case | What it does |
|---|---|
| The end is bound and the start is not | Walks from the end (`reverse_bound_end_path`) |
| The start offers no seek and the end has a map that an index serves | Seeks the end and walks back (`reverse_to_selective_end`). An end with a larger label is used only when its seek gives at most a 64th of the start label's nodes. |
| The start has no label and no index held for its map's key, and the end has a label | Starts from the end's label, when its nodes and the relationships of the hop's types are together at most a sixteenth of all nodes. One typed hop only (`hop_driver`). |
| Both ends are bound | Chooses the end whose first hop is smaller (`reverse_both_bound_path`) |
| Only a middle node is bound | Splits the path there and walks both ways (`split_at_bound_interior`) |
| Both ends are bound, and one end repeats over many rows | Walks the far half once and looks each row up in it (`join_at_middle`) |

These hold for reads, for the `MATCH` of a write, for pattern comprehensions and for `EXISTS` bodies. A `MERGE` keeps
the order you wrote.

### Splitting at a bound middle node

The two halves are matched separately, so they could use one relationship twice. The split is therefore made only when
that cannot happen: every hop has a type, and no type of the first half appears in the second. The first half must have
a fixed length. There must be no path variable and no `shortestPath`.

### Joining at the middle

The far half runs from the repeated end back to the first interior node. It is built once and grouped by that node.
Each row then walks only its own first hop.

It is built when the rows seen so far have paid for it. A row's walk is priced from the average size of each hop. If
that cannot be priced, it is built the second time an end is seen. A path of two hops saves nothing and is never joined.

It is not used when:

- a hop has no type or a variable length, or the first hop's types appear in the far half;
- an interior node is bound, has a map, or is read by the clause's `WHERE`;
- the start's first hop is more than four times the end's;
- the far half would pass 262,144 rows;
- the transaction has written;
- there is a path variable or `shortestPath`.

## Variable length and shortest paths

| Operator | Used when | Cost |
|---|---|---|
| `expand_var_length` | Always correct. Walks every path that repeats no relationship. | Grows with the number of paths |
| `expand_var_length_bfs` | A minimum length of 1, a bounded maximum, no relationship or path variable, no relationship map, and an end used only as a distinct set | Grows with the nodes reached |
| `try_shortest_path_bfs` | `shortestPath` with one hop pattern, both ends known, a minimum of at most 1, no relationship map | Grows with the nodes reached |

`allShortestPaths` needs every shortest route, so it does not use the last one.

## `EXISTS` and other subqueries asked for every row

An `EXISTS` body can be asked once per row. Several methods avoid repeating the same work. The first one that fits is
used.

| Method | Fits | What it keeps |
|---|---|---|
| Semi-seek | An `EXISTS` or `NOT EXISTS` joined by `AND` in a clause's `WHERE`, whose start is found by one key equal to a value of the row, through a unique constraint or a declared index | A plan for the clause. `--no-exists-semi-seek` turns it off. |
| First-hop memo | A chain from the row's node whose rest depends only on the first hop's end | One answer for each distinct end |
| Own conditions | One unbound labelled node, some of whose conditions do not read the row | The nodes that pass those, up to 4,096 |
| End set | One path from a start the row does not bind to a node it does, with a `WHERE` that reads nothing of the row | The set of ends, up to 2^20 |

The end set is built the second time the body is asked, and only from a start that a seek finds in at most 64 nodes.
Two `MATCH` clauses joined at one node count as one path when they use different relationship types.

The answers are kept for one statement, on one thread, and count against the statement's memory. They stay correct
when data changes:

- A statement's own writes are seen by the rows after them.
- The own-conditions list is read again after any commit to the graph.
- An end set is read again only after a commit that touched something it read: one of its labels, types or keys. It
  is read again only once the rows asked since have paid for that. Until then the ordinary matcher answers.
- The own-conditions list and the end set are not used in a transaction that has written.

Pattern comprehensions keep their answers in the same way, by the values they read.

When none of these fits, the body is matched for the row, and the walk stops at the first match.

### `x IN $list`

The list is read where it is, without a copy. For a list of 16 items or more, strings, numbers and booleans are looked up
in a sorted copy made once for each thread, for up to four lists at a time. The answer is the one `=` gives: `1` equals
`1.0`, a NaN equals nothing, and a null in the list makes a value that is not found null. Nodes are looked up by id.
Shorter lists, lists built for each row and other kinds of value are compared item by item.

## Splitting across threads

The general path can split its work in four ways:

| Split | What is divided | When |
|---|---|---|
| Rows | A stage's input rows | 256 rows or more, or two or more when each row's projection walks a pattern |
| Seeds | The nodes that the first `MATCH` starts from | 256 or more, or two or more when each walks several hops |
| Continuation | The rows that the first clause gives | The stage has too few input rows, and a later clause is a `MATCH` or `OPTIONAL MATCH`. Reads only. |
| Aggregation | Shares of the start label | A label scan that feeds a grouping by the start node, with aggregates that merge exactly |

None is used in an open transaction, or when a plain `LIMIT` may end the work early. Output is buffered one window at a
time, so a split does not hold a whole result. [Parallelism inside a statement](./concurrency-parallelism.md) has the
common rules.

## In the source

| What | Where |
|---|---|
| The clause loop, streaming | [`crates/engram-graph/src/interp.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp.rs): `run_single`, `run_streaming`, `stream_stage`, `drive` |
| Stage planning | [`crates/engram-graph/src/interp.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp.rs): `plan_stage`, `StagePlan`, `with_is_breaker` |
| Matching | [`crates/engram-graph/src/interp.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp.rs): `exec_match`, `match_path_with`, `match_path_stream_demanding`, `hops_stream` |
| What a statement reads of a variable | [`crates/engram-graph/src/interp.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp.rs): `demands_after`, `collect_demand`, `VarDemand` |
| Subquery memos | [`crates/engram-graph/src/interp.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp.rs): `SemiPlan`, `exists_by_first_hop_memo`, `exists_by_uncorrelated_prefilter`, `exists_by_end_set` |
| How a memo names its place in a statement | [`crates/engram-graph/src/site.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/site.rs) |
| Independent optional parts | [`crates/engram-graph/src/interp.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp.rs): `independent_optional_windows`, `run_factored_window` |
| Splits | [`crates/engram-graph/src/interp.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp.rs): `rows_exec`, `drive_seeds`, `drive_continuation_parallel`, `parallel_aggregate_stage` |
| Writes | [`crates/engram-graph/src/interp.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp.rs): `exec_create_path`, `apply_set_items`, `merge_match_between_bound_ends` |
| Grouping, sorting, paging | [`crates/engram-graph/src/interp.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp.rs): `StreamProjector`, `project`, `project_tail` |
| Test: a middle node | [`crates/engram-graph/tests/a_path_bound_in_its_middle_is_walked_from_that_node.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_path_bound_in_its_middle_is_walked_from_that_node.rs) |
| Test: the end set | [`crates/engram-graph/tests/an_exists_end_set_is_kept_past_commits_that_touch_none_of_what_it_reads.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/an_exists_end_set_is_kept_past_commits_that_touch_none_of_what_it_reads.rs) |
| Test: a semi-seek | [`crates/engram-graph/tests/a_correlated_exists_on_a_sought_key_is_a_semi_seek.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_correlated_exists_on_a_sought_key_is_a_semi_seek.rs) |
| Test: a streamed prefix | [`crates/engram-graph/tests/a_statement_streams_its_prefix_before_a_procedure_call.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_statement_streams_its_prefix_before_a_procedure_call.rs) |

## Next

- [The planner](./planner.md)
- [Parallelism inside a statement](./concurrency-parallelism.md)
