# Seeing the plan

Put `EXPLAIN` before a statement to see how Engram would run it. Put `PROFILE` before it to run it and see what it did.
Drivers read the answer as they read Neo4j's plans. This page shows an example, explains the words in it, and covers
the two server-side dumps.

## An example

This store has three people and no index:

```cypher
CREATE (:Person {name: 'ann', age: 40})-[:KNOWS]->(:Person {name: 'bo', age: 31});
CREATE (:Person {name: 'cy', age: 20});
EXPLAIN MATCH (a:Person {name: 'ann'})-[:KNOWS]->(b) WHERE b.age > 30
RETURN b.name AS friend, count(*) AS c ORDER BY c DESC LIMIT 5;
```

The plan, as the tool [`cq`](../development/benchmarking-tools.md) prints it, one operator to a line. (`cq` puts `[plan]`
before each line. That is left out here.)

```text
type r
ProduceResults | Details: friend, c
  Top | Details: c DESC LIMIT 5; may be answered by the columnar pipeline, decided at execution
    EagerAggregation | Details: b.name AS friend, count(*) AS c
      Filter | Details: b.age > 30
        Expand(All) | Details: (a)-[:KNOWS]->(b)
          NodeIndexSeek | Details: NodeIndexSeek(the index engram keeps for a:Person(name), its key undeclared, built on first use past the 512-node floor) else NodeByLabelScan(a:Person), the first that answers
```

Read it from the bottom up:

- **The start** is a list of attempts. The first that answers wins. Here the index is not used, because the label has
  fewer than 512 nodes, so the label is scanned.
- **No estimate** is given for a list of attempts, because the winner is known only when it runs. A plain label scan has
  one. `EXPLAIN MATCH (a:Person) RETURN a.name` ends in `NodeByLabelScan | Details: a:Person | EstimatedRows: 3`.
- **"may be answered by"** names the [recogniser](./query-path-columnar.md) whose shape fits. It can still decline on
  the data. If it does not, the statement is not run operator by operator as drawn.

`EXPLAIN` runs nothing. It takes no lock and builds no index. It reads the catalogue and the counts.

## The operators

The names are Neo4j's where Engram does what they name.

| Operator | Means |
|---|---|
| `NodeUniqueIndexSeek` | A uniqueness constraint's marker names the node, or one marker for each value of a list |
| `NodeIndexSeek` | A range or trigram index, or the index Engram keeps for an undeclared key. `Details` says which. |
| `NodeByIdSeek` | The node is read by its id |
| `NodeByLabelScan`, `AllNodesScan`, `RelationshipTypeScan` | A scan |
| `EmptyRow` | Nothing can match: a null in the map, or a label with no nodes |
| `Argument` | Rows from outside, or a start found from an `EXISTS` |
| `Expand(All)`, `Expand(Into)` | A hop to a new node, or to one already bound |
| `VarLengthExpand(All)`, `VarLengthExpand(Into)` | The same for a variable length |
| `ShortestPath` | `shortestPath` or `allShortestPaths` |
| `Apply`, `Optional`, `CartesianProduct`, `Union` | Two inputs combined |
| `Projection`, `EagerAggregation`, `Distinct`, `Sort`, `Top`, `Skip`, `Limit`, `Filter`, `Unwind` | As their names say |
| `Create`, `Merge`, `SetProperty`, `Delete`, `DetachDelete` and others | Writes |

A `Filter` on an `EXISTS` that runs as a [semi-seek](./query-path-general.md#exists-and-other-subqueries-asked-for-every-row)
says so.

The plan is drawn from the statement as you wrote it. Three things follow:

- The [rewrites](./query-path-rewrites.md) are not shown. Where a rewrite is what makes a recogniser fit, `EXPLAIN` names no
  recogniser and `PROFILE` does. `MATCH (a:Person)-[r]->(b) WHERE type(r) IN ['KNOWS'] AND b.age > 30 RETURN b.age` is such a
  statement.
- A `CartesianProduct` between two paths of one `MATCH` does not mean that a product is built.
- A subquery inside a condition is not written out. It appears as `?`, or as `a subquery or pattern expression`.

## `PROFILE`

`PROFILE` runs the statement and adds figures. Engram joins operators together as it runs, so it measures the whole.
The figures are at the root, and other operators carry zeros.

| Where | Key | Meaning |
|---|---|---|
| Root | `rows`, `time` | Rows returned, nanoseconds in the engine |
| Root | `dbHits` | Reads of the store |
| Root | `pageCacheHits`, `pageCacheMisses` | Block cache |
| Root | `pageCacheHitRatio` | Hits as a share of both |
| Root, `args` | `Claimed` | The recogniser that answered |
| Root, `args` | `Ran` | The decisions made, by counter name |
| The start, `args` | `Won` | How often each kind of attempt answered. Present when the plan has one start. |

A start can run once per row of an outer query, so `Won` can list a seek for most rows and a scan for a few.

Here is the statement above under `PROFILE`, without the time. The last line shows that the scan answered and not the index:

```text
List([Str("bo"), Int(1)])
type r
ProduceResults | Claimed: the columnar pipeline | Details: friend, c | Ran: graph.adjacency memo holds no entry for this table: 2; graph.count fast paths: 5; interp.agg group-key cols reused: 1; interp.agg group-key props gathered: 1; interp.pipeline aggregate native-key group-by: 1; interp.pipeline aggregate runs: 1; interp.pipeline anchored seed scanned the whole label: 1; interp.pipeline reduce folded its rows per distinct id: 1; interp.pipeline seed predicates filtered by columns: 1; interp.seed walked its label: 1; interp.seeds filtered by columns: 1; interp.statements run: 1 | rows 1
  Top | Details: c DESC LIMIT 5; may be answered by the columnar pipeline, decided at execution
    EagerAggregation | Details: b.name AS friend, count(*) AS c
      Filter | Details: b.age > 30
        Expand(All) | Details: (a)-[:KNOWS]->(b)
          NodeIndexSeek | Details: NodeIndexSeek(the index engram keeps for a:Person(name), its key undeclared, built on first use past the 512-node floor) else NodeByLabelScan(a:Person), the first that answers | Won: NodeByLabelScan ×1
```

The names in `Ran` are Engram's own counters. They are not stable from one version to the next, so do not parse them.

[Bolt](../reference/bolt-statements.md#explain-and-profile) has the exact form on the wire.

## What a plan hides

A session with restricted rights sees a plan held to those rights. An index or constraint on something it may not see is
left out. Row estimates are left out if any label is hidden from it, because a count includes hidden nodes. `PROFILE`
then gives only rows and time.

An administrative statement has no plan and is refused.

## The server's own dump

For work on the planner itself, set `trace_plan = true` under
[`[diagnostics]`](../reference/configuration-limits.md#diagnostics), or `ENGRAM_TRACE_PLAN=1` on a server with no configuration
file. The server then writes two kinds of line to its log.

```text
[plan] seed=<seed var> rows=<n> paths=<n> peak=<estimate> total=<estimate>
[plan]   <i>: <the path, written var-[TYPE]->var>
[fold] hop <i>: <src>-[<types>]-><end> fold=<bool> root_src=<var> track=<bool>
                reset=<bool> inline=<n> labels=<[…]>
```

- `[plan]` shows the path order chosen for a counting statement. It appears only for one `MATCH` with a `count(*)`, and
  only when the search chose an order. `rows` is the size of the seed's label, `peak` the largest estimated number of rows
  on the way and `total` the estimate at the end. The arrow always points the way the hop is walked, whatever its
  direction in the pattern.
- `[fold]` shows, for each hop, whether it folds. A hop back to a bound node prints `->CLOSE <var>`. A variable that is
  built instead of folded can change the cost of a close by more than an order of magnitude, with the same counters
  otherwise, which is why this dump exists.
- One statement can write the lines several times, because the pipeline plans again after each change it makes.

`MATCH (a:Person)-[:KNOWS]->(b:Person)-[:LIKES]->(k:Book) RETURN count(*)`, over 60 people and 20 books, starts from the
books and walks both hops backwards. Both fold:

```text
[plan] seed=k rows=20 paths=1 peak=2.223e2 total=2.223e2
[plan]   0: k-[LIKES]->b-[KNOWS]->a
[fold] hop 0: k-[LIKES]->b fold=true root_src=k track=false reset=false inline=0 labels=["Person"]
[fold] hop 1: b-[KNOWS]->a fold=true root_src=b track=false reset=false inline=0 labels=["Person"]
```

Names in the dump come from the statement. Control characters in them are escaped.

`/* engram:trace */` at the start of a statement is a different tool. It writes that statement's counters to the
server's log, and no plan. It works for a principal with `TRACE`. With authentication off, it needs a configuration
file with `marker = true` under `[trace]`. The server program ignores the variable `ENGRAM_TRACE_MARKER`, and says so
at boot. See [Tracing one statement](../reference/bolt-statements.md#tracing-one-statement).

## In the source

| What | Where |
|---|---|
| Describing a statement | [`crates/engram-graph/src/explain.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/explain.rs): `describe`, `profile`, `PlanOperator` |
| The attempts for a start | [`crates/engram-graph/src/interp.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp.rs): `anchor_attempts`, `SeedWon` |
| Which recogniser may answer | [`crates/engram-graph/src/interp.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp.rs): `may_claim` |
| The form on the wire | [`crates/engram-bolt/src/server.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/server.rs): `plan_summary`, `plan_value` |
| Reading the prefix | [`crates/engram-cypher/src/clause.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/clause.rs): `plan_prefix` |
| The dumps | [`crates/engram-graph/src/pipeline.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/pipeline.rs): `set_trace_plan` |
| Test: a plan is described and nothing runs | [`crates/engram-graph/tests/explain_describes_a_statement_without_running_it.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/explain_describes_a_statement_without_running_it.rs) |
| Test: the plan over Bolt | [`crates/engram-server/tests/explain_and_profile_answer_a_plan_over_the_wire.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/explain_and_profile_answer_a_plan_over_the_wire.rs) |

## Next

- [The planner](./planner.md)
- [Counters and observability](../reference/observability.md)
