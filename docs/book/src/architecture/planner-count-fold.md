# Counting without rows

`count(*)` over a pattern needs a number, not the matches. Engram orders the pattern's paths to keep intermediate rows
few, and then multiplies counts instead of building rows. Read this page if a count over a pattern is slow, or before
you change the fold.

```cypher
MATCH (a:Person)-[:KNOWS]->(b:Person)-[:LIKES]->(k:Book)
RETURN count(*);
```

For each `a` and `b`, the number of books is `b`'s degree. No row is built for a book.

## Join order

For a statement that is one `MATCH` with `RETURN count(*)`, the order and direction of the paths cannot be seen in the
answer. The planner may therefore change both (`reorder_for_count_only`). Several plain `MATCH` clauses in a row are
[fused into one](./query-path-rewrites.md#between-the-two-passes-of-recognisers) and then count as one. A pattern with a
property map, a variable length, a path variable or `shortestPath` keeps the order you wrote.

1. The start is the end node whose smallest label has the fewest nodes.
2. With up to six paths (`ORDER_SEARCH_MAX_PATHS`), every order is scored. The score is the *largest* intermediate row
   count, then the row count at the end. A path whose two ends are already bound filters rows instead of adding them.
3. With more paths, or when no order connects them, a greedy choice takes the cheapest next path.

The peak matters more than the next step. In a cycle, the path that looks cheapest first can force every later path to
work on far more rows. LSQB query 2 is such a case.

The new order is used only if it leaves fewer variables to build than the text's order. `--no-order-peak-search` uses
the greedy choice alone. [Three engines at SF1, SF3 and SF10](../measurements/three-engines-sf3-sf10.md) has the current
results.

## The fold

A *folded* hop adds no rows. It multiplies the row's *weight* by the number of matches, and `count(*)` sums the weights.
This is why a `count(*)` over a cross join of 2,500 rows succeeds under a row budget of 100: those rows are never
built. See [Result paging](../using/result-paging.md).

A variable folds only if nothing reads it: no grouping key, no other aggregate, no filter the fold cannot test as it
walks. The fold applies only when every aggregate is `count(*)`. A `MATCH` of several paths that share a relationship type
does not fold, because the [uniqueness conditions](./query-path-rewrites.md#relationship-uniqueness-spans-the-whole-match)
read its relationships.

```mermaid
flowchart LR
    A["Row (a, b), weight 1"] --> B["Fold (b)-[:LIKES]->(k)"]
    B --> C["Row (a, b), weight 3"]
    C --> D["count(*) adds 3"]
```

A count that would pass the largest 64-bit signed integer is refused, not wrapped.

### Remembered levels

If a folded part depends only on one node, its count is computed once for that node and reused.

### Closing a cycle

A hop back to a bound node, a *close*, looks up one pair in the adjacency table. In LSQB query 3 the triangle's close is
10,101,202 of its 12,533,920 fold walks, every one a probe of the same row of about 36 entries. After a number of
probes (`--fold-hoist-after`, default 8) that row is copied and sorted once, and probed directly. For a long row the
number is higher: a quarter of its length. The threshold exists because copying costs the whole row while a probe costs
one lookup. `--no-fold-hoisted-close` turns the copy off.

### Breaking symmetry

In `(p1)-[:KNOWS]-(p2)-[:KNOWS]-(p3)-[:KNOWS]-(p1)`, the three people are interchangeable. Every triangle is found six
times. The fold finds each once, with `id(p1) < id(p2) < id(p3)`, and multiplies by 3! = 6.

A mistake here would be a wrong count with no error, so it applies only when all of these are proved:

1. Swapping any two of the nodes gives the same pattern: labels, types, directions and paths.
2. The nodes in a match are always different. They must be neighbours in the pattern, and the types that join them must
   have no self-loop in the data. That is read when the statement runs, not kept with a plan.
3. Nothing reads the nodes: no grouping, no filter, no seek.
4. The order can be tested where each node is bound.

In the LSQB set, only query 3 benefits. `--no-fold-symmetry-breaking` turns it off.

## Stopping early under a `LIMIT`

`MATCH … RETURN 1 LIMIT 5` needs to know only whether there are at least five matches. The fold can stop when its total
passes `SKIP + LIMIT`.

This works only when the fold has one root. With several, the counts of the roots multiply, so the running total of
one is not the answer. If the cap were kept there, the first root would reach it, the others would stop at once, and
the statement would return no rows with no error. A fold with more than one root therefore always runs in full.

## `OPTIONAL MATCH`

An optional part folds too, under `count(*)`. Each outer row weighs the number of matches, or 1 when there is none,
because the row with nulls is still a row.

## Turning parts off

Each part has a switch, so its effect can be measured alone. All of them give the same counts. The flags are in
[Server CLI](../reference/cli.md).

## In the source

| What | Where |
|---|---|
| Join order | [`crates/engram-graph/src/pipeline.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/pipeline.rs): `reorder_for_count_only`, `reorder_pattern`, `search_ordering`, `score_ordering` |
| Deciding what folds | [`crates/engram-graph/src/pipeline.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/pipeline.rs): `plan_count_fold`, `FoldPlan` |
| Running the fold | [`crates/engram-graph/src/pipeline.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/pipeline.rs): `fold_tail`, `fold_rows`, `hop_sum`, `HoistedRow` |
| Symmetry | [`crates/engram-graph/src/pipeline.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/pipeline.rs): `plan_symmetry_breaking`, `SymmetryPlan` |
| Self-loops of a type | [`crates/engram-graph/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/lib.rs): `type_self_loops` |
| Test: counts agree on random graphs | [`crates/engram-graph/tests/a_symmetry_broken_count_agrees_on_random_graphs.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_symmetry_broken_count_agrees_on_random_graphs.rs) |
| Test: a fold with several roots under a `LIMIT` | [`crates/engram-graph/tests/a_multi_root_fold_under_a_limit_answers_every_row.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_multi_root_fold_under_a_limit_answers_every_row.rs) |
| Test: the parallel fold | [`crates/engram-graph/tests/parallel_fold_is_byte_identical.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/parallel_fold_is_byte_identical.rs) |

## Next

- [The planner](./planner.md)
- [Parallelism inside a statement](./concurrency-parallelism.md)
