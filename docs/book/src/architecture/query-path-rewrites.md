# Rewrites before planning

Before a path is chosen, a statement goes through a few rewrites. Each one gives an equivalent statement that later
code can answer faster, or states a rule that the matchers would not apply by themselves. Read this page when a plan
does not look like the text you wrote.

## Example

```cypher
MATCH (a:Person {name: 'Ann'})-[r]->(b)
WHERE type(r) IN ['KNOWS', 'LIKES'] AND EXISTS { (b)-[:RESIDES_IN]->(:City) } AND b.age > 30
RETURN b.name;
```

Two rewrites apply. The type test becomes part of the hop, `-[r:KNOWS|LIKES]->`, so other relationships are never
read. The `EXISTS` moves behind `b.age > 30`, so it runs only for the rows that pass the cheap test.

## The order they run in

```mermaid
flowchart TD
    A["WITH … WHERE hoisted"] --> B["Scope and type checks"]
    B --> C["Type tests folded into hops"]
    C --> D["Relationship uniqueness stated"]
    D --> E["Constant conjuncts evaluated"]
    E --> F["Subqueries moved last"]
    F --> G["Recognisers, then fused MATCH, then recognisers"]
    G --> H["Four rewrites for the general path"]
```

### Before the recognisers

| Rewrite | What it does | Function |
|---|---|---|
| Hoist `WITH … WHERE` | A `WHERE` that reads a variable the `WITH` drops is split off, so the variable is still there when it is read. Not done for a `WITH` that aggregates. | `hoist_with_where` |
| Fold type tests | `type(r) IN […]` or `type(r) = '…'` on a hop with no type becomes the hop's types. So does an `OR` of such tests on one relationship. The types may be literals, or a parameter holding a string or a list of up to 64 strings. | `fold_type_filters` |
| State relationship uniqueness | One relationship may not match twice in one `MATCH`. See below. | `enforce_clause_rel_uniqueness` |
| Fold constants | A condition that does not depend on the row is evaluated once. `x OR false` and `x AND true` become `x`, so an equality inside can use an index. A call to `rand()` or `randomUUID()` is left as written. | `fold_constant_conjuncts` |
| Subqueries last | In every chain of `AND` or `OR`, operands with a subquery run after the others | `subqueries_last` |

### Between the two passes of recognisers

`fuse_consecutive_matches` joins adjacent plain `MATCH` clauses into one clause with several paths, and offers that to
the recognisers again. The general path still runs the clauses as you wrote them. The answer is the same, because the
matchers apply uniqueness within one path.

### After every recogniser has declined

| Rewrite | What it does | Function |
|---|---|---|
| Page before grouping | If the final `ORDER BY … LIMIT` reads only the grouping keys, the page is chosen first. The optional matches and aggregates then run only for that page. | `push_topk_below_grouping` |
| Filter before `DISTINCT` | `WITH DISTINCT v WHERE p` runs `p` first | `filter_before_distinct` |
| Carry properties, not nodes | A node that a `WITH` passes on only for some properties is carried as those properties | `carry_as_its_properties` |
| Fold chain counts | `count(x)` over a chain that nothing else reads becomes a `COUNT { … }` that the adjacency tables answer | `fold_chain_counts` |

`filter_before_distinct` applies only where the `WITH` is the last clause before the `RETURN` and not the first of the
statement, every item is a bare
variable, there is no `ORDER BY`, `SKIP` or `LIMIT`, and the condition holds no aggregate, reads no other variable and
calls neither `rand()` nor `randomUUID()`.

These four come last because a recogniser may claim the original shape and answer it faster.

## Relationship uniqueness spans the whole `MATCH`

In openCypher, no relationship matches twice within one `MATCH` clause, however many paths it has. Two separate `MATCH`
clauses may use the same one. Engram's matchers enforce uniqueness within one path. The rewrite adds the rest as
conditions.

```cypher
MATCH (a:Person)-[r1:KNOWS]->(b), (c:Person)-[r2:KNOWS]->(b)
RETURN a.name, c.name;
```

runs as if you had added `WHERE r1 <> r2`. For each pair of relationships in different paths whose types can meet:

| The pair | The condition added |
|---|---|
| Two single hops | `a <> b` |
| A single hop and a variable-length list | `NOT a IN list` |
| Two variable-length lists | `none(x IN l1 WHERE x IN l2)` |

A relationship with no name gets a hidden one. Where the statement projects `*`, a `WITH` of your own names follows the
`MATCH`, so hidden names never appear as columns.

A pair is skipped where it cannot meet: the `WHERE` already keeps the two hops' ends apart, or their ends carry maps
that give one key two different constants. One relationship variable named in two paths is a join, and is left alone.
Where the names in scope before the `MATCH` are not known, for example after a `CALL` with no `YIELD`, the statement is
left as written, and a counter records it.

Without this rule the answer would be wrong, not slow. LDBC SNB BI query 17 matches two memberships from one forum,
which makes the two members different people. Its `LIMIT` hides the error from a check that only counts rows, so its
answer is [checked by value](../measurements/three-engines-sf3-sf10.md#bi-17-checked-by-value).

**A cost to know about.** The [count fold](./planner-count-fold.md) never takes a `MATCH` that needed uniqueness
conditions, because the conditions read its relationships. A counting or grouping statement can still be answered by the
pipeline, which then builds the rows. With a plain projection, or a variable-length hop, the general path runs it. The answer
is right, and slower than the same paths written as separate `MATCH` clauses, which mean something else. `PROFILE` shows it:
the key `Ran` holds `interp.MATCH relationships kept distinct across its paths` and no `count fold`.

## In the source

| What | Where |
|---|---|
| Every rewrite above, and the order | [`crates/engram-graph/src/interp.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp.rs): `run_single`, `hoist_with_where`, `fold_type_filters`, `enforce_clause_rel_uniqueness`, `fold_constant_conjuncts`, `subqueries_last` |
| Rewrites for the general path | [`crates/engram-graph/src/interp.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp.rs): `push_topk_below_grouping`, `filter_before_distinct`, `carry_as_its_properties`, `fold_chain_counts` |
| Rewrites inside the pipeline | [`crates/engram-graph/src/pipeline.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/pipeline.rs): `normalise_for_columnar`, `reroot_to_selective_end`, `reorder_for_count_only` |
| Test: fused clauses | [`crates/engram-graph/tests/match_fusion.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/match_fusion.rs) |
| Test: splitting a filter off a `WITH` | [`crates/engram-graph/tests/a_with_filter_splits_so_the_walk_can_prune.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_with_filter_splits_so_the_walk_can_prune.rs) |

## Next

- [Columnar execution](./query-path-columnar.md)
- [The general path](./query-path-general.md)
