# Columnar execution

Most read shapes are answered by *recognisers*. Each one knows a shape of statement and answers it from property
columns, label memberships and adjacency tables, without building a node value for each row. This page lists them,
says what each claims, and explains the pipeline that does most of the work.

## The recognisers

They are tried in this order. The first that fits answers. The others are never asked.

| Recogniser | Claims | Example |
|---|---|---|
| `try_count_fast` | One label's count, or one directed hop's count, with no filter or map | `MATCH (n:Person) RETURN count(n)` |
| `try_rel_histogram_fast` | Counts for each relationship type | `MATCH ()-[r]->() WITH type(r) AS t, count(*) AS c RETURN t, c` |
| `try_columnar_aggregate` | An aggregate over one label, with a filter and grouping | `MATCH (n:Person) RETURN n.city, count(*)` |
| `try_columnar_projection` | A projection of one label, with a filter, order and page | `MATCH (n:Person) WHERE n.age > 30 RETURN n.name` |
| `plan_and_run_columnar` | The pipeline: chains of hops, several paths, joins, `OPTIONAL MATCH`, several stages | `MATCH (a:Person)-[:KNOWS]->(b) RETURN b.name, count(*)` |
| `try_vectorized_hop_filter_count` | One hop, a filter on its end, a count | |
| `try_vectorized_hop_topk` | One hop, `ORDER BY … LIMIT` | |
| `try_vectorized_unwind_hop_topk` | The same, driven by an `UNWIND` | |
| `try_vectorized_collect_ic9_topk` | The same, from a collected list | |
| `try_columnar_hop_aggregate` | An aggregate over one hop | |

The pipeline comes before the last five and takes nearly every statement of their shapes. They answer only what it declines,
so `PROFILE` seldom names one.

**Declining is normal.** A recogniser reads the shape first, which is cheap. It can also decline on the data: a column
would be too large to read whole, or an index did not answer. The next one is then asked. In the end the general path
can answer everything.

Setting `columnar_scans` off on a graph (`Graph::set_columnar_scans`) turns all but the first two off, which is how
tests compare the two answers.

## The pipeline

`plan_and_run_columnar` works on a batch of rows held as columns of ids:

| Field of `DataChunk` | Holds |
|---|---|
| `vars`, `var_kinds` | The bound variables in order, and whether each is a node or a relationship |
| `ids` | One column of ids for each variable |
| `selection` | The rows still alive. A filter shortens this list and copies no column. |
| `used_rels` | The relationships each row has used, to enforce uniqueness within a path |
| `prov` | For `OPTIONAL MATCH`: which outer row each row came from. Empty otherwise. |
| `weights` | For a folded count: how many matches each row stands for. Empty otherwise. |

Properties are not carried. When a filter or projection needs one, it is read once for each distinct id.

```mermaid
flowchart LR
    S["Seed ids"] --> E["Expand a hop"]
    E --> F["Filter"]
    F --> E
    F --> J["Semijoin or fold"]
    J --> P["Project, group, top-k"]
```

### What it does first

The pipeline rewrites the statement again, and plans the result from the start after each change:

1. Put the shape into a form its recognisers accept (`normalise_for_columnar`).
2. Start from the more selective end of the chain (`reroot_to_selective_end`).
3. For a statement that only counts, choose the order of its paths (`reorder_for_count_only`).
4. If every returned item is a literal or a parameter, count the matches and repeat the row
   (`constant_projection_over_count`).

[The planner](./planner.md) explains steps 2 and 3.

### The shapes it accepts

| Plan | Shape |
|---|---|
| `recognise_optional` | `MATCH … OPTIONAL MATCH …` then a `WITH` or `RETURN` |
| `recognise_multistage` | `MATCH … WITH … MATCH … RETURN` |
| `recognise_projected_aggregate` | `MATCH … WITH DISTINCT … WITH <aggregate> RETURN` |
| `recognise_join`, `recognise_multistage_join` | Two `MATCH` clauses that share a variable, answered with a hash join |
| `recognise_pipeline` | Three or more `MATCH` clauses with a `WITH` between each |
| `recognise_aggregate` | One chain and a grouping |
| `recognise_distinct` | One chain and `DISTINCT` |
| `recognise_core` | One chain and a projection |
| `recognise_ic5` | One seven-clause shape, first written for LDBC SNB Interactive's IC5 |

A few special forms inside these plans answer one narrow shape faster, such as the newest nodes that a set of nodes
points at, read from an index in date order (`recognise_index_topk`). A statement near the shape but not of it goes to
the general path. `a_road_made_for_one_shape_leaves_the_shapes_near_it.rs` holds that the two paths agree.

Three more forms, for LDBC's IC2, IC3 and IC11, need that schema's relationship-type names. They are **off by default**
and a server has no switch for them, so they affect no query. `no_plan_is_for_one_schemas_names_by_default.rs` holds
them off.

### Expanding a hop

`DataChunk::expand` reads the hop from the adjacency table and gives one row for each neighbour. When the hop's end is
already bound, `semijoin` keeps the rows whose pair is connected.

A variable-length hop whose end is only used as a set of distinct nodes is walked breadth first, once per node, instead
of once per path (`expand_var_length_bfs`).

### Counting without building rows

`count(*)` over a chain does not need the rows. A *folded* hop multiplies a row's weight by the number of matches.
[The count fold](./planner-count-fold.md) has the details.

## Splitting across threads

A hop, a count fold and a grouped aggregate can split their rows into *morsels* and run them on several threads. The
parts are joined in morsel order, so the result is the serial one, byte for byte.
[Parallelism inside a statement](./concurrency-parallelism.md) says when that happens.

## Columns inside the general path

The general path uses columns as well. A stage that starts from one label can be driven over that label's columns
(`try_columnar_stage`), and a `COUNT { … }` over one hop can be answered from the far end's columns
(`count_hop_ends_vectorised`). So a statement with a clause that no recogniser accepts still avoids reading whole
records for its scan.

## In the source

| What | Where |
|---|---|
| The order of the recognisers | [`crates/engram-graph/src/interp.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp.rs): `try_recognisers`, `may_claim` |
| Aggregates and projections of one label | [`crates/engram-graph/src/batch.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/batch.rs): `try_columnar_aggregate`, `try_columnar_projection`, `try_columnar_stage` |
| The pipeline | [`crates/engram-graph/src/pipeline.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/pipeline.rs): `plan_and_run_columnar`, `DataChunk`, `build_chunk` |
| Joins and stages | [`crates/engram-graph/src/pipeline.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/pipeline.rs): `run_join`, `run_multistage`, `run_pipeline`, `run_optional` |
| Column-at-a-time expressions, hop top-k | [`crates/engram-graph/src/vectorized.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/vectorized.rs): `eval_column`, `try_vectorized_hop_topk` |
| Test: the pipeline split across threads | [`crates/engram-graph/tests/parallel_expand.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/parallel_expand.rs) |
| Test: aggregates in batches | [`crates/engram-graph/tests/columnar_agg_batch.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/columnar_agg_batch.rs) |

## Next

- [The general path](./query-path-general.md)
- [The count fold](./planner-count-fold.md)
