# Vector indexes

A vector index finds the nodes or relationships whose embedding is nearest to a query vector. This page
explains how a search is answered, how exact it is, what filters and quantization do, and how the index is
kept up to date. It is a detail page of [Indexes](./indexes.md).
[Vector indexes](../using/schema-search-indexes.md#vector-indexes) lists the options, and
[Search procedures](../reference/procedures-search.md) the ways to query.

```cypher
CREATE VECTOR INDEX book_vec FOR (b:Book) ON b.embedding
  OPTIONS {indexConfig: {`vector.dimensions`: 3, `vector.similarity_function`: 'cosine'}};
CREATE (:Book {title: 'A', embedding: [1.0, 0.0, 0.0]}), (:Book {title: 'B', embedding: [0.0, 1.0, 0.0]});
CALL db.index.vector.queryNodes('book_vec', 1, [0.9, 0.1, 0.0]) YIELD node, score RETURN node.title;
```

## How a search is answered

The diagram shows how the two ways to find candidates end in the same exact scoring:

```mermaid
flowchart TD
    Q["query, k"] --> A{"cosine, and more than 10,000 vectors?"}
    A -->|no| E["score every vector"]
    A -->|yes| H["HNSW proposes candidates"]
    H --> D["add changes not yet in the graph"]
    E --> R["rescore k x factor candidates from the stored values"]
    D --> R
    R --> K["return the best k"]
```

1. **Find candidates.** A small index compares the query with every vector. A large one asks a search graph
   (HNSW), which looks at a small part of the vectors and can miss some.
2. **Rescore.** Every candidate is scored again, in 64-bit arithmetic, from the value stored on the node. The
   best `k` are returned.

**One search can look harder.** In [`engram.vector.search`](../reference/procedures-search.md#engramvectorsearch), `efSearch` widens the
beam, and `exact: true` compares every vector.

So **the score is always exact**, whichever way the candidate was found. Only *which* rows are found can be
approximate, and only above the limit.

| | |
|---|---|
| The limit | 10,000 vectors. At 1024 dimensions the exact scan measured faster than the HNSW at 20,000 vectors and slower at 100,000 |
| Candidates for each result | `vector.default_search_expansion_factor`: 2, or 3 with sign-bit codes |
| Euclidean and dot-product indexes | always score every vector, at any size. The search graph measures cosine only |

### Scores

| `vector.similarity_function` | Score | Range |
|---|---|---|
| `'cosine'` (default) | `(1 + cos) / 2` | 0 to 1, best 1 |
| `'euclidean'` | `1 / (1 + d²)` | 0 to 1, best 1 |
| `'dot'` | the inner product itself | unlimited, higher is better |

The first two use Neo4j's scale and equal `vector.similarity.*` for the same pair. `'dot'` is an Engram
extension for vectors whose length carries meaning. They are not normalised.

A stored vector is skipped and counted, and never scored, when it has another length than the index declares,
a component that is not finite, or, for cosine, only zeros. Without `vector.dimensions`, the query's length
decides which vectors take part.

## The search graph

HNSW links each vector to near neighbours on several levels. A search walks from coarse to fine.

| Parameter | Value |
|---|---|
| Links for each vector above level 0 | 24, or `vector.hnsw.m` |
| Links on level 0 | twice that |
| Beam while building | 200, or `vector.hnsw.ef_construction` |
| Beam while searching | the larger of 400 and 4 × the candidates wanted |
| Level factor | 0.3607, which is 1 / ln(16), whatever `vector.hnsw.m` is |

**The same data gives the same graph.** The level of a vector comes from a random stream seeded with its id,
and vectors are inserted in id order. A search can therefore be repeated exactly, which the simulation relies
on.

**Building in parallel.** With query parallelism on, the first 256 rows are inserted one at a time, and the
rest in batches of 256. The searches of a batch run in parallel over the graph as it stood before the batch,
and the links are then made in id order. The batch size is fixed, so any number of workers builds the same
graph, byte for byte. It differs from the graph that one-at-a-time insertion builds. On 2,000 seeded
32-dimensional rows, recall@10 measured 1.0 for both.

## Filtered search

An index can hold extra properties to filter on:

```cypher
CREATE VECTOR INDEX moviePlots FOR (m:Movie) ON m.embedding
  WITH [m.releaseDate, m.rating];
```

A filter property holds an integer, float, string, boolean or temporal value. Any other value counts as null
and passes no filter. A filter is a conjunction of `=`, `<`, `>`, `<=`, `>=` and `IN`, given in the
[`SEARCH`](../using/cypher-support-search.md#the-search-clause) clause or in `engram.vector.search`. The
procedure also takes several conjunctions of which any may match (`anyOf`), and a list of the only ids to
consider (`ids`).

The index first works out **exactly** which rows pass. Then:

| Rows that pass | How they are searched |
|---|---|
| few enough for a scan | every passing row is scored |
| more | the graph is asked for twice `candidates ÷ share that passes`, and the filter is applied. If too few pass, it is asked again for four times as many |
| still too few, or the next step would cost more than a scan | every passing row is scored (reported as `AnnThenExact`) |

*Few enough* is the 10,000 limit times how much wider the graph's beam would have to be. For 10 results with
10% passing, the beam is four times wider, and up to 40,000 rows are scanned.

**You get `min(k, rows that pass)` results.** A `WHERE` applied after a search for a fixed `k` cannot promise
that. Each result is tested once more against the values that its score was read from.

Neo4j's rules and messages apply. A filter may only name a declared property. Each property takes at most one
predicate in each direction. `=` or `IN` must be the only predicate on its property. Only `IN` takes a list.

## Quantization

Codes make the index smaller and the candidate search coarser. The rescore still gives exact scores.

| `vector.quantization.type` | Holds | Bytes for each vector |
|---|---|---|
| none (default) | `f32` components | 4 × dimensions |
| `'scalar'` | one byte for each component, and a scale | dimensions + 4 |
| `'binary'` | one sign bit for each component. Cosine only | dimensions / 8, rounded up to whole 64-bit words |

Each row adds an 8-byte id, and a few hundred bytes of links when there is a graph. That is under 6 KB a row
at 1,024 dimensions unquantized.

With sign bits, the query keeps its own magnitudes when it is compared with a row, and two rows are compared
by the number of bits that differ. On a seeded, clustered 128-dimensional corpus, recall@10 measured 0.925 at
the default expansion of 3 and 1.0 at 10, on both arms.

## How it stays current

A vector index follows [the derived-structure rule](./derived-structures.md). Its sources are the label's
membership, the embedding property and the filter properties.

- A snapshot is an immutable base with its graph, plus the changes since: base rows that no longer count, and
  new vectors. A search asks the graph and scans the new vectors. It asks the graph for extra candidates to
  make up for the rows that no longer count.
- **Only relevant writes count.** A write to another property is not seen. Writing the same vector again is
  not a change.
- **Folding.** Past 4,096 pending changes, or a quarter of the base if that is more, a new base is built. So
  is one when the index grows past the limit for a graph. The maintenance pass normally does it.
- One query builds a missing index, and others wait. The startup warm builds declared indexes. Without
  declared dimensions, the warm takes the length of the first vector it finds among the label's first 1,000
  members.

**What a build reads.** If the label's members are at most a quarter of the partition's nodes, each member's
record is read once. Otherwise the build scans the property's values over the partition. It reserves memory as
it goes and is never declined. It stops with its statement, or when the server tells builds to stop. A
statement whose build the server stopped gets the transient memory error.

### Inside a transaction

A vector query inside a transaction that has written something answers from **committed** data, as in Neo4j.
It does not see the transaction's own new embeddings. A node that the transaction deleted is not returned.

`engram.vector.search(..., {ownWrites: true})` is the exception. Rows the transaction touched are scored from
its own view, and the committed index is asked for that many more candidates.

## Persistence

On a paged server each vector index's base is written beside the segments, when the store is quiet and by
[`CALL engram.checkpoint()`](./paged-mode-spill-compaction.md#the-checkpoint). The file is
`vec-<realm><namespace>-<hash of the index name>.egrx`, or `rvec-...` for relationships. A base already
written is not written again.

- **A file is checked against the data, not against a clock.** The first build after a start reads the stored
  vectors as any build does, and compares each with the file. A changed row is marked and carried as a pending
  change, a missing one is dropped, a new one is added. The answers are those of a fresh build, even when the
  file came from a backup. What it saves is building the graph, which is most of the cost.
- **Each record is sealed on its own** in a store encrypted at rest, and bound to its graph, index, property,
  position and build. A record that was moved, changed or cut short does not open, and one that is not
  encrypted is refused. In a store that is not encrypted, a hash binds the same fields.
- **A refused file costs a build.** It is counted, its reason is kept (`Graph::retrieval_sidecar_refusal`),
  and the next write replaces it.
- Files go with their index: when it is dropped, when a property it covers is encrypted, and when its tenant
  is shredded. A start removes any that a crash left.

## In the source

| What | Where |
|---|---|
| The index, its snapshots and filters | [`crates/engram-graph/src/vector_index.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/vector_index.rs) (`VectorSnapshot`, `VECTOR_FOLD_MIN`, `VECTOR_GATHER_SHARE`) |
| The graph | [`crates/engram-graph/src/hnsw.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/hnsw.rs) (`Hnsw`, `beam`, `BUILD_BATCH`) |
| Options, scoring | [`crates/engram-graph/src/schema.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/schema.rs) (`VectorConfig`, `Similarity`, `Quantization`) |
| The file | [`crates/engram-graph/src/retrieval_sidecar.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/retrieval_sidecar.rs) |
| Tests | [`crates/engram-graph/tests/a_vector_index_is_a_derived_structure.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_vector_index_is_a_derived_structure.rs), [`crates/engram-graph/tests/a_filtered_vector_search_filters_inside_the_index.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_filtered_vector_search_filters_inside_the_index.rs), [`crates/engram-graph/tests/a_dot_index_ranks_by_the_raw_inner_product.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_dot_index_ranks_by_the_raw_inner_product.rs), [`crates/engram-graph/tests/a_vector_index_is_adopted_from_its_sealed_sidecar.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_vector_index_is_adopted_from_its_sealed_sidecar.rs), [`crates/engram-graph/tests/a_binary_vector_index_holds_sign_bits_and_rescores_exactly.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_binary_vector_index_holds_sign_bits_and_rescores_exactly.rs) |
