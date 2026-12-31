# Search from Cypher

How to find nodes by meaning, by words, or by both. Read this when you store
embeddings or text and want the best matches first.

You need an index for each kind of search.
[Search indexes](./schema-search-indexes.md) shows how to declare one and what
its settings do.

## Choose a search

| you have | index | call |
|---|---|---|
| embeddings of nodes | vector | `SEARCH … VECTOR INDEX`, `engram.vector.search`, `db.index.vector.queryNodes` |
| embeddings of relationships | vector, on a relationship type | `db.index.vector.queryRelationships` |
| words | full-text | `SEARCH … FULLTEXT INDEX`, `db.index.fulltext.queryNodes` |
| learned term weights, such as BGE-M3's or SPLADE's | sparse | `engram.sparse.search` |
| two or more of these | each | `engram.search.hybrid` |
| token vectors, to reorder a shortlist | none | `engram.rerank.maxsim` |
| part of a string, or a regular expression | [trigram](./schema-indexes.md#trigram-text-indexes) | `WHERE d.body CONTAINS '…'` |

```mermaid
flowchart LR
    Q[Query text] --> E[Embed]
    E --> V[Vector search]
    Q --> F[Full-text search]
    V --> H[Fuse by rank]
    F --> H
    H --> R[Rerank with MaxSim]
    R --> A[Best results]
```

The diagram shows a full retrieval pipeline. Each step is optional, and one
statement can hold several.

The examples use this data:

```cypher
CREATE (:Doc {id: 1, title: 'Analytical engines', year: 1843,
              body: 'The analytical engine weaves algebraic patterns',
              emb: vector([1.0, 0.0], 2, FLOAT32)}),
       (:Doc {id: 2, title: 'Difference engines', year: 1822,
              body: 'A difference engine tabulates polynomials',
              emb: vector([0.0, 1.0], 2, FLOAT32)}),
       (:Doc {id: 3, title: 'Looms', year: 1804,
              body: 'Punched cards drive the loom',
              emb: vector([0.8, 0.6], 2, FLOAT32)})
```

```cypher
CREATE VECTOR INDEX doc_emb FOR (d:Doc) ON d.emb WITH [d.year]
  OPTIONS {indexConfig: {`vector.dimensions`: 2}}
```

```cypher
CREATE FULLTEXT INDEX doc_text FOR (d:Doc) ON EACH [d.title, d.body]
```

## The SEARCH clause

`SEARCH` is Cypher 25's search clause. It is part of a `MATCH`.

```cypher
MATCH (d:Doc)
  SEARCH d IN (
    VECTOR INDEX doc_emb
    FOR [1.0, 0.0]
    WHERE d.year < 1840
    LIMIT 2
  ) SCORE AS score
RETURN d.title AS title, score
```

```text
title                score
Looms                0.8999999964237213
Difference engines   0.5
```

Two filters are possible, and they differ:

| where the condition stands | what it does |
|---|---|
| `WHERE` **inside** the parentheses | filters in the index, so you get the best `LIMIT` rows **that pass**, if there are that many |
| the `MATCH`'s labels and properties, or a `WHERE` before `SEARCH` or after it | filters the rows the search returned, so you may get fewer than `LIMIT` |

Rules for the `WHERE` inside:

- Only on properties the index declared with `WITH [...]`.
- Only `=`, `<`, `>`, `<=`, `>=` and `IN`, joined by `AND`. Either side may hold
  the property. `<>`, `OR` and `NOT` are refused.
- At most one condition in each direction on one property, and an equality is the
  only condition on its property.
- The other side may use earlier variables. It may not use the variable being
  searched.
- Not in a full-text search.

Rules for the clause:

- The `MATCH` is one node, or [one relationship](#search-over-relationships), and its variable is new.
- `LIMIT` is required. A full-text search also takes `SKIP` or `OFFSET` before it.
- `FOR` may read earlier variables: `FOR other.emb`. If it is null the search
  finds nothing, and `OPTIONAL MATCH` then gives its one null row.
- A query-time analyzer is refused. Use `db.index.fulltext.queryNodes` for one.

```cypher
MATCH (d:Doc)
  SEARCH d IN (FULLTEXT INDEX doc_text FOR 'analytical engine' LIMIT 5) SCORE AS score
RETURN d.title AS title
```

```text
title
Analytical engines
Difference engines
```

Use the clause rather than a procedure when you need `OPTIONAL MATCH`'s null row,
or when your access rules allow clauses and not procedures.

### SEARCH over relationships

One relationship may stand where one node may. The index is then one over relationships:

```cypher
MATCH ()-[r:SENT]->()
  SEARCH r IN (FULLTEXT INDEX notes FOR 'late' LIMIT 5) SCORE AS score
RETURN startNode(r).name AS sender, r.note AS note, score
```

- Leave the nodes empty: `()`. For a name, a label or a property of theirs, write a `MATCH` after the search:
  `MATCH ()-[r]->() SEARCH r IN (…) MATCH (a:Depot)-[r]->(b) RETURN a, b`.
- Each hit is one row, whatever direction the pattern has.
- A `WHERE` inside the parentheses is refused, because an index over relationships declares no properties to filter on.

## The procedures

The same searches as calls:

```cypher
CALL db.index.vector.queryNodes('doc_emb', 2, [1.0, 0.0])
YIELD node, score
RETURN node.title AS title, score
```

```cypher
CALL engram.vector.search('doc_emb', 2, [1.0, 0.0], {filter: [['year', '<', 1840]]})
YIELD node, score
RETURN node.title AS title, score
```

```cypher
CALL db.index.fulltext.queryNodes('doc_text', 'analytical engine', {limit: 5})
YIELD node, score
RETURN node.title AS title, score
```

`engram.vector.search` can also search a set of nodes you already matched
(`ids`), try several filters (`anyOf`), and see your transaction's own writes
(`ownWrites`). Every argument is in
[Cypher procedures](../reference/procedures-search.md#which-one-to-use).

### In a transaction

**A vector search does not see what its own transaction has stored and not yet
committed**, as in Neo4j. This holds for `SEARCH … VECTOR INDEX`,
`db.index.vector.queryNodes` and `db.index.vector.queryRelationships`. Commit first, or
use `engram.vector.search` with `{ownWrites: true}`.

## Full-text queries

`SEARCH … IN (FULLTEXT INDEX …)`, `db.index.fulltext.queryNodes` and `db.index.fulltext.queryRelationships` read a small
query language, which follows the grammar of Lucene's classic query parser:

```cypher
CALL db.index.fulltext.queryNodes('pages', 'title:storage AND (engine OR "query plan") NOT draft')
YIELD node, score
RETURN node.title, score
```

| you write | finds |
|---|---|
| `storage engine` | either word. Both together score higher |
| `storage AND engine`, `+storage +engine` | both words |
| `storage NOT draft`, `storage -draft` | the first without the second |
| `(a OR b) AND c` | parentheses group |
| `"storage engine"` | the words side by side, in one property |
| `title:storage`, `title:(a b)` | in that property of the index |
| `stor*` | words that begin so |
| `storage^2 engine` | the first counts double |
| `*:*` | everything the index covers |

**Escape what people type.** `who wrote it?` is refused, because `?` has a meaning, and `10:30` looks for `30` in a property
called `10`. There are three ways:

- Call `engram.fulltext.search`, which always reads plain words.
- Write a backslash before each of `+ - ! ( ) : ^ [ ] " { } ~ * ? \ /`.
- Start the server with `--fulltext-plain-words`. Every query is then read as plain words.

Details:

- **`AND` and `OR` have no precedence.** `a OR b AND c` requires `b` and `c`. Write the parentheses. The three operators are
  in capitals.
- A query of nothing but `NOT` finds nothing. Write `*:* NOT draft`.
- A property the index does not cover finds nothing, and is no error.
- **At most 1,024 different words.** A longer query is refused. Send whole passages to `engram.fulltext.search` or
  `engram.search.hybrid`, which take any length.
- Refused by name: `?`, a `*` before or inside a word, `word~`, ranges, a number after a phrase's `~`, and regular
  expressions.
- An index scored by term frequency, made under `--no-bm25-by-default`, reads plain words.

Which words a text holds is decided by the index's [analyzer](./schema-search-indexes.md#analyzers).

## What the scores mean

| search | score |
|---|---|
| cosine vector index | `(1 + cos θ) / 2`, from 0 to 1. 1 is the same direction |
| euclidean vector index | `1 / (1 + d²)`, above 0 and up to 1. 1 is the same point |
| `dot` vector index | the inner product itself, with no limits |
| full-text | BM25, or term frequency. Compare only within one search |
| sparse | the dot product over shared terms |
| hybrid | the fused rank score, divided by the best one's |

`vector.similarity.cosine` gives the same number as a cosine index gives for the
same pair. So you can merge exact and index results by score. Do not merge a raw
cosine, from -1 to 1, with either.

## Sparse search

A `SPARSE` value holds term ids and weights. Build it from a map, or from two
lists:

```cypher
MATCH (d:Doc {id: 1}) SET d.lex = engram.sparse({`7`: 0.9, `12`: 0.2})
```

```cypher
MATCH (d:Doc {id: 2}) SET d.lex = engram.sparse([7, 30], [0.1, 0.8])
```

```cypher
CREATE SPARSE INDEX doc_lex FOR (d:Doc) ON (d.lex)
```

```cypher
CALL engram.sparse.search('doc_lex', {`7`: 1.0, `12`: 0.5}, 10)
YIELD node, score
RETURN node.title AS title, score
```

A zero weight is dropped, and a repeated term is refused. A value holds at most
16,384 terms and takes eight bytes for each. It equals only an identical value.
Over Bolt and in JSON it is its map. `toString` gives `engram.sparse(2 terms)`.

`engram.sparse.dot(a, b)` scores one pair without an index.

## Hybrid search

Runs several searches and fuses them by rank (reciprocal rank fusion).

```cypher
CALL engram.search.hybrid({
  sources: [
    {name: 'dense', vector: [{index: 'doc_emb', query: [1.0, 0.0], k: 10}]},
    {name: 'words', fulltext: {index: 'doc_text', query: 'engine', k: 10}}
  ],
  limit: 3
})
YIELD node, score, sources
RETURN node.title AS title, sources
```

```text
title                sources
Analytical engines   ["dense", "words"]
Difference engines   ["dense", "words"]
Looms                ["dense"]
```

The weights, the damping constant and the rules for ties are in
[`engram.search.hybrid`](../reference/procedures-search.md#engramsearchhybrid).

## Late interaction: matrices and MaxSim

A late-interaction model such as ColBERT makes one vector for each token. A
`MATRIX` holds a passage's token vectors, and MaxSim scores them against the
query's. These are Engram extensions.

| code type | bytes for each coordinate | read back as |
|---|---|---|
| `FLOAT16` | two | a half float |
| `INTEGER8` | one, plus a scale for each row | `scale × code` |
| `BINARY` | one bit | `±1/√dimension` |

A matrix has at most 2,048 rows, 1,024 dimensions and 4 MiB of codes.

```cypher
MATCH (d:Doc {id: 1})
SET d.tokens = engram.matrix([[1.0, 0.0], [0.0, 1.0]], 2, FLOAT16)
```

```cypher
CALL db.index.vector.queryNodes('doc_emb', 100, [1.0, 0.0]) YIELD node
WITH collect(node) AS candidates
CALL engram.rerank.maxsim([[1.0, 0.0]], candidates, {property: 'tokens', k: 10})
YIELD node, score
RETURN node.title AS title, score
```

The rerank runs beside the data, so no matrix leaves the server. A candidate
without a matrix of the query's dimension is skipped.

| function | gives |
|---|---|
| `engram.maxsim(query, document)` | for each query row, the best dot product with any document row, summed |
| `engram.maxsim.normalized(query, document)` | the same, divided by the number of query rows |
| `engram.matrix.rows(m)`, `engram.matrix.dimension(m)` | the shape |
| `engram.matrix.toList(m)` | the rows as lists of floats |

Either argument of `engram.maxsim` may be a matrix or a list of vectors. Rows are
compared as given, so normalise them if you want a cosine. A matrix equals only an
identical matrix, cannot be an element of a list property, and travels as its
rows. `toString` gives `engram.matrix(3 x 128, FLOAT16)`.

## Embedding text in a statement

`ai.text.embed` calls an embedding **provider** that the server has configured
([Operations](operations-embedding-providers.md#embedding-providers)), or the
[built-in embedder](./operations-built-in-embedder.md) under the name `builtin`:

```cypher
MATCH (d:Doc) WHERE d.embedding IS NULL
SET d.embedding = ai.text.embed(d.body, 'embedder', {space: 'bgem3@1'})
```

- It returns a `FLOAT32` vector. A null text gives null.
- `space` is the only option. If you give it, the provider must answer in that
  embedding space.
- A provider that is not configured, is down, or answers wrongly is an error that
  says why. Wrong means the wrong number of vectors, another space, or a
  coordinate that is not finite.
- Each call is one request. To embed a list in one request, use
  [`ai.text.embedBatch`](../reference/procedures-search.md#aitextembedbatch).

A search can embed its own query:

```cypher
MATCH (d:Doc)
SEARCH d IN (VECTOR INDEX docs FOR ai.text.embed($q, 'embedder', {space: 'bgem3@1'}) LIMIT 10)
RETURN d.title
```

In a `WHERE`, write the cheap conditions first: a text is sent only for a row that the conditions before the call have not
decided. `WHERE n.lang = 'en' AND …ai.text.embed(n.text, 'docs')…` sends only the English texts.

If the index declares another `engram.space`, the search is refused before the
provider is called, because vectors from two models cannot be compared.

To embed many existing rows safely, see
[Backfilling embeddings](./bulk-loading-embeddings.md).

## Scoring functions

These score one pair and need no index.

```cypher
MATCH (d:Doc) WHERE d.emb IS NOT NULL
RETURN d.title AS title, vector.similarity.cosine(d.emb, [1.0, 0.0]) AS score
ORDER BY score DESC LIMIT 10
```

| function | gives |
|---|---|
| `vector.similarity.cosine(a, b)` | `(1 + cos θ) / 2` |
| `vector.similarity.euclidean(a, b)` | `1 / (1 + d²)` |
| `vector_distance(a, b, EUCLIDEAN)` | `d` |
| `vector_distance(a, b, EUCLIDEAN_SQUARED)` | `d²` |
| `vector_distance(a, b, MANHATTAN)` | the sum of the absolute differences |
| `vector_distance(a, b, COSINE)` | `1 − cos θ` |
| `vector_distance(a, b, DOT)` | `−(a · b)`, negated so that smaller is closer |
| `vector_distance(a, b, HAMMING)` | the number of coordinates that differ |
| `vector_norm(v, EUCLIDEAN)`, `vector_norm(v, MANHATTAN)` | the distance from the origin |
| `vector_dimension_count(v)` | the number of coordinates |

- A vector is a `VECTOR`, or a non-empty list of finite numbers. Neo4j's Cypher 25
  functions refuse a list. Engram takes one.
- A null vector gives null. An empty list, an element that is not a finite number,
  or two different dimensions is refused.
- Cosine **similarity** refuses a vector of zeros, which has no direction.
  `vector_distance(…, COSINE)` gives `NaN` for one.
- Write the metric as a bare word, in any case. A string such as `'cosine'` works
  too. An unknown metric is refused even when a vector is null.
- `vector_distance` and `vector_norm` compute in 32-bit floats and match Neo4j's
  results to the bit. The similarity functions compute in 64-bit floats, as the
  index does, and agree with Neo4j to 32-bit precision.

## In the source

| what | where |
|---|---|
| The `SEARCH` grammar | [`crates/engram-cypher/src/clause.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/clause.rs): `search_body`, `search_filters` |
| Vector and full-text queries | [`crates/engram-graph/src/schema.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/schema.rs), [`crates/engram-graph/src/vector_index.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/vector_index.rs) |
| Sparse and hybrid search | [`crates/engram-graph/src/sparse_index.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/sparse_index.rs), [`crates/engram-graph/src/hybrid.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/hybrid.rs) |
| Matrices, sparse values, MaxSim | [`crates/engram-cypher/src/value.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/value.rs): `MatrixValue`, `SparseValue`, `maxsim` |
| Providers | [`crates/engram-graph/src/embed.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/embed.rs) |
| Tests | [`crates/engram-graph/tests/a_filtered_vector_search_filters_inside_the_index.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_filtered_vector_search_filters_inside_the_index.rs), [`crates/engram-graph/tests/a_hybrid_search_fuses_as_the_application_does.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_hybrid_search_fuses_as_the_application_does.rs), [`crates/engram-cypher/tests/the_vector_functions_answer_as_neo4j_does.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/tests/the_vector_functions_answer_as_neo4j_does.rs) |
