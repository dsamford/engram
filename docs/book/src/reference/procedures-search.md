# Search and vector procedures

These procedures search a vector, full-text or sparse index, combine several searches, rerank results, and
store or create embeddings. Use the [`SEARCH`](../using/cypher-support-search.md#the-search-clause) clause when you want
standard Cypher syntax, and these procedures when you need an option the clause does not have. To create the
indexes, see [Schema, indexes and constraints](../using/schema.md).

```cypher
CREATE VECTOR INDEX book_vec FOR (b:Book) ON b.embedding
  OPTIONS {indexConfig: {`vector.dimensions`: 3, `vector.similarity_function`: 'cosine'}};
CREATE (:Book {title: 'Tides', embedding: [1.0, 0.0, 0.0]}),
       (:Book {title: 'Currents', embedding: [0.9, 0.1, 0.0]}),
       (:Book {title: 'Mountains', embedding: [0.0, 0.0, 1.0]});
CALL db.index.vector.queryNodes('book_vec', 2, [1.0, 0.0, 0.0])
YIELD node, score
RETURN node.title AS title, score;
```

`Tides` comes first with a score of 1.0, then `Currents`.

## Which one to use

| you want | call |
|---|---|
| the nearest nodes, as Neo4j spells it | [`db.index.vector.queryNodes`](#dbindexvectorquerynodes) |
| the nearest relationships | [`db.index.vector.queryRelationships`](#dbindexvectorqueryrelationships) |
| nearest nodes that also pass a filter, or only ids and scores | [`engram.vector.search`](#engramvectorsearch) |
| text matches | [`db.index.fulltext.queryNodes`](#dbindexfulltextquerynodes) or [`engram.fulltext.search`](#engramfulltextsearch) |
| vector and text results in one ranking | [`engram.search.hybrid`](#engramsearchhybrid) |
| learned sparse retrieval | [`engram.sparse.search`](#engramsparsesearch) |
| a more precise order for a candidate list | [`engram.rerank.maxsim`](#engramrerankmaxsim) |
| vectors from text | [`ai.text.embedBatch`](#aitextembedbatch) |

Results come best first. A query vector may be a list of numbers or a `VECTOR`. The index is read under your
session's rights: a session that may not read a property the index covers is refused.

## Vector search

### `db.index.vector.queryNodes`

`db.index.vector.queryNodes(indexName, numberOfNearestNeighbours, query) YIELD node, score`

| argument | type | meaning |
|---|---|---|
| `indexName` | string | an existing vector index on nodes |
| `numberOfNearestNeighbours` | integer | how many results. A negative number is read as 0 |
| `query` | list of numbers, or `VECTOR` | the query vector |

**Scores** follow Neo4j's scale, so they can be merged with `vector.similarity.cosine` and
`vector.similarity.euclidean` for the same pair:

| similarity function | score |
|---|---|
| cosine | `(1 + cos) / 2`, from 0 to 1, an exact match at 1.0 |
| euclidean | `1 / (1 + d²)`, where `d` is the Euclidean distance |
| dot (an Engram extension) | the inner product itself: unbounded, higher is better |

**Dimensions.** If the index declares `vector.dimensions`, a query of another length is refused, and a stored
vector of another length is never scored. Without it, the query's length decides which vectors are eligible.
A cosine index refuses a zero query vector, because it has no direction. Euclidean and dot indexes accept one.

**Exact or approximate.** A cosine index of up to 10,000 vectors is scanned exactly. Past that, an HNSW graph
finds candidates, using the index's `vector.hnsw.m` and `vector.hnsw.ef_construction` (24 and 200 unless
declared) and a beam of `max(400, 4k)`. Every candidate is then rescored exactly in 64-bit floats. The
approximation is in which vectors are considered, never in their order. Euclidean and dot indexes always use
the exact scan. Both paths are deterministic: the same data gives the same graph and the same answer.

**In a transaction** it does not see embeddings that the same transaction has stored and not yet committed. To see
them, use [`engram.vector.search`](#engramvectorsearch) with `ownWrites: true`.

### `db.index.vector.queryRelationships`

`db.index.vector.queryRelationships(indexName, numberOfNearestNeighbours, query) YIELD relationship, score`

The same search over a [relationship vector index](../using/schema-search-indexes.md#vector-indexes), with the same
arguments, scores and rule in a transaction. It refuses a node index, and `queryNodes` refuses a relationship index.

```cypher
CREATE VECTOR INDEX link_vec FOR ()-[r:SIMILAR]-() ON r.embedding;
MATCH (a:Book {title: 'Tides'}), (b:Book {title: 'Currents'})
CREATE (a)-[:SIMILAR {embedding: [0.5, 0.5]}]->(b);
CALL db.index.vector.queryRelationships('link_vec', 10, [0.4, 0.6])
YIELD relationship, score
RETURN startNode(relationship).title, endNode(relationship).title, score;
```

### `engram.vector.search`

`engram.vector.search(indexName, k, query, [options]) YIELD node, id, elementId, score`

A vector search that filters inside the index. It returns `min(k, matching)` rows: the rows that pass the
filter are found exactly, before any vector is scored.

```cypher
CREATE VECTOR INDEX novel_vec FOR (n:Novel) ON n.embedding WITH [n.rating, n.genre];
CREATE (:Novel {title: 'Harbour', rating: 8, genre: 'noir', embedding: [1.0, 0.0]}),
       (:Novel {title: 'Lantern', rating: 5, genre: 'noir', embedding: [0.9, 0.1]});
CALL engram.vector.search('novel_vec', 10, [1.0, 0.0],
  {filter: [['rating', '>=', 7], ['genre', 'IN', ['noir', 'drama']]]})
YIELD node, score
RETURN node.title AS title, score;
```

| option | meaning |
|---|---|
| `filter` | a list of `[property, operator, value]` triples joined by AND, or a map of property to value for equality. Operators: `=`, `<`, `>`, `<=`, `>=`, `IN` |
| `anyOf` | a list of filters, each in either form above. A row passes if any of them passes. With `filter` beside it, each is combined with `filter` |
| `ids` | the only nodes that may be answered, as nodes or node ids. Nulls and repeats are ignored |
| `space` | the embedding space of your query vector. Refused unless the index declares the same `engram.space` |
| `ownWrites` | `true` also searches what the current transaction has written: created nodes, changed vectors and filter values, deletes and label removals. `false` by default. It changes nothing outside a transaction that has written |
| `exact` | `true` compares your query with every vector, or with every one the filter lets pass, and returns the nearest, compared in 32 bits first; ask for a larger `k` where vectors lie very close together. The time grows with the index. `false` by default |
| `efSearch` | how many of the best candidates the search keeps as it goes, 1 to 3,200. More finds more of the true nearest and takes longer. By default 400, or four times the candidates if that is more. No effect on an index small enough to be compared whole, or on a `euclidean` or `dot` index. Not together with `exact` |

Every filtered property must be one the index declares with `WITH [...]`. Within one filter you may give one
predicate per direction on a property, and an equality must stand alone on its property. Scores are those of
`db.index.vector.queryNodes`. A null query returns no rows. Any other option is refused by name.

**Ids only.** If you do not yield `node`, no node is built. This is much less work when you need only ids:

```cypher
CALL engram.vector.search('novel_vec', 20, [1.0, 0.0]) YIELD id, score;
```

**Ranking your own matches.** `ids` ranks a set you have already matched:

```cypher
MATCH (n:Novel) WHERE n.title STARTS WITH 'H'
WITH collect(n) AS candidates
CALL engram.vector.search('novel_vec', 5, [1.0, 0.0], {ids: candidates})
YIELD node, score
RETURN node.title, score;
```

## Full-text search

### `db.index.fulltext.queryNodes`

`db.index.fulltext.queryNodes(indexName, queryString, [options]) YIELD node, score`

```cypher
CREATE FULLTEXT INDEX article_text FOR (a:Article) ON EACH [a.title, a.body];
CREATE (:Article {title: 'Harbour lights', body: 'The harbour at night'}),
       (:Article {title: 'Mountain paths', body: 'A walk at dawn'});
CALL db.index.fulltext.queryNodes('article_text', 'harbour', {skip: 0, limit: 10})
YIELD node, score
RETURN node.title AS title, score;
```

`options` takes `skip` and `limit`, applied to the ranking: `{skip: 10, limit: 10}` is the second page. With a
limit, only the best `skip + limit` matches are built. `analyzer` reads this query's text by
[another analyzer](../using/schema-search-indexes.md#analyzers) than the index's.

`queryString` is written in the [query language](../using/cypher-support-search.md#full-text-queries). Escape what people
type, or call [`engram.fulltext.search`](#engramfulltextsearch).

**Scoring** is fixed when the index is created. A stock server creates BM25 indexes, with `k1` 1.2 and `b`
0.75, which are not configurable. A server run with `--no-bm25-by-default` creates indexes scored by term
frequency, and an index whose stored definition names no scoring is also scored by term frequency.
`SHOW INDEXES` reports it as `engram.scoring` under `options.indexConfig`.

### `db.index.fulltext.queryRelationships`

`db.index.fulltext.queryRelationships(indexName, queryString, [options]) YIELD relationship, score`

The same for an index [over relationships](../using/schema-search-indexes.md#full-text-over-relationships).

### `db.index.fulltext.listAvailableAnalyzers`

`db.index.fulltext.listAvailableAnalyzers() YIELD analyzer, description, stopwords`

Every [analyzer](../using/schema-search-indexes.md#analyzers) an index or a query may name.

### `engram.fulltext.search`

`engram.fulltext.search(indexName, query, [options]) YIELD node, id, elementId, score`

The same search and options over nodes, with three differences: the query is **plain words** of any length, a null query
returns no rows, and `id` and `elementId` are yielded beside the node.

```cypher
CALL engram.fulltext.search('article_text', 'harbour', {limit: 5}) YIELD id, score;
```

## Hybrid search

### `engram.search.hybrid`

`engram.search.hybrid(spec) YIELD node, score, rrf, sources, ranks, overlap`

Runs several searches of one query and fuses them by **reciprocal rank**: each source adds
`weight / (rrfK + rank)` for a node it returns, with ranks from 1.

```cypher
CREATE VECTOR INDEX article_vec FOR (a:Article) ON a.embedding;
MATCH (a:Article {title: 'Harbour lights'}) SET a.embedding = [1.0, 0.0];
CALL engram.search.hybrid({
  sources: [
    {name: 'dense', vector: {index: 'article_vec', query: [1.0, 0.0], k: 50}},
    {name: 'lexical', weight: 1.0, fulltext: {index: 'article_text', query: 'harbour', k: 50}}
  ],
  rrfK: 60,
  limit: 20
})
YIELD node, score, sources, ranks
RETURN node.title AS title, score, sources, ranks;
```

| spec key | meaning |
|---|---|
| `sources` | required: a list of sources, below |
| `rrfK` | a positive number. 60 unless set |
| `limit` | how many results. All of them unless set |

| source key | meaning |
|---|---|
| `name` | required: what `sources` and `ranks` call it |
| `weight` | a number. Absent, null, zero or negative counts as 1 |
| `vector` | `{index, query, k, filter}`, or a list of them. `filter` is as in [`engram.vector.search`](#engramvectorsearch) |
| `fulltext` | `{index, query, k}` |

A source is exactly one of `vector` or `fulltext`, and each spec needs `k`.

A `vector` source over several indexes is first merged by score, keeping the better of two scores for one
node. Those indexes must share one embedding space (`engram.space`), because scores from two models are not
comparable. To combine indexes of different spaces, make them separate sources, which are fused by rank.

| column | meaning |
|---|---|
| `node` | the node |
| `rrf` | the fused sum |
| `score` | `rrf` divided by the best result's. `limit` does not change it |
| `sources` | the names of the sources that returned the node |
| `ranks` | its rank in each |
| `overlap` | the share of all results that more than one source returned |

Tied results keep the order in which they were first seen.

## Sparse search

### `engram.sparse.search`

`engram.sparse.search(indexName, query, k, [options]) YIELD node, score`

The best `k` nodes of a [sparse index](../using/schema-search-indexes.md#sparse-indexes) by dot product. The query is a
`SPARSE` value or a `{term: weight}` map.

```cypher
CREATE SPARSE INDEX passage_lex FOR (p:Passage) ON (p.weights) WITH [p.year];
CREATE (:Passage {id: 1, year: 2021, weights: engram.sparse({`1`: 1.0, `2`: 0.5})}),
       (:Passage {id: 2, year: 2019, weights: engram.sparse({`2`: 3.0})});
CALL engram.sparse.search('passage_lex', {`1`: 1.0, `2`: 0.5}, 20, {filter: [['year', '>=', 2020]]})
YIELD node, score
RETURN node.id AS id, score;
```

| option | meaning |
|---|---|
| `idf` | `true` multiplies each query weight by `ln(1 + (N − df + 0.5) / (df + 0.5))`, the inverse document frequency over what the index holds now. Use it for models trained to expect it. `false` unless set |
| `filter` | as in [`engram.vector.search`](#engramvectorsearch), over properties the index declares with `WITH [...]` |

A node that shares no term with the query is not returned. Ties are ordered by node id. A null query returns
no rows. Scores are always exact. The ranking is exact too, unless the index holds one-byte codes. Then it is
approximate, and a larger `sparse.default_search_expansion_factor` makes it closer to exact.

## Reranking

### `engram.rerank.maxsim`

`engram.rerank.maxsim(query, candidates, [options]) YIELD node, score`

Late interaction: each candidate's token matrix is scored against the query's by MaxSim (`engram.maxsim`), and
the best come back.

```cypher
CREATE (:Page {id: 1, tokens: engram.matrix([[1.0, 0.0], [0.0, 1.0]], 2, FLOAT16)}),
       (:Page {id: 2, tokens: engram.matrix([[0.5, 0.5]], 2, FLOAT16)});
MATCH (p:Page)
WITH collect(p) AS candidates
CALL engram.rerank.maxsim([[1.0, 0.0]], candidates, {property: 'tokens', k: 10})
YIELD node, score
RETURN node.id AS id, score;
```

| argument or option | meaning |
|---|---|
| `query` | a `MATRIX`, or a list of vectors of one length |
| `candidates` | a list of nodes or node ids. A repeat is scored once, and a null is skipped |
| `property` | required: the property that holds each candidate's matrix |
| `k` | how many to return. All of them unless set |
| `normalized` | `true` divides each score by the number of query rows. `false` unless set |

A candidate without a matrix of the query's dimension is skipped. Ties are ordered by node id. With more than
32 candidates, the arithmetic runs across the server's worker pool when there is one. The matrices never leave
the engine.

## Writing and creating vectors

### `db.create.setNodeVectorProperty`

`db.create.setNodeVectorProperty(node, key, vector)` and
`db.create.setRelationshipVectorProperty(relationship, key, vector)`

Store a vector as `VECTOR<FLOAT32>`, which is smaller than a list of numbers. Give a list of numbers or any
`VECTOR`. Each coordinate is rounded to 32 bits.

```cypher
MATCH (b:Book {title: 'Tides'})
CALL db.create.setNodeVectorProperty(b, 'embedding', [0.8, 0.2, 0.0])
RETURN b.title;
```

The write goes through the same path as `SET`, so constraints, indexes and the change feed see an ordinary
property write. A null entity is skipped. A null or empty vector is refused, and so is a coordinate that is not
finite or is outside the `FLOAT32` range.

### `ai.text.embedBatch`

`ai.text.embedBatch(resources, provider, [configuration]) YIELD index, resource, vector`

Embeds a list of texts in one call to a [configured provider](../using/operations-embedding-providers.md#embedding-providers). It
is the batch form of [`ai.text.embed`](../using/cypher-support-search.md#embedding-text-in-a-statement). This example
needs a provider named `embedder`:

```cypher
CALL ai.text.embedBatch(['first text', 'second text'], 'embedder', {space: 'example@1'})
YIELD index, resource, vector
RETURN index, resource, vector
```

| argument | meaning |
|---|---|
| `resources` | a list of strings. A null text gets no row, and a null list returns no rows |
| `provider` | the provider's configured name |
| `configuration` | its only key is `space`: the embedding space the answer must be in |

There is one row for each text, in order. `index` is the text's position in the list, `resource` is the text
and `vector` is a `VECTOR<FLOAT32>`. The provider must return one vector for each text, in the space you asked
for, with every coordinate finite. Otherwise the call fails and returns nothing. A provider that cannot answer
now fails with the retryable `Neo.TransientError.General.ProviderUnavailable`.

## In the source

| What | Where |
|---|---|
| argument and option checks | [`crates/engram-graph/src/interp.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp.rs): `index_query_procedure`, `search_procedure`, `vector_search_options`, `fulltext_window` |
| vector index, filters and restrictions | [`crates/engram-graph/src/vector_index.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/vector_index.rs): `VectorFilter`, `VectorRestriction` |
| the HNSW graph | [`crates/engram-graph/src/hnsw.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/hnsw.rs) |
| fusion | [`crates/engram-graph/src/hybrid.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/hybrid.rs): `rrf_fuse`, `merge_by_score` |
| sparse index | [`crates/engram-graph/src/sparse_index.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/sparse_index.rs) |
| embedding providers | [`crates/engram-graph/src/embed.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/embed.rs): `Embedder`, `embed_values` |
| tests | [`a_filtered_vector_search_filters_inside_the_index.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_filtered_vector_search_filters_inside_the_index.rs), [`a_hybrid_search_fuses_as_the_application_does.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_hybrid_search_fuses_as_the_application_does.rs) |
