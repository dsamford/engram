# Search indexes

Vector, full-text and sparse indexes: how to declare one, what its settings do,
and what it costs you. To query them, see
[Search from Cypher](./cypher-support-search.md).

## Vector indexes

```cypher
CREATE VECTOR INDEX doc_emb IF NOT EXISTS FOR (d:Doc) ON d.emb
  OPTIONS {indexConfig: {
    `vector.dimensions`: 2,
    `vector.similarity_function`: 'cosine'
  }}
```

```cypher
CALL db.index.vector.queryNodes('doc_emb', 2, [1.0, 0.0])
YIELD node, score
RETURN node.title AS title, score
```

- `ON d.emb` and `ON (d.emb)` both work.
- `FOR (n:Movie|Person)` covers a node with either label. `(n:A:B)` is refused.
- The property may hold a `VECTOR` or a list of numbers.

### Filters inside the index

Declare the properties you will filter by:

```cypher
CREATE VECTOR INDEX movie_emb IF NOT EXISTS FOR (m:Movie) ON m.embedding WITH [m.year, m.rating]
```

A search can then keep only movies after 1990 and still return as many results as
you asked for, if that many exist. You cannot list the vector property itself, or
a property twice.

### Over relationships

```cypher
CREATE VECTOR INDEX similar_emb IF NOT EXISTS FOR ()-[r:SIMILAR|RELATED]-() ON r.embedding
```

```cypher
CALL db.index.vector.queryRelationships('similar_emb', 10, [1.0, 0.0])
YIELD relationship, score
RETURN type(relationship) AS type, score
```

It takes the same `OPTIONS` and gives the same scores. It takes no `WITH`
properties. The node searches refuse it by name, and `queryRelationships` refuses
a node index.

### Settings

| setting | values | effect |
|---|---|---|
| `vector.dimensions` | 1 to 4096 | a query of another length is refused, and a stored vector of another length is never found. Without it, the query's length decides which vectors count |
| `vector.similarity_function` | `'cosine'` (default), `'euclidean'`, `'dot'` | how vectors are compared and [scored](./cypher-support-search.md#what-the-scores-mean) |
| `vector.hnsw.m` | 1 to 512, default 24 | connections for each node in the search graph. The lowest level gets twice as many |
| `vector.hnsw.ef_construction` | 1 to 3200, default 200 | how hard the build looks for good connections |
| `vector.quantization.enabled` | boolean, default `false` | `true` stores one byte for each coordinate, a quarter of the memory |
| `vector.quantization.type` | `'none'`, `'scalar'`, `'binary'` | 32-bit floats, one byte, or one bit for each coordinate. Binary takes a thirty-second of the memory and works for cosine only. It must not contradict `enabled` |
| `vector.default_search_expansion_factor` | 1 to 100, default 2, or 3 for binary | how many candidates are rescored for each result you ask for. More brings back results that coarse codes would miss |
| `engram.space` | a string such as `'bgem3@1'` | which model made the vectors. A search that names another space is refused |

`indexProvider` may be `'vector-1.0'`, `'vector-2.0'` or `'vector-3.0'`, and
changes nothing. An unknown setting or a value out of range is refused, so a typing
error cannot give you a different index from the one you asked for.

**Scores never depend on quantization.** Every candidate is rescored exactly from
the stored property. Coarse codes can only change which rows are considered.

The defaults differ from Neo4j's, which are 16 and 100. On a deliberately hard set
of 50,000 uniform random 128-dimensional vectors, with a beam of 200, `m` = 24
measured recall 0.885 where `m` = 16 measured 0.750.

### Exact or approximate

| index | how it is searched |
|---|---|
| cosine, up to 10,000 vectors | exactly |
| cosine, more than that | through an HNSW graph, which is approximate |
| euclidean or `dot`, any size | exactly |

Both ways are repeatable: the same data gives the same graph and the same answer.
A vector index is saved to disk only beside a paged store. Elsewhere it is rebuilt
at each start.

### The dot similarity

`'dot'` ranks by the raw inner product. The score has no upper or lower limit, and
a longer vector scores higher. It is an Engram extension, so a statement that
declares it does not run on Neo4j. Use it when a vector's length has meaning.

One such case is MUVERA. It turns a passage's many token vectors into one vector
whose inner product estimates their MaxSim. Search with it, then rerank exactly:

```cypher
CREATE VECTOR INDEX passage_fde IF NOT EXISTS FOR (p:Passage) ON p.fde
  OPTIONS {indexConfig: {`vector.similarity_function`: 'dot'}}
```

```cypher
CALL db.index.vector.queryNodes('passage_fde', 100, $queryFde) YIELD node
WITH collect(node) AS candidates
CALL engram.rerank.maxsim($queryTokens, candidates, {property: 'tokens', k: 10})
YIELD node, score
RETURN node, score
```

Your application computes the encodings. Binary codes are refused for this index,
because a sign keeps no length. One-byte codes work.

## Full-text indexes

```cypher
CREATE FULLTEXT INDEX doc_text IF NOT EXISTS FOR (d:Doc) ON EACH [d.title, d.body]
```

```cypher
CALL db.index.fulltext.queryNodes('doc_text', 'analytical engine')
YIELD node, score
RETURN node.title AS title, score
```

It covers one or more labels, `FOR (n:Article|Doc)`, and one or more properties. What a query may say is under
[Full-text queries](./cypher-support-search.md#full-text-queries).

### Analyzers

An analyzer takes a text apart into the words it is found by. Name one when you create the index:

```cypher
CREATE FULLTEXT INDEX pages FOR (n:Page) ON EACH [n.title, n.body]
OPTIONS {indexConfig: {`fulltext.analyzer`: 'english'}}
```

A search for `running` then finds `run`, `runs` and `running`.

| name | the words of `The dog's a_b 3.14 Route66` | stop words, such as `the` |
|---|---|---|
| `standard-no-stop-words`, the default | `the`, `dog`, `s`, `a`, `b`, `3`, `14`, `route66` | kept |
| `standard` | `dog's`, `a_b`, `3.14`, `route66` | left out |
| `english` | `dog`, `a_b`, `3.14`, `route66`, each cut to its stem | left out |
| `simple` | `the`, `dog`, `s`, `a`, `b`, `route` | kept |
| `stop` | `dog`, `s`, `b`, `route` | left out |
| `whitespace` | `The`, `dog's`, `a_b`, `3.14`, `Route66` | kept |
| `keyword` | the whole text as one word | kept |

- `CALL db.index.fulltext.listAvailableAnalyzers()` lists them. `SHOW INDEXES` names the default `engram-alnum-lowercase`.
- To change an index's analyzer, drop the index and create it again.
- **One query can use another**: `{analyzer: 'english'}` in the options of a search procedure. The index's words stay as they
  are, so name one that makes words the index can hold.
- With `keyword`, ask for a text in quotes: `"Red Fox"`.
- A stop word in a phrase stands for any one word: `"lord of rings"` finds `lord in rings`.
- **Only English has stems.** There are no analyzers for other languages, no synonyms, and no stop-word list of your own.

### Full-text over relationships

```cypher
CREATE FULLTEXT INDEX notes FOR ()-[r:SENT|LENT]-() ON EACH [r.note, r.reason]
```

```cypher
CALL db.index.fulltext.queryRelationships('notes', 'late parcel', {limit: 10})
YIELD relationship, score
RETURN type(relationship) AS type, relationship.note AS note, score
```

The options and scores are those of an index over nodes. `queryNodes`, `engram.fulltext.search` and hybrid search refuse such
an index, and `queryRelationships` refuses one over nodes.

### Scores and options

An index made today uses Okapi BM25 with Lucene's parameters,
`k1 = 1.2` and `b = 0.75`, which cannot be changed. The choice is stored with the
index when it is made and never changes after that. An index whose stored
definition names no scoring uses term frequency. To see which one an index uses:

```cypher
SHOW INDEXES YIELD name, type, options WHERE type = 'FULLTEXT' RETURN name, options
```

Look for `engram.scoring` under `indexConfig`: `BM25` or `TF`. A server started
with `--no-bm25-by-default` makes new indexes with term frequency.
`--no-bm25` changes no score. It computes the same BM25 scores by a scan, for
comparing costs.

**Options.** Besides `fulltext.analyzer`, `OPTIONS` accepts `fulltext.eventually_consistent` as either boolean, for
statements written for Neo4j. The index is always brought up to date before a query answers, so it is never
eventually consistent. It is not saved to disk.

## Sparse indexes

An Engram extension for learned sparse retrieval. It indexes a property that holds
`SPARSE` values, which are term ids with weights.

```cypher
CREATE SPARSE INDEX passage_lex IF NOT EXISTS FOR (p:Passage) ON (p.sparse)
  WITH [p.lang, p.year]
  OPTIONS {indexConfig: {`sparse.quantization.enabled`: true}}
```

```cypher
CALL engram.sparse.search('passage_lex', {`7`: 1.0, `12`: 0.5}, 10, {filter: {lang: 'en'}})
YIELD node, score
RETURN node, score
```

A search returns the best `k` nodes by dot product among those that share a term
with the query. It is exact: the same nodes, scores and order for ties that
scoring every node would give.

`WITH [...]` works as it does for a vector index. A filtered search returns the
best `k` that pass, and never fewer while more exist.

| setting | values | effect |
|---|---|---|
| `sparse.quantization.enabled` | boolean, default `false` | `true` stores one byte for each weight instead of four. Scores stay exact, but which nodes are found may change |
| `sparse.default_search_expansion_factor` | 1 to 100, default 2 | with one-byte weights, how many candidates are rescored for each result |

`indexProvider` may be `'engram-sparse-1.0'`. An unknown setting is refused. A node
whose property is not a `SPARSE` value is not in the index. The index is never saved
to disk. `SHOW INDEXES` lists it, but `SHOW SPARSE INDEXES` is refused.

## Keeping up with writes

A search takes in what changed since the last one. If very many changes came since, it
builds the index again first, on its own thread. A server
start builds vector and sparse indexes before it accepts connections, and full-text
indexes just after. A search that needs one sooner waits until it is whole.

**Over millions of texts, beside steady writes, that can take minutes.** When more than 4,096 texts of an index have changed since the last search, the next search rebuilds the index first. With steady writes that can be every search.
Search often enough that fewer change in between, load in batches while nobody searches, or keep the texts that change in an index of their own. A
[trigram index](../reference/trigram-index.md) is built again after each new node of its label.

## In the source

| what | where |
|---|---|
| Settings, their ranges and defaults | [`crates/engram-graph/src/schema.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/schema.rs): `VectorConfig`, `vector_config`, `SparseConfig`, `sparse_config`, `check_fulltext_options` |
| The approximate graph | [`crates/engram-graph/src/hnsw.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/hnsw.rs), and `VECTOR_EXACT_MAX_DEFAULT` in [`crates/engram-graph/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/lib.rs) |
| Full-text terms and words | [`crates/engram-store/src/term.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/term.rs), [`crates/engram-store/src/text.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/text.rs) |
| Sparse postings | [`crates/engram-graph/src/sparse_index.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/sparse_index.rs) |
| Tests | [`crates/engram-graph/tests/a_relationship_vector_index_answers_query_relationships.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_relationship_vector_index_answers_query_relationships.rs), [`crates/engram-graph/tests/a_dot_index_ranks_by_the_raw_inner_product.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_dot_index_ranks_by_the_raw_inner_product.rs), [`crates/engram-graph/tests/a_bm25_scored_index_ranks_a_rare_term_above_a_common_one.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_bm25_scored_index_ranks_a_rare_term_above_a_common_one.rs) |
