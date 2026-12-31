# Text and sparse indexes

Three kinds of index work from the *terms* in a value: full-text finds words and ranks results, trigram finds
any substring, and sparse searches vectors of term weights. This page explains how each works and when it
declines. It is a detail page of [Indexes](./indexes.md).

| You want | Use |
|---|---|
| documents about some words, best first | full-text |
| every value that contains `->foo`, ends with `.rs`, or matches a pattern | trigram |
| documents ranked by a model that gives each term a weight | sparse |

None of them is written to disk. A start builds the declared ones again.

## Full-text indexes

```cypher
CREATE FULLTEXT INDEX article_text FOR (a:Article) ON EACH [a.title, a.body];
CREATE (:Article {title: 'Rivers of the north', body: 'A long river runs north.'});
CALL db.index.fulltext.queryNodes('article_text', 'river') YIELD node, score RETURN node.title;
```

**Words.** Text is split at every character that is not a letter or a digit, and then lowercased. There is no
stemming, so `running` does not match `run`. There is no list of ignored words, no synonyms and no choice of
analyzer. `_` and `-` separate words.

**Score.** A new index scores with Okapi BM25, with `k1` = 1.2 and `b` = 0.75, and there is no setting for
these.

**The scoring is fixed when the index is created** and stored with its definition. Two servers with different
flags, or a rolling upgrade, therefore never rank one index in two ways. An index whose definition names no
scoring uses plain term frequency. One that names a scoring this build does not know is skipped.
`SHOW INDEXES` says `FULLTEXT` for both. Which one an index uses is `engram.scoring` under `options.indexConfig`,
`BM25` or `TF`.

| Flag | Effect |
|---|---|
| `--no-bm25-by-default` | new indexes use term frequency. Existing ones do not change |
| `--no-bm25` | BM25 indexes are answered by a scan, with the same scores. It exists to measure what the index is worth |

**Keeping it current.** The logs of its properties and labels name the documents that changed. Each is read
again and indexed as a build would. The result equals a rebuild, scores included. More than 4,096 changed
documents at once, or a log that no longer reaches back, causes a rebuild. A write to a property the index
does not cover is not a change.

**How many are held.** Every one the graph declares. `--term-cache-max` sets a number instead, for each graph. At
that number the index asked for longest ago is let go of, and its next query builds it again.
`engram_term_index_builds_by_readers_total` counts builds made by queries: if it keeps climbing past the number of
declared indexes, the setting is too low.

**What they cost.** Nothing bounds full-text indexes across graphs, and the memory reclaim does not let go of them.
`engram_memory_text_index_bytes` says what they hold.

**After a restart.** The server builds full-text indexes once it accepts connections, one at a time, the one with the
fewest members first. A query of an index that is not ready waits for the build in flight, within its own time limit,
or builds the index itself. No query is answered from part of an index. The log says when they are done, on a line
that begins `fulltext indexes after listening:`. If memory is at 80% of the ceiling, the rest are left to their first
queries.

An index is identified by its whole definition, so one that is dropped and created again under the same name never
answers from the old one.

A query with a limit finds the best `k` without ranking every match.

## Trigram indexes

```cypher
CREATE TRIGRAM INDEX file_content FOR (f:File) ON (f.content);
MATCH (f:File) WHERE f.content CONTAINS 'parse_' RETURN f.path;
```

A trigram index stores every three-character piece of each value. A predicate becomes a condition on those
pieces, which gives a set of candidates. The real predicate then runs on each candidate, so the set may be too
large but must never be too small.

How it differs from the other indexes:

- **One label and one property.** Nodes only.
- **A search text given as a parameter** does not use it.
- **One value that is not a string turns the index off.** The set of candidates would lack that row, so the
  engine scans instead.
- **At most 16 are held** (`TRIGRAM_CACHE_MAX`), because each is much larger than a range index over the same
  property.
- **Queries fold it.** Past 4,096 overlay entries the next query that finds it behind rebuilds the base. One
  changed value adds an entry for each of its pieces, so that can come after a few dozen writes.
- A change in the label's members causes a rebuild, and so does every new node of the label. A change in a value does not.

When it cannot help, the query scans the label. `--no-trigram-indexes` makes it always scan, for comparison.
[Trigram index](../reference/trigram-index.md) has the thresholds, and every case in which it declines.

## Sparse indexes

```cypher
CREATE SPARSE INDEX passage_lex FOR (p:Passage) ON (p.weights) WITH [p.year];
```

It is searched with [`engram.sparse.search`](../reference/procedures-search.md#engramsparsesearch).

A document's score is the sum, over the terms it shares with the query, of the two weights multiplied. The
index keeps a list of documents for each term, in blocks of 64, and the largest and smallest weight in each
block. While it searches, it skips a block when even its best weights could not lift a document into the
results. The limits are cautious, so **the answer is exactly the one a full scan would give**.

- `{idf: true}` multiplies each query weight by how rare the term is among the current documents.
- `sparse.quantization.enabled` stores one byte for each weight. Results are then found by the approximate
  weights, twice as many as asked for (`sparse.default_search_expansion_factor`), and scored again from the
  stored values. Scores stay exact, and which documents are found may differ.
- `WITH [...]` names properties to filter on. The passing documents are worked out exactly before the search.
- It stays current like a [vector index](./indexes-vector.md#how-it-stays-current): a base, documents that no
  longer count, and new ones, folded past 4,096 changes or a quarter of the base.
- It is not written to disk, because reading a file back would take about as long as building it.

## Searching both ways

`engram.search.hybrid` is not an index. It runs a vector search and a full-text search for one query and joins
the two rankings. A result's place in each list counts, and not its score (reciprocal rank fusion, with a
constant of 60 by default). Several vector indexes over the same embedding space can be searched together. See
[the procedure](../reference/procedures-search.md).

## In the source

| What | Where |
|---|---|
| Splitting text | [`crates/engram-store/src/text.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/text.rs) (`analyse`) |
| Full-text scoring and structure | [`crates/engram-store/src/term.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/term.rs) (`TermIndex`, `K1`, `B`) |
| Trigrams | [`crates/engram-store/src/trigram.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/trigram.rs) (`TrigramIndex`, `trigrams_of_value`) |
| Sparse | [`crates/engram-graph/src/sparse_index.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/sparse_index.rs) (`SPARSE_FOLD_MIN`, `BLOCK`) |
| Hybrid search | [`crates/engram-graph/src/hybrid.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/hybrid.rs) |
| Tests | [`crates/engram-store/tests/a_caught_up_term_index_equals_a_fresh_build.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/a_caught_up_term_index_equals_a_fresh_build.rs), [`crates/engram-graph/tests/a_trigram_seeded_regex_returns_the_same_rows_as_a_scan.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_trigram_seeded_regex_returns_the_same_rows_as_a_scan.rs), [`crates/engram-graph/tests/a_sparse_index_prunes_filters_and_codes_without_changing_the_answer.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_sparse_index_prunes_filters_and_codes_without_changing_the_answer.rs), [`crates/engram-graph/tests/a_fulltext_index_is_caught_up_not_rebuilt.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_fulltext_index_is_caught_up_not_rebuilt.rs) |
