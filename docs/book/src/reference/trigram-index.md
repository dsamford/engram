# Trigram index

A trigram index speeds up text searches inside a string: `CONTAINS`, `ENDS WITH`, `STARTS WITH` and `=~`.
Create one on a string property that you search this way on a large label.

```cypher
CREATE TRIGRAM INDEX file_content FOR (f:File) ON (f.content);
CREATE (:File {name: 'parser.rs', content: 'pub fn parse_line(text: &str) {}'}),
       (:File {name: 'lexer.rs', content: 'fn next_token() {}'});
MATCH (f:File) WHERE f.content CONTAINS 'parse_line' RETURN f.name;
```

The search text must stand in the statement, as here.

> **Before you declare one:**
>
> - **A parameter does not use the index**, with any of the four searches, such as `f.content CONTAINS $q`. Pass text that users type as a parameter all the same, or use a
>   full-text index: never write it into the statement.
> - **Each new node of the label costs a build.** The next search that uses the index builds it again from the whole label. On 200,000 nodes that took 3 s, and the
>   same search without the index 0.1 s. So declare one only on labels that rarely gain nodes.

| predicate | without the index | with it |
|---|---|---|
| `f.content CONTAINS 'parse_line'` | scan of the label | seek |
| `f.content ENDS WITH '.rs'` | scan | seek |
| `f.content =~ '.*fn parse_.*'` | scan | seek |
| `f.content STARTS WITH 'pub '` | a range index, if there is one | seek, if there is no range index |

For whole words ranked by relevance, use a [full-text index](./procedures-search.md#full-text-search).

## How it answers

```mermaid
flowchart LR
    Q["CONTAINS 'parse'"] --> T["trigrams: par, ars, rse"]
    T --> I[nodes holding all three]
    I --> V[run the real predicate on each]
    V --> R[rows]
```

The index stores, for each value, every run of three characters in it. A search becomes a condition over those
trigrams: `foo.*bar` needs those of `foo` and those of `bar`. The nodes that satisfy it are **candidates**, and
the real predicate then checks each one. The diagram shows this for one search.

The condition may let extra candidates through, which costs time. It never leaves a match out: whenever the
analysis is unsure, it scans instead.

**What is stored.** Every character, punctuation and spaces included, lowercased. There is no splitting into
words. This makes `->foo`, `foo(bar` and `::baz` searchable. Each value is also marked at its start and end, so
`ENDS WITH 'y'` can use the index with a single character.

## When it scans instead

- The condition requires no trigram: `=~ '.*'`, a `CONTAINS` of fewer than three characters, or an alternation
  with an open branch such as `(foo|.*)`.
- Scanning the label would be cheaper than reading the candidates.
- The search text is a parameter, `f.content CONTAINS $q`, or a value from an earlier clause, `f.content CONTAINS other.name`.
- The property stands inside a function: `toLower(f.content) CONTAINS 'parse'`.
- The property has no trigram index, or is encrypted.
- **Any indexed node holds a value that is not a string.** One such value turns the index off for the property,
  because it could not account for that node.

`--no-trigram-indexes` turns every trigram index off, to compare the two paths.

## Cost

- **Size.** One entry for each distinct trigram of each value. This is much larger than a range index on the
  same property. A graph keeps at most 16 trigram indexes in memory.
- **Writes.** A write to the property needs no extra read to maintain the index.
- **Reads after writes.** Changes collect beside the index. Once they pass 4,096 entries, the next read that
  uses the index merges them, and is slower for it. An entry is one trigram, so a few dozen rewrites of
  ordinary text are enough to cause a merge.
- **Labels.** When a node gains or loses the label, and so with every new node, the next read builds the index again.
- **Restarts.** The index is not saved. A declared one is built at the server's start, before it accepts
  connections, unless warming is off. Otherwise the first query that needs it builds it. Either way it reads
  the whole label.

The merge threshold is a constant. A larger one would make every read after a write copy more, and make each
merge larger when it came.

## Limits

- Nodes only, one label and one property.
- No case-sensitive mode. The index lowercases, and the predicate then checks the exact case.

## In the source

| What | Where |
|---|---|
| the index, its merge and its answers | [`crates/engram-store/src/trigram.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/trigram.rs): `TrigramIndex`, `trigrams_of_value`, `FOLD_AT` |
| turning a predicate into trigrams | [`crates/engram-cypher/src/regex/prefilter.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/regex/prefilter.rs): `TrigramQuery`, `query_for_regex` |
| when a query uses it | [`crates/engram-graph/src/interp.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp.rs): `text_seek_candidate`, `text_query_for` |
| building and keeping it | [`crates/engram-graph/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/lib.rs): `ensure_trigram_index_scoped`, `TRIGRAM_CACHE_MAX` |
| tests | [`a_trigram_query_is_never_narrower_than_the_regex.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/tests/a_trigram_query_is_never_narrower_than_the_regex.rs), [`a_trigram_seeded_regex_returns_the_same_rows_as_a_scan.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_trigram_seeded_regex_returns_the_same_rows_as_a_scan.rs), [`the_trigram_index_and_the_query_fold_every_character_alike.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/the_trigram_index_and_the_query_fold_every_character_alike.rs) |
