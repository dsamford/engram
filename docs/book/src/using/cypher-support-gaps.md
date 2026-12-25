# Gaps and differences

What openCypher or Neo4j has and Engram does not, and statements that both accept
and answer differently. Read this before you port an application.

[Known limits](../known-limits.md) covers the rest of the system, and what a
session that sees only part of a graph is refused.

## What is missing

Each of these is refused. Nothing here is accepted and ignored.

| not supported | use instead |
|---|---|
| label expressions: `(n:A\|B)`, `(n:A&B)`, `(n:!A)`, `(n:%)` | `(n:A:B)` for both labels, `WHERE n:A OR n:B` for either |
| `WHERE` inside a pattern: `(n WHERE n.x = 1)` | `WHERE` after the pattern |
| quantified path patterns: `((a)-[:R]->(b)){1,3}`, `-[:R]->+` | `-[:R*1..3]->` |
| `SHORTEST k` and other path selectors | `shortestPath`, `allShortestPaths`, or the k-shortest-paths procedure |
| `shortestPath(…)` as an expression | bind it in `MATCH p = shortestPath(…)` |
| `COLLECT { }` | a pattern comprehension, or `CALL { }` with `collect()` |
| `UNION` inside `EXISTS { }` or `COUNT { }` | two expressions joined by `OR` or `+` |
| `CALL (x) { } IN TRANSACTIONS` | `CALL { WITH x … } IN TRANSACTIONS` |
| `ON ERROR`, `REPORT STATUS`, `CONCURRENT TRANSACTIONS` | handle errors in the client |
| `CALL proc` without parentheses, `YIELD *`, `OPTIONAL CALL` | `CALL proc() YIELD a, b` |
| dynamic labels, types and keys on write: `SET n[$k] = 1`, `SET n:$(x)` | `SET n += $map` |
| `OFFSET` in place of `SKIP` | `SKIP` |
| `LOAD CSV` | send rows as a parameter, or [import a file](./datasets.md) |
| `FINISH`, `INSERT`, `LET`, `FILTER` | `RETURN`, `CREATE`, `WITH` |
| `CASE x WHEN > 3 THEN …` | `CASE WHEN x > 3 THEN …` |
| `\|\|` | `+`, which also turns numbers into text |
| points: `point()`, `point.distance()`, point indexes | store the coordinates as numbers |
| `USE database`, `CREATE DATABASE`, `SHOW DATABASES` | [namespaces](./shared-namespaces.md) |
| `SHOW FUNCTIONS`, `SHOW PROCEDURES`, `SHOW TRANSACTIONS` | [Functions](./cypher-support-functions.md), [Procedures](../reference/procedures.md) |
| property type constraints: `REQUIRE n.x IS :: STRING` | check in the application. The test itself, `n.x IS :: STRING`, works in any expression |
| `IS TYPED` in place of `IS ::` | `IS ::` |
| full-text indexes on relationships | full-text on a node |
| APOC, other than five functions | see [the functions list](./cypher-support-functions.md) |

The five APOC functions are `apoc.convert.toJson`, `apoc.convert.fromJsonMap`,
`apoc.convert.fromJsonList`, `apoc.coll.toSet` and `apoc.coll.min`. There are no
APOC procedures.

Functions that Neo4j has, in Cypher 5 or Cypher 25, and Engram lacks include `upper`, `lower`,
`isNaN`, `char_length`, `normalize`, `btrim`, `toStringList`, `toBooleanList`,
the hyperbolic functions, `trim(BOTH …)`, `round` with a precision, and `sum` or
`avg` over durations.

## Neo4j accepts it, and the answer differs

| statement | Neo4j | Engram |
|---|---|---|
| `datetime({timezone: 'Europe/Paris'})` | now, in that zone | midnight on 1 January 1970 |
| `date('2026-02-30')` | refused | rolls forward to 2 March |
| `datetime({epochSeconds: 1767258000, year: 2000})` | the year replaces part of the instant | refused |
| `CREATE (n:P) SET n.a = 1`, where `P.a` is required | accepted | refused. [Constraints](./schema-constraints.md#set-required-properties-in-the-clause-that-creates) are checked at each clause |
| `ORDER BY` over values of several types | its own order of types | [another order](./cypher-support-types.md#order) |
| `-0.0 >= 0` | false | true |
| `round(-1.5)`, and any other negative number exactly half way | `-1.0`: a tie goes up | `-2.0`: a tie goes away from zero |
| `MATCH ()-[r:T\|T]->() RETURN count(r)` | twice the count of `T`, on one plan | the count of `T` |
| `9007199254740993 = 9007199254740992.0` | false in 5.26.33, true in some earlier 5.26 releases | false |
| a datetime from an epoch past year 999999999 | a wrong date | refused |
| `datetime('2026-01-01T10:30:00+01:00:30')` | refused | read |
| time-zone ids `EST`, `MST`, `HST`, `ROC`, `Factory`, `GMT+0`, `GMT-0` | refused | read |
| ids such as `UTC+01:00`, and the `SystemV/` family | read | refused |
| `true AND x`, where `x` is not a boolean | gives `x` | a type error |
| `false AND toInteger('1')` | refused before it runs | false |

`CREATE` and `MERGE` refuse a pattern that names a relationship type twice, as
they refuse one that names two.

## Full-text search has one analyzer

A full-text index splits text at anything that is not a letter or digit, and
lowercases it. There is no stemming, no stop-word list, no synonyms, and no
setting to change that. Scoring is BM25 with Lucene's `k1 = 1.2` and `b = 0.75`,
which cannot be changed either. See
[Search indexes](./schema-search-indexes.md#full-text-indexes).

## Vector indexes are not quantized by default

Neo4j 2026 stores quantized vectors unless told otherwise. Here an index stores
32-bit floats unless you ask for smaller codes. See
[Search indexes](./schema-search-indexes.md#settings).

## Type checks happen when a statement runs

Neo4j checks types before it runs anything, and refuses a statement whose types
cannot fit with `Neo.ClientError.Statement.SyntaxError`. Engram answers such a
statement when it runs, and only on the rows that reach the mismatch. So Engram
can answer a statement that Neo4j refuses:

```cypher
WITH 1.7 AS x RETURN [1, 2][x ..]
```

The missing check does not change the answer of a statement that Neo4j accepts.

### Finding statements Neo4j would refuse

Engram carries the same check as a report. Set `type_check = "report"` under
[`[diagnostics]`](../reference/configuration.md). Each statement the check would
refuse is counted in `engram_bolt_type_check_would_refuse_total` and named in the
log:

```text
[bolt] type check (report): statement <digest> would be refused before it runs, as Neo4j's compiler refuses it: at <site>, <kinds>
```

- `<site>` says where the value stands, such as `a slice bound`. `<kinds>` says
  what it may be, such as `FLOAT`.
- The statement still runs and answers as usual.
- The line holds no statement text and no parameter value.
- One statement is logged at most once a minute. Every run is counted.
- The check reports only a definite mismatch, of a kind measured on Neo4j
  5.26.27. It lets through anything it cannot settle: a property's value, an
  Engram extension, and a parameter bound to a Float, null or bytes. A value being
  stored in a property is never reported.
- Each connection remembers up to 256 verdicts, keyed by the statement's text and
  its parameters' names and types. It forgets them when it logs on as another
  identity. None is kept for a namespace whose keys are destroyed.
- If the check itself fails, `engram_bolt_type_check_failed_total` counts it and
  the statement runs.

The default is `"off"`.

## In the source

| what | where |
|---|---|
| Documented gaps, asserted as a program | [`crates/engram-graph/examples/documented_gaps.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/examples/documented_gaps.rs) |
| The type check | [`crates/engram-cypher/src/typecheck/mod.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/typecheck/mod.rs), [`crates/engram-bolt/src/type_check.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/type_check.rs) |
| Tests | [`crates/engram-bolt/tests/the_type_check_reports_and_refuses_nothing.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/tests/the_type_check_reports_and_refuses_nothing.rs), [`crates/engram-cypher/tests/corpus_gaps.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/tests/corpus_gaps.rs) |
