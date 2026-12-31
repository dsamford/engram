# Gaps and differences

What openCypher or Neo4j has and Engram does not, and statements that both accept
and answer differently. Read this before you port an application.

[Known limits](../known-limits.md) covers the rest of the system, and what a
session that sees only part of a graph is refused.

## What is missing

Each of these is refused. Nothing here is accepted and ignored.

| not supported | use instead |
|---|---|
| `!`, `&` or a `WHERE` with a length inside the brackets: `-[:!R*1..3]->`. Neo4j refuses these too | the length after the arrow: `-[:!R]->{1,3}` |
| a repeated part inside a repeated part. Neo4j refuses it too | one repeated part |
| `CALL { } IN TRANSACTIONS … DISJOINT BY` | leave it out: the batches run one after another |
| `REPEATABLE ELEMENTS` without an upper bound, or with `TRAIL` or `ACYCLIC`. The path mode `SIMPLE` | an [upper bound](./cypher-support-paths.md#let-a-path-repeat-itself-or-forbid-it) |
| `YIELD *`, or a call without parentheses, in a longer statement. Neo4j refuses both too | `CALL proc() YIELD a, b` |
| `CREATE POINT INDEX` over relationships | a [point index](./schema-indexes.md#point-indexes) over nodes |
| `USE` of another database inside a subquery or a part of a `UNION`, `graph.byName()`, `graph.byElementId()` | one query for each [database](./databases.md) |
| database aliases and composite databases | a database's own name |
| APOC, other than 45 functions and five procedures | see [the list](./cypher-support-functions.md#apoc) |
| a keyword that begins a clause, such as `match` or `with`, as a variable | [backticks](./cypher-support-clauses.md#words-that-need-backticks) |

## Neo4j accepts it, and the answer differs

| statement | Neo4j | Engram |
|---|---|---|
| `date({year: 2026, day: 5})`, a date whose month is left out | refused | 5 January |
| `date({year: 2026, month: 3, week: 2})`, fields of two kinds | refused | one kind decides |
| `date({Year: 2026})` | read | refused: field names are case-sensitive |
| `datetime({epochSeconds: 1767258000, year: 2000})` | the year replaces part of the instant | refused |
| `ORDER BY` over values of several types | its own order of types | [another order](./cypher-support-types.md#order) |
| `-0.0 >= 0` | false | true |
| `MATCH ()-[r:T\|T]->() RETURN count(r)` | twice the count of `T`, on one plan | the count of `T` |
| `9007199254740993 = 9007199254740992.0` | false in 5.26.33, true in some earlier 5.26 releases | false |
| a datetime from an epoch past year 999999999 | a wrong date | refused |
| `datetime('2026-01-01T10:30:00+01:00:30')` | refused | read |
| time-zone ids `EST`, `MST`, `HST`, `ROC`, `Factory`, `GMT+0`, `GMT-0` | refused | read |
| ids such as `UTC+01:00`, and the `SystemV/` family | read | refused |
| `point({x: -0.0, y: 0}) = point({x: 0, y: 0})` | false | true, as `-0.0 = 0.0` is for numbers |
| `point.withinBBox` for a WGS-84 point on the 180th meridian, written as 180 or -180 | the two numbers are two places | one place, so a box that ends there holds it either way. For `=` they are two points |
| `point({longitude: 1, latitude: 2, z: 3, height: 4})` | takes `z` and drops `height` | refused: they are two names for one coordinate |
| `point({x: 1, y: 2, crs: 'cartesian', srid: 7203})` | refused | read, where the two agree |
| `true AND x`, where `x` is not a boolean | gives `x` | a type error |
| `CREATE (a)-[:R]->(b) DELETE a` | refused at the commit, so a later clause may still delete the relationship | refused by the `DELETE`. Use `DETACH DELETE` |
| `shortestPath` with a lower bound above 1, or a map on the relationship | refused | searched path by path. Give an upper bound |
| `split('a😀', '')` | splits the emoji into two halves | keeps it whole |

The rows on points come from reading Neo4j 5.26's source, not from running it.

`CREATE` and `MERGE` refuse a pattern that names a relationship type twice, as
they refuse one that names two.

## Full-text search

- The default analyzer splits `don't` and `a_b` into two words each. Neo4j's of the same name keeps them whole, and so does
  `standard` here. [Analyzers](./schema-search-indexes.md#analyzers) lists the seven there are. Neo4j's others, such as
  `french`, `url` and `email`, are refused by name.
- Fuzzy words, `?`, ranges and regular expressions are refused in a
  [query](./cypher-support-search.md#full-text-queries).
- Scoring is BM25 with `k1 = 1.2` and `b = 0.75`, which cannot be changed.

## Vector indexes are not quantized by default

Neo4j 2026 stores quantized vectors unless told otherwise. Here an index stores
32-bit floats unless you ask for smaller codes. See
[Search indexes](./schema-search-indexes.md#settings).

## The type check before a statement runs

A server refuses a statement whose types cannot fit before anything of it runs, as Neo4j does, with
`Neo.ClientError.Statement.SyntaxError`:

```cypher
WITH 1.7 AS x RETURN [1, 2][x ..]
```

It looks at the statement and at the types of its parameters. `x IN $ids` is refused when `$ids` is one value: send a list.

`type_check` under [`[diagnostics]`](../reference/configuration-limits.md#diagnostics) sets it:

| value | effect |
|---|---|
| `"refuse"` | the default |
| `"report"` | the statement runs. It is counted and named in the log. Use this to find such statements before you switch the check on |
| `"off"` | nothing is checked |

With `"report"` the log says:

```text
[bolt] type check (report): statement <digest> would be refused before it runs, as Neo4j's compiler refuses it: at <site>, <kinds>
```

- `<site>` says where the value stands, such as `a slice bound`. `<kinds>` says
  what it may be, such as `FLOAT`.
- The line holds no statement text and no parameter value.
- One statement is logged at most once a minute. Every run is counted, in
  `engram_bolt_type_check_would_refuse_total`.

What the check cannot settle runs: a property's value, an Engram extension, and a parameter bound to a Float, null or
bytes. If the types then do not fit, the statement fails on the row that meets the mismatch.

- Each connection remembers up to 256 verdicts, keyed by the statement's text and
  its parameters' names and types. It forgets them when it logs on as another
  identity. None is kept for a namespace whose keys are destroyed.
- If the check itself fails, `engram_bolt_type_check_failed_total` counts it and
  the statement runs.

## In the source

| what | where |
|---|---|
| Documented gaps, asserted as a program | [`crates/engram-graph/examples/documented_gaps.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/examples/documented_gaps.rs) |
| The type check | [`crates/engram-cypher/src/typecheck/mod.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/typecheck/mod.rs), [`crates/engram-bolt/src/type_check.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/type_check.rs), [`refuse.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/type_check/refuse.rs) |
| Tests | [`crates/engram-server/tests/the_type_check_refuses_a_statement_before_it_runs.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/the_type_check_refuses_a_statement_before_it_runs.rs), [`crates/engram-bolt/tests/the_type_check_reports_and_refuses_nothing.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/tests/the_type_check_reports_and_refuses_nothing.rs), [`crates/engram-cypher/tests/corpus_gaps.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/tests/corpus_gaps.rs) |
