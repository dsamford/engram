# Patterns and subquery expressions

How a pattern matches, and the expressions that hold a pattern of their own. The
examples use the three people from [Cypher clauses](./cypher-support-clauses.md).

## The pieces

| pattern | matches |
|---|---|
| `()` | any node |
| `(p:Person)` | a node with the label |
| `(p:Person:Writer)` | a node with both labels |
| `(p:Person {name: 'Ada'})` | a node with the label and the property value |
| `-[r:KNOWS]->` | a relationship of the type, in that direction |
| `-[r:KNOWS\|LIKES]->` | either type |
| `-[r]-`, `--`, `<-->` | a relationship either way round |
| `-[:KNOWS {since: 1833}]->` | a relationship with the property value |
| `p = (a)-->(b)` | binds the whole path |

Several paths in one `MATCH` are separated by commas.

A map with a null in it, such as `(p {name: null})`, matches nothing, because no
value equals null. To look for a missing property, write `WHERE p.name IS NULL`.

A relationship type that is named twice counts once: `[:T|T]` matches what
`[:T]` matches.

Label expressions (`A|B`, `A&B`, `!A`, `%`) are not supported. Join alternatives
in `WHERE`:

```cypher
MATCH (n) WHERE n:Person OR n:City
RETURN count(n) AS n
```

## Variable-length paths

| pattern | length |
|---|---|
| `-[:KNOWS*]->` | one or more |
| `-[:KNOWS*2]->` | exactly two |
| `-[:KNOWS*1..3]->` | one to three |
| `-[:KNOWS*..5]->` | one to five |
| `-[:KNOWS*2..]->` | two or more |

```cypher
MATCH p = (:Person {name: 'Mary'})-[:KNOWS*1..2]->(q)
RETURN [x IN nodes(p) | x.name] AS names, length(p) AS hops
ORDER BY hops
```

```text
names                        hops
["Mary", "Ada"]              1
["Mary", "Ada", "Charles"]   2
```

Give a maximum on a dense graph. The number of paths can grow with every hop, and
a statement that builds too many rows is refused by the
[row budget](./result-paging-limits.md#the-row-budget).

## Shortest paths

```cypher
MATCH p = shortestPath((a:Person {name: 'Mary'})-[:KNOWS*]->(b:Person {name: 'Charles'}))
RETURN length(p) AS hops
```

```text
hops
2
```

`shortestPath` gives one shortest path for each pair of ends. `allShortestPaths`
gives every path that ties for shortest. Both are forms of a `MATCH` pattern.
They are not functions, so `RETURN length(shortestPath(…))` is a syntax error:
bind the path in `MATCH` first.

For routes by weight, or the k best routes, use the
[graph algorithms](../reference/procedures-algorithms.md).

## No relationship matches twice in one MATCH

Within one `MATCH` clause, each relationship is used at most once, across all of
its comma-separated paths. So this finds pairs of different members:

```cypher
MATCH (f:Forum)-[:HAS_MEMBER]->(a:Person), (f)-[:HAS_MEMBER]->(b:Person)
RETURN a.name, b.name
```

Two separate `MATCH` clauses may use the same relationship. This also returns the
rows where `a` and `b` are the same person:

```cypher
MATCH (f:Forum)-[:HAS_MEMBER]->(a:Person)
MATCH (f)-[:HAS_MEMBER]->(b:Person)
RETURN a.name, b.name
```

Naming one relationship variable in two paths joins the paths on that one
relationship.

**An exception with `*`.** If the statement returns `*` (`RETURN *`, `WITH *`),
and an earlier clause leaves the variables in scope unknown to the parser, the
rule is applied within each path only. Two paths may then bind the same
relationship. The earlier clauses that do this are a `CALL { }` that is a
`UNION` or returns `*`, a procedure `CALL` without `YIELD`, and a search. Name
your columns instead of `*`, or name the relationships, and the full rule
applies.

## Subquery expressions

| expression | gives |
|---|---|
| `(p)-[:KNOWS]->()` as a condition | true if the pattern matches |
| `exists((p)-[:KNOWS]->())` | the same |
| `EXISTS { (p)-[:KNOWS]->(q) WHERE q.born < 1800 }` | true if a match exists |
| `EXISTS { MATCH … WHERE … }` | the same, with whole clauses inside |
| `COUNT { (p)-[:KNOWS]-() }` | the number of matches |
| `[(p)-[:KNOWS]->(q) WHERE q.born < 1800 \| q.name]` | a list with one element for each match |

```cypher
MATCH (p:Person)
RETURN p.name AS name, COUNT { (p)-[:KNOWS]-() } AS degree,
       [(p)-[:KNOWS]->(q) | q.name] AS knows
ORDER BY name
```

```text
name      degree   knows
Ada       2        ["Charles"]
Charles   1        []
Mary      1        ["Ada"]
```

- The body of `EXISTS { }` and `COUNT { }` may read outer variables. It may not
  update, hold a `UNION`, or use `USE NAMESPACE`.
- A pattern comprehension needs a relationship in its pattern, and may bind the
  path: `[q = (p)-->() | length(q)]`.
- `COLLECT { }` is not supported. Use a pattern comprehension, or `CALL { }`
  with `collect()`.

## In the source

| what | where |
|---|---|
| Pattern grammar | [`crates/engram-cypher/src/clause.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/clause.rs): `path_pattern`, `subquery_body` |
| Matching | [`crates/engram-graph/src/interp.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp.rs), [`crates/engram-graph/src/pipeline.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/pipeline.rs) |
| Tests | [`crates/engram-graph/tests/a_match_keeps_its_relationships_distinct_across_its_paths.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_match_keeps_its_relationships_distinct_across_its_paths.rs), [`crates/engram-graph/tests/shortestpath_bfs.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/shortestpath_bfs.rs), [`crates/engram-graph/tests/all_shortest_paths_returns_every_tied_route.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/all_shortest_paths_returns_every_tied_route.rs) |
