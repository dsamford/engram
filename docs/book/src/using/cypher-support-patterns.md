# Patterns and subquery expressions

How a pattern matches, and the expressions that hold a pattern of their own. The
examples use the three people from [Cypher clauses](./cypher-support-clauses.md).

## The pieces

| pattern | matches |
|---|---|
| `()` | any node |
| `(p:Person)` | a node with the label |
| `(p:Person:Writer)`, `(p:Person&Writer)` | a node with both labels |
| `(p:Person\|City)` | a node with either label |
| `(p:Person WHERE p.born > 1800)` | a node that also passes the condition |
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

### Label expressions

| expression | matches |
|---|---|
| `A&B` | both labels. `:A:B` says the same |
| `A\|B` | either label |
| `!A` | nodes without the label |
| `%` | nodes with any label at all |
| `A&(B\|C)` | brackets group. Without them `!` binds first, then `&`, then `\|` |

```cypher
MATCH (n:Person|City)
RETURN count(n) AS n
```

They work for relationship types too, `-[r:!KNOWS]->`, and as a condition,
`WHERE n:Person|City`. An either-or is found from the labels it names, without
reading every node.

- `:A:B` does not mix with the other operators.
- `CREATE` and `MERGE` take names and `&` only.
- Inside a list comprehension, `|` ends the filter. Put brackets around the
  test: `[x IN xs WHERE (x:A|B) | x.name]`.

### A condition inside a pattern

```cypher
MATCH (p:Person WHERE p.born < 1800)-[k:KNOWS WHERE k.since < 1830]->(q)
RETURN p.name AS name, q.name AS knows
```

```text
name   knows
Mary   Ada
```

It means the same as the condition in the clause's `WHERE`, and is found through
the same indexes.

**With a length inside the brackets, and in `shortestPath`**, relationship types
may only be joined by `|`, and a relationship takes no `WHERE`. Write the length
[after the relationship](#a-length-after-the-relationship) instead. For a shortest path
under a condition, use [`SHORTEST 1`](./cypher-support-paths.md#ask-for-the-shortest-paths).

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

### A length after the relationship

You may also write the length after the arrow. This is the quantified relationship
of GQL and Neo4j 5:

| pattern | length | same as |
|---|---|---|
| `-[:KNOWS]->{2}` | exactly two | `*2` |
| `-[:KNOWS]->{1,3}` | one to three | `*1..3` |
| `-[:KNOWS]->{,3}` | none to three | `*0..3` |
| `-[:KNOWS]->{2,}` | two or more | `*2..` |
| `-[:KNOWS]->+` | one or more | `*1..` |
| `-[:KNOWS]->*` | none or more | `*0..` |

The shortest differs: `{,3}` and `*` after the arrow take in a path of no
relationships, `*..3` and `*` inside the brackets start at one.

In this form each relationship may have a `WHERE`, and its type may use `!` and `&`:

```cypher
MATCH (:Person {name: 'Mary'})-[k:KNOWS WHERE k.since < 1830]->{1,2}(q)
RETURN q.name AS name, size(k) AS hops
```

```text
name   hops
Ada    1
```

Inside the brackets `k` is one relationship. Everywhere else it is the list of them.

- The bounds are whole numbers written out, not parameters.
- `CREATE`, `MERGE` and `shortestPath` do not take this form.
- In an expression, `(a)--+(b)` is arithmetic on `a` and `b`. Write `(a)--{1,}(b)`
  for the pattern.

To repeat more than one relationship, see
[Repeat a part of a pattern](./cypher-support-paths.md#repeat-a-part-of-a-pattern).

### How many paths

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

**As a value.** Between two nodes the row already has, both can stand in any expression:

```cypher
MATCH (mary:Person {name: 'Mary'}), (b:Person) WHERE b <> mary
RETURN b.name AS name, length(shortestPath((mary)-[:KNOWS*]->(b))) AS hops ORDER BY hops
```

```text
name      hops
Ada       1
Charles   2
```

- `shortestPath` gives null where there is no path, and `allShortestPaths` an empty list. A null end gives null.
- Both ends must be bound. To look for an end, use `MATCH p = shortestPath(…)`.
- A row whose two ends are the same node is refused. Leave it out, as `b <> mary` does, or write `*0..`.
- A session that may see only part of the graph is refused both forms.

For the two or three shortest paths, or a condition on each step, use
[`SHORTEST`](./cypher-support-paths.md#ask-for-the-shortest-paths). For routes by weight, use the
[graph algorithms](../reference/procedures-algorithms.md).

> **A `WHERE` on the path is tested after the search.** `shortestPath()` and `allShortestPaths()` find the shortest path first. If it
> fails the condition you get no row and no error, though a longer path would pass. Put a condition on the relationships into the
> pattern, `[:R*..16 {open: true}]`. `SHORTEST 1` with the `WHERE` inside the pattern also works. Find both
> ends first, or it [can be very slow](./cypher-support-paths.md#what-makes-a-search-slow).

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
| `COLLECT { MATCH … RETURN q.name ORDER BY … LIMIT 3 }` | a list with the one column of each row, nulls included |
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

- The body of `EXISTS { }`, `COUNT { }` and `COLLECT { }` may read outer variables. It may not
  update or use `USE NAMESPACE`.
- **A name the body makes must be new.** `COLLECT { MATCH (p)--(q) RETURN q.name AS p }` is refused where `p` is in use
  outside: rename the inner one. This holds for `AS`, `YIELD`, a path's name and the variable of a comprehension.
- All three take a `UNION` or `UNION ALL` of whole queries, each with a `RETURN` of the same
  columns.
- A pattern comprehension needs a relationship in its pattern, and may bind the
  path: `[q = (p)-->() | length(q)]`.
- `COLLECT { }` returns exactly one column. Unlike a pattern comprehension, it can sort, limit and use several clauses.

## In the source

| what | where |
|---|---|
| Pattern grammar | [`crates/engram-cypher/src/clause.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/clause.rs): `path_pattern`, `subquery_body` |
| Matching | [`crates/engram-graph/src/interp.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp.rs), [`crates/engram-graph/src/pipeline.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/pipeline.rs) |
| Tests | [`crates/engram-graph/tests/a_match_keeps_its_relationships_distinct_across_its_paths.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_match_keeps_its_relationships_distinct_across_its_paths.rs), [`crates/engram-graph/tests/shortestpath_bfs.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/shortestpath_bfs.rs), [`crates/engram-graph/tests/all_shortest_paths_returns_every_tied_route.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/all_shortest_paths_returns_every_tied_route.rs) |
