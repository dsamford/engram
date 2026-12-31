# Repeated parts and path selectors

How to repeat a longer piece of a pattern, and how to ask for the shortest paths.
This is a detail page of [Patterns](./cypher-support-patterns.md), and uses its three
people: Mary knows Ada, and Ada knows Charles. To repeat a single relationship, a
[length](./cypher-support-patterns.md#variable-length-paths) is enough.

## Repeat a part of a pattern

Put the part in brackets and say how often. This follows `KNOWS` as long as each
person is younger than the one before:

```cypher
MATCH (:Person {name: 'Mary'}) ((x)-[k:KNOWS]->(y) WHERE x.born < y.born){1,2} (b)
RETURN [n IN x | n.name] AS through, b.name AS name
```

```text
through    name
["Mary"]   Ada
```

- `{2}`, `{1,3}`, `{2,}`, `{,3}`, `+` and `*` mean what they do
  [after a relationship](./cypher-support-patterns.md#a-length-after-the-relationship).
- Inside the brackets, `x` is one node and `k` one relationship. Outside, each is a
  list with one entry for each repetition. It is empty where there was none.
- A part reads its own names and those bound before the `MATCH`. A name that the same
  `MATCH` binds elsewhere is refused.

Give an upper bound on a dense graph. The number of paths can grow with every
repetition.

## Ask for the shortest paths

A selector goes in front of the path. It chooses for each pair of ends:

| selector | gives |
|---|---|
| `SHORTEST 1` | one shortest path |
| `SHORTEST 3` | the three shortest |
| `ALL SHORTEST` | every path of the shortest length |
| `SHORTEST 2 GROUPS` | every path of the two shortest lengths |
| `ANY` | one path. Here it is a shortest one |

```cypher
MATCH (a:Person {name: 'Mary'})
MATCH (b:Person {name: 'Charles'})
MATCH p = SHORTEST 1 (a)-[:KNOWS]->+(b)
RETURN b.name AS name, length(p) AS hops
```

```text
name      hops
Charles   2
```

- **Find both ends first**, as here. With the last node described inside the path, the search is [much slower](#what-makes-a-search-slow).
- The number may be a parameter: `SHORTEST $k`. It must be above 0.
- Which of several paths of one length you get is not promised. The same statement
  over the same graph gives the same ones.
- A selector allows one path in its `MATCH`.
- A session that may not see everything gets the shortest path of what it sees.
  `shortestPath()` is refused to such a session.

## Where to put a condition

**A `WHERE` after the pattern is asked last.** The selector has chosen by then, and a
path that fails is not replaced. To choose only among paths that pass, put brackets
around the whole path and the condition inside:

| pattern | gives |
|---|---|
| `MATCH p = SHORTEST 1 (a)-->+(b) WHERE length(p) > 3` | the shortest path, if it is longer than 3. Otherwise nothing |
| `MATCH p = SHORTEST 1 ((a)-->+(b) WHERE length(p) > 3)` | the shortest of the paths longer than 3 |

These also decide before the selector chooses:

- labels, and a map such as `{name: 'Ada'}`
- a node's own `WHERE`, and a relationship's
- the condition of a repeated part, asked of each repetition as it is walked

Where a map can say it, prefer the map to a node's own `WHERE`, which makes the search
[slow](#what-makes-a-search-slow).

`shortestPath()` is no way round it: it finds the shortest path first and tests the `WHERE` afterwards. If that path fails, you get
[no row](./cypher-support-patterns.md#shortest-paths), though a longer one would pass.

## What makes a search slow

**Find the last node first, in a `MATCH` of its own.** The search ends early only when the last node was bound before it:

```cypher
MATCH (a:Person {name: 'Mary'})
MATCH (b:Person {name: 'Charles'})
MATCH p = SHORTEST 1 (a)-[:KNOWS]->+(b)
RETURN length(p) AS hops
```

With only a label or a value on the last node, `(b:Person {name: 'Charles'})` inside the path, the search goes on after it has found its
paths, because other nodes could fit too. `SHORTEST 1` then reads everything within reach, and `SHORTEST 3` tries every path within reach.
An upper bound does not help `SHORTEST 1` and `ALL SHORTEST` with that.

On a made-up graph of 6,000 nodes and 60,000 relationships, both ends found by a unique key:

| search | last node inside the path | last node found first |
|---|---:|---:|
| `SHORTEST 1` | 30 to 63 ms | 3.1 to 3.5 ms |
| `ALL SHORTEST` | 206 to 363 ms | 3.6 to 3.8 ms |
| `SHORTEST 5`, up to 6 steps | out of memory | 31 to 33 ms |

On a large graph `SHORTEST 5` can still be slow, and so can a pair with no path between them. See [Known limits](../known-limits.md). Where one shortest path
without a condition is enough, use [`shortestPath()`](./cypher-support-patterns.md#shortest-paths).

**The fast searches** are `SHORTEST 1`, `ANY`, `ALL SHORTEST` and `SHORTEST 1 GROUPS`, over a
path that is one repeated relationship and nothing else. They reach each node only by its
shortest ways. Every other search with a selector tries all paths, a length at a time:

- more than one path or length, such as `SHORTEST 2`
- any further step: `SHORTEST 1 (a)-[:R]->(m)-[:S]->+(b)`
- a repeated part with two or more relationships
- a lower bound of 2 or more
- a condition around the whole path
- a node's own `WHERE`, or a label with `!`, `|` or `%`
- a last node whose map reads a name

A map with plain values, a relationship's own `WHERE`, and the condition in a repeated part
of one relationship keep a search fast. Give the others an upper bound.

Without a selector, all paths are tried too, one after another.

**An open last node costs a search of its own.** `MATCH SHORTEST 1 (a)-[:R]-+(b)` also looks
for the shortest way from `a` back to `a`, once for each relationship of `a`. If there is
none, it reads everything `a` reaches. To avoid that, bind the last node, give it a label or
value that `a` lacks, or write a direction or an upper bound.

**A path is walked from the end that is known better:** bound, then looked up by a value,
then labelled. The first node wins a tie. It is always the first node where a map in the
path reads a name that is not bound before. `EXPLAIN` says which end was taken.

## Let a path repeat itself, or forbid it

As in any `MATCH`, a relationship is used once at most. A word before the pattern changes that:

| you write | in one path | among the paths of the `MATCH` |
|---|---|---|
| nothing, `DIFFERENT RELATIONSHIPS`, `WALK` or `TRAIL` | a relationship once | a relationship once |
| `ACYCLIC` | a node once | a relationship once |
| `REPEATABLE ELEMENTS`, alone or with `WALK` | no limit | no limit |

From Mary over two steps in any direction:

```cypher
MATCH REPEATABLE ELEMENTS (:Person {name: 'Mary'})-[:KNOWS]-{2}(b)
RETURN b.name AS name ORDER BY name
```

```text
name
Charles
Mary
```

Without `REPEATABLE ELEMENTS` only Charles is left, because the way back to Mary uses the same relationship. `ACYCLIC`
stands before its path, after a selector: `MATCH p = ALL SHORTEST ACYCLIC (a)-[:KNOWS]-+(b)`.

- **`REPEATABLE ELEMENTS` needs an upper bound for every repetition**: `{1,6}`, not `+`, `*` or `{2,}`. Keep it low. The
  number of walks can grow with every step.
- One `MATCH` takes one path mode, and `REPEATABLE ELEMENTS` does not go with `TRAIL` or `ACYCLIC`.
- An `ACYCLIC` path does not end where it began.
- Write lengths after the relationship, `-[:R]->{1,3}`, not `-[:R*1..3]->`.
- `EXPLAIN` names the mode: `Repeat(Trail)`, `Repeat(Acyclic)` or `Repeat(Walk)`.

## Where they work

Repeated parts and selectors work in `MATCH`, `OPTIONAL MATCH`, `CALL { }`, `EXISTS { }`,
`COUNT { }` and `COLLECT { }`. In an expression, write `EXISTS { (a) ((x)-->(y))+ (b) }`, not the bare
pattern.

These are refused:

- the path mode `SIMPLE`
- a repeated part, a `*` or a quantifier inside a repeated part
- a name for a path inside brackets
- a relationship directly beside a repeated part. Put a node between them
- `shortestPath()` in the same `MATCH`
- repeated parts in `CREATE` and `MERGE`
- a subquery in a repeated part whose names cannot all be told, such as one that ends in
  `RETURN *`. Name what it returns
