# Cypher clauses

What each clause accepts, with an example of each. For the shapes you can put
inside `MATCH`, `CREATE` and `MERGE`, see
[Patterns](./cypher-support-patterns.md).

The examples build on this data:

```cypher
CREATE (ada:Person {name: 'Ada', born: 1815}),
       (charles:Person {name: 'Charles', born: 1791}),
       (mary:Person {name: 'Mary', born: 1780}),
       (ada)-[:KNOWS {since: 1833}]->(charles),
       (mary)-[:KNOWS {since: 1828}]->(ada)
```

## Reading

### MATCH and OPTIONAL MATCH

`MATCH` finds every way its pattern fits the graph, one row for each.
`OPTIONAL MATCH` gives one row of nulls when nothing fits.

```cypher
MATCH (p:Person)
OPTIONAL MATCH (p)-[:KNOWS]->(q)
RETURN p.name AS name, q.name AS knows
ORDER BY name
```

```text
name      knows
Ada       Charles
Charles   null
Mary      Ada
```

**A null in a pattern joins nothing.** If `q` is null, `MATCH (p)-[r:KNOWS]->(q)` finds no rows, and a `SET` or `DELETE`
after it changes nothing. The same holds for a null relationship, and for a null end of `shortestPath`.

`WHERE` keeps the rows for which its condition is true. A condition that is null
is not true, so the row is dropped.

### WITH and RETURN

`RETURN` ends a query with its result. `WITH` passes values on to the next
clause, and only those values: anything you leave out is out of scope.

- `DISTINCT` removes repeated rows.
- `*` means every variable in scope. You can add more after it: `RETURN *, 1 AS x`.
- Items that are not aggregates are the grouping keys of those that are.
- In `WITH`, anything but a plain variable needs an alias.
- Two columns may not have the same name.
- A column without an alias is named by its text, without any comment after it.

`ORDER BY`, `SKIP` and `LIMIT` follow the items. In `WITH`, their place relative
to `WHERE` changes the meaning:

| you write | order of work |
|---|---|
| `WITH … ORDER BY … LIMIT 2 WHERE …` | limit first, then filter |
| `WITH … WHERE … ORDER BY … LIMIT 2` | filter first, then limit. `ORDER BY` sees only the projected names |

```cypher
MATCH (p:Person)
WITH p.name AS name, p.born AS born
WHERE born > 1785
ORDER BY born DESC
LIMIT 1
RETURN name
```

```text
name
Ada
```

`SKIP` and `LIMIT` take any expression that gives a non-negative integer. A
Float is refused, even `10.0`.

### Grouping

```cypher
MATCH (p:Person)
RETURN p.born / 100 AS century, count(*) AS people, collect(p.name) AS names
ORDER BY century
```

```text
century   people   names
17        2        ["Charles", "Mary"]
18        1        ["Ada"]
```

Grouping compares keys as `DISTINCT` compares rows. A node or relationship is
its identity, `1` and `1.0` are one key, a list is its elements in order, all
nulls are one key, and each NaN is a key of its own.

`count(x)` counts the rows where `x` is not null. That is why `OPTIONAL MATCH`
followed by `count(q)` gives 0 for a node with no match, where `count(*)` gives
1. The functions are listed under
[Aggregates](./cypher-support-functions.md#aggregates).

### UNWIND

Turns a list into rows. Null and the empty list give no rows. A value that is not
a list gives one row.

```cypher
UNWIND [1, 2, 3] AS x
RETURN x * 10 AS y
```

### UNION

Puts the rows of several queries together. `UNION` removes duplicates and
`UNION ALL` keeps them. One statement may not mix the two.

```cypher
RETURN 1 AS x UNION RETURN 2 AS x
```

Every arm must return the same column names:

<!-- quoted from the source -->
```text
UNION arms must project the same columns: ["x"] vs ["y"]
```

### SEARCH

Searches a vector or full-text index from inside a `MATCH`. See
[Search](./cypher-support-search.md#the-search-clause).

## Writing

### CREATE

```cypher
CREATE (b:Book {title: 'Notes', year: 1843})
```

A relationship needs a direction and exactly one type. A node's properties may
come from a parameter that holds a map: `CREATE (b:Book $props)`.

### MERGE

Matches the pattern if it exists, and creates it if not.

```cypher
MERGE (c:City {name: 'London'}) ON CREATE SET c.added = 2026 ON MATCH SET c.seen = true
RETURN c.name AS name
```

- `MERGE` takes one path. An undirected relationship matches either way, and is
  created if neither is there.
- The properties must be written as a map literal. A parameter in their place is
  refused before anything runs:

  ```text
  Neo.ClientError.Statement.SyntaxError
  Parameter maps cannot be used in `MERGE` patterns (use a literal map instead, e.g. `{id: $param.id}`) at byte 16
  ```

  Name the keys and take the values from the parameter:

  ```cypher
  MERGE (n:Person {name: $props.name})
  ```

- A null value in the map is refused, naming the key, with
  `Neo.ClientError.Statement.SemanticError`:
  `Cannot merge the following node because of null property value for 'name'`.

To be sure two sessions never create the same thing twice, add a
[uniqueness constraint](./schema-constraints.md). What `MERGE` guarantees without
one is under [Isolation](./transactions-isolation.md#merge).

### SET and REMOVE

| form | effect |
|---|---|
| `SET n.a = 1` | sets one property |
| `SET (n).a = 1` | the same, with the node given by an expression |
| `SET n = {a: 1}` | replaces every property |
| `SET n += {a: 1}` | adds or changes these, and keeps the rest |
| `SET n:Writer:Editor` | adds labels |
| `REMOVE n.a` | removes a property |
| `REMOVE n:Writer` | removes a label |

Setting a property to null removes it. So a query cannot tell a property that
was set to null from one that was never set. What a property can hold is under
[Types](./cypher-support-types.md#what-a-property-can-hold).

### DELETE and DETACH DELETE

`DELETE` removes nodes, relationships or whole paths. A node that still has
relationships is refused. `DETACH DELETE` removes them with it.

```cypher
MATCH (c:City {name: 'London'})
DETACH DELETE c
```

### FOREACH

Runs updating clauses for each element of a list.

```cypher
FOREACH (name IN ['Paris', 'Rome'] | MERGE (:City {name: name}))
```

### What a write sees of earlier writes

**Between clauses.** A clause reads everything the clauses before it wrote.

**Between rows of one clause.** In `SET`, `REMOVE` and `MERGE`, each row sees
what earlier rows wrote. So this counts every event, and every returned row
shows the final total:

```cypher
MATCH (n:Counter)-[:COUNTS]->(e:Event)
SET n.total = n.total + 1
RETURN n.total
```

**Within one row.** Consecutive property items on one variable are all computed
before any is written. `SET n.c = n.c + 1, n.d = n.c * 10` computes `d` from the
old `c`. Any other kind of item (another variable, a label, `+=`, `=`) takes
effect in order, and later items see it. `SET n.c = n.c + 1, n:Seen, n.d = n.c *
10` computes `d` from the new `c`.

A node held inside a list, a map or a path keeps the values it had when the list,
map or path was made.

## Subqueries

### CALL { }

Runs a query for each incoming row and joins its rows to that row.

```cypher
MATCH (p:Person {name: 'Ada'})
CALL (p) {
  MATCH (p)-[:KNOWS]->(q) RETURN q.name AS name
  UNION
  MATCH (p)<-[:KNOWS]-(q) RETURN q.name AS name
}
RETURN name ORDER BY name
```

```text
name
Charles
Mary
```

The body sees only what you import. There are three ways to import:

| form | imports |
|---|---|
| `CALL (a, b) { … }` | `a` and `b` |
| `CALL (*) { … }` | everything in scope |
| `CALL { WITH a … }` | `a`, by a `WITH` that comes first |

A name you did not import is not defined inside. A subquery that returns no rows
drops the outer row.

### CALL { } IN TRANSACTIONS

Splits a large write into batches. Each batch commits before the next begins, so
the server holds one batch's writes at a time.

```cypher
MATCH (e:Event)
CALL {
  WITH e
  DETACH DELETE e
} IN TRANSACTIONS OF 1000 ROWS
```

- Without `OF n ROWS`, a batch is 1,000 rows.
- Import with `WITH`. `CALL (e) { … } IN TRANSACTIONS` is a syntax error.
- It runs only outside an explicit transaction. Inside one it is refused.
- A statement that writes before it is refused.
- A batch that loses a race with another session is run again on its own.
- A batch that fails is undone and the statement stops. **Earlier batches stay
  committed.**
- Clauses after it see what every batch wrote. If the commit of what they write loses a
  race, the statement is not run again, because its batches would be written twice. It
  [fails as one that took effect](../reference/errors.md#did-my-write-commit).
- `ON ERROR` and `REPORT STATUS` are refused by name, and so is a batch size
  that is not a positive integer.

There is one exception to the rule about explicit transactions. In a
[follower replay](../reference/procedures-operations.md#follower-replays) the clause runs as
one plain `CALL { }`, and its batches commit together with the replay.

### EXISTS { }, COUNT { }

These are expressions. See
[Subquery expressions](./cypher-support-patterns.md#subquery-expressions).

## Procedures

A `CALL` that ends the query returns all of the procedure's columns:

```cypher
CALL dbms.components()
```

Anywhere else, `YIELD` is required and names the columns to keep. It can rename
and filter them:

```cypher
CALL db.labels() YIELD label AS name
WHERE name STARTS WITH 'P'
RETURN name
```

A procedure that returns nothing, such as `db.create.setNodeVectorProperty`,
needs no `YIELD`. The parentheses are always required, and `YIELD *` is not
supported. [Cypher procedures](../reference/procedures.md) lists them all.

## Another namespace

`USE NAMESPACE n`, as the first clause of a statement or of a `CALL { }` body,
reads another graph. See [Shared namespaces](./shared-namespaces.md).

## Parameters

Use a parameter for every value that comes from outside the statement. It
prevents injection, and lets the server reuse the parsed statement.

```cypher
MATCH (p:Person {name: $name}) RETURN p.born AS born
```

- A name is letters, digits and underscores: `$name`, `$0`.
- **You must send every parameter the statement names**, wherever it stands, even
  in a branch that never runs. Otherwise it is refused before it starts, with
  `Neo.ClientError.Statement.ParameterMissing` and the missing names.
- A parameter sent as null counts as sent. One the statement does not name is
  ignored.
- `$name` inside a string, a comment or backticks is plain text.
- `EXPLAIN` does not need the parameters. `PROFILE` does.
- A parameter cannot stand for a label, a relationship type or a property name in
  a pattern. For a property you can read `n[$key]`, but not write it. Use
  `SET n += $map`.

## EXPLAIN and PROFILE

Put either word first. `EXPLAIN` returns the plan and runs nothing. `PROFILE`
runs the statement and returns the plan with measurements.

```text
EXPLAIN MATCH (p:Person {name: 'Ada'}) RETURN p
```

The driver returns the plan in the result summary. Engram merges steps as it
runs, so `PROFILE` measures the whole statement at the root and shows zeros
elsewhere. An administrative statement has no plan. See
[the format](../reference/bolt-statements.md#explain-and-profile) and
[Is my index used?](./schema-indexes.md#is-my-index-used)

## Planner hints

Neo4j's hints are accepted after a `MATCH` pattern, before `WHERE`:

- `USING INDEX v:Label(p, …)`, and with `RANGE`, `TEXT`, `POINT` or `BTREE`
  before `INDEX`, or `SEEK` after it
- `USING SCAN v:Label`
- `USING JOIN ON v, …`

**A hint never changes the plan or the answer.** Engram chooses its own index.
An index hint is still checked, as Neo4j checks it. If the graph has no such
index, the statement is refused with
`Neo.ClientError.Schema.IndexNotFound` and nothing runs.

| hint | satisfied by |
|---|---|
| `USING INDEX` | a range index on exactly those properties in that order, a text (trigram) index on the one property, or a uniqueness or key constraint on those properties |
| `USING RANGE INDEX`, `USING BTREE INDEX` | the range index or the constraint |
| `USING TEXT INDEX` | the text index |
| `USING POINT INDEX` | nothing. Engram has no point index |

More rules:

- A node's hint needs a node index, and a relationship's a relationship index.
- The variable must carry the label in the pattern, or by a condition joined by
  `AND` at the top of `WHERE`, such as `WHERE n:Person AND …`. A label given only
  under `OR` or `NOT` does not count, and the hint is refused with
  `Neo.ClientError.Statement.SyntaxError`.
- An index on something the session may not see is answered as missing.
- The hint is looked up in the graph its `MATCH` reads: the other namespace under
  `USE NAMESPACE`, and the graph as it stood at that point in a transaction begun
  at a point in time, or in a statement run by `engram.snapshot.run`. In a
  `UNION`, each arm uses its own.
- If the keys needed to read the catalogue cannot be had, the statement is
  refused with `Neo.TransientError.General.DatabaseUnavailable`, which drivers
  retry.

## Names, literals and comments

- An unquoted name is ASCII letters, digits and underscores. Put any other name
  in backticks: `` `première` ``. Write a backtick inside one as two.
- Keywords ignore case. Labels, types, properties and variables do not.
- Strings take single or double quotes, with `\\`, `\'`, `\"`, `\n`, `\r`, `\t`,
  `\b`, `\f`, `\uXXXX` and `\UXXXXXXXX`. Any other backslash is kept as written.
- Integers may be decimal, `0x1F` or `0o17`. One that does not fit 64 bits is
  refused.
- Comments are `// to the end of the line` and `/* between marks */`.
- One trailing semicolon is accepted. A request holds one statement.

## In the source

| what | where |
|---|---|
| Clause grammar | [`crates/engram-cypher/src/clause.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/clause.rs): `parse_any`, `plan_prefix` |
| The parsed forms | [`crates/engram-cypher/src/stmt.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/stmt.rs): `Clause` |
| Names, strings, numbers, parameters | [`crates/engram-cypher/src/token.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/token.rs): `tokenize`, `parameter_names` |
| Running clauses | [`crates/engram-graph/src/interp.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp.rs) |
| Tests | [`crates/engram-cypher/tests/statements.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/tests/statements.rs), [`crates/engram-graph/tests/a_call_in_transactions_commits_each_batch_before_the_next.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_call_in_transactions_commits_each_batch_before_the_next.rs), [`crates/engram-server/tests/comments_index_forms_and_hints_are_answered_as_neo4j_answers_them.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/comments_index_forms_and_hints_are_answered_as_neo4j_answers_them.rs) |
