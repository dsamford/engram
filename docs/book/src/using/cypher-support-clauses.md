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
Float is refused, even `10.0`. `OFFSET` is another word for `SKIP`. Write one of
the two, before `LIMIT`.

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
nulls are one key. The NaN of two nodes are two keys. [One node's NaN in several rows](../known-limits.md#answers-that-can-surprise-you)
can be one key or several, so leave NaN out.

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

### LET and FILTER

GQL's words for adding a value and keeping rows:

```cypher
MATCH (p:Person)
LET age = 1852 - p.born, name = p.name
FILTER age > 40
RETURN name, age ORDER BY age
```

```text
name      age
Charles   61
Mary      72
```

- **`LET x = e, y = f`** adds variables and keeps the others, like `WITH *, e AS x, f AS y`. It cannot change a variable
  or read one made in the same `LET`. For an aggregate, use `WITH`.
- **`FILTER p`** keeps the rows for which `p` is true, like `WITH * WHERE p`. After an `OPTIONAL MATCH` it removes the row
  of nulls, which a `WHERE` there does not. An index serves it as it serves `WHERE`.
- Neither can end a query.
- In a `CALL { … }` that lists no imports, a `FILTER` may not come first, and a `LET` that does may read no variable. Write
  `CALL (x) { … }`.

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

`INSERT` is GQL's word for it, with a narrower pattern:

```cypher
INSERT (a:Person&Writer {name: 'Jane'})-[:WROTE {year: 1813}]->(:Book {title: 'Pride and Prejudice'})
```

Join labels with `&`. Put every relationship in brackets, with one type and a direction, and write properties as a map
literal.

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

### Names chosen at run time

Put a label, a relationship type or a property name that comes from data in `$( )`, or for a property in `[ ]`:

```cypher
UNWIND $rows AS row
MERGE (n:$(row.kind) {id: row.id})
SET n[row.key] = row.value, n:$(row.tags)
```

| form | where |
|---|---|
| `(n:$(expr))` | `MATCH`, `CREATE`, `MERGE`, `SET`, `REMOVE`. A list gives several labels |
| `-[r:$(expr)]->` | `MATCH`, `CREATE`, `MERGE`. Exactly one type when it writes |
| `$any(expr)` | `MATCH`: any one of the names in a list. `$all(expr)` is another way to write `$(expr)` |
| `n[expr]` | `SET`, `REMOVE` |

- Null, the empty string and a value that is not a string are refused.
- An index serves such a lookup as it serves a written label.
- In a `MATCH`, the name must be known before the clause. It cannot come from a node the same `MATCH` finds, or stand in a
  repeated part or inside `EXISTS { }`, `COUNT { }` or `COLLECT { }`.
- A session that may see only some labels or types is refused such a `MATCH`.
- A `MATCH` whose name comes from a row runs once for each row. If the rows bring few different names, sort them by name
  first. A name from a parameter costs nothing extra.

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

### FINISH

Ends a statement that returns nothing. Every clause before it runs.

```cypher
MATCH (p:Person) FINISH
```

This reads every person and answers no rows. After an update `FINISH` changes
nothing, because such a statement may end there anyway. It cannot stand alone,
follow `RETURN`, or come before another clause.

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

A name in the parentheses can be used anywhere in the body, also after a `WITH` that leaves it out. One imported by
`CALL { WITH a … }` is gone after the next such `WITH`. A name you did not import is not defined inside. A column the body returns must have a new name. A subquery that returns
no rows drops the outer row.

### OPTIONAL CALL

Keeps the outer row when the body or the procedure gives none, with nulls for its columns. An error in the body still ends the
statement:

```cypher
MATCH (p:Person) WHERE p.born < 1820
OPTIONAL CALL (p) { MATCH (p)-[:KNOWS]->(q) RETURN q.name AS knows }
RETURN p.name AS name, knows ORDER BY name
```

```text
name      knows
Ada       Charles
Charles   null
Mary      Ada
```

It also stands before a procedure: `OPTIONAL CALL proc() YIELD a`.

### CALL { } IN TRANSACTIONS

Splits a large write into batches. Each batch commits before the next begins, so
the server holds one batch's writes at a time.

```cypher
MATCH (e:Event)
CALL (e) {
  DETACH DELETE e
} IN TRANSACTIONS OF 1000 ROWS
```

- Without `OF n ROWS`, a batch is 1,000 rows.
- It runs only outside an explicit transaction. Inside one it is refused.
- It cannot stand inside another subquery or in an arm of a `UNION`.
- A statement that writes before it is refused.
- A batch that loses a race with another session is run again on its own.
- A batch that fails is undone and the statement stops, unless `ON ERROR` says otherwise. **Earlier batches stay
  committed.**
- `IN 4 CONCURRENT TRANSACTIONS` is accepted, and runs the batches one after another.
- Clauses after it see what every batch wrote. If the commit of what they write loses a
  race, the statement is not run again, because its batches would be written twice. It
  [fails as one that took effect](../reference/errors.md#did-my-write-commit).
- A batch size that is not a positive integer is refused.

**When a batch fails**, `ON ERROR` decides. The failed batch is undone in every case:

| `ON ERROR` | then |
|---|---|
| `FAIL` | the statement stops with the error. This is the default |
| `CONTINUE` | the next batch runs. The failed batch's rows go on, with null for what the body returns |
| `BREAK` | no further batch runs. The failed batch's rows and all later ones go on, with nulls |
| `RETRY 20 SECONDS THEN CONTINUE` | a batch that lost a race is tried again until the time is up, 0 to 300 seconds for the whole statement. Then `THEN` decides: `CONTINUE`, `BREAK` or, without it, `FAIL` |

`REPORT STATUS AS s`, with `CONTINUE` or `BREAK`, tells each row what became of its batch. `s` is a map with `started`,
`committed`, `transactionId` and `errorMessage`:

```cypher
UNWIND $rows AS row
CALL (row) {
  CREATE (:Event {at: datetime(row.at)})
} IN TRANSACTIONS OF 500 ROWS ON ERROR CONTINUE REPORT STATUS AS s
WITH row, s WHERE NOT s.committed
RETURN row, s.errorMessage AS why
```

There is one exception to the rule about explicit transactions. In a
[follower replay](../reference/procedures-operations.md#follower-replays) the clause runs as
one plain `CALL { }`, and its batches commit together with the replay.

### EXISTS { }, COUNT { }, COLLECT { }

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
needs no `YIELD`. [Cypher procedures](../reference/procedures.md) lists them all.

When the `CALL` is the whole statement, there are two shorter forms:

- A procedure that takes no arguments needs no parentheses: `CALL db.labels`.
- `YIELD *` keeps every column: `CALL db.labels() YIELD *`.

Both are syntax errors in a longer statement.

**A `CALL` or an `UNWIND` cannot reuse a name.** If the statement already has a `node`, write `YIELD node AS found`.
Otherwise it is refused: ``Variable `node` already declared``.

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
- A parameter for a label, a relationship type or a property name goes in
  [`$( )` or `[ ]`](#names-chosen-at-run-time): `(n:$($label))`, `n[$key]`.

## CYPHER and its options

```cypher
CYPHER 25 runtime=parallel MATCH (n:Person) RETURN count(n)
```

`CYPHER`, a version (`5` or `25`) and Neo4j 5's options are read and change nothing, so statements you bring along run as
they are. Engram has one Cypher and plans a statement its own way. A version, option or value that Neo4j 5 does not know is
refused with `Neo.ClientError.Statement.ArgumentError`.

## EXPLAIN and PROFILE

Put either word first. `EXPLAIN` returns the plan and runs nothing. `PROFILE`
runs the statement and returns the plan with measurements.

```text
EXPLAIN MATCH (p:Person {name: 'Ada'}) RETURN p
```

The driver returns the plan in the result summary. Engram merges steps as it
runs, so `PROFILE` measures the whole statement at the root and shows zeros
elsewhere. An administrative statement has no plan. A plan of more than 512 operators one over another is refused: each
clause, each item of a `SET` and each arm of a `UNION` is one. The statement itself still runs. See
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
| `USING POINT INDEX` | the [point index](./schema-indexes.md#point-indexes) on the one property |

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
- The characters U+0000 and U+0001 are refused in the name of a variable, an alias or
  a parameter. Labels, types and property names may hold them.
- Keywords ignore case. Labels, types, properties and variables do not.
- Strings take single or double quotes, with `\\`, `\'`, `\"`, `\n`, `\r`, `\t`,
  `\b`, `\f`, `\uXXXX` and `\UXXXXXXXX`. Any other backslash is kept as written.
- Integers may be decimal, `0x1F` or `0o17`. One that does not fit 64 bits is
  refused. One `_` may stand between two digits: `1_000_000`.
- Comments are `// to the end of the line` and `/* between marks */`.
- One trailing semicolon is accepted. A request holds one statement.

### Words that need backticks

Some keywords name a variable only in backticks:

```cypher
MATCH (`match`:Game) RETURN `match`.score AS score
```

- **Always:** `ALLSHORTESTPATHS`, `AND`, `AS`, `CALL`, `CASE`, `CREATE`, `DELETE`, `DETACH`, `DISTINCT`, `DROP`, `ELSE`,
  `FALSE`, `FOR`, `FOREACH`, `IF`, `IN`, `IS`, `LIMIT`, `MATCH`, `MERGE`, `NOT`, `NULL`, `OPTIONAL`, `OR`, `REMOVE`,
  `RETURN`, `SET`, `SHORTESTPATH`, `SKIP`, `THEN`, `TRUE`, `UNION`, `UNIQUE`, `UNWIND`, `USING`, `WHEN`, `WHERE`, `WITH`,
  `XOR`.
- **Only as the name in `(x)` or `[x]`:** `ALL`, `BY`, `CONSTRAINT`, `COUNT`, `EACH`, `EXISTS`,
  `FULLTEXT`, `INDEX`, `ON`, `OPTIONS`, `REQUIRE`, `SHOW`, `TRIGRAM`, `VECTOR`, `YIELD`. So
  `WITH count(*) AS count WHERE count > 1` works.

Labels, relationship types and property names need none, and neither do `order`, `asc`, `desc`, `end`, `starts`, `ends` and
`contains`: `MATCH (order:Order) RETURN order.total ORDER BY order.total DESC`. Use backticks for them in a test of
`CASE x WHEN`, and in `trim(… FROM …)`.

After `AS`, every one of these words is accepted. One from the first list needs backticks where you read it. The error names
the word and says what to write.

## In the source

| what | where |
|---|---|
| Clause grammar | [`crates/engram-cypher/src/clause.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/clause.rs): `parse_any`, `plan_prefix` |
| The parsed forms | [`crates/engram-cypher/src/stmt.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/stmt.rs): `Clause` |
| Names, strings, numbers, parameters | [`crates/engram-cypher/src/token.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/token.rs): `tokenize`, `parameter_names` |
| Running clauses | [`crates/engram-graph/src/interp.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp.rs) |
| Tests | [`crates/engram-cypher/tests/statements.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/tests/statements.rs), [`crates/engram-graph/tests/a_call_in_transactions_commits_each_batch_before_the_next.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_call_in_transactions_commits_each_batch_before_the_next.rs), [`crates/engram-server/tests/comments_index_forms_and_hints_are_answered_as_neo4j_answers_them.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/comments_index_forms_and_hints_are_answered_as_neo4j_answers_them.rs) |
