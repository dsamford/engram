# Queries over encrypted columns

This page says which queries over an [encrypted property](./encryption-columns.md) are
answered and which are refused. Read it when you write queries against an encrypted
column, or when one is refused and you want to know why.

The examples use a `Person` whose `salary` is `RANDOMIZED`, whose `email` is
`SEARCHABLE`, whose `score` is `SEARCHABLE`, and whose `name` is not encrypted. The
session holds `DECRYPT` on all three.

## The short version

| the query | `RANDOMIZED` | `SEARCHABLE` |
|---|---|---|
| return it, compute with it: `RETURN p.salary * 2` | yes | yes |
| `IS NULL`, `exists()`, `count()` of the property itself | yes | yes |
| write it back into the same property: `SET p.salary = p.salary + 1` | yes | yes |
| `=`, `<>`, `IN`, `DISTINCT`, grouping, `UNION` without `ALL`, a pattern's map, `MERGE`, `apoc.coll.toSet` | **no** | yes |
| `<`, `<=`, `>`, `>=`, `ORDER BY`, `STARTS WITH`, `ENDS WITH`, `CONTAINS`, `=~`, `min`, `max`, percentiles | **no** | **no** |
| copy it into another property | **no** | **no** |

- A refusal by mode is `Neo.ClientError.Statement.SemanticError`. **It applies to every
  session, `DECRYPT` included**, and no grant, hint or option changes it.
- A session without `DECRYPT` is refused any use of the value with
  `Neo.ClientError.Security.Forbidden`. A `SEARCH` grant allows
  [equality lookups only](./encryption-columns.md#who-reads-it).
- The check runs before the statement does. It costs nothing per row.

**Why ordering is refused.** Answering a range over ciphertext needs order-revealing
encryption, which leaks the sort order of every value in the column. Published attacks
recover most plaintexts from that order alone. Engram does not implement it. Nor does it
answer such a query by decrypting every row and filtering.

To sort by salary, return the values to a session that holds `DECRYPT` and sort in the
application.

## The rule follows the value

A value *computed from* an encrypted property is treated as the property, wherever the
query takes it. All of these are refused, as `ORDER BY p.email` is:

```cypher
MATCH (p:Person) RETURN p.name ORDER BY toLower(p.email)
MATCH (p:Person) WITH p.salary AS s WHERE s > 100 RETURN s
MATCH (p:Person) WITH collect(p.salary) AS ss UNWIND ss AS s RETURN s ORDER BY s
```

The value is followed through a function, an operator or a `CASE`; an alias in `WITH` or
`RETURN`; an element that `collect`, `UNWIND`, a comprehension or `FOREACH` goes through;
a column a `CALL` subquery returns; and what a procedure yields. That covers the rows of a
statement `engram.snapshot.run` runs, and the property maps of `engram.export.nodes` and
`db.cdc.query`.

### What the value decides

An answer that depends on the value counts as computed from it:

- the result of a comparison;
- which elements a comprehension's filter keeps, and which `THEN` a `CASE` picks;
- whether an `EXISTS` subquery finds a row, or how many a `COUNT` finds;
- an aggregate, `count(*)` included, over rows that the value made or filtered.

So this is refused, as an order over `score`:

```cypher
MATCH (p:Person) UNWIND range(1, p.score) AS i WITH p.name AS name, count(*) AS c RETURN name ORDER BY c
```

For the same reason, `IS NULL` of a *computed* value is not a presence test:
`range(0, p.salary)[200] IS NULL` asks whether the salary is below 200, so a `RANDOMIZED`
column refuses it.

One exception helps in practice. An equality on the property itself against values the
statement names, such as `WHERE p.email IN $list`, keeps the rows a `SEARCH` would find
and decides nothing more. The rows it keeps may be counted, and the count ordered.

### What the value is compared with

After a **filter that keeps rows** compares another property with an encrypted value,
that other property holds the same value, and is held to the same rules:

```cypher
MATCH (p:Person), (b:Badge) WHERE b.level = p.score RETURN b.name ORDER BY b.level
```

This is refused: `b.level` *is* the score here. Returning `b.level`, or ordering by
`b.name`, is answered.

- **Which filters count**: a `WHERE` and everything inside it (a comprehension, a
  `CASE`'s `WHEN`, an `EXISTS` or `COUNT` subquery, a pattern predicate), and the
  property map of any pattern element, a `MERGE`'s included.
- **Which comparisons count**: `=`, `<>` and `IN`, with the value on either side, under
  `NOT`, `OR` or a `CASE`, or inside a computed operand such as `b.level - p.score = 0`.
  It does not matter whether the comparison comes before or after the use.
- **How far it goes**: through an alias, a list, a map, another `MATCH` of the variable, a
  subquery that imports it, another property held equal to the first, and another node
  joined to it by a comparison.

A comparison that keeps no rows, such as `RETURN b.level = p.score AS same`, holds nothing
equal.

## Writing a computed value

**A value computed from an encrypted property is written only back into that property.**
Anywhere else it would be stored in the clear, or under another column's grants and mode.
The write is refused to every session, `DECRYPT` included, with
`Neo.ClientError.Security.Forbidden`, naming both properties.

| refused | answered |
|---|---|
| `SET p.copy = p.salary` | `SET p.salary = p.salary + 1` |
| `SET p.domain = split(p.email, '@')[1]` | `CREATE (:Payslip {salary: p.salary})`, since it is the same property |
| `SET p.email = toString(p.salary)` | `SET q = properties(p)`, since each entry goes into the property of its own name |
| `CREATE (:Audit {seen: p.salary})` | `MATCH (p:Person) WHERE p.email = $e SET p.seen = true` |
| `CALL db.create.setNodeVectorProperty(p, 'v', [toFloat(p.score)])` | |

A `RANDOMIZED` value in a `MERGE` map is refused first as a comparison, with
`SemanticError`.

> **The rule follows the value a write stores, not the rows it writes to.** A session
> holding `DECRYPT` can still record which rows a filter kept: after
> `WHERE p.score % 2 = 1`, `SET p.odd = true` is answered, while
> `SET p.odd = p.score % 2 = 1` is refused. And whoever holds `DECRYPT` has the
> cleartext: a query or an export returns it.

**Whole maps.** `SET q = …` and `SET q += …` write each entry into the property of its own
name. Where the check cannot tell what a map holds, or what each entry came from, the
whole map is refused. That happens when a value may be a map or a node, such as
`coalesce({copy: p.salary}, p)`, or when an encrypted value chose the node, such as
`properties(CASE WHEN p.score = 9 THEN p ELSE q END)`. Set each property by name instead.

## Procedures

| the call | |
|---|---|
| a graph algorithm whose weight property is encrypted | refused. A shortest path sorts sums of its weights, so its answer is an order over them |
| an `engram.algo.project` projection built from encrypted values, or an algorithm handed any such value | refused |
| a vector, full-text, sparse or hybrid search, or a `SEARCH` clause, whose **query** is computed from an encrypted property | refused. A search ranks what it returns |
| `engram.rerank.maxsim` whose `property` is encrypted | refused |
| an in-index filter (`filter` or `anyOf` of `engram.vector.search` and `engram.sparse.search`, or a `SEARCH` clause's `WHERE`) comparing with an encrypted value | held to the mode, as the same comparison in a `WHERE` is |
| `engram.snapshot.run` whose text or parameters are computed from an encrypted property | refused where the statement itself is computed, since what it would do cannot be seen |

These hold whether the setting names the property as a literal, a parameter or a computed
name.

## Reading other namespaces

A node or relationship that [another namespace](./shared-namespaces.md) returns keeps that
namespace's encrypted columns. A property read off it needs `DECRYPT` there, and is refused
by name without it, never read as missing. A value this statement decrypted and hands into
the other read is held to this graph's columns there.

## Harmless queries that are refused anyway

The check fails closed. It refuses some queries that would reveal nothing, because it cannot
tell them from ones that would. None is answered wrongly.

| what is refused | example or reason |
|---|---|
| a presence test of a list's element, for a `RANDOMIZED` column | `[s IN collect(p.salary) WHERE s IS NOT NULL]` |
| filtering on a list predicate over encrypted values, for a `RANDOMIZED` column, whatever the predicate asks | `WITH collect(p.salary) AS ss WHERE any(s IN ss WHERE true)`. Returning that predicate is answered |
| an order over the answer of an equality | `RETURN p.email = $e AS m ORDER BY m` |
| an algorithm handed any value computed from an encrypted property, even one that only chooses where it starts | a `sourceNode` taken from rows that a filter on `score` kept |
| `engram.search.hybrid` when any part of its specification is computed from one | not only its query |
| a map whose entries the check cannot follow, written whole | an element `UNWIND` takes from a list of maps |
| an algorithm or a rerank with a *computed* configuration, once the statement writes an encrypted value back | which property it reads cannot be checked |
| `db.create.setNodeVectorProperty` writing an encrypted value into a *computed* property name | which property it writes cannot be checked |

The check also treats more things as possibly encrypted than strictly are:

- With `USE NAMESPACE`, a property read off a value of unknown type is checked against the
  encrypted columns of that name in **every** namespace the statement reads. A property of a
  node another namespace returned is checked against this graph's columns too.
- An entry of a value that may be a map or a node may itself be a node, so
  `coalesce({email: p}, p).email.salary` is checked as a read of `salary`.
- A filter's comparison holds equal everything it names: `<>` as `=` does, each side of an
  `OR` as if it alone held, and every property inside a computed operand. After
  `WHERE size(b.tags) = p.score`, an order over `b.tags` is refused. So is any other property
  a filter names in a part computed from an encrypted one, such as `b.flag` in
  `WHERE CASE WHEN p.score = 9 THEN b.flag ELSE true END`.
- A comparison between two nodes' properties, such as `k.name = b.name`, treats each node as
  possibly the other from then on.
- A value read under an alias and compared with an encrypted one holds the property of that
  name on every node and relationship in scope.
- A pattern that starts from a node an encrypted value chose, such as `COUNT { (x)--() }`, is
  computed from that value.
- After a `CALL` subquery, a variable it imports is held to whatever any variable *of the same
  name* was compared with in a filter, even one the subquery declared afresh. After an `EXISTS`
  or `COUNT` subquery or a pattern predicate that filters, so is a variable around it. Use
  distinct names in subqueries to avoid this.

## In the source

| what | where |
|---|---|
| The table of what each mode permits, and the refusal text | `permits`, `ShapeRefused` in [`crates/engram-crypto/src/column.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-crypto/src/column.rs) |
| The check that follows a value through a statement | `Flow`, `Holds`, `SEARCH_VALUES_PER_STATEMENT` in [`crates/engram-graph/src/columns.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/columns.rs) |
| Tests: every refused and answered shape on this page | [`crates/engram-graph/tests/column_encryption.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/column_encryption.rs) |
| Test: the same through the library | [`a_value_computed_from_an_encrypted_column_is_checked_in_process.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/tests/a_value_computed_from_an_encrypted_column_is_checked_in_process.rs) |
