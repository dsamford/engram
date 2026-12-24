# Range and trigram indexes

The two indexes that `MATCH` uses by itself. Declare one when a query looks nodes
up by a property and the label is large.

## Range indexes

```cypher
CREATE INDEX person_name IF NOT EXISTS FOR (p:Person) ON (p.name)
```

```cypher
CREATE RANGE INDEX person_born IF NOT EXISTS FOR (p:Person) ON (p.born)
```

`CREATE INDEX` and `CREATE RANGE INDEX` are the same statement. These can use the
index:

```cypher
MATCH (p:Person {name: 'Ada'}) RETURN p.born AS born
```

```cypher
MATCH (p:Person) WHERE p.name STARTS WITH 'A' RETURN p.name AS name
```

```cypher
MATCH (p:Person) WHERE p.born >= 1800 AND p.born < 1900 RETURN p.name AS name
```

```cypher
MATCH (p:Person) WHERE p.name IN ['Ada', 'Mary'] RETURN p.born AS born
```

An index belongs to one label. `Person.id` and `Company.id` are separate indexes.
So name the label in the pattern, or the declared index does not apply.
`--no-label-scoped-indexes` makes labels share one index for each property name,
for comparison.

### More than one property

```cypher
CREATE INDEX person_name_city IF NOT EXISTS FOR (p:Person) ON (p.name, p.city)
```

The combined index answers a query that gives an exact value for **every** one of
its properties:

```cypher
MATCH (p:Person {name: 'Ada', city: 'London'}) RETURN p.born AS born
```

**It holds strings only.** A node where one of the properties is missing, or is
not a string, is left out, and a lookup with a value that is not a string does not
use it. Declaring it over a number is accepted.

Each of its properties also counts as indexed on its own. So with
`ON (p.name, p.born)`, a query on `p.born` alone, or a range over it, can use an
index.

### On relationships

```cypher
CREATE INDEX knows_since IF NOT EXISTS FOR ()-[r:KNOWS]-() ON (r.since)
```

**This is accepted, listed and checked by hints, but no query is answered from
it.** A query on `r.since` reads the relationships of the type. Start from an
indexed node where you can.

### Names

You may leave the name out. The default names are `range_Person_name`,
`rel_range_KNOWS`, and `text_Doc_body` for `CREATE TEXT INDEX`. The relationship name
leaves out the property, so a second unnamed index on the same type is refused as a
name already taken. `CREATE VECTOR`, `FULLTEXT`, `TRIGRAM` and `SPARSE INDEX` need a
name.

### Without a declared index

For an exact lookup on a label with at least 512 nodes, Engram may build an index
for a property you did not declare, on the first query that needs it. A plan shows
it as `the index engram keeps for …, its key undeclared`. Do not rely on it. It is
not built at a server start, so the first query after each restart pays for it, and
it can be dropped from memory when others need the room. If that query is stopped, the
work is lost. A declared index is always preferred.
[Properties you did not declare](../architecture/indexes-seeks.md#properties-you-did-not-declare)
has the details, and a flag that changes this.

## Trigram (text) indexes

```cypher
CREATE TRIGRAM INDEX doc_body IF NOT EXISTS FOR (d:Doc) ON (d.body)
```

`CREATE TEXT INDEX`, Neo4j's statement, makes the same index. Its `OPTIONS` are
read and ignored. It makes these fast:

```cypher
MATCH (d:Doc) WHERE d.body CONTAINS 'loom' RETURN d.title AS title
```

```cypher
MATCH (d:Doc) WHERE d.body =~ '.*tabul.*' RETURN d.title AS title
```

It also serves `ENDS WITH`, and `STARTS WITH` where no range index is declared. A
range index can never serve `CONTAINS`, `ENDS WITH` or `=~`.

- It covers nodes, one label and one property.
- **One value that is not a string turns it off.** Queries then scan the label,
  and still answer correctly.
- It is not saved to disk. It is rebuilt after a restart, before the server takes
  connections or by the first query that needs it.
- Its candidates are always checked against the real condition, so it never
  changes an answer.
- `SHOW INDEXES` lists it as `TRIGRAM`. `SHOW TEXT INDEXES` lists nothing.

[Trigram index](../reference/trigram-index.md) says which patterns it can use.
`--no-trigram-indexes` turns the kind off, for comparison.

## Is my index used?

Ask for the plan:

```text
EXPLAIN MATCH (p:Person {name: 'Ada'}) RETURN p
```

The operator at the bottom says how the nodes are found:

```text
NodeIndexSeek(RANGE INDEX person_name FOR p:Person(name), built on its first probe) else NodeByLabelScan(p:Person), the first that answers
```

| operator | meaning |
|---|---|
| `NodeUniqueIndexSeek` | a uniqueness or key constraint answers |
| `NodeIndexSeek` | an index answers. The text names it |
| `NodeByLabelScan` | every node of the label is read |
| `RelationshipTypeScan` | every relationship of the type is read |
| `AllNodesScan` | the pattern names no label. Add one |

`else` lists the fallbacks in order. `PROFILE` runs the statement and says which
one answered.

A plan that names an index may still scan, because Engram checks sizes as it
runs. It uses the index only when all three hold:

| check | value |
|---|---|
| the label has at least | 512 nodes |
| the matches are fewer than the label's nodes divided by | 16 |
| the matches number at most | 2,048 |

People most often meet the third. Reading a whole node costs much more than
reading one index entry. So on a label of 600,000 nodes, a condition that keeps 5%
passes the first two checks and is still answered by a scan. Some queries read
only properties and never whole nodes, and those accept larger matches.
`--no-property-seek` turns index lookups off, for comparison.

## When an index is built

`CREATE INDEX` records the definition and returns at once. It builds nothing and
does not hold up writes.

- **The first query that needs the index builds it**, on that query's thread. On
  a large label that query is slow.
- **By default, a server start builds every declared index** before it accepts
  connections. Full-text indexes are built just after, and a query that needs one
  sooner waits for it. A vector index that declares no dimension and has no vector
  in a sample of its label is not built.
- After that, each index catches up from the changes since it was last read. No
  statement rebuilds it.

So after you declare an index on a large, busy label, run one query that uses it
before your users do. `db.awaitIndexes` returns at once, because a declared index
always reports `ONLINE`.

## In the source

| what | where |
|---|---|
| Which declared index serves a lookup, and the size checks | [`crates/engram-graph/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/lib.rs): `declared_scope_for`, `property_seek_wins`, `PROPERTY_SEEK_MIN_LABEL`, `PROPERTY_SEEK_SELECTIVITY`, `PROPERTY_SEEK_MAX_PROBE` |
| Relationship range indexes are skipped | [`crates/engram-graph/src/schema.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/schema.rs): `scan_range_indexes` |
| The range and trigram structures | [`crates/engram-store/src/index.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/index.rs), [`crates/engram-store/src/trigram.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/trigram.rs) |
| Plans | [`crates/engram-graph/src/explain.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/explain.rs): `describe` |
| Tests | [`crates/engram-graph/tests/index_agrees_with_scan.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/index_agrees_with_scan.rs), [`crates/engram-graph/tests/a_declared_composite_index_answers_a_multi_key_seek.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_declared_composite_index_answers_a_multi_key_seek.rs), [`crates/engram-graph/tests/boot_warming_builds_declared_indexes.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/boot_warming_builds_declared_indexes.rs) |
