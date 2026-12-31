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

**It looks up every kind of value except vectors.** Numbers, strings, dates and times are found by `=`, by `IN` and by a
range. Booleans, durations, points and lists have no order, and are found by `=` and `IN` alone.

```cypher
CREATE INDEX event_at IF NOT EXISTS FOR (e:Event) ON (e.at)
```

```cypher
MATCH (e:Event)
WHERE e.at >= datetime('2026-03-01T00:00:00Z') AND e.at < datetime('2026-03-02T00:00:00Z')
RETURN e.title AS title
```

An index belongs to one label. `Person.id` and `Company.id` are separate indexes.
So name the label in the pattern, or the declared index does not apply.
`--no-label-scoped-indexes` makes labels share one index for each property name,
for comparison.

### More than one property

```cypher
CREATE INDEX person_name_city IF NOT EXISTS FOR (p:Person) ON (p.name, p.city)
```

The combined index answers a query that gives an exact value for **all** of its properties, or for the first two or more,
in the index's order:

```cypher
MATCH (p:Person {name: 'Ada', city: 'London'}) RETURN p.born AS born
```

The values may be of any kind an index holds. It holds every node that has the first property, also one that lacks the
others. `--composites-of-strings-alone` goes back to an index that holds only nodes whose values are all strings, and that
is used by all of its properties together. It takes less memory.

Each of its properties also counts as indexed on its own. So with
`ON (p.name, p.born)`, a query on `p.born` alone, or a range over it, can use an
index.

### Sorting

**The first page of a sort is read from an index.** This query reads ten people from the end of an index on `born`, or
from its beginning without `DESC`, instead of reading and sorting everyone:

```cypher
MATCH (p:Person) RETURN p.name AS name ORDER BY p.born DESC LIMIT 10
```

An index over several properties does the same for the nodes that an equality on its first properties names:

```cypher
CREATE INDEX item_owner_time IF NOT EXISTS FOR (i:Item) ON (i.owner, i.time)
```

```cypher
MATCH (i:Item {owner: 'ada'}) RETURN i.title AS title ORDER BY i.time DESC LIMIT 200
```

Every matching row is read and sorted instead:

- without a `LIMIT`, or where `SKIP` and `LIMIT` come to more than 4,096;
- where the sort keys go in different directions;
- where the page reaches booleans, durations, points, lists or vectors;
- where an index over one property holds whole numbers and fractions beside each other;
- where many nodes share one key;
- in a transaction that may write. Drivers open explicit transactions for writing unless told otherwise.

The rows are the same either way, with one exception: a condition that would fail on some node is asked only of the nodes
that are read. `WHERE 10 / o.parts > 1` is an error if any order has no parts, and may not be one if the page is full
before that order. `EXPLAIN` says `may be answered by`, followed by `a page in its index's order`. It still lists a `Top`.
`--no-index-order-page` turns this off.

**Times stored as text sort as text.** `'2026-12-01T09:00Z'` and
`'2026-12-01T09:00:00.000Z'` are the same time and different strings. Store them all in one
form.

### On relationships

```cypher
CREATE INDEX knows_since IF NOT EXISTS FOR ()-[r:KNOWS]-() ON (r.since)
```

The index finds relationships by value, by range and by prefix, in a pattern of one hop. Their two ends are read after:

```cypher
MATCH (a)-[r:KNOWS]->(b) WHERE r.since >= 2020 RETURN a.name AS a, b.name AS b
```

An index over several properties is used by its first. An index is not used for:

- a pattern of two hops or more, a hop of variable length, or a pattern with a path name;
- a type with fewer than 512 relationships;
- a condition that would name more than an eighth of the type's relationships.

It is held in memory, and made by the first query that uses it after a start. `--no-relationship-indexes` makes none.

### Names

You may leave the name out. The default names are `range_Person_name`,
`rel_range_KNOWS_since`, and `text_Doc_body` for `CREATE TEXT INDEX`. For a relationship index whose type or property holds
a `_`, the length of each part follows. `CREATE VECTOR`, `FULLTEXT`, `TRIGRAM` and `SPARSE INDEX` need a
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
- **It serves text written in the statement, not a parameter.** `d.body CONTAINS $q` does not use it, nor do
  `STARTS WITH`, `ENDS WITH` and `=~` with a parameter.
- **It is built again after each new node of its label**, by the next search that uses it. Declare it only where nodes are rarely added.
- **One value that is not a string turns it off.** Queries then scan the label,
  and still answer correctly.
- It is not saved to disk. It is rebuilt after a restart, before the server takes
  connections or by the first query that needs it.
- Its candidates are always checked against the real condition, so it never
  changes an answer.
- `SHOW INDEXES` lists it as `TEXT`, with the provider `engram-trigram-1.0`.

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

## Point indexes

```cypher
CREATE POINT INDEX shop_at FOR (s:Shop) ON (s.at)
```

A point index finds nodes within a distance, in a box, or at one point:

```cypher
MATCH (s:Shop) WHERE point.distance(s.at, $here) < 500
RETURN s.name ORDER BY point.distance(s.at, $here) LIMIT 10
```

```cypher
MATCH (s:Shop) WHERE point.withinBBox(s.at, $southWest, $northEast) RETURN count(s)
```

Both work across the 180th meridian. The rows are the same with and without the index.

The place and the distance are parameters or constants, or come from an earlier clause:

```cypher
MATCH (h:Hotel {id: $id})
MATCH (s:Shop) WHERE point.distance(s.at, h.at) < 500
RETURN s.name
```

**The index is not used**, and the label is read instead:

- in a statement that writes, or in a transaction that may write;
- when the earlier clauses give more than 64 places. A `WITH` that sorts or groups needs a `LIMIT` of 64 or less;
- when the condition stands under `OR`, `NOT` or `IS NULL`, or inside another function such as `coalesce`;
- on a label of fewer than 512 nodes, or where the search would name more than an eighth of the label (256 nodes are always
  few enough) or more than 65,536 nodes;
- for a distance between WGS-84 points with heights, or a radius of about a quarter of the Earth or more.

It is held in memory only. The first search that uses it after a start builds it, so that search is slower. The
`spatial.*` settings of Neo4j are checked and have no effect. `SHOW POINT INDEXES` lists the indexes.

## When an index is built

`CREATE INDEX` records the definition and returns at once. It builds nothing and
does not hold up writes.

- **The first query that needs the index builds it**, on that query's thread. On
  a large label that query is slow.
- **By default, a server start builds every declared index** before it accepts
  connections. Full-text indexes are built just after, and a query that needs one
  sooner waits for it. A vector index that declares no dimension and has no vector
  in a sample of its label is not built.
- After that, each index catches up from the changes since it was last read. If very
  many came since, the statement that needs it builds it again first.

So after you declare an index on a large, busy label, run one query that uses it
before your users do. `db.awaitIndexes` returns at once, because a declared index
always reports `ONLINE`. After a start,
[`db.awaitIndex`](../reference/procedures-operations.md#dbawaitindex) waits for one full-text index.

## In the source

| what | where |
|---|---|
| Which declared index serves a lookup, and the size checks | [`crates/engram-graph/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/lib.rs): `declared_scope_for`, `property_seek_wins`, `PROPERTY_SEEK_MIN_LABEL`, `PROPERTY_SEEK_SELECTIVITY`, `PROPERTY_SEEK_MAX_PROBE` |
| The range and trigram structures | [`crates/engram-store/src/index.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/index.rs), [`crates/engram-store/src/trigram.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/trigram.rs) |
| Point indexes | [`crates/engram-graph/src/point_index.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/point_index.rs), and when one is used: [`crates/engram-graph/src/interp/point_seek.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp/point_seek.rs) |
| Plans | [`crates/engram-graph/src/explain.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/explain.rs): `describe` |
| Tests | [`crates/engram-graph/tests/index_agrees_with_scan.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/index_agrees_with_scan.rs), [`crates/engram-graph/tests/a_declared_composite_index_answers_a_multi_key_seek.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_declared_composite_index_answers_a_multi_key_seek.rs), [`crates/engram-graph/tests/boot_warming_builds_declared_indexes.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/boot_warming_builds_declared_indexes.rs) |
