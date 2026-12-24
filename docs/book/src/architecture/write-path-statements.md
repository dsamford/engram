# How a writing statement finds its rows

A statement that writes usually starts with a `MATCH`. This page explains which writing statements use an
index, how much of each row `DELETE` and `MERGE` read, and why the matcher works in chunks. Read it when an
update or a delete is slower than you expect. It is a detail page of [the write path](./write-path.md).
[Seeks](./indexes-seeks.md) covers the rules shared with reading statements.

## Which starts use an index

The matcher picks the node to start from, then finds that node's candidates. Take these examples, with a range
index on `Person.email` and a uniqueness constraint on `Person.id`:

```cypher
MATCH (p:Person {email: $email}) SET p.seen = true;
MATCH (p:Person) WHERE p.email = $email SET p.seen = true;
MATCH (p:Person) WHERE p.email IN $emails SET p.seen = true;
MATCH (p:Person) WHERE p.id = $id SET p.seen = true;
```

All four are found without reading the whole label.

| The start is named by | How it is found |
|---|---|
| `WHERE id(p) = ...` | a direct lookup of the node |
| Every key of a uniqueness or node key constraint, in the map or as top-level `=` | the constraint's markers: one point read to the node. No index has to be declared |
| A top-level `WHERE p.k IN [...]`, where a constraint covers `k` alone | the constraint's markers, one point read for each value, even when `k` also has an index |
| A map entry on a declared key | the index |
| A top-level `WHERE p.k = value` on a declared key | the index. The value may also read a variable the row already has, and is then looked up once per row |
| A top-level `WHERE p.k IN [...]` on another declared key | the index, once per value |
| An `OR` in which every branch fixes the **same** declared key | the index, once per value |
| A map of several keys with none declared | an index on the first key, built when first needed |

The seek only proposes candidates. Every candidate is still tested against the pattern and the whole `WHERE`,
and `=` keeps Cypher's meaning: `1` equals `1.0`, and `null` equals nothing.

The label is walked instead when:

- the label has fewer than 512 nodes, unless a constraint's markers answer the lookup;
- the value is something an index cannot order, such as a list, a boolean, or a list of values that contains a
  null;
- the value draws a random number, or does not evaluate;
- the equality is under `NOT` or `XOR`;
- the seek would return too many nodes to beat the walk;
- a list has more values than the transaction may still register as predicates.

## What a delete reads

`DELETE` needs only the **identity** of what it removes. The delete itself reads each record again to find the
labels, properties and relationships to take out. So the `MATCH` in front of it does not decode the nodes and
relationships it binds.

```cypher
MATCH (:Person)-[r:KNOWS]->(:Person) DELETE r;
```

This statement reads each relationship when it deletes it, and does not read the people.

- `DELETE` of a node that still has a relationship is refused. `DETACH DELETE` removes its relationships
  first.
- With `DETACH`, permission to delete every relationship is checked before the first one goes.
- Clauses after the `DELETE` still read what they name.

Deletes write tombstones. Compaction removes them, and a store with many tombstones compacts sooner: see
[What triggers a compaction](./storage-engine-segments.md#what-triggers-a-compaction).

## What a merge reads

`MERGE` between two nodes that are already bound also needs only their identities:

```cypher
MATCH (a:Person {id: 1}), (c:City {name: 'Oslo'})
MERGE (a)-[v:VISITED]->(c)
SET v.times = coalesce(v.times, 0) + 1;
```

It looks for an existing relationship from whichever of the two nodes has fewer relationships of that type on
its side. The sizes come from the adjacency tables in memory. When either node has no table, or the two are
equal, it reads from the node the pattern starts at.

- A map on the relationship, as in `MERGE (a)-[v:VISITED {year: 2026}]->(c)`, is tested on each relationship between the
  two. Neither node is read whole for it.
- When the relationship exists, `MERGE` reads it again as the statement has left it, for whatever its own
  items and the later clauses use.
- A node that the `MERGE` pattern repeats with a label or a map is read whole, as in a `MATCH`.
- `ON CREATE`, `ON MATCH`, `SET` and the clauses after the `MERGE` read what they name.

`MERGE` on a single node follows the seek rules above. Below the 512-node floor it walks the label.

## Why starts are bound in chunks

The matcher binds its start candidates 4,096 at a time (`--match-start-chunk`). It carries each chunk through
every hop and tests the `WHERE` on each finished row before it binds the next chunk.

Consider a statement whose `WHERE` keeps nothing:

```cypher
MATCH (b:Book) WHERE b.year > 3000 DETACH DELETE b;
```

Bound all at once, every book would be held in memory as a partial row before the first one could be dropped.
In chunks, a rejected row is gone before the next chunk is read.

Chunks change nothing you can observe. The rows, their order, what the transaction is validated against and
how often the `WHERE` runs are all the same. Two cases differ:

- Shortest-path patterns use one chunk, because they group their results by row.
- `--match-start-chunk 0` binds every candidate first and tests the `WHERE` last. It exists for comparison.

A `MATCH` whose next clause is a `WITH` that keeps only the first *n* rows stops once it has them. The commit then checks
only the nodes the walk reached. If fewer than *n* rows match, it checks the whole label.

## In the source

| What | Where |
|---|---|
| The matcher, its seeds and its chunks | [`crates/engram-graph/src/interp.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp.rs) (`start_sought_by_its_wheres_list`, `MATCH_START_CHUNK`) |
| Seek thresholds | [`crates/engram-graph/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/lib.rs) (`PROPERTY_SEEK_MIN_LABEL`, `PROPERTY_SEEK_SELECTIVITY`, `PROPERTY_SEEK_MAX_PROBE`) |
| Delete | [`crates/engram-graph/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/lib.rs) (`Graph::delete_node`, `Graph::delete_rel`) |
| Tests | [`crates/engram-graph/tests/a_merge_with_a_map_between_bound_nodes_reads_neither_whole.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_merge_with_a_map_between_bound_nodes_reads_neither_whole.rs), [`crates/engram-graph/tests/a_write_by_a_list_on_a_constraints_key_registers_every_key.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_write_by_a_list_on_a_constraints_key_registers_every_key.rs), [`crates/engram-graph/tests/a_writing_match_is_sought_by_its_wheres_list.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_writing_match_is_sought_by_its_wheres_list.rs), [`crates/engram-graph/tests/a_writing_match_is_seeded_by_its_where_equality.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_writing_match_is_seeded_by_its_where_equality.rs), [`crates/engram-graph/tests/a_writing_match_on_a_constrained_key_reads_the_constraints_markers.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_writing_match_on_a_constrained_key_reads_the_constraints_markers.rs), [`crates/engram-graph/tests/a_merge_between_bound_nodes_probes_the_smaller_end.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_merge_between_bound_nodes_probes_the_smaller_end.rs) |
