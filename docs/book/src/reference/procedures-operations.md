# Introspection and operations procedures

These procedures tell you what a graph contains, check its constraints, checkpoint the store, keep element ids
from another database, and support a follower that replays another engine's writes.

```cypher
CREATE (:Person {name: 'Ada'})-[:RESIDES_IN]->(:City {name: 'London'});
CALL db.labels() YIELD label RETURN label ORDER BY label;
```

| task | call |
|---|---|
| list labels, relationship types or property keys | [`db.labels`, `db.relationshipTypes`, `db.propertyKeys`](#what-is-in-the-graph) |
| find the server's version, or test the connection | [`dbms.components`](#dbmscomponents) |
| see the planner's statistics for a property | [`engram.stats.property`](#engramstatsproperty) |
| verify uniqueness and key constraints | [`engram.constraints.check`](#engramconstraintscheck) |
| prepare a paged server for a restart | [`engram.checkpoint`](#engramcheckpoint) |
| keep a node's element id from another store | [`engram.identity.adopt`](#engramidentityadopt) |
| replay another engine's writes exactly once | [follower replays](#follower-replays) |

## What is in the graph

```cypher
CALL db.labels() YIELD label RETURN label ORDER BY label;
CALL db.relationshipTypes() YIELD relationshipType RETURN relationshipType;
CALL db.propertyKeys() YIELD propertyKey RETURN propertyKey;
```

These are answered from maintained statistics, without a scan. `db.labels` and
`db.relationshipTypes` list what the graph holds now. `db.propertyKeys` lists every property name the graph has used,
including names nothing holds any more. It leaves out the names your
session may not read.

### `dbms.components`

```cypher
CALL dbms.components() YIELD name, versions, edition
RETURN name, versions, edition;
```

```text
name     versions     edition
Engram   ["0.3.2"]    engram
```

The version is the one the server was built from. If this call answers, the connection, the parser and the
procedure layer all work.

### `db.awaitIndex`

```cypher
CALL db.awaitIndex('notes', 60)
```

| argument | type | meaning |
|---|---|---|
| `indexName` | `String` | the index, as `SHOW INDEXES` names it |
| `timeOutSeconds` | `Integer`, optional | the longest to wait. 300 by default |

Returns once the index is built, and yields nothing. It is useful after a start: the server then builds its full-text
indexes one after another while it already answers. Every other index can be used as soon as it is declared.

| refused | code |
|---|---|
| no index has that name | `Neo.ClientError.Schema.IndexNotFound` |
| the time is up, or half of the server's workers are waiting already | `Neo.ClientError.Procedure.ProcedureTimedOut` |

A statement timeout that is shorter ends the call first.

### `db.awaitIndexes`

```cypher
CALL db.awaitIndexes() YIELD ok RETURN ok;
```

Returns `true` at once, even while full-text indexes are being built after a start. To wait for one, use
[`db.awaitIndex`](#dbawaitindex). The optional `timeOutSeconds` is accepted and ignored.

### `engram.load.csv`

What [`LOAD CSV`](../using/bulk-loading.md#load-csv) calls. Use the clause. It needs the same folder and the same `IMPORT` grant.

### `db.schema`

```cypher
CALL db.schema.nodeTypeProperties();
CALL db.schema.relTypeProperties();
CALL db.schema.visualization();
```

| procedure | a row for | columns |
|---|---|---|
| `db.schema.nodeTypeProperties()` | each property of each set of labels | `nodeType`, `nodeLabels`, `propertyName`, `propertyTypes`, `mandatory` |
| `db.schema.relTypeProperties()` | each property of each relationship type | `relType`, `propertyName`, `propertyTypes`, `mandatory` |
| `db.schema.visualization()` | the whole graph, once | `nodes`, one for each label, and `relationships`, one for each way a type runs between two labels |

- `mandatory` is true if every one of them holds the property now. It does not say that a constraint asks for it.
- **They read every node or every relationship**, so on a large graph they take as long as a full count.
- They describe only what your session may see.
- The nodes and relationships of `visualization` are not stored. You can return and read them, but not match from them or
  write to them.

## `engram.stats.property`

`engram.stats.property(label, property)`

The planner's sketch of one property over one label (see
[the planner](../architecture/planner.md#property-sketches)). It is built by the call when it is missing or
stale.

```cypher
UNWIND range(1, 10) AS i
CREATE (:Chore {status: CASE WHEN i <= 7 THEN 'open' ELSE 'done' END});
CALL engram.stats.property('Chore', 'status')
YIELD rows, nonNull, distinct, nullFraction, mostCommon, histogram, types
RETURN rows, nonNull, mostCommon;
```

| column | meaning |
|---|---|
| `rows` | the label's nodes when the sketch was built |
| `nonNull` | how many of them have the property |
| `distinct` | an estimate of the distinct values, by HyperLogLog |
| `nullFraction` | the share of rows without the property |
| `mostCommon` | `[{value, frequency}]`, most common first. `frequency` is a share of `rows` |
| `histogram` | bucket bounds over the other sampled values of the property's main type, each bucket holding about as many values |
| `types` | how many values have each stored type (`INT64`, `FLOAT64`, `STRING`, `LIST`, …). Two entries show a property of mixed type |

There is no row when nothing has ever had the label or the property. The sketch reads the property's values, so
the call is refused for a property you may not read, or an encrypted one you hold no `DECRYPT` on. If a key
cannot be reached while it is built, the statement fails and the sketch is not kept.

## `engram.constraints.check`

Checks every uniqueness and key constraint of the graph, member by member. Use it to confirm that lookups by a
constrained property find every node.

```cypher
CREATE CONSTRAINT person_email FOR (p:Person) REQUIRE p.email IS UNIQUE;
CREATE (:Person {email: 'ada@example.org'});
CALL engram.constraints.check()
YIELD constraint, state, members, noMarkerOwed, unmarked, shared, mismatched, sample
RETURN constraint, state, members, noMarkerOwed, unmarked, shared, mismatched, sample;
```

A **marker** is the stored row that reserves a constrained value for one member. It is what refuses a duplicate
and what a lookup follows (see [How uniqueness is enforced](../using/schema-constraints.md#how-uniqueness-is-enforced)).

| column | meaning |
|---|---|
| `constraint` | the constraint's name |
| `state` | `checked`, or `building` while it is still being built, or `enforced by a walk` for an older form without markers. Members are read only for `checked` |
| `members` | how many nodes or relationships were read |
| `noMarkerOwed` | members that lack a constrained property, so they need no marker |
| `unmarked` | members without a marker. A lookup does not find them, and a duplicate would not be refused |
| `shared` | members whose marker names another live member with the same value: the constraint is broken between them |
| `mismatched` | members whose marker names an owner that is gone or has another value |
| `sample` | the ids of the first members counted in the last three columns, at most 10 |

A sound graph has 0 in `unmarked`, `shared` and `mismatched`.

The check costs a scan of every constrained label or type. A timeout or a cancel stops it. It reads the store as
it runs, not at one point in time, and reads a faulty member twice before counting it. Under concurrent writes,
call it again to confirm a doubt. It is refused in a transaction that has written, and to a session that may not read
the whole graph.

## `engram.checkpoint`

```cypher
CALL engram.checkpoint() YIELD spilled, segments, resident, tail
RETURN spilled, segments, resident, tail
```

Seals and writes out a paged store so that the next start is fast. Call it before a planned shutdown. It needs
the `server_admin` role, because it acts on every tenant's data, and is refused on a server that is not paged.

| column | meaning |
|---|---|
| `spilled` | segments written to disk by this call |
| `segments` | segments on disk afterwards |
| `resident` | segments still in memory |
| `tail` | versions not yet sealed |

It does this in order:

1. It seals the unsealed tail.
2. It writes every sealed segment in memory to the paged directory, and cuts the write-ahead log behind them,
   so the next start has nothing to replay.
3. It brings the derived structures (indexes and adjacency) up to date, in at most 64 passes, and warms what is
   still stale.
4. It saves those structures for the next start to load instead of rebuilding.

When a memory ceiling is set and the process already uses more than half of it, step 3 only repairs structures
from their change logs and rebuilds nothing. Step 4 then saves what is current and within the memory left, and
the next start builds the rest. The server logs this. Counts are read at
the end, so a write that arrives meanwhile shows in `tail`.

You do not need a checkpoint for durability. Every acknowledged write is already in the log on disk, and a
crash without a checkpoint loses none of them. See [Durability and recovery](../using/durability.md).

## `engram.identity.adopt`

`engram.identity.adopt(node, elementId) YIELD node`

Gives a node the element id it had in another store. `elementId(n)` then returns it, and a lookup by it finds
the node. It is not a property. See [Imported identity](../using/imported-identity.md).

```cypher
MATCH (p:Person {name: 'Ada'})
CALL engram.identity.adopt(p, '4:example:17') YIELD node
RETURN elementId(node);
```

A null node is skipped and yields null. The call is refused when:

- the node already has a different identity. Giving the same one again does nothing, so a load can be retried;
- another live node has that identity;
- the identity is empty, longer than 512 bytes, or starts with `n:` or `r:`, Engram's own forms;
- your grants do not let you write the node.

When sessions authenticate it also needs the `tenant_admin:<realm>` role of the graph's realm. Other statements
find a node by its identity, so a session that could set one could make its node answer to another's id.

## Follower replays

A **follower** reads another engine's log and applies each write to Engram. Such a log usually delivers a write
at least once, so Engram records which ones it has applied. This makes each replay apply exactly once.

Begin each replay with `engram.follower = {stream, seq}`, and `at` if you need it, in the `BEGIN` extras or in the transaction's metadata
(see [Bolt](./bolt-statements.md#extras)):

```js
const tx = session.beginTransaction({
  metadata: { 'engram.follower': { stream: 'orders', seq: neo4j.int(42) } }
})
```

`seq` is an integer of at least 0, and `stream` is a name of 1 to 256 bytes. The `seq` is recorded in the
replay's own commit, so it counts as applied exactly when its writes do.

| situation | answer |
|---|---|
| the `seq` was already applied | `Engram.ClientError.Follower.AlreadyApplied` at `BEGIN`. Nothing runs. Move on to the next one |
| two copies of one `seq` at once | the later commit fails with `Neo.TransientError.Transaction.Outdated`, and its retry is refused as applied |
| the replay meets a node or relationship that the graph names and the store has lost | `Neo.TransientError.Transaction.Outdated`, with a message that the replay stands still on it. No retry gets past it: the graph must be repaired, so report this message |
| `CALL { … } IN TRANSACTIONS` inside a replay | runs as one `CALL { … }`, so its batches commit with the `seq` or not at all |

**Give the original's time with `at`.** A write that calls `datetime()` would store the time of the replay. Add `at`,
the milliseconds since the epoch at which the original transaction began:

```js
{ 'engram.follower': { stream: 'orders', seq: neo4j.int(42), at: neo4j.int(1766480400000) } }
```

Every statement of the transaction then reads `at` as the time, in `timestamp()`, `datetime()`, `date()`, `time()`,
`localtime()` and `localdatetime()`, their `.transaction`, `.statement` and `.realtime` forms included. Nothing after
the transaction sees it. Commit order, conflicts, retention, time limits and the audit trail stay on the server's
clock. `at` may be as old as you like. One that is not an integer, is negative, or is more than five minutes ahead of
the server's clock is refused with `Neo.ClientError.Request.Invalid`.

Every refusal of a replay itself names `engram.follower` in its message, so a follower can tell it from a refused
statement.

A stream belongs to the identity that replays it, so two followers may use the same stream name. Replaying, and
both calls below, need the `follower:<realm>` role of the graph's realm, beside the rights the statements need.
The record is not part of the graph. It is in no export, change feed or dataset, and a backup carries it.

### `engram.follower.advance`

`engram.follower.advance(stream, appliedThrough) YIELD below, moved, cleared, unapplied`

Marks every `seq` up to and including `appliedThrough` as applied, and deletes the rows it no longer needs.
Call it after the follower has committed its own place in its log.

```cypher
CALL engram.follower.advance('orders', 42)
YIELD below, moved, cleared, unapplied
RETURN below, moved, cleared, unapplied
```

| column | meaning |
|---|---|
| `below` | the mark afterwards: every `seq` below it counts as applied |
| `moved` | whether it moved. It never moves down |
| `cleared` | rows deleted |
| `unapplied` | numbers it passed that were never applied here: a gap in the follower's log. Also counted in `engram_follower_seqs_advanced_past_unapplied_total` |

A replay that commits after the mark passed its `seq` leaves a row that no later call removes. `unapplied`
bounds how many there can be.

### `engram.follower.streams`

```cypher
CALL engram.follower.streams() YIELD stream, below, first, pending
RETURN stream, below, first, pending
```

One row for each of your streams in this graph: `below`, the mark (0 before the first advance); `first`, the
lowest `seq` applied; and `pending`, how many are applied at or above the mark. Other identities' streams are
not shown.

Both calls are refused inside a replay, with `Neo.ClientError.Request.Invalid`.

## In the source

| What | Where |
|---|---|
| the procedures | [`crates/engram-graph/src/interp.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp.rs): `introspect_procedure`, `checkpoint_procedure`, `constraints_check_procedure` |
| what a checkpoint does | [`crates/engram-server/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/lib.rs): `derived_drain_has_headroom`, the hook given to `set_checkpoint_hook` |
| constraint markers | [`crates/engram-graph/src/schema.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/schema.rs): `check_constraint_markers` |
| property statistics | [`crates/engram-graph/src/statistics.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/statistics.rs) |
| imported identity | [`crates/engram-graph/src/identity.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/identity.rs): `adopt_identity`, `MAX_IDENTITY_BYTES` |
| follower streams | [`crates/engram-graph/src/follower.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/follower.rs): `follower_advance`, `follower_streams` |
| tests | [`a_follower_replay_applies_once.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/a_follower_replay_applies_once.rs), [`constraint_markers.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/constraint_markers.rs) |
