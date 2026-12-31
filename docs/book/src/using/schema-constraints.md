# Constraints

A constraint is a rule the server enforces on every write. Declare one for
whatever must be unique, must be present or must have a certain type.

## Uniqueness

```cypher
CREATE CONSTRAINT person_id IF NOT EXISTS FOR (p:Person) REQUIRE p.id IS UNIQUE
```

```cypher
CREATE (:Person {id: 1, name: 'Ada'})
```

A second person with the same `id` is refused:

```text
Neo.ClientError.Schema.ConstraintValidationFailed
constraint violation: `Person`.(`id`): a value already exists
```

- Several properties together: `REQUIRE (p.country, p.passport) IS UNIQUE`.
- A node that lacks one of the properties is not checked.
- `1` and `1.0` are the same value. Two datetimes for one instant under different
  offsets are two values. See [Equality](./cypher-support-types.md#equality-and-order).
- **On nodes it is also an index.** A lookup by exact value on all its properties is
  answered in one read, and `SHOW INDEXES` lists it. A range index on the same
  properties is refused. On relationships it only enforces the rule: a query still
  reads the relationships of the type.
- **It makes `MERGE` and create-if-absent safe between sessions.** Two sessions can
  both look for a value, find nothing and create it. The second one to commit is
  refused with an error that drivers retry. This does not hold under
  [`--bulk-ingest`](./bulk-loading-bulk-ingest.md#what-changes), and on relationships it has
  [gaps](#on-relationships).

The message names the label and the property, and never the node that holds the
value. A session that `SHOW CONSTRAINTS` does not list the constraint to is told only `a constraint refused the write`. It
still learns that the value exists. See
[Known limits](../known-limits.md).

### A constraint does not serve ranges

`WHERE p.id > $after`, `STARTS WITH` and other ranges on a constrained property read
the whole label, although `SHOW INDEXES` calls the constraint's index `RANGE`. You
cannot declare a range index on that property alone. An index on the property and one
more is allowed, and it serves ranges over each of them:

```cypher
CREATE INDEX person_id_name IF NOT EXISTS FOR (p:Person) ON (p.id, p.name)
```

## Node key

Unique, and every property required:

```cypher
CREATE CONSTRAINT city_key IF NOT EXISTS FOR (c:City) REQUIRE (c.country, c.name) IS NODE KEY
```

## Existence

```cypher
CREATE CONSTRAINT person_name_exists IF NOT EXISTS FOR (p:Person) REQUIRE p.name IS NOT NULL
```

It takes one property. A write that leaves the property out is refused with
`` constraint violation: `Person`.`name` is required ``.

### Required properties are checked at the commit

A required property may be given by a later clause, or by a later statement of the same transaction:

```cypher
CREATE (p:Person) SET p.name = 'Ada'
```

- **In `BEGIN … COMMIT`, a missing property fails the `COMMIT`, not the `RUN`.** Look for the error at both. The whole
  transaction is rolled back, and no driver runs it again. Until then the transaction itself can read the incomplete node.
- **A long statement learns of one bad row at its end.** Load in batches, or look for the bad rows first. Each batch of
  `CALL { … } IN TRANSACTIONS` is checked at its own commit.
- Under [`--bulk-ingest`](./bulk-loading-bulk-ingest.md) each write is checked at once.

Uniqueness is different: it is checked at each write. So one statement cannot swap two unique values, or add 1
to every one of a run of unique numbers. Use a temporary value in between.

## Property types

```cypher
CREATE CONSTRAINT person_born_type IF NOT EXISTS FOR (p:Person) REQUIRE p.born IS :: INTEGER | DATE
```

`CREATE (:Person {name: 'Ada', born: '1815'})` is then refused.

- **Types:** `BOOLEAN`, `STRING`, `INTEGER`, `FLOAT`, `DATE`, `LOCAL TIME`, `ZONED TIME`, `LOCAL DATETIME`,
  `ZONED DATETIME`, `DURATION`, `POINT`, a list of one of them such as `LIST<STRING NOT NULL>`, and several joined by `|`.
- **A missing property passes.** Add an existence constraint to require it. An empty list passes every list type. `1` is not a
  `FLOAT`.
- It is checked at the commit, like a required property.
- **A property has one type constraint.** A second one with another type is refused, with `IF NOT EXISTS` too. Write one
  constraint with `|`.
- **A stored vector passes `LIST<FLOAT NOT NULL>`** where its coordinates are floats. `VECTOR` is not taken as a type here.
- A property that is [encrypted](./encryption-columns.md) cannot have one, and a property that has one cannot be encrypted.

## On relationships

```cypher
CREATE CONSTRAINT order_line IF NOT EXISTS FOR ()-[r:SHIPS]-() REQUIRE r.line IS UNIQUE
```

`IS RELATIONSHIP KEY`, `IS NOT NULL` and `IS :: DATE` work the same way.

**Uniqueness on relationships has gaps between sessions.** Two overlapping transactions can
store one vector twice. A constraint from before 0.3.2 can let in other values as well. See
[Known issues](../release-notes-0-3-2.md#known-issues).

## Names

A constraint without a name gets one that says what it is, such as `constraint_unique_node_Person_age` or
`constraint_exists_rel_KNOWS_since`. If the label or a property holds a `_`, the length of each part follows:
`constraint_unique_node_Person_born_on_6_7`. Give a name yourself if a script is to drop the constraint later.

A uniqueness constraint and a key over the same properties do not stand together. The second is refused.

## Creating one on a graph that has data

`CREATE CONSTRAINT` checks the existing data while the graph serves, and returns
when it has finished. If the data breaks the rule, the statement fails with
`Neo.ClientError.Schema.ConstraintCreationFailed`, naming the constraint and the
properties, and nothing is left behind. So a constraint only ever stands over data that satisfies it.

```mermaid
stateDiagram-v2
    [*] --> Building: CREATE CONSTRAINT
    Building --> Building: check the next 1,024 rows
    Building --> Online: every row passes
    Building --> Dropped: a row breaks the rule
    Building --> Dropped: stopped or timed out
    Building --> Building: server restarted, build resumes
    Online --> [*]: DROP CONSTRAINT
```

The diagram shows the life of a constraint:

1. **Building.** A short transaction records the constraint. From then on it is
   enforced on every write that adds a node to the label or sets one of its
   properties. A write to other properties is not checked.
2. **Backfill.** Existing rows are checked in id order, in transactions of up to
   1,024 rows. Each is compared with every row already checked and with every
   write since step 1.
3. **Online.** A last short transaction marks it complete.

No step holds the whole label. A write that collides with the build affects one
batch at most, which runs again, smaller. So a build finishes on a busy graph.

While it builds:

- a write that duplicates a row **already checked** is refused;
- a write that duplicates a row **not yet checked** makes the build fail.

`SHOW INDEXES` lists its index as `POPULATING` at `0.0` until it is done.

### If it is stopped

| what happens | result |
|---|---|
| the statement times out (30 minutes by default), the client sends `RESET` or goes away, or the server closes before it finishes | the statement fails, and the constraint is removed |
| the server process is killed | the constraint stays, is still enforced, and is finished later |
| the realm's encryption key becomes unavailable during the build | the statement is told that its schema change was made. The constraint stays and is enforced. It is finished once the keys are back |

After a kill, the default graph's constraint is finished before the server accepts
connections. Any other graph's is found when that graph is first opened, and is
finished in the background. If the data turns out to break the rule, the
constraint is dropped. The log says which:

```text
[engram-server] graph 7/1: 1 constraint(s) left building, to be built again, or dropped, by the start's resume or the maintenance
[engram-server] constraint build: `p_id` finished building
[engram-server] constraint build: `p_id` could not be built and was dropped: …
[engram-server] constraint build: `p_id` could not be built and is left building, to be built again once its keys are back: …
```

The background work runs on its own thread, one build at a time, and holds back no
other maintenance. It looks again at each maintenance tick for a constraint whose
keys were missing. It does not touch one that a statement is still building.

A name is built by one build at a time. If you drop a constraint that is still
building and create it again, the new statement waits for the old build to stop.

To load data fast, create constraints after the load. See
[Loading data](./bulk-loading.md).

## How uniqueness is enforced

Each value is written as a **marker row** whose key contains the value. Two
sessions that create the same value write the same key, and only one of them can
commit. So there is no moment between a check and a write in which a duplicate can
slip in.

[`CALL engram.constraints.check()`](../reference/procedures-operations.md#engramconstraintscheck)
compares every node and relationship under a constraint with its marker, and
reports any that have none, share one, or hold another's.

Each constrained write also reads a counter that changes when the set of
constraints changes. Before the first constraint exists, that counter is missing,
and finding out that a key is missing is slow. A cache avoids the search.
`--no-constraint-epoch-cache` turns the cache off, for comparison.

## In the source

| what | where |
|---|---|
| Declaring, building, resuming, enforcing | [`crates/engram-graph/src/schema.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/schema.rs): `ConstraintDef`, `CONSTRAINT_BUILD_BATCH`, `enforce_one` |
| Marker keys | [`crates/engram-graph/src/constraint_key.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/constraint_key.rs) |
| Tests | [`crates/engram-graph/tests/a_constraint_is_built_online.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_constraint_is_built_online.rs), [`crates/engram-graph/tests/constraint_markers.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/constraint_markers.rs), [`crates/engram-graph/tests/a_uniqueness_violation_names_no_hidden_node.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_uniqueness_violation_names_no_hidden_node.rs) |
