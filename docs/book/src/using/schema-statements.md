# Schema statements

How to list and drop indexes and constraints, what happens when one already
exists, and how schema changes behave in a transaction.

## SHOW

```cypher
SHOW INDEXES
```

```cypher
SHOW CONSTRAINTS
```

| `SHOW INDEXES` column | |
|---|---|
| `name`, `type` | `RANGE`, `TEXT`, `POINT`, `VECTOR`, `FULLTEXT` or `SPARSE`. A trigram index is a `TEXT` index |
| `entityType` | `NODE` or `RELATIONSHIP` |
| `labelsOrTypes`, `properties` | a search index's filter properties follow the indexed one |
| `state`, `populationPercent` | `ONLINE` and `100.0`. A constraint's index is `POPULATING` at `0.0` while the constraint is built |
| `indexProvider` | such as `range-1.0`. A text index's is `engram-trigram-1.0` |
| `owningConstraint` | the constraint an index belongs to, else null |
| `id`, `lastRead`, `readCount` | always null. Engram does not keep them |
| with `YIELD *`: `trackedSince`, `options`, `failureMessage`, `createStatement` | `options` holds the settings in force, defaults included |

| `SHOW CONSTRAINTS` column | |
|---|---|
| `id` | always null |
| `name`, `type` | such as `UNIQUENESS`, `NODE_KEY`, `NODE_PROPERTY_EXISTENCE`, `NODE_PROPERTY_TYPE` |
| `entityType`, `labelsOrTypes`, `properties` | |
| `ownedIndex` | the index of a uniqueness or key constraint, else null |
| `propertyType` | the type a property type constraint asks for, else null |
| with `YIELD *`: `options`, `createStatement` | |

**Read the columns by name**, not by place.

### Copy a schema

`createStatement` makes the same index or constraint again, with every setting that was given:

```cypher
SHOW CONSTRAINTS YIELD name, createStatement
```

```cypher
SHOW INDEXES YIELD name, owningConstraint, createStatement WHERE owningConstraint IS NULL
```

Run what both return on an empty graph. The index of a constraint comes with its constraint.

### One kind only

Put the kind before the word: `SHOW VECTOR INDEXES`, `SHOW NODE KEY CONSTRAINTS`.

| | kinds |
|---|---|
| `INDEXES` | `ALL`, `RANGE`, `TEXT` or `TRIGRAM`, `POINT`, `FULLTEXT`, `VECTOR`, `LOOKUP` |
| `CONSTRAINTS` | `ALL`, `UNIQUE`, `KEY`, `EXIST`, `PROPERTY TYPE`, each also with `NODE` or `RELATIONSHIP` before it |

`SHOW LOOKUP INDEXES` lists nothing, because Engram finds the nodes of a label without an index. For sparse indexes write
`SHOW INDEXES WHERE type = 'SPARSE'`.

### Filter the list

Add `YIELD`, `WHERE` and `RETURN` to filter and reshape the list:

```cypher
SHOW INDEXES YIELD name, type, labelsOrTypes, properties
  WHERE type = 'RANGE' AND size(labelsOrTypes) = 1
  RETURN name, labelsOrTypes[0] AS label, properties AS props ORDER BY name
```

Without a `RETURN`, you get the yielded columns. `YIELD *` gives all of them, and a `WHERE` on its
own filters the ones a plain `SHOW` gives. An unknown column is refused by name.

After `YIELD` you may use only `WITH`, `UNWIND` and `RETURN`, and nothing that
reads the graph: no `MATCH`, `CALL` or update, no `EXISTS { }`, `COUNT { }` or
pattern. `SHOW` is authorized as a listing, so a tail that read the graph would
skip the checks a query gets.

A session sees only the indexes and constraints on labels, types and properties it
may see.

### Functions, procedures and the shape of the graph

```cypher
SHOW FUNCTIONS YIELD name, signature, category WHERE category = 'Temporal' RETURN name, signature
```

```cypher
SHOW PROCEDURES YIELD name, mode, signature WHERE name STARTS WITH 'db.' RETURN name, mode ORDER BY name
```

A session is shown the procedures it may call. `SHOW BUILT IN FUNCTIONS`, `SHOW USER DEFINED FUNCTIONS` and `EXECUTABLE BY CURRENT USER`
are accepted, as in Neo4j. For the properties of each label and type, and for a picture of the schema,
see [`db.schema`](../reference/procedures-operations.md#dbschema).

These list what the graph contains:

```cypher
CALL db.labels() YIELD label RETURN label
```

```cypher
CALL db.relationshipTypes() YIELD relationshipType RETURN relationshipType
```

```cypher
CALL db.propertyKeys() YIELD propertyKey RETURN propertyKey
```

## DROP

```cypher
DROP INDEX person_name IF EXISTS
```

```cypher
DROP CONSTRAINT person_id IF EXISTS
```

`DROP INDEX` drops any kind of index you declared. One that belongs to a constraint is
refused, saying so. Dropping a uniqueness or key constraint drops its index too. Without `IF EXISTS`, a missing name is refused with
`Neo.DatabaseError.Schema.IndexDropFailed` or `ConstraintDropFailed`.

## When a rule or its name already exists

**With `IF NOT EXISTS`, a statement that finds its rule or its name taken usually
does nothing and succeeds.** So you can run the same set of statements at every
start of your application. Without it, the statement is refused.

Indexes and constraints share one set of names. Two rules are *equivalent* when
they have the same kind, the same label or type, and the same properties in the
same order. So a trigram index and a range index on one property can stand together. Vector, full-text and sparse indexes are compared by name only.

Checks run from top to bottom, and the first row that applies decides:

| what already exists | `CREATE CONSTRAINT … IF NOT EXISTS` | `CREATE CONSTRAINT` | `CREATE INDEX … IF NOT EXISTS` | `CREATE INDEX` |
|---|---|---|---|---|
| a constraint of that name, the same rule | nothing | `EquivalentSchemaRuleAlreadyExists` | nothing | `ConstraintWithNameAlreadyExists` |
| a constraint of that name, another rule | nothing | `ConstraintWithNameAlreadyExists` | nothing | `ConstraintWithNameAlreadyExists` |
| an index of that name, the same rule | a uniqueness or key constraint [takes over](#an-index-the-constraint-takes-over) a range index. Otherwise `IndexWithNameAlreadyExists` | the same | nothing | `EquivalentSchemaRuleAlreadyExists` |
| an index of that name, another rule | `IndexWithNameAlreadyExists` | `IndexWithNameAlreadyExists` | nothing | `IndexWithNameAlreadyExists` |
| an equivalent rule under another name | nothing | `ConstraintAlreadyExists` | nothing | `IndexAlreadyExists` |
| a uniqueness constraint where you create a key, or the reverse | `ConstraintAlreadyExists` | `ConstraintAlreadyExists` | — | — |
| a constraint that holds the same property to another type | `ConstraintAlreadyExists` | `ConstraintAlreadyExists` | — | — |
| a range index on the properties of the new uniqueness or key constraint | `IndexAlreadyExists` | `IndexAlreadyExists` | — | — |
| a uniqueness or key constraint on the properties of the new range index | — | — | nothing | `ConstraintAlreadyExists` |

"Nothing" means no change and no error. Each code begins
`Neo.ClientError.Schema.`, and the messages are Neo4j's. For example:
`There already exists an index (:Book {isbn}). A constraint cannot be created until
the index has been dropped.`

This is why you must drop a range index before you create a uniqueness constraint
on the same property.

**A name you cannot see.** If the name belongs to a rule on a label, type or
property that your session may not see, the refusal says only that the name is
taken: `There already exists an index or a constraint called 'x'.` For a
constraint this is so with `IF NOT EXISTS` too. `CREATE INDEX … IF NOT EXISTS` does
nothing, as usual. Dropping such a rule finds nothing and frees no name.

### An index the constraint takes over

This is for schemas copied from Neo4j. Neo4j's `SHOW INDEXES` lists a constraint's own
index as a row with the constraint's name. You may create that range index and then the
uniqueness or key constraint with the same name and properties. The constraint takes the index over.
This does not work if the index was created earlier in the same transaction, or by
another session after your transaction's create ran.

## Schema changes in a transaction

An explicit transaction can hold any number of schema statements, with reads
beside them. They take effect together at `COMMIT`, or not at all.

**One transaction cannot both change the schema and write data**, in either order.
The later statement is refused with
`Neo.ClientError.Transaction.ForbiddenDueToTransactionType`. This goes by the kind
of statement and not by what it did. A `MERGE` that only matches counts as a write,
and a create that `IF NOT EXISTS` skips counts as a schema change. Reads, `SHOW`
and read procedures go with either. `EXPLAIN` of a schema statement does not
count.

What happens when:

| step | what is decided |
|---|---|
| `CREATE` runs | checked against the graph and the transaction's own earlier schema statements. Refused here if the table above says so |
| `DROP` runs | nothing. It is decided at `COMMIT`, so that a hidden name is not given away |
| `COMMIT` | everything is decided again against what others committed meanwhile. New constraints are built over the data. Then all changes land in one step |
| `ROLLBACK`, or the session ends | nothing has changed |

At `COMMIT`:

- Two transactions that both create one constraint with `IF NOT EXISTS` both
  succeed, and it stands once. Without it, the second is refused.
- If the data breaks a new constraint, the `COMMIT` fails with
  `Neo.DatabaseError.Schema.ConstraintCreationFailed` and nothing of the
  transaction stands.
- The right to change the schema is checked again.
- A plain `DROP` found missing at the `COMMIT` is answered with
  `Neo.DatabaseError.Schema.IndexDropFailed` or `ConstraintDropFailed`, and nothing of the transaction stands.

**Waiting.** While a `COMMIT` is building a constraint, another session's `SHOW`
does not list it. Another schema statement that names it, or a range index on its
properties, waits for that `COMMIT`. It waits at most about 30 seconds, and then
fails with `Neo.TransientError.Transaction.Outdated`, which drivers retry. A
`COMMIT` that has already built a constraint of its own does not wait. It fails
with that code at once, so two commits cannot wait for each other.

**After a crash.** If the server stops before that last step, the next opening of
the graph removes any constraint the commit had built, and says so:

```text
[engram-server] graph 1/1: schema commit recovery: dropped the constraint `p_id`: an explicit transaction's COMMIT built it, and the commit that would have decided it never landed
```

If its keys cannot be had, the constraint is held aside until they can. It is left
out of every `SHOW`, and a statement that names it waits.

### Differences from Neo4j

- Neo4j makes writes to a label wait while another transaction holds a new
  constraint on it. Engram makes no write wait. A write meets the constraint
  shortly before the `COMMIT` that creates it finishes.
- `DROP` acts on what exists at `COMMIT`, including a constraint that another
  session created after your `DROP` ran.
- `SHOW` inside the transaction lists the committed schema, without your own
  changes.
- New constraints are built before drops apply. So you cannot drop a constraint or
  an index and create a constraint of the **same name** in one transaction. Commit
  the drop first. You can create the same rule under a **new name** in that
  transaction, which Neo4j refuses. That renames it.
- A `CREATE` and then a `DROP` of one name cancel out.

## In the source

| what | where |
|---|---|
| Deciding a create | [`crates/engram-graph/src/schema.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/schema.rs): `RuleCatalogue`, `SchemaRefusalCode`, `PREPARED_WAIT_ROUNDS` |
| Listings | the same file: `show_schema` |
| Commit failures | [`crates/engram-bolt/src/server.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/server.rs): `schema_commit_failure` |
| Tests | [`crates/engram-graph/tests/schema_create_is_decided_as_neo4j_decides_it.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/schema_create_is_decided_as_neo4j_decides_it.rs), [`crates/engram-graph/tests/schema_statements_in_an_explicit_transaction_commit_as_one.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/schema_statements_in_an_explicit_transaction_commit_as_one.rs) |
