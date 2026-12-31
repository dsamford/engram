# Several databases

A namespace starts with one database, `neo4j`, its home. It can have others beside it, each with a name, nodes, keys,
indexes, constraints and grants of its own. A query reads and writes one of them.

> **New in 0.3.2, and the least tried part of it.** Several databases have not yet run in production.

## Make one and use it

```cypher
CREATE DATABASE harbor
SHOW DATABASES
```

A driver names it as it names any database, for one session or one transaction:

```python
with driver.session(database="harbor") as session:
    session.run("CREATE (:Crate {mark: 'one'})")
```

A statement can name it itself, and then wins over what the driver says:

```cypher
USE harbor MATCH (c:Crate) RETURN count(c)
```

Without a name a session is on `neo4j`. In an open transaction only the transaction's own database can be named.

A program that links [the library](../embedding/rust.md) names a database with `USE`,
for one statement at a time.

## Names

A name has 3 to 63 characters: the letters a to z, digits, dots and dashes, a letter first. Case does not count. Put
a name with a dash between backticks. `neo4j` and every name that begins with `system` are taken.

A namespace has up to 100 databases beside its home. `[limits] databases_per_namespace` in [the configuration
file](../reference/configuration-limits.md#databases-in-limits) sets another number.

## Who may do what

| to | you need |
|---|---|
| make, drop, stop, start or change a database | `tenant_admin` of the realm |
| list databases | nothing: you see those you may open, and a realm's administrator sees all of the namespace |
| read or write in one | a grant that reaches it |

With authentication off, anybody may do all of it.

For a role that works in `harbor` alone:

```cypher
GRANT READ ON GRAPH 7/1 DATABASE harbor TO clerks
GRANT READ ON GRAPH 7/1 NODES Nothing TO clerks
```

For only its crates, in place of the first line:

```cypher
GRANT READ ON GRAPH 7/1 DATABASE harbor NODES Crate TO clerks
```

**An account needs something on the home database to log on**, even if it only works in another one. Without it the logon is
refused with `this identity may not open the requested graph`. So grant it a label nobody uses, as the second line does
with `Nothing`. It then opens the session and sees no node of the home.

- A role granted `ON REALM` reaches every database of the realm, also one made later.
- A grant or a `DENY` with `ON GRAPH` holds for the one database it names. **A `DENY` on the home does not reach a
  database beside it.**
- A database you may not see is answered as one that does not exist.

A session bound to no graph adds `ON GRAPH realm/namespace` to say which namespace is meant.

## List them

```cypher
SHOW DATABASES YIELD name, currentStatus WHERE currentStatus = 'online' RETURN name
SHOW DATABASES YIELD * ORDER BY name LIMIT 10
```

`SHOW DATABASE harbor` lists one, and `SHOW HOME DATABASE` the home. `YIELD` reaches every column Neo4j has. Null are
those this server has nothing to say of: `serverID`, `address`, `requestedPrimariesCount`,
`requestedSecondariesCount`, `lastStartTime`, `lastStopTime`, `store`, `lastCommittedTxn` and `replicationLag`; and
`databaseID` and `creationTime` for `neo4j` and `system`.

`system` is listed too. It holds no data: it takes administrative statements, which run from any other database as
well, and refuses everything else.

`CALL db.info()` says which database a statement is on.

## Stop, start, close to writes

```cypher
STOP DATABASE harbor
START DATABASE harbor
ALTER DATABASE harbor SET ACCESS READ ONLY
ALTER DATABASE harbor SET ACCESS READ WRITE
```

A stopped database keeps its data, and nobody can open it until it is started. Whoever sees it in the listing is told
so:

```text
Neo.ClientError.Database.DatabaseNotFound
the database `harbor` is stopped: its administrator starts it with START DATABASE
```

Drivers do not retry this. Everybody else hears that there is no such database.

A database that is `READ ONLY` refuses every write with `Neo.ClientError.General.WriteOnReadOnlyAccessDatabase`. That
includes `CREATE INDEX`, `CREATE CONSTRAINT`, an algorithm's `mutate` and `engram.algo.result.drop`.

- Both hold from the next statement on, and an open transaction is refused at its `COMMIT`.
- A `COMMIT` already under way can still land just after the `STOP` or the `ALTER` has answered. So can what a
  statement outside a transaction does until it ends, `CALL { … } IN TRANSACTIONS` with all its batches.
- `neo4j` cannot be stopped or closed to writes. To keep a role out of it, revoke its grants there.

## Drop one

```cypher
DROP DATABASE harbor IF EXISTS
```

Its open transactions are rolled back and what runs on it is stopped.

**When its data is gone from the disk:**

- On a server that [encrypts](./encryption.md), at once: its keys are destroyed.
- Otherwise at the next purge, normally within an hour, or as `[limits] dropped_databases_purge_minutes` says. Until then
  its rows can be read in the files. If you must be certain, use encryption.

A purge that fails is tried again by the server, and the log says why. The metrics
`engram_server_databases_awaiting_purge`, `engram_server_history_purge_owed_ms` and
`engram_server_history_purges_failed_total` show it ([Every
metric](../reference/observability.md#store-segments-and-compaction)).

A realm drops up to 100 databases a day; `[limits] database_drops_per_day` sets another number. Where a second
principal must approve ([dual control](./administration-dual-control.md)), the drop waits for one.

`CREATE OR REPLACE DATABASE` drops the database there is and makes a new one. Under dual control the approval only
drops: run `CREATE DATABASE` after it.

`DROP NAMESPACE`, `DESTROY KEYS` and `DROP REALM` take the databases of the namespace, or of every namespace of the
realm, with them.

## Who learns a name

A database's name belongs to its tenant. Whoever administers the realm sees it. Whoever runs the server, holds its
keys or reads its audit record sees the namespace and an id: `graph 7/1 databaseID …`. The tenant finds the id with
`SHOW DATABASES YIELD name, databaseID`.

A session refused a database leaves an entry on the audit record: who asked, for which namespace and how, without
the name.

## Files, backups and followers

- **`LOAD CSV`** on a database beside the home reads from `dir/REALM/DATABASEID/`, and an export of it is written
  there in the export folder. The home keeps `dir/REALM/NAMESPACE/`.
- **`backup` and `restore`** take the whole store, every database in it.
- **`engram-server export` and `import`** work on the home of realm 1, namespace 1. Data of another database goes out
  with `engram.export.file` or `engram.export.nodes`, called on it.
- **A change feed** is one database's. Whoever replays it into another server names the database there as well, or
  its changes land in the home. Making, dropping, stopping and changing a database is in no feed.
- **An element id** is good for the database that gave it, on the server that gave it.

## What one costs

An empty database costs next to nothing. The databases of a realm share its cache memory by how much each holds. One
nobody uses may be closed to make room, and opens again when somebody does. What was only in its memory is then gone:
graph projections, and results of `mutate` without `keep: true`.

## What is missing

Aliases, queries across databases, and a home database for each user. See [Known limits](../known-limits.md#databases).

## In the source

| What | Where |
|---|---|
| The list of databases, making and dropping them | [`crates/engram-server/src/databases.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/databases.rs) |
| Which database a session or statement is on | [`crates/engram-bolt/src/server/databases.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/server/databases.rs) |
| Stopped and read-only databases | [`crates/engram-bolt/src/server/standing.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/server/standing.rs) |
