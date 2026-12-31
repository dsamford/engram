# Loading data at scale

How to load data, from a few thousand rows to a corpus that does not fit in memory.

| you are | do this |
|---|---|
| loading thousands to a few million rows into a running server | [batches of `UNWIND`](#batches), below |
| loading a CSV file that lies on the server | [`LOAD CSV`](#load-csv), below |
| loading a Parquet or Arrow file with no server running | [`engram-server import`](./datasets.md#import) |
| loading a very large graph once, and able to start again if it fails | [bulk-ingest mode](./bulk-loading-bulk-ingest.md) |
| adding embeddings to rows that exist, while the graph serves | [a backfill with a checkpoint](./bulk-loading-embeddings.md) |
| making or loading a benchmark corpus | [the benchmark loaders](./bulk-loading-corpora.md) |

```mermaid
flowchart TD
    A{Is a server running, serving users?} -- yes --> B[UNWIND batches over Bolt]
    A -- no --> C{Can you reload from the source after a crash?}
    C -- no --> D{Parquet or Arrow, nodes only?}
    D -- yes --> E[engram-server import]
    D -- no --> B
    C -- yes --> F[bulk-ingest mode]
    B --> G[Create indexes]
    E --> G
    F --> G
```

## Batches

Each statement is a round trip and a commit, so one statement for each row is slow. Send
many rows in one statement:

```cypher
UNWIND $rows AS row
CREATE (p:Person {id: row.id, name: row.name})
```

A loader that can be stopped and run again without making duplicates:

```js
import neo4j from 'neo4j-driver'

const driver = neo4j.driver('bolt://127.0.0.1:7687', neo4j.auth.basic('', ''))
const people = Array.from({ length: 2000 }, (_, i) => ({ id: BigInt(i), name: `Person ${i}` }))

const session = driver.session()
await session.run(
  'CREATE CONSTRAINT person_id IF NOT EXISTS FOR (p:Person) REQUIRE p.id IS UNIQUE')
for (let at = 0; at < people.length; at += 500) {
  await session.executeWrite(tx => tx.run(
    'UNWIND $rows AS row MERGE (p:Person {id: row.id}) SET p.name = row.name',
    { rows: people.slice(at, at + 500) }))
}
await session.close()
await driver.close()
```

Load relationships after their nodes, and look both ends up by a key that has a constraint
or an index:

```cypher
UNWIND $rows AS row
MATCH (a:Person {id: row.from}), (b:Person {id: row.to})
MERGE (a)-[:KNOWS]->(b)
```

- **Batches of 500 to a few thousand rows** suit most data. A batch is held in memory, and
  a larger one costs more to repeat.
- **Use `CREATE` for a load that runs once into an empty graph.** Create other indexes and
  constraints afterwards. A constraint adds work to every row, and an index is built once
  when it is first needed.
- **Use `MERGE` with a uniqueness constraint** if the load may be repeated.
- **To change or delete many existing rows**, use
  [`CALL { } IN TRANSACTIONS`](./cypher-support-clauses.md#call---in-transactions).

If a batch breaks a constraint, the data has a duplicate, lacks a required property or holds one of another type. The
message names the label and the property.

## LOAD CSV

The server reads a CSV file and makes a row of each record. Set the folder first, with
[`[load_csv] dir`](../reference/configuration-limits.md#load_csv), and grant the role `IMPORT` on the graph. The file of
namespace 1 of realm 1 lies in `dir/1/1/`.

```cypher
LOAD CSV WITH HEADERS FROM 'file:///people.csv' AS row
MERGE (p:Person {id: row.id}) SET p.name = row.name, p.born = toInteger(row.born)
```

- **Only people you trust should be able to write in that folder**, because a statement can read every file in it.
- Give the folder a place of its own. The server refuses to start if it is, holds or lies in the folder of the configuration, of the
  data or of the keys.
- `WITH HEADERS` makes `row` a map by the first record. Without it, `row` is a list.
- **Every field is a string.** Convert it, as `toInteger` does here. An empty field is null, and a quoted empty one is `''`.
- `FIELDTERMINATOR ';'` after the name parts fields by another character.
- With headers, a record with fewer fields leaves the rest null. Fields beyond the headers are left out.
- `linenumber()` is the record of the row, counted from 1 with the header, and `file()` the file as the statement names
  it. Name them before a `WITH` that gathers: `WITH row, linenumber() AS line`.
- The text must be UTF-8. A record holds at most 16 MiB and 16,384 fields.
- The rows stand in memory at once. For a large file, write in batches with
  [`CALL { } IN TRANSACTIONS`](./cypher-support-clauses.md#call---in-transactions).

The rules are Neo4j's but for two: text that is not UTF-8 is refused, and `file()` never tells where the files lie on
the server.

## What does not exist

- **No importer that writes storage files directly.** `engram-server import` uses the
  ordinary durable write path.
- **No coordination between parallel loaders.** Plan for one loader and one server.

See the [Roadmap](../roadmap.md).

## Next

- [Durability and recovery](./durability.md): what each storage mode survives.
- [Paged mode](../architecture/paged-mode.md): serving a graph larger than memory.

## In the source

| what | where |
|---|---|
| Import from a file | [`crates/engram-server/src/dataset.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/dataset.rs) |
| Bulk ingest | [`crates/engram-graph/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/lib.rs): `set_bulk_ingest` |
| A loader over Bolt | [`crates/engram-bench/src/bin/snbload.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/bin/snbload.rs) |
