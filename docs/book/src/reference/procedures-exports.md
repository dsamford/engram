# Export procedures

These procedures take a label's nodes, or a relationship type's relationships, out of the graph under your
session's grants and keys. Return them as rows for a client, or write them to a file on the server. To export
from a directory no server has open, see [Datasets](../using/datasets.md).

```cypher
CREATE (a:Person {name: 'Ada', city: 'London'})-[:KNOWS {since: 1833}]->(b:Person {name: 'Charles'});
CALL engram.export.nodes('Person', {properties: ['name']})
YIELD id, elementId, labels, properties
RETURN id, properties;
```

| procedure | result | right needed |
|---|---|---|
| [`engram.export.nodes`](#engramexportnodes) | rows, in the clear | `READ` |
| [`engram.export.relationships`](#engramexportrelationships) | rows, in the clear | `READ` |
| [`engram.export.file`](#engramexportfile) | a file on the server, sealed unless you ask otherwise | `READ` and `EXPORT` on the graph, and on every other graph the statement reads through `USE NAMESPACE` |

## What an export contains

Each node is read as `RETURN n` reads it, and each relationship as `RETURN r` does.

| your session | the export |
|---|---|
| holds `DECRYPT` on an encrypted property | contains it, decrypted |
| does not | leaves it out |
| may not see a node, or an end of a relationship | leaves that row out |
| may not read a property | leaves it out of every row, and does not name it as withheld |
| may not read the label, or see the relationship type | is refused |
| is granted some labels, and exports another | contains only the nodes that also carry a granted label |

Every export is on the audit trail as a data access. The record names the label or `[:TYPE]`, the number of
rows, where they went and the encrypted properties that left decrypted. See
[Security posture](../using/security-access.md#exports).

## `engram.export.nodes`

`engram.export.nodes(label, [options]) YIELD id, elementId, labels, properties`

One row per node, in id order. The only option is `properties`, a list of the properties to keep.

## `engram.export.relationships`

`engram.export.relationships(type, [options]) YIELD id, elementId, type, startId, endId, properties`

```cypher
CALL engram.export.relationships('KNOWS', {properties: ['since']})
YIELD id, elementId, type, startId, endId, properties
RETURN startId, endId, properties;
```

One row per relationship, in id order. The only option is `properties`.

> Both of these build the whole result in memory before the first row is returned, and are held to the
> statement's row budget. For a large label use `engram.export.file`.

## `engram.export.file`

`engram.export.file(label, file, [options]) YIELD file, rows, sealed, keyId, decrypted, withheld`

These examples need an [export directory](configuration-limits.md#export), and the sealed ones need a store that is
encrypted at rest:

```cypher
CALL engram.export.file('Person', 'people.sealed') YIELD file, rows, keyId
RETURN file, rows, keyId
```

```cypher
CALL engram.export.file('Person', 'people.jsonl', {cleartext: true, properties: ['name', 'city']})
YIELD file, rows
RETURN file, rows
```

```cypher
CALL engram.export.file('Person', 'people.parquet.sealed', {format: 'parquet'}) YIELD file, rows
RETURN file, rows
```

```cypher
CALL engram.export.file('KNOWS', 'knows.sealed', {relationships: true}) YIELD file, rows
RETURN file, rows
```

`file` is a plain name in the export directory: letters, digits, `.`, `-` and `_`, at most 200 characters, not
starting or ending with `.`, and not a Windows device name such as `NUL`. A path is refused, and so is the name of a file that exists. The call is refused when
no export directory is configured.

| option | default | meaning |
|---|---|---|
| `properties` | all | keep only these properties |
| `cleartext` | `false` | `true` writes the file in the clear |
| `relationships` | `false` | `true` reads the first argument as a relationship type |
| `format` | `'jsonl'` | `'jsonl'`, one JSON object per row, or `'parquet'` |

| column | meaning |
|---|---|
| `file` | the file written |
| `rows` | how many nodes or relationships |
| `sealed` | whether it is sealed |
| `keyId` | the key it is sealed under: realm, namespace and generation. Null for a cleartext file |
| `decrypted` | the encrypted properties it holds decrypted |
| `withheld` | the encrypted properties left out because you do not hold `DECRYPT` |

### Sealed files

A file is sealed under the graph's own key, at its realm's current generation. Each record is bound to the
file, its place and its kind. Read it with the server's keys:

```sh
engram-server open-export people.sealed --config engram.toml
engram-server open-export people.parquet.sealed --config engram.toml --out people.parquet
```

The first prints JSON lines. `--out` writes what it opened to a new file, and is how a Parquet export is opened. The
file may not be in a data directory those keys serve, and is refused where other accounts could read it.

The configuration must have a `[keys]` section. If it has none, the server uses the keystore generated beside its data
directory, so name that directory too: add `--data-dir DIR`, for a paged directory as well.

 A file that was changed, cut short or assembled from
others is refused. Destroying the realm's keys or dropping the namespace makes its sealed exports unreadable.
A store that is not encrypted at rest has no key to seal with, and refuses a sealed export.

### Cleartext files

`{cleartext: true}` is refused when `properties` names an encrypted property you cannot decrypt, or one you may
not read. Under `profile = "production"` it is a weakened default, reported in the log and on the audit record.

### Formats

- **JSON lines.** A header line, one object per row, and an end line that counts the rows. A node has its id,
  element id, labels and properties. A relationship has its id, element id, type, the ids of its two ends and
  its properties.
- **Parquet.** One row per node with the columns `id`, `element_id` and `labels`, or per relationship with
  `id`, `element_id`, `type`, `start_id` and `end_id`, then one column per property, typed by every value it
  holds. It is Snappy-compressed, and the header is in the file's metadata under `engram.export`. A property
  with the same name as one of the fixed columns is refused: use JSON lines, or leave it out with
  `properties`.

The header names the label or type, the properties you asked for, and the encrypted properties the file holds
decrypted and leaves out.

### Memory and failures

A file export reads and writes in parts, never the whole label, and is not held to the row budget. A Parquet
export reads the label twice, first to type the columns and then to write row groups of 8,192. If a value
written between the two reads does not fit its column, the export is refused. An export that is refused or
fails part way removes its file.

Exporting a relationship type uses a list of the type's relationships, about 28 bytes each and 60 while it is
built. The list is kept for the next reader until one of them changes. When it would not fit the statement's
share of the row budget, or in a transaction that has written, the export walks every relationship of the
graph instead.

## In the source

| What | Where |
|---|---|
| the export walk, scopes and options | [`crates/engram-graph/src/export.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/export.rs): `ExportOptions`, `export_to_client`, `export_to_file` |
| files, sealing and Parquet | [`crates/engram-server/src/export.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/export.rs): `sink_for`, `open_sealed_export` |
| tests | [`an_export_is_a_statement_under_its_principals_keys_and_grants.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/an_export_is_a_statement_under_its_principals_keys_and_grants.rs), [`an_export_to_the_client_is_held_to_the_row_budget.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/an_export_to_the_client_is_held_to_the_row_budget.rs) |
