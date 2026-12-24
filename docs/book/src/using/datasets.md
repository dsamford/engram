# Datasets: Parquet and Arrow

Move one label's nodes out to a **Parquet** or **Arrow IPC** file, and load such a file back.
Use it for an evaluation set frozen at a point in time, a training set with its embeddings, or
a handoff to pandas, Polars, DuckDB or Spark.

There are two ways out:

| | offline: `engram-server export` | from a running server: `engram.export.file` |
|---|---|---|
| reads | the log in a `--data-dir` | the graph, as a statement of your session |
| safe beside a running server | yes. With `--config`, stop the server that uses the same keys first | it is the server |
| encrypted properties | left out | included if your session holds `DECRYPT` |
| relationships | no | yes |
| the file | in the clear | encrypted, unless you ask for cleartext |
| memory | holds the whole export | holds one batch |
| a paged store | no | yes |

## Export offline

```sh
engram-server export --data-dir /var/lib/engram --label Document --out docs.parquet
```

```sh
engram-server export --data-dir /var/lib/engram --label Document --out docs.arrow \
    --format arrow --props title,embedding --as-of 18400
```

**It is one consistent snapshot.** The tool reads the log without opening it for writing. With
`--as-of TS` you get the graph as it stood at that commit timestamp, the moment that a
[point-in-time read](../reference/procedures-snapshots.md) of it sees. If a history purge
has removed that moment, the export is refused.

The file is written with Snappy compression, in groups of 8,192 rows.

### Columns

There is one row for each node, in node-id order: `id`, `element_id`, `labels` (a list of
strings), and then a column for each property. `--props` picks the properties. A missing
property is null.

A property that is itself called `id`, `element_id` or `labels` is refused by name, because the
column would appear twice. Leave it out with `--props`.

A column's type comes from every value in it:

| values | column |
|---|---|
| integers | `Int64` |
| numbers, at least one a float | `Float64` |
| strings | `Utf8` |
| booleans | `Boolean` |
| lists of numbers, all one length | `FixedSizeList<Float32>`, ready for a vector library |
| lists of numbers of different lengths | `List<Float64>` |
| anything else: temporal values, mixed types | `Utf8`, as JSON |

A label that no node has is not an error: you get a file with no rows.

`FixedSizeList<Float32>` keeps 32 bits of each number. In one batch of 8,192 rows, a text column
may hold at most 2 GiB and a list column at most 2,147,483,647 numbers. Past that the export is
refused, naming the column.

### A directory encrypted at rest

A server encrypts a new data directory by default, so you usually need the keys. Pass the
server's configuration file:

```sh
engram-server export --data-dir /var/lib/engram --config engram.toml \
    --label Document --out docs.parquet
```

- **The output is not encrypted.** It is a new file that only its owner may read. It is never
  written over an existing file, and never inside a data directory those keys serve.
- The export is recorded on the [audit trail](../reference/configuration.md) before anything is
  written. If the trail refuses the record, nothing is exported. With no `[audit] dir`, the trail
  is the one beside the data directory.
- The tool holds the key table while it runs. **Stop the server that uses these keys first.**
- A property [encrypted as a column](encryption-columns.md#column-encryption) is left out.
- With no `[keys]` in the file, the tool uses the keystore generated beside the directory.

Without `--config`, such a directory is refused, because its contents would end up unencrypted. The
tool recognises one by its marker file, by its key table, or by its data files, so deleting the
marker does not help. An empty directory whose keys are kept somewhere else can be recognised only
with `--config`. If encryption was being turned on and did not finish, the refusal says so. Start
the server with its keys to finish it. Do not put the marker back by hand.

A program that embeds Engram does the same with `tools::export_with`, or `engram_export_with` in the
C API. See [Embedding](../embedding/overview.md).

## From a running server

```cypher
CALL engram.export.file('Document', 'docs.sealed', {format: 'parquet'})
```

The file goes into the server's [export directory](../reference/configuration.md). The call needs the
`EXPORT` grant on the graph.

By default **the file is encrypted with the graph's own key**. Someone who holds the keys opens it,
on the audit trail, into a new file that only its owner may read, and never inside a data directory
those keys serve:

```sh
engram-server open-export /var/lib/engram-exports/docs.sealed --config engram.toml --out docs.parquet
```

If the configuration file has no `[keys]`, the keys are in the keystore generated beside the data
directory: add `--data-dir /var/lib/engram`. The output must be a new file that others cannot read. It is
refused in a directory that would leave it open to them.

| option | effect |
|---|---|
| `format: 'parquet'` | the columns above. Without it, JSON lines |
| `relationships: true` | the first argument is a relationship type. Columns are `id`, `element_id`, `type`, `start_id`, `end_id` and the properties |
| `properties: [...]` | only these |
| `cleartext: true` | not encrypted. Refused if it names a property your session cannot decrypt |

- An encrypted property is included, decrypted, only if your session holds `DECRYPT` on it.
  Otherwise it is left out. A property your session may not read is no column of the file.
- A property named like one of the row's own columns is refused by name. JSON lines keep it.
- What was exported is recorded in the Parquet file's metadata, under `engram.export`.
- The label is read twice, to find the column types and then to write. The server holds one batch at
  a time, and the call is not held to the row budget. If a value changes type between the two reads,
  the file is given up. Export again.
- A file that fails part way is removed.

See [`engram.export.file`](../reference/procedures-exports.md#engramexportfile) and
[Exports](security-access.md#exports).

## Import

```sh
engram-server import --data-dir /var/lib/engram-new --config engram.toml \
    --label Document --in docs.parquet
```

Each row becomes a node with the label, and each column a property. The file may come from Engram,
pyarrow or pandas. Parquet and Arrow are told apart by their contents.

| column | what happens |
|---|---|
| integers, floats, strings, booleans | a property |
| `FixedSizeList` or `List` of numbers | a list property, which a vector index can read |
| null | no property |
| `id` | not loaded |
| `element_id`, as strings | kept as the node's [imported identity](./imported-identity.md), unless it is Engram's own `n:<id>`. Two rows with one id refuse the batch |
| `labels`, a list of strings | not loaded. Every node gets the label from `--label` |
| any other type | the import is refused by name before it writes anything |

**Export and import do not bring every value back as it was.** The file has fewer types than the graph,
and the import keeps what the file holds:

| the property was | after export and import |
|---|---|
| a date, a time, a datetime or a duration | a string of JSON text, with its quotes: `"2026-01-01"` |
| any value in a column of mixed types | a string of JSON text, even where it was a number |
| a list of integers | a list of floats |
| a list of floats, where all lists have one length | the same, rounded to 32 bits |

To move a graph without loss, use [backup and restore](./backup-restore.md).

**An import is not safe to repeat.** It only creates nodes, so a second run makes a second copy of each. If
the file carries imported identities, the second run is refused instead.

**Do not import a relationship file.** A file made with `relationships: true` is not refused. It makes one
node for each relationship, with `type`, `start_id` and `end_id` as properties.

**It is durable.** Each batch of 8,192 rows is a committed transaction, on the log before the next
is read. If it stops half way, the batches already committed stay. It takes the directory's lock, so
it refuses while a server is using the directory.

### Encryption

| directory | with `--config` | without |
|---|---|---|
| encrypted at rest | nodes are written encrypted | refused |
| empty | encrypted first, as a server's first start would do, unless you add `--plaintext` or the file sets `at_rest = false` | refused, unless you add `--plaintext` |
| holds unencrypted data | written unencrypted | written unencrypted |

**`--plaintext` on an empty directory has a lasting effect.** Every server then serves that directory
unencrypted, unless someone [turns encryption on](encryption-migration.md#turning-it-on-for-an-existing-directory).

The tool holds the key table while it runs, so stop the server that uses these keys first. The library
has `tools::import_with`, and the C API `engram_import_with`.

## What it does not do

- Export or import relationships offline.
- Export an encrypted property offline.
- Export a paged store offline.
- Carry a vector index. The embedding arrives as a list property, and the index over it is built as
  usual.

## In the source

| what | where |
|---|---|
| Offline export and import | [`crates/engram-server/src/dataset.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/dataset.rs): `DATASET_BATCH_ROWS`, `DatasetError` |
| Export from a server, `open-export` | [`crates/engram-server/src/export.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/export.rs), [`crates/engram-graph/src/export.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/export.rs) |
| Tests | [`crates/engram-server/tests/a_key_holder_exports_and_imports_a_sealed_directory_offline.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/a_key_holder_exports_and_imports_a_sealed_directory_offline.rs), [`crates/engram-server/tests/a_parquet_file_export_holds_one_row_group_at_a_time.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/a_parquet_file_export_holds_one_row_group_at_a_time.rs) |
