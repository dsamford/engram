# C API functions

This page lists every function of the C API, the option keys, the reports and the value encoding. Learn the
interface from [The C API](./c-api.md) first. The header, `engram.h`, has the full contract of each function.

| looking for | go to |
|---|---|
| a function | [Functions](#functions) |
| an option key | [Options](#options) |
| a report name | [Reports](#reports) |
| how values are encoded | [Value encoding](#value-encoding) |
| when the interface may change | [Stability](#stability) |

## Functions

There are 124. To keep the tables readable:

- `*` marks an argument the function writes to.
- An input or output pointer stands for the pointer and its length. In C you pass both.
- `error_out`, the last argument of most functions, is not shown. It may always be null. The library's own
  queries, the error accessors and the functions that free or close a handle do not take one, except
  `engram_log_set_callback` and `engram_database_close`.

### The library

Never take `error_out`, except the last.

| function | arguments | what it does |
|---|---|---|
| `engram_abi_version` | none | returns the ABI version, `(major << 16) \| minor`. The one function that returns no status |
| `engram_library_version` | `version*` | the library's version as text |
| `engram_status_name` | `status, name*` | a status's short name, such as `busy` |
| `engram_status_category` | `status, category*` | a status's `ENGRAM_CATEGORY_*` |
| `engram_library_live_handles` | `count*` | how many handles are not yet freed. 0 at the end means no leak |
| `engram_library_counter` | `which, value*` | one `ENGRAM_COUNTER_*`: panics caught, stale handles, busy refusals, log lines dropped, handles issued |
| `engram_log_set_callback` | `callback, user, min_level` | sends log lines at or above `min_level` to your function, or back to standard error when it is null |

### Errors

Read an error from any thread, and free it.

| function | arguments | what it does |
|---|---|---|
| `engram_error_code` | `error, code*` | its `ENGRAM_ERR_*` |
| `engram_error_category` | `error, category*` | its `ENGRAM_CATEGORY_*` |
| `engram_error_message` | `error, message*` | its message, for a person |
| `engram_error_status` | `error, status*` | the Neo4j status, or empty for a failure of the library's own |
| `engram_error_retry_after_ms` | `error, has_retry_after*, milliseconds*` | how long to wait before a retry, when it says |
| `engram_error_retryable` | `error, retryable*` | 1 if running the same thing again can work |
| `engram_error_free` | `error` | frees it |

### Options

See [the option keys](#options).

| function | arguments | what it does |
|---|---|---|
| `engram_options_new` | `options_out*` | new options: in memory, no authentication, every setting at its default |
| `engram_options_set` | `options, key, value` | sets one key. An unknown key or a bad value is refused here |
| `engram_options_add_embed_provider` | `options, spec, key_kind, key` | names an [embedding service](./c-api.md#turn-text-into-vectors) whose key you hold in memory. `key_kind` is an `ENGRAM_EMBED_KEY_*` |
| `engram_options_set_embedder` | `options, name, space, dimension, callback, user` | gives `ai.text.embed` a function of yours |
| `engram_options_free` | `options` | frees them. Opening a database does not |

### Databases

| function | arguments | what it does |
|---|---|---|
| `engram_database_open` | `options, database_out*` | opens a database |
| `engram_database_close` | `database, grace_ms` | closes it, waiting up to `grace_ms` for running statements |
| `engram_database_health` | `database, health*` | `ENGRAM_HEALTH_*`. Never waits |
| `engram_database_report` | `database, name, result_out*` | a [report](#reports), as a result |
| `engram_database_backup` | `database, directory, result_out*` | [backs up](./rust-api.md#back-up-a-running-database) a paged database while it runs |
| `engram_database_seal` | `database` | seals recent writes into a segment |
| `engram_database_sync` | `database` | makes the log durable now |
| `engram_database_compact` | `database` | merges segments. Refused with `ENGRAM_ERR_NOT_OFFERED` on a paged database |

### Sessions and transactions

| function | arguments | what it does |
|---|---|---|
| `engram_session_open` | `database, session_out*` | a session on the default graph, when the database does not authenticate |
| `engram_session_open_on` | `database, realm, namespace, session_out*` | the same on a graph you name |
| `engram_session_authenticate` | `database, scheme, principal, credential, has_graph, realm, namespace, session_out*` | a session logged in with `basic` or `bearer` credentials, for your own program |
| `engram_session_authenticate_from` | `database, client, scheme, principal, credential, has_graph, realm, namespace, session_out*` | the same for a client you relay, named by a label of 1 to 256 bytes. It has [no local privileges](./rust-api.md#relaying-other-peoples-logins) |
| `engram_session_close` | `session` | closes it. An open transaction is rolled back |
| `engram_session_run` | `session, statement, params, flags, result_out*` | runs one statement. `flags`: `ENGRAM_RUN_READ_ONLY`, or 0. In a transaction it must be 0 |
| `engram_session_begin` | `session, flags, as_of_bookmark` | begins a transaction. `flags`: `ENGRAM_TX_READ_ONLY`. A bookmark opens a point-in-time one |
| `engram_session_begin_after` | `session, flags, bookmarks` | begins a transaction that sees at least what `bookmarks`, an encoded list, name |
| `engram_session_set_timeout` | `session, milliseconds` | the longest each later call may run. 0 takes it away |
| `engram_session_stop` | `session, stopped*` | stops what the session runs. The one call that may be made while another runs on it |
| `engram_session_commit` | `session, bookmark*` | publishes the transaction. The bookmark may be null if you do not need it |
| `engram_session_rollback` | `session` | discards it, or ends one that a failed statement rolled back |
| `engram_session_in_transaction` | `session, in_transaction*` | 1 while a commit or rollback is owed |
| `engram_session_last_bookmark` | `session, bookmark*` | the bookmark of the last thing that finished, or empty |

### Results

| function | arguments | what it does |
|---|---|---|
| `engram_result_column_count` | `result, count*` | how many columns |
| `engram_result_column_name` | `result, index, name*` | one column's name, counting from 0 |
| `engram_result_row_count` | `result, count*` | how many rows in all |
| `engram_result_change` | `result, which, value*` | one `ENGRAM_CHANGE_*`: how many nodes, relationships, properties, labels, indexes or constraints the statement changed |
| `engram_result_set_encoding` | `result, encoding` | `ENGRAM_ENC_FULL` or `ENGRAM_ENC_COMPAT`. Before the first row only |
| `engram_result_next_row` | `result, has_row*` | moves to the next row, for `engram_read_*` |
| `engram_result_fetch` | `result, max_rows, max_bytes, chunk*, rows*` | the next rows as one encoded chunk, up to `max_rows` and `max_bytes` (0: no limit) |
| `engram_result_free` | `result` | frees it |

### Reading values

`reader` is a reader, or a result positioned on a row.

| function | arguments | what it does |
|---|---|---|
| `engram_reader_open` | `bytes, reader_out*` | a reader over encoded bytes of your own, which are copied |
| `engram_reader_free` | `reader` | frees it |
| `engram_read_kind` | `reader, kind*` | the next value's `ENGRAM_KIND_*`, or `ENGRAM_KIND_END`. Reads nothing |
| `engram_read_skip` | `reader` | steps over the next value |
| `engram_read_raw` | `reader, bytes*` | the next value's encoded bytes. For a matrix or a sparse vector |
| `engram_read_null` | `reader` | a null |
| `engram_read_bool` | `reader, value*` | a boolean |
| `engram_read_int64` | `reader, value*` | an integer |
| `engram_read_float64` | `reader, value*` | a float. An integer is refused with `ENGRAM_ERR_WRONG_KIND` |
| `engram_read_string` | `reader, text*` | a string, or a map's key |
| `engram_read_list` | `reader, count*` | enters a list. The next `count` reads are its elements |
| `engram_read_map` | `reader, count*` | enters a map. Then read a key and a value, `count` times |
| `engram_read_node` | `reader, id*` | enters a node. Then read its labels, a list, and its properties, a map |
| `engram_read_relationship` | `reader, id*, start*, end*, rel_type*` | enters a relationship. Then read its properties, a map |
| `engram_read_path` | `reader, count*` | enters a path. The next `count` reads are its nodes and relationships |
| `engram_read_peer` | `reader, realm*, namespace*` | enters an entity read from another namespace. Then read the entity |
| `engram_read_date` | `reader, days*` | days since 1970-01-01 |
| `engram_read_time` | `reader, nanoseconds*, offset_seconds*` | nanoseconds since midnight, and the offset |
| `engram_read_local_time` | `reader, nanoseconds*` | nanoseconds since midnight |
| `engram_read_datetime` | `reader, epoch_seconds*, nanoseconds*, offset_seconds*, zone*` | an instant, its offset and its named zone, if any |
| `engram_read_local_datetime` | `reader, epoch_seconds*, nanoseconds*` | a date and time without an offset |
| `engram_read_duration` | `reader, months*, days*, seconds*, nanoseconds*` | months, days, seconds and nanoseconds |
| `engram_read_vector_f32` | `reader, coordinates*, count*` | a vector as 32-bit floats. Cast the pointer to `const float *` |

### Writing values

| function | arguments | what it does |
|---|---|---|
| `engram_writer_new` | `writer_out*` | an empty writer |
| `engram_writer_reset` | `writer` | empties it for reuse |
| `engram_writer_free` | `writer` | frees it |
| `engram_writer_bytes` | `writer, bytes*` | what was written. Refused while a list or map is unfinished |
| `engram_write_null` | `writer` | a null |
| `engram_write_bool` | `writer, value` | a boolean, 1 or 0 |
| `engram_write_int64` | `writer, value` | an integer |
| `engram_write_float64` | `writer, value` | a float |
| `engram_write_string` | `writer, text` | a string, or a map's key |
| `engram_write_list` | `writer, count` | opens a list. The next `count` writes are its elements |
| `engram_write_map` | `writer, count` | opens a map. Then write a key and a value, `count` times |
| `engram_write_date` | `writer, days` | a date |
| `engram_write_time` | `writer, nanoseconds, offset_seconds` | a time with an offset |
| `engram_write_local_time` | `writer, nanoseconds` | a time without one |
| `engram_write_datetime` | `writer, epoch_seconds, nanoseconds, offset_seconds, zone` | an instant, with an offset or a named zone. With a zone, `offset_seconds` must be 0 |
| `engram_write_local_datetime` | `writer, epoch_seconds, nanoseconds` | a date and time without an offset |
| `engram_write_duration` | `writer, months, days, seconds, nanoseconds` | a duration |
| `engram_write_vector_f32` | `writer, coordinates, count` | a vector: at least one coordinate, all finite |

### Typed graph operations

Each is one statement on the session, in its transaction if one is open. `labels` is an encoded list of strings and `properties` an encoded map.

| function | arguments | what it does |
|---|---|---|
| `engram_graph_node_create` | `session, labels, properties, id*` | creates a node |
| `engram_graph_node_get` | `session, id, result_out*` | the node, in a column `n`, or no row |
| `engram_graph_node_set_properties` | `session, id, properties, found*` | sets these properties and keeps the others. Null removes one |
| `engram_graph_node_delete` | `session, id, detach, found*` | deletes a node. `detach` 1 takes its relationships too |
| `engram_graph_node_add_labels` | `session, id, labels, found*` | adds labels |
| `engram_graph_node_remove_labels` | `session, id, labels, found*` | removes labels |
| `engram_graph_relationship_create` | `session, start, rel_type, end, properties, id*` | creates a relationship |
| `engram_graph_relationship_get` | `session, id, result_out*` | the relationship, in a column `r`, or no row |
| `engram_graph_relationship_delete` | `session, id, found*` | deletes it |
| `engram_graph_neighbors` | `session, id, direction, rel_type, result_out*` | relationships in `r` and the nodes at their other ends in `m`. `direction` is an `ENGRAM_DIRECTION_*` |
| `engram_graph_find_nodes` | `session, label, property, value, result_out*` | nodes with a label whose property equals `value`, one encoded value |
| `engram_graph_count_nodes` | `session, label, count*` | how many nodes have the label. Empty: all nodes |
| `engram_graph_count_relationships` | `session, rel_type, count*` | how many relationships of the type. Empty: all |
| `engram_graph_vector_search` | `session, index, vector, dimension, k, result_out*` | the `k` nearest nodes: columns `node` and `score` |
| `engram_graph_fulltext_search` | `session, index, query, result_out*` | full-text matches: columns `node` and `score` |
| `engram_graph_call` | `session, name, arguments, result_out*` | calls a procedure. `arguments` is an encoded list, or no bytes |

### Serving

See [Serving an embedded database](./serving.md).

| function | arguments | what it does |
|---|---|---|
| `engram_database_serve` | `database, address, flags, server_out*` | starts a Bolt listener. `flags`: `ENGRAM_SERVE_ALLOW_UNAUTHENTICATED`, `ENGRAM_SERVE_ALLOW_OFF_LOOPBACK` |
| `engram_server_address` | `server, address*` | the address it is bound to |
| `engram_server_accepting` | `server, accepting*` | whether it accepts connections |
| `engram_server_weakened` | `server, result_out*` | what serving there weakens: one column, `text` |
| `engram_server_shutdown` | `server, within_ms, stopped*` | stops it. `stopped` is 0 if it had not stopped in time, and may be null |
| `engram_server_free` | `server` | frees the handle. This does **not** stop the listener |

### Offline tools

The reports of these functions have columns that 0.3.1 had not: a backup and its check end with `sealed`, `authenticated` and
`keys_unasked` (how many of its keys could not be had, so that what is under them was not checked), and a restore with the last
two. Read columns by name.

On a directory no database has open, except `engram_backup` and `engram_backup_with`. The `_with` forms take the keys from the
`security` options. See [the Rust tools](./rust-api.md#offline-tools) for the rules.

| function | arguments | what it does |
|---|---|---|
| `engram_backup` | `data_dir, out, result_out*` | backs up a durable database to a file |
| `engram_verify_backup` | `backup, result_out*` | checks a backup |
| `engram_restore` | `backup, data_dir, has_as_of, as_of, result_out*` | restores into an empty directory. With `has_as_of` 1, up to that commit timestamp |
| `engram_restore_paged` | `options, backup, paged_dir, wal_dir, has_as_of, as_of, accept_unproved, result_out*` | restores a paged database's backup |
| `engram_backup_with` | `options, data_dir, out, result_out*` | `engram_backup` for an encrypted database |
| `engram_verify_backup_with` | `options, backup, result_out*` | `engram_verify_backup`, proving the backup with the keys |
| `engram_restore_with` | `options, backup, data_dir, has_as_of, as_of, accept_unproved, result_out*` | `engram_restore` for an encrypted database. `accept_unproved` 1 takes an unencrypted backup |
| `engram_export` | `data_dir, out, label, properties, has_as_of, as_of, format, result_out*` | writes a label's nodes to a file. `format` is an `ENGRAM_FORMAT_*`, and `properties` an encoded list or no bytes |
| `engram_import` | `data_dir, input, label, plaintext, result_out*` | loads such a file as nodes |
| `engram_export_with` | `options, data_dir, out, label, properties, has_as_of, as_of, format, result_out*` | `engram_export` for an encrypted directory. Reads only the `security` keys of `options` |
| `engram_import_with` | `options, data_dir, input, label, plaintext, result_out*` | `engram_import` for an encrypted directory |
| `engram_hash_password` | `password, verifier*, capacity, verifier_len*` | a local account's verifier, written into **your** buffer. If it is too small, `verifier_len` says how much is needed |

## Options

Set these with `engram_options_set`. Keys and values are text.

| key | value | default |
|---|---|---|
| `storage` | `memory`, `durable` or `paged` | `memory` |
| `path` | the data directory. Required for `durable` and `paged` | none |
| `cache_bytes` | the block cache's size. Required for `paged`, and refused otherwise | none |
| `security` | `off`, `defaults`, `file` or `toml` | `off` |
| `security.file` | the configuration file, for `security = file` | none |
| `security.toml` | the configuration's text, for `security = toml` | none |
| `default_graph.realm`, `default_graph.namespace` | the graph of a session that names none | `1`, `1` |
| `embed_provider` | an [embedding service](../reference/cli.md#embedding-providers), as `--embed-provider` takes it | none |
| `embed_builtin`, or `embed_builtin_own` with `embed_builtin_length` | a folder with a model for the [built-in embedder](../using/operations-built-in-embedder.md) | none |
| `on_fatal` | `poison`, or `abort` to end the process when the disk fails | `poison` |
| `handoff_spin` | how often a call looks for its reply before its thread sleeps | 4,000 |
| any engine setting, such as `workers` or `row_budget` | its value | the engine's |

A key that does not exist is refused when you set it, with `ENGRAM_ERR_UNKNOWN_OPTION` and the closest name.
Keys that do not fit together, such as a `path` with `storage = memory`, are refused by `engram_database_open`
with `ENGRAM_ERR_BAD_OPTION_VALUE`, before anything is opened. A key set twice keeps the last value.

## Reports

`engram_database_report` returns one of these as a result:

| name | columns |
|---|---|
| `settings` | `name`, `value`, `asked`: every setting in force, and what you asked for, or null |
| `counters` | `name`, `value`: counters without labels |
| `metrics` | `text`: every counter as one Prometheus text |
| `store` | `segments`, `tail_versions`, `durable_seq` |
| `memory` | `adjacency_tables`, `adjacency_bytes`, `memberships`, `membership_bytes`, `range_indexes`, `range_index_bytes`, `prop_columns`, `prop_column_bytes`, `builds_in_flight`, `build_bytes_reserved` |
| `threads` | `name` |
| `graphs` | `realm`, `namespace` |
| `open_report` | `kind`, `text`: `notice` for what the open did, `weakened` for a default you have weakened |

Any other name is refused, and the message lists these.

## Value encoding

Parameters, rows and the bytes that readers and writers handle share one encoding, **Engram Value Encoding 1**.
Its syntax is PackStream version 2, [Bolt's encoding](../reference/bolt-types.md), so a decoder for Bolt reads
most of it. The header specifies it byte by byte. With readers and writers you never need to know it.

Choose how a result is encoded before you read its first row:

| encoding | what you get |
|---|---|
| `ENGRAM_ENC_FULL`, the default | every value as it is |
| `ENGRAM_ENC_COMPAT` | exactly the bytes a Bolt 5 driver receives. Use it to pass rows to a driver's own decoder |

The full encoding adds five structures for what Bolt cannot carry:

| tag | value | in `ENGRAM_ENC_COMPAT` |
|---|---|---|
| `E0` | path | a list of its elements |
| `E1` | an entity from another namespace | the entity, without its realm |
| `E2` | a datetime with a named zone | without its offset |
| `E3` | matrix | a list of lists of floats |
| `E4` | sparse vector | a map from term to weight |

A `VECTOR` is Bolt 6's `Vector` in the full encoding, and a list of numbers in the other.

### What you pass in

Values you pass in are held to the rules of a Bolt server:

- A node, relationship or path is refused with `ENGRAM_ERR_TYPE`. Pass its id.
- A temporal value [out of bounds](../reference/bolt-types.md#dates-and-times-have-bounds) is refused with
  `ENGRAM_ERR_ARGUMENT` when the statement runs. The writer does not check it.
- A value nested deeper than 62 levels, or a statement larger than `max_message_bytes`, is refused with
  `ENGRAM_ERR_INVALID_ARGUMENT`. The session goes on.

### Depth, for a decoder of your own

No value nests deeper than `ENGRAM_MAX_DEPTH`, 64. A chunk from `engram_result_fetch` puts two lists around each
value, so a recursive decoder must be safe to 66 levels. A row that holds a deeper value fails the one call that
reaches it with `ENGRAM_ERR_NOT_SUPPORTED`, and the next call continues after it.

## Stability

The ABI has a version of its own, `ENGRAM_ABI_MAJOR.ENGRAM_ABI_MINOR`, now 0.2. Compare the major number of
`engram_abi_version()` with your header's before you call anything else, and check that the library's minor
number is at least your header's.

| change | needs |
|---|---|
| a new function or constant | a higher minor version |
| a function removed, or its signature changed | a higher major version |
| an error code changed or removed | never happens |

While the major version is 0, any release may change it.

`cargo xtask capi-abi` checks this. It rebuilds the header and the snapshot
`crates/engram-capi/abi/abi-0.txt` from the source and fails on any unrecorded difference. Parameter names are
part of a signature, so that two arguments of one type cannot be swapped unnoticed. A rename must be declared
with `--bless --renamed old=new`. On Windows and Linux, a test also compares the built library's exports with
the header.

## In the source

| What | Where |
|---|---|
| the header, generated from the source | [`crates/engram-capi/include/engram.h`](https://github.com/dsamford/engram/blob/main/crates/engram-capi/include/engram.h) |
| the exported functions, and all of the library's `unsafe` code | [`crates/engram-capi/src/ffi/mod.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-capi/src/ffi/mod.rs) and its siblings |
| option keys | [`crates/engram-capi/src/safe/options.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-capi/src/safe/options.rs): `OptionsState` |
| the recorded ABI | [`crates/engram-capi/abi/abi-0.txt`](https://github.com/dsamford/engram/blob/main/crates/engram-capi/abi/abi-0.txt) |
| tests | [`a_c_program_can_drive_every_exported_function.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-capi/tests/a_c_program_can_drive_every_exported_function.rs) |
