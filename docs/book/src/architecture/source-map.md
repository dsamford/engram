# Source map

This page leads from a topic to the code that implements it. Use the first table when you want to change something, and
[Everything a change touches](#everything-a-change-touches) for the ten most common changes. Use the tables after them when
you want to read about something. Paths and symbol names are checked. There are no line numbers,
because they change: search for the symbol.

The layout is regular. `crates/<name>/src` is the code and `crates/<name>/tests` holds its integration tests, one
file for each behaviour, named as a sentence. Searching the test names for a word is often the fastest way to find what
is promised.

## To change X, start at Y

| To change | Start at | Then |
|---|---|---|
| Cypher syntax | [`crates/engram-cypher/src/token.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/token.rs), [`crates/engram-cypher/src/clause.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/clause.rs), [`crates/engram-cypher/src/parser.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/parser.rs) | The statement types in `stmt.rs` and `ast.rs`; `EXPLAIN`'s names in `engram-graph/src/explain.rs` |
| A scalar function | [`crates/engram-cypher/src/eval.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/eval.rs): `call_function_uncharged`, the registry | [The whole list](#everything-a-change-touches) |
| An aggregate | [`crates/engram-graph/src/interp.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp.rs): `AggState`, `SiteAcc`, `extract_aggregates` | `batch.rs` and `pipeline.rs`, which fold the same states |
| Clause behaviour | [`crates/engram-graph/src/interp.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp.rs): `run_single` | The recognisers: do they still decline what they should? |
| Where a path starts | [`crates/engram-graph/src/interp.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp.rs): `plan_seed`, `anchor_attempts` | `EXPLAIN` reads the same list |
| A columnar fast path | [`crates/engram-graph/src/pipeline.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/pipeline.rs): `plan_and_run_columnar` | A test that compares it with the general path |
| A procedure | [`crates/engram-proc/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-proc/src/lib.rs): `CATALOG`, `ProcedureSignature` | [`crates/engram-graph/src/interp.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp.rs): `call_procedure`. [The whole list](#everything-a-change-touches) |
| A graph algorithm | [`crates/engram-graph/src/algo/kernels.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/algo/kernels.rs) | `run.rs`, `proc.rs` and the catalogue |
| An index or constraint | [`crates/engram-graph/src/schema.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/schema.rs): `apply_schema` | The structure's own file; `reclaim.rs`; its sidecar. For a new kind, [the whole list](#everything-a-change-touches) |
| What a commit checks | [`crates/engram-store/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/lib.rs): `commit_reporting_noting` | [`crates/engram-graph/src/precision.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/precision.rs) |
| A record of the write-ahead log | [`crates/engram-log/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-log/src/lib.rs): `RoutingHeader`, `Op` | [The whole list](#everything-a-change-touches) |
| An on-disk format | [`crates/engram-store/src/sst.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/sst.rs), [`crates/engram-log/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-log/src/lib.rs), [`crates/engram-key/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-key/src/lib.rs) | [ADR-001](../development/adr-001-on-disk-formats.md) and the fuzz targets first |
| A Bolt message or error code | [`crates/engram-bolt/src/server.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/server.rs): `handle`, `statement_failure_code`, `FAILURE_CODES` | The library's codes in `engram/src/error.rs`. [The whole list](#everything-a-change-touches) |
| A server flag | [`crates/engram-server/src/main.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/main.rs) | `ServerConfig`, [`crates/engram-server/src/levers.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/levers.rs), `reference/cli.md`. [The whole list](#everything-a-change-touches) |
| A configuration file key | [`crates/engram-server/src/config.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/config.rs): `SecurityConfig` | [The whole list](#everything-a-change-touches) |
| An administrative statement | [`crates/engram-cypher/src/admin.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/admin.rs): `AdminCmd` | [`crates/engram-server/src/admin.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/admin.rs) |
| A right or a role | [`crates/engram-authz/src/model.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-authz/src/model.rs) | Where it is enforced: `engram-bolt/src/session.rs`, `engram-graph/src/access.rs` |
| A metric | [`crates/engram-server/src/metrics.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/metrics.rs): `metrics`, `render` | [The whole list](#everything-a-change-touches) |
| A rewrite of a statement | [`crates/engram-graph/src/interp.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp.rs): `run_single` | [The whole list](#everything-a-change-touches), and [Rewrites](./query-path-rewrites.md) |
| A lock | [`crates/engram-store/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/lib.rs): `StoreInner`, `LogGuard` | [The order of locks](./concurrency-locks.md#the-order), and [the whole list](#everything-a-change-touches) |
| A background thread | [`crates/engram-server/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/lib.rs): `boot` | [Threads](./concurrency-threads.md) |
| The library's API | [`crates/engram/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/src/lib.rs) | The C interface, and `cargo xtask capi-abi` |
| A gate | [`xtask/src/main.rs`](https://github.com/dsamford/engram/blob/main/xtask/src/main.rs) | Its canary in `xtask/canaries/` |

## Everything a change touches

Ten common changes, each with every place to edit, in order, and the check that fails when one is missed. Every change also needs
a test of its own. `cargo xtask d3` also asks that each `counted!` or `sometimes!` you add is
[declared by a subsystem](../development/gates-subsystems.md) of the same crate.

### A scalar function

1. An arm in `call_function_uncharged` in
   [`crates/engram-cypher/src/eval.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/eval.rs).
   The validator finds the name there by itself.
2. If its result can be much larger than its arguments, `charge_before_building` in the same file.
3. The lists that say what a function does with an encrypted value: `ENTITY_FREE_FNS`, `CARRYING_FNS`, `ORDERING_FNS`,
   `DEDUPLICATING_FNS` in
   [`crates/engram-graph/src/columns.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/columns.rs).
   A function in none of them is treated as one that may return a node.
4. If it reads only its arguments, `GRAIN_FUNCTIONS` in
   [`crates/engram-graph/src/interp.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp.rs).
5. If two calls can differ, `calls_nondeterministic` in
   [`crates/engram-cypher/src/ast.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/ast.rs)
   and the places in `interp.rs` that name `randomuuid`.
6. [Functions](../using/cypher-support-functions.md).

**What catches an omission:** `cargo xtask hygiene`, for a call that is not charged. Nothing checks steps 3 to 6. Do
not edit `typecheck/measured.rs`: it is generated.

### A procedure

1. An entry in `CATALOG` in
   [`crates/engram-proc/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-proc/src/lib.rs), in
   order of its name, with its columns, its mode, its scope and which properties it reads.
2. An arm in `call_procedure` in
   [`crates/engram-graph/src/interp.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp.rs).
3. A test in
   [`every_procedure_answers_through_the_library.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/tests/every_procedure_answers_through_the_library.rs).
4. A row in `xtask/surfaces.txt` that names the test.
5. The [procedures](../reference/procedures.md) pages.

**What catches an omission:** [`a_procedure_catalogue_entry_is_sorted_and_has_outputs.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-proc/tests/a_procedure_catalogue_entry_is_sorted_and_has_outputs.rs),
[`every_grant_is_enforced_or_refused.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/tests/every_grant_is_enforced_or_refused.rs),
`cargo xtask docs`.

### A metric

1. A `pub static` counter in the `counters` module of the crate that counts.
2. An entry in `metrics` in
   [`crates/engram-server/src/metrics.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/metrics.rs)
   (`counter!` or `gauge!`), or a series in `render` if it has labels.
3. The table in [Counters and observability](../reference/observability.md).

**What catches an omission:** [`every_counter_is_exported.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/every_counter_is_exported.rs),
for a counter that is not exported.

### A configuration file key

1. A field in the section's struct in
   [`crates/engram-server/src/config.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/config.rs),
   with its default.
2. The checked form of the section (`SecurityConfig` and the structs it holds), filled from it.
3. The listing of the effective configuration in the same file, which is what the digest covers.
4. The code that uses it.
5. A row in `xtask/surfaces.txt`.
6. The section's page under [The configuration file](../reference/configuration.md).

**What catches an omission:** `cargo xtask docs`, for steps 5 and 6. An unknown key is refused at boot.

### A server flag

1. A field in `ServerConfig` and its `Default` in
   [`crates/engram-server/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/lib.rs).
2. A row in
   [`crates/engram-server/src/levers.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/levers.rs),
   or in its `NOT_LEVERS` with a reason.
3. If it switches the graph, a `set_…` function on `Graph`, called where `boot` sets up a graph, and handed on in
   `lend_limits`, in the graph's `lib.rs`.
4. The parser and the `--help` text in
   [`crates/engram-server/src/main.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/main.rs).
5. [Server CLI](../reference/cli.md) and [ServerConfig](../reference/server-config.md).
6. For a flag that does its work and exits, a row in `xtask/surfaces.txt`.

**What catches an omission:** [`every_setting_is_a_lever_or_is_named_as_not_one.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/every_setting_is_a_lever_or_is_named_as_not_one.rs),
[`every_lever_is_reachable_from_the_server.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/every_lever_is_reachable_from_the_server.rs),
`cargo xtask docs`.

### An error code

1. Over Bolt: `statement_failure_code` and the sorted list `FAILURE_CODES` in
   [`crates/engram-bolt/src/server.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/server.rs).
2. [Errors](../reference/errors-conditions.md).
3. In the library: the table from Bolt codes to library codes, `ErrorCode` and `ErrorCode::ALL` in
   [`crates/engram/src/error.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/src/error.rs).
4. [Library errors](../reference/library-errors.md).
5. In C: `cargo xtask capi-abi --bless` writes the generated header and adds the code to `abi/error-codes.txt`. A
   number is never reused.

**What catches an omission:** [`every_statement_error_a_client_can_provoke_is_sent_with_its_code.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/every_statement_error_a_client_can_provoke_is_sent_with_its_code.rs),
[`every_error_code_is_in_the_reference_with_its_number.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/tests/every_error_code_is_in_the_reference_with_its_number.rs),
`cargo xtask capi-abi`.

### An index kind

1. The statement: `SchemaCmd` in
   [`crates/engram-cypher/src/stmt.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/stmt.rs)
   and its parser in
   [`crates/engram-cypher/src/clause.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/clause.rs).
2. Its rights, in
   [`crates/engram-graph/src/access.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/access.rs).
3. `IndexDef`, `apply_schema`, `show_schema` and `DROP`, in
   [`crates/engram-graph/src/schema.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/schema.rs).
4. The structure in a file of its own, held by the rule in
   [`crates/engram-graph/src/derived.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/derived.rs).
5. Its warm-up and its place in `MemoryReport`, in
   [`crates/engram-graph/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/lib.rs).
6. What it gives back, in
   [`crates/engram-graph/src/reclaim.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/reclaim.rs).
7. Its file, if it has one, in
   [`crates/engram-graph/src/retrieval_sidecar.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/retrieval_sidecar.rs).
8. Who uses it: a procedure, or a seed in `plan_seed`.
9. The plan's name for it, in
   [`crates/engram-graph/src/explain.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/explain.rs).
10. The check that no index is declared over an encrypted property, in
    [`crates/engram-graph/src/columns.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/columns.rs).

**What catches an omission:** The compiler, for each `match` on `SchemaCmd` and `IndexDef`. `sparse_index.rs` is the
smallest complete example.

### A record of the write-ahead log

1. `Op`, `RoutingHeader` and the format version, in
   [`crates/engram-log/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-log/src/lib.rs). A new
   kind of key usually serves without a new `Op`: add it in
   [`crates/engram-key/src/kind.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-key/src/kind.rs), in
   the protected block if it holds a user's value.
2. Replay, in
   [`crates/engram-store/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/lib.rs)
   (`recover_with`, `apply_replicated`), and
   [`crates/engram-store/src/replica.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/replica.rs).
3. The readers of the log: the change feed,
   [`crates/engram-graph/src/cdc.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/cdc.rs),
   and backups,
   [`crates/engram-server/src/backup.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/backup.rs).
4. The fuzz targets `wal_replay` and `log_header_decode`.
5. [The log's format](./commit-log-format.md) and [ADR-001](../development/adr-001-on-disk-formats.md).

**What catches an omission:** [`chain.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-log/tests/chain.rs)
holds the bytes of the chain;
[`encoding.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-key/tests/encoding.rs) the bytes of a key.
An older build must refuse the new version, not skip it.

### A lock

1. Its place in [the order](./concurrency-locks.md#the-order).
2. The rule that no key is fetched under a store latch.
3. A checkpoint for the stop flag, if a holder can wait long.

**What catches an omission:** [`a_key_miss_never_waits_under_a_store_lock.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/a_key_miss_never_waits_under_a_store_lock.rs)
and
[`validation_cost_under_the_log_latch.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/validation_cost_under_the_log_latch.rs).
Nothing checks the order: review does.

### A rewrite of a statement

1. The function, and its call in `run_single` in
   [`crates/engram-graph/src/interp.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp.rs):
   before `try_recognisers` for every path, after it for the general path. A rewrite only for the pipeline goes in
   `plan_and_run_columnar` in
   [`crates/engram-graph/src/pipeline.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/pipeline.rs).
2. A switch on `Graph`, as for a flag, if you want to compare.
3. [Rewrites](./query-path-rewrites.md).

**What catches an omission:** [`a_name_read_only_inside_a_subquery_survives_every_rewrite.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_name_read_only_inside_a_subquery_survives_every_rewrite.rs),
[`the_columnar_lane_answers_a_subquery_as_the_general_path_does.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/the_columnar_lane_answers_a_subquery_as_the_general_path_does.rs)
and the [TCK](../development/testing-conformance.md). `EXPLAIN` reads the statement as written, so a rewrite does not
show there.

## The very large files

Four files hold far more than one topic each: `interp.rs` and `lib.rs` in `engram-graph`, and `lib.rs` in `engram-server` and in
`engram-store`. [The very large files](./source-map-large-files.md)
says what each region holds, by symbol name.

## Protocol and sessions

Read [Request lifecycle](./request-lifecycle.md) and [Bolt](../reference/bolt.md).

| Topic | Where | Tests |
|---|---|---|
| Message state machine, statements, transactions, retry, error codes | [`crates/engram-bolt/src/server.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/server.rs): `BoltServer`, `handle`, `run_untimed` | [`wire.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/tests/wire.rs), [`hostile.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/tests/hostile.rs) |
| PackStream values and structures | [`crates/engram-bolt/src/packstream.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/packstream.rs): `Pack`, `decode_client_value` | [`wire.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/tests/wire.rs), [`a_parameters_type_is_the_same_on_both_sides_of_the_wire.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/tests/a_parameters_type_is_the_same_on_both_sides_of_the_wire.rs) |
| What an authenticating session needs | [`crates/engram-bolt/src/session.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/session.rs): `SessionSecurity`, `AuditSink`, `BookmarkKey` | [`an_authenticating_session.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/tests/an_authenticating_session.rs) |
| Running statements, stopping one, lane classes | [`crates/engram-bolt/src/statements.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/statements.rs): `StatementRegistry`, `StopReason`, `LaneClass` | [`a_running_statement_is_stopped_from_outside_its_worker.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/a_running_statement_is_stopped_from_outside_its_worker.rs) |
| Results not yet pulled | [`crates/engram-bolt/src/results.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/results.rs): `ResultLedger` | [`a_principals_unpulled_results_are_held_to_its_allowance.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/a_principals_unpulled_results_are_held_to_its_allowance.rs) |
| Statements in log lines | [`crates/engram-bolt/src/statement_log.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/statement_log.rs): `StatementLine` | [`no_statement_text_reaches_a_log_line.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/no_statement_text_reaches_a_log_line.rs) |
| The server's settings told to a client | [`crates/engram-bolt/src/serving.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/serving.rs) | |
| Counters, wire types, exports | [`crates/engram-bolt/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/lib.rs): `BoltWire` | |
| A small client for tests and tools | [`crates/engram-bolt/src/client.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/client.rs) | [`the_client_reads_its_replies_buffered.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/tests/the_client_reads_its_replies_buffered.rs) |

## The server

Read [Concurrency](./concurrency.md) and [Operations](../using/operations.md).

| Topic | Where | Tests |
|---|---|---|
| Boot, workers, queue, flusher, background threads | [`crates/engram-server/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/lib.rs): `boot`, `Dispatch`, `ServerConfig` | [`group_commit.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/group_commit.rs), [`a_short_statement_is_not_held_behind_a_long_one.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/a_short_statement_is_not_held_behind_a_long_one.rs) |
| The program: flags and commands | [`crates/engram-server/src/main.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/main.rs) | [`the_binary_refuses_an_argument_it_does_not_take.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/the_binary_refuses_an_argument_it_does_not_take.rs) |
| A database as a value | [`crates/engram-server/src/host.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/host.rs): `Host`, `Connection`, `ServerHandle` | [`a_stopped_database_releases_its_port_its_threads_and_its_data.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/a_stopped_database_releases_its_port_its_threads_and_its_data.rs) |
| Threads, stop, durability policy | [`crates/engram-server/src/control.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/control.rs): `Control`, `FatalPolicy` | [`every_thread_is_started_through_the_control_or_is_named_here.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/every_thread_is_started_through_the_control_or_is_named_here.rs) |
| Graphs held open | [`crates/engram-server/src/resident.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/resident.rs): `Resident` | [`the_resolver_graph_cache_is_bounded.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/the_resolver_graph_cache_is_bounded.rs) |
| TLS and certificates | [`crates/engram-server/src/tls.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/tls.rs): `server_config`, `start_reloader` | [`bolt_over_tls.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/bolt_over_tls.rs) |
| Memory governor and reclaim | [`crates/engram-server/src/memory_reclaim.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/memory_reclaim.rs): `GovernorState`, `Reclaimer` | [`past_the_reclaim_line_statements_go_before_the_structures.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/past_the_reclaim_line_statements_go_before_the_structures.rs) |
| Reading the process's memory and CPUs | [`crates/engram-server/src/process_memory.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/process_memory.rs), [`crates/engram-server/src/process_cpus.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/process_cpus.rs), [`crates/engram-server/src/cpu_time.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/cpu_time.rs) | [`the_default_memory_ceiling_is_the_hosts.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/the_default_memory_ceiling_is_the_hosts.rs) |
| Stop signals, exit codes, Windows service and console | [`crates/engram-server/src/process.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/process.rs), [`crates/engram-server/src/service.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/service.rs), [`crates/engram-server/src/console.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/console.rs) | [`a_terminated_server_leaves_no_lock_and_restarts_cleanly.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/a_terminated_server_leaves_no_lock_and_restarts_cleanly.rs) |
| Results still to be written to a socket | [`crates/engram-server/src/unwritten.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/unwritten.rs) | |

## Configuration and command line

Read [The configuration file](../reference/configuration.md), [ServerConfig](../reference/server-config.md) and
[Server CLI](../reference/cli.md).

| Topic | Where | Tests |
|---|---|---|
| The configuration file, profiles, weakened defaults | [`crates/engram-server/src/config.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/config.rs): `SecurityConfig`, `Profile` | [`the_configuration_file.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/the_configuration_file.rs) |
| Every setting by name | [`crates/engram-server/src/levers.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/levers.rs) | [`every_setting_is_a_lever_or_is_named_as_not_one.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/every_setting_is_a_lever_or_is_named_as_not_one.rs) |
| Defaults, and the switches a server passes to its graphs | [`crates/engram-server/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/lib.rs): `ServerConfig`, `BootFacts` | [`every_lever_is_reachable_from_the_server.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/every_lever_is_reachable_from_the_server.rs) |
| Arguments of the commands | [`crates/engram-server/src/command_line.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/command_line.rs) | [`the_command_like_flags_do_their_work_and_exit.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/the_command_like_flags_do_their_work_and_exit.rs) |

## Authentication and authorization

Read [Security posture](../using/security.md) and [Administration](../using/administration.md).

| Topic | Where | Tests |
|---|---|---|
| Local accounts, certificates, the chain of authenticators | [`crates/engram-authz/src/authn.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-authz/src/authn.rs): `Authenticator` | [`authenticators.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-authz/tests/authenticators.rs) |
| OpenID Connect | [`crates/engram-oidc/src/authenticator.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-oidc/src/authenticator.rs): `OidcAuthenticator`, [`crates/engram-oidc/src/claims.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-oidc/src/claims.rs) | [`tokens.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-oidc/tests/tokens.rs) |
| Principals and credentials | [`crates/engram-authz/src/identity.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-authz/src/identity.rs): `Principal`, `PeerCert` | |
| Grants, actions, built-in roles | [`crates/engram-authz/src/model.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-authz/src/model.rs) | [`the_policy_model.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-authz/tests/the_policy_model.rs) |
| A session's compiled policy | [`crates/engram-authz/src/policy.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-authz/src/policy.rs): `PolicySnapshot`, `SessionPolicy` | [`revocation_is_bounded.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-authz/tests/revocation_is_bounded.rs) |
| Rows of the security catalogue, second approval | [`crates/engram-authz/src/catalogue.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-authz/src/catalogue.rs) | [`the_catalogue.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-authz/tests/the_catalogue.rs) |
| Rate limits | [`crates/engram-authz/src/limit.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-authz/src/limit.rs): `LimitSeam` | [`the_limits.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-authz/tests/the_limits.rs) |
| Login throttling | [`crates/engram-authz/src/throttle.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-authz/src/throttle.rs) | [`throttling.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-authz/tests/throttling.rs) |
| The server's use of them | [`crates/engram-server/src/auth.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/auth.rs), [`crates/engram-server/src/auth_pool.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/auth_pool.rs): `AuthPool` | [`authentication_over_the_wire.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/authentication_over_the_wire.rs) |
| Administrative statements: grammar | [`crates/engram-cypher/src/admin.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/admin.rs): `AdminCmd` | [`administrative_statements.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/tests/administrative_statements.rs) |
| Administrative statements: execution | [`crates/engram-server/src/admin.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/admin.rs), [`crates/engram-server/src/admin/columns.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/admin/columns.rs) | [`administration_over_the_wire.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/administration_over_the_wire.rs) |
| What a restricted session may see in a graph | [`crates/engram-graph/src/access.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/access.rs): `AccessScope`, `enforce` | [`authorization_below_the_statement_over_the_wire.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/authorization_below_the_statement_over_the_wire.rs) |
| Reading another namespace | [`crates/engram-graph/src/federation.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/federation.rs) | [`reading_another_namespace.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/reading_another_namespace.rs) |
| Which keys a thread may touch | [`crates/engram-store/src/key_view.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/key_view.rs): `KeyView`, [`crates/engram-graph/src/statement_view.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/statement_view.rs) | [`a_misrouted_statement_reads_nothing_of_another_namespace.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_misrouted_statement_reads_nothing_of_another_namespace.rs) |

## Audit

Read [Security audit](../using/security-audit.md).

| Topic | Where | Tests |
|---|---|---|
| The chain and its beacons | [`crates/engram-audit/src/log.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-audit/src/log.rs) | [`the_audit_chain.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-audit/tests/the_audit_chain.rs) |
| What a record may hold | [`crates/engram-audit/src/record.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-audit/src/record.rs): `AuditEvent`, `StatementDigest` | |
| Pseudonyms and erasure | [`crates/engram-audit/src/subjects.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-audit/src/subjects.rs): `Pseudonym` | [`an_erasure_by_statement_pseudonymises_its_subject_and_the_chain_verifies.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/an_erasure_by_statement_pseudonymises_its_subject_and_the_chain_verifies.rs) |
| Export formats | [`crates/engram-audit/src/export.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-audit/src/export.rs) | |
| The server's trail, exporters, shares | [`crates/engram-server/src/audit.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/audit.rs): `AuditHandle` | [`the_audit_trail.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/the_audit_trail.rs) |

## Encryption and keys

Read [The key ring and the keystore](./seams-key-ring.md) and [Encryption](../using/encryption.md).

| Topic | Where | Tests |
|---|---|---|
| Sealing | [`crates/engram-crypto/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-crypto/src/lib.rs): `Sealer`, `SealedBytes`, `Dek` | [`seal.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-crypto/tests/seal.rs) |
| Tenant keys, rotation, destruction | [`crates/engram-crypto/src/keyring.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-crypto/src/keyring.rs): `KeyRing`, `Custodian` | [`keyring.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-crypto/tests/keyring.rs) |
| Column modes, bookmarks | [`crates/engram-crypto/src/column.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-crypto/src/column.rs), [`crates/engram-crypto/src/bookmark.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-crypto/src/bookmark.rs) | [`column_modes.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-crypto/tests/column_modes.rs), [`bookmark.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-crypto/tests/bookmark.rs) |
| Root keys and unlock sources | [`crates/engram-keystore/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-keystore/src/lib.rs): `Keystore` | [`keystore.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-keystore/tests/keystore.rs) |
| The key table's file | [`crates/engram-keystore/src/table.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-keystore/src/table.rs): `FileKeyTable` | [`file_key_table.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-keystore/tests/file_key_table.rs) |
| Windows file permissions | [`crates/engram-keystore/src/windows.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-keystore/src/windows.rs) | |
| Keystore commands | [`crates/engram-server/src/keystore.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/keystore.rs) | [`root_rotation_and_unlock_changes_are_reachable.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/root_rotation_and_unlock_changes_are_reachable.rs) |
| OpenBao | [`crates/engram-bao/src/client.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bao/src/client.rs), [`crates/engram-bao/src/transit.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bao/src/transit.rs), [`crates/engram-bao/src/pki.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bao/src/pki.rs), [`crates/engram-server/src/bao.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/bao.rs) | [`openbao.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bao/tests/openbao.rs) |
| Sealing what the store writes | [`crates/engram-store/src/at_rest.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/at_rest.rs): `AtRest` | [`encryption_at_rest.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/encryption_at_rest.rs) |
| The server's decision to seal, rotation schedules | [`crates/engram-server/src/at_rest.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/at_rest.rs) | [`a_sealed_data_directory_cannot_be_served_in_plaintext.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/a_sealed_data_directory_cannot_be_served_in_plaintext.rs) |
| Encrypted columns in queries | [`crates/engram-graph/src/columns.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/columns.rs): `check_query`, `ColumnCrypto` | [`column_encryption.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/column_encryption.rs) |

## Parsing and expressions

Read [The query path](./query-path.md) and [Cypher support](../using/cypher-support.md).

| Topic | Where | Tests |
|---|---|---|
| Lexer | [`crates/engram-cypher/src/token.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/token.rs): `tokenize` | [`hostile.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/tests/hostile.rs) |
| Expression parser and syntax tree | [`crates/engram-cypher/src/parser.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/parser.rs), [`crates/engram-cypher/src/ast.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/ast.rs): `Expr` | [`expressions.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/tests/expressions.rs) |
| Clauses and statements | [`crates/engram-cypher/src/clause.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/clause.rs): `parse_any`, [`crates/engram-cypher/src/stmt.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/stmt.rs): `Clause`, `Stmt` | [`statements.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/tests/statements.rs) |
| Stack budget | [`crates/engram-cypher/src/stack.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/stack.rs) | [`a_statement_past_the_stack_budget_is_refused_by_name.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/tests/a_statement_past_the_stack_budget_is_refused_by_name.rs) |
| Statement cache | [`crates/engram-cypher/src/cache.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/cache.rs): `StatementCache` | [`a_shred_lets_go_of_the_statements_each_worker_parsed.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/a_shred_lets_go_of_the_statements_each_worker_parsed.rs) |
| Evaluation and functions | [`crates/engram-cypher/src/eval.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/eval.rs): `eval_with`, `GraphHooks` | [`expressions.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/tests/expressions.rs), [`the_six_comparisons_are_decided_in_one_place.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/tests/the_six_comparisons_are_decided_in_one_place.rs) |
| Values and three-valued logic | [`crates/engram-cypher/src/value.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/value.rs): `Value`, `Truth` | [`numbers_sort_by_a_total_order.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/tests/numbers_sort_by_a_total_order.rs) |
| Dates, times, durations | [`crates/engram-cypher/src/temporal.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/temporal.rs) | [`temporal.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/tests/temporal.rs) |
| Type predicates and the type check | [`crates/engram-cypher/src/types.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/types.rs), [`crates/engram-cypher/src/typecheck/mod.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/typecheck/mod.rs) | [`the_type_check_refuses_only_what_neo4j_refuses.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/tests/the_type_check_refuses_only_what_neo4j_refuses.rs) |
| A row's variables, a statement's free names, JSON | [`crates/engram-cypher/src/bindings.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/bindings.rs), [`crates/engram-cypher/src/reads.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/reads.rs), [`crates/engram-cypher/src/json.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/json.rs) | |
| Regular expressions | [`crates/engram-cypher/src/regex/mod.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/regex/mod.rs), [`crates/engram-cypher/src/regex/prefilter.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/regex/prefilter.rs) | [`a_trigram_query_is_never_narrower_than_the_regex.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/tests/a_trigram_query_is_never_narrower_than_the_regex.rs) |

## Planning and execution

Read [The planner](./planner.md) and [The query path](./query-path.md).

| Topic | Where | Tests |
|---|---|---|
| Statements, clauses, matching, writes, grouping | [`crates/engram-graph/src/interp.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp.rs) | [`baseline.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-tck/tests/baseline.rs) |
| Columnar aggregates and projections | [`crates/engram-graph/src/batch.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/batch.rs) | [`columnar_agg_batch.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/columnar_agg_batch.rs) |
| The batch pipeline, joins, count fold | [`crates/engram-graph/src/pipeline.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/pipeline.rs): `DataChunk` | [`parallel_expand.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/parallel_expand.rs), [`parallel_fold_is_byte_identical.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/parallel_fold_is_byte_identical.rs), [`match_fusion.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/match_fusion.rs) |
| Column-at-a-time filters, hop top-k | [`crates/engram-graph/src/vectorized.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/vectorized.rs): `eval_column` | [`vectorized_topk.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/vectorized_topk.rs) |
| Row estimates and sketches | [`crates/engram-graph/src/cardinality.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/cardinality.rs), [`crates/engram-graph/src/statistics.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/statistics.rs) | [`hop_estimate_samples_deterministically.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/hop_estimate_samples_deterministically.rs), [`property_statistics_price_patterns_without_changing_answers.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/property_statistics_price_patterns_without_changing_answers.rs) |
| `EXPLAIN` and `PROFILE` | [`crates/engram-graph/src/explain.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/explain.rs): `describe` | [`explain_describes_a_statement_without_running_it.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/explain_describes_a_statement_without_running_it.rs) |
| Where a read makes a node or relationship value | [`crates/engram-graph/src/materialise.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/materialise.rs) | |
| Positions handed to a client (snapshots, change-feed cursors) | [`crates/engram-graph/src/positions.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/positions.rs) | |
| Memo keys inside a statement | [`crates/engram-graph/src/site.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/site.rs) | [`a_statements_memos_are_keyed_by_what_a_site_says_in_its_run.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_statements_memos_are_keyed_by_what_a_site_says_in_its_run.rs) |
| Predicates a transaction read | [`crates/engram-graph/src/precision.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/precision.rs) | [`precision_locking.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/precision_locking.rs) |
| Counting what a statement changed | [`crates/engram-graph/src/counts.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/counts.rs) | [`a_statement_counts_what_it_changed_as_neo4j_does.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_statement_counts_what_it_changed_as_neo4j_does.rs) |
| The procedure catalogue, `YIELD` | [`crates/engram-proc/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-proc/src/lib.rs), [`crates/engram-graph/src/procbind.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/procbind.rs) | [`a_procedure_catalogue_entry_is_sorted_and_has_outputs.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-proc/tests/a_procedure_catalogue_entry_is_sorted_and_has_outputs.rs), [`every_procedure_answers_through_the_library.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/tests/every_procedure_answers_through_the_library.rs) |
| Algorithms | [`crates/engram-graph/src/algo/kernels.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/algo/kernels.rs), [`crates/engram-graph/src/algo/graph.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/algo/graph.rs), [`crates/engram-graph/src/algo/proc.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/algo/proc.rs), [`crates/engram-graph/src/algo/run.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/algo/run.rs) | [`graphalytics_kernels_against_the_published_oracles.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/graphalytics_kernels_against_the_published_oracles.rs), [`graphalytics_pagerank_and_sssp_oracles.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/graphalytics_pagerank_and_sssp_oracles.rs), [`graphalytics_cdlp_against_the_published_oracle.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/graphalytics_cdlp_against_the_published_oracle.rs) |

## Memory inside a statement and a graph

Read [Tuning](../reference/tuning.md).

| Topic | Where | Tests |
|---|---|---|
| Bytes a statement holds, shares, refusals | [`crates/engram-graph/src/stmt_memory.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/stmt_memory.rs) | [`a_statement_past_its_memory_bound_is_refused_by_name.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_statement_past_its_memory_bound_is_refused_by_name.rs) |
| Room for building a structure | [`crates/engram-graph/src/build_budget.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/build_budget.rs) | [`a_running_statements_index_builds_share_one_budget_under_the_memory_ceiling.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_running_statements_index_builds_share_one_budget_under_the_memory_ceiling.rs) |
| What a graph gives back | [`crates/engram-graph/src/reclaim.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/reclaim.rs) | [`reclaim_lets_go_of_speed_never_of_answers.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/reclaim_lets_go_of_speed_never_of_answers.rs) |

## Indexes and derived structures

Read [Derived structures](./derived-structures.md) and [Indexes](./indexes.md).

| Topic | Where | Tests |
|---|---|---|
| The rule for every derived structure | [`crates/engram-graph/src/derived.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/derived.rs): `Slot`, `Snapshot`, `ChangeLog` | [`a_session_reads_its_own_commit_in_every_cached_structure.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_session_reads_its_own_commit_in_every_cached_structure.rs), [`a_structure_kept_across_a_commit_that_records_late_answers_as_the_records.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_structure_kept_across_a_commit_that_records_late_answers_as_the_records.rs) |
| Memberships, adjacency tables, range indexes, property columns | [`crates/engram-graph/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/lib.rs): `members_at_token`, `AdjTable`, `Ranged`, `PropColumnCache` | [`adjacency_repair_differential.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/adjacency_repair_differential.rs), [`a_range_index_catches_up_by_key.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_range_index_catches_up_by_key.rs), [`property_column_cache.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/property_column_cache.rs) |
| Schema, constraints, full-text and vector procedures | [`crates/engram-graph/src/schema.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/schema.rs): `apply_schema`, `show_schema` | [`a_constraint_is_built_online.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_constraint_is_built_online.rs) |
| Constraint markers | [`crates/engram-graph/src/constraint_key.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/constraint_key.rs) | [`constraint_markers.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/constraint_markers.rs) |
| Range index structure | [`crates/engram-store/src/index.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/index.rs): `RangeIndex` | [`index.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/index.rs) |
| Vector index | [`crates/engram-graph/src/vector_index.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/vector_index.rs), [`crates/engram-graph/src/hnsw.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/hnsw.rs), [`crates/engram-store/src/vector.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/vector.rs) | [`a_vector_index_is_a_derived_structure.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_vector_index_is_a_derived_structure.rs) |
| Full-text index and its tokens | [`crates/engram-store/src/term.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/term.rs), [`crates/engram-store/src/text.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/text.rs) | [`a_bm25_scored_index_ranks_a_rare_term_above_a_common_one.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_bm25_scored_index_ranks_a_rare_term_above_a_common_one.rs) |
| Trigram index | [`crates/engram-store/src/trigram.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/trigram.rs) | [`a_trigram_seeded_regex_returns_the_same_rows_as_a_scan.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_trigram_seeded_regex_returns_the_same_rows_as_a_scan.rs) |
| Sparse index, hybrid search | [`crates/engram-graph/src/sparse_index.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/sparse_index.rs), [`crates/engram-graph/src/hybrid.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/hybrid.rs) | [`a_sparse_index_searches_learned_sparse_vectors_exactly.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_sparse_index_searches_learned_sparse_vectors_exactly.rs), [`a_hybrid_search_fuses_as_the_application_does.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_hybrid_search_fuses_as_the_application_does.rs) |
| Embedding providers | [`crates/engram-graph/src/embed.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/embed.rs), [`crates/engram-server/src/embed.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/embed.rs) | [`an_embedding_provider_is_called_through_the_graph.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/an_embedding_provider_is_called_through_the_graph.rs) |
| The built-in embedder | [`crates/engram-server/src/built_in.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/built_in.rs), [`crates/engram-embed`](https://github.com/dsamford/engram/blob/main/crates/engram-embed/src/lib.rs) | [`the_built_in_embedder_is_off_until_a_folder_is_named.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/the_built_in_embedder_is_off_until_a_folder_is_named.rs) |
| Point index | [`crates/engram-graph/src/point_index.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/point_index.rs) | [`a_point_index_answers_as_the_walk_of_the_label_does.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_point_index_answers_as_the_walk_of_the_label_does.rs) |
| Structures built during compaction | [`crates/engram-graph/src/merge_derived.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/merge_derived.rs) | [`demoted_adjacency_rebuild.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/demoted_adjacency_rebuild.rs) |
| Sidecar files | [`crates/engram-graph/src/derived_sidecar.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/derived_sidecar.rs), [`crates/engram-graph/src/retrieval_sidecar.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/retrieval_sidecar.rs), [`crates/engram-store/src/index_carry.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/index_carry.rs) | [`a_derived_sidecar_renamed_to_another_graph_is_refused.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_derived_sidecar_renamed_to_another_graph_is_refused.rs) |

## Storage and the log

Read [The storage engine](./storage-engine.md), [Paged mode](./paged-mode.md), [Key encoding](./key-encoding.md) and
[The commit log](./commit-log.md).

| Topic | Where | Tests |
|---|---|---|
| The store: get, put, scan, commit, seal, compact, recover | [`crates/engram-store/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/lib.rs): `Store`, `Transaction` | [`store.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/store.rs), [`txn.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/txn.rs) |
| The tail | [`crates/engram-store/src/tail.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/tail.rs): `ShardedTail` | [`visibility_race.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/visibility_race.rs) |
| Segments in memory | [`crates/engram-store/src/segment.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/segment.rs): `Segment` | [`seal.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/seal.rs) |
| Segment files and the block cache | [`crates/engram-store/src/sst.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/sst.rs), [`crates/engram-store/src/paged.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/paged.rs): `PagedSegment`, `BlockCache` | [`paged_wal.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/paged_wal.rs) |
| Paged compaction | [`crates/engram-store/src/compact_paged.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/compact_paged.rs) | [`compact_paged.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/compact_paged.rs) |
| Key filters, sampled cache returns | [`crates/engram-store/src/key_filter.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/key_filter.rs), [`crates/engram-store/src/block_returns.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/block_returns.rs) | [`a_point_read_touches_only_the_segments_that_hold_its_key.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/a_point_read_touches_only_the_segments_that_hold_its_key.rs) |
| Records and columns inside segments | [`crates/engram-store/src/record.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/record.rs), [`crates/engram-store/src/columnar.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/columnar.rs) | [`record.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/record.rs) |
| Adjacency rows | [`crates/engram-store/src/adjacency.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/adjacency.rs) | [`adjacency.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/adjacency.rs) |
| Namespaces shared between tenants | [`crates/engram-store/src/overlay.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/overlay.rs): `NamespaceRegistry` | [`overlay.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/overlay.rs) |
| Replication and point-in-time recovery | [`crates/engram-store/src/replica.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/replica.rs): `Replica` | [`replica.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/replica.rs) |
| The directory lock | [`crates/engram-store/src/dirlock.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/dirlock.rs): `DirLock` | |
| Bulk writes beside the log | [`crates/engram-store/src/bulk.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/bulk.rs) | [`a_spill_syncs_once_and_a_compaction_is_paced.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/a_spill_syncs_once_and_a_compaction_is_paced.rs) |
| The write-ahead log | [`crates/engram-log/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-log/src/lib.rs): `CommitLog` | [`chain.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-log/tests/chain.rs) |
| Where the log lives, what it has released | [`crates/engram-log/src/placement.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-log/src/placement.rs), [`crates/engram-log/src/released.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-log/src/released.rs), [`crates/engram-log/src/point.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-log/src/point.rs), [`crates/engram-log/src/window.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-log/src/window.rs) | [`truncate.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-log/tests/truncate.rs), [`a_paged_log_kept_apart_is_found_again_and_never_left_behind.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/tests/a_paged_log_kept_apart_is_found_again_and_never_left_behind.rs) |
| Key layout, kinds, value tags | [`crates/engram-key/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-key/src/lib.rs), [`crates/engram-key/src/kind.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-key/src/kind.rs), [`crates/engram-key/src/value.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-key/src/value.rs) | [`encoding.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-key/tests/encoding.rs) |

## Moving data

| Topic | Where | Page | Tests |
|---|---|---|---|
| Change feed | [`crates/engram-graph/src/cdc.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/cdc.rs) | [Procedures](../reference/procedures.md) | [`a_change_feed_reports_each_committed_change_once.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_change_feed_reports_each_committed_change_once.rs) |
| Applying another engine's writes once | [`crates/engram-graph/src/follower.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/follower.rs) | [Procedures](../reference/procedures.md) | [`a_follower_replay_applies_once.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/a_follower_replay_applies_once.rs) |
| Imported ids | [`crates/engram-graph/src/identity.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/identity.rs), [`crates/engram-graph/src/identity_cache.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/identity_cache.rs) | [Imported identity](../using/imported-identity.md) | [`an_imported_identity_is_the_nodes_element_id.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/an_imported_identity_is_the_nodes_element_id.rs) |
| Exports by statement | [`crates/engram-graph/src/export.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/export.rs), [`crates/engram-server/src/export.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/export.rs) | [Datasets](../using/datasets.md) | [`an_export_is_a_statement_under_its_principals_keys_and_grants.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/an_export_is_a_statement_under_its_principals_keys_and_grants.rs) |
| Parquet and Arrow files | [`crates/engram-server/src/dataset.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/dataset.rs) | [Datasets](../using/datasets.md) | [`a_dataset_round_trips_through_parquet_and_arrow.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/a_dataset_round_trips_through_parquet_and_arrow.rs) |
| Backup and restore | [`crates/engram-server/src/backup.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/backup.rs), [`crates/engram-server/src/paged_backup.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/paged_backup.rs) | [Durability](../using/durability.md) | [`a_paged_store_is_backed_up_online_and_restored_whole.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/a_paged_store_is_backed_up_online_and_restored_whole.rs) |

## Metrics and logs

Read [Counters and observability](../reference/observability.md).

| Topic | Where | Tests |
|---|---|---|
| Prometheus metrics | [`crates/engram-server/src/metrics.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/metrics.rs) | [`every_counter_is_exported.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/every_counter_is_exported.rs) |
| Where a statement's time goes | [`crates/engram-server/src/statement_times.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/statement_times.rs) | [`a_slow_statement_is_named_by_its_phases_and_never_its_literals.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/a_slow_statement_is_named_by_its_phases_and_never_its_literals.rs) |
| Counter and memory lines | [`crates/engram-server/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/lib.rs): `counters_line`, `memory_line_with` | [`the_memory_lines_figures_are_its_gauges.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/the_memory_lines_figures_are_its_gauges.rs) |
| Trace, counters, events, the log | [`crates/engram-observe/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-observe/src/lib.rs): `Trace`, `Subsystem`, [`crates/engram-observe/src/log.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-observe/src/log.rs), [`crates/engram-observe/src/client_text.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-observe/src/client_text.rs) | [`d3.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-observe/tests/d3.rs) |

## The library and the C interface

Read [Embedding Engram](../embedding/overview.md).

| Topic | Where | Tests |
|---|---|---|
| Open, use, close | [`crates/engram/src/database.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/src/database.rs): `Database`, [`crates/engram/src/options.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/src/options.rs): `Options` | [`a_closed_database_releases_its_directory_and_keeps_what_was_acknowledged.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/tests/a_closed_database_releases_its_directory_and_keeps_what_was_acknowledged.rs) |
| Sessions and transactions | [`crates/engram/src/session.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/src/session.rs): `Session`, `Transaction` | [`a_session_runs_statements_and_reads_what_they_return.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/tests/a_session_runs_statements_and_reads_what_they_return.rs) |
| Values and rows | [`crates/engram/src/value.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/src/value.rs): `Value`, `Param`, [`crates/engram/src/rows.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/src/rows.rs): `Rows` | |
| Error codes | [`crates/engram/src/error.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/src/error.rs) | [`every_error_code_is_in_the_reference_with_its_number.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/tests/every_error_code_is_in_the_reference_with_its_number.rs) |
| Operations without Cypher | [`crates/engram/src/graph.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/src/graph.rs) | [`typed_graph_operations_do_what_their_statements_do.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/tests/typed_graph_operations_do_what_their_statements_do.rs) |
| Upkeep, offline tools, serving | [`crates/engram/src/admin.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/src/admin.rs), [`crates/engram/src/tools.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/src/tools.rs), [`crates/engram/src/server.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/src/server.rs) | [`the_operators_tools_run_as_functions_on_a_directory.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/tests/the_operators_tools_run_as_functions_on_a_directory.rs) |
| C: exported functions | [`crates/engram-capi/src/ffi/exports_read.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-capi/src/ffi/exports_read.rs), [`crates/engram-capi/src/ffi/exports_graph.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-capi/src/ffi/exports_graph.rs) and the other `exports_*` files | [`the_library_exports_exactly_what_the_header_declares.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-capi/tests/the_library_exports_exactly_what_the_header_declares.rs) |
| C: handles, panics, results | [`crates/engram-capi/src/safe/handles.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-capi/src/safe/handles.rs), [`crates/engram-capi/src/safe/guard.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-capi/src/safe/guard.rs), [`crates/engram-capi/src/safe/results.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-capi/src/safe/results.rs) | [`a_freed_handle_is_refused_not_dereferenced.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-capi/tests/a_freed_handle_is_refused_not_dereferenced.rs), [`a_panic_inside_a_call_returns_a_code_and_breaks_only_its_object.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-capi/src/ffi/a_panic_inside_a_call_returns_a_code_and_breaks_only_its_object.rs), [`a_result_is_read_by_chunk_or_by_cursor_and_not_both.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-capi/tests/a_result_is_read_by_chunk_or_by_cursor_and_not_both.rs) |
| C: the value encoding | [`crates/engram-capi/src/safe/eve.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-capi/src/safe/eve.rs), [`crates/engram-capi/src/safe/reader.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-capi/src/safe/reader.rs), [`crates/engram-capi/src/safe/writer.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-capi/src/safe/writer.rs) | [`every_value_survives_the_full_encoding.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-capi/tests/every_value_survives_the_full_encoding.rs) |

## Simulation, conformance, gates and benchmarks

| Topic | Where | Page |
|---|---|---|
| The simulation | [`crates/engram-sim/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-sim/src/lib.rs): `run_seed`, `sweep` | [Deterministic simulation](../development/simulation.md) |
| Its executor | [`crates/engram-runtime/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-runtime/src/lib.rs): `Shard` | [Deterministic simulation](../development/simulation.md) |
| The openCypher TCK | [`crates/engram-tck/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-tck/src/lib.rs) | [Testing](../development/testing.md) |
| TLS for tests | [`crates/engram-test-tls/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-test-tls/src/lib.rs) | [Testing](../development/testing.md) |
| Fuzz targets | [`fuzz/fuzz_targets`](https://github.com/dsamford/engram/blob/main/fuzz/fuzz_targets) | [Testing](../development/testing.md) |
| The gate runner; `d3`, `c-deps`, `msrv`, `determinism` | [`xtask/src/main.rs`](https://github.com/dsamford/engram/blob/main/xtask/src/main.rs) | [The gates](../development/gates.md) |
| Types that must not compile; tests over TLS | [`xtask/src/hygiene.rs`](https://github.com/dsamford/engram/blob/main/xtask/src/hygiene.rs), [`xtask/src/plaintext_tests.rs`](https://github.com/dsamford/engram/blob/main/xtask/src/plaintext_tests.rs) | [The gates](../development/gates.md) |
| The documentation gate | [`xtask/src/docs.rs`](https://github.com/dsamford/engram/blob/main/xtask/src/docs.rs) | [The gates](../development/gates.md) |
| Canaries | [`xtask/src/canaries.rs`](https://github.com/dsamford/engram/blob/main/xtask/src/canaries.rs) | [The gates](../development/gates.md) |
| `unsafe`, the C header | [`xtask/src/unsafe_fence.rs`](https://github.com/dsamford/engram/blob/main/xtask/src/unsafe_fence.rs), [`xtask/src/capi_abi.rs`](https://github.com/dsamford/engram/blob/main/xtask/src/capi_abi.rs) | [The gates](../development/gates.md) |
| Workflows, fuzz matrix | [`xtask/src/pinned_actions.rs`](https://github.com/dsamford/engram/blob/main/xtask/src/pinned_actions.rs), [`xtask/src/fuzz_matrix.rs`](https://github.com/dsamford/engram/blob/main/xtask/src/fuzz_matrix.rs) | [The gates](../development/gates.md) |
| Publishing: what leaves the tree | [`xtask/src/public_tree.rs`](https://github.com/dsamford/engram/blob/main/xtask/src/public_tree.rs), [`xtask/src/scrub.rs`](https://github.com/dsamford/engram/blob/main/xtask/src/scrub.rs), [`xtask/src/foreign_names.rs`](https://github.com/dsamford/engram/blob/main/xtask/src/foreign_names.rs) | [Releasing](../development/releasing.md) |
| The built but unused crates | [`crates/engram-objstore/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-objstore/src/lib.rs), [`crates/engram-blob/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-blob/src/lib.rs), [`crates/engram-exec/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-exec/src/lib.rs) | [Seams](./seams.md) |

### Benchmarks

Read [Benchmarking](../development/benchmarking.md). Each program is one file in `crates/engram-bench/src/bin/`.

| Topic | Where |
|---|---|
| The harness for several engines | [`crates/engram-bench/src/bin/harness.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/bin/harness.rs), [`crates/engram-bench/src/backend.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/backend.rs), [`crates/engram-bench/src/plan.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/plan.rs), [`crates/engram-bench/src/workload.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/workload.rs) |
| Results, and the rules for comparing them | [`crates/engram-bench/src/report.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/report.rs), [`crates/engram-bench/src/fairness.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/fairness.rs) |
| The statements and their parameters | [`crates/engram-bench/src/catalogue.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/catalogue.rs), [`crates/engram-bench/src/params.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/params.rs), [`crates/engram-bench/src/bin/snbparams.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/bin/snbparams.rs) |
| LSQB, and an independent count to check it | [`crates/engram-bench/src/bin/lsqb.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/bin/lsqb.rs), [`crates/engram-bench/src/bin/lsqbref.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/bin/lsqbref.rs) |
| Graphalytics | [`crates/engram-bench/src/bin/graphalytics.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/bin/graphalytics.rs) |
| Mixed load | [`crates/engram-bench/src/bin/stress.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/bin/stress.rs) |
| Cost of Bolt, and of running in-process | [`crates/engram-bench/src/bin/boltfloor.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/bin/boltfloor.rs), [`crates/engram-bench/src/floor.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/floor.rs), [`crates/engram-bench/src/bin/libfloor.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/bin/libfloor.rs) |
| Many tenants | [`crates/engram-bench/src/tenancy.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/tenancy.rs) |
| Vector recall, and encrypted vectors | [`crates/engram-bench/src/bin/vecrecall.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/bin/vecrecall.rs), [`crates/engram-bench/src/dcpe.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/dcpe.rs) |
| Restart at scale | [`crates/engram-bench/src/bin/restartscale.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/bin/restartscale.rs) |
| Sealed reads, audited reads | [`crates/engram-bench/src/sealedread.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/sealedread.rs), [`crates/engram-bench/src/auditreads.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/auditreads.rs) |
| Data generators and converters | [`crates/engram-bench/src/bin/snbgen.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/bin/snbgen.rs), [`crates/engram-bench/src/bin/fbgen.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/bin/fbgen.rs), [`crates/engram-bench/src/bin/datagen2jsonl.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/bin/datagen2jsonl.rs), [`crates/engram-bench/src/bin/finbench2jsonl.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/bin/finbench2jsonl.rs), [`crates/engram-bench/src/bin/jsonl2neo4j.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/bin/jsonl2neo4j.rs) |
| The loader | [`crates/engram-bench/src/bin/snbload.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/bin/snbload.rs) |
| The PostgreSQL client | [`crates/engram-bench/src/pgwire.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/pgwire.rs) |
| Sized runs over every layer | [`crates/engram-bench/src/main.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/main.rs), [`crates/engram-bench/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/lib.rs) |
| A whole exported graph | [`crates/engram-bench/src/bin/portbench.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/bin/portbench.rs) |
| The cost of one follower advance | [`crates/engram-bench/src/bin/advancecost.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/bin/advancecost.rs) |

## Next

- [The very large files](./source-map-large-files.md)
- [Crate map and dependency rules](./crate-map.md)
- [Architecture overview](./overview.md)
