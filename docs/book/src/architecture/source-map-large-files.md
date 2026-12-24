# The very large files

Four files are tens of thousands of lines long. Do not read them from the top. Each is a sequence of regions, listed
here in file order with a symbol to search for. The unit tests are at the end of each file, in modules named after what
they check.

A few habits help in all four:

- Search for `fn name` or `struct Name`. Most names occur once in a file.
- The comment above an item explains it. Read the comment before the body.
- A `pub fn set_…(on: bool)` on `Graph` is a switch that a test or a server flag uses to compare two behaviours.
- A function ending in `_for_test` exists only for tests.

## `interp.rs` in `engram-graph`: running a statement

[`crates/engram-graph/src/interp.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp.rs)

| Region | Start at | Holds |
|---|---|---|
| Results and errors | `QueryResult`, `RunError` | What a statement returns or fails with |
| Variables in expressions | `free_vars_of`, `expr_mentions` | What an expression reads |
| Count fast paths | `try_count_fast`, `try_rel_histogram_fast` | Counts answered from statistics |
| Admission and budgets | `InFlightCount`, `row_budget_share`, `memory_admit` | Statements in flight, row budget, memory refusals |
| Entry points | `run_stmt`, `run_query`, `run_single` | The order of everything else |
| Checks and rewrites | `validate_single`, `hoist_with_where` to `subqueries_last` | [Rewrites](./query-path-rewrites.md) |
| Independent optional parts | `independent_optional_windows` | [The general path](./query-path-general.md#independent-optional-match-clauses) |
| Subqueries | `Hooks`, `exists_by_first_hop_memo`, `exists_by_end_set`, `SemiPlan` | `EXISTS`, `COUNT`, pattern comprehensions and their memos |
| One statement's identity | `StatementScope`, `CarryStatement`, `Run` | What resets between statements and what workers carry |
| `MATCH` in the clause loop | `exec_match`, `match_pattern_rows_of` | Matching over a list of rows |
| What later clauses read | `demands_after`, `VarDemand` | Reading only the needed properties |
| Shortest paths | `try_shortest_path_bfs` | `shortestPath` with both ends known |
| Finding a start | `anchor_attempts`, `best_declared_seek_kind`, `anchored_start_candidate_ids` | Seeks, in order |
| Walking a path | `match_path_with`, `plan_hops`, `expand_var_length` | Hops for the clause loop |
| The seed | `Seed`, `plan_seed`, `exists_seed_path` | [The planner](./planner.md#the-seed) |
| Stage planning | `StagePlan`, `plan_stage` | What a streaming stage does, decided once |
| The recognisers | `may_claim`, `try_recognisers` | Their order |
| Streaming | `run_streaming`, `stream_stage`, `drive` | Pushing rows through a stage |
| Parallel drives | `drive_rows_parallel`, `DriveWindow` | Splitting rows |
| Turning a path round | `split_at_bound_interior`, `join_at_middle`, `reverse_to_selective_end`, `hop_driver` | Direction |
| Walking for streaming | `match_path_stream_demanding`, `drive_seeds`, `hops_stream` | Hops for the streaming path |
| Grouping and output | `StreamProjector`, `AggState`, `SiteAcc` | Aggregates, `DISTINCT`, top-k |
| Writes | `exec_create_path`, `StatementWrites`, `apply_set_items` | `CREATE`, `MERGE`, `SET` |
| Names of columns | `column_name`, `render_expr` | How an expression is written as text |
| Projection | `project`, `project_tail`, `agg_key` | Projection, sorting, paging, grouping keys |
| Procedures | `call_procedure` and the `*_procedure` functions | One function for each group of procedures |

## `lib.rs` in `engram-graph`: the graph over the store

[`crates/engram-graph/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/lib.rs)

| Region | Start at | Holds |
|---|---|---|
| Counters | `counters` | The process-wide counters of the graph layer |
| Errors | `GraphError` | |
| Adjacency tables | `RowIndex`, `AdjTable` | A type's relationships by node, in memory |
| Reports | `MemoryReport`, `WarmReport`, `RefreshReport` | What a graph holds, and what a pass did |
| Property columns | `PropColumnEntry`, `GatherNote`, `PropColumnCache` | The cache's types |
| Bounds of repairs | `ADJ_REPAIR_MAX`, `repair_cost_rows` | When a table is repaired and when rebuilt |
| Range indexes | `Ranged`, `RangeFoldJob`, `LogMark` | A range index and its recent changes |
| Change logs | `PropChange`, `LabelSets`, `PROP_LOG_CAP` | What each commit changed, for catching up |
| Seek limits | `PROPERTY_SEEK_MIN_LABEL` | [When a seek gives way](./planner.md#when-a-seek-gives-way-to-a-scan) |
| **The graph** | `pub struct Graph` | Every field, with its reason |
| Publishing a commit | `Publishing`, `WriteFence` | The graph's commit sequence |
| Transactions | `GraphTxn`, `TxnTouched` | Buffered writes and what they touched |
| Per-thread table memo | `AdjSnapMemo` | |
| Methods: transactions | `begin_txn`, `commit_owned_reporting` | |
| Methods: recording reads | `note_node_read`, `note_hop_read_from` | What commit validation checks |
| Methods: construction | `Graph::new`, `commit_seq`, `cache_vintage` | |
| Methods: range, trigram, full-text probes | `index_probe_eq_scoped`, `trigram_probe_scoped`, `fulltext_bm25` | |
| Methods: index sidecars | `persist_indexes`, `persist_indexes_behind` | |
| Methods: memberships | `members`, `members_at_token` | |
| Methods: composite indexes | `ensure_composite_index` | |
| Methods: property columns | `restamp_prop_columns`, `prop_column`, `begin_column_gather` | |
| Methods: warm and refresh | `warm_timed`, `refresh_stale_derived_shared`, `fold_range_indexes` | Background work of the server |
| Methods: switches | The `set_…` functions | |
| Methods: views and snapshots | `as_of`, `snapshot_pin`, `view_at_point` | Reads at a point in time |
| Methods: writing | `create_node`, `create_rel`, `set_props`, `add_labels`, `delete_node` | |
| Methods: reading | `node`, `node_projected`, `rel`, `for_each_rel` | |
| Methods: walking relationships | `adjacent_slim_for_each`, `adjacency_probe`, `count_hop` | |
| Methods: reading columns | `column_entries_gather`, `rel_members` | |
| Encoding | `encode_prop`, `decode_prop_at`, `adjacency_row` | Values and key bodies |
| Registration | `GraphLayer` | Events, counters and gates |

## `lib.rs` in `engram-server`: the running server

[`crates/engram-server/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/lib.rs)

| Region | Start at | Holds |
|---|---|---|
| Counters | `counters` | |
| Sessions and routes | `Session`, `ReplyTo`, `Route`, `Inbox` | A connection as the workers see it |
| The queue | `Dispatch`, `DispatchState`, `Turn` | [Scheduling](./concurrency-scheduling.md) |
| The lane | `LaneAdmitted`, `Light` | |
| Messages to workers | `ToEngine`, `Origin` | |
| Settings | `ServerConfig` | Every field, with its reason and default |
| Parallel steps | `RealmShares`, `RealmSlots`, `ThreadScopeExec` | [Parallelism](./concurrency-parallelism.md) |
| Sizes from the memory ceiling | `auto_row_budget`, `derive_statement_cache_bytes`, `derive_derived_index_bytes` | |
| Weakened defaults | `boot_weakenings` and the `*_weakened` functions | What boot reports, and what the production profile refuses |
| Memory governor | `memory_governor_step`, `spawn_governor` | |
| **Boot** | `boot`, `Booted` | One long function: keys, audit, graphs, background threads, warm-up, workers |
| Accepting connections | `accept_loop_until`, `Refuser` | |
| Watchdog, counter lines | `spawn_statement_watchdog`, `counters_line` | |
| Readers | `spawn_reader`, `PreAuthWatch` | |
| Flusher and audit release | `spawn_flusher`, `AuditHold`, `SealPolicy` | |
| Memory lines | `memory_line_with`, `MemoryLineFigures` | |
| Refresh and pools | `refresh_realm`, `RealmPool`, `spawn_sweep`, `HandedOn` | |
| Sidecars and compaction | `persist_ready`, `run_paged_compaction`, `RoomWait`, `spill_and_report` | |
| Writers | `spawn_writer` | |

Inside `boot`, search for the name of a thread, such as `"maintenance"` or `"flusher"`, to find its loop.

## `lib.rs` in `engram-store`: the store

[`crates/engram-store/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/lib.rs)

| Region | Start at | Holds |
|---|---|---|
| Counters and bounds | `TXN_CONFLICTS`, `COMMIT_WINDOW_CAP`, `MAX_RECORD_BYTES` | |
| The commit latch's clock | `LatchClock` | |
| What a read asked for | `ReadDemand` | |
| Errors | `StoreError`, `RecoverError`, `OpenPagedWalError` | |
| Versions | `Version`, `Chain` | A key's versions and which one a reader sees |
| Locks and visibility | `Locks`, `Visibility`, `CommitSlot` | |
| The log and recent commits | `LogState`, `WindowEntry` | |
| Segments held | `Sealed`, `Superseded`, `Tiers` | |
| Sidecar names | `index_sidecar_name`, `parse_index_sidecar_name` | |
| **The store** | `StoreInner`, `pub struct Store` | Every field, with its reason |
| History purges | `PurgeOwed`, `PurgeScope`, `DroppedRows` | Removing destroyed data from history |
| Methods: writing and reading | `put_noting`, `get_at`, `get_many_projected_with` | |
| Methods: sealing | `seal` | |
| Methods: spilling, checkpoints | `spill_sealed_into_report`, `checkpoint_wal` | |
| Methods: opening a paged directory | `open_paged_dir_with_wal_opts` | |
| Methods: purges | `drop_realm_rows`, `take_history_purge` | |
| Methods: index sidecars | `persisted_index_parts`, `write_index_sidecar` | |
| Methods: compaction in memory | `compact`, `gc_watermark`, `pin_snapshot` | |
| Methods: the log | `log_tail`, `log_range_of`, `verify_log` | |
| Methods: scans | `scan_at`, `scan_column_range_with_until`, `for_each_span` | |
| Methods: recovery and replication | `apply_replicated`, `recover_with`, `open_wal_with` | |
| Methods: durability | `set_group_commit`, `sync_pending`, `durability_lost` | |
| Entity locks | `LockFuture`, `LockGuard` | |
| Registration | `impl Subsystem for Store` | |
| **Transactions** | `pub struct Transaction`, `commit_reporting_noting` | Reads, buffered writes, validation, publishing |

## Other large files

| File | How it is organised |
|---|---|
| [`crates/engram-graph/src/pipeline.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/pipeline.rs) | Switches, `DataChunk` and its operators, recognising a chain (`collect_hops`), aggregates, the count fold, `OPTIONAL`, stages, rewrites, joins, join order, special shapes |
| [`crates/engram-graph/src/batch.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/batch.rs) | The rewrite of expressions to columns (`Reads`), seeks, loading columns (`load_walk`), aggregates, projections, filters over ids, stages, one-hop aggregates |
| [`crates/engram-graph/src/schema.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/schema.rs) | Index and constraint definitions, declaring and dropping, `SHOW`, constraint checks and markers, full-text and vector search |
| [`crates/engram-server/src/admin.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/admin.rs) | One region for each group of administrative statements. The table at its top says which right each needs. |
| [`crates/engram-server/src/audit.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/audit.rs) | The trail's thread, shares between tenants, exporters, verification |
| [`crates/engram-bolt/src/server.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/server.rs) | Error codes, `BoltServer`'s setters, `feed` and `handle`, `run_untimed`, `pull`, bookmarks, limits |
| [`crates/engram-sim/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-sim/src/lib.rs) | One function for each part of a run, then `run_seed` and `sweep` |

## Next

- [Source map](./source-map.md)
- [Crate map and dependency rules](./crate-map.md)
