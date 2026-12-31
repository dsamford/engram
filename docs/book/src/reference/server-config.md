# ServerConfig

`engram_server::ServerConfig` is the struct a database boots with. The server binary
fills it from its flags. Most programs never build one: the
[Rust library](../embedding/rust.md) and the [C API](../embedding/c-api.md) set the same
fields [by name](#settings-by-name). Build it yourself only to run the server's listener
from the `engram-server` crate:

```rust,ignore
use engram_server::{ServerConfig, run_server_with_config};

let mut cfg = ServerConfig::default();       // or ::from_env()
cfg.workers = 4;
let (budget, why) = engram_server::resolve_row_budget(None, cfg.memory_max_mb);
cfg.row_budget = budget;                     // `why` names where the figure came from

run_server_with_config(listener, make_store, cfg)?;
```

| constructor | gives |
|---|---|
| `ServerConfig::default()` | the values on this page |
| `ServerConfig::from_env()` | the same, with `workers` from `ENGRAM_SERVER_WORKERS` when that is a number of at least 1. The binary and `run_server` use it |

> **Warning.** `security` is `None` by default: no authentication, no authorization, no audit
> trail, plaintext, and any namespace a session names. The binary always sets it. A program
> that serves a network must set it too.

## Settings by name

Nearly every field is also a **setting**: the field's name, and a value as text. The library
and the C API set fields this way.

```rust,ignore
let options = engram::Options::durable("./data")
    .set("seal_after_versions", "131072")?
    .set("group-commit", "off")?;
```

- An unknown name is refused, naming the closest one when one is close. `-` and `_` are the
  same character in a name.
- A value the setting cannot hold is refused, saying what it takes:

| type | accepted text |
|---|---|
| `bool` | `true`, `on`, `1`, `yes`, or `false`, `off`, `0`, `no`, in any letter case |
| a whole number | digits, with `_` or `,` allowed among them: `1_000_000` |
| `Duration` | a whole number of milliseconds |
| `f64` | a finite number |
| `Option<…>` | any of the above, or `none` |

- `Options::from_env()` applies `ENGRAM_<NAME>` for each setting, the name upper-cased, and
  reports each variable it applied or refused. It is the only way the library reads the
  environment.
- `Options::settings()` lists every setting with its description, and
  `engram_server::levers::effective` gives every setting's value.

These fields are not settings, and naming one is refused with the reason:

| field | set by |
|---|---|
| `security`, `paged_dir`, `paged_spill_cache` | how the database is opened |
| `configure_graph`, `embedders`, `serving_hint` | the program or the binary: they are not text |
| `memory_ceiling_off`, `memory_ceiling_unenforced`, `memory_max_mb` | the binary's memory governor. A library names the memory its budgets are sized from with `budget_memory_mb` |

## Fields with no CLI flag

| field | type | default | what it controls |
|---|---|---|---|
| `statement_timeout` | `Option<Duration>` | 30 min | how long one statement may run; `None` for no bound. With a security configuration, [`statement_timeout_seconds`](./configuration-limits.md#limits) decides instead |
| `unpulled_results_mb` | `u64` | `1024` | results the sessions of a server with no security configuration may hold undelivered, together. `0` is no bound, a weakened default. With a security configuration, [`unpulled_results_mb`](./configuration-limits.md#limits) decides instead |
| `write_timeout` | `Option<Duration>` | 60 s | a write to a peer that stops reading closes its connection after this long, counted in `engram_server_connections_closed_write_timeout_total`. `None` is a weakened default |
| `max_inflight_bytes` | `usize` | 8 MiB | bytes one connection may have queued to the engine. At the bound its reader waits |
| `warm_caches` | `bool` | `true` | build derived structures before accepting connections. Off, the first query after a restart builds them inline |
| `persist_indexes_at_seal` | `bool` | `true` | paged only: write declared range indexes to sidecar files, so a restart loads them |
| `tombstone_ratio` | `f64` | `0.2` | the fraction of tombstones past which a seal also asks for a compaction. `1.0` never does |
| `tombstone_min_versions` | `u64` | `4096` | the fewest versions held before that ratio is consulted |
| `lane_workers` | `usize` | `2` | see [`lane_workers`](#lane_workers) |
| `standby_after_us` | `u64` | `3000` | microseconds a statement runs, with a session waiting and no worker idle, before a [standby worker](./cli-resources.md#standby-workers) is called |
| `budget_memory_mb` | `Option<usize>` | `None` | see [`budget_memory_mb`](#budget_memory_mb) |
| `algo_node_ceiling` | `u64` | 20,000,000 | nodes a graph-algorithm projection may hold before the algorithm is refused |
| `algo_edge_ceiling` | `u64` | 200,000,000 | the same for edges, an undirected edge counted from both ends |
| `algo_byte_ceiling` | `u64` | 2 GiB | the same for the projection's working set. A weighted, undirected projection needs about 24 bytes for each edge counted from both ends, so SSSP over 50 million undirected edges needs about 2.4 GB |
| `algo_work_ceiling` | `u64` | 10,000,000,000 | the `V x E` work an all-pairs algorithm (betweenness, closeness, Yen's k-shortest paths) may cost |
| `algo_cache_bytes` | `usize` | 512 MiB | the budget of the `mutate` result cache |
| `configure_graph` | `Option<ConfigureGraph>` | `None` | see [`configure_graph`](#configure_graph). The binary sets it for `--bulk-ingest` |
| `paged_spill_cache` | `Option<Arc<BlockCache>>` | `None` | required with `paged_dir`. It must be the **same** handle the paged open returned (`Store::open_paged_dir` and its variants), or each spill mints a cache of its own and memory grows with uptime |
| `serving_hint` | `Option<ServingHint>` | `None`, which sends nothing | what the server tells a client it is running with: the block-cache budget (only with a paged store), the query parallelism installed, and the worker count. The binary fills it with the numbers in force |
| `security` | `Option<Arc<SecurityConfig>>` | `None` | the [configuration file](./configuration.md)'s settings, from `--config`. With it set, a listener off loopback refuses plaintext, authentication off and no audit trail unless the file allows them |
| `memory_ceiling_unenforced` | `bool` | `false` | set by `govern_memory` where it cannot read the process's memory |

The five `algo_*` fields can be raised for the binary by
[environment variables](./environment.md#graph-algorithm-ceilings), which win over the fields.
A ceiling raised above its default is a weakened default.

## Fields that mirror CLI flags

These have the same meaning as their flags. The [CLI reference](./cli.md) describes each. The
defaults are the same too, except `row_budget`'s.

### Core

| field | default | flag |
|---|---|---|
| `workers` | one per CPU available to the process | `--workers` |
| `standby_workers` | `None`: as many as `workers` | `--standby-workers` |
| `auth_threads` | 2 | `--auth-threads` |
| `auth_queue` | 64 | `--auth-queue` |
| `max_connections` | 512 | `--max-connections` |
| `resident_graphs` | 1,024 | `--resident-graphs` |
| `read_timeout` | `Some(300 s)` | `--read-timeout-secs` |
| `max_message_bytes` | 64 MiB. Before `LOGON` succeeds it is the smaller of this and 64 KiB | `--max-message-mb` |
| `row_budget` | `Some(20_000_000)` | `--row-budget` |
| `memory_max_mb` | `None` | `--memory-max-mb` |
| `memory_ceiling_off` | `false` | `--memory-max-mb 0` |
| `statement_cache` | 1,024 | `--statement-cache` |
| `statement_growth_report` | `true` | `--statement-growth-report` (`off` clears it) |
| `statement_growth_exact` | `false` | `--statement-growth-report exact` |
| `metrics_addr` | `None` | `--metrics-addr` |
| `embedders` | empty | `--embed-provider` |

**`row_budget`.** The struct holds a fixed 20,000,000 rows. The binary replaces it with
`resolve_row_budget`, which derives a budget from the memory the process may use.
`engram::Database::open` does the same with `auto_row_budget`, unless its options set a budget.
A program that builds the struct and calls neither keeps the fixed figure.

**The memory ceiling.** `memory_max_mb` sizes budgets and starts nothing. The ceiling itself is a
process-wide governor that the binary starts with `govern_memory`. An embedding program has no
ceiling unless it calls that itself. `memory_ceiling_off` and `memory_ceiling_unenforced` only make
the boot report the missing ceiling, and `"production"` refuse it.
`engram_server::memory_ceiling_enforceable()` says whether this process can enforce one.

### Storage and durability

| field | default | flag |
|---|---|---|
| `paged_dir` | `None` | `--paged-dir` |
| `wal_dir` | `None`: beside the segments | `--wal-dir`. Read by the open, which places the log |
| `group_commit` | `true` | `--no-group-commit` |
| `seal_after_versions` | 65,536 | `--seal-after` |
| `seal_wide_records_in_chunks` | `false` | `--seal-wide-records-in-chunks` |
| `compact_after_segments` | 8 | `--compact-after` |
| `compact_max_interval` | `None` | `--compact-every` |
| `compact_fold_percent` | 25 | `--compact-fold-percent` |
| `background_compaction` | `true` | `--no-background-compaction` |
| `background_write_mb_per_sec` | 64 | `--background-write-mb-per-sec` |
| `background_sync_mb` | 32 | `--background-sync-mb` |
| `range_sidecar_every` | `Some(1 h)`. `None` writes only while a graph is at rest | `--range-sidecar-every-secs` |
| `backup_dir` | `None`: no schedule | `--backup-dir`. Checked by `backup_schedule_admitted` at the boot |
| `backup_every_secs` | 86,400 | `--backup-every` |
| `backup_keep` | 2 | `--backup-keep` |
| `backup_reserve_mb` | `None`: the larger of 5% of the volume and 20 GiB | `--backup-reserve-mb` |
| `autocommit_retries` | 4,096 | `--autocommit-retries` |
| `id_reservation` | 256 | `--id-reservation` |
| `truncate_log_at_seal` | `true` | `--keep-full-log` clears it |
| `cdc_retain` | 0 | `--cdc-retain` |

### Derived structures

| field | default | flag |
|---|---|---|
| `derived_refresh` | `true` | `--no-derived-refresh` |
| `refresh_after_writes` | 8,192 | `--refresh-after-writes` |
| `refresh_pass_rows` | 250,000 | `--refresh-pass-rows` |
| `maintenance_tick` | 5 s | `--maintenance-tick-secs` |
| `degree_table_after` | 1,024 | `--degree-table-after` |
| `adj_overlay_fold` | 4,096 | `--adj-overlay-fold` |
| `members_bitmap_after` | 4,096 | `--members-bitmap-after` |
| `range_fold_at` | `0`: the built-in 4,096 | `--range-fold-at` |
| `term_cache_max` | `0`: every full-text index a graph declares | `--term-cache-max` |
| `split_maintenance` | `true` | `--no-split-maintenance` |
| `bounded_derived_repair` | `true` | `--no-bounded-derived-repair` |
| `cheap_repair_pricing` | `true` | `--no-cheap-repair-pricing` |
| `members_unmetered_catch_up` | `true` | `--no-unmetered-members-catch-up` |
| `catch_up_allowance` | `true` | `--no-catch-up-allowance` |
| `adjacency_takes_unneeded_membership_half` | `true` | `--no-adjacency-takes-unneeded-membership-half` |
| `deferred_reader_fold` | `true` | `--no-deferred-reader-fold` |
| `deferred_range_fold` | `true` | `--no-deferred-range-fold` |
| `deferred_members_fold` | `true` | `--no-deferred-members-fold` |
| `range_fold_thread` | `true` | `--no-range-fold-thread` |
| `adjacency_build_thread` | `true` | `--no-adjacency-build-thread` |
| `index_build_thread` | `false` | `--index-build-thread` |
| `gathers_in_turn` | `false` | `--gathers-in-turn` |

### Isolation and answers

| field | default | flag |
|---|---|---|
| `precision_locking` | `true`: serialisable by default | `--no-precision-locking` |
| `guard_put_put_exempt` | `true` | `--no-guard-exemption` |
| `constraint_epoch_cache` | `true` | `--no-constraint-epoch-cache` |
| `expand_truncation` | `false`. **It changes answers** | `--expand-truncation` |
| `bm25_by_default` | `true` | `--no-bm25-by-default` |
| `fulltext_query_language` | `true` | `--fulltext-plain-words` sets it to `false` |

### Measurement levers

Each exists so that one mechanism can be measured against its own control. See
[the CLI's table](./cli.md#measurement-levers) for what each does. Some are `Option`s, because
`None` keeps the built-in value while `Some(0)` is a setting of its own.

| field | default | flag |
|---|---|---|
| `lazy_stale_serve` | `true` | `--no-lazy-stale-serve` |
| `adj_change_filter` | `true` | `--no-adj-change-filter` |
| `single_node_stale_walk` | `true` | `--no-single-node-stale-walk` |
| `single_flight_repair` | `false` | `--single-flight-repair` |
| `amortised_reader_repair` | `false` | `--amortised-reader-repair` |
| `tail_span_copyout` | `true` | `--no-tail-copyout` |
| `block_returns` | `true` | `--no-block-returns` |
| `property_seek` | `true` | `--no-property-seek` |
| `label_scoped_indexes` | `true` | `--no-label-scoped-indexes` |
| `undeclared_map_seek` | `true` | `--no-undeclared-map-seek` |
| `ordered_range_seek` | `true` | `--no-ordered-range-seek` |
| `range_bound_window` | `true` | `--no-range-bound-window` |
| `exists_semi_seek` | `true` | `--no-exists-semi-seek` |
| `sought_rows_from_columns` | `true` | `--no-sought-rows-from-columns` |
| `trigram_indexes` | `true` | `--no-trigram-indexes` |
| `relationship_indexes` | `true` | `--no-relationship-indexes` |
| `composites_of_every_kind` | `true` | `--composites-of-strings-alone` sets it to `false` |
| `bm25_scoring` | `true` | `--no-bm25` |
| `planner_statistics` | `true` | `--no-planner-statistics` |
| `hop_from_relationships` | `true` | `--no-hop-from-relationships` |
| `bound_end_seek` | `true` | `--no-bound-end-seek` |
| `rel_seed_table_ask` | `true` | `--no-rel-seed-table-ask` |
| `hop_membership_contains` | `true` | `--no-hop-membership-contains` |
| `hop_count_memo` | `true` | `--no-hop-count-memo` |
| `rel_predicate_pushdown` | `true` | `--no-rel-predicate-pushdown` |
| `path_estimate` | `false` | `--path-estimate` |
| `order_peak_search` | `true` | `--no-order-peak-search` |
| `prefix_streaming` | `true` | `--no-prefix-streaming` |
| `writer_column_filter` | `true` | `--no-writer-column-filter` |
| `writer_clause_scan` | `true` | `--no-writer-clause-scan` |
| `seed_filter_by_conjunct` | `true` | `--no-seed-filter-by-conjunct` |
| `staged_conjuncts` | `true` | `--no-staged-conjuncts` |
| `bind_at_the_breaker` | `true` | `--no-bind-at-the-breaker` |
| `windowed_expansion` | `true` | `--no-windowed-expansion` |
| `subquery_end_gather` | `true` | `--no-subquery-end-gather` |
| `whole_label_read_max` | `0`: the built-in 262,144, and not "no ceiling" | `--whole-label-read-max` |
| `match_start_chunk` | `None`: the built-in 4,096 | `--match-start-chunk` |
| `wide_column_mb` | `None`: the built-in 64 MiB | `--wide-column-mb` |
| `index_order_page` | `true` | `--no-index-order-page` |
| `agg_topk_before_project` | `true` | `--no-agg-topk` |
| `const_projection_fold` | `true` | `--no-const-projection-fold` |
| `column_in_lookup` | `true` | `--no-column-in-lookup` |
| `sorted_distinct_ids` | `true` | `--no-sorted-distinct-ids` |
| `few_far_ends` | `true` | `--no-few-far-ends` |
| `distinct_by_alias` | `true` | `--no-distinct-by-alias` |
| `list_prelude` | `true` | `--no-list-prelude` |
| `stage_conditions_early` | `true` | `--no-stage-conditions-early` |
| `ordered_page_behind` | `true` | `--no-ordered-page-behind` |
| `sorted_keys` | `true` | `--no-sorted-keys` |
| `judged_by_batches` | `true` | `--no-judged-by-batches` |
| `wait_by_price` | `true` | `--no-wait-by-price` |
| `column_work_outside_lock` | `true` | `--no-column-work-outside-lock` |
| `prop_column_budget_mb` | `None`: a sixteenth of the memory, at most 1 GiB. `Some(0)` turns the cache off | `--prop-column-budget-mb` |
| `prop_column_round_members` | `None`: the built-in 65,536 | `--prop-column-round-members` |
| `prop_column_epoch_currency` | `true` | `--no-prop-column-epoch-currency` |
| `prop_column_restamp` | `true` | `--no-prop-column-restamp` |
| `prop_column_fold` | `true`. Acts only with `prop_column_restamp` | `--no-prop-column-fold` |
| `walk_note_age_ms` | `None`: the built-in ten minutes | `--walk-note-age-ms` |
| `count_fold` | `true` | `--no-count-fold` |
| `count_fold_memo` | `true` | `--no-count-fold-memo` |
| `count_only_reorder` | `true` | `--no-count-only-reorder` |
| `fold_child_order` | `true` | `--no-fold-child-order` |
| `fold_hoisted_close` | `true` | `--no-fold-hoisted-close` |
| `fold_hoist_after` | 8 | `--fold-hoist-after` |
| `fold_symmetry_breaking` | `true` | `--no-fold-symmetry-breaking` |
| `directed_bound_probe` | `true` | `--no-directed-bound-probe` |
| `adj_snap_memo` | `true` | `--no-adj-snap-memo` |
| `parallel_group_fold` | `true` | `--no-parallel-group-fold` |
| `algo_parallel` | `true`. No effect without a query-parallelism width of 2 or more | `--no-algo-parallel` |
| `audit_aggregation` | `true` | `--no-audit-aggregation` |
| `realm_worker_share` | `true` | `--no-realm-worker-share` |
| `realm_worker_reserve` | `None`: the uniform share | `--realm-worker-reserve` |
| `measurement_build` | `false` | `--measurement-build` |

## Fields that need more explanation

### `configure_graph`

A function applied to **every** graph the server opens. Put anything that must hold for every
session here. A setting made on a graph you build inside `make_store` is lost, because
`make_store` returns a `Store` and the server opens graphs of its own over it.

### `budget_memory_mb`

The memory, in MiB, that the library's budgets are sized from where it is below what the platform
reports: the derived row budget, the adjacency tables' budget, the statement caches' and the bytes
the range and composite indexes may hold. Use it to share one process's memory among several
databases, or under a Windows job that encloses the process's own, whose limit Windows does not
report.

It starts no memory governor and refuses no statement itself, and a row budget you set still wins.
At or above the platform's figure it sizes nothing larger. `0` is refused when the database opens.
Beside `memory_max_mb` the smaller is used. The adjacency budget never goes below 64 M entries,
1.5 GiB at 24 bytes an entry, so any figure of 24 GiB or less leaves it at that floor.

### `lane_workers`

Threads apart from the engine workers. They answer what runs no read, while no engine worker would
take it, so a load of long reads leaves writers and new connections answered.

| the lane answers | an engine worker answers |
|---|---|
| handshakes, `HELLO` and `LOGON` | reads |
| `BEGIN`, `ROLLBACK` and `COMMIT` | a `BEGIN` naming `engram.asOf` |
| a write and its `PULL` | schema commands, administrative statements, `CALL`, and the `COMMIT` of a transaction that ran one |

Writes take every lane worker but one, which is kept for session setup, and each tenant takes its
share. With the default two, the lane runs one write at a time, so one long write sends the others
to the engine workers' queue until it ends. A turn the lane has no worker for waits in that queue,
where an engine worker or the next free lane worker takes it. `1` answers no write on the lane, and
`0` gives every turn to the engine workers.

### `audit_aggregation`

On, the audit trail counts a refusal a client repeats within a minute into one record, and charges
every record to its session's [share of the queue](./configuration-audit-records.md#how-the-queue-is-shared).
Off, each record is taken on its own and charged to no share, so a flood of failed logins can fill
the queue and refuse every tenant's records.

### `realm_worker_share`

On, while more than one tenant is served, each tenant's sessions run on at most
[its share](./cli-resources.md#how-tenants-share-the-workers) of the engine workers. Off, workers
take sessions by arrival alone.

### `realm_worker_reserve`

`None` keeps the uniform share. A number `n` keeps free workers for the tenants with nothing running
instead, one each up to `n`. A tenant with nothing running takes any free worker, and one already
running takes another only while it leaves those free. A lone busy tenant among B then runs on
`workers` − (B − 1), where the uniform share holds it to its share though its neighbours are idle.

It applies while two or more tenants, and no more than the workers, are served. Every turn is then
admitted under one lock, which is the cost it is under measurement for. `0`, or any number with
`realm_worker_share` off, keeps no worker for anyone and is refused at boot.

These last three are weakened defaults when changed, and `"production"` refuses them. See
[Concurrency](../architecture/concurrency.md).

### `measurement_build`

Whether a build compiled with a measurement switch may serve. The switches are
`no-cancel-checkpoints`, with which no statement can be stopped, and `graph-pad-for-measurement`.
`engram_graph::measurement_build()` lists the ones a build holds. With `false`, such a build refuses
to boot or open. With `true` it serves as a weakened default, and `"production"` refuses it. Other
builds ignore the field.

## The `Debug` output is partial

`ServerConfig`'s `Debug` prints the core fields, and none of the levers. Use
`engram_server::levers::effective` for a complete record.

## Entry points

```rust,ignore
pub fn run_server(
    listener: TcpListener,
    make_store: impl FnOnce() -> (Store, Realm, Namespace) + Send + 'static,
) -> std::io::Result<()>;

pub fn run_server_with_workers(listener, make_store, workers: usize) -> io::Result<()>;
pub fn run_server_with_config(listener, make_store, cfg: ServerConfig) -> io::Result<()>;
```

`make_store` is called once, on the calling thread, before any worker starts, so a store that does
not open refuses the boot.

## In the source

| What | Where |
|---|---|
| The struct, its defaults and the boot | [`crates/engram-server/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/lib.rs): `ServerConfig`, `run_server_with_config`, `resolve_row_budget`, `govern_memory` |
| Settings by name | [`crates/engram-server/src/levers.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/levers.rs): `LEVERS`, `NOT_LEVERS` |
| The library's options | [`crates/engram/src/options.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/src/options.rs): `Options` |
| Tests | [`every_setting_is_a_lever_or_is_named_as_not_one.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/every_setting_is_a_lever_or_is_named_as_not_one.rs), [`a_setting_is_set_by_name_or_refused_by_name.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/tests/a_setting_is_set_by_name_or_refused_by_name.rs) |
