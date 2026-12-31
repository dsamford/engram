# Log lines

The server writes its log to standard error, one line for each event. Two lines are periodic: **counters** and
**memory**. This page explains both, and lists the other lines worth searching for. For metrics and alerts see
[Counters and observability](./observability.md).

A quiet server is silent. The periodic lines appear only when a figure moves.

## How lines are written

| Part | Meaning |
|---|---|
| `[engram-server]`, `[engram-graph]`, `[engram]`, `[bolt]`, `[engram-keystore]` | The part of the engine that wrote the line |
| `t=1757430000123` | Unix time in milliseconds. Periodic and maintenance lines carry it between the prefix and the label, so allow for it when you parse them |
| `(#7)` | A running count. Lines that a client could repeat at will are written for the first few events and every thousandth after |
| `realm 1` | A tenant's number |
| `conn 42` | A connection's number, the same in every line about that connection |

Three rules keep the log safe to read:

- **No statement text.** A statement is named by its shape: every literal is `?`, and a list of literals is `[?×n]`.
  Comments are dropped. Only `trace_statement_text = true`, a weakened default, writes the text.
- **Names are escaped.** Any other name a client chose is written with its control characters and backslashes escaped.
- **One event is one line.** A control character that reaches a line by any other path is escaped too, so nothing a
  client sends can start a line of its own.

To send the lines somewhere other than standard error, install a sink through the
[library](../embedding/overview.md). `engram_log_lines_to_sink_total` counts what it receives.

## Counters

```text
[engram-server] t=1757430000123 counters: txn_conflicts=… autocommit_reruns=… won@1=… …
```

The line is a fixed list of `name=value` fields, one space apart, in a fixed order. The values are totals since the
start, so compare two lines. The server looks every 30 seconds, or every `ENGRAM_STATS_SECS` seconds (at least 1), and
prints the line only when a value changed.

Read these first:

| Fields | What they tell you |
|---|---|
| `won@1` to `won@9+` | How many attempts commits need. Healthy is weighted to `won@1` |
| `stale_served` against `stale_declined` | Whether reads are served by adjacency tables or walk the store. The same throughput can hide either |
| `adj_repaired` against `adj_built` | Whether tables are caught up (cheap) or rebuilt (expensive) |
| `fsyncs` against your write rate | Whether group commit is sharing syncs. The figure includes the audit chain's own syncs, which `engram_audit_batches_total` counts |
| `slow_syncs`, `sync_max_ms` | Whether the disk under the log is pausing every session |
| `span_excl` | Range reads that held writers out. Near 0 on a load that only reads or only writes |

Divide a counter by the number of reads in the same window for a frequency per read. That frequency, times a known
cost, tells you whether the mechanism explains your latency.

### Every field

Each field has the same value as a metric. What it means, and what to do, is in the
[metrics table](./observability.md#every-exported-metric). The `_ms` fields are the matching `_microseconds` series
divided by 1,000.

| Area | Field | Series |
|---|---|---|
| Conflicts | `txn_conflicts` | `engram_store_txn_conflicts_total` |
| Conflicts | `phantom_conflicts` | `engram_store_phantom_conflicts_total` |
| Conflicts | `unminted_phantoms` | `engram_unminted_name_phantoms_total` |
| Conflicts | `unminted_refusals` | `engram_unminted_name_refusals_total` |
| Conflicts | `autocommit_reruns` | `engram_bolt_autocommit_reruns_total` |
| Conflicts | `won@1` | `engram_bolt_won_at_total{attempt="1"}` |
| Conflicts | `won@2` | `engram_bolt_won_at_total{attempt="2"}` |
| Conflicts | `won@3-4` | `engram_bolt_won_at_total{attempt="3"}` |
| Conflicts | `won@5-8` | `engram_bolt_won_at_total{attempt="4"}` |
| Conflicts | `won@9+` | `engram_bolt_won_at_total{attempt="5"}` |
| Conflicts | `max_attempts` | `engram_bolt_max_attempts` |
| Conflicts | `escalations` | `engram_bolt_escalations_total` |
| Conflicts | `escalated_losses` | `engram_bolt_escalated_losses_total` |
| Conflicts | `val_window` | `engram_store_validate_from_window_total` |
| Conflicts | `val_fellback` | `engram_store_validate_fell_back_total` |
| Conflicts | `val_fallback_keys` | `engram_store_validate_fallback_keys_total` |
| Log, seals and the flusher | `fsyncs` | `engram_log_fsyncs_total` |
| Log, seals and the flusher | `slow_syncs` | `engram_flusher_slow_syncs_total` |
| Log, seals and the flusher | `sync_max_ms` | `engram_flusher_sync_max_microseconds` |
| Log, seals and the flusher | `seals` | `engram_flusher_seals_total` |
| Log, seals and the flusher | `seal_max_ms` | `engram_flusher_seal_max_microseconds` |
| Log, seals and the flusher | `maint_seals` | `engram_server_maintenance_seals_total` |
| Log, seals and the flusher | `maint_still_seals` | `engram_server_maintenance_quiescent_seals_total` |
| Log, seals and the flusher | `maint_age_seals` | `engram_server_maintenance_age_seals_total` |
| Log, seals and the flusher | `maint_small_tails_left` | `engram_server_maintenance_small_tails_left_total` |
| Adjacency and refresh | `adj_tbl` | `engram_adj_served_by_table_total` |
| Adjacency and refresh | `adj_walk` | `engram_adj_fell_to_walk_total` |
| Adjacency and refresh | `walk_overlaid` | `engram_adj_walk_overlaid_total` |
| Adjacency and refresh | `walk_nocur` | `engram_adj_walk_no_current_table_total` |
| Adjacency and refresh | `walk_idcap` | `engram_adj_walk_id_ceiling_total` |
| Adjacency and refresh | `stale_served` | `engram_adj_stale_served_unmoved_total` |
| Adjacency and refresh | `stale_declined` | `engram_adj_stale_declined_to_walk_total` |
| Adjacency and refresh | `adj_repair_beat_walk` | `engram_adj_repair_beat_the_walk_total` |
| Adjacency and refresh | `adj_built` | `engram_adj_tables_built_total` |
| Adjacency and refresh | `adj_repaired` | `engram_adj_tables_repaired_total` |
| Adjacency and refresh | `adj_asked` | `engram_adj_tables_asked_of_the_thread_total` |
| Adjacency and refresh | `adj_repaired_thread` | `engram_adj_tables_repaired_on_thread_total` |
| Adjacency and refresh | `adj_built_thread` | `engram_adj_tables_built_on_thread_total` |
| Adjacency and refresh | `adj_retired_over_budget` | `engram_adj_tables_retired_over_budget_total` |
| Adjacency and refresh | `adj_not_adopted_over_budget` | `engram_adj_tables_not_adopted_over_budget_total` |
| Adjacency and refresh | `derived_refreshed` | `engram_derived_refreshed_by_maintenance_total` |
| Adjacency and refresh | `refresh_runs` | `engram_server_maintenance_refresh_runs_total` |
| Adjacency and refresh | `logs_poisoned` | `engram_store_change_logs_poisoned_total` |
| Range indexes | `idx_builds` | `engram_store_index_builds_total` |
| Range indexes | `idx_catchups` | `engram_store_index_catchups_total` |
| Range indexes | `idx_folds` | `engram_store_index_folds_total` |
| Range indexes | `idx_folds_reader` | `engram_range_folds_by_reader_total` |
| Range indexes | `idx_folds_maint` | `engram_range_folds_by_maintenance_total` |
| Range indexes | `idx_folds_abandoned` | `engram_range_folds_abandoned_total` |
| Range indexes | `idx_folds_urgent` | `engram_range_folds_urgent_total` |
| Range indexes | `idx_by_key` | `engram_range_nodes_carried_by_key_total` |
| Range indexes | `idx_by_body` | `engram_range_nodes_carried_by_body_total` |
| Range indexes | `idx_keyed_redone` | `engram_range_keyed_catch_ups_redone_total` |
| Range indexes | `idx_log_read` | `engram_range_catch_up_log_entries_total` |
| Range indexes | `idx_log_read_max` | `engram_range_catch_up_log_entries_max` |
| Range indexes | `idx_log_copied_max` | `engram_range_catch_up_log_entries_copied_max` |
| Range indexes | `scoped_rejected` | `engram_scoped_index_foreign_row_rejected_total` |
| Range indexes | `seed_scan_fallbacks` | `engram_anchored_seed_fell_back_to_scan_total` |
| Range indexes | `seed_scan_rows` | `engram_seed_scan_rows_total` |
| Memberships and node listings | `mem_caught` | `engram_members_caught_up_total` |
| Memberships and node listings | `mem_built` | `engram_members_built_total` |
| Memberships and node listings | `mem_folds` | `engram_members_folds_total` |
| Memberships and node listings | `mem_folds_reader` | `engram_members_folds_by_reader_total` |
| Memberships and node listings | `mem_folds_maint` | `engram_members_folds_by_maintenance_total` |
| Memberships and node listings | `mem_flat` | `engram_members_materialised_total` |
| Memberships and node listings | `mem_flat_rows` | `engram_members_flat_rows_total` |
| Memberships and node listings | `mem_probes` | `engram_members_probes_total` |
| Memberships and node listings | `mem_bitmaps` | `engram_members_bitmaps_total` |
| Memberships and node listings | `all_nodes_kept` | `engram_every_node_listed_from_membership_total` |
| Memberships and node listings | `all_nodes_walked` | `engram_every_node_listed_by_walk_total` |
| Memberships and node listings | `all_nodes_walk_rows` | `engram_every_node_walked_rows_total` |
| Storage reads | `span_excl` | `engram_store_span_reads_excluding_writers_total` |
| Storage reads | `span_free` | `engram_store_span_reads_latch_free_total` |
| Storage reads | `span_streamed` | `engram_store_span_reads_streamed_total` |
| Storage reads | `span_rows_excl` | `engram_store_span_rows_under_latches_total` |
| Storage reads | `span_stopped` | `engram_store_span_stopped_early_total` |
| Storage reads | `span_windows` | `engram_store_span_windows_total` |
| Storage reads | `span_window_rows_max` | `engram_store_span_window_rows_max` |
| Storage reads | `column_windows` | `engram_store_column_windows_total` |
| Storage reads | `column_window_rows_max` | `engram_store_column_window_rows_max` |
| Storage reads | `paged_preads` | `engram_store_paged_preads_total` |
| Storage reads | `paged_misses` | `engram_store_paged_block_misses_total` |
| Storage reads | `paged_evicted` | `engram_store_paged_block_evictions_total` |
| Storage reads | `probe_skipped` | `engram_store_segment_filter_skips_total` |
| Storage reads | `probe_found` | `engram_store_segment_probes_found_total` |
| Storage reads | `probe_false` | `engram_store_segment_probes_false_total` |
| Storage reads | `probe_bare_found` | `engram_store_segment_probes_bare_found_total` |
| Storage reads | `probe_bare_empty` | `engram_store_segment_probes_bare_empty_total` |
| Storage reads | `probe_bare_empty_disk` | `engram_store_segment_probes_bare_empty_from_disk_total` |
| Property writes and columns | `set_rec_lt16k` | `engram_set_rewritten_bytes_total{record="under_16k"}` |
| Property writes and columns | `set_chg_lt16k` | `engram_set_changed_bytes_total{record="under_16k"}` |
| Property writes and columns | `set_rec_lt1m` | `engram_set_rewritten_bytes_total{record="16k_to_1m"}` |
| Property writes and columns | `set_chg_lt1m` | `engram_set_changed_bytes_total{record="16k_to_1m"}` |
| Property writes and columns | `set_rec_ge1m` | `engram_set_rewritten_bytes_total{record="1m_and_over"}` |
| Property writes and columns | `set_chg_ge1m` | `engram_set_changed_bytes_total{record="1m_and_over"}` |
| Property writes and columns | `fold_col_held` | `engram_property_column_folds_copied_held_total` |
| Property writes and columns | `fold_aligned_held` | `engram_property_column_folds_copied_held_aligned_total` |
| Property writes and columns | `fold_held_dropped` | `engram_property_column_folds_held_copy_dropped_total` |
| Property writes and columns | `fold_abandoned_landed` | `engram_property_column_folds_abandoned_for_a_later_fold_total` |
| Memory | `slots_let_go` | `engram_derived_slots_let_go_total` |
| Memory | `slots_let_go_pressure` | `engram_derived_slots_let_go_under_pressure_total` |
| Memory | `reclaim_line_refusals` | `engram_memory_reclaim_line_refusals_total` |
| Connections, statements and workers | `conn_wire_refused` | `engram_server_connection_wire_refusals_total` |
| Connections, statements and workers | `wire_byte_cap` | `engram_server_connection_wire_refusals_by_cause_total{cause="byte_cap"}` |
| Connections, statements and workers | `wire_depth` | `engram_server_connection_wire_refusals_by_cause_total{cause="depth"}` |
| Connections, statements and workers | `wire_decode` | `engram_server_connection_wire_refusals_by_cause_total{cause="decode"}` |
| Connections, statements and workers | `wire_protocol` | `engram_server_connection_wire_refusals_by_cause_total{cause="protocol"}` |
| Connections, statements and workers | `wire_handshake` | `engram_server_connection_wire_refusals_by_cause_total{cause="handshake"}` |
| Connections, statements and workers | `conn_panicked` | `engram_server_connection_panics_total` |
| Connections, statements and workers | `threads_panicked` | `engram_server_threads_ended_by_a_panic_total` |
| Connections, statements and workers | `stopped_by_watchdog` | `engram_server_statements_stopped_by_watchdog_total` |
| Connections, statements and workers | `stopped_by_reset` | `engram_server_statements_stopped_by_reset_total` |
| Connections, statements and workers | `stopped_by_disconnect` | `engram_server_statements_stopped_by_disconnect_total` |
| Connections, statements and workers | `stopped_by_read_timeout` | `engram_server_statements_stopped_by_read_timeout_total` |
| Connections, statements and workers | `results_released_by_watchdog` | `engram_server_results_released_by_watchdog_total` |
| Connections, statements and workers | `turns_held_at_share` | `engram_server_turns_held_at_a_realms_share_total` |
| Connections, statements and workers | `turns_with_a_worker_idle` | `engram_server_turns_taken_with_a_worker_idle_total` |
| Audit trail | `audit_records` | `engram_audit_records_total` |
| Audit trail | `audit_lazy_dropped` | `engram_audit_lazy_dropped_total` |
| Audit trail | `audit_durable_refused` | `engram_audit_durable_refused_total` |
| Audit trail | `audit_export_dropped` | `engram_audit_export_dropped_total` |
| Audit trail | `audit_export_lost` | `engram_audit_export_lost_total` |
| Audit trail | `audit_export_unsent_bytes` | `engram_audit_export_unsent_bytes` |
| Audit trail | `audit_share_refused` | `engram_audit_share_refused_total` |
| Audit trail | `audit_share_refused_unauthenticated` | `engram_audit_share_refused_unauthenticated_total` |
| Audit trail | `audit_share_refused_realm` | `engram_audit_share_refused_realm_total` |
| Audit trail | `audit_share_refused_system` | `engram_audit_share_refused_system_total` |
| Audit trail | `audit_repeats_counted` | `engram_audit_repeats_counted_total` |
| Audit trail | `audit_hold_timeouts` | `engram_server_audit_hold_timeouts_total` |
| Audit trail | `audit_withheld` | `engram_server_audit_withheld_total` |
| Audit trail | `audit_export_outages` | `engram_audit_export_outages_total` |
| Audit trail | `audit_exports_out` | `engram_audit_exports_out` |
| Audit trail | `audit_sync_max_ms` | `engram_audit_sync_max_microseconds` |
| Audit trail | `audit_slow_syncs` | `engram_audit_slow_syncs_total` |
| Audit trail | `audit_beacon_max_ms` | `engram_audit_beacon_max_microseconds` |
| Audit trail | `audit_answered_age_max_ms` | `engram_audit_answered_age_max_microseconds` |
| Audit trail | `audit_hold_wait_max_ms` | `engram_server_audit_hold_wait_max_microseconds` |
| Audit trail | `audit_files_put_off` | `engram_audit_files_put_off_total` |
| Audit trail | `audit_rotations_forced` | `engram_audit_rotations_forced_total` |

## Memory

```text
[engram-server] t=1757430000123 memory: cache 3812/4096 MB, adjacency 4894 MB in 318 table(s) (5120 MB allocated),
memberships 210 MB in 457 label(s), range indexes 88 MB in 12 index(es),
property columns 512 MB in 40 column(s), building 0 MB in 0 build(s) (measured 0 MB), statements 640 MB in 3
(largest 512 MB), results 24 MB, transactions 32 MB in 2; rss 11204 MB (anon 10790 MB, file 414 MB, shmem 0 MB),
unattributed 772 MB
```

The server builds this figure every 30 seconds, whatever `ENGRAM_STATS_SECS` says, because it walks every open graph. It
prints the line when any byte figure moved by more than 64 MiB since the last one. The
[gauges](./observability.md#the-memory-lines-figures) are set every time.

**Watch `unattributed`.** It is `rss` less every other term: memory the engine cannot account for. Steady growth is
fragmentation or a leak. On Linux, check
[transparent huge pages](./tuning-memory.md#unattributed-stays-high-on-linux-transparent-huge-pages) first.

These are the terms. Three are there only while they hold something:

| Term | What it counts |
|---|---|
| `cache <n>/<budget>` | The paged store's block cache, against `--paged-cache-mb` |
| `adjacency` | What the adjacency tables hold. `allocated` is the memory they have taken, spare room included |
| `memberships` | Label memberships |
| `range indexes` | Range and composite indexes, by their entries and a sample of their keys' size |
| `property columns` | Cached property columns |
| `algorithm projections` | Parts of graphs kept for the next run of a graph algorithm, while any is |
| `statement caches` | Parsed statements kept for the next time they are sent, while any is |
| `identities kept` | The [imported identities](../using/imported-identity.md) of the nodes read last, about 110 MB at most |
| `building` | What index builds in flight have reserved, each at its estimated peak. `measured` is what they say they hold. While one runs, the parentheses also name the largest and its thread |
| `statements` | What running statements hold, how many run, and the largest |
| `results` | Results held for clients, less what the clients have read |
| `transactions` | Buffered writes and read sets of open transactions between their statements |
| `rss` | The memory the platform holds against the process: the resident set on Linux, the private commit on Windows, the physical footprint on macOS. This is the figure the memory ceiling uses |
| `anon`, `file`, `shmem` | Linux only: memory the process allocated, files it maps (the kernel can drop these), and shared memory |
| `unattributed` | `rss` less everything above and below. Where a term has two figures, the larger counts |

`statements`, `results` and `transactions` are estimates from each value's layout. They are 0 on a server with no memory
ceiling. Where the platform cannot be read, `rss` and `unattributed` print 0, which means no reading.

These appear only when there is something to say:

| Term | What it counts |
|---|---|
| `index copies no seek holds` | Index copies loaded from disk that no query has used |
| `range files held for adoption` | Range-index files loaded and not yet taken by a graph |
| `key filters` | Key filters of the open segments |
| `segment indexes` | Block indexes of the open segments, from 1 MB |
| `resident segments` | Sealed segments held in memory and not yet written to disk |
| `log entries` | Commit-log entries held in memory |
| `vector indexes`, `text indexes`, `degree tables` | Those structures |
| `adjacency snapshots`, `relationship populations` | Small caches kept beside the adjacency tables |
| `change logs` | Logs the derived structures catch up from |
| `held by statements after their let-go` | Structures the engine has let go of that a running statement still uses |
| `cache target <n> of <budget> MB (floor <n>)` | The block cache's target under memory pressure |
| `reclaimed <n> MB in <n> step(s)` | What the memory reclaim has let go of since the start |
| `stopped <n> holder(s) holding <n> MB` | Statements, results and transactions stopped for memory |
| `admission narrowed`, `admission refusing` | The governor is not admitting every statement |
| `besides the cache at most <n> MB since the last line, rising at most <n> MB between wakes` | The highest that memory outside the block cache stood since the last line, and its largest rise between two readings. Use it to size the cache |

What to do about a growing term is in
[Memory grows without bound](./tuning-memory.md#memory-grows-without-bound).

### Statements holding memory

At or past 80% of the memory ceiling, each report also names the five largest running statements, whether or not the
memory line is printed:

```text
[engram-server] t=1757430000123 memory past the reclaim line: statement 1 of 3 in flight on conn 129, running 41 s,
holding 512 MB (building 64 MB) in realm 1: MATCH (b:Book) WHERE b.title = ? RETURN b (digest 5c1d0e3b9a7f2e61)
```

The shape is cut to 120 characters. The digest is its first sixteen hexadecimal digits, the same digest an audit record
of the statement carries.

## Lines about memory pressure

What each stage does is in [Refused queries and memory](./tuning-memory.md).

| Line contains | Meaning |
|---|---|
| `memory ceiling reached at` | New statements are refused from now |
| `memory held at` | Admission narrows to one statement per tenant |
| `memory rose 2% while admission was narrowed` | Every new statement is refused again |
| `memory back to` | Everything is admitted again |
| `memory ceiling refused a statement`, `memory admission narrowed refused a statement` | One such refusal |
| `row budget refused a statement` | A row-budget refusal, with the share, the tenant's part and the statements in flight |
| `statement memory bound refused a statement` | A statement was past its share. Gives the pool, the share and the reason. The first five, then one line a minute at most |
| `memory: refused at the reclaim line` | The statement a reclaim refused |
| `memory reclaim step #<n>` | What a step let go of, then how far memory fell, then how long the fall took |
| `memory reclaim: give-back #<n>` | Memory that a spill, or statements ending, gave back |
| `memory reclaim's descent paused` | Letting go of more would not bring memory down |
| `the block cache's target raised to` | Pressure has passed, and the cache grows again |
| `memory: stopped the statement on conn` | A running statement stopped |
| `memory: dropped the result held for conn` | A result dropped |
| `memory: rolled back the transaction open on conn` | An open transaction rolled back |
| `did not build`, `stopped building` | An index build declined or stopped. Queries scan instead |
| `seek(s) of <index> answered by a scan since its last line` | An index queries want and do not have, at most once a minute for each index |

## Lines about storage

| Line contains | Meaning |
|---|---|
| `a group-commit sync holding` | A log sync of 100 ms or more: see below |
| `spill planned`, `spilled <n> segment(s) to paged` | Sealed segments written to disk |
| `WAL checkpointed below seq` | The log dropped what the segments now hold |
| `paged compaction started by`, `paged-compacted in` | A compaction, with what asked for it: the segment count, tombstone density, a history purge or the cadence floor |
| `paged compaction declined` | The volume lacks room |
| `spill FAILED`, `WAL checkpoint FAILED` | Read the error. Acknowledged writes are safe, but memory or the log grows until it succeeds |
| `the history purge waits` | A reader holds back an erasure |
| `checkpoint in <n> ms` | `engram.checkpoint` finished |
| `derived refresh in`, `range fold in`, `adjacency brought current in` | Background upkeep of the derived structures |
| `backup to '<dir>' finished`, `backup to '<dir>' FAILED` | A backup's end |
| `property columns kept since the last report` | The columns queries gathered most, by tenant, label and property |
| `block misses by shape` | Hourly, on a paged server: which statements missed the block cache most, by digest |

### Slow log syncs

A sync or a seal of 100 ms or more gets a line, one a second at most, once the replies it held are released:

```text
[engram-server] t=… a group-commit sync holding 32 reply(ies) took 812 ms; 3 more over 100 ms since the last line, the longest 455 ms
```

Read this first when every session pauses at once. The sync waits for its own records to reach the disk behind whatever
else is queued there. During a compaction, at the default `--background-sync-mb 32`, a busy paged server reports some
slow syncs, and that is expected. One outside a compaction, with nothing large being written, points at the storage
itself. See [Every session pauses at once](./tuning.md#every-session-pausing-at-once).

## Lines about faults

| Line contains | What to do |
|---|---|
| `thread panicked and has ended` | A server thread ended by a fault. `/healthz` fails when it was an essential one. Restart, and report the line |
| `FATAL:` | The server is stopping, usually because the log refused a write. See [A write-ahead log that refuses a write](../using/durability.md#a-write-ahead-log-that-refuses-a-write) |
| `is REFUSED:` | One graph is not served. The line says why |
| `OFFLINE: its key custodian did not answer` | A tenant or namespace whose keys cannot be reached |
| `refused at the wire and dropped` | A client sent bytes the protocol refuses. The first five, then every thousandth |
| `WEAKENED DEFAULT:` | At the start: a setting less safe than the default |

## The audit trail

The trail's records are in its own files. These log lines and counters describe its health.

On a healthy trail only `audit_records`, `audit_repeats_counted` and, when busy, `audit_files_put_off` move. The four
`_max_ms` fields are the longest times since the start. When any other field moves, the trail is under pressure or its
export is down. The trail records that too: a loss on the next record it writes, an outage as a record of its own.

| Field | How to read it |
|---|---|
| `audit_lazy_dropped` | Records dropped for want of room, or offered while the trail was stopping: a session opening or closing, a key made or unwrapped. Each loss is reported on the next record, except one offered after the trail stopped, which is only counted |
| `audit_durable_refused` | Records that had to be on disk before their reply and were not. Under `fail_closed`, the default, each refuses its statement. Under `fail_open` the statement runs, and the next record reports the gap |
| `audit_hold_timeouts`, `audit_withheld` | A held reply waits two seconds for its records. If one is not durable by then, is refused, or its trail has gone, the reply is withheld and the connection closed |
| `audit_export_dropped` | Syslog lines still unsent thirty seconds after the trail stopped. The next start sends them again |
| `audit_export_lost` | Records dropped from the chain that an export target was not sent, once for each target. Expected 0 |

When a hold gives up, the server writes one line in ten seconds at most:

```text
[engram-server] t=<ms> audit hold: <n> record(s) given up on (<why>), of kinds <kinds>; <n> repl(ies) withheld; the trail <answered> and has been in its <step> step for <ms> ms; <longest>; the batch that waited longest waited <ms> ms
```

`<step>` names what the trail was doing: `sync` is the disk under the chain or the beacons, `take` a pass not yet begun,
`names` the identities a pass recorded, and `export`, `table` and `rotation` the trail's own files. With
`audit_sync_max_ms` and `audit_beacon_max_ms`, it tells you whether the disk or the thread kept the records waiting.

### What delays a record

The trail works in passes. Each pass makes its records durable, answers whoever waits for them, then appends the
identities it recorded for the first time. Those are always written at once: without them the records would name nobody.

Its other files come after: export targets and their cursors, the subject table's remaining files, and rotation. They are
written one step at a time.

- A waiting record is served before the next step, for up to five seconds. After that the trail alternates: one step,
  then the waiting record.
- A rotation is put off while records wait, until it is one `rotation_interval_secs` late. Then it is made anyway and
  counted in `audit_rotations_forced`. So the chain holds at most one interval's records past their retention.
- Every record is durable before it is answered in either case.

A slow disk still delays records. The chain's sync, and the beacon's publish on its own disk, are on the way to every
answer. If either takes more than two seconds, the connections whose records wait are closed.

## In the source

| What | Where |
|---|---|
| The periodic lines | [`crates/engram-server/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/lib.rs): `counters_line`, `memory_line_with`, `name_statements_in_flight`, `SlowPauses` |
| The reclaim's part of the memory line, and its own lines | [`crates/engram-server/src/memory_reclaim.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/memory_reclaim.rs): `memory_reclaim_clause` |
| The one way a line is written, and the sink | [`crates/engram-observe/src/log.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-observe/src/log.rs): `line`, `one_line`, `set_sink` |
| Escaping of names | [`crates/engram-observe/src/client_text.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-observe/src/client_text.rs) |
| The audit trail's passes | [`crates/engram-server/src/audit.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/audit.rs) |
| Tests | [`crates/engram-server/tests/the_memory_lines_figures_are_its_gauges.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/the_memory_lines_figures_are_its_gauges.rs), [`the_audit_health_counters_appear_in_the_counters_line.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/the_audit_health_counters_appear_in_the_counters_line.rs) |

## Next

- [Counters and observability](./observability.md)
- [Statement timing and tracing](./observability-tracing.md)
- [Refused queries and memory](./tuning-memory.md)
