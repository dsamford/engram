# Counters and observability

Engram reports what it is doing in three places: Prometheus metrics, lines on standard error, and traces of single
statements. Read this page to set up monitoring, to choose alerts, and to look up a metric.

| Page | Answers |
|---|---|
| This page | How to scrape the server, what to alert on, and every exported metric |
| [Log lines](./observability-logs.md) | What the periodic counters and memory lines mean, and which other lines to look for |
| [Statement timing and tracing](./observability-tracing.md) | Where one statement's time and memory went |

The diagram shows where each kind of signal leaves the server.

```mermaid
flowchart LR
    S["Engine and server"] --> C["Process-wide counters"]
    S --> T["Statement timings"]
    C --> M["GET /metrics"]
    T --> M
    T --> J["GET /statement-shapes"]
    S --> H["GET /healthz"]
    C --> L["Log: counters and memory lines"]
    S --> E["Log: events, slow statements"]
    A["Audit trail"] --> X["Its own files and exporters"]
```

The audit trail is separate: see [`[audit]`](configuration-audit.md#audit).

## Turn metrics on

Metrics are off until you give them an address:

```sh
engram-server 127.0.0.1:7687 --data-dir ./data --metrics-addr 127.0.0.1:9464
```

```text
[engram-server] metrics on http://127.0.0.1:9464/metrics
```

The listener is separate from Bolt, so a scrape never waits behind a query.

| Request | Answer |
|---|---|
| `GET /metrics` | Every series below, in Prometheus text format 0.0.4 |
| `GET /healthz` | `200` and `ok`, or `503` and the reason |
| `GET /statement-shapes` | Response times by statement, as JSON: see [Each shape's response times](./observability-tracing.md#each-shapes-response-times) |

A Prometheus scrape job:

```yaml
scrape_configs:
  - job_name: engram
    scrape_interval: 15s
    static_configs:
      - targets: ["127.0.0.1:9464"]
```

An OpenTelemetry collector reads the same address with its Prometheus receiver. Engram has no push exporter and no
`tracing` integration.

> **The listener has no authentication.** Bind it to loopback or a private interface. An address off loopback is
> refused unless the configuration sets `allow_plaintext` under [`[transport]`](./configuration.md), and is then
> reported as a weakened default.

The listener answers one request at a time, and gives each five seconds from its connection. A slower client is dropped
with no answer, so it delays the next scrape or health check by five seconds at most.

## Health checks

`GET /healthz` answers `503` in three cases:

| Case | Body begins | What happens next |
|---|---|---|
| The write-ahead log refused a write | `unavailable: the write-ahead log refuses every write` | The server is stopping, with exit status 3 |
| An embedded database is poisoned | `unavailable:` and the reason | It answers nothing until it is closed and opened again |
| A thread the server needs has ended by a fault | `degraded: thread(s)` and their names | The work of that thread is not done until a restart |

Those threads include maintenance, refresh, statistics, the flusher, the memory reclaim, the statement watchdog and key
rotation. The check does
not run a query, and does not turn unhealthy when statements are refused for memory.

The listener starts while the server is still starting. For readiness, wait until a query is answered, or for the
`listening on` line.

## What to alert on

| Signal | Expression | Why |
|---|---|---|
| The process is down or unhealthy | `/healthz` does not answer `200` | There is no failover |
| Memory near the ceiling | `engram_memory_rss_mb / engram_memory_max_mb > 0.8` for some minutes | The engine is giving up its caches, and refusals follow at 90% |
| Statements refused for memory | `rate(engram_memory_refusals_total[5m]) > 0` or `rate(engram_memory_statement_bound_refusals_total[5m]) > 0` | Clients see transient errors |
| Holders stopped for memory | `increase(engram_memory_stops_total[5m]) > 0` | The last step before the process would run out |
| Seeks answered by scans | `rate(engram_seeks_scanned_for_a_let_go_index_total[5m]) > 0` | An index given up for memory is still wanted |
| Slow log syncs | `rate(engram_flusher_slow_syncs_total[5m])` rising | Every session pauses at once |
| Group commit is not grouping | `rate(engram_log_fsyncs_total[5m]) - rate(engram_audit_batches_total[5m])` close to the write rate with many writers | Expected on a disk faster than a statement: see [Group commit](../using/durability.md#group-commit) |
| Contention getting worse | `rate(engram_bolt_won_at_total{attempt="5"}[5m])` rising, `engram_bolt_max_attempts` | Statements need nine attempts or more |
| Adjacency tables rebuilt, not repaired | `rate(engram_adj_tables_built_total[5m])` steady | Expensive work repeats |
| Reads walking the store | `engram_adj_stale_declined_to_walk_total` far above `engram_adj_stale_served_unmoved_total` | Throughput alone does not show it |
| The CPU quota throttles the process | `rate(engram_cgroup_cpu_throttled_periods_total[5m]) / rate(engram_cgroup_cpu_periods_total[5m])` | Threads wait for the next period, and statements take that much longer. `engram_thread_runqueue_wait_micros_total` shows the wait |
| A pinned snapshot keeps old versions | `engram_server_oldest_snapshot_pin_age_ms`, or `engram_store_commit_ts - engram_store_gc_watermark` | Compaction cannot remove what a reader may need |
| Erased data still on disk | `engram_server_history_purge_held_ms > 0` for some minutes | A reader holds back a shred, a dropped namespace or an `ENCRYPT` |
| Too little room to compact | `engram_store_volume_free_bytes < 2 * engram_store_bytes` | A full compaction writes the store again before it removes its inputs. Without room it is declined, and the segments stay |
| The log's volume filling | `engram_wal_volume_free_bytes < 0.1 * engram_wal_volume_total_bytes`, with `--wal-dir` | A log that cannot write stops the server |
| A purge that does not get done | `engram_server_history_purge_owed_ms` above an hour, or `engram_server_history_purges_failed_total` rising | What was dropped or encrypted can still be read in the files |
| Backups | `time() - engram_backup_last_success_timestamp_seconds` over two periods, or `increase(engram_backup_failures_total[1d]) > 0` | The last good backup is getting old. [What to do](../using/operations.md#when-a-scheduled-backup-does-not-run) |
| No room for both compactions and backups | `engram_server_compactions_into_the_backup_reserve_total` rising | Enlarge the volume, or put the backups on another |
| Audit records lost or refused | `engram_audit_lazy_dropped_total`, `engram_audit_durable_refused_total` rising | Under `fail_closed` a refused record refused its statement. Under `fail_open` the statement ran without it. A dropped record is reported on the chain, but its content is lost |
| Audit records late | `rate(engram_server_audit_hold_timeouts_total[5m]) > 0` | Under `fail_closed` each closes a connection. `engram_audit_slow_syncs_total` and `engram_audit_beacon_max_microseconds` say whether the disk is the cause |
| An audit export target down | `engram_audit_exports_out > 0` | The chain keeps every record, and the collector lacks them until it is back |
| A server fault | `engram_server_threads_ended_by_a_panic_total`, `engram_server_connection_panics_total` or `engram_store_unviewed_accesses_refused_total` above 0 | Report it |

## Every exported metric

One row for each series, grouped by area. A counter's name ends in `_total`; every other series is a gauge. Counters
start at 0 with the process. Labels are in braces after the name. "—" in the last column means the series explains
another one and needs no action of its own. Where a row says "tenant", the server's own logs say "realm".

The `# HELP` text of each series on `/metrics` says the same at more length.

#### Statement time

How the phases are defined is on [Tracing](./observability-tracing.md#where-a-statements-time-goes).

| Series | Type | Meaning | What to do |
|---|---|---|---|
| `engram_statement_phase_micros_total{kind,phase}` | counter | Microseconds statements spent in each phase. `kind` is `read` or `write`; `phase` is `queue`, `behind`, `parse`, `execute`, `commit`, `durable` or `total` | Find the phase that grew, then act on it: `queue` is workers, `durable` is the disk or the audit trail |
| `engram_statement_phase_slower_than_total{kind,phase,ms}` | counter | Statements whose phase took at least `ms` milliseconds: 0.1, 0.25, 0.5, 1, 2, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000, 30000, 60000 and 300000 | Use the difference between two scrapes for a window's percentiles |
| `engram_statements_timed_total{kind}` | counter | Statements timed | The denominator for the two series above |
| `engram_statements_slow_total{kind}` | counter | Statements whose total reached `slow_statement_ms` | Read the `slow statement` log lines |
| `engram_slow_statement_lines_passed_over_total` | counter | Slow statements with no log line of their own; one line is written a second at most | If it rises, use `/statement-shapes` instead of the log |
| `engram_statements_in_flight` | gauge | Statements executing now | Compare with the worker count |

#### Conflicts and validation

| Series | Type | Meaning | What to do |
|---|---|---|---|
| `engram_store_txn_conflicts_total` | counter | Commits that validation refused | A rising rate is contention: see [Conflicts are high](./tuning.md#conflicts-are-high) |
| `engram_bolt_autocommit_reruns_total` | counter | Autocommit statements run again after a conflict | As above |
| `engram_bolt_won_at_total{attempt}` | counter | Autocommit write statements by the attempt that committed. `attempt` is a bucket: `1` first, `2` second, `3` third or fourth, `4` fifth to eighth, `5` ninth or later | Healthy is weighted to `1`. Alert when `5` rises |
| `engram_bolt_max_attempts` | gauge | The most attempts one statement needed before it committed. One that gave up is not counted | As above |
| `engram_bolt_conflict_class_total{class}` | counter | Conflicts by the kind of key they named: `0` guard row, `1` uniqueness marker, `2` adjacency, `3` membership, `4` node or relationship record, `5` other | Tells you what the statements contend on |
| `engram_bolt_escalations_total` | counter | Times a statement that lost a conflict on a key it also writes took locks on the keys it writes, so that its next run queues and does not race. From the first such conflict on | Normal under contention |
| `engram_bolt_escalated_losses_total` | counter | Conflicts suffered while escalated | A rising rate means a hot key that locks do not cover |
| `engram_store_phantom_conflicts_total` | counter | Commits refused because a node committed meanwhile matches a pattern the transaction read | Normal for writers that read by pattern: see [Isolation](./tuning.md#isolation) |
| `engram_store_precision_passes_total` | counter | Commits whose read patterns were tested against what committed meanwhile and found no match | — |
| `engram_store_precision_tested_before_the_latch_total` | counter | Commits that tested their patterns in rounds, because more than 4,096 node records were committed meanwhile | Normal beside a large load |
| `engram_store_precision_refused_after_rounds_total` | counter | Commits refused because after the last round there was still more to test: over 4,096 new records, or more than the commit window keeps. Drivers retry | If it rises, load in smaller batches or at another time |
| `engram_store_commits_that_walked_total` | counter | Commits whose transaction was older than the commit window, and which read the store to test their patterns | If it rises, commits take longer: shorten the transactions |
| `engram_store_records_walked_by_commits_total` | counter | Node records those commits read | What old transactions cost |
| `engram_store_precision_delta_max` | gauge | The most node records one commit's pattern test had to read | Past 4,096 it is tested in rounds |
| `engram_precision_body_starts_registered_total` | counter | Nodes looked for by a map inside a `CALL`, `COUNT`, `EXISTS` or `COLLECT` body, recorded once a transaction and tested at its commit | — |
| `engram_precision_start_site_could_not_say_total` | counter | Pattern starts that registered nothing to test, because the engine could not say whether the clause has a `WHERE` | Expected 0. Report anything else |
| `engram_unminted_name_phantoms_total` | counter | Commits refused because something committed meanwhile matches a read of a label, property or relationship type that did not exist yet | The retry succeeds |
| `engram_unminted_name_refusals_total` | counter | Commits refused as a precaution at a namespace's first new name | At most one in a namespace's life |
| `engram_commits_refused_target_newer_than_snapshot_total` | counter | Commits refused because a write's target was committed after the transaction began. The first, and each power of two, logs a warning with the node's id | The client may run it again |
| `engram_reads_run_again_for_an_entity_gone_total` | counter | Times a read was run again because another transaction deleted a node or relationship it had matched. At most eight a read | — |
| `engram_reads_past_their_runs_total` | counter | Reads that met such a delete at every run, or that call a procedure and are not run again. The client gets a code its driver retries | Above 0 only beside a steady stream of deletes |
| `engram_statements_conflicted_on_an_entity_gone_total` | counter | Statements of a transaction that can write, ended as a conflict for the same reason | Normal beside deletes: the server or the driver runs them again |
| `engram_entities_lost_total{kind}` | counter | Statements that met a `node` or `relationship` the graph names and the store has no record of, again after 10 seconds or more | **Alert above 0: this is damage, not load.** The log names the entity |
| `engram_label_wide_restrictions_past_the_cap_total` | counter | Writing clauses with more values than the transaction has room to register. They register the whole label, so any change to the label refuses the commit | Batch the write into smaller transactions |
| `engram_store_put_put_exempted_total` | counter | Write-write conflicts waived because both sides wrote the same guard row | — |
| `engram_store_reads_admitted_by_precision_total` | counter | Reads accepted because nothing they depended on changed, which whole-node validation would have refused | — |
| `engram_store_range_reads_refused_past_the_point_read_cap_total` | counter | Commits refused because rows deleted under their range reads needed more than 1,553 point reads to judge (a millisecond's worth, at the 644 ns one read was measured to cost on a warm page cache) | Follows deletes of nodes with many relationships. The client may run it again |
| `engram_store_range_reads_refused_past_the_latch_budget_total` | counter | The same, when those reads took one millisecond before reaching the cap | A cold or slow disk. The client may run it again |
| `engram_store_reads_refused_past_the_latch_budget_total` | counter | Commits refused because their transaction was older than the recent-commit window, and comparing what it had read took all the time or reads one commit may spend while other writers wait | Shorten long transactions. The client may run it again |
| `engram_store_validate_from_window_total` | counter | Validations answered from the recent-commit window | — |
| `engram_store_validate_fell_back_total` | counter | Validations that read each key instead, because the transaction was older than the window | Shorten long transactions |
| `engram_store_validate_fallback_keys_total` | counter | Keys those validations read | Their cost |
| `engram_store_validate_fallback_keys_max` | gauge | The most keys one such validation read while every other writer waited | High: a large, old transaction held up writers |
| `engram_store_window_entries_scanned_total` | counter | Commit-window entries that validation scanned | — |
| `engram_commits_stepped_out_of_stamp_order_total` | counter | Commit steps taken below a stamp that had already stepped. A diagnostic, not an exact count of commits | — |
| `engram_commits_published_beside_another_total` | counter | Times a graph's write began publishing while another was publishing. A diagnostic, not an exact count | — |
| `engram_graph_writes_published_without_a_transaction_total` | counter | Graph writes published with no transaction around them: direct writes, a schema statement's own writes, writes under `--bulk-ingest` | — |
| `engram_change_feed_values_unreadable_total` | counter | Values the change feed met and could not read, a newer version's or damaged. The change is given with the property's name among its `unreadable` | — |
| `engram_transactions_published_without_a_restamp_plan_total` | counter | Writing transactions that published without noting their changes on the cached property columns | — |
| `engram_transactions_carried_without_a_node_write_total` | counter | Transactions that wrote only rows no cached property column reads, and kept every column current | — |

#### Log and durability

| Series | Type | Meaning | What to do |
|---|---|---|---|
| `engram_log_fsyncs_total` | counter | Syncs of the write-ahead log **and of the audit chain**, which is a log of the same kind | Subtract `engram_audit_batches_total`, then compare with the write rate: with concurrent writers it should be lower. See [Group commit](../using/durability.md#group-commit) |
| `engram_flusher_sync_microseconds_total` | counter | Microseconds spent in group-commit syncs. Every held reply waits on one | Divide by the syncs for the mean |
| `engram_flusher_sync_max_microseconds` | gauge | The longest group-commit sync since the start | — |
| `engram_flusher_slow_syncs_total` | counter | Group-commit syncs of 100 ms or more. Each is a pause for every session | Alert on the rate: see [Every session pauses at once](./tuning.md#every-session-pausing-at-once) |
| `engram_flusher_seals_total` | counter | Seals the flusher ran. A seal moves the write tail into a segment and holds writers out meanwhile | — |
| `engram_flusher_seal_microseconds_total` | counter | Microseconds the flusher spent sealing | — |
| `engram_flusher_seal_max_microseconds` | gauge | The longest seal, with its wait for the log latch | See `engram_store_seal_writers_held_max_microseconds` |
| `engram_store_sealed_versions_total` | counter | Versions that seals moved out of the write tail | — |
| `engram_store_seal_log_latch_wait_microseconds_total` | counter | Microseconds seals waited for the log latch. They hold nobody out meanwhile | — |
| `engram_store_seal_drain_wait_microseconds_total` | counter | Microseconds seals held writers out while commits already in the log reached the tail and readers left it | — |
| `engram_store_seal_move_microseconds_total` | counter | Microseconds seals held writers and the tail's readers out while moving its rows into a segment | — |
| `engram_store_seal_writers_held_max_microseconds` | gauge | The longest that one seal held writers out | If it is long, lower `--seal-after` |
| `engram_store_log_bytes_copied_total` | counter | Bytes copied into log records | — |
| `engram_store_records_refused_past_bound_total` | counter | Writes refused because one record would pass 1 GiB | Store the value elsewhere |
| `engram_wal_volume_free_bytes` | gauge | Bytes free on the log's volume. Given only with `--wal-dir`, once maintenance has read it | Alert under 10% of the total: a log that cannot grow stops the server |
| `engram_wal_volume_total_bytes` | gauge | The size of that volume. Given under the same condition | — |
| `engram_backup_last_success_timestamp_seconds` | gauge | When the last finished backup of the paged store began, in Unix seconds. A schedule sets it at the start from the newest complete backup it finds. 0 until one has finished | Alert when it is older than two periods |
| `engram_backup_failures_total` | counter | Backups that failed, and scheduled rounds not begun for want of room or of an audit record, or for a compaction. Each round counts once, when its first try ends. A round skipped because a backup was running is not counted | Alert above 0, and read the log |
| `engram_backup_rounds_tried_again_total` | counter | Later tries of rounds refused for want of room or for a compaction, however they ended | — |
| `engram_backup_next_due_timestamp_seconds` | gauge | When the next round or try is due, in Unix seconds. 0 without a schedule, and in the past while a round runs or waits | — |
| `engram_backup_last_round_not_run{reason}` | gauge | 1 for the reason the last round did not back the store up: `room`, `merge`, `failed`, or `none` | [What to do](../using/operations.md#when-a-scheduled-backup-does-not-run) |

#### Store, segments and compaction

| Series | Type | Meaning | What to do |
|---|---|---|---|
| `engram_store_commit_ts` | gauge | The newest visible commit timestamp | Note it before a risky change: it is what `--as-of` takes |
| `engram_store_gc_watermark` | gauge | The oldest pinned timestamp, or the newest when nothing is pinned | A growing gap behind `engram_store_commit_ts` keeps old versions |
| `engram_store_view_floor` | gauge | The oldest timestamp a [point-in-time read](./procedures-snapshots.md) can take | — |
| `engram_store_log_entries` | gauge | Log entries appended, released ones included | — |
| `engram_store_log_earliest` | gauge | The oldest log entry still held in memory, where the [change feed](./procedures-change-feed.md) begins | A consumer behind it must start again |
| `engram_store_segments` | gauge | Sealed segments | Many segments slow point reads: see `--compact-after` |
| `engram_store_tail_versions` | gauge | Versions written and not yet sealed into a segment | Above 0, no range read [streams](#block-cache-and-storage-reads) |
| `engram_store_bytes` | gauge | Bytes the paged store's directory holds, without a log kept beside it. Read by maintenance | Watch its growth |
| `engram_store_volume_free_bytes` | gauge | Bytes free on the paged store's volume. Given once maintenance has read it | Alert below twice `engram_store_bytes`: a full compaction needs the room |
| `engram_store_volume_total_bytes` | gauge | The size of that volume | — |
| `engram_server_oldest_snapshot_pin_age_ms` | gauge | How long versions have gathered behind the oldest pin, held by a statement, an open transaction or a point-in-time read. Over by at most a second; at least an hour when the pin is older than an hour | End the long transaction |
| `engram_server_paged_compactions_total` | counter | Paged compactions started | — |
| `engram_server_paged_young_merges_total` | counter | Of those, merges of the young segments that leave the base as it is | — |
| `engram_server_paged_compactions_by_cadence_total` | counter | Of those, the ones `--compact-every` started | — |
| `engram_server_compactions_asked_for_tombstones_total` | counter | Compactions started by the share of deleted versions, not the segment count | — |
| `engram_server_compactions_declined_for_room_total` | counter | Paged compactions not started because the volume lacks room | Free space, or move the store |
| `engram_server_compactions_put_off_for_a_backup_total{reason}` | counter | Compactions put off to leave [a backup its room](../architecture/paged-mode-spill-compaction.md#beside-a-backup): `due`, a round due within the hour; `running`, a backup that runs | — |
| `engram_server_compactions_into_the_backup_reserve_total{reason}` | counter | Urgent compactions that took that room: `purge`, `segments`, or `waited` (put off for three hours) | Rising: enlarge the volume, or put the backups on another |
| `engram_store_compaction_written_bytes_total` | counter | Bytes compactions wrote. A full one writes the whole store | High against your write rate: raise `--compact-fold-percent` |
| `engram_store_compaction_last_output_bytes` | gauge | The size of the last compaction's file | — |
| `engram_store_compaction_paced_bytes_total` | counter | Bytes of compacted segment written at the background rate. 0 under `--background-write-mb-per-sec 0` | — |
| `engram_store_compaction_merge_held_bytes` | gauge | Memory the running compaction holds; 0 when none runs | — |
| `engram_server_spills_beside_a_compaction_total` | counter | Spills that started while a compaction ran | — |
| `engram_store_spill_syncs_total` | counter | Spilled segments synced | — |
| `engram_store_spill_planned_segments` | gauge | Resident segments the last spill planned to write | — |
| `engram_store_spill_planned_bytes` | gauge | Memory those segments held | — |
| `engram_store_spill_planned_log_bytes` | gauge | Memory the commit log held when that spill planned | — |
| `engram_server_maintenance_seals_total` | counter | Seals the maintenance thread ran on a paged store | — |
| `engram_server_maintenance_quiescent_seals_total` | counter | Of those, seals of a tail that stood still for a tick and held 4,096 versions, or stood beside fewer than four segments | — |
| `engram_server_maintenance_age_seals_total` | counter | Of those, seals of a tail that had held versions for 60 ticks (five minutes by default) | — |
| `engram_server_maintenance_small_tails_left_total` | counter | Ticks that left a small tail beside four segments or more to the age seal | — |
| `engram_server_history_purges_total` | counter | History purges finished: old values are gone from the segments and the log | Confirms a shred, a dropped namespace or an `ENCRYPT` |
| `engram_server_history_purge_held_ms` | gauge | How long a reader's pin has held the purge back; 0 when none is held | Above 0, the old values are still in the files. End the reader |
| `engram_server_history_purge_owed_ms` | gauge | How long a purge has been owed; 0 when none is. Starts again at a start | Above an hour: read the log |
| `engram_server_history_purges_failed_total` | counter | Tries of a purge that ran and did not finish. Each is tried again, after a wait that doubles | Rising: the log says why |
| `engram_server_history_purges_asked_again_total` | counter | Of those, the ones that ended without a word and that the server asked for again | — |
| `engram_server_databases` | gauge | [Databases](../using/databases.md) beside the namespaces' homes, stopped ones included | — |
| `engram_server_databases_awaiting_purge` | gauge | Dropped databases whose rows can still be read in the files. Always 0 with encryption at rest | Above 0 for hours: look at the purge |
| `engram_server_databases_closed` | gauge | Databases whose entry in the list cannot be read or contradicts another. Nothing opens them, and the log names each at a start | Above 0: read the log |
| `engram_server_history_purges_declined_for_room_total` | counter | Purges declined because the volume lacks room. The old values stay in the files until it runs | Free space |

#### Block cache and storage reads

| Series | Type | Meaning | What to do |
|---|---|---|---|
| `engram_store_paged_preads_total` | counter | Reads of segment files | Against the statement rate, how much goes to disk |
| `engram_store_paged_block_hits_total` | counter | Cache hits of point reads. Stays 0 under `--no-block-returns` | With the misses, the hit ratio of point reads |
| `engram_store_paged_block_misses_total` | counter | Cache misses of point reads. A scan's hits and misses are in neither series | A rising rate with a full cache: see [Sizing the block cache](./tuning-memory.md#sizing-the-block-cache) |
| `engram_store_paged_block_evictions_total` | counter | Blocks evicted | — |
| `engram_store_paged_blocks{queue}` | gauge | Blocks held now, by queue: `probation` or `main` | — |
| `engram_store_paged_ghost_keys` | gauge | Keys of dropped blocks the cache remembers. One read again goes to the main queue | — |
| `engram_store_paged_blocks_missed_distinct_last_hour` | gauge | Distinct blocks missed in the last whole hour, an estimate with about 1.6% error | Far below the misses means the same blocks are read again: a larger cache helps |
| `engram_store_paged_block_returns_total{read,evicted_by,within}` | counter | Sampled blocks (one in 64) read again after eviction. `read` is `point` or `scan`; `evicted_by` is `cut` (memory reclaim), `probation` or `main`; `within` is `1m`, `10m`, `1h`, `6h` or `later` | Many early returns mean the cache is too small, or `cut` that memory is |
| `engram_store_paged_block_returns_recorded` | gauge | Sampled evicted blocks remembered and not yet read again | — |
| `engram_store_paged_block_returns_forgotten_total` | counter | Sampled evicted blocks forgotten before any return | What the returns cannot see |
| `engram_store_paged_block_misses_sampled_total{kind}` | counter | Sampled misses by the kind of the block's first key: `node`, `edge`, `property`, `adjacency`, `index_entry`, and others. A kind appears once seen | — |
| `engram_store_paged_block_evictions_sampled_total{kind,evicted_by}` | counter | Sampled evictions by kind and cause. `evicted_by` has a fourth value here, `segment`: a compaction replaced the block's segment | — |
| `engram_store_paged_block_cache_admissions_evicting_past_need_total` | counter | Admissions that evicted more than they needed by over one block | Expected 0. Report a rise |
| `engram_store_paged_block_cache_admission_evicted_past_need_bytes_total` | counter | The bytes those evicted past their need | As above |
| `engram_store_segment_index_bytes` | gauge | Memory the open segments' block indexes hold, outside the cache | Part of the paged store's fixed cost |
| `engram_store_segment_filters` | gauge | Open segments that carry a key filter. One of more than 8 million keys carries none | — |
| `engram_store_segment_filter_bytes` | gauge | Memory those filters hold, outside the cache | As the block indexes |
| `engram_store_segment_filter_skips_total` | counter | Segments a point read ruled out by the filter, with no block read | — |
| `engram_store_segment_probes_found_total` | counter | Filtered segments whose block held the key | — |
| `engram_store_segment_probes_false_total` | counter | Filtered segments whose block did not hold it: false positives | Against the skips, about one in a hundred |
| `engram_store_segment_probes_bare_found_total` | counter | Unfiltered segments whose block held the key | — |
| `engram_store_segment_probes_bare_empty_total` | counter | Unfiltered segments whose block did not | — |
| `engram_store_segment_probes_bare_empty_from_disk_total` | counter | Of those, the blocks read from disk | Against `engram_store_paged_preads_total`, what a filter would save |
| `engram_store_span_reads_excluding_writers_total` | counter | Range reads that held writers out | Near 0 when reads and writes do not mix |
| `engram_store_span_reads_latch_free_total` | counter | Range reads that did not | — |
| `engram_store_span_reads_streamed_total` | counter | Of those, the ones read straight from the store's only segment, with nothing to merge | Near 0 while there are unsealed writes or several segments: each short read then pays for a merge |
| `engram_store_span_rows_under_latches_total` | counter | Rows read while holding writers out | High: lower `--seal-after` |
| `engram_store_span_stopped_early_total` | counter | Range reads that stopped before their end | — |
| `engram_store_span_windows_total` | counter | Windows range reads took, 64 blocks of each segment at a time | — |
| `engram_store_span_window_rows_max` | gauge | The most segment rows one window held: a range read's peak | — |
| `engram_store_column_windows_total` | counter | Windows column reads took, up to 64 blocks of each segment | — |
| `engram_store_column_window_rows_max` | gauge | The most segment rows one such window held | — |
| `engram_store_unviewed_accesses_refused_total` | counter | Store accesses refused because the thread held no key view | Expected 0. Anything else is a server fault: report it |
| `engram_seed_scan_rows_total` | counter | Nodes listed because a pattern's start took every member of its label | Against the reads, how much is scanned: see [Reads are slow](./tuning.md#reads-are-slower-than-they-should-be) |
| `engram_anchored_seed_fell_back_to_scan_total` | counter | Pattern starts with a property value to seek whose whole label was scanned: no index served it, or a seek was judged no cheaper | Check that the index exists and is built, and that the value is selective |
| `engram_every_node_listed_from_membership_total` | counter | Listings of all nodes answered from memory | — |
| `engram_every_node_listed_by_walk_total` | counter | Listings of all nodes that walked the store | Name a label in the statement |
| `engram_every_node_walked_rows_total` | counter | Node keys those walks read | — |

#### Values and records written

| Series | Type | Meaning | What to do |
|---|---|---|---|
| `engram_values_written_total{tag}` | counter | Property values written, by encoding tag (`INT64`, `STRING`, `VECTOR_F32`, and so on; an unassigned byte shows as hex). A `SET` that changes nothing still counts. A tag appears once written | — |
| `engram_set_rewritten_bytes_total{record}` | counter | Bytes of the records that property `SET`s rewrote. `record` is the record's size: `under_16k`, `16k_to_1m` or `1m_and_over` | A `SET` rewrites the whole record |
| `engram_set_changed_bytes_total{record}` | counter | Bytes of the properties that changed in them | Far below the rewritten bytes in a large band: keep wide values on a node of their own |

#### Connections and logins

| Series | Type | Meaning | What to do |
|---|---|---|---|
| `engram_server_connection_wire_refusals_total` | counter | Connections dropped because the client's bytes were refused | The log names the first five and every thousandth |
| `engram_server_connection_wire_refusals_by_cause_total{cause}` | counter | The same by cause: `byte_cap` (message too large), `depth` (nested too deep), `decode` (not valid PackStream), `protocol` (message not allowed in this state), `handshake` (not Bolt, or no common version) | `handshake` is often a port scanner or an HTTP client |
| `engram_server_connection_panics_total` | counter | Connections dropped by a fault in their session | Expected 0. Report it |
| `engram_server_threads_ended_by_a_panic_total` | counter | Server threads that ended by a fault | Expected 0. `/healthz` fails when an essential one ends. Report it and restart |
| `engram_server_connections_closed_idle_total` | counter | Connections closed by the idle read timeout | See [Connections drop](./tuning.md#connections-drop-after-five-minutes) |
| `engram_server_connections_closed_write_timeout_total` | counter | Connections closed because the client stopped reading for 60 s | Look at the client |
| `engram_server_connections_refused_by_name_total` | counter | Connections past the cap that were answered `ConnectionLimitExceeded` | Raise `--max-connections`, or pool in the client |
| `engram_server_refusals_closed_without_room_total` | counter | Connections past the cap closed with no answer: no room among the waiting refusals | A connection flood |
| `engram_server_refusals_closed_after_waiting_total` | counter | Connections past the cap closed with no answer after two seconds | As above |
| `engram_server_refusals_unanswered_total` | counter | Connections past the cap whose client left or said nothing | — |
| `engram_server_preauth_slots_held` | gauge | Connections open and not yet authenticated | Near `unauthenticated_connections` means a login storm |
| `engram_server_preauth_refused_total` | counter | Connections refused because those slots were taken | As above |
| `engram_server_preauth_deadline_expired_total` | counter | Connections dropped for not logging in in time | — |
| `engram_server_logons_taken_by_the_authentication_pool_total` | counter | Logins verified on an authentication thread | — |
| `engram_server_logons_refused_at_their_sources_share_total` | counter | Logins refused because their source held its share of the queue | One address is flooding logins |
| `engram_server_undeclared_coordinates_refused_total` | counter | Sessions that named a tenant or namespace this server does not serve | Check the client's database name |
| `engram_server_tls_handshakes_total` | counter | TLS handshakes completed | — |
| `engram_server_tls_refusals_total` | counter | TLS connections refused at the handshake | Check the client's certificate and version |
| `engram_server_tls_peers_bound_total` | counter | Client certificates bound to a session | — |
| `engram_server_tls_reloads_total` | counter | Certificate reloads that took effect | Confirms a rotation |
| `engram_server_tls_reloads_refused_total` | counter | Certificate reloads refused; the old certificate still serves | Fix the file before the old one expires |
| `engram_keys_newer_than_verified_copy{copy}` | gauge | Keys that no [verified copy of the keystore](../using/encryption-keys.md#back-up-the-keys-and-verify-the-backup) holds. With `copy="none known"` no copy was ever verified, and it counts every key | Alert above 0: make a new copy and verify it |
| `engram_server_keys_rotated_total` | counter | Tenant keys rotated on schedule | — |

#### Statements on the wire

| Series | Type | Meaning | What to do |
|---|---|---|---|
| `engram_bolt_failures_by_code_total{code}` | counter | `FAILURE` messages sent, by status code. Every code the server sends is always shown; `other` is a code missing from its table. A statement ended by a fault is in `engram_server_connection_panics_total` | Alert on the codes your application cannot retry: see [Errors](./errors.md) |
| `engram_bolt_statement_cache_hits_total` | counter | `RUN`s whose parse came from the statement cache | — |
| `engram_bolt_statement_cache_misses_total` | counter | `RUN`s parsed afresh | High: send parameters, not literals |
| `engram_server_statements_forgotten_total` | counter | Cached statements let go of after a shred or a `DROP NAMESPACE` | — |
| `engram_bolt_statements_begun_as_a_principal_total` | counter | Statements begun by an authenticated principal | — |
| `engram_bolt_results_taken_in_process_total` | counter | Results an in-process session took as values | — |
| `engram_bolt_unauthenticated_blocks_reserved_total` | counter | Blocks reserved from the result allowance shared by sessions with no identity | — |
| `engram_bolt_growth_probes_total` | counter | Reads of the process's memory for the [growth report](./observability-tracing.md#statements-that-grow-memory) | Shows which report mode runs |
| `engram_bolt_trace_marker_honoured_total` | counter | Statements traced for carrying the marker | — |
| `engram_bolt_trace_marker_ignored_total` | counter | Statements that carried the marker without permission | Grant `TRACE`, or ignore it |
| `engram_bolt_type_check_would_refuse_total` | counter | Statements whose types cannot fit. They were refused, or with `type_check = "report"` they ran | See [the type check](../using/cypher-support-gaps.md#the-type-check-before-a-statement-runs) |
| `engram_bolt_type_check_verdicts_checked_total` | counter | Verdicts worked out afresh | — |
| `engram_bolt_type_check_failed_total` | counter | Type checks that ended in a fault; the statement still ran | Expected 0. Report it |
| `engram_server_row_budget_refusals_total` | counter | Statements refused by the row budget | See [A query is refused](./tuning-memory.md#the-row-budget-refuses-a-query) |
| `engram_server_statements_stopped_by_watchdog_total` | counter | Running statements stopped at a timeout, or because their credential expired or was revoked | — |
| `engram_server_statements_stopped_by_reset_total` | counter | Running statements stopped by a client's `RESET` | — |
| `engram_server_statements_stopped_by_disconnect_total` | counter | Running statements stopped because the client went away | — |
| `engram_server_statements_stopped_by_read_timeout_total` | counter | Statements that began just as the idle timeout closed their connection | — |
| `engram_server_results_released_by_watchdog_total` | counter | Unread results released because the credential expired or was revoked | — |
| `engram_follower_replays_applied_total` | counter | [Follower replays](./procedures-operations.md#follower-replays) committed with their sequence recorded | — |
| `engram_follower_replays_already_applied_total` | counter | Follower replays refused at `BEGIN` as already applied; nothing ran | Normal after a redelivery |
| `engram_follower_seqs_advanced_past_unapplied_total` | counter | Sequences a follower's advance passed without a row: never applied here | Above 0 is a gap in the follower's log. Investigate |
| `engram_follower_replays_on_a_lost_entity_total` | counter | Replays that met a node or relationship the store has no record of. The follower stands still there | **Alert above 0: this is damage.** The graph must be repaired |

#### Workers and turns

A session's turn runs on an engine worker (`--workers`), on a lane worker (short turns that read nothing) or on a standby worker (called when a statement holds a worker for more than 3 ms while a session waits).

| Series | Type | Meaning | What to do |
|---|---|---|---|
| `engram_server_turns_held_at_a_realms_share_total` | counter | Times a worker passed over a session because its tenant already ran on its share of the workers | One busy tenant: expected |
| `engram_server_turns_taken_with_a_worker_idle_total` | counter | Turns taken while another worker was idle | — |
| `engram_server_standby_calls_total` | counter | Standby workers called | Rising steadily: raise `--workers`, or shorten the long statements |
| `engram_server_standby_calls_declined_at_a_share_total` | counter | Calls not made, because the session waited for its tenant's share | — |
| `engram_server_standby_calls_declined_for_memory_total` | counter | Calls not made, because memory was short | See [Memory](./tuning-memory.md) |
| `engram_server_standby_workers_on_duty` | gauge | Standby workers on duty now | — |
| `engram_server_turns_served_by_a_standby_total` | counter | Turns a standby worker served | — |
| `engram_worker_wakes_by_spin_total` | counter | Turns a worker took from the queue while spinning after an in-process session | — |
| `engram_turns_handed_to_their_worker_total` | counter | Turns handed to the session's last worker while it spun | — |
| `engram_turns_handed_to_their_parked_worker_total` | counter | Turns handed to the session's last worker while it was parked | — |
| `engram_turns_continued_in_place_total` | counter | Turns a worker took at once at the session it had just served | — |
| `engram_turns_on_the_lane_total` | counter | Turns that read nothing and went to the lane: handshakes, logins, `BEGIN`, `COMMIT`, `ROLLBACK`, writes | — |
| `engram_statements_waiting` | gauge | Statements asleep on their worker while another builds or gathers what they need | High with `queue` waits: builds hold the workers |
| `engram_statements_waiting_max` | gauge | The highest that has been since the start | — |
| `engram_statements_may_wait` | gauge | The most that may wait for a gather or an undeclared index at once: half the engine workers. 0 when neither `--gathers-in-turn` nor `--index-build-thread` is given, which means there is no bound | — |
| `engram_turns_the_lane_had_no_worker_for_total` | counter | Such turns that found the lane full and waited in the ordinary queue | — |
| `engram_turns_past_their_realms_lane_share_total` | counter | Such turns left to the ordinary queue because their tenant held its share of the lane | — |
| `engram_turns_the_lane_took_from_the_queue_total` | counter | Such turns a lane worker took from the ordinary queue as it freed | — |
| `engram_turns_given_to_a_writer_first_total` | counter | Turns given to a session that wrote in the last five seconds ahead of older readers, three in a row at most | — |
| `engram_inprocess_replies_by_spin_total` | counter | Replies an in-process caller found by spinning | — |
| `engram_inprocess_replies_by_park_total` | counter | Replies an in-process caller parked for | — |
| `engram_server_realm_shares_held` | gauge | Tenants holding a share of the query-parallelism budget now | — |
| `engram_server_parallel_runs_begun_alone_total` | counter | Parallel runs begun on the statement's own thread alone, because no other could be had | Rising: many statements share few CPUs |
| `engram_server_parallel_runs_joined_later_total` | counter | Parallel runs that began short and were given more threads later | — |
| `engram_server_parallel_grants_capped_at_a_realms_share_total` | counter | Parallel runs given fewer workers because their tenant held its share (`realm_parallel_percent`) | Expected with several busy tenants |
| `engram_server_parallel_grants_short_of_their_realms_own_slots_total` | counter | Parallel runs given fewer workers because the tenant's own statements held the slots | See [Parallelism](./tuning.md#parallelism) |

#### Graphs held open

| Series | Type | Meaning | What to do |
|---|---|---|---|
| `engram_server_graphs_resident` | gauge | Graphs open now, one for each tenant and namespace | — |
| `engram_server_graphs_opened_total` | counter | Graphs opened, first time or again | — |
| `engram_server_graphs_dropped_total` | counter | Idle graphs dropped to stay within `--resident-graphs` | Rising with `resumed`: raise the bound |
| `engram_server_graphs_resumed_total` | counter | Dropped graphs opened again | As above |
| `engram_server_graph_opening_waits_total` | counter | Times a session, a `USE NAMESPACE` read or an administrative statement waited for another to finish opening its graph | With remote keys, look at the key manager's latency |

#### Audit trail

See [The audit trail's counters](./observability-logs.md#the-audit-trail) for how these relate.

| Series | Type | Meaning | What to do |
|---|---|---|---|
| `engram_audit_records_total` | counter | Records made durable | Flat while clients log in: check `[audit]` |
| `engram_audit_lazy_dropped_total` | counter | Records dropped because the trail was full or stopping: session opens and closes, key events | Alert above 0 |
| `engram_audit_durable_refused_total` | counter | Records that had to be durable before a reply and were not | Alert above 0. Under `fail_closed` each refused its statement; under `fail_open` the statement ran unrecorded |
| `engram_audit_share_refused_total` | counter | Records refused because their share of the queue was full | A flood from one source |
| `engram_audit_share_refused_unauthenticated_total` | counter | Of those, the share of unauthenticated clients | As above |
| `engram_audit_share_refused_realm_total` | counter | Of those, a tenant's share | As above |
| `engram_audit_share_refused_system_total` | counter | Of those, the system share, used by administrators and the server's own keys | As above |
| `engram_audit_repeats_counted_total` | counter | Repeated refusals counted into one record a minute | A client that retries a denied call |
| `engram_audit_batches_total` | counter | Batches written and synced | — |
| `engram_audit_sync_microseconds_total` | counter | Microseconds spent in those syncs | — |
| `engram_audit_sync_max_microseconds` | gauge | The longest one | Over 2 s closes the connections that wait |
| `engram_audit_slow_syncs_total` | counter | Syncs of 100 ms or more | A slow audit disk |
| `engram_audit_beacons_total` | counter | Beacons published | — |
| `engram_audit_beacon_max_microseconds` | gauge | The longest a beacon took to publish, on its own filesystem | A slow beacon disk |
| `engram_audit_slow_beacons_total` | counter | Beacons that took 100 ms or more | As above |
| `engram_audit_answered_age_max_microseconds` | gauge | The longest a waited-for record took from its offer to its answer | — |
| `engram_audit_step_max_microseconds{step}` | gauge | The longest the audit thread spent in each step: `take`, `seal`, `sync`, `answer`, `names`, `beacon`, `export`, `table` or `rotation` | Names what held records up |
| `engram_audit_files_put_off_total` | counter | Times the trail put its own files off to serve a waiting record | Normal on a busy trail |
| `engram_audit_files_overdue_total` | counter | Times it wrote one step of them first, having put them off for five seconds | — |
| `engram_audit_rotations_forced_total` | counter | Rotations made with a record waiting, one interval late | — |
| `engram_audit_export_dropped_total` | counter | Syslog lines still unsent thirty seconds after the trail stopped. The next start sends them again | Fix the collector |
| `engram_audit_export_lost_total` | counter | Records dropped from the chain that a target was not sent, once for each target | Alert above 0. See [What waits for an export](./configuration-audit.md#what-waits-for-an-export) |
| `engram_audit_export_unsent_bytes` | gauge | Bytes of the chain kept past their retention for a target, as the last rotation left them | Alert above 0.75 of the next |
| `engram_audit_export_unsent_max_bytes` | gauge | The bound on them. 0 until an exported trail first rotates | — |
| `engram_audit_export_outages_total` | counter | Export outages longer than `export_outage_secs` | Fix the target |
| `engram_audit_exports_out` | gauge | Export targets out for that long now | Alert above 0 |
| `engram_server_audit_hold_timeouts_total` | counter | Records a held reply waited for that were not durable in time | Alert when it rises: under `fail_closed` each closes a connection |
| `engram_server_audit_hold_timeouts_by_cause_total{cause}` | counter | The same by cause: `late` (two seconds passed), `refused` (the trail refused it) or `trail_gone` | `late` points at the disk |
| `engram_server_audit_hold_timeouts_by_kind_total{kind}` | counter | The same by event: `logon`, `auth_failed`, `throttled`, `denied`, `rate_limited`, `keys`, `privileged`, `data_access`, `export`, `admin` or `other` | — |
| `engram_server_audit_withheld_total` | counter | Replies withheld because their record was not durable | As the timeouts |
| `engram_server_audit_hold_wait_max_microseconds` | gauge | The longest a batch of replies was held | — |
| `engram_server_audit_held_batches` | gauge | Batches of replies held now | — |
| `engram_server_audit_held_batches_max` | gauge | The most held at once | — |
| `engram_server_audit_held_tickets` | gauge | Records those batches wait for now | — |
| `engram_server_audit_held_tickets_max` | gauge | The most waited for at once | — |
| `engram_server_audit_release_lag_max_microseconds` | gauge | The longest a release thread took to notice an answer | Large with a fast trail: the release thread is starved of CPU |
| `engram_server_statements_held_for_audit_total{kind}` | counter | Statements whose reply was held for an audit record, `read` or `write` | — |
| `engram_server_statements_held_for_audit_durable_microseconds_total{kind}` | counter | Microseconds they spent in the `durable` phase | Tells an audit wait from a log wait |
| `engram_server_statements_held_for_audit_slow_total{kind}` | counter | Of them, those held 100 ms or more | A slow audit disk |

#### CPU and its quota

The `threads` label is the pool: `engine`, `standby`, `lane`, `helper` (a statement's parallel workers), `maintenance` or `other`. These read 0 off Linux.

| Series | Type | Meaning | What to do |
|---|---|---|---|
| `engram_process_cpu_micros_total` | counter | Microseconds the process has run on a CPU, to the clock tick | Divide by elapsed time for the CPUs used |
| `engram_thread_cpu_micros_total{threads}` | counter | The same by pool. A thread that ended counts what it had used at the last scrape | — |
| `engram_thread_runqueue_wait_micros_total{threads}` | counter | Microseconds threads were ready to run with no CPU free | Rising: too few CPUs, or too many threads |
| `engram_thread_cpu_stat_readable` | gauge | 1 where the two series above can be read | — |
| `engram_cgroup_cpu_periods_total` | counter | CPU-quota periods in which the container wanted to run | — |
| `engram_cgroup_cpu_throttled_periods_total` | counter | Of those, periods in which it used up its quota and waited | Alert on the ratio of the two: raise the quota, or lower `--query-parallelism` |
| `engram_cgroup_cpu_throttled_micros_total` | counter | Microseconds it waited | — |
| `engram_cgroup_cpu_stat_readable` | gauge | 1 where a container CPU quota is set and can be read | — |

#### Process and log

| Series | Type | Meaning | What to do |
|---|---|---|---|
| `engram_log_lines_to_sink_total` | counter | Log lines handed to an embedding program's sink instead of standard error | — |

#### Memory: ceiling and admission

[Refused queries and memory](./tuning-memory.md) explains the ceiling, the reclaim and the statement pool these measure.

| Series | Type | Meaning | What to do |
|---|---|---|---|
| `engram_memory_rss_mb` | gauge | Memory the platform holds against the process, MiB: the resident set on Linux, private commit on Windows, physical footprint on macOS | Alert on its ratio to the next row, from 80% |
| `engram_memory_max_mb` | gauge | The memory ceiling, MiB; 0 for none | — |
| `engram_memory_admission` | gauge | What the governor admits: 0 every statement, 1 one per tenant at a time, 2 none | Alert above 0 |
| `engram_memory_ceiling_reached` | gauge | 1 while every new statement is refused | Alert at 1 |
| `engram_memory_retry_after_ms` | gauge | The wait a refused statement is told | — |
| `engram_memory_refusals_total` | counter | Statements refused at the ceiling, narrowed refusals included | See [Statements are refused for memory](./tuning-memory.md#statements-are-refused-for-memory) |
| `engram_memory_narrowed_refusals_total` | counter | Of those, the ones refused while admission was narrowed | — |
| `engram_memory_pressure_entries_total` | counter | Times the governor began refusing every statement | Alert when it rises |
| `engram_memory_narrowed_entries_total` | counter | Times it narrowed to one statement per tenant because memory had stopped falling | What holds the memory is not statements: read the memory line |
| `engram_memory_press_entries_total` | counter | Times memory passed 95% and was rising: builds stopped and background building waited | Raise the ceiling or lower the load |
| `engram_maintenance_passes_waited_for_memory_total` | counter | Refresh passes skipped for that reason | — |

#### Memory: reclaim

| Series | Type | Meaning | What to do |
|---|---|---|---|
| `engram_memory_reclaim_steps_total` | counter | Reclaim steps, taken at or above 80% of the ceiling | A steady rate means the ceiling is too small for the load: see [Sizing the block cache](./tuning-memory.md#sizing-the-block-cache) |
| `engram_memory_reclaimed_bytes_total` | counter | Bytes the reclaim let go of, in all | — |
| `engram_memory_reclaimed_cache_bytes_total` | counter | Of the block cache | Lower `--paged-cache-mb` if it is large |
| `engram_memory_reclaimed_statement_cache_bytes_total` | counter | Of parsed statements. One is parsed again when it is next sent | — |
| `engram_memory_reclaimed_cache_held_bytes_total` | counter | Of those, blocks a reader still held: they leave memory when the reader ends | — |
| `engram_memory_reclaimed_unread_bytes_total` | counter | Of adjacency tables and memberships that no statement had read since they were built | — |
| `engram_memory_reclaimed_undeclared_index_bytes_total` | counter | Of undeclared indexes, the change feed's log index, and index copies no seek had used | Declare the indexes your queries seek |
| `engram_memory_reclaimed_column_bytes_total` | counter | Of cached property columns | — |
| `engram_memory_reclaimed_adjacency_bytes_total` | counter | Of adjacency tables, relationship populations and adjacency snapshots | — |
| `engram_memory_reclaimed_membership_bytes_total` | counter | Of label memberships | — |
| `engram_memory_reclaimed_declared_index_bytes_total` | counter | Of declared indexes, the last to go | Above 0, queries lose their indexes: raise the ceiling |
| `engram_memory_reclaimed_warm_bytes_total` | counter | Of structures that statements read periodically | — |
| `engram_memory_reclaimed_held_bytes_total` | counter | Of adjacency tables read more often than they could be rebuilt | — |
| `engram_memory_reclaimed_hot_bytes_total` | counter | Of structures sought in the last thirty seconds, taken last: past 95% and rising, when a stop has not helped, or when statements are refused with nothing else left to give up | Raise the ceiling |
| `engram_structures_reclaimed_total` | counter | Structures let go of, of every kind | — |
| `engram_declared_indexes_let_go_under_pressure_total` | counter | Declared indexes let go of. Their seeks scan until they are rebuilt | As above |
| `engram_declared_indexes_restored_total` | counter | Of those, the ones rebuilt | — |
| `engram_memory_reclaim_pauses_total` | counter | Times the reclaim paused because memory did not fall by half of what it let go of | Look at `unattributed`: see [transparent huge pages](./tuning-memory.md#unattributed-stays-high-on-linux-transparent-huge-pages) |
| `engram_memory_reclaim_probes_total` | counter | Probes a paused reclaim made of its next step | — |
| `engram_memory_let_go_unfiled_total` | counter | Structures let go of while a statement held them, and too many to track. Their bytes count as unattributed | — |
| `engram_reclaim_kept_hot_total` | counter | Structures a step kept because a running statement had just sought them | — |
| `engram_reclaim_kept_warm_total` | counter | Structures a step left for later because statements read them periodically | — |
| `engram_reclaim_kept_held_total` | counter | Adjacency tables a step left because they are read more often than they could be rebuilt | — |
| `engram_reclaim_kept_small_total` | counter | Structures a step kept because they are too small | — |
| `engram_reclaim_held_let_go_total` | counter | Tables of the third kind let go of after all | — |
| `engram_reclaim_unread_let_go_total` | counter | Structures let go of that no statement had read | — |
| `engram_reclaim_small_floor_bytes` | gauge | Structures under this size are never let go of | — |
| `engram_reclaim_hot_tier_floor_bytes` | gauge | The least a recently sought structure holds to be let go of past 95% | — |
| `engram_memory_spill_pending_mb` | gauge | Memory a running spill will give back, which the reclaim counts on, MiB | — |
| `engram_memory_spill_given_back_mb_total` | counter | Memory spills gave back, MiB | — |
| `engram_memory_spill_held_back_steps_total` | counter | Reclaim wakes that asked for less because of a pending spill | — |
| `engram_memory_reclaim_line_borrowers_short_steps_total` | counter | Reclaim steps at which statements past their share held too little to cover the need, so caches gave way first | — |

#### Memory: block cache target

| Series | Type | Meaning | What to do |
|---|---|---|---|
| `engram_memory_cache_target_mb` | gauge | The cache's target, MiB: `--paged-cache-mb`, or less after memory pressure | Below the budget for long: the cache is sized too large for the ceiling |
| `engram_memory_cache_room_mb` | gauge | What the cache will still take, up to its target and the blocks the store has left, MiB. Room to grow, not free memory | — |
| `engram_memory_cache_target_restores_total` | counter | Times the target was raised again after pressure | — |
| `engram_memory_cache_target_restores_in_band_total` | counter | Of those, raises made with memory between 70% and 75% | — |
| `engram_memory_cache_restores_held_total` | counter | Times a raise was held back: a recent step, other memory rising, statements holding a tenth of the ceiling, or room kept for the last large rise | — |
| `engram_memory_restore_reserve_mb` | gauge | Room a raise leaves for the largest recent rise in other memory, MiB | — |
| `engram_memory_published_since_sample_bytes` | gauge | Index bytes published since the governor's last sample | — |

#### Memory: statements

| Series | Type | Meaning | What to do |
|---|---|---|---|
| `engram_memory_statement_bytes` | gauge | Bytes running statements hold, by their meters | Compare with the pool |
| `engram_memory_result_bytes` | gauge | Bytes held in results clients have not read | Clients that open results and do not read them |
| `engram_memory_transaction_bytes` | gauge | Bytes open transactions hold between statements | Commit in smaller batches |
| `engram_memory_statement_pool_bytes` | gauge | What statements, results and transactions may hold together; 0 for no bound | — |
| `engram_memory_statement_refusal_pool_bytes` | gauge | The pool that decides which statement is refused | — |
| `engram_memory_statement_share_floor_bytes` | gauge | The smallest share one statement is given | — |
| `engram_memory_statement_borrowed_bytes` | gauge | Bytes statements hold past their equal shares | — |
| `engram_memory_statement_leaving_bytes` | gauge | Bytes that refused statements hold until they end | — |
| `engram_memory_statement_largest_step_bytes{kind}` | gauge | The largest single step a statement's meter grew by: `rows`, `structure` or `list` | A step near a tenth of the ceiling can pass it before the server reacts: raise the ceiling |
| `engram_memory_statement_bound_refusals_total` | counter | Statements refused past their share | Aggregate or limit the statement. The log names it |
| `engram_memory_statement_bound_refusals_by_reason_total{reason}` | counter | The same by reason: `pool_full`, `reclaim_line`, or `other` for a statement that got the same error though no share refused it, such as a failed allocation or a stopped build | — |
| `engram_memory_statement_pool_full_refusals_at_a_sizing_total` | counter | Of the `pool_full` ones, those made as a statement grew | — |
| `engram_memory_statement_pool_full_refusals_at_the_line_total` | counter | Of the `pool_full` ones, those the reclaim made at 80% | — |
| `engram_memory_reclaim_line_refusals_total` | counter | The `reclaim_line` ones | — |
| `engram_memory_stops_total` | counter | Statements stopped, results dropped and idle transactions rolled back to free memory | Alert above 0: past 90% with nothing left to give back |
| `engram_memory_stop_bytes_total` | counter | Bytes those held | — |
| `engram_memory_results_dropped_total` | counter | Of those, results dropped | — |
| `engram_memory_txns_failed_total` | counter | Of those, transactions rolled back | — |
| `engram_memory_stopped_every_statement_total` | counter | Times every running statement was stopped, past 98% and rising | Alert above 0: the ceiling is too small |
| `engram_memory_stopped_with_held_kept_total` | counter | Statements stopped while frequently read adjacency tables were kept | — |
| `engram_memory_storm_refusals_total` | counter | Statements refused because their kind was stopped three times in a minute | Fix the statement. A retry runs it again and may be stopped again |
| `engram_memory_uncharged_kept_highest_bytes{road}` | gauge | The most one statement was charged for the values its aggregates kept, on two roads. `road` is `batch` (the batch walk) or `pipeline` (the vectorized pipeline) | — |
| `engram_memory_uncharged_kept_bytes_total{road}` | counter | The same for all statements, added up | — |
| `engram_memory_uncharged_kept_over_64mib_total{road}` | counter | Statements charged more than 64 MiB there | Collect less, or add `LIMIT` |
| `engram_memory_uncharged_kept_over_512mib_total{road}` | counter | Statements charged more than 512 MiB there | The same |
| `engram_memory_uncharged_kept_past_share_total{road}` | counter | Statements that passed their share there | The same |
| `engram_memory_statement_advance_corrections_total` | counter | Statements that ended with a charge announced for memory they never took | Expected 0. Report a rise |
| `engram_memory_statement_advance_corrected_bytes_total` | counter | Their bytes | Expected 0 |
| `engram_memory_reads_given_up_total` | counter | Column reads that gave up at their statement's share and took a cheaper path | — |
| `engram_memory_aggregate_walks_batched_for_room_total` | counter | Aggregates that read their columns in batches because the whole would not fit | — |
| `engram_memory_gatherings_given_up_at_share_total{road}` | counter | Column reads that stopped at the statement's share and went on another way. `road` is `aggregate`, `hop_aggregate`, `stage`, `projection`, `label_columns` or `pipeline` | — |
| `engram_memory_gatherings_declined_by_note_total{road}` | counter | Column reads not started because the same one had already given up in this statement | — |
| `engram_memory_kept_for_speed_bytes` | gauge | Bytes held for speed alone: block cache, adjacency tables, property columns and projections, at the last report | — |
| `engram_memory_kept_for_speed_highest_bytes` | gauge | The most that has been since the start | — |
| `engram_memory_property_column_budget_bytes` | gauge | Bytes the property columns of all graphs may hold together. Values of relationship properties may hold as much again | See `--prop-column-budget-mb` |
| `engram_memory_adjacency_table_most_bytes` | gauge | Bytes one adjacency table may hold. Past it the relationships are walked | — |
| `engram_memory_gathers_held_bytes` | gauge | Bytes of column reads that statements have not used yet. Part of `engram_memory_statement_bytes` | — |
| `engram_memory_gathers_held_highest_bytes` | gauge | The most that has been since the start | — |
| `engram_memory_column_gathers_refused_total` | counter | Column reads with no other way, refused together with their statement | Limit the statement, or raise the ceiling |
| `engram_memory_seed_filters_cut_total` | counter | Filters that read only the narrow columns first because the others are too wide | — |
| `engram_memory_statement_pool_cache_room_bytes` | gauge | Reads 0: the cache's room is not lent to statements | — |
| `engram_memory_statement_borrowed_from_cache_bytes` | gauge | Reads 0, for the same reason | — |
| `engram_memory_statement_cache_cut_step_bytes` | gauge | The step such a loan would take: 64 MiB at most, a 64th of the ceiling below 4 GiB, 1 MiB at least | — |
| `engram_memory_statement_cache_cuts_total` | counter | Reads 0, for the same reason | — |
| `engram_memory_statement_cache_cut_lowerings_total` | counter | Reads 0, for the same reason | — |
| `engram_memory_statement_cache_cut_evicted_bytes_total` | counter | Reads 0, for the same reason | — |
| `engram_memory_statement_cache_cut_shortfall_bytes_total` | counter | Reads 0, for the same reason | — |
| `engram_memory_statement_sizings_cut_more_than_once_total` | counter | Reads 0, for the same reason | — |
| `engram_memory_statement_cache_unshown_bytes` | gauge | Reads 0, for the same reason | — |
| `engram_memory_statement_cache_cut_latched` | gauge | Reads 0, for the same reason | — |
| `engram_memory_statement_cache_cut_latches_total` | counter | Reads 0, for the same reason | — |

#### The memory line's figures

The figures of the [memory line](./observability-logs.md#memory), set at every report (30 seconds) whether or not the line is printed.

| Series | Type | Meaning | What to do |
|---|---|---|---|
| `engram_memory_block_cache_resident_bytes` | gauge | The block cache | — |
| `engram_memory_adjacency_bytes` | gauge | What the adjacency tables hold | Often the largest term |
| `engram_memory_adjacency_allocated_bytes` | gauge | What they have allocated | — |
| `engram_memory_membership_bytes` | gauge | Label memberships | — |
| `engram_memory_range_indexes` | gauge | Range and composite indexes held | — |
| `engram_memory_range_index_bytes` | gauge | What they hold, with the change feed's index | — |
| `engram_memory_property_columns` | gauge | Property columns cached | — |
| `engram_memory_property_column_bytes` | gauge | What they hold, with the spare room each is given | Bounded by `--prop-column-budget-mb` |
| `engram_memory_property_column_value_bytes` | gauge | Of that, values on the heap: strings, lists, vectors | — |
| `engram_memory_property_column_aligned_bytes` | gauge | Of that, the copies aligned to a label's members | — |
| `engram_memory_relationship_property_bytes` | gauge | Of that, relationship properties kept between statements. They may take as much as `--prop-column-budget-mb` again | — |
| `engram_memory_property_columns_unserved` | gauge | Columns no statement has read in the last hour. High in the first hour after a start | — |
| `engram_memory_property_column_unserved_bytes` | gauge | What those hold | Large for days: lower `--prop-column-budget-mb` |
| `engram_memory_relationship_population_bytes` | gauge | Relationship populations | — |
| `engram_memory_vector_index_bytes` | gauge | Vector indexes, dense and sparse | — |
| `engram_memory_text_index_bytes` | gauge | Text indexes, full-text and trigram | — |
| `engram_memory_change_log_bytes` | gauge | The change logs the derived structures catch up from | — |
| `engram_memory_unattributed_bytes` | gauge | The process's memory less everything the line accounts for | Alert on steady growth: see [Memory grows](./tuning-memory.md#memory-grows-without-bound) |
| `engram_identity_cache_bytes` | gauge | The imported-identity cache | — |
| `engram_identity_cache_entries` | gauge | Identities it holds | — |
| `engram_identity_cache_served_total` | counter | Identity reads it served | — |
| `engram_identity_cache_let_go_total` | counter | Identities it let go of | — |

#### Index builds and the build budget

| Series | Type | Meaning | What to do |
|---|---|---|---|
| `engram_derived_builds_in_flight` | gauge | Range and composite index builds holding a reservation now | — |
| `engram_derived_build_bytes_reserved` | gauge | Bytes they reserved, each at its estimated peak | — |
| `engram_derived_build_bytes_measured` | gauge | Bytes builds in flight say they hold | — |
| `engram_derived_builds_declined_total` | counter | Range and composite builds not started: no room under 80% of the ceiling or in their graph's share, or an undeclared index while the reclaim was at work. The statement scanned instead. Counts too each time a compaction could not hold the indexes it would have saved | Raise the ceiling, or drop unused indexes |
| `engram_builds_declined_while_reclaiming_total` | counter | Undeclared index builds declined while the reclaim was at work | Declare the index |
| `engram_builds_stopped_for_memory_total` | counter | Builds stopped part way for memory | As the declined builds |
| `engram_small_builds_past_low_water_total` | counter | Small builds made past 80% | — |
| `engram_small_build_bytes_reserved` | gauge | Bytes the small builds in flight reserved | — |
| `engram_undeclared_index_builds_begun_total` | counter | Builds of undeclared range indexes begun | — |
| `engram_undeclared_index_builds_finished_total` | counter | Of those, the ones that finished | — |
| `engram_undeclared_index_builds_thrown_away_total` | counter | Of those, the ones that ended part way, their work lost | Rising: declare the index, or see [`--index-build-thread`](./cli.md) |
| `engram_undeclared_index_builds_handed_over_total` | counter | Of those, small ones whose statement was stopped and that the build thread took over. 0 without `--index-build-thread` | — |
| `engram_undeclared_indexes_not_waited_for_total` | counter | Statements that read their label and did not wait for such an index, because half the engine workers waited already. 0 without `--index-build-thread` | Declare the index |
| `engram_builds_given_room_by_the_block_cache_total` | counter | Rebuilds made with room the block cache gave up | — |
| `engram_bytes_taken_from_the_block_cache_for_builds_total` | counter | The bytes it gave up | — |
| `engram_derived_slots_let_go_total` | counter | Undeclared indexes let go of for a build's room, a lowered share or the bound on how many are kept | Declare the indexes your queries seek |
| `engram_derived_slots_let_go_under_pressure_total` | counter | Undeclared indexes the memory reclaim let go of | — |
| `engram_declared_indexes_pending_let_go_bytes` | gauge | What declared indexes let go of and not rebuilt held | — |
| `engram_declared_indexes_sought_let_go_bytes` | gauge | Of that, the ones a statement has sought since | Above 0: queries are scanning |
| `engram_undeclared_sought_let_go_bytes` | gauge | The same for undeclared indexes | — |
| `engram_adjacency_sought_let_go_bytes` | gauge | The same for adjacency tables | — |
| `engram_adj_tables_declined_under_pressure_total` | counter | Adjacency tables not built because memory was past 80%; readers walked | Raise the ceiling |

#### Seeks and scans

| Series | Type | Meaning | What to do |
|---|---|---|---|
| `engram_seeks_scanned_for_a_label_range_index_total` | counter | Seeks of a label's range index answered by a scan, its build declined or the index let go of | Raise the ceiling |
| `engram_seeks_scanned_for_a_partition_range_index_total` | counter | The same for an undeclared property's index | Declare the index |
| `engram_seeks_scanned_for_a_composite_index_total` | counter | The same for a composite index | Raise the ceiling |
| `engram_seeks_scanned_for_a_let_go_index_total` | counter | Of those three, seeks of an index the reclaim let go of and nothing has rebuilt | Alert on the rate. The log names each index once a minute |
| `engram_seeks_served_by_a_narrower_composite_total` | counter | Seeks answered by a narrower composite index because the widest was unavailable | — |
| `engram_seeks_served_by_a_constraints_markers_total` | counter | Seeks answered from a uniqueness or key constraint by one point read | — |
| `engram_constant_boolean_operands_folded_total` | counter | `WHERE` operands simplified away, such as `x AND true` | — |
| `engram_exists_semi_seek_rows_total` | counter | Rows an `EXISTS` was answered for by a planned seek | — |
| `engram_exists_semi_seek_rows_handed_back_total` | counter | Rows such a seek handed to the general matcher | — |
| `engram_exists_semi_seek_plans_declined_total` | counter | `EXISTS` bodies with no such seek | — |
| `engram_exists_semi_seek_off_spine_total` | counter | `EXISTS` evaluations of that shape in a place the plan does not cover: under `OR`, in a `CASE`, in a projection | Move the `EXISTS` to a top-level `AND` of the `WHERE` |
| `engram_hops_from_a_sought_node_total` | counter | Hops, in a transaction that can write, read from the nodes a seek named because the bound node at the other end had more relationships | — |
| `engram_hops_kept_to_the_bound_node_total` | counter | Hops that asked the seek and still walked the bound node, because the seek named as many nodes or the bound node itself. A bound node with 256 relationships or fewer is not counted | — |
| `engram_presence_stand_ins_met_total` | counter | Placeholders for a property tested only with `IS NULL` that reached an answer or a write, and were caught there | Expected 0. Report a rise |
| `engram_sought_node_pairs_probed_total` | counter | Pairs of nodes those hops looked between | — |

#### Range and composite indexes

| Series | Type | Meaning | What to do |
|---|---|---|---|
| `engram_store_index_builds_total` | counter | Range indexes built whole | Steady at rest: something keeps invalidating them |
| `engram_store_index_catchups_total` | counter | Range indexes caught up from their change log | — |
| `engram_store_index_folds_total` | counter | Folds of an index's recent changes into its base | — |
| `engram_range_folds_by_maintenance_total` | counter | Of those, folds made off the readers' threads | — |
| `engram_range_folds_by_reader_total` | counter | Of those, folds a reader paid for | Rising: maintenance is behind the writes |
| `engram_range_folds_abandoned_total` | counter | Folds made off the readers' threads and discarded, the index having moved | — |
| `engram_range_folds_urgent_total` | counter | Folds taken out of turn because an overlay was large | — |
| `engram_range_fold_steps_total` | counter | Steps those folds took | — |
| `engram_range_fold_thread_steps_total` | counter | Of those, steps on the `range-fold` thread; 0 under `--no-range-fold-thread` | — |
| `engram_range_nodes_carried_by_key_total` | counter | Nodes a catch-up carried by their old and new keys | — |
| `engram_range_nodes_carried_by_body_total` | counter | Nodes a catch-up carried by reading the entry, the old key being unknown | — |
| `engram_range_keyed_catch_ups_redone_total` | counter | Catch-ups by key that the index declined, and were redone | — |
| `engram_store_index_keyed_misses_total` | counter | Catch-ups by key that named an entry the index did not hold, or already held | Expected 0. Report a rise |
| `engram_range_catch_up_log_entries_total` | counter | Change-log entries catch-ups read | — |
| `engram_range_catch_up_log_entries_max` | gauge | The most one catch-up read | — |
| `engram_range_catch_up_log_entries_copied_max` | gauge | The most one copied while holding the log's lock, always under 128 | — |
| `engram_scoped_index_foreign_row_rejected_total` | counter | Rows of another label a label's index rejected in a catch-up | — |
| `engram_composites_carried_their_label_written_total` | counter | Composite indexes brought current by reading the changed nodes | — |
| `engram_composite_nodes_carried_total` | counter | Nodes those read | — |
| `engram_composite_carries_held_below_their_logs_total` | counter | Such updates that published at an earlier stamp because a writer was in flight | — |
| `engram_composites_caught_up_over_other_labels_total` | counter | Composite indexes kept because the writes were to other labels | — |
| `engram_composites_derived_first_total` | counter | Composite indexes built for the first time | — |
| `engram_composites_derived_their_label_written_total` | counter | Composite indexes rebuilt because more nodes changed than an eighth of their entries (and more than 4,096), or could not be carried | — |
| `engram_composites_served_from_a_statements_hold_total` | counter | Lookups that a statement that only reads answered from the composite it had already brought current | — |
| `engram_composite_bytes_held_by_statements` | gauge | Memory of the composites that running statements hold | — |
| `engram_composites_derived_their_log_gone_total` | counter | Composite indexes rebuilt because a change log no longer reached them | — |
| `engram_composites_derived_past_their_logs_bound_total` | counter | Composite indexes rebuilt because their change logs held too many entries | — |
| `engram_composites_derived_without_a_catch_up_total` | counter | Composite indexes rebuilt on a view that keeps no change log | — |
| `engram_composite_derivations_declined_total` | counter | Composite indexes not built for want of memory | Raise the ceiling |

#### Adjacency tables

| Series | Type | Meaning | What to do |
|---|---|---|---|
| `engram_adj_served_by_table_total` | counter | Adjacency reads a table served | The denominator for the walks |
| `engram_adj_fell_to_walk_total` | counter | Adjacency reads that walked the store | See [Reads are slow](./tuning.md#reads-are-slower-than-they-should-be) |
| `engram_adj_walk_overlaid_total` | counter | Of those, because the transaction had unsaved rows for the node | — |
| `engram_adj_walk_no_current_table_total` | counter | Of those, because no table was current | High: raise the refresh rate or the memory ceiling |
| `engram_adj_walk_id_ceiling_total` | counter | Of those, because the node's id is past 2^28 | — |
| `engram_adj_stale_served_unmoved_total` | counter | Single-node reads served from an out-of-date table, for a node that had not changed | Read with the next row |
| `engram_adj_stale_declined_to_walk_total` | counter | Single-node reads that walked because the table was out of date | Far above the row before: reads are walking the store |
| `engram_adj_filter_late_filing_probes_total` | counter | Of the out-of-date reads, those that checked the change log because a change was filed late | — |
| `engram_adj_tables_built_total` | counter | Tables built whole, apart from the startup warm | Alert on a steady rate: tables are rebuilt, not repaired |
| `engram_adj_tables_repaired_total` | counter | Tables repaired from their change log | — |
| `engram_adj_tables_asked_of_the_thread_total` | counter | Tables a reader asked the `adjacency-build` thread for; 0 under `--no-adjacency-build-thread` | — |
| `engram_adj_tables_repaired_on_thread_total` | counter | Of those, repaired | — |
| `engram_adj_tables_built_on_thread_total` | counter | Of those, built | — |
| `engram_adj_tables_built_on_thread_by_reason_total{reason}` | counter | The same, by why a table was built and not repaired. See [below](#why-the-thread-built-a-table) | — |
| `engram_adj_repair_beat_the_walk_total` | counter | Repairs a reader made because its walk would have cost more | — |
| `engram_adj_repair_publish_lost_total` | counter | Repairs discarded because another finished first | — |
| `engram_adj_overlay_rows_cloned_total` | counter | Rows repairs copied | — |
| `engram_adj_tables_retired_over_budget_total` | counter | Tables let go of because their entry budget was lowered | Many tenants' graphs are open: raise the ceiling |
| `engram_adj_tables_not_adopted_over_budget_total` | counter | Saved tables not loaded because they pass that budget | As above |
| `engram_rel_populations_not_kept_below_their_epoch_total` | counter | Relationship sets served to a statement and not kept, because their table was behind | — |

##### Why the thread built a table

`engram_adj_tables_built_on_thread_by_reason_total` has one of these reasons for each build:

| `reason` | Why there was nothing to repair, or no repair |
|---|---|
| `never_built` | no such table since the start |
| `let_go_unread`, `let_go_cold`, `let_go_warm`, `let_go_held`, `let_go_hot` | the memory reclaim let go of it, in that pass |
| `let_go_by_the_warm` | the start could not repair the adopted table |
| `retired_over_budget`, `not_adopted_over_budget` | the graph's entry budget had no room for it, while running or at the start |
| `poisoned_log` | its change log was cleared after an internal check failed. Report it |
| `repair_refused_log_floor` | the change log no longer reaches back far enough |
| `repair_refused_node_cap`, `repair_refused_ceiling` | too many nodes changed |
| `repair_refused_cost` | a repair would have cost more than a build |

Each build also writes a log line, `adjacency table built by the build thread`, with the table, its size and the reason.

#### Label memberships

| Series | Type | Meaning | What to do |
|---|---|---|---|
| `engram_members_built_total` | counter | Memberships built whole | — |
| `engram_members_caught_up_total` | counter | Memberships caught up from their change log | — |
| `engram_members_folds_total` | counter | Folds of recent changes into their base | — |
| `engram_members_folds_by_maintenance_total` | counter | Of those, folds by the maintenance pass | — |
| `engram_members_folds_by_reader_total` | counter | Of those, folds a reader paid for | Rising: maintenance is behind the writes |
| `engram_members_folds_abandoned_total` | counter | Maintenance folds discarded because the label moved | — |
| `engram_members_materialised_total` | counter | Memberships copied out as a list | — |
| `engram_members_flat_rows_total` | counter | Ids those copies held | — |
| `engram_members_probes_total` | counter | Membership tests | — |
| `engram_members_bitmaps_total` | counter | Bitmaps built for those tests | — |

#### Refresh, change logs and saved structures

| Series | Type | Meaning | What to do |
|---|---|---|---|
| `engram_server_maintenance_refresh_runs_total` | counter | Refresh passes finished, one for each tenant covered | Alert when it stops: a pass has not come back |
| `engram_derived_refreshed_by_maintenance_total` | counter | Structures those passes refreshed | — |
| `engram_store_change_logs_poisoned_total` | counter | Store change logs cleared, which forces a rebuild | A steady rate explains rebuilds |
| `engram_derived_log_poisoned_total` | counter | Derived structures' change logs cleared | As above |
| `engram_store_handles_cloned_through_the_graph_total` | counter | Store handles taken outside the statement path | — |
| `engram_server_derived_sidecar_asks_total` | counter | Times maintenance asked idle graphs to save their derived structures | — |
| `engram_derived_sidecar_writes_started_total` | counter | Such saves that began | — |
| `engram_derived_sidecar_writes_abandoned_total` | counter | Saves abandoned because the graph was written meanwhile, or the write failed | Many: a graph that never rests |
| `engram_derived_sidecar_writes_paused_total` | counter | Saves not begun during the pause after an abandoned one | — |
| `engram_derived_sidecar_write_pause_seconds` | gauge | The longest such pause now, 5 s to 30 min; 0 when none waits | — |
| `engram_server_derived_persists_past_pressure_wait_total` | counter | Saves that waited five minutes for memory pressure to pass, and were then made anyway | — |
| `engram_view_structures_seeded_total` | counter | Structures a read-only transaction or point-in-time read took from the live graph | — |
| `engram_view_structures_built_total` | counter | Structures it built from stored versions instead: work in proportion to the label or graph | High: run such reads closer to the present |

#### Startup: the warm

What the [warm](./tuning.md#my-first-query-after-a-restart-is-slow) built before the listener accepted.

| Series | Type | Meaning | What to do |
|---|---|---|---|
| `engram_warm_label_memberships_total` | counter | Label memberships | — |
| `engram_warm_indexes_built_total` | counter | Range indexes | — |
| `engram_warm_composite_indexes_total` | counter | Composite indexes | — |
| `engram_warm_trigram_indexes_total` | counter | Trigram indexes | — |
| `engram_warm_term_indexes_total` | counter | Full-text indexes | — |
| `engram_term_index_builds_by_readers_total` | counter | Full-text indexes that a query built, not the start | Climbing past the number of declared indexes: raise `--term-cache-max`, or unset it |
| `engram_warm_vector_indexes_total` | counter | Vector indexes | — |
| `engram_warm_sparse_indexes_total` | counter | Sparse indexes | — |
| `engram_warm_stats_total` | counter | Count stores | — |
| `engram_warm_prop_columns_total` | counter | Property columns | — |
| `engram_warm_label_reads_total` | counter | Readings of a label that the rebuild of property columns made once the server listened. One reading can bring several columns | — |
| `engram_warm_adopted_directions_total` | counter | Adjacency directions kept without walking the store | 0 on a paged store: the save before the stop did not finish. Call `engram.checkpoint` first |
| `engram_warm_left_to_readers_total` | counter | Structures left to their first reader because memory was past 80% | Raise the ceiling |
| `engram_warm_bucket_over_budget_total` | counter | Warm buckets over their budget | — |
| `engram_server_boot_commits_before_the_warm_total` | counter | Commits the start made before its warm, each named in the log. They refuse saved indexes that cover every label | — |

#### Startup: saved range indexes

| Series | Type | Meaning | What to do |
|---|---|---|---|
| `engram_range_sidecars_adopted_total` | counter | Saved range indexes loaded | — |
| `engram_indexes_to_build_again` | gauge | Range and composite indexes loaded from an older version's files, waiting to be built again in the background | Until then, searches for booleans, durations, points and lists, and some sorted pages, read as before the upgrade. It falls to 0 once, or to the next figure |
| `engram_indexes_given_up` | gauge | Of those, the ones not tried again before the next start: writes came faster than three builds | They serve as they are. Restart at a quieter hour |
| `engram_indexes_built_again_total` | counter | Such indexes built again | — |
| `engram_range_sidecars_caught_up_total` | counter | Of those, the ones caught up over later writes | — |
| `engram_range_sidecars_adopted_older_total` | counter | Of those, the ones saved over an earlier set of segments | — |
| `engram_range_sidecars_caught_up_ids_total` | counter | Nodes those read again: of the nodes written since the file, the ones its index or label holds | — |
| `engram_range_sidecars_written_beside_writes_total` | counter | Files written while their graph was being written to: see `--range-sidecar-every-secs` | — |
| `engram_range_sidecars_no_room_total` | counter | Not loaded: no memory to catch them up. The index is built instead | Raise the ceiling |
| `engram_range_sidecars_refused_vintage_total` | counter | Refused: the graph committed before the warm | — |
| `engram_range_sidecars_refused_tail_total` | counter | Refused: the graph had rows in the write tail | — |
| `engram_range_sidecars_refused_set_moved_total` | counter | Refused: the graph's segments changed | — |
| `engram_range_sidecars_refused_compacted_total` | counter | Refused: a compaction merged the segments it names | — |
| `engram_range_sidecars_refused_unorderable_total` | counter | Refused: a value the index cannot order | — |
| `engram_range_sidecars_refused_view_point_total` | counter | Refused by a point-in-time read earlier than the file | — |
| `engram_range_sidecars_refused_older_set_gone_total` | counter | Refused: a segment of the earlier set is gone | — |
| `engram_range_sidecars_refused_store_behind_stamp_total` | counter | Refused: the store's clock is behind the file | — |
| `engram_range_sidecars_refused_catch_up_past_cost_total` | counter | Refused: catching up would cost more than building | — |
| `engram_range_sidecars_refused_members_unread_total` | counter | Refused: the label's members could not be read | — |
| `engram_range_sidecars_let_go_unasked_total` | counter | Files read at the open and dropped before anything asked for them. Their indexes are built | The line that begins `[engram-server] boot: range-index files:` says why |
| `engram_range_indexes_built_with_no_file_total` | counter | Indexes built because there was no file for them. Undeclared indexes are among them | — |

#### Property columns

A property column holds one property of one label in memory, so that a filter or an aggregate reads no records.

| Series | Type | Meaning | What to do |
|---|---|---|---|
| `engram_property_columns_served_total` | counter | Label walks answered from cached columns | — |
| `engram_sought_rows_from_columns_total` | counter | Seeks whose rows came from cached columns | — |
| `engram_sought_rows_read_per_id_total{reason}` | counter | Seeks whose rows were read one record at a time. `reason` is `not_current`, `taken_none_at_one_vintage`, `limit` (a `LIMIT` without `ORDER BY`), `encrypted` or `shape` | — |
| `engram_property_columns_kept_total` | counter | Columns gathered and kept | — |
| `engram_property_column_bytes_kept_total` | counter | Their bytes | — |
| `engram_property_columns_not_kept_total{reason}` | counter | Columns gathered and not kept. `reason` is `publishing` (a commit in flight), `over_budget`, `subset` (part of a label) or `view_or_encrypted` | `over_budget`: raise `--prop-column-budget-mb` |
| `engram_property_column_bytes_not_kept_total{reason}` | counter | Their bytes, by the same reasons | — |
| `engram_property_columns_let_go_for_room_total` | counter | Columns let go of to make room for another | Rising with `engram_property_columns_kept_total`: raise `--prop-column-budget-mb` |
| `engram_property_columns_folded_total` | counter | Columns brought up to date by reading the changed nodes | — |
| `engram_property_column_folds_copied_held_total` | counter | Folds that copied a whole column because a statement held it. See [How a fold is written](../architecture/derived-structures-property-columns.md#how-a-fold-is-written) | — |
| `engram_property_column_folds_copied_held_aligned_total` | counter | The same for a column's copy aligned to its label | — |
| `engram_property_column_folds_held_copy_dropped_total` | counter | Of the copied folds, those whose copy was discarded | — |
| `engram_property_column_folds_by_reader_total{reader}` | counter | Folds, by the read that made them: `whole` (a whole label), `seek`, `hop` (the ends of a hop) or `part` (part of a label) | — |
| `engram_property_column_folds_in_place_total` | counter | Folds written into the column in place | — |
| `engram_property_column_values_replaced_in_place_total` | counter | Values those replaced | — |
| `engram_property_column_values_appended_in_place_total` | counter | Values those added at the end | — |
| `engram_property_column_folds_copied_total{why}` | counter | Folds that copied the column. `why` is `held` (in use), `too_many` (over 256 nodes), `removed` (a value removed), `inserted` (a node before the last) or `no_room` | Each holds the column twice for a moment |
| `engram_property_column_folds_declined_total{reader,why}` | counter | Folds a `seek`, `hop` or `part` read left to a whole-label read. `why` is as above, or `flag` (an earlier reader had found that a copy is needed) | — |
| `engram_property_column_serves_walked_past_their_copies_total` | counter | Reads that walked the label because commits left two copies behind | — |
| `engram_property_column_aligned_copies_stale_total{why}` | counter | Aligned copies a fold let go of. `why` is `held`, `no_room`, `below` (a member joined before the last) or `unread` | The next read aligns the column again |
| `engram_property_column_charge_corrections_dropped_total{part}` | counter | Corrections to a column's memory charge that were not needed, because it was sized again meanwhile. `part` is `column`, `aligned` or `gone` | — |
| `engram_property_column_lock_found_taken_total` | counter | Times a thread waited for the column cache's lock | Rising with slow reads: they waited on the cache |
| `engram_property_column_folds_abandoned_for_a_later_fold_total` | counter | Folds discarded because another finished first | — |
| `engram_property_columns_retired_total` | counter | Columns retired by a commit | Against the kept columns, how often they are rebuilt |
| `engram_property_columns_retired_unserved_total` | counter | Of those, columns no read had used | — |
| `engram_property_column_bytes_retired_unserved_total` | counter | Their bytes | — |
| `engram_property_columns_retired_out_of_step_total` | counter | Of those, columns a commit passed without noting its changes | — |
| `engram_property_columns_retired_past_the_fold_bound_total` | counter | Columns retired because too much of their label changed (half, or an eighth where it must be read again), or the changes were not carried | Batch updates change most of a label: expected |
| `engram_property_columns_retired_past_the_pending_bound_total` | counter | Of those, by that bound | — |
| `engram_property_columns_retired_past_the_fold_ids_total` | counter | Of those, one commit changed more than 65,536 nodes | — |
| `engram_property_columns_retired_kept_after_the_plan_total` | counter | Of those, kept after the commit's plan was made | — |
| `engram_property_columns_retired_without_the_label_epoch_total` | counter | Of those, a label the plan did not read | — |
| `engram_property_columns_kept_in_step_total` | counter | Columns gathered while commits landed, and kept current | — |
| `engram_property_columns_kept_a_step_behind_total` | counter | Columns kept behind the commits: the next read gathers them again | — |
| `engram_property_column_gathers_unnoted_total{reason}` | counter | Whole-label gathers that no commit could note its changes on. `reason` is `off`: noting is turned off, or the read is of a past moment | — |
| `engram_property_column_bytes_gathered_unnoted_total` | counter | Their bytes | — |
| `engram_property_column_gathers_passed_by_a_step_total` | counter | Gathers a commit had already passed | — |
| `engram_property_column_gathers_not_carried_total` | counter | Gathers a commit's changes could not be noted on | — |
| `engram_property_column_gathers_waiting` | gauge | Statements waiting for their turn to gather a label's columns. 0 without `--gathers-in-turn`, like the next three | — |
| `engram_property_column_gathers_hold_bytes` | gauge | Bytes the gathers in flight are estimated to hold together | — |
| `engram_property_column_gathers_hold_bytes_max` | gauge | The highest that has been since the start | — |
| `engram_property_column_gathers_past_the_waiters_bound_total` | counter | Gathers begun without waiting, because half the engine workers waited already | — |
| `engram_gathers_across_a_seal_total` | counter | Reads over a label's records during which the write tail was sealed. The rows that moved are read from their new place | — |
| `engram_property_column_reads_waited_for_a_commit_total` | counter | Short waits of a column read for a commit in flight | — |
| `engram_property_column_reads_held_for_a_commit_total` | counter | Reads of cached columns that waited for a commit in flight to end, before reading the nodes instead: up to a millisecond for every 250 nodes, and at most two seconds | — |
| `engram_property_column_reads_held_in_vain_total` | counter | Of those, the ones whose wait ran out | High: commits follow each other too closely for the columns to be used |
| `engram_property_column_reads_went_round_again_total` | counter | Further rounds of such a wait, at most four a read | — |
| `engram_property_column_reads_walked_with_a_column_held_total` | counter | Reads that walked the label although a column was held, because it was behind | High: writes land between reads often enough to defeat the cache |
| `engram_property_column_reads_walked_past_a_publishing_commit_total` | counter | Of those, because a commit was in flight | — |
| `engram_property_column_reads_walked_with_a_delta_pending_total` | counter | Of those, because changes were pending | — |
| `engram_property_column_choices_walked_past_a_publishing_commit_total` | counter | Aggregates that walked the label because a commit was in flight | — |
| `engram_property_column_notes_older_than_the_held_note_total` | counter | Change notes passed over for a later one of the same node | — |
| `engram_property_column_notes_read_again_past_the_folded_stamp_total` | counter | Nodes read again because a note arrived out of order | Expected 0. Report a rise |
| `engram_commits_publishing_timed_total{part}` | counter | Commits whose publishing was timed: `whole`, and `column_cache_lock`, the part of it that waited for the cached columns | — |
| `engram_commits_publishing_micros_total{part}` | counter | Microseconds they took | — |
| `engram_commits_publishing_slower_than_total{part,ms}` | counter | Of them, those that took at least `ms` milliseconds | Take the difference of two readings |
| `engram_lists_made_first_total` | counter | Statements that made a list first because the rest reads it only with `IN` | — |
| `engram_lists_made_first_for_nothing_total` | counter | Of those, lists that had to be made again | — |
| `engram_predicates_judged_one_at_a_time_total` | counter | Nodes and relationships whose conditions were tested one at a time and not in batches | — |
| `engram_property_column_line_ups_not_served_total{why}` | counter | Cached columns a statement asked for to test its conditions in batches, and did not get | — |
| `engram_column_gathers_total{road}` | counter | Reads of the properties of a known set of nodes, by method: `split` (over the statement's workers), `split_alone` (split, but no worker came free), `serial_in_txn` (in a transaction that has written), `serial_no_executor`, `serial_under_min` (under 1,024 nodes), `per_property` or `span_walk` | — |
| `engram_column_gather_ids_total{road}` | counter | The nodes those reads read | — |

## Embedded databases

A database opened through the [library](../embedding/overview.md) keeps the same counters in the host's process. Its
log lines go to the log sink the program installs, or to standard error with none, and it reads `ENGRAM_STATS_SECS` only
when the program asks for environment variables.

## In the source

| What | Where |
|---|---|
| The list of series, the exposition and `/healthz` | [`crates/engram-server/src/metrics.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/metrics.rs): `metrics`, `render`, `health`, `serve_one` |
| Phase timings, slow statements and `/statement-shapes` | [`crates/engram-server/src/statement_times.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/statement_times.rs): `render`, `render_shapes_json` |
| The block cache's sampled series | [`crates/engram-server/src/block_returns.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/block_returns.rs) |
| CPU time and throttling | [`crates/engram-server/src/cpu_time.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/cpu_time.rs) |
| The counters behind most series | [`crates/engram-graph/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/lib.rs) and [`crates/engram-server/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/lib.rs): the `counters` modules |
| The test that fails when a counter is not exported | [`crates/engram-server/tests/every_counter_is_exported.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/every_counter_is_exported.rs) |

To add a series, add it to `metrics.rs` and add one row to the table of its area above.

## Next

- [Log lines](./observability-logs.md)
- [Statement timing and tracing](./observability-tracing.md)
- [Tuning guide](./tuning.md): what to change when a metric looks wrong
- [Operations](../using/operations.md)
