//! Prometheus metrics — the remediation plan's A9.
//!
//! Every process-wide counter the engine keeps (the `counters` modules and
//! the store's, log's and protocol's atomics: the `counted!` traces are
//! thread-local test instruments and record nothing in a server), a few
//! gauges read from the store, served as Prometheus text on `GET /metrics`
//! from a listener of its own (`--metrics-addr`). An OpenTelemetry collector
//! scrapes the same endpoint.
//!
//! The list below is EXHAUSTIVE by test: `every_counter_is_exported.rs` scans
//! the workspace for `pub static …: AtomicU64` and fails when one is missing
//! here, so a counter added for a measurement cannot stay invisible to the
//! operator it was added for.

use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::Ordering;

use engram_store::Store;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Counter,
    Gauge,
}

struct Metric {
    name: &'static str,
    help: &'static str,
    kind: Kind,
    read: fn() -> u64,
}

macro_rules! counter {
    ($name:literal, $help:literal, $path:path) => {
        Metric {
            name: $name,
            help: $help,
            kind: Kind::Counter,
            read: || $path.load(Ordering::Relaxed),
        }
    };
}

macro_rules! gauge {
    ($name:literal, $help:literal, $path:path) => {
        Metric {
            name: $name,
            help: $help,
            kind: Kind::Gauge,
            read: || $path.load(Ordering::Relaxed),
        }
    };
}

/// The process-wide atomics, one metric each. Counter names end `_total`.
fn metrics() -> Vec<Metric> {
    use engram_graph::counters as g;
    use engram_graph::interp as i;
    let mut all = vec![
        // ── the store and the log ───────────────────────────────────────────
        counter!("engram_store_txn_conflicts_total", "Transaction commits aborted by validation.", engram_store::TXN_CONFLICTS),
        counter!("engram_store_phantom_conflicts_total", "Commits aborted by the predicate (phantom) validator.", engram_store::PHANTOM_CONFLICTS),
        counter!("engram_store_precision_passes_total", "Commits holding predicates whose predicate pass ran over the delta and found no phantom.", engram_store::PRECISION_PASSES),
        counter!("engram_store_precision_tested_before_the_latch_total", "Commits holding predicates beside more node records than the commit latch may test, 4,096, which tested them in rounds before it.", engram_store::PRECISION_TESTED_BEFORE_THE_LATCH),
        counter!("engram_store_precision_refused_after_rounds_total", "Commits holding predicates refused as a conflict a driver retries because after their last round before the commit latch there was still more to test than it may.", engram_store::PRECISION_REFUSED_AFTER_ROUNDS),
        counter!("engram_store_commits_that_walked_total", "Commits holding predicates whose transaction was older than the commit window, which walked their namespace's node records for what was changed since.", engram_store::COMMITS_THAT_WALKED),
        counter!("engram_store_records_walked_by_commits_total", "The node records those commits' walks looked at, changed or not.", engram_store::RECORDS_WALKED_BY_COMMITS),
        gauge!("engram_store_precision_delta_max", "The most rows one commit holding predicates had for its predicate pass to read, before the latch or under it; the latch takes 4,096.", engram_store::PRECISION_DELTA_MAX),
        counter!("engram_precision_start_site_could_not_say_total", "Starts sought by a literal or parameter map that a transaction recording its reads evaluated at a site that could not say whether it has a WHERE: starts that registered no predicate, which a phantom may enter. The aim is zero.", i::PRECISION_START_SITE_COULD_NOT_SAY),
        counter!("engram_precision_body_starts_registered_total", "Starts sought by a literal or parameter map inside a CALL, COUNT, EXISTS or COLLECT body that a transaction which can write registered for its commit, each once a transaction.", i::PRECISION_BODY_STARTS_REGISTERED),
        counter!("engram_unminted_name_phantoms_total", "Commits aborted because a node or relationship committed meanwhile matched what a read named with no token yet: a label, property or relationship type minted since.", g::UNMINTED_NAME_PHANTOMS),
        counter!("engram_unminted_name_refusals_total", "Commits aborted as a precaution by a namespace's first mint, after they read a name with no token.", g::UNMINTED_NAME_REFUSALS),
        counter!("engram_commits_refused_target_newer_than_snapshot_total", "Commits refused because a write in them found its target committed after the transaction began, which it could not see: a node a DELETE matched. Nothing was published; the client may run the transaction again.", g::COMMITS_REFUSED_TARGET_NEWER_THAN_SNAPSHOT),
        counter!("engram_reads_run_again_for_an_entity_gone_total", "Times a read was run again because a node or relationship it had matched was deleted by another's commit before it read it: up to eight a read.", g::READS_RUN_AGAIN),
        counter!("engram_reads_past_their_runs_total", "Reads answered as a conflict a driver retries because an entity they had matched was gone at each of their runs, or at the first where they call a procedure.", g::READS_PAST_THEIR_RUNS),
        counter!("engram_statements_conflicted_on_an_entity_gone_total", "Statements of a transaction that can write ended as a conflict because another's commit had deleted a node or relationship they matched: the server's autocommit or a driver runs them again.", g::STATEMENTS_CONFLICTED_ON_AN_ENTITY_GONE),
        counter!("engram_label_wide_restrictions_past_the_cap_total", "Writing clauses whose rows, walked or answered from the clause's one scan of its start's label, gave more values than the transaction has room to register, and rows of a MERGE or a MATCH for which it had none, which registered one predicate of the label whole instead: under precision locking that transaction's commit is refused by any node of the label another transaction makes or changes meanwhile, matching a row or not.", g::LABEL_WIDE_RESTRICTIONS_PAST_THE_CAP),
        counter!("engram_store_put_put_exempted_total", "Write-write conflicts exempted as not real.", engram_store::PUT_PUT_EXEMPTED),
        counter!("engram_gathers_across_a_seal_total", "Runs of point reads over a label's records, one a worker, that a seal of the write tail landed in, each once. The rows it moved are read from the segment they moved into; where this climbs, that happens and is handled.", engram_store::GATHERS_ACROSS_A_SEAL),
        counter!("engram_store_reads_admitted_by_precision_total", "Reads a commit validated from the version each read and by what it read, which validation of the whole record from the snapshot would have refused: nothing was committed to the key after the version read, or what was changed nothing the read demanded.", engram_store::READS_ADMITTED_BY_PRECISION),
        counter!("engram_store_range_reads_refused_past_the_point_read_cap_total", "Commits refused because the rows another deleted under their range reads passed the point reads one commit's validation may make of them under the commit latch: each refused as a delete it could not judge, reading no further. The client may run the transaction again.", engram_store::RANGE_READS_REFUSED_PAST_THE_POINT_READ_CAP),
        counter!("engram_store_range_reads_refused_past_the_latch_budget_total", "Commits refused because the point reads of rows another deleted under their range reads took the millisecond one commit's validation may hold the commit latch for them, before they reached the count's cap: reads that cost more than measured, as on a cold disk. Each refused as a delete it could not judge, reading no further. The client may run the transaction again.", engram_store::RANGE_READS_REFUSED_PAST_THE_LATCH_BUDGET),
        counter!("engram_store_reads_refused_past_the_latch_budget_total", "Commits refused because comparing the versions they had read, past the commit window, with the newest took all one commit may spend under the commit latch.", engram_store::READS_REFUSED_PAST_THE_LATCH_BUDGET),
        counter!("engram_store_index_builds_total", "Range-index full builds.", engram_store::INDEX_BUILDS),
        counter!("engram_store_index_catchups_total", "Range-index catch-ups.", engram_store::INDEX_CATCHUPS),
        counter!("engram_store_index_folds_total", "Range-index overlay folds.", engram_store::INDEX_FOLDS),
        counter!("engram_store_index_keyed_misses_total", "Keyed range-index catch-ups declined: a change named an old pair the index did not hold, or a new pair it already held.", engram_store::INDEX_KEYED_MISSES),
        counter!("engram_store_change_logs_poisoned_total", "Change logs poisoned by an invariant violation.", engram_store::CHANGE_LOGS_POISONED),
        counter!("engram_store_log_bytes_copied_total", "Bytes copied into commit-log payloads.", engram_store::LOG_BYTES_COPIED),
        counter!("engram_store_records_refused_past_bound_total", "Puts refused for a record past the store's bound (MAX_RECORD_BYTES).", engram_store::RECORDS_REFUSED_PAST_BOUND),
        counter!("engram_store_spill_syncs_total", "Spilled segments synced: one sync each, at its end.", engram_store::SPILL_SYNCS),
        counter!("engram_store_sealed_versions_total", "Versions seals moved out of a write tail into a segment.", engram_store::SEALED_VERSIONS),
        counter!("engram_store_seal_log_latch_wait_microseconds_total", "Microseconds seals waited for the log latch, behind a commit or a checkpoint that held it, before they held anybody out.", engram_store::SEAL_LOG_LATCH_WAIT_MICROS),
        counter!("engram_store_seal_drain_wait_microseconds_total", "Microseconds seals held every writer out while they waited for commits already in the log to reach the write tail and for readers to leave its shards.", engram_store::SEAL_DRAIN_WAIT_MICROS),
        counter!("engram_store_seal_move_microseconds_total", "Microseconds seals held every writer and every reader of the write tail out while they moved its rows into a segment.", engram_store::SEAL_MOVE_MICROS),
        gauge!("engram_store_seal_writers_held_max_microseconds", "The longest one seal held writers out, from its taking the log latch until it let go of it.", engram_store::SEAL_WRITERS_HELD_MAX_MICROS),
        counter!("engram_store_compaction_paced_bytes_total", "Bytes of compacted segment a paged compaction handed the write pacer.", engram_store::COMPACTION_PACED_BYTES),
        counter!("engram_store_compaction_written_bytes_total", "Bytes paged compactions wrote: each compacted segment file's size. A full compaction rewrites the whole store.", engram_store::COMPACTION_WRITTEN_BYTES),
        gauge!("engram_store_compaction_last_output_bytes", "The size of the segment file the last paged compaction wrote.", engram_store::COMPACTION_LAST_OUTPUT_BYTES),
        gauge!("engram_store_spill_planned_segments", "The resident segments the last spill of any store in the process planned to write, as its plan said them.", engram_store::SPILL_PLANNED_SEGMENTS),
        gauge!("engram_store_spill_planned_bytes", "What the last spill's planned segments held resident, in bytes, each measured where it was built.", engram_store::SPILL_PLANNED_BYTES),
        gauge!("engram_store_spill_planned_log_bytes", "What the spilling store's commit log held in memory as the last spill planned, in bytes.", engram_store::SPILL_PLANNED_LOG_BYTES),
        gauge!("engram_store_compaction_merge_held_bytes", "What the paged compaction running now holds of the rows it merges; 0 while none runs.", engram_store::COMPACTION_MERGE_HELD_BYTES),
        counter!("engram_store_paged_block_evictions_total", "Paged-store block cache evictions.", engram_store::PAGED_BLOCK_EVICTIONS),
        counter!("engram_store_paged_block_cache_admission_evicted_past_need_bytes_total", "Bytes admissions evicted from the block cache past what each needed, of the admissions that passed their need by more than the last block they evicted: the probation queue drained to its share of a shard's budget. Part of a block past the need, which nearly every eviction is, counts nothing; a closed segment's blocks and a cut's evictions are no part of it.", engram_store::PAGED_ADMISSION_EVICTED_PAST_NEED_BYTES),
        counter!("engram_store_paged_block_cache_admissions_evicting_past_need_total", "Admissions to the block cache that evicted past what they needed by more than the last block they evicted, by the rule of the bytes beside it, so the two divide.", engram_store::PAGED_ADMISSIONS_EVICTING_PAST_NEED),
        counter!("engram_store_paged_block_misses_total", "Paged-store block cache misses.", engram_store::PAGED_BLOCK_MISSES),
        counter!("engram_store_paged_preads_total", "Paged-store positional reads.", engram_store::PAGED_PREADS),
        gauge!("engram_store_segment_filter_bytes", "Bytes the key filters of every open paged segment hold, pinned beside their segments outside the block cache.", engram_store::SEGMENT_FILTER_BYTES),
        gauge!("engram_store_segment_filters", "Open paged segments that carry a key filter.", engram_store::SEGMENT_FILTERS),
        gauge!("engram_store_segment_index_bytes", "Bytes the sparse indexes of every open paged segment hold, a handle and a first key for every block, resident beside their segments outside the block cache.", engram_store::SEGMENT_INDEX_BYTES),
        counter!("engram_store_segment_filter_skips_total", "Point reads a paged segment's key filter answered without reading a block.", engram_store::SEGMENT_FILTER_SKIPS),
        counter!("engram_store_segment_probes_found_total", "Point reads a paged segment that carries a key filter answered from a block holding a row for the key.", engram_store::SEGMENT_PROBES_FOUND),
        counter!("engram_store_segment_probes_false_total", "Point reads a paged segment's key filter let through to a block that held no row for the key.", engram_store::SEGMENT_PROBES_FALSE),
        counter!("engram_store_segment_probes_bare_found_total", "Point reads a paged segment without a key filter answered from a block holding a row for the key.", engram_store::SEGMENT_PROBES_BARE_FOUND),
        counter!("engram_store_segment_probes_bare_empty_total", "Point reads a paged segment without a key filter answered from a block holding no row for the key.", engram_store::SEGMENT_PROBES_BARE_EMPTY),
        counter!("engram_store_segment_probes_bare_empty_from_disk_total", "Of the point reads a paged segment without a key filter answered from a block holding no row for the key, those whose block was read from disk.", engram_store::SEGMENT_PROBES_BARE_EMPTY_FROM_DISK),
        counter!("engram_store_span_reads_excluding_writers_total", "Span reads that held writers out.", engram_store::SPAN_READS_EXCLUDING_WRITERS),
        counter!("engram_store_span_reads_latch_free_total", "Span reads served without a latch.", engram_store::SPAN_READS_LATCH_FREE),
        counter!("engram_store_span_reads_streamed_total", "Of those, the span reads streamed from the store's one paged segment with the write tail empty, paying none of the merge's setup. Against every span read (latch-free plus excluding writers), the share that streamed.", engram_store::SPAN_READS_STREAMED),
        counter!("engram_store_span_rows_under_latches_total", "Rows read while holding shard latches.", engram_store::SPAN_ROWS_UNDER_LATCHES),
        counter!("engram_store_span_stopped_early_total", "Span reads stopped early by their visitor.", engram_store::SPAN_STOPPED_EARLY),
        counter!("engram_store_span_windows_total", "Windows span walks read a paged segment's range in, a window of blocks at a time.", engram_store::SPAN_WINDOWS),
        gauge!("engram_store_span_window_rows_max", "The most rows of paged segments one window of a span walk held.", engram_store::SPAN_WINDOW_ROWS_MAX),
        counter!("engram_store_column_windows_total", "Windows column reads read a paged segment's range in, a window of blocks at a time.", engram_store::COLUMN_WINDOWS),
        gauge!("engram_store_column_window_rows_max", "The most rows of paged segments one window of a column read held.", engram_store::COLUMN_WINDOW_ROWS_MAX),
        counter!("engram_store_validate_fallback_keys_total", "Keys validated by the fallback path.", engram_store::VALIDATE_FALLBACK_KEYS),
        gauge!("engram_store_validate_fallback_keys_max", "The most keys the fallback path validated in one hold of the commit latch.", engram_store::VALIDATE_FALLBACK_KEYS_MAX),
        counter!("engram_store_validate_fell_back_total", "Validations that fell back from the commit window.", engram_store::VALIDATE_FELL_BACK),
        counter!("engram_store_validate_from_window_total", "Validations answered from the commit window.", engram_store::VALIDATE_FROM_WINDOW),
        counter!("engram_store_window_entries_scanned_total", "Commit-window entries scanned by validation.", engram_store::WINDOW_ENTRIES_SCANNED),
        counter!("engram_store_unviewed_accesses_refused_total", "Store accesses refused after boot because their thread had no key view.", engram_store::UNVIEWED_ACCESSES_REFUSED),
        counter!("engram_log_fsyncs_total", "Commit-log fsyncs.", engram_store::FSYNCS),
        counter!(
            "engram_log_lines_to_sink_total",
            "Log lines handed to an installed sink instead of standard error.",
            engram_observe::log::LINES_TO_SINK
        ),
        // ── the server and the protocol ─────────────────────────────────────
        counter!("engram_server_connection_wire_refusals_total", "Connections dropped because the wire refused the client's bytes.", crate::counters::CONNECTION_WIRE_REFUSALS),
        counter!("engram_server_connection_panics_total", "Connections dropped by a panic in their session.", crate::counters::CONNECTION_PANICS),
        counter!("engram_server_connections_closed_idle_total", "Connections the server closed because the idle read timeout passed: the client sent nothing for that long while nothing of its ran or waited.", crate::counters::CONNECTIONS_CLOSED_IDLE),
        counter!("engram_server_connections_closed_write_timeout_total", "Connections the server closed because a write to the client did not finish within the write timeout: the client stopped reading what it was sent.", crate::counters::CONNECTIONS_CLOSED_WRITE_TIMEOUT),
        counter!(
            "engram_server_threads_ended_by_a_panic_total",
            "Threads of the database that ended by a panic; each is logged naming it, and one the database cannot run without fails the health check.",
            crate::counters::THREADS_ENDED_BY_A_PANIC
        ),
        counter!("engram_server_maintenance_refresh_runs_total", "Maintenance refresh passes run.", crate::counters::MAINTENANCE_REFRESH_RUNS),
        counter!("engram_server_compactions_asked_for_tombstones_total", "Compactions asked for by the tombstone ratio.", crate::counters::COMPACTIONS_ASKED_FOR_TOMBSTONES),
        counter!("engram_server_paged_compactions_total", "Paged-store compactions.", crate::counters::PAGED_COMPACTIONS),
        counter!("engram_server_paged_compactions_by_cadence_total", "Paged-store compactions started by cadence.", crate::counters::PAGED_COMPACTIONS_BY_CADENCE),
        counter!("engram_server_paged_young_merges_total", "Paged-store compactions that merged the young segments above the base alone, leaving it as it is.", crate::counters::PAGED_YOUNG_MERGES),
        counter!("engram_server_spills_beside_a_compaction_total", "Spills that started while a background paged compaction ran.", crate::counters::SPILLS_BESIDE_A_COMPACTION),
        counter!("engram_server_compactions_declined_for_room_total", "Full paged compactions declined before they started because the store's volume had no room for the store's size again and a margin.", crate::counters::COMPACTIONS_DECLINED_FOR_ROOM),
        gauge!("engram_server_history_purge_held_ms", "How long the history purge owed now has been held back by a reader's pin below its cut, in milliseconds; 0 while none is held.", crate::counters::HISTORY_PURGE_HELD_MS),
        gauge!("engram_server_history_purge_owed_ms", "How long a history purge has been owed, since it was first seen owed or the last one finished, in milliseconds, noted once a second; 0 while none is owed. One that hangs, fails or is held back lets it grow.", crate::counters::HISTORY_PURGE_OWED_MS),
        counter!("engram_server_history_purges_failed_total", "Tries of a history purge that ran and did not finish it, or that ended without a word, each logged and tried again. One declined for room or held back before it began is not among them.", crate::counters::HISTORY_PURGES_FAILED),
        counter!("engram_server_history_purges_asked_again_total", "History purges asked again because the last try ended without saying how, as by a panic, and nobody was about to try them: after a minute, and after twice as long at each, an hour at most.", crate::counters::HISTORY_PURGES_ASKED_AGAIN),
        gauge!("engram_server_oldest_snapshot_pin_age_ms", "How long ago the store's clock passed its oldest pinned point, in milliseconds, noted once a second: how long versions have gathered behind the oldest pin, whatever holds it. 0 while nothing pinned is behind the clock.", crate::counters::OLDEST_SNAPSHOT_PIN_AGE_MS),
        counter!("engram_server_history_purges_declined_for_room_total", "Of the full paged compactions declined for room, those a history purge asked for: what the purge was asked to take stays in the segment files until it runs.", crate::counters::HISTORY_PURGES_DECLINED_FOR_ROOM),
        counter!("engram_server_history_purges_total", "History purges finished: the tail sealed and spilled, the log checkpointed past it and every segment rewritten (a resident store: every segment compacted, and a data directory's log rewritten to what the compaction kept).", crate::counters::HISTORY_PURGES),
        counter!("engram_server_row_budget_refusals_total", "Row-budget refusals, one per check that refused.", i::ROW_BUDGET_REFUSALS),
        // ── the security milestone: TLS, admission, audit, keys ─────────────
        counter!("engram_server_tls_handshakes_total", "TLS handshakes completed.", crate::counters::TLS_HANDSHAKES),
        counter!("engram_server_tls_refusals_total", "TLS connections refused by a failed handshake.", crate::counters::TLS_REFUSALS),
        counter!("engram_server_tls_peers_bound_total", "Verified client certificates bound to their session.", crate::counters::TLS_PEERS_BOUND),
        counter!("engram_server_tls_reloads_total", "Certificate reloads that took effect.", crate::counters::TLS_RELOADS),
        counter!("engram_server_tls_reloads_refused_total", "Certificate reloads refused; the previous certificate kept serving.", crate::counters::TLS_RELOADS_REFUSED),
        counter!("engram_server_undeclared_coordinates_refused_total", "Sessions naming coordinates this server does not serve, at HELLO or, with authentication on, at LOGON.", crate::counters::UNDECLARED_COORDINATES_REFUSED),
        counter!("engram_server_preauth_refused_total", "Connections refused because the unauthenticated slots were taken.", crate::counters::PREAUTH_REFUSED),
        counter!("engram_server_preauth_deadline_expired_total", "Connections dropped for not authenticating in time.", crate::counters::PREAUTH_DEADLINE_EXPIRED),
        gauge!("engram_server_preauth_slots_held", "Unauthenticated slots held now; 0 with no connection open.", crate::counters::PREAUTH_SLOTS_HELD),
        counter!("engram_server_connections_refused_by_name_total", "Connections past the connection cap, or the gate on unauthenticated connections, answered by name (ConnectionLimitExceeded).", crate::counters::CONNECTIONS_REFUSED_BY_NAME),
        counter!("engram_server_refusals_closed_without_room_total", "Connections past the cap or the gate closed unanswered at once: their source's share of the refusals waiting, or all the room, was taken.", crate::counters::REFUSALS_CLOSED_WITHOUT_ROOM),
        counter!("engram_server_refusals_closed_after_waiting_total", "Connections past the cap or the gate closed unanswered: they waited as long as a refusal is given for their turn.", crate::counters::REFUSALS_CLOSED_AFTER_WAITING),
        counter!("engram_server_refusals_unanswered_total", "Connections past the cap or the gate whose peer said nothing in time, went, or broke the protocol before it was told.", crate::counters::REFUSALS_UNANSWERED),
        counter!("engram_server_audit_hold_timeouts_total", "Audit records a held reply waited on that did not become durable in time.", crate::counters::AUDIT_HOLD_TIMEOUTS),
        counter!("engram_server_audit_withheld_total", "Replies withheld because their audit record did not become durable.", crate::counters::AUDIT_WITHHELD),
        gauge!("engram_server_audit_hold_wait_max_microseconds", "The longest a held batch of replies waited on the release thread for its audit records, from when the thread took it to its release, in microseconds.", crate::counters::AUDIT_HOLD_WAIT_MAX_MICROS),
        gauge!("engram_server_audit_held_batches", "Batches of replies the release threads hold now, waiting on their audit records.", crate::counters::AUDIT_HELD_BATCHES),
        gauge!("engram_server_audit_held_batches_max", "The most batches of replies the release threads have held at once.", crate::counters::AUDIT_HELD_BATCHES_MAX),
        gauge!("engram_server_audit_held_tickets", "Audit records the held batches wait on now, not answered yet.", crate::counters::AUDIT_HELD_TICKETS),
        gauge!("engram_server_audit_held_tickets_max", "The most audit records held batches have waited on at once.", crate::counters::AUDIT_HELD_TICKETS_MAX),
        gauge!("engram_server_audit_release_lag_max_microseconds", "The longest a release thread holding batches took to look at their records after the trail rang that it had answered some, in microseconds: a slow release thread, where the trail's own counts show a slow trail. A batch that comes to an idle thread records none.", crate::counters::AUDIT_RELEASE_LAG_MAX_MICROS),
        counter!("engram_server_keys_rotated_total", "Tenant keys rotated on their schedule.", crate::counters::KEYS_ROTATED),
        gauge!("engram_backup_last_success_timestamp_seconds", "When the last backup of the paged store that finished began, in Unix seconds: a BACKUP STORE's or the schedule's. 0 until one has finished, but that a schedule sets it at its start to the newest complete backup its directory holds, never later than the clock.", crate::counters::BACKUP_LAST_SUCCESS_SECONDS),
        counter!("engram_backup_failures_total", "Backups of the paged store that failed: a BACKUP STORE's once begun, and each scheduled round that was due and had not backed the store up when its first try ended, begun or refused before it began. Its later tries are not counted here.", crate::counters::BACKUPS_FAILED),
        counter!("engram_backup_rounds_tried_again_total", "The later tries of scheduled rounds that were refused for want of room or for a paged merge that did not end, however each of them ended.", crate::counters::BACKUP_ROUNDS_TRIED_AGAIN),
        gauge!("engram_backup_next_due_timestamp_seconds", "When the backup schedule's next round is due, in Unix seconds: the next regular one, or an earlier try of one refused for want of room or for a paged merge that did not end. 0 with no schedule. In the past while a round runs or waits for a merge.", crate::counters::BACKUP_NEXT_DUE_SECONDS),
        counter!("engram_server_statements_stopped_by_watchdog_total", "Running statements the watchdog stopped: past a timeout, their session's credential expired or was revoked, or a reloaded revocation list named their connection's client certificate.", crate::counters::STATEMENTS_STOPPED_BY_WATCHDOG),
        counter!("engram_server_statements_stopped_by_reset_total", "Running statements a client's RESET stopped.", crate::counters::STATEMENTS_STOPPED_BY_RESET),
        counter!("engram_server_statements_stopped_by_disconnect_total", "Running statements stopped because their client went away.", crate::counters::STATEMENTS_STOPPED_BY_DISCONNECT),
        counter!(
            "engram_server_statements_stopped_by_read_timeout_total",
            "Running statements stopped because the server's idle read timeout closed their connection.",
            crate::counters::STATEMENTS_STOPPED_BY_READ_TIMEOUT
        ),
        counter!("engram_server_results_released_by_watchdog_total", "Unpulled results the watchdog released because their session's credential expired or was revoked, or a reloaded revocation list named their connection's client certificate.", crate::counters::RESULTS_RELEASED_BY_WATCHDOG),
        counter!("engram_server_logons_taken_by_the_authentication_pool_total", "LOGONs an authentication thread took to verify, off the engine workers.", crate::counters::LOGONS_TAKEN_BY_THE_AUTHENTICATION_POOL),
        counter!("engram_server_logons_refused_at_their_sources_share_total", "LOGONs refused because their source's LOGONs held its share of the authentication queue already.", crate::counters::LOGONS_REFUSED_AT_THEIR_SOURCES_SHARE),
        counter!("engram_server_turns_held_at_a_realms_share_total", "Times a worker passed over a session because its realm already ran on its share of the workers.", crate::counters::TURNS_HELD_AT_A_REALMS_SHARE),
        counter!("engram_server_turns_taken_with_a_worker_idle_total", "Turns a worker took at a session while another worker stood idle.", crate::counters::TURNS_TAKEN_WITH_A_WORKER_IDLE),
        counter!("engram_server_standby_calls_total", "Standby workers called to the queue: a session waited with no worker idle while a turn had run past the standby threshold.", crate::counters::STANDBY_CALLS),
        counter!("engram_server_standby_calls_declined_at_a_share_total", "Standby workers not called for a session that waited for its tenant's share rather than for a worker.", crate::counters::STANDBY_CALLS_DECLINED_AT_A_SHARE),
        counter!("engram_server_standby_calls_declined_for_memory_total", "Standby workers not called because the memory governor was narrowing or at its ceiling.", crate::counters::STANDBY_CALLS_DECLINED_FOR_MEMORY),
        gauge!("engram_server_standby_workers_on_duty", "Standby workers on duty now: called and not yet stood down, serving a turn or idle.", crate::counters::STANDBY_ON_DUTY),
        counter!("engram_server_turns_served_by_a_standby_total", "Turns a standby worker served.", crate::counters::TURNS_SERVED_BY_A_STANDBY),
        gauge!("engram_server_graphs_resident", "Graphs the server holds open now, one per coordinate.", crate::counters::GRAPHS_RESIDENT),
        gauge!("engram_server_databases", "Databases the server has beside its namespaces' homes, stopped ones among them.", crate::counters::DATABASES),
        gauge!("engram_server_databases_closed", "Databases whose row in the list cannot be read or contradicts another: nothing opens them, and the log names each at a start.", crate::counters::DATABASES_CLOSED),
        gauge!("engram_server_databases_awaiting_purge", "Dropped databases whose rows can still be read in the files, until a purge that takes them is done: on a store that is not encrypted at rest.", crate::counters::DATABASES_AWAITING_PURGE),
        counter!("engram_server_graphs_opened_total", "Graphs opened: a coordinate's first, and each one opened again after it was dropped.", crate::counters::GRAPHS_OPENED),
        counter!("engram_server_graphs_dropped_total", "Idle graphs dropped because more were open than resident_graphs allows.", crate::counters::GRAPHS_DROPPED),
        gauge!("engram_server_realm_shares_held", "Realms holding a share of the query-parallelism budget now: the realms with a graph open.", crate::counters::REALM_SHARES_HELD),
        counter!("engram_server_parallel_grants_capped_at_a_realms_share_total", "Parallel runs given fewer workers than they asked for because their realm already held its share of the query-parallelism width while another realm had a graph open.", crate::counters::PARALLEL_GRANTS_CAPPED_AT_A_REALMS_SHARE),
        counter!("engram_server_parallel_grants_short_of_their_realms_own_slots_total", "Parallel runs given fewer workers than they asked for because their realm's own other statements held the slots, where no share was below the whole query-parallelism width.", crate::counters::PARALLEL_GRANTS_SHORT_OF_THEIR_REALMS_OWN_SLOTS),
        counter!("engram_server_parallel_runs_begun_alone_total", "Parallel runs begun with no helper, by their statement's thread alone: of the query-parallelism slots none was free, or one, which is that thread's own. A short grant is counted here only where it was that short, and whoever held the slots.", crate::counters::PARALLEL_RUNS_BEGUN_ALONE),
        counter!("engram_server_parallel_runs_joined_later_total", "Parallel runs that were given fewer slots than they asked for as they began, and more of them later, between two of their parts.", crate::counters::PARALLEL_RUNS_JOINED_LATER),
        counter!("engram_server_graphs_resumed_total", "Graphs opened again after being dropped, from the commits they were dropped at.", crate::counters::GRAPHS_RESUMED),
        counter!("engram_server_graph_opening_waits_total", "Graph resolutions (a session's HELLO or LOGON, a USE NAMESPACE read, an administration command, the start's pass) that waited for another to make their graph ready to serve: its opening, which may wait on its tenant's key manager, was under way.", crate::counters::GRAPH_OPENING_WAITS),
        counter!("engram_audit_records_total", "Audit records made durable.", crate::audit::counters::RECORDS),
        counter!("engram_audit_lazy_dropped_total", "Lazy audit events dropped because the channel was full.", crate::audit::counters::LAZY_DROPPED),
        counter!("engram_audit_durable_refused_total", "Durable audit events not recorded before their deadline.", crate::audit::counters::DURABLE_REFUSED),
        counter!("engram_audit_export_dropped_total", "Syslog lines still owed thirty seconds after their trail stopped, the collector down: the next start sends them again from the chain.", crate::audit::counters::EXPORT_DROPPED),
        counter!("engram_audit_share_refused_total", "Audit records refused because their own share of the channel was full.", crate::audit::counters::SHARE_REFUSED),
        counter!("engram_audit_share_refused_unauthenticated_total", "Of those, records of the share unauthenticated peers take: refused at the share, a source group's part or a peer's.", crate::audit::counters::SHARE_REFUSED_UNAUTHENTICATED),
        counter!("engram_audit_share_refused_realm_total", "Of those, records of a tenant's realm's share.", crate::audit::counters::SHARE_REFUSED_REALM),
        counter!("engram_audit_share_refused_system_total", "Of those, records of the system realm's share.", crate::audit::counters::SHARE_REFUSED_SYSTEM),
        counter!("engram_audit_repeats_counted_total", "Repeated refusals counted into their interval's record rather than taken on their own.", crate::audit::counters::REPEATS_COUNTED),
        counter!("engram_audit_batches_total", "Audit batches appended and synced, one fsync each however many records they hold.", crate::audit::counters::BATCHES),
        counter!("engram_audit_beacons_total", "Audit beacons published, one fsync of the beacons file each: by the batch that reaches beacon_every records, before its replies, and by the clock, a rotation or the stop.", crate::audit::counters::BEACONS),
        counter!("engram_audit_sync_microseconds_total", "Microseconds the audit thread spent in its passes' syncs: the chain's fsync, and a beacon's when one was due. Every record a pass answers waits on its sync.", crate::audit::counters::SYNC_MICROS),
        gauge!("engram_audit_sync_max_microseconds", "The longest single audit pass's sync, the chain's fsync and a beacon's when one was due, in microseconds.", crate::audit::counters::SYNC_MAX_MICROS),
        counter!("engram_audit_slow_syncs_total", "Audit passes' syncs of 100 ms or more: a pause for every record the pass answers.", crate::audit::counters::SLOW_SYNCS),
        gauge!("engram_audit_beacon_max_microseconds", "The longest an audit beacon took to publish, its write and its fsync on the beacons' own filesystem, in microseconds.", crate::audit::counters::BEACON_MAX_MICROS),
        counter!("engram_audit_slow_beacons_total", "Audit beacon publishes of 100 ms or more.", crate::audit::counters::SLOW_BEACONS),
        gauge!("engram_audit_answered_age_max_microseconds", "The longest an audit record somebody waited on took from its offer to its answer, in microseconds.", crate::audit::counters::ANSWERED_AGE_MAX_MICROS),
        counter!("engram_audit_files_put_off_total", "Times the audit thread put its own files off (the export, the subject table or the rest of its parties files, the rotation) to take a record that was waiting.",crate::audit::counters::FILES_PUT_OFF),
        counter!("engram_audit_files_overdue_total", "Times the audit thread wrote one step of its own files with a record waiting, before serving the record, as they had been put off for five seconds already: the interval its parties files are written at.", crate::audit::counters::FILES_OVERDUE),
        counter!("engram_audit_rotations_forced_total", "Rotations the audit thread made with a record waiting, as they had been put off one rotation interval past when they were due: the ceiling past which a chain past its retention may not grow.", crate::audit::counters::ROTATIONS_FORCED),
        counter!(
            "engram_flusher_sync_microseconds_total",
            "Microseconds the flusher spent in group-commit syncs; every held reply waits on one.",
            crate::counters::FLUSHER_SYNC_MICROS
        ),
        gauge!(
            "engram_flusher_sync_max_microseconds",
            "The longest single group-commit sync, in microseconds.",
            crate::counters::FLUSHER_SYNC_MAX_MICROS
        ),
        counter!(
            "engram_flusher_slow_syncs_total",
            "Group-commit syncs of 100 ms or more: a pause for every reply waiting on the flusher.",
            crate::counters::FLUSHER_SLOW_SYNCS
        ),
        counter!("engram_flusher_seals_total", "Seals the flusher ran after a sync.", crate::counters::FLUSHER_SEALS),
        counter!("engram_server_maintenance_seals_total", "Seals the maintenance thread ran on a paged store: a tail that stood still for a tick, or held versions too long.", crate::counters::MAINT_SEALS),
        counter!(
            "engram_server_maintenance_age_seals_total",
            "Of the maintenance thread's seals, those of a tail that held versions too long: one written too little for the flusher's threshold, or a small tail left standing still among many segments.",
            crate::counters::MAINT_AGE_SEALS
        ),
        counter!(
            "engram_server_maintenance_quiescent_seals_total",
            "Of the maintenance thread's seals, those of a tail that stood still for a tick and was large enough to be a segment of its own, or stood beside few segments.",
            crate::counters::MAINT_QUIESCENT_SEALS
        ),
        counter!(
            "engram_server_maintenance_small_tails_left_total",
            "Ticks that found a small tail standing still beside many segments and left it to the age seal, so a writer in bursts cuts no segment a burst.",
            crate::counters::MAINT_SMALL_TAILS_LEFT
        ),
        counter!(
            "engram_server_derived_sidecar_asks_total",
            "Times the maintenance thread found graphs settled and idle and asked those graphs for their derived sidecars' re-stamps.",
            crate::counters::DERIVED_SIDECAR_ASKS
        ),
        counter!(
            "engram_server_derived_persists_past_pressure_wait_total",
            "Graphs whose derived sidecar persist waited five minutes for memory pressure to pass and was then asked for what the reclaim left.",
            crate::counters::DERIVED_PERSISTS_PAST_PRESSURE_WAIT
        ),
        counter!(
            "engram_flusher_seal_microseconds_total",
            "Microseconds the flusher spent sealing; a seal holds every writer out.",
            crate::counters::FLUSHER_SEAL_MICROS
        ),
        gauge!(
            "engram_flusher_seal_max_microseconds",
            "The longest single seal, in microseconds.",
            crate::counters::FLUSHER_SEAL_MAX_MICROS
        ),
        counter!("engram_audit_export_outages_total", "Audit export outages that lasted past export_outage_secs, each counted once as it passed.", crate::audit::counters::EXPORT_OUTAGES),
        gauge!("engram_audit_exports_out", "Audit export targets out past export_outage_secs now.", crate::audit::counters::EXPORTS_OUT),
        counter!("engram_audit_export_lost_total", "Audit records rotated away that an export target was not sent, counted once for each target: what waited for it past its retention came to its bound.", crate::audit::counters::EXPORT_LOST),
        gauge!("engram_audit_export_unsent_bytes", "Bytes of the audit chain kept past their retention for an export target that was not sent them, as the last rotation left them. Past the bound only under a legal hold.", crate::audit::counters::EXPORT_UNSENT_BYTES),
        gauge!("engram_audit_export_unsent_max_bytes", "The bound on engram_audit_export_unsent_bytes, past which the oldest go; 0 until an exported trail first rotates.", crate::audit::counters::EXPORT_UNSENT_MAX_BYTES),
        counter!(
            "engram_worker_wakes_by_spin_total",
            "Turns a worker took from the dispatch queue while spinning after serving an in-process session.",
            crate::counters::WORKER_WAKES_BY_SPIN
        ),
        counter!(
            "engram_turns_handed_to_their_worker_total",
            "Turns handed to the worker that served the session last, while it spun.",
            crate::counters::TURNS_HANDED_TO_THEIR_WORKER
        ),
        counter!(
            "engram_turns_handed_to_their_parked_worker_total",
            "Turns handed to the worker that served the session last while it was parked, and that worker woken for them.",
            crate::counters::TURNS_HANDED_TO_THEIR_PARKED_WORKER
        ),
        counter!(
            "engram_turns_continued_in_place_total",
            "Turns a worker took at once at the session whose turn it had just ended.",
            crate::counters::TURNS_CONTINUED_IN_PLACE
        ),
        counter!(
            "engram_turns_on_the_lane_total",
            "Sessions made ready on the lane: what they sent first runs no read, no engine worker would take it then, and the lane admitted the turn.",
            crate::counters::TURNS_ON_THE_LANE
        ),
        counter!(
            "engram_turns_the_lane_had_no_worker_for_total",
            "Turns that ran no read, made ready with no engine worker to take them, that the lane had no worker free for: they waited in the workers' queue, for an engine worker or a lane worker that frees.",
            crate::counters::TURNS_THE_LANE_HAD_NO_WORKER_FOR
        ),
        counter!(
            "engram_turns_past_their_realms_lane_share_total",
            "Turns that ran no read that the lane left to the workers' queue: their realm held its share of the lane's workers already.",
            crate::counters::TURNS_PAST_THEIR_REALMS_LANE_SHARE
        ),
        counter!(
            "engram_turns_the_lane_took_from_the_queue_total",
            "Turns that ran no read that a lane worker took from the workers' queue as it freed.",
            crate::counters::TURNS_THE_LANE_TOOK_FROM_THE_QUEUE
        ),
        counter!(
            "engram_turns_given_to_a_writer_first_total",
            "Turns an engine worker took for a session that wrote in the last five seconds, ahead of older read-only sessions waiting; at most three in a row before the oldest is taken.",
            crate::counters::TURNS_GIVEN_TO_A_WRITER_FIRST
        ),
        counter!(
            "engram_inprocess_replies_by_spin_total",
            "Replies an in-process caller found by spinning, without parking.",
            crate::counters::INPROCESS_REPLIES_BY_SPIN
        ),
        counter!(
            "engram_inprocess_replies_by_park_total",
            "Replies an in-process caller parked its thread for.",
            crate::counters::INPROCESS_REPLIES_BY_PARK
        ),
        counter!(
            "engram_bolt_growth_probes_total",
            "Reads of the process's memory taken around statements for the growth report.",
            engram_bolt::counters::GROWTH_PROBES
        ),
        counter!(
            "engram_bolt_results_taken_in_process_total",
            "Results an in-process session took as values instead of over the wire.",
            engram_bolt::counters::RESULTS_TAKEN_IN_PROCESS
        ),
        counter!("engram_bolt_autocommit_reruns_total", "Autocommit statements re-run after a conflict.", engram_bolt::counters::AUTOCOMMIT_RERUNS),
        counter!("engram_follower_replays_applied_total", "Follower replays committed with their seq recorded as applied (ledger L-2349).", engram_bolt::counters::FOLLOWER_REPLAYS_APPLIED),
        counter!("engram_follower_replays_already_applied_total", "Follower replays refused at their BEGIN as already applied: a second delivery of a write, which ran nothing.", engram_bolt::counters::FOLLOWER_REPLAYS_ALREADY_APPLIED),
        counter!("engram_follower_replays_on_a_lost_entity_total", "Statements of a follower's replay answered with the code the follower runs again because they met a node or relationship the graph names and the store holds no record of: the follower stands still there until the graph is repaired. Anything above 0 is damage; the failure's message and the server's log name the entity by its internal id.", engram_bolt::counters::FOLLOWER_REPLAYS_ON_A_LOST_ENTITY),
        counter!("engram_follower_seqs_advanced_past_unapplied_total", "Seqs a follower's advance passed with no row, counted when the advance commits: never applied here, now under its mark; a gap in the follower's log, and the bound on the rows a replay committed after an advance passed its seq left under a mark.", engram_graph::counters::FOLLOWER_SEQS_ADVANCED_PAST_UNAPPLIED),
        counter!("engram_bolt_trace_marker_honoured_total", "Trace markers honoured.", engram_bolt::counters::TRACE_MARKER_HONOURED),
        counter!("engram_bolt_trace_marker_ignored_total", "Trace markers ignored.", engram_bolt::counters::TRACE_MARKER_IGNORED),
        counter!("engram_bolt_escalations_total", "Statements escalated after repeated conflicts.", engram_bolt::counters::ESCALATIONS),
        counter!("engram_bolt_escalated_losses_total", "Escalated statements that still lost.", engram_bolt::counters::ESCALATED_LOSSES),
        gauge!("engram_bolt_max_attempts", "The most attempts any single statement has needed.", engram_bolt::counters::MAX_ATTEMPTS),
        // ── memory admission ────────────────────────────────────────────────
        gauge!("engram_memory_rss_mb", "The memory the platform holds against the process at the last sample (resident set on Linux, private commit on Windows, physical footprint on macOS), MiB.", i::MEMORY_RSS_MB),
        gauge!("engram_memory_max_mb", "The configured memory ceiling, MiB.", i::MEMORY_MAX_MB),
        gauge!("engram_memory_retry_after_ms", "The retry_after_ms a statement refused at the memory ceiling is told, ms.", i::MEMORY_RETRY_AFTER_MS),
        counter!("engram_memory_refusals_total", "Statements refused for memory.", i::MEMORY_REFUSALS),
        counter!("engram_memory_pressure_entries_total", "Times the sampler crossed into memory pressure.", i::MEMORY_PRESSURE_ENTRIES),
        counter!("engram_memory_narrowed_entries_total", "Times the governor moved from refusing every statement to admitting one per realm at a time, memory having stopped falling.", i::MEMORY_NARROWED_ENTRIES),
        counter!("engram_memory_narrowed_refusals_total", "Statements refused while admission was narrowed, their realm having one in flight.", i::MEMORY_NARROWED_REFUSALS),
        gauge!("engram_memory_cache_room_mb", "The MiB the block cache will still take, up to its target and no more than the blocks of its store it does not hold yet, at the governor's last sample, which a derived build is judged with, MiB.", i::MEMORY_CACHE_ROOM_MB),
        gauge!("engram_memory_published_since_sample_bytes", "Bytes of indexes published since the governor's last sample, which a derived build is judged with.", i::MEMORY_PUBLISHED_SINCE_SAMPLE),
        gauge!("engram_memory_cache_target_mb", "The block cache's target: its budget, or less while memory pressure has lowered it, MiB.", crate::counters::MEMORY_CACHE_TARGET_MB),
        // The memory line's figures (ledger L-2555).
        gauge!("engram_memory_kept_for_speed_bytes", "Bytes held for speed alone: the block cache's resident bytes, the adjacency tables' allocated ones, the property columns' with the relationship values' and the kept projections' of graph algorithms, at the last statistics report.", crate::counters::MEMORY_KEPT_FOR_SPEED_BYTES),
        gauge!("engram_memory_kept_for_speed_highest_bytes", "The most engram_memory_kept_for_speed_bytes has been at a statistics report since the server started. A peak between two reports is not in it.", crate::counters::MEMORY_KEPT_FOR_SPEED_HIGHEST_BYTES),
        gauge!("engram_memory_property_column_budget_bytes", "Bytes the property columns may hold, every graph's together. The relationship property values kept may hold as much again.", crate::counters::MEMORY_COLUMN_BUDGET_BYTES),
        gauge!("engram_memory_adjacency_table_most_bytes", "Bytes one adjacency table may hold: a table past it is declined and its types are walked. What the tables hold together no figure bounds: engram_memory_adjacency_bytes says it.", crate::counters::MEMORY_ADJACENCY_TABLE_MOST_BYTES),
        gauge!("engram_memory_block_cache_resident_bytes", "Bytes the block cache holds resident, the memory line's `cache` figure, at the last statistics report.", crate::counters::MEMORY_LINE_CACHE_RESIDENT_BYTES),
        gauge!("engram_memory_adjacency_bytes", "Bytes the adjacency tables hold, the memory line's `adjacency` figure, at the last statistics report.", crate::counters::MEMORY_LINE_ADJACENCY_BYTES),
        gauge!("engram_memory_adjacency_allocated_bytes", "Bytes the adjacency tables have allocated, of which `engram_memory_adjacency_bytes` is what they hold, at the last statistics report.", crate::counters::MEMORY_LINE_ADJACENCY_ALLOCATED_BYTES),
        gauge!("engram_memory_membership_bytes", "Bytes the label memberships hold, at the last statistics report.", crate::counters::MEMORY_LINE_MEMBERSHIP_BYTES),
        gauge!("engram_memory_range_indexes", "Range indexes held, scoped, partition-wide and composite, at the last statistics report.", crate::counters::MEMORY_LINE_RANGE_INDEXES),
        gauge!("engram_memory_range_index_bytes", "Bytes the range indexes hold, with the change feed's index of the log, at the last statistics report.", crate::counters::MEMORY_LINE_RANGE_INDEX_BYTES),
        gauge!("engram_memory_property_columns", "Property columns cached, at the last statistics report.", crate::counters::MEMORY_LINE_PROPERTY_COLUMNS),
        gauge!("engram_memory_property_column_bytes", "Bytes the property columns are charged: their slots, their values' heap, the commits' notes not yet folded in and the aligned copies beside them, at the last statistics report.", crate::counters::MEMORY_LINE_PROPERTY_COLUMN_BYTES),
        gauge!("engram_memory_relationship_property_bytes", "Of the property columns' bytes, what the relationship property values kept between statements are charged, at the last statistics report. They are held to the columns' budget beside the columns, not within it, and any commit of their graph lets go of them.", crate::counters::MEMORY_LINE_RELATIONSHIP_PROPERTY_BYTES),
        gauge!("engram_memory_property_column_value_bytes", "Of the property columns' bytes, what their values hold on the heap past their slots: strings', lists' and maps' bytes, and the payloads of vectors and matrices, at the last statistics report.", crate::counters::MEMORY_LINE_PROPERTY_COLUMN_VALUE_BYTES),
        gauge!("engram_memory_property_column_aligned_bytes", "Of the property columns' bytes, what the copies aligned to a label's members kept beside them are charged, at the last statistics report.", crate::counters::MEMORY_LINE_PROPERTY_COLUMN_ALIGNED_BYTES),
        gauge!("engram_memory_property_columns_unserved", "Property columns no running statement has read within the last hour, counted in the memory reclaim's wakes of 100 ms, or ever, at the last statistics report. High in the first hour after a start: a column the warm built counts until a statement reads it.", crate::counters::MEMORY_LINE_PROPERTY_COLUMNS_UNSERVED),
        gauge!("engram_memory_property_column_unserved_bytes", "Bytes the property columns no running statement has read within the hour, or ever, are charged, at the last statistics report.", crate::counters::MEMORY_LINE_PROPERTY_COLUMN_UNSERVED_BYTES),
        gauge!("engram_memory_relationship_population_bytes", "Bytes the relationship populations hold, at the last statistics report.", crate::counters::MEMORY_LINE_RELATIONSHIP_POPULATION_BYTES),
        gauge!("engram_memory_vector_index_bytes", "Bytes the vector indexes hold, dense and sparse, at the last statistics report.", crate::counters::MEMORY_LINE_VECTOR_INDEX_BYTES),
        gauge!("engram_memory_text_index_bytes", "Bytes the text indexes hold, fulltext and trigram, at the last statistics report.", crate::counters::MEMORY_LINE_TEXT_INDEX_BYTES),
        gauge!("engram_memory_change_log_bytes", "Bytes the label, property and adjacency change logs hold, at the last statistics report.", crate::counters::MEMORY_LINE_CHANGE_LOG_BYTES),
        gauge!("engram_memory_unattributed_bytes", "The process's memory less everything the memory line attributes, its `unattributed` figure, in bytes, at the last statistics report.", crate::counters::MEMORY_LINE_UNATTRIBUTED_BYTES),
        gauge!("engram_memory_restore_reserve_mb", "What the block cache's restore keeps free past the reclaim's target: the largest rise of the memory besides the cache within ten seconds over the last ten minutes, less the band between the target and the reclaim line, MiB.", crate::counters::MEMORY_RESTORE_RESERVE_MB),
        gauge!("engram_memory_spill_pending_mb", "What a running spill and its storage pass's release will give back, counted as pending by the memory reclaim: the planned resident segments still sealed and the in-memory log the release will drop, MiB.", crate::counters::MEMORY_SPILL_PENDING_MB),
        counter!("engram_memory_spill_given_back_mb_total", "MiB spills and their storage passes gave back: the resident segments their installs let go of and the in-memory log their checkpoints and releases dropped.", crate::counters::MEMORY_SPILL_GIVEN_BACK_MB),
        counter!("engram_memory_spill_held_back_steps_total", "The memory reclaim's wakes at or past its line while a running spill's give-back was pending, each asking for that much less.", crate::counters::MEMORY_SPILL_HELD_BACK_STEPS),
        counter!("engram_memory_reclaim_line_borrowers_short_steps_total", "The memory reclaim's steps at its reclaim line at which the statements past their share of the statement pool held less than all that was past the reclaim's target together, never less what earlier steps had yet to show fall: none was refused before the block cache's room, the unread structures, the imported identities and the index copies no seek holds gave way, and they were refused only for what those left.", crate::counters::MEMORY_LINE_BORROWERS_SHORT_STEPS),
        counter!("engram_memory_reclaim_steps_total", "Memory reclaim steps taken while memory was at or past the ceiling's low-water mark.", crate::counters::MEMORY_RECLAIM_STEPS),
        counter!("engram_memory_reclaimed_cache_bytes_total", "Bytes the memory reclaim evicted from the block cache by lowering its target.", crate::counters::MEMORY_RECLAIMED_CACHE_BYTES),
        counter!("engram_memory_reclaimed_statement_cache_bytes_total", "Bytes of parsed statements, which the workers keep so that one sent again is not parsed again, the memory reclaim let go of.", crate::counters::MEMORY_RECLAIMED_STATEMENT_CACHE_BYTES),
        counter!("engram_memory_reclaimed_undeclared_index_bytes_total", "Bytes of undeclared indexes, of each graph's change-feed index of its log by key, and of index copies loaded from sidecars, every tenant's whether or not its graph is open, the memory reclaim let go of.", crate::counters::MEMORY_RECLAIMED_UNDECLARED_INDEX_BYTES),
        counter!("engram_memory_reclaimed_column_bytes_total", "Bytes of cached property columns the memory reclaim let go of.", crate::counters::MEMORY_RECLAIMED_COLUMN_BYTES),
        counter!("engram_memory_reclaimed_adjacency_bytes_total", "Bytes of adjacency tables, relationship populations and per-node adjacency snapshots the memory reclaim let go of.", crate::counters::MEMORY_RECLAIMED_ADJACENCY_BYTES),
        counter!("engram_memory_reclaimed_membership_bytes_total", "Bytes of label memberships the memory reclaim let go of.", crate::counters::MEMORY_RECLAIMED_MEMBERSHIP_BYTES),
        counter!("engram_memory_reclaimed_declared_index_bytes_total", "Bytes of declared indexes the memory reclaim let go of, its last rung.", crate::counters::MEMORY_RECLAIMED_DECLARED_INDEX_BYTES),
        counter!("engram_memory_cache_target_restores_total", "Times the memory reclaim raised the block cache's target again once the pressure had gone.", crate::counters::MEMORY_CACHE_TARGET_RESTORES),
        counter!("engram_memory_cache_target_restores_in_band_total", "Of the block cache's restores, the raises made with memory between the restore line and the reclaim's target, into the room under the target.", crate::counters::MEMORY_CACHE_TARGET_RESTORES_IN_BAND),
        counter!("engram_memory_reclaim_pauses_total", "Times the memory reclaim's descent paused: the median of its last three steps' falls was under half of what they let go of.", crate::counters::MEMORY_RECLAIM_PAUSES),
        counter!("engram_memory_reclaim_probes_total", "Probes a paused descent of the memory reclaim made of its next rung, past 85% of the ceiling.", crate::counters::MEMORY_RECLAIM_PROBES),
        counter!("engram_memory_reclaimed_hot_bytes_total", "Bytes of hot structures of 64 MiB or more the memory reclaim let go of, its last tier.", crate::counters::MEMORY_RECLAIMED_HOT_BYTES),
        counter!("engram_memory_reclaimed_cache_held_bytes_total", "Of the bytes the memory reclaim evicted from the block cache, those of blocks a reader held when they were evicted, which leave the process's memory when the reader lets go of them.", crate::counters::MEMORY_RECLAIMED_CACHE_HELD_BYTES),
        counter!("engram_memory_reclaimed_warm_bytes_total", "Bytes of warm structures the memory reclaim let go of: read on a period, idle past the hot window but under one and a half times their period, taken once the cold rungs had not covered the need.", crate::counters::MEMORY_RECLAIMED_WARM_BYTES),
        counter!("engram_memory_reclaimed_held_bytes_total", "Bytes of held adjacency tables the memory reclaim let go of: read on a period under five times their rebuild time, taken after the warm pass and before any statement was stopped.", crate::counters::MEMORY_RECLAIMED_HELD_BYTES),
        counter!("engram_memory_reclaimed_unread_bytes_total", "Bytes of adjacency tables and label memberships the memory reclaim let go of before it cut the block cache: built for no statement, sought by none since, and past their grace.", crate::counters::MEMORY_RECLAIMED_UNREAD_BYTES),
        counter!("engram_memory_let_go_unfiled_total", "Let-gos of a cache that a statement still held and the let-go list did not file, the list full of let-gos statements still held: their bytes stay unattributed on the memory line.", engram_graph::let_go_held::LET_GO_UNFILED),
        counter!("engram_memory_stopped_with_held_kept_total", "Statements the memory reclaim stopped while held adjacency tables were kept: its descent paused short of the adjacency rung, or its 97% and 98% stops.", crate::counters::MEMORY_STOPPED_WITH_HELD_KEPT),
        counter!("engram_memory_stopped_every_statement_total", "Times the memory reclaim stopped every statement running, past 98% of the ceiling with memory rising.", crate::counters::MEMORY_STOPPED_EVERY_STATEMENT),
        counter!("engram_memory_cache_restores_held_total", "Times the restore held the block cache's target where it was: soon after a reclaim step, while statements held a tenth of the ceiling, while the memory that forced its last cut was still held, or keeping room for the largest rise of memory besides the cache in the last ten minutes.", crate::counters::MEMORY_CACHE_RESTORES_HELD),
        counter!("engram_maintenance_passes_waited_for_memory_total", "Derived-refresh wakes that ran no pass because memory was past 95% of the ceiling and rising.", crate::counters::MAINTENANCE_PASSES_WAITED_FOR_MEMORY),
        counter!("engram_memory_press_entries_total", "Times memory went past 95% of the ceiling, rising: builds in flight stopped and background work that builds waited.", crate::counters::MEMORY_PRESS_ENTRIES),
        gauge!("engram_memory_statement_bytes", "Bytes the statements running hold by their meters, process-wide.", engram_graph::stmt_memory::STATEMENT_BYTES),
        gauge!("engram_memory_gathers_held_bytes", "Bytes the gathers of columns that statements run have read and not yet handed over. On their statements' meters too, so among engram_memory_statement_bytes.", engram_graph::stmt_memory::GATHERS_HELD_BYTES),
        gauge!("engram_memory_gathers_held_highest_bytes", "The most engram_memory_gathers_held_bytes has stood at since the server started.", engram_graph::stmt_memory::GATHERS_HELD_HIGHEST_BYTES),
        gauge!("engram_memory_result_bytes", "Bytes the results held for their clients hold, process-wide.", engram_graph::stmt_memory::RESULT_BYTES),
        gauge!("engram_memory_transaction_bytes", "Bytes the explicit transactions open hold between their statements, process-wide: their buffered writes and read sets.", engram_graph::stmt_memory::TRANSACTION_BYTES),
        gauge!("engram_memory_statement_pool_bytes", "Bytes the server allows statements, held results and open transactions together at its last sample; 0 bounds nothing.", engram_graph::stmt_memory::STATEMENT_POOL),
        gauge!("engram_memory_statement_pool_cache_room_bytes", "Of the statement pool, the bytes that are the block cache's room: 0, since the pool counts none of what the block caches hold above their floors and no sizing cuts the cache.", engram_graph::stmt_memory::STATEMENT_POOL_CACHE_ROOM),
        gauge!("engram_memory_statement_refusal_pool_bytes", "The statement pool a refusal is ranked by, from the process's memory as the governor last read it: a statement within its share of it is never refused, and a full pool's refusal is ranked by it; 0 until a sample.", engram_graph::stmt_memory::REFUSAL_POOL),
        gauge!("engram_memory_statement_cache_cut_step_bytes", "The step a sizing's cut of the block cache would take, in bytes: 64 MiB at most, a 64th of the ceiling below 4 GiB and 1 MiB at least. No sizing cuts the cache.", engram_graph::stmt_memory::CACHE_CUT_STEP),
        gauge!("engram_memory_statement_borrowed_from_cache_bytes", "Bytes statements hold of room the block cache gave back at their sizings: 0, since none is lent.", engram_graph::stmt_memory::BORROWED_FROM_CACHE),
        counter!("engram_memory_statement_cache_cuts_total", "Cuts of the block cache statements' sizings made: 0, since no sizing cuts the cache.", engram_graph::stmt_memory::CACHE_CUTS),
        counter!("engram_memory_statement_cache_cut_shortfall_bytes_total", "Of what statements' sizings' cuts of the block cache asked for, the bytes they did not free: 0, since no sizing cuts the cache.", engram_graph::stmt_memory::CACHE_CUT_SHORTFALL_BYTES),
        counter!("engram_memory_statement_cache_cut_evicted_bytes_total", "Bytes statements' sizings' cuts took from the block cache: 0, since no sizing cuts the cache.", engram_graph::stmt_memory::CACHE_CUT_EVICTED_BYTES),
        counter!("engram_memory_statement_cache_cut_lowerings_total", "Lowerings of the block cache's target statements' sizings made: 0, since no sizing cuts the cache.", engram_graph::stmt_memory::CACHE_CUT_LOWERINGS),
        counter!("engram_memory_statement_sizings_cut_more_than_once_total", "Sizings that cut the block cache more than once: 0, since no sizing cuts the cache.", engram_graph::stmt_memory::SIZINGS_CUT_MORE_THAN_ONCE),
        gauge!("engram_memory_statement_cache_unshown_bytes", "Bytes statements' sizings were given of the block cache's room that the process's memory had yet to show: 0, since none is lent.", crate::counters::MEMORY_STATEMENT_UNSHOWN_GRANTS),
        gauge!("engram_memory_statement_share_floor_bytes", "The least share of the statement pool one statement is given.", engram_graph::stmt_memory::STATEMENT_SHARE_FLOOR),
        counter!("engram_memory_statement_bound_refusals_total", "Statements refused past their share of the statement pool, for every reason, and statements refused for memory by no share: the sum of engram_memory_statement_bound_refusals_by_reason_total.", engram_graph::stmt_memory::STATEMENT_BOUND_REFUSALS),
        gauge!("engram_memory_statement_leaving_bytes", "Bytes the statements refused past their share of the statement pool hold until they unwind, which the pool is judged full without.", engram_graph::stmt_memory::LEAVING_BYTES),
        gauge!("engram_memory_statement_borrowed_bytes", "Bytes the statements in flight hold past their equal share of the statement pool, summed, at the governor's last sample: borrowed while the pool is not full.", engram_graph::stmt_memory::BORROWED_BYTES),
        counter!("engram_memory_reclaimed_bytes_total", "Bytes the memory reclaim let go of in all, every step's: the block cache's target cut, and every structure.", engram_graph::stmt_memory::RECLAIMED_BYTES),
        counter!("engram_memory_reclaim_line_refusals_total", "Of the statements refused past their share, those the memory reclaim refused at its reclaim line, past their share of the statement pool: for all that was past the reclaim's target before the block cache's room, the unread structures, the imported identities and the index copies no seek holds gave way, where the statements past their share held all of it together, or for what was left after them; before letting go of any structure statements read.", engram_graph::stmt_memory::RECLAIM_LINE_REFUSALS),
        counter!("engram_memory_statement_pool_full_refusals_at_the_line_total", "Of the statements refused as the pool's (pool_full), those the memory reclaim refused at its reclaim line, the pool full, before the block cache gave way, where the statements past their share held all that was past the reclaim's target together.", engram_graph::stmt_memory::LINE_POOL_FULL_REFUSALS),
        counter!("engram_memory_statement_pool_full_refusals_at_a_sizing_total", "Of the statements refused as the pool's (pool_full), those refused at a sizing that found the pool full: the sizing statement, or the largest excess refused from its thread. With those at the line they add up to the pool's refusals.", engram_graph::stmt_memory::SIZING_POOL_FULL_REFUSALS),
        gauge!("engram_memory_statement_cache_cut_latched", "1 while a sizing's cut of the block cache has found the cache could not give since the governor's last sample: 0, since no sizing cuts the cache.", engram_graph::stmt_memory::CACHE_CUT_LATCHED),
        counter!("engram_memory_statement_cache_cut_latches_total", "The times a sizing's cut of the block cache found the cache could not give: 0, since no sizing cuts the cache.", engram_graph::stmt_memory::CACHE_CUT_LATCHES),
        counter!("engram_memory_reads_given_up_total", "Column reads that went past their statement's share and gave up there for a cheaper road, the statement not refused: a seed's filter walk cut down to its narrow conjuncts, a top-k's walk handed to the general path, or a population's whole-label read narrowed to the population.", engram_graph::stmt_memory::READS_GIVEN_UP),
        counter!("engram_memory_aggregate_walks_batched_for_room_total", "Aggregate walks taken in batches their statement's room holds before they began, their columns estimated past that room: the walk's own road a batch at a time, keeping nothing. No statement was refused.", engram_graph::stmt_memory::AGGREGATE_WALKS_BATCHED_FOR_ROOM),
        counter!("engram_memory_column_gathers_refused_total", "Column gathers refused with their statement, past its share with the pool full, as a walk held its columns or a per-member read gathered them: a gathering no road gave up, a walk of relationships among them. Counted among the statement bound refusals too.", engram_graph::stmt_memory::COLUMN_GATHERS_REFUSED),
        counter!("engram_memory_seed_filters_cut_total", "Seed filters whose label's columns were too wide to read whole, cut down to their conjuncts over narrow columns, the others left to the WHERE.", engram_graph::stmt_memory::SEED_FILTERS_CUT),
        counter!("engram_memory_stops_total", "Statements stopped, results dropped and idle transactions rolled back to relieve the server's memory.", engram_graph::stmt_memory::MEMORY_STOPS),
        counter!("engram_memory_stop_bytes_total", "Bytes the holders stopped for memory held when they were stopped.", engram_graph::stmt_memory::MEMORY_STOP_BYTES),
        counter!("engram_memory_results_dropped_total", "Results held for their clients dropped to relieve the server's memory.", engram_graph::stmt_memory::RESULTS_DROPPED),
        counter!("engram_memory_txns_failed_total", "Explicit transactions idle between their statements rolled back to relieve the server's memory.", engram_graph::stmt_memory::TXNS_FAILED_FOR_MEMORY),
        counter!("engram_memory_storm_refusals_total", "Statements refused at their start, each told to wait ten seconds, because their kind was stopped for memory three times in a minute in their realm.", engram_graph::stmt_memory::STORM_REFUSALS),
        counter!("engram_memory_statement_advance_corrections_total", "Statements that ended with an advance one of their builders left told, taken off as they ended: what it was charged for before it was made and never said it had made. Every builder takes back what it told, so this reads 0; the image's smoke holds it to 0, and any other figure is a leak.", engram_graph::stmt_memory::ADVANCE_CORRECTIONS),
        counter!("engram_memory_statement_advance_corrected_bytes_total", "The bytes of the advances engram_memory_statement_advance_corrections_total counts: 0, as that is.", engram_graph::stmt_memory::ADVANCE_CORRECTED_BYTES),
        gauge!("engram_identity_cache_bytes", "Bytes the imported-identity resolver cache holds, process-wide: 64 an entry and its identity's length.", engram_graph::IDENTITY_CACHE_BYTES),
        gauge!("engram_identity_cache_entries", "Imported identities the resolver cache holds, process-wide.", engram_graph::IDENTITY_CACHE_ENTRIES),
        counter!("engram_identity_cache_served_total", "Reads of a node's imported identity the resolver cache served instead of the node's identity row.", engram_graph::IDENTITY_CACHE_SERVED),
        counter!("engram_identity_cache_let_go_total", "Imported identities the resolver cache let go of to stay in its bound or under memory pressure.", engram_graph::IDENTITY_CACHE_LET_GO),
        gauge!("engram_reclaim_small_floor_bytes", "Structures under this are never let go of under memory pressure.", engram_graph::RECLAIM_SMALL_FLOOR),
        gauge!("engram_reclaim_hot_tier_floor_bytes", "Hot structures of at least this form the memory reclaim's last tier.", engram_graph::RECLAIM_HOT_TIER_FLOOR),
        counter!("engram_reclaim_kept_hot_total", "Structures a reclaim step passed over as hot: sought by a statement in the last thirty seconds and under the hot tier's floor, or a membership.", g::RECLAIM_KEPT_HOT),
        counter!("engram_reclaim_kept_warm_total", "Structures a reclaim step's cold pass passed over as warm: read on a period, idle past the hot window but under one and a half times their period, left for the warm pass.", g::RECLAIM_KEPT_WARM),
        counter!("engram_reclaim_kept_held_total", "Adjacency tables a reclaim step's cold or warm pass passed over as held: read on a period under five times their rebuild time, left for the held rung.", g::RECLAIM_KEPT_HELD),
        counter!("engram_reclaim_held_let_go_total", "Held adjacency tables the memory reclaim let go of after its warm pass, before stopping any statement.", g::RECLAIM_HELD_LET_GO),
        counter!("engram_reclaim_unread_let_go_total", "Adjacency tables and label memberships the memory reclaim let go of before it cut the block cache: built for no statement, sought by none since, and past their grace.", g::RECLAIM_UNREAD_LET_GO),
        counter!("engram_reclaim_kept_small_total", "Structures a reclaim step passed over as under the small floor.", g::RECLAIM_KEPT_SMALL),
        gauge!("engram_small_build_bytes_reserved", "Bytes the small derived builds in flight reserved, held to 64 small builds' worth together.", engram_graph::build_budget::SMALL_BUILD_BYTES_RESERVED),
        counter!("engram_small_builds_past_low_water_total", "Small derived builds, of a 4,096th of the memory ceiling or less and never under 1 MiB, admitted that the low-water mark would have declined.", engram_graph::build_budget::SMALL_BUILDS_PAST_LOW_WATER),
        counter!("engram_builds_declined_while_reclaiming_total", "Undeclared derived builds, not small, declined while the memory reclaim was at work.", engram_graph::build_budget::BUILDS_DECLINED_WHILE_RECLAIMING),
        counter!("engram_builds_stopped_for_memory_total", "Derived builds stopped part way for memory, nothing of them published.", engram_graph::build_budget::BUILDS_STOPPED_FOR_MEMORY),
        gauge!("engram_undeclared_sought_let_go_bytes", "What the undeclared indexes the memory reclaim let go of held, of those a statement has sought since and nothing has built again: room the block cache's restore leaves out.", engram_graph::UNDECLARED_SOUGHT_LET_GO_BYTES),
        counter!("engram_builds_given_room_by_the_block_cache_total", "Rebuilds of an index the memory reclaim let go of that a statement sought again, declined for memory alone, made with room the block cache gave up toward its floor.", g::BUILDS_GIVEN_ROOM_BY_THE_BLOCK_CACHE),
        counter!("engram_bytes_taken_from_the_block_cache_for_builds_total", "Bytes those rebuilds took from the block cache's target: evicted, or no longer to be filled.", g::BYTES_TAKEN_FROM_THE_BLOCK_CACHE_FOR_BUILDS),
        counter!("engram_seeks_scanned_for_a_label_range_index_total", "A statement's seeks of a range index scoped to a label answered by a scan: the index's build was declined for memory or its graph's share, or it was let go of under memory pressure and its rebuild declined.", g::SEEKS_SCANNED_FOR_A_LABEL_RANGE_INDEX),
        counter!("engram_seeks_scanned_for_a_partition_range_index_total", "A statement's seeks of a partition-wide range index, an undeclared property's, answered by a scan: its build was declined, or it was let go of and its rebuild declined.", g::SEEKS_SCANNED_FOR_A_PARTITION_RANGE_INDEX),
        counter!("engram_seeks_scanned_for_a_composite_index_total", "A statement's seeks of a composite index answered by its per-key path: its derivation was declined, or it was let go of and its rebuild declined.", g::SEEKS_SCANNED_FOR_A_COMPOSITE_INDEX),
        counter!("engram_seeks_scanned_for_a_let_go_index_total", "Of the seeks answered by a scan for an index, those of one the memory reclaim let go of and nothing has built again.", g::SEEKS_SCANNED_FOR_A_LET_GO_INDEX),
        counter!("engram_seeks_served_by_a_narrower_composite_total", "Seeks a narrower declared composite index served, on a prefix of their keys, because the widest one their keys cover could not be served.", g::SEEKS_SERVED_BY_A_NARROWER_COMPOSITE),
        counter!("engram_constant_boolean_operands_folded_total", "WHERE conjuncts read as their other operand, a constant boolean one (x OR false, x AND true, and their mirrors) folded away before an index was chosen.", g::CONSTANT_BOOLEAN_OPERANDS_FOLDED),
        counter!("engram_lists_made_first_total", "Statements whose first clause collects a list the rest reads only by IN, answered by making the list first and running the rest in columns over it.", g::LISTS_MADE_FIRST),
        counter!("engram_lists_made_first_for_nothing_total", "Lists so made whose rest then declined the columnar road as it ran, so that the general plan made the list again.", g::LISTS_MADE_FIRST_FOR_NOTHING),
        counter!("engram_hops_from_a_sought_node_total", "Hops in a transaction that can write driven from the nodes a seek named, where the node bound at the hop's other end held more relationships of the hop's types than the seek named nodes: each named node's relationships to it were read, instead of every relationship it holds.", g::HOPS_FROM_A_SOUGHT_NODE),
        counter!("engram_hops_kept_to_the_bound_node_total", "Hops whose seek was asked and that walked the bound node's relationships: the seek named no fewer nodes than the bound node holds relationships on the hop's side, or named the bound node itself.", g::HOPS_KEPT_TO_THE_BOUND_NODE),
        counter!("engram_presence_stand_ins_met_total", "Presence stand-ins met in a statement's answer and taken out, or met by a write and refused: a node bound from its label's columns holds one for a property its stage only tests for presence. Must read 0; one counted is a place that let it out.", g::PRESENCE_STAND_INS_MET),
        counter!("engram_sought_node_pairs_probed_total", "The pairs of a named node and the bound node those hops probed for relationships between them.", g::SOUGHT_NODE_PAIRS_PROBED),
        counter!("engram_sought_rows_from_columns_total", "Seeks whose rows were read from their label's cached property columns, taken at one vintage, instead of a record for each sought id.", g::SOUGHT_ROWS_FROM_COLUMNS),
        counter!("engram_property_columns_served_total", "Walks over a label answered from the property-column cache, a column at a time, no record read for it.", g::PROP_COLUMNS_SERVED),
        gauge!("engram_property_column_gathers_hold_bytes", "Bytes the gathers of whole labels' columns in flight hold together by their estimates, made before each reads; 0 where no memory ceiling is governed. They are held to a sixteenth of the ceiling, but for one larger alone, small ones, and those past the waiters' bound. Always 0 without --gathers-in-turn, the default: gathers run then, as many at once as ask, and nothing counts or bounds them.", g::GATHERS_HOLD_BYTES),
        gauge!("engram_property_column_gathers_hold_bytes_max", "The highest engram_property_column_gathers_hold_bytes has been since the process began. Always 0 without --gathers-in-turn, the default, whatever the gathers held.", g::GATHERS_HOLD_BYTES_MAX),
        gauge!("engram_property_column_gathers_waiting", "Statements that wait for their turn to gather a whole label's columns now: for another's gather of one of them, or for room beside the gathers in flight. Always 0 without --gathers-in-turn, the default: none waits.", g::GATHERS_WAITING),
        counter!("engram_property_column_gathers_past_the_waiters_bound_total", "Gathers of a whole label's columns begun without waiting for another in flight, as half the engine workers waited already. Always 0 without --gathers-in-turn, the default: every gather begins without waiting then, and none is counted here.", g::GATHERS_PAST_THE_WAITERS_BOUND),
        counter!("engram_property_columns_kept_total", "Columns a walk assembled and the property-column cache kept for the next walk.", g::PROP_COLUMNS_KEPT),
        counter!("engram_property_column_bytes_kept_total", "The bytes of the property columns kept: what walks read again, whole, to assemble columns the cache let go of or retired.", g::PROP_COLUMN_BYTES_KEPT),
        counter!("engram_property_columns_retired_total", "Cached property columns retired by a commit of their graph: any commit, for a property with no change log; one that wrote their label's membership or their property, for one with a log.", g::PROP_COLUMNS_RETIRED),
        counter!("engram_property_columns_folded_total", "Cached property columns brought up to date past the commits that touched them, the nodes those commits changed read again into the column, instead of retired.", g::PROP_COLUMNS_FOLDED),
        counter!("engram_property_column_folds_copied_held_total", "Folds of a cached property column that copied the column whole because a statement held it, with the cache's lock let go; a fold of a column nothing else holds is written where it lies, or copied for another of the whys engram_property_column_folds_copied_total counts.", g::PROP_COLUMN_FOLDS_COPIED_A_HELD_COLUMN),
        counter!("engram_property_column_folds_copied_held_aligned_total", "Folds that copied a cached column's copy aligned to its label's members whole, before patching it, because a statement held the copy.", g::PROP_COLUMN_FOLDS_COPIED_A_HELD_ALIGNED_COPY),
        counter!("engram_property_column_folds_held_copy_dropped_total", "Of the folds that copied their column whole with the cache's lock let go, held or not, those whose copy was dropped at the lock it is swapped in under because the column changed while it was made: another fold landed on it, or it was retired or let go of.", g::PROP_COLUMN_FOLDS_HELD_COPY_DROPPED),
        counter!("engram_property_column_serves_walked_past_their_copies_total", "Serves of a cached property column that walked the label past their copies: two copies of the column made with the cache's lock let go each landed with a commit's notes still pending, and the fold after them needed a third.", g::PROP_COLUMN_SERVES_WALKED_PAST_THEIR_COPIES),
        counter!("engram_property_column_folds_in_place_total", "Folds written where their property column lies, under the cache's lock: up to 256 nodes, each one the column holds or one past its last, into a column no statement holds, in time that grows with the nodes and not with the column.", g::PROP_COLUMN_FOLDS_IN_PLACE),
        counter!("engram_property_column_values_replaced_in_place_total", "Values the folds written in place replaced where they lay.", g::PROP_COLUMN_VALUES_REPLACED_IN_PLACE),
        counter!("engram_property_column_values_appended_in_place_total", "Values the folds written in place appended past their column's last, into the room it is given past its length.", g::PROP_COLUMN_VALUES_APPENDED_IN_PLACE),
        counter!("engram_property_column_lock_found_taken_total", "Times the property-column cache's lock was found held by another thread and waited for. Every short read of a graph takes that lock to learn whether its columns are current, so this climbing with the slow reads says they waited on the cache.", g::PROP_COLUMN_LOCK_FOUND_TAKEN),
        counter!("engram_property_column_folds_abandoned_for_a_later_fold_total", "Folds of a cached property column dropped at the lock they merge under because another fold landed on the column since they took its notes; their notes stay for the next fold.", g::PROP_COLUMN_FOLDS_ABANDONED_FOR_A_LATER_FOLD),
        counter!("engram_commits_stepped_out_of_stamp_order_total", "Steps of a graph's commit sequence taken at a stamp below one that had stepped already, on any path a commit publishes by: a commit begun once another's rows were visible can step first. A diagnostic of steps, not an exact count of commits: two steps taken at once may be seen in either order.", g::COMMITS_STEPPED_OUT_OF_STAMP_ORDER),
        counter!("engram_commits_published_beside_another_total", "Times a graph's write began publishing while another of its writes was publishing: writes whose steps can come in either order. A diagnostic, not a count of commits: a transaction counts at its commit, a direct write at its outermost fence whether or not it then writes, and a direct write that publishes in parts once a part.", g::COMMITS_PUBLISHED_BESIDE_ANOTHER),
        counter!("engram_property_column_notes_older_than_the_held_note_total", "Notes a landed fold of a cached property column passed over because a note of the same node before them in the column's list carries a later commit's stamp: the earlier commit stepped last, and the column takes the later commit's value, as the node's record does.", g::PROP_COLUMN_NOTES_OLDER_THAN_THE_HELD_NOTE),
        counter!("engram_property_column_notes_read_again_past_the_folded_stamp_total", "Nodes a landed fold of a cached property column read again rather than take the value their note carried, because the note is stamped before a note the column had already folded. It moves where a column was gathered beside a commit still publishing, a few nodes a time; a steady rise says that commits step out of their order somewhere.", g::PROP_COLUMN_NOTES_READ_AGAIN_PAST_THE_FOLDED_STAMP),
        counter!("engram_property_column_reads_waited_for_a_commit_total", "Waits of reads of a cached property column that found one of their graph's commits publishing, each a bounded few microseconds, where they walked the label; a read waits once in each of its rounds.", g::PROP_COLUMN_READS_WAITED_FOR_A_COMMIT),
        counter!("engram_property_column_reads_held_for_a_commit_total", "Reads of a label's nodes whose columns the cache holds that waited for a commit of their graph to end before they read the nodes' records: up to a millisecond for every 250 nodes, and up to two seconds from 16,384 nodes on.", g::PROP_COLUMN_READS_HELD_FOR_A_COMMIT),
        counter!("engram_property_column_reads_held_in_vain_total", "Of the reads that waited for a commit to end beside columns the cache holds, those whose wait ran out with a commit still publishing, which then read the nodes' records.", g::PROP_COLUMN_READS_HELD_IN_VAIN),
        counter!("engram_property_column_reads_went_round_again_total", "Rounds a read of a held property column made again, a wait for a commit publishing and the folds after it, where it found a commit still publishing or a delta noted since its folds and walked the label.", g::PROP_COLUMN_READS_WENT_ROUND_AGAIN),
        counter!("engram_property_column_choices_walked_past_a_publishing_commit_total", "Aggregates' choices to read cached columns that found every column they asked held and a commit of their graph still publishing once their last round was over, so the aggregate walked its label whole; not counted among the reads that walked with a column held.", g::PROP_COLUMN_CHOICES_WALKED_PAST_A_PUBLISHING_COMMIT),
        counter!("engram_property_column_reads_walked_with_a_column_held_total", "Reads of a cached property column that found it held and not to be served, a commit's delta noted on it since its fold or a commit still publishing once the wait was over, and walked the label; the column is kept for the read after. Where it climbs beside engram_property_columns_kept_total, reads land between commits' steps often enough that serving a column behind its fold would pay.", g::PROP_COLUMN_READS_WALKED_WITH_A_COLUMN_HELD),
        counter!("engram_predicates_judged_one_at_a_time_total", "Nodes and relationships a statement's own conditions were asked of one at a time over a walk's columns, by a projection or a start's filter: every condition of each, where a batch is asked the later ones only of what the first left. Where it climbs by a label's size a statement, the statement is slow for it.", g::JUDGED_ONE_AT_A_TIME),
        counter!("engram_property_columns_retired_past_the_fold_bound_total", "Cached property columns retired because what the commits since their read changed passed what a column takes (half its label, an eighth of it to be read again), or a commit's changes were not carried to them; counted in engram_property_columns_retired_total too.", g::PROP_COLUMNS_RETIRED_PAST_THE_FOLD_BOUND),
        counter!("engram_property_columns_retired_past_the_fold_ids_total", "Of the columns retired past the fold bound, those a commit retired that changed more of their label or property than a commit's plan carries (65,536 nodes).", g::PROP_COLUMNS_RETIRED_PAST_THE_FOLD_IDS),
        counter!("engram_property_columns_retired_kept_after_the_plan_total", "Of the columns retired past the fold bound, those a commit retired that were kept after its plan was taken, so the plan carried no changes for them.", g::PROP_COLUMNS_RETIRED_KEPT_AFTER_THE_PLAN),
        counter!("engram_property_columns_retired_without_the_label_epoch_total", "Of the columns retired past the fold bound, those a commit retired whose label's epoch its plan did not read.", g::PROP_COLUMNS_RETIRED_WITHOUT_THE_LABEL_EPOCH),
        counter!("engram_property_columns_retired_past_the_pending_bound_total", "Of the columns retired past the fold bound, those whose pending notes, with a commit's, passed half of their label (at most 262,144, or an eighth of a label where that is more), or an eighth of it where the note does not carry the value written or the column cache's budget has no room for more.", g::PROP_COLUMNS_RETIRED_PAST_THE_PENDING_BOUND),
        counter!("engram_property_columns_let_go_for_room_total", "Cached property columns let go of to make room for another under the cache's byte budget, least recently used first; each is read again from its label by the next statement that wants it. Where it climbs beside engram_property_columns_kept_total, the columns the workload reads do not fit --prop-column-budget-mb.", g::PROP_COLUMNS_LET_GO_FOR_ROOM),
        counter!("engram_property_columns_kept_in_step_total", "Property columns a walk assembled while commits of their graph landed, kept in step with those commits, what each changed noted on the column for its next serve to read again, where the column was kept a step behind them and the next read walked the label again.", g::PROP_COLUMNS_KEPT_IN_STEP),
        counter!("engram_property_column_reads_walked_past_a_publishing_commit_total", "Of the reads that walked with a column held, those that found a commit of their graph still publishing once their last round's wait and folds were over.", g::PROP_COLUMN_READS_WALKED_PAST_A_PUBLISHING_COMMIT),
        counter!("engram_property_column_reads_walked_with_a_delta_pending_total", "Of the reads that walked with a column held, those whose column held nodes a commit noted after its last fold, once the serve had folded as often as it may.", g::PROP_COLUMN_READS_WALKED_WITH_A_DELTA_PENDING),
        counter!("engram_property_column_bytes_gathered_unnoted_total", "The bytes of the columns whole-label gathers begun without a gather note offered to keep, kept or not.", g::PROP_COLUMN_BYTES_GATHERED_UNNOTED),
        counter!("engram_property_columns_retired_unserved_total", "Of the columns retired, those a read retired before any read served them: built, kept and dropped unread.", g::PROP_COLUMNS_RETIRED_UNSERVED),
        counter!("engram_property_column_bytes_retired_unserved_total", "The bytes of engram_property_columns_retired_unserved_total.", g::PROP_COLUMN_BYTES_RETIRED_UNSERVED),
        counter!("engram_property_columns_retired_out_of_step_total", "Of the columns retired, those a read retired because a commit of their graph stepped past them without noting what it changed on them.", g::PROP_COLUMNS_RETIRED_OUT_OF_STEP),
        counter!("engram_graph_writes_published_without_a_transaction_total", "Graph writes published with no transaction around them (a direct write, a schema statement's own writes, a write under --bulk-ingest): each steps past every cached column without noting what it changed.", g::GRAPH_WRITES_PUBLISHED_WITHOUT_A_TRANSACTION),
        counter!("engram_transactions_published_without_a_restamp_plan_total", "Transactions that wrote and published with no re-stamp plan (the re-stamp off, or nothing written that it follows): each steps past every cached column without noting anything on it.", g::TRANSACTIONS_PUBLISHED_WITHOUT_A_RESTAMP_PLAN),
        counter!("engram_transactions_carried_without_a_node_write_total", "Transactions that wrote only rows no cached property column is read from (the catalogue, adjacency, the guard, unique markers, imported identity) and carried every cached column past them, where they retired the columns that live by their stamp.", g::TRANSACTIONS_CARRIED_WITHOUT_A_NODE_WRITE),
        counter!("engram_property_column_gathers_passed_by_a_step_total", "Columns being gathered that a commit found already passed by an earlier step that did not note on them; each is kept a step behind and its next read walks again.", g::PROP_COLUMN_GATHERS_PASSED_BY_A_STEP),
        counter!("engram_property_column_gathers_not_carried_total", "Columns being gathered that a commit touching them could not note on, its changes not carried or past what a fold is worth; each is kept a step behind and its next read walks again.", g::PROP_COLUMN_GATHERS_NOT_CARRIED),
        counter!("engram_property_columns_kept_a_step_behind_total", "Columns a walk assembled and kept behind their graph's commits with no epoch pair to be judged by: the next read retires the column and walks the label again.", g::PROP_COLUMNS_KEPT_A_STEP_BEHIND),
        counter!("engram_declared_indexes_let_go_under_pressure_total", "Declared indexes the memory reclaim let go of; their seeks scanned until they were built again.", g::DECLARED_INDEXES_LET_GO_UNDER_PRESSURE),
        counter!("engram_declared_indexes_restored_total", "Declared indexes let go of under memory pressure and built again once there was room.", g::DECLARED_INDEXES_RESTORED),
        gauge!("engram_adjacency_sought_let_go_bytes", "What the adjacency tables the reclaim let go of that statements sought since, and nothing has built again, held when they went: room the block cache's restore leaves out.", engram_graph::ADJACENCY_SOUGHT_LET_GO_BYTES),
        gauge!("engram_declared_indexes_sought_let_go_bytes", "What the declared indexes let go of under memory pressure that statements sought since, and nothing has built again, held when they went: room the block cache's restore leaves out.", engram_graph::DECLARED_SOUGHT_LET_GO_BYTES),
        gauge!("engram_declared_indexes_pending_let_go_bytes", "What the declared indexes let go of under memory pressure that nothing has built again held when they went, sought or not: room a raise of the block cache's target leaves out between the restore line and the reclaim's target.", engram_graph::DECLARED_PENDING_LET_GO_BYTES),
        counter!("engram_structures_reclaimed_total", "Derived structures the memory reclaim let go of, every rung together.", g::STRUCTURES_RECLAIMED),
        counter!("engram_adj_tables_declined_under_pressure_total", "Adjacency tables not built because memory was at or past the ceiling's low-water mark; their readers walked.", g::ADJ_TABLES_DECLINED_UNDER_PRESSURE),
        // ── derived structures ──────────────────────────────────────────────
        counter!("engram_adj_served_by_table_total", "Adjacency reads served by a table.", engram_graph::ADJ_SERVED_BY_TABLE),
        counter!("engram_adj_fell_to_walk_total", "Adjacency reads that fell to a walk.", engram_graph::ADJ_FELL_TO_WALK),
        counter!("engram_adj_walk_overlaid_total", "Adjacency walks over an overlay.", engram_graph::ADJ_WALK_OVERLAID),
        counter!("engram_adj_walk_no_current_table_total", "Adjacency walks with no current table.", engram_graph::ADJ_WALK_NO_CURRENT_TABLE),
        counter!("engram_adj_walk_id_ceiling_total", "Adjacency walks past the table id ceiling.", engram_graph::ADJ_WALK_ID_CEILING),
        counter!("engram_adj_overlay_rows_cloned_total", "Adjacency overlay rows cloned.", g::ADJ_OVERLAY_ROWS_CLONED),
        counter!("engram_adj_repair_beat_the_walk_total", "Adjacency repairs cheaper than a walk.", g::ADJ_REPAIR_BEAT_THE_WALK),
        counter!("engram_adj_repair_publish_lost_total", "Adjacency repairs whose publish lost a race.", g::ADJ_REPAIR_PUBLISH_LOST),
        counter!("engram_adj_stale_declined_to_walk_total", "Stale adjacency tables declined for a walk.", g::ADJ_STALE_DECLINED_TO_WALK),
        counter!("engram_adj_stale_served_unmoved_total", "Stale adjacency tables served for an unmoved node.", g::ADJ_STALE_SERVED_UNMOVED),
        counter!("engram_adj_filter_late_filing_probes_total", "Single-node reads of a stale adjacency table the change filter sent to the change log because the node's newest change was filed late, behind a later-stamped one.", g::ADJ_FILTER_LATE_FILING_PROBES),
        counter!("engram_adj_tables_built_total", "Adjacency tables built, a start's warm's apart.", g::ADJ_TABLES_BUILT),
        counter!("engram_adj_tables_repaired_total", "Adjacency tables repaired.", g::ADJ_TABLES_REPAIRED),
        counter!("engram_rel_populations_not_kept_below_their_epoch_total", "Relationship populations read from their types' adjacency table and served to their statement but not kept, the table standing below the types' epoch; the next reader builds one again.", g::REL_POPULATIONS_NOT_KEPT_BELOW_THEIR_EPOCH),
        counter!(
            "engram_derived_sidecar_writes_started_total",
            "Re-stamps of the derived sidecar that began writing.",
            g::DERIVED_SIDECAR_WRITES_STARTED
        ),
        counter!(
            "engram_derived_sidecar_writes_abandoned_total",
            "Re-stamps of the derived sidecar abandoned after they began writing.",
            g::DERIVED_SIDECAR_WRITES_ABANDONED
        ),
        counter!(
            "engram_derived_sidecar_writes_paused_total",
            "Running writes of a graph's derived sidecar not begun because the graph's pause after one given up stood.",
            g::DERIVED_SIDECAR_WRITES_PAUSED
        ),
        gauge!(
            "engram_derived_sidecar_write_pause_seconds",
            "The longest pause of the graphs whose running derived-sidecar write waits after one given up, in seconds, as the last maintenance tick found it.",
            g::DERIVED_SIDECAR_WRITE_PAUSE_SECONDS
        ),
        counter!("engram_adj_tables_retired_over_budget_total", "Adjacency tables retired because a lowered entry budget no longer held them.", g::ADJ_TABLES_RETIRED_OVER_BUDGET),
        counter!("engram_adj_tables_not_adopted_over_budget_total", "Adjacency tables from a merge or the derived sidecar not adopted for being over the entry budget.", g::ADJ_TABLES_NOT_ADOPTED_OVER_BUDGET),
        gauge!("engram_derived_builds_in_flight", "Range and composite index builds holding a reservation against the memory ceiling now.", engram_graph::build_budget::DERIVED_BUILDS_IN_FLIGHT),
        gauge!("engram_derived_build_bytes_reserved", "Bytes the builds in flight reserved against the memory ceiling: each build's estimated peak, bytes.", engram_graph::build_budget::DERIVED_BUILD_BYTES_RESERVED),
        gauge!("engram_derived_build_bytes_measured", "Bytes the derived-structure builds in flight measured they hold, as each last said it.", engram_graph::build_budget::DERIVED_BUILD_BYTES_MEASURED),
        counter!("engram_derived_builds_declined_total", "Range and composite index builds not started because they did not fit under the memory ceiling's low-water mark, or within their graph's share of the derived-index memory; each statement that asked answered from a scan.", engram_graph::build_budget::DERIVED_BUILDS_DECLINED),
        counter!("engram_derived_slots_let_go_total", "Undeclared range and composite indexes a cache let go of: past its bound, for a build's room under the memory ceiling or within its graph's share, or past a share lowered.", g::DERIVED_SLOTS_LET_GO),
        counter!("engram_derived_slots_let_go_under_pressure_total", "Undeclared range and composite indexes the memory reclaim let go of under memory pressure.", g::DERIVED_SLOTS_LET_GO_UNDER_PRESSURE),
        counter!("engram_store_handles_cloned_through_the_graph_total", "Clones of the store's handle taken through a graph; a statement takes none.", g::STORE_HANDLES_CLONED_THROUGH_THE_GRAPH),
        counter!("engram_derived_log_poisoned_total", "Derived-structure change logs poisoned.", g::DERIVED_LOG_POISONED),
        counter!("engram_derived_refreshed_by_maintenance_total", "Derived structures refreshed by the maintenance pass.", g::DERIVED_REFRESHED_BY_MAINTENANCE),
        counter!("engram_members_bitmaps_total", "Membership views held as bitmaps.", g::MEMBERS_BITMAPS),
        counter!("engram_members_built_total", "Membership snapshots built.", g::MEMBERS_BUILT),
        counter!("engram_view_structures_seeded_total", "Memberships, range, trigram and fulltext indexes and adjacency tables a transaction's view of its snapshot took from its graph and carried to the snapshot.", g::VIEW_STRUCTURES_SEEDED),
        counter!("engram_view_structures_built_total", "Structures a transaction's view of its snapshot built from the stored versions instead.", g::VIEW_STRUCTURES_BUILT),
        counter!("engram_members_caught_up_total", "Membership snapshots caught up.", g::MEMBERS_CAUGHT_UP),
        counter!("engram_members_flat_rows_total", "Membership rows held flat.", g::MEMBERS_FLAT_ROWS),
        counter!("engram_members_folds_total", "Membership overlay folds.", g::MEMBERS_FOLDS),
        counter!("engram_members_folds_by_reader_total", "Membership folds a reader made past the backpressure cap.", g::MEMBERS_FOLDS_BY_READER),
        counter!("engram_members_folds_by_maintenance_total", "Membership folds the maintenance pass published in place.", g::MEMBERS_FOLDS_BY_MAINTENANCE),
        counter!("engram_members_folds_abandoned_total", "Maintenance membership folds not published.", g::MEMBERS_FOLDS_ABANDONED),
        counter!("engram_members_materialised_total", "Membership views materialised.", g::MEMBERS_MATERIALISED),
        counter!("engram_members_probes_total", "Membership probes.", g::MEMBERS_PROBES),
        counter!("engram_scoped_index_foreign_row_rejected_total", "Rows of another label rejected by a scoped index.", g::SCOPED_INDEX_FOREIGN_ROW_REJECTED),
        counter!("engram_range_folds_by_maintenance_total", "Range indexes folded off the readers' threads, by the range-fold thread or, without one, the maintenance pass.", g::RANGE_FOLDS_BY_MAINTENANCE),
        counter!("engram_range_folds_by_reader_total", "Range indexes a reader folded because the overlay passed the backpressure cap.", g::RANGE_FOLDS_BY_READER),
        counter!("engram_range_folds_abandoned_total", "Maintenance range-index folds finished and not published.", g::RANGE_FOLDS_ABANDONED),
        counter!("engram_range_fold_steps_total", "Bounded steps of the range-index folds made off the readers' threads.", g::RANGE_FOLD_STEPS),
        counter!("engram_range_fold_thread_steps_total", "Of those steps, the ones the range-fold thread took, back to back.", g::RANGE_FOLD_THREAD_STEPS),
        counter!("engram_range_folds_urgent_total", "Range-index folds the range-fold thread took out of turn, an overlay being past half the readers' cap.", g::RANGE_FOLDS_URGENT),
        counter!("engram_range_nodes_carried_by_key_total", "Nodes a range-index catch-up carried by key: the pair the index held withdrawn, the new one added.", g::RANGE_NODES_CARRIED_BY_KEY),
        counter!("engram_range_nodes_carried_by_body_total", "Nodes a range-index catch-up carried by body, the key the index held not being provable from the log.", g::RANGE_NODES_CARRIED_BY_BODY),
        counter!("engram_range_keyed_catch_ups_redone_total", "Keyed range-index catch-ups the index declined and the catch-up redid by body.", g::RANGE_KEYED_CATCH_UPS_REDONE),
        counter!("engram_range_catch_up_log_entries_total", "Property-log entries range-index catch-ups read, after taking them under the log's lock.", g::RANGE_CATCH_UP_LOG_ENTRIES),
        gauge!("engram_range_catch_up_log_entries_max", "The most property-log entries one range-index catch-up read.", g::RANGE_CATCH_UP_LOG_ENTRIES_MAX),
        gauge!("engram_range_catch_up_log_entries_copied_max", "The most property-log entries one range-index catch-up copied under the log's lock, which every writer records under: those not sealed into a shared chunk yet.", g::RANGE_CATCH_UP_LOG_ENTRIES_COPIED_MAX),
        counter!("engram_adj_tables_asked_of_the_thread_total", "Adjacency tables a reader asked the build thread to bring current instead of building one, waiting on one, or paying a repair past its ceiling.", g::ADJ_TABLES_ASKED_OF_THE_THREAD),
        counter!("engram_adj_tables_repaired_on_thread_total", "Of those, the tables the build thread repaired from their change log.", g::ADJ_TABLES_REPAIRED_ON_THREAD),
        counter!("engram_adj_tables_built_on_thread_total", "Of those, the tables the build thread built from the store.", g::ADJ_TABLES_BUILT_ON_THREAD),
        counter!("engram_seed_scan_rows_total", "Rows read by seed scans.", g::SEED_SCAN_ROWS),
        counter!("engram_every_node_listed_from_membership_total", "Statements' listings of the nodes of no label served by the kept membership of every node.", g::EVERY_NODE_LISTED_FROM_MEMBERSHIP),
        counter!("engram_every_node_listed_by_walk_total", "Statements' listings of the nodes of no label answered by a walk of every node's key.", g::EVERY_NODE_LISTED_BY_WALK),
        counter!("engram_every_node_walked_rows_total", "Node keys those walks read.", g::EVERY_NODE_WALKED_ROWS),
        counter!("engram_anchored_seed_fell_back_to_scan_total", "Anchored seeds that fell back to a scan.", engram_graph::pipeline::ANCHORED_SEED_FELL_BACK_TO_SCAN),
        // ── the startup warm ────────────────────────────────────────────────
        counter!("engram_warm_adopted_directions_total", "Adjacency directions a warm kept with no walk of their side.", g::WARM_ADOPTED_DIRECTIONS),
        counter!("engram_warm_bucket_over_budget_total", "Warm buckets over their budget.", g::WARM_BUCKET_OVER_BUDGET),
        counter!("engram_warm_composite_indexes_total", "Composite indexes built by the warm.", g::WARM_COMPOSITE_INDEXES),
        counter!("engram_warm_indexes_built_total", "Range indexes built by the warm.", g::WARM_INDEXES_BUILT),
        counter!("engram_warm_label_memberships_total", "Label memberships built by the warm.", g::WARM_LABEL_MEMBERSHIPS),
        counter!("engram_warm_left_to_readers_total", "Memberships and trigram, fulltext, vector and sparse indexes a warm left to their first readers, the process past its build line.", g::WARM_LEFT_TO_READERS),
        counter!("engram_undeclared_index_builds_begun_total", "Builds of undeclared range indexes begun, their room reserved.", g::UNDECLARED_INDEX_BUILDS_BEGUN),
        counter!("engram_undeclared_index_builds_finished_total", "Of the builds of undeclared range indexes begun, those that read all they had to.", g::UNDECLARED_INDEX_BUILDS_FINISHED),
        counter!("engram_undeclared_index_builds_thrown_away_total", "Of the builds of undeclared range indexes begun, those ended part way, all they had read given up: with the statement that ran them, by the server's stop, or for memory.", g::UNDECLARED_INDEX_BUILDS_THROWN_AWAY),
        counter!("engram_undeclared_index_builds_handed_over_total", "Of the builds of undeclared range indexes begun, the small ones a statement ran itself and was stopped in, asked of the build thread then. Always 0 without --index-build-thread, the default: a build stopped with its statement is thrown away then.", g::UNDECLARED_INDEX_BUILDS_HANDED_OVER),
        counter!("engram_undeclared_indexes_not_waited_for_total", "Statements that read their label rather than wait for an undeclared index asked of the build thread, as half the engine workers waited already. Always 0 without --index-build-thread, the default: a statement builds the index itself then.", g::UNDECLARED_INDEXES_NOT_WAITED_FOR),
        gauge!("engram_statements_waiting", "Statements that wait on another's work now, each asleep on its engine worker: for a gather of a column, for an undeclared index, at the guard of another's build of a structure, for a commit's turn to read the store, or for a batch of a CALL ON ERROR RETRY to be tried again. The first two only with --gathers-in-turn and --index-build-thread.", g::STATEMENTS_WAITING),
        gauge!("engram_statements_waiting_max", "The highest engram_statements_waiting has been since the process began.", g::STATEMENTS_WAITING_MAX),
        gauge!("engram_statements_may_wait", "The most statements that may wait at once, half of the engine workers and the standby workers together; while memory is short, half of the engine workers alone, which this does not show. Those at a build's guard are counted and never refused, so the highest can pass it. 0 on a server with one worker, where none may.", g::STATEMENTS_MAY_WAIT),
        counter!("engram_warm_prop_columns_total", "Property columns built by the warm.", g::WARM_PROP_COLUMNS),
        counter!("engram_warm_label_reads_total", "Readings of a label's records the property working set's rebuild made once the server listened, each for all the columns of the label that fit together.", g::WARM_LABEL_READS),
        counter!("engram_warm_stats_total", "Count stores built by the warm.", g::WARM_STATS),
        counter!("engram_warm_term_indexes_total", "Fulltext indexes built by the warm.", g::WARM_TERM_INDEXES),
        counter!("engram_term_index_builds_by_readers_total", "Fulltext indexes a statement built, asking for one not held: its first query, or its next after the term cache let it go. Climbing past the declared indexes, the cache's bound is below what the statements ask for.", g::TERM_INDEX_BUILDS_BY_READERS),
        counter!("engram_warm_trigram_indexes_total", "Trigram indexes built by the warm.", g::WARM_TRIGRAM_INDEXES),
        counter!("engram_warm_vector_indexes_total", "Vector indexes built by the warm.", g::WARM_VECTOR_INDEXES),
        counter!("engram_warm_sparse_indexes_total", "Sparse indexes built by the warm.", g::WARM_SPARSE_INDEXES),
        counter!("engram_bolt_statement_cache_hits_total", "RUN statements parsed from the shared statement cache.", engram_bolt::counters::STATEMENT_CACHE_HITS),
        counter!("engram_bolt_statement_cache_misses_total", "RUN statements parsed afresh with the statement cache on.", engram_bolt::counters::STATEMENT_CACHE_MISSES),
        counter!("engram_bolt_statements_begun_as_a_principal_total", "Statements begun under an authenticated principal.", engram_bolt::counters::STATEMENTS_BEGUN_AS_A_PRINCIPAL),
        counter!("engram_bolt_unauthenticated_blocks_reserved_total", "Blocks of the unauthenticated sessions' allowance reserved from their shared count.", engram_bolt::counters::UNAUTHENTICATED_BLOCKS_RESERVED),
        counter!("engram_bolt_type_check_would_refuse_total", "Statements run that the statement-wide type check, in report mode, finds Neo4j's compiler would refuse before they run (ledger L-2366).", engram_bolt::type_check::WOULD_REFUSE),
        counter!("engram_bolt_type_check_verdicts_checked_total", "Verdicts the statement-wide type check worked out afresh: a statement text and its parameters' types its connection had not seen.", engram_bolt::type_check::VERDICTS_CHECKED),
        counter!("engram_bolt_type_check_failed_total", "Type checks that panicked, caught: each statement passed, and ran as it would without the check.", engram_bolt::type_check::FAILED),
        counter!("engram_server_statements_forgotten_total", "Parsed statements a shred or a DROP NAMESPACE let go of from the workers' statement caches.", crate::counters::STATEMENTS_FORGOTTEN),
        counter!("engram_composites_caught_up_over_other_labels_total", "Composite indexes a write of one of their properties left stale whose change logs named no node of their label since: stamped current again with no derivation.", g::COMPOSITES_CAUGHT_UP_OVER_OTHER_LABELS),
        counter!("engram_composites_derived_first_total", "Composite indexes derived where their slot held none.", g::COMPOSITES_DERIVED_FIRST),
        counter!("engram_composites_derived_their_label_written_total", "Composite indexes derived again because a write since their stamp touched a node of their label, and the nodes written were more than a carry reads or could not be carried.", g::COMPOSITES_DERIVED_THEIR_LABEL_WRITTEN),
        counter!("engram_composites_served_from_a_statements_hold_total", "Probes of a declared composite a statement that writes nothing answered from the composite it held, as its first probe brought it current, with no look at the newest commit (ledger L-2679).", g::COMPOSITES_SERVED_FROM_A_STATEMENTS_HOLD),
        gauge!("engram_composite_bytes_held_by_statements", "The bytes of the declared composites statements hold now, until each ends, whether or not their slots still hold them (ledger L-2679).", g::COMPOSITE_BYTES_HELD_BY_STATEMENTS),
        counter!("engram_composites_carried_their_label_written_total", "Composite indexes a write of their own label left stale, brought current by carrying the nodes written, each read once, with no derivation.", g::COMPOSITES_CARRIED_THEIR_LABEL_WRITTEN),
        counter!("engram_composite_nodes_carried_total", "Nodes of their own label read and carried into composite indexes by their catch-ups.", g::COMPOSITE_NODES_CARRIED),
        counter!("engram_composite_carries_held_below_their_logs_total", "Composite carries whose stamp a writer in flight held below their logs' own: each read its nodes at the store's present, above that stamp, and published at it.", g::COMPOSITE_CARRIES_HELD_BELOW_THEIR_LOGS),
        counter!("engram_composites_derived_their_log_gone_total", "Composite indexes derived again because a component's change log no longer reached their stamp.", g::COMPOSITES_DERIVED_THEIR_LOG_GONE),
        counter!("engram_composites_derived_past_their_logs_bound_total", "Composite indexes derived again because their components' change logs held more entries since their stamp than a derivation reads.", g::COMPOSITES_DERIVED_PAST_THEIR_LOGS_BOUND),
        counter!("engram_composites_derived_without_a_catch_up_total", "Composite indexes derived again where no change log is read for them: on a point-in-time view, or a graph that keeps no incremental caches.", g::COMPOSITES_DERIVED_WITHOUT_A_CATCH_UP),
        counter!("engram_composite_derivations_declined_total", "Composite derivations declined for room under the memory ceiling or within their graph's share: the seek took its per-key path.", g::COMPOSITE_DERIVATIONS_DECLINED),
        counter!("engram_seeks_served_by_a_constraints_markers_total", "Seeks of a full-key equality on a node uniqueness or key constraint's properties answered from the constraint's markers: one point read, no index.", g::SEEKS_SERVED_BY_A_CONSTRAINTS_MARKERS),
        counter!("engram_exists_semi_seek_rows_total", "Outer rows a correlated EXISTS or NOT EXISTS on a clause WHERE's AND spine was answered for by its planned semi-seek: the start sought by its key, its candidates read up to the first that passes.", g::EXISTS_SEMI_SEEK_ROWS),
        counter!("engram_exists_semi_seek_rows_handed_back_total", "Outer rows a planned semi-seek handed to the general matcher: a key that raised, a value no equality seek serves, a start the row binds, or a seek that did not answer.", g::EXISTS_SEMI_SEEK_ROWS_HANDED_BACK),
        counter!("engram_exists_semi_seek_plans_declined_total", "EXISTS bodies on a clause WHERE's AND spine no semi-seek was planned for, the lever off included.", g::EXISTS_SEMI_SEEK_PLANS_DECLINED),
        counter!("engram_exists_semi_seek_off_spine_total", "Evaluations of an EXISTS of the semi-seek's shape that no clause's plan held: under OR, in a CASE, a projection or another clause's expression. What a planned semi-seek there would serve.", g::EXISTS_SEMI_SEEK_OFF_SPINE),
        gauge!("engram_store_volume_free_bytes", "Bytes free to the server on the paged store's volume, read by the maintenance tick and not given until it has been: a full compaction writes the whole store again before it unlinks its inputs, so alert when this falls under twice engram_store_bytes.", crate::counters::STORE_VOLUME_FREE_BYTES),
        gauge!("engram_store_volume_total_bytes", "The paged store's volume's size in bytes, read by the maintenance tick.", crate::counters::STORE_VOLUME_TOTAL_BYTES),
        gauge!("engram_store_bytes", "What the paged store's files hold on disk, in bytes: its segments, its derived and index sidecars, and the rest of its directory but a write-ahead log kept beside it. Summed by the maintenance tick.", crate::counters::STORE_BYTES_ON_DISK),
        gauge!("engram_wal_volume_free_bytes", "Bytes free on the write-ahead log's volume where the log has a directory of its own (--wal-dir), read by the maintenance tick; not given with the log beside the data.", crate::counters::WAL_VOLUME_FREE_BYTES),
        gauge!("engram_wal_volume_total_bytes", "The write-ahead log's volume's size in bytes where the log has a directory of its own (--wal-dir), read by the maintenance tick; not given with the log beside the data.", crate::counters::WAL_VOLUME_TOTAL_BYTES),
    ];
    all.extend(adoption_metrics());
    all
}

/// The persisted range-index sidecars a start adopts and refuses, by
/// reason, and the boot's commits before its warm (ledger L-2154): what a
/// start's reading of its adoptions is read from, on a build that serves.
fn adoption_metrics() -> Vec<Metric> {
    use engram_graph::counters as g;
    vec![
        counter!("engram_range_sidecars_adopted_total", "Persisted range-index sidecars a graph adopted, whole or caught up over its writes since the file.", g::RANGE_SIDECARS_ADOPTED),
        counter!("engram_range_sidecars_caught_up_total", "Of the persisted range-index sidecars adopted, those caught up over the graph's node records written since the file.", g::RANGE_SIDECARS_CAUGHT_UP),
        counter!("engram_range_sidecars_refused_vintage_total", "Persisted range-index sidecars refused because their graph committed since its store's open.", g::RANGE_SIDECARS_REFUSED_VINTAGE),
        counter!("engram_range_sidecars_refused_tail_total", "Persisted range-index sidecars refused because rows of their graph were in the store's write tail.", g::RANGE_SIDECARS_REFUSED_TAIL),
        counter!("engram_range_sidecars_refused_set_moved_total", "Persisted range-index sidecars refused because their graph's sealed set had moved from the one the file names, or moved while it was caught up.", g::RANGE_SIDECARS_REFUSED_SET_MOVED),
        counter!("engram_range_sidecars_refused_compacted_total", "Persisted range-index sidecars refused because a compaction merged the files they name since the store's open.", g::RANGE_SIDECARS_REFUSED_COMPACTED),
        counter!("engram_change_feed_values_unreadable_total", "Values of a property the change feed met and could not read, a newer version's or damaged: the change is given with the property's name among its unreadable.", g::CHANGE_FEED_VALUES_UNREADABLE),
        counter!("engram_range_sidecars_refused_unorderable_total", "Persisted range-index sidecars refused because they declined to be caught up. A value the index cannot order, in it or written since, is no reason for it: this stays 0.", g::RANGE_SIDECARS_REFUSED_UNORDERABLE),
        counter!("engram_range_sidecars_refused_view_point_total", "Persisted range-index sidecars a point-in-time view refused, its point before theirs.", g::RANGE_SIDECARS_REFUSED_VIEW_POINT),
        counter!("engram_range_sidecars_no_room_total", "Persisted range-index sidecars not adopted because their catch-up had no room: the slot went on to its build.", g::RANGE_SIDECARS_NO_ROOM),
        counter!("engram_range_sidecars_adopted_older_total", "Of the persisted range-index sidecars adopted, those adopted over a sealed set their graph had left, whose segments stood, caught up over what followed them.", g::RANGE_SIDECARS_ADOPTED_OLDER),
        counter!("engram_range_sidecars_caught_up_ids_total", "Node ids the adoptions of an older set's range-index sidecars read again at their point: of the nodes with a version above the file's stamp outside the segments it names, those the index or its label holds.", g::RANGE_SIDECARS_CAUGHT_UP_IDS),
        counter!("engram_range_sidecars_written_beside_writes_total", "Range-index sidecars written while their graph was being written to.", g::RANGE_SIDECARS_WRITTEN_BESIDE_WRITES),
        counter!("engram_range_sidecars_refused_older_set_gone_total", "Persisted range-index sidecars of a sealed set their graph had left refused because a segment of that set no longer stood.", g::RANGE_SIDECARS_REFUSED_OLDER_SET_GONE),
        counter!("engram_range_sidecars_refused_store_behind_stamp_total", "Persisted range-index sidecars of a sealed set their graph had left refused because the store's clock at its open was below their stamp.", g::RANGE_SIDECARS_REFUSED_STORE_BEHIND_STAMP),
        counter!("engram_range_sidecars_refused_catch_up_past_cost_total", "Persisted range-index sidecars of a sealed set their graph had left refused because more node ids were written above their stamp than a catch-up re-reads in the time a build takes.", g::RANGE_SIDECARS_REFUSED_CATCH_UP_PAST_COST),
        counter!("engram_range_sidecars_refused_members_unread_total", "Persisted range-index sidecars refused because the members of their label could not be read.", g::RANGE_SIDECARS_REFUSED_MEMBERS_UNREAD),
        counter!("engram_range_sidecars_let_go_unasked_total", "Range-index sidecars the store's open loaded that were let go of before any look asked for them, their index built with no refusal counted; the boot line names why.", engram_store::PERSISTED_INDEXES_LET_GO_UNASKED),
        counter!("engram_range_indexes_built_with_no_file_total", "Range indexes built and kept where the store held no sidecar of theirs when they were asked for.", g::RANGE_INDEXES_BUILT_WITH_NO_FILE),
        gauge!("engram_indexes_to_build_again", "Range and composite indexes in use now that were taken from files of an older version and wait to be built again in the background. Until then they do not find booleans, durations, points and lists, and do not give every sorted page. It falls to 0, or to engram_indexes_given_up: those stay until the next start.", g::INDEXES_TO_BUILD_AGAIN),
        gauge!("engram_indexes_given_up", "Of engram_indexes_to_build_again, those that are not tried again until the next start: each was built three times, and writes came faster than the build each time.", g::INDEXES_GIVEN_UP),
        counter!("engram_indexes_built_again_total", "Range and composite indexes taken from files of an older version that were built again in the background.", g::INDEXES_BUILT_AGAIN),
        counter!("engram_server_boot_commits_before_the_warm_total", "Commits a start made to its served graph between the store's open and its warm, which refuse every partition-wide range-index sidecar by its vintage; each boot step that made one is named on a line.", crate::counters::BOOT_COMMITS_BEFORE_THE_WARM),
    ]
}

/// Escape a label value for Prometheus text.
fn label(v: &str) -> String {
    v.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
}

/// What `gauge` reads now.
fn read_gauge(gauge: &std::sync::atomic::AtomicU64) -> u64 {
    gauge.load(Ordering::Relaxed)
}

fn write_metric(out: &mut String, name: &str, help: &str, kind: Kind, samples: &[(Option<(&str, String)>, u64)]) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(
        out,
        "# TYPE {name} {}",
        match kind {
            Kind::Counter => "counter",
            Kind::Gauge => "gauge",
        }
    );
    for (lbl, v) in samples {
        match lbl {
            Some((k, val)) => {
                let _ = writeln!(out, "{name}{{{k}=\"{}\"}} {v}", label(val));
            }
            None => {
                let _ = writeln!(out, "{name} {v}");
            }
        }
    }
}

/// A sample of a metric with two labels: each label's name and value, and
/// the count.
type TwoLabelled<'a> = ((&'a str, String), (&'a str, String), u64);

/// [`write_metric`] for a counter whose samples carry two labels.
fn write_counter_by_two(out: &mut String, name: &str, help: &str, samples: &[TwoLabelled<'_>]) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} counter");
    for ((k1, v1), (k2, v2), v) in samples {
        let _ = writeln!(out, "{name}{{{k1}=\"{}\",{k2}=\"{}\"}} {v}", label(v1), label(v2));
    }
}

/// Whether the metric `name` is given now: the volumes' gauges only once
/// the maintenance tick has read them (the review of ledger L-2168). Given
/// as 0 before, a server with no paged store's volume, or a log kept beside
/// the data, reported a volume a monitor could not tell from a full one.
fn sampled(name: &str) -> bool {
    match name {
        "engram_store_volume_free_bytes" | "engram_store_volume_total_bytes" | "engram_store_bytes" => {
            crate::counters::STORE_VOLUME_SAMPLED.load(Ordering::Relaxed)
        }
        "engram_wal_volume_free_bytes" | "engram_wal_volume_total_bytes" => {
            crate::counters::WAL_VOLUME_SAMPLED.load(Ordering::Relaxed)
        }
        _ => true,
    }
}

/// The exposition: every metric, in Prometheus text format 0.0.4.
#[must_use]
pub fn render(store: Option<&Store>) -> String {
    let mut out = String::new();
    for m in metrics() {
        if !sampled(m.name) {
            continue;
        }
        write_metric(&mut out, m.name, m.help, m.kind, &[(None, (m.read)())]);
    }
    // Why the backup schedule's last round did not run: 1 for the reason that
    // holds and 0 for the others.
    let holds = usize::try_from(read_gauge(&crate::counters::BACKUP_NOT_RUN)).unwrap_or(0);
    let not_run: Vec<(Option<(&str, String)>, u64)> = crate::backup_rounds::NOT_RUN
        .iter()
        .enumerate()
        .map(|(n, reason)| (Some(("reason", (*reason).to_string())), u64::from(n == holds)))
        .collect();
    write_metric(
        &mut out,
        "engram_backup_last_round_not_run",
        "Why the backup schedule's last round did not back the store up, 1 for the reason that holds and 0 for the others: no room for its copy and its reserve on the backups' volume (room), a paged merge that ran for the two hours a round waits (merge), a failure once begun or one that kept it from beginning (failed), or none: it did, or a backup asked for by statement was running, or none was due yet.",
        Kind::Gauge,
        &not_run,
    );
    // The protocol's per-attempt and per-class arrays, as labelled series.
    let won: Vec<(Option<(&str, String)>, u64)> = engram_bolt::counters::WON_AT
        .iter()
        .enumerate()
        .map(|(n, c)| (Some(("attempt", (n + 1).to_string())), c.load(Ordering::Relaxed)))
        .collect();
    write_metric(&mut out, "engram_bolt_won_at_total", "Statements that committed at each attempt.", Kind::Counter, &won);
    let classes: Vec<(Option<(&str, String)>, u64)> = engram_bolt::counters::CONFLICT_CLASS
        .iter()
        .enumerate()
        .map(|(n, c)| (Some(("class", n.to_string())), c.load(Ordering::Relaxed)))
        .collect();
    write_metric(&mut out, "engram_bolt_conflict_class_total", "Conflicts by class.", Kind::Counter, &classes);
    // The FAILUREs the protocol sent, by code: a series for every code the
    // server sends (`engram_bolt::FAILURE_CODES`), always shown, and `other`
    // for any code the table does not hold.
    let failures: Vec<(Option<(&str, String)>, u64)> = engram_bolt::FAILURE_CODES
        .iter()
        .copied()
        .chain(["other"])
        .zip(&engram_bolt::counters::FAILURES_BY_CODE)
        .map(|(code, n)| (Some(("code", code.to_string())), n.load(Ordering::Relaxed)))
        .collect();
    write_metric(
        &mut out,
        "engram_bolt_failures_by_code_total",
        "FAILURE messages sent, by the status code each was sent with once an audit refusal or a statement whose writes took effect has rewritten it: a series for every code the server sends, and other for a code its table does not hold. A statement that ended in a panic is counted by engram_server_connection_panics_total instead.",
        Kind::Counter,
        &failures,
    );
    // The statements refused past their share of the pool, by why (ledger
    // L-2525), and those refused for memory by no share (ledger L-2650):
    // they add up to `engram_memory_statement_bound_refusals_total`, which
    // stays unlabelled.
    let reasons: Vec<(Option<(&str, String)>, u64)> = [
        ("pool_full", &engram_graph::stmt_memory::POOL_FULL_REFUSALS),
        ("reclaim_line", &engram_graph::stmt_memory::RECLAIM_LINE_REFUSALS),
        ("other", &engram_graph::stmt_memory::OTHER_MEMORY_REFUSALS),
    ]
    .into_iter()
    .map(|(reason, n)| (Some(("reason", reason.to_string())), n.load(Ordering::Relaxed)))
    .collect();
    write_metric(
        &mut out,
        "engram_memory_statement_bound_refusals_by_reason_total",
        "Statements refused past their share of the statement pool, by why: the pool full, the largest excess over its share of the statements the share could refuse, at a sizing or at the memory reclaim's line before the block cache gave way where the statements past their share held all that was past its target together (pool_full), or at the memory reclaim's line, for what is past its target before the block cache and the rest that costs no rebuild give way where the statements past their share hold all of it together, or for what is left after they gave way, before any structure statements read is let go of (reclaim_line); or refused for memory by no share, counted as its statement ended: an allocation the allocator could not give, a build told to stop, a read's give-up at its share that reached its statement's end (other).",
        Kind::Counter,
        &reasons,
    );
    // What the roads that charge kept values nothing would have charged, by
    // road (ledger L-2622, b0): counted at each statement's end, never
    // charged.
    let kept = &engram_graph::stmt_memory::UNCHARGED_KEPT;
    for (name, help, kind, counts) in [
        ("engram_memory_uncharged_kept_highest_bytes", "The most one statement would have been charged for the values its aggregates kept on a road that charges them nothing, by road: the batch walk's fold (batch) and the vectorized pipeline's (pipeline). Counted at each statement's end; charged where it is counted since L-2622b1.", Kind::Gauge, &kept.highest),
        ("engram_memory_uncharged_kept_bytes_total", "What every statement would have been charged for the values its aggregates kept on a road that charges them nothing, summed, by road.", Kind::Counter, &kept.bytes),
        ("engram_memory_uncharged_kept_over_64mib_total", "Statements that would have been charged past 64 MiB for the values their aggregates kept on a road that charges them nothing, by road.", Kind::Counter, &kept.over_64_mib),
        ("engram_memory_uncharged_kept_over_512mib_total", "Statements that would have been charged past 512 MiB for the values their aggregates kept on a road that charges them nothing, by road.", Kind::Counter, &kept.over_512_mib),
        ("engram_memory_uncharged_kept_past_share_total", "Statements whose values kept on a road that charges them nothing, with what they held, passed their share of the statement pool as it stood when they did, by road: those their share refuses since L-2622b1.", Kind::Counter, &kept.past_share),
    ] {
        let by_road: Vec<(Option<(&str, String)>, u64)> = engram_graph::stmt_memory::UNCHARGED_ROADS
            .iter()
            .zip(counts)
            .map(|(road, n)| (Some(("road", (*road).to_string())), n.load(Ordering::Relaxed)))
            .collect();
        write_metric(&mut out, name, help, kind, &by_road);
    }
    // Gatherings of columns given up at their statement's share, where it
    // would have been refused for them, by road (ledger L-2636).
    let by_road: Vec<(Option<(&str, String)>, u64)> = engram_graph::stmt_memory::GATHER_ROADS
        .iter()
        .zip(&engram_graph::stmt_memory::GATHERINGS_GIVEN_UP_AT_SHARE)
        .map(|(road, n)| (Some(("road", (*road).to_string())), n.load(Ordering::Relaxed)))
        .collect();
    let declined: Vec<(Option<(&str, String)>, u64)> = engram_graph::stmt_memory::GATHER_ROADS
        .iter()
        .zip(&engram_graph::stmt_memory::GATHERINGS_DECLINED_BY_NOTE)
        .map(|(road, n)| (Some(("road", (*road).to_string())), n.load(Ordering::Relaxed)))
        .collect();
    write_metric(
        &mut out,
        "engram_memory_gatherings_declined_by_note_total",
        "Gatherings of columns declined before they read, by road, a gathering of the same columns over as many members having given up at its share earlier in the statement: each went its per-member road. No statement was refused.",
        Kind::Counter,
        &declined,
    );
    write_metric(
        &mut out,
        "engram_memory_gatherings_given_up_at_share_total",
        "Gatherings of columns that went past their statement's share with the pool full as they read, where the statement would have been refused for what they gathered, and gave up there, by road: the aggregate walk (aggregate), which went on in batches, a batch halved among them; and, each leaving the statement to the general path, the hop aggregate's end walks (hop_aggregate), the columnar stage (stage), a projection's predicate (projection), a whole label's columns read for the pipeline and the operators beside it (label_columns) and the pipeline's columns of its distinct ids (pipeline). No statement was refused.",
        Kind::Counter,
        &by_road,
    );
    // The largest step a statement's meter grew by, by kind (ledger L-2525).
    let steps: Vec<(Option<(&str, String)>, u64)> = engram_graph::stmt_memory::STEP_KINDS
        .iter()
        .zip(&engram_graph::stmt_memory::LARGEST_STEP_BYTES)
        .map(|(kind, n)| (Some(("kind", (*kind).to_string())), n.load(Ordering::Relaxed)))
        .collect();
    write_metric(
        &mut out,
        "engram_memory_statement_largest_step_bytes",
        "The largest single step a statement's meter grew by since start, by kind: rows (a mebibyte of rows, or a batch), structure (a whole structure charged at once) or list (a list at a doubling past 4,096 values). The pool is the room under the 90% high-water mark, so the room above it is a tenth of the ceiling C: a structure step past C x 10% - n x 1 MiB, n the statements in flight, asks for reserving before admitting, and one past half of that is the early warning.",
        Kind::Gauge,
        &steps,
    );
    // The connections the wire refused, by cause (the owner's decision of
    // 2026-10-17, item 50); they add up to
    // `engram_server_connection_wire_refusals_total`.
    let causes: Vec<(Option<(&str, String)>, u64)> = [
        ("byte_cap", &crate::counters::CONNECTION_WIRE_REFUSALS_BYTE_CAP),
        ("depth", &crate::counters::CONNECTION_WIRE_REFUSALS_DEPTH),
        ("decode", &crate::counters::CONNECTION_WIRE_REFUSALS_DECODE),
        ("protocol", &crate::counters::CONNECTION_WIRE_REFUSALS_PROTOCOL),
        ("handshake", &crate::counters::CONNECTION_WIRE_REFUSALS_HANDSHAKE),
    ]
    .into_iter()
    .map(|(cause, n)| (Some(("cause", cause.to_string())), n.load(Ordering::Relaxed)))
    .collect();
    write_metric(
        &mut out,
        "engram_server_connection_wire_refusals_by_cause_total",
        "Connections dropped because the wire refused the client's bytes, by why: a byte cap, a depth limit, bytes that do not decode, a message no state accepts, a handshake that is not Bolt's, offers no version served, or is completed wrongly.",
        Kind::Counter,
        &causes,
    );
    // What a held reply's audit record waited behind, and what it was
    // (ledger L-2552): the records a hold gave up on, by why and by the
    // kind of event, each adding up to
    // `engram_server_audit_hold_timeouts_total`; the trail's longest time in
    // each step of its work; and the statements held for a record, apart.
    let by = |label: &'static str, names: &[&str], counts: &[std::sync::atomic::AtomicU64]| -> Vec<(Option<(&'static str, String)>, u64)> {
        names
            .iter()
            .zip(counts)
            .map(|(name, n)| (Some((label, (*name).to_string())), n.load(Ordering::Relaxed)))
            .collect()
    };
    write_metric(
        &mut out,
        "engram_server_compactions_put_off_for_a_backup_total",
        "Paged compactions put off because the store's volume did not hold what they write and what a backup asks for, each once a reason: a scheduled round due within the hour (due), or a backup that runs, a round's or one asked for by hand (running).",
        Kind::Counter,
        &by("reason", &crate::backup_rounds::WHY, &crate::counters::COMPACTIONS_PUT_OFF_FOR_A_BACKUP),
    );
    write_metric(
        &mut out,
        "engram_server_compactions_into_the_backup_reserve_total",
        "Paged compactions that went ahead into the room a backup asks for, by why they were urgent: a history purge (purge), four times the segments that ask for one (segments), or three hours put off (waited).",
        Kind::Counter,
        &by("reason", &crate::backup_rounds::URGENT, &crate::counters::COMPACTIONS_INTO_THE_BACKUP_RESERVE),
    );
    write_metric(
        &mut out,
        "engram_server_audit_hold_timeouts_by_cause_total",
        "Audit records a held reply waited on that did not become durable in time, by why: still unanswered when the hold ended (late), refused by the trail (refused), or their trail gone (trail_gone).",
        Kind::Counter,
        &by("cause", &crate::AUDIT_HOLD_CAUSES, &crate::counters::AUDIT_HOLD_TIMEOUTS_BY_CAUSE),
    );
    write_metric(
        &mut out,
        "engram_server_audit_hold_timeouts_by_kind_total",
        "Audit records a held reply waited on that did not become durable in time, by the kind of event each was: a login's success (logon), a failed or throttled login, a denial, a rate limit, a key that could not be produced, a privileged operation, a read of an audited column (data_access), an export, an administrative statement's record, or another.",
        Kind::Counter,
        &by("kind", &engram_bolt::TICKET_KINDS, &crate::counters::AUDIT_HOLD_TIMEOUTS_BY_KIND),
    );
    write_metric(
        &mut out,
        "engram_audit_step_max_microseconds",
        "The longest the audit thread spent in each step of its work, in microseconds: taking what its channel holds, sealing and appending it, the sync, the answers, the names a pass minted, the clock's beacon, the export, the subject table, the rotation.",
        Kind::Gauge,
        &by("step", &crate::audit::TIMED_STEPS, &crate::audit::counters::STEP_MAX_MICROS),
    );
    let kinds = ["read", "write"];
    write_metric(
        &mut out,
        "engram_server_statements_held_for_audit_total",
        "Statements whose replies were held for an audit record of their turn, by whether they read or wrote.",
        Kind::Counter,
        &by("kind", &kinds, &crate::counters::STATEMENTS_HELD_FOR_AUDIT),
    );
    write_metric(
        &mut out,
        "engram_server_statements_held_for_audit_durable_microseconds_total",
        "The microseconds those statements spent in their durable phase, from their replies held to their release, by whether they read or wrote.",
        Kind::Counter,
        &by("kind", &kinds, &crate::counters::STATEMENTS_HELD_FOR_AUDIT_DURABLE_MICROS),
    );
    write_metric(
        &mut out,
        "engram_server_statements_held_for_audit_slow_total",
        "Of those statements, the ones whose durable phase took 100 ms or more, by whether they read or wrote.",
        Kind::Counter,
        &by("kind", &kinds, &crate::counters::STATEMENTS_HELD_FOR_AUDIT_SLOW),
    );
    // A seek's rows read a record at a time with the cached columns' read on,
    // by why (ledger L-2502); every reason always shown.
    let per_id: Vec<(Option<(&str, String)>, u64)> = engram_graph::counters::SOUGHT_ROWS_READ_PER_ID_REASONS
        .iter()
        .zip(&engram_graph::counters::SOUGHT_ROWS_READ_PER_ID)
        .map(|(reason, n)| (Some(("reason", (*reason).to_string())), n.load(Ordering::Relaxed)))
        .collect();
    write_metric(
        &mut out,
        "engram_sought_rows_read_per_id_total",
        "Seeks whose rows were read a record for each sought id, with their reading from the cached columns on, by why: a column the rows read not current in the property-column cache, the columns current and not all at one vintage once taken, a LIMIT without an ORDER BY, an encrypted property read, or a statement of another shape.",
        Kind::Counter,
        &per_id,
    );
    // Property columns gathered and not kept, and whole-label gathers begun
    // without a note, by why (ledger L-2580); every reason always shown.
    let by_reason = |reasons: &[&'static str], counts: &[std::sync::atomic::AtomicU64]| -> Vec<(Option<(&str, String)>, u64)> {
        reasons
            .iter()
            .zip(counts)
            .map(|(reason, n)| (Some(("reason", (*reason).to_string())), n.load(Ordering::Relaxed)))
            .collect()
    };
    use engram_graph::counters as gc;
    write_metric(
        &mut out,
        "engram_property_columns_not_kept_total",
        "Property columns a walk gathered and did not keep, by why: a commit of the graph publishing at the walk's stamp, larger than the graph's column budget, read over a subset of the label, or a refused key view, an encrypted property or an ENCRYPT. Each is gathered again by the next statement that wants it.",
        Kind::Counter,
        &by_reason(&gc::PROP_COLUMN_NOT_KEPT_REASONS, &gc::PROP_COLUMNS_NOT_KEPT),
    );
    write_metric(
        &mut out,
        "engram_property_column_bytes_not_kept_total",
        "The bytes of engram_property_columns_not_kept_total, by the same reasons: as the cache would have charged them, or as the walk held them for a subset.",
        Kind::Counter,
        &by_reason(&gc::PROP_COLUMN_NOT_KEPT_REASONS, &gc::PROP_COLUMN_BYTES_NOT_KEPT),
    );
    // The adjacency tables the build thread built, by why (ledger L-2653);
    // every reason always shown.
    write_metric(
        &mut out,
        "engram_adj_tables_built_on_thread_by_reason_total",
        "engram_adj_tables_built_on_thread_total by why each table was built rather than repaired or kept: its slot empty, never filled since the start; let go of by the memory reclaim's unread, cold, warm, held or hot pass; retired by a lowered entry budget; not adopted at the start, over the entry budget; retracted for a poisoned change log; let go of by the start's warm. Or its table behind its epoch and the repair refused: the change log no longer reaches its stamp, the node cap, the ceiling, or cost. Each build also writes a line naming its side, its types by token, and its reason.",
        Kind::Counter,
        &by_reason(&gc::ADJ_TABLE_BUILD_REASONS, &gc::ADJ_TABLES_BUILT_ON_THREAD_BY_REASON),
    );
    // Entities the graph names and the store has lost (ledger L-2704), by kind;
    // both always shown.
    let by_kind: Vec<(Option<(&str, String)>, u64)> = gc::ENTITY_KINDS
        .iter()
        .zip(&gc::ENTITIES_LOST)
        .map(|(kind, n)| (Some(("kind", (*kind).to_string())), n.load(Ordering::Relaxed)))
        .collect();
    write_metric(
        &mut out,
        "engram_entities_lost_total",
        "Statements that met a node or relationship the graph names and the store holds no record of, by its kind: met again, 10 seconds or more after it was first found gone, by runs that began after that, so no commit beside them explains it. An autocommit statement is answered that it does not exist, one in a client's transaction the code its driver retries. Anything above 0 is damage, not load; the server's log names the entity by its internal id, at most once a minute.",
        Kind::Counter,
        &by_kind,
    );
    write_metric(
        &mut out,
        "engram_property_column_gathers_unnoted_total",
        "Whole-label column gathers begun without a gather note, by why: the fold or the re-stamp off (the re-stamp is off by default) or a point-in-time read. Such a gather is kept a step behind any commit that lands while it is read. One begun as a commit of the graph publishes files its note all the same.",
        Kind::Counter,
        &by_reason(&gc::PROP_COLUMN_UNNOTED_REASONS, &gc::PROP_COLUMN_GATHERS_UNNOTED),
    );
    // Folds landed on a cached column, by who read it (ledger L-2626); every
    // reader always shown.
    let by_reader: Vec<(Option<(&str, String)>, u64)> = gc::PROP_COLUMN_FOLD_READERS
        .iter()
        .zip(&gc::PROP_COLUMN_FOLDS_BY_READER)
        .map(|(reader, n)| (Some(("reader", (*reader).to_string())), n.load(Ordering::Relaxed)))
        .collect();
    write_metric(
        &mut out,
        "engram_property_column_folds_by_reader_total",
        "Folds landed on a cached property column, by who read it: a statement reading the label whole, a seek's rows, the ends of a hop, or a walk over part of a label.",
        Kind::Counter,
        &by_reader,
    );
    // Corrections of a fold's charge dropped, by part (ledger L-2626); every
    // part always shown.
    let by_part: Vec<(Option<(&str, String)>, u64)> = gc::PROP_COLUMN_CHARGE_CORRECTION_PARTS
        .iter()
        .zip(&gc::PROP_COLUMN_CHARGE_CORRECTIONS_DROPPED)
        .map(|(part, n)| (Some(("part", (*part).to_string())), n.load(Ordering::Relaxed)))
        .collect();
    write_metric(
        &mut out,
        "engram_property_column_charge_corrections_dropped_total",
        "Corrections of a fold's charge on a cached property column that were dropped, by part. A fold moves the column's charge by what it put in, and corrects it by what it took out once the cache's lock is let go; a part is dropped where it was sized afresh in between (the column, or its aligned copy), and the whole where the column was let go of, retired or kept anew. Each drop leaves the charge as the values hold it.",
        Kind::Counter,
        &by_part,
    );
    // A fold's two roads and the readers that may not copy (ledger L-2626);
    // every why always shown.
    let by_why = |whys: &[&'static str], counts: &[std::sync::atomic::AtomicU64]| -> Vec<(Option<(&str, String)>, u64)> {
        whys.iter().zip(counts).map(|(why, n)| (Some(("why", (*why).to_string())), n.load(Ordering::Relaxed))).collect()
    };
    write_metric(
        &mut out,
        "engram_property_column_folds_copied_total",
        "Folds that copied their property column with the cache's lock let go, by why: a statement held the column, more than 256 nodes were noted, a node lost its value, a node with a value fell below the column's last, or the appends passed the column's room. Only a statement reading the whole label makes such a copy; it holds the column twice while the copy is made.",
        Kind::Counter,
        &by_why(&gc::PROP_COLUMN_FOLD_COPY_WHYS, &gc::PROP_COLUMN_FOLDS_COPIED),
    );
    write_metric(
        &mut out,
        "engram_property_column_aligned_copies_stale_total",
        "Copies of a property column aligned to its label's members let go of by a fold, by why: a statement held the copy, its lists lacked the room for the members that joined, a member joined below its last, or the fold read no values for a copy that stood only once it landed. The next column-at-a-time read aligns the column afresh.",
        Kind::Counter,
        &by_why(&gc::PROP_COLUMN_ALIGNED_STALE_WHYS, &gc::PROP_COLUMN_ALIGNED_COPIES_STALE),
    );
    write_metric(
        &mut out,
        "engram_property_column_line_ups_not_served_total",
        "Property columns a statement asked for lined up with their label's nodes, to ask its conditions a batch at a time over the cache's columns, and was not given, by why: the cache doesn't hold the column, a commit of the graph published still once the last wait for one had reached its bound, a commit had noted a change on it since the last fold, the copies its folds made were lost to commits, a commit went past it without a note, or the cache keeps nothing. The statement walks its label's nodes. One a statement as a rule: with one column missing it asks for no other.",
        Kind::Counter,
        &by_why(&gc::PROP_COLUMN_LINE_UP_WHYS, &gc::PROP_COLUMN_LINE_UPS_NOT_SERVED),
    );
    // How long commits publish, and what of it waited for the column cache's
    // lock; both parts and every threshold always shown.
    let of_parts = |counts: &[std::sync::atomic::AtomicU64]| -> Vec<(Option<(&str, String)>, u64)> {
        gc::COMMITS_PUBLISHING_PARTS
            .iter()
            .zip(counts)
            .map(|(part, n)| (Some(("part", (*part).to_string())), n.load(Ordering::Relaxed)))
            .collect()
    };
    write_metric(
        &mut out,
        "engram_commits_publishing_timed_total",
        "Commits whose publishing was timed, by part. `whole`: from the moment a reader can see that a commit of its graph publishes until it has ended, a transaction's commit (a refused one too), a direct write once for all its rows, or a row put outside both; meanwhile no cached column or other cache of the graph is served. `column_cache_lock`: of these, a publisher's waits for the property-column cache's lock, each where it found the lock taken.",
        Kind::Counter,
        &of_parts(&gc::COMMITS_PUBLISHING_TIMED),
    );
    write_metric(
        &mut out,
        "engram_commits_publishing_micros_total",
        "Microseconds commits published, by the parts of engram_commits_publishing_timed_total: `column_cache_lock` is within `whole`.",
        Kind::Counter,
        &of_parts(&gc::COMMITS_PUBLISHING_MICROS),
    );
    let publishing: Vec<TwoLabelled<'_>> = gc::COMMITS_PUBLISHING_PARTS
        .iter()
        .zip(&gc::COMMITS_PUBLISHING_AT_LEAST)
        .flat_map(|(part, counts)| {
            gc::COMMITS_PUBLISHING_AT_LEAST_US.iter().zip(counts).map(move |(us, n)| {
                (("part", (*part).to_string()), ("ms", crate::statement_times::ms_label(*us)), n.load(Ordering::Relaxed))
            })
        })
        .collect();
    write_counter_by_two(
        &mut out,
        "engram_commits_publishing_slower_than_total",
        "Commits that published for at least `ms` milliseconds, by the parts of engram_commits_publishing_timed_total: two readings' difference is a window's distribution.",
        &publishing,
    );
    // Of the readers, every one but the whole label's, which never declines.
    let declined: Vec<TwoLabelled<'_>> = gc::PROP_COLUMN_FOLD_READERS
        .iter()
        .zip(&gc::PROP_COLUMN_FOLDS_DECLINED)
        .skip(1)
        .flat_map(|(reader, counts)| {
            gc::PROP_COLUMN_FOLD_DECLINE_WHYS.iter().zip(counts).map(move |(why, n)| {
                (("reader", (*reader).to_string()), ("why", (*why).to_string()), n.load(Ordering::Relaxed))
            })
        })
        .collect();
    write_counter_by_two(
        &mut out,
        "engram_property_column_folds_declined_total",
        "Folds a reader declined because it may not copy a property column, by reader (a seek, the ends of a hop, a walk over part of a label) and by why: as for the copies, most of them at the reader's look before it read a node, or the flag a reader before it set where it found what only a copy takes. The reader reads its rows by id, or gathers what it needs, and the next statement reading the whole label folds the column.",
        &declined,
    );
    // Reads of a known set of ids' values, by the road each took (ledger
    // L-2590); every road always shown.
    let by_road = |counts: &[std::sync::atomic::AtomicU64]| -> Vec<(Option<(&str, String)>, u64)> {
        gc::COLUMN_GATHER_ROADS
            .iter()
            .zip(counts)
            .map(|(road, n)| (Some(("road", (*road).to_string())), n.load(Ordering::Relaxed)))
            .collect()
    };
    write_metric(
        &mut out,
        "engram_column_gathers_total",
        "Reads of the property values of a known set of ids (a seek's starts, a hop's ends, a population no cached column served), by the road each took: a gather of every property, one point read per id, split over the statement's workers (split), or split and read to the end by the statement's own thread, no worker having come free (split_alone); the same gather serial, in a transaction, with no executor wider than one, or under the 1,024 ids a split is worth; a gather of one property, one point read per id; or a walk of the ids' span.",
        Kind::Counter,
        &by_road(&gc::COLUMN_GATHERS),
    );
    write_metric(
        &mut out,
        "engram_column_gather_ids_total",
        "The ids those reads read, by the same roads: a gather's ids, a span walk's entries.",
        Kind::Counter,
        &by_road(&gc::COLUMN_GATHER_IDS),
    );
    // Values written per tag (FC-10's vocabulary): only the tags seen.
    let tags: Vec<(Option<(&str, String)>, u64)> = engram_graph::counters::VALUES_WRITTEN_BY_TAG
        .iter()
        .enumerate()
        .filter_map(|(b, c)| {
            let n = c.load(Ordering::Relaxed);
            (n > 0).then(|| (Some(("tag", engram_key::value::Tag::from_byte(b as u8).label())), n))
        })
        .collect();
    write_metric(
        &mut out,
        "engram_values_written_total",
        "Property values written, by the value encoding's tag.",
        Kind::Counter,
        &tags,
    );
    // The bytes property SETs rewrote and changed, by the record's size: the
    // bands of `engram_graph::counters::SET_BANDS`, every band always shown.
    let by_band = |sums: &[std::sync::atomic::AtomicU64]| -> Vec<(Option<(&'static str, String)>, u64)> {
        ["under_16k", "16k_to_1m", "1m_and_over"]
            .iter()
            .zip(sums)
            .map(|(band, c)| (Some(("record", (*band).to_string())), c.load(Ordering::Relaxed)))
            .collect()
    };
    write_metric(
        &mut out,
        "engram_set_rewritten_bytes_total",
        "Bytes of the records property SETs rewrote, each as encoded before it is sealed at rest, by the record's size.",
        Kind::Counter,
        &by_band(&engram_graph::counters::SET_REWRITTEN_BYTES),
    );
    write_metric(
        &mut out,
        "engram_set_changed_bytes_total",
        "Bytes of the properties that changed in the records property SETs rewrote, by the record's size.",
        Kind::Counter,
        &by_band(&engram_graph::counters::SET_CHANGED_BYTES),
    );
    write_metric(
        &mut out,
        "engram_statements_in_flight",
        "Statements executing now.",
        Kind::Gauge,
        &[(None, engram_graph::interp::statements_in_flight() as u64)],
    );
    write_metric(
        &mut out,
        "engram_memory_ceiling_reached",
        "1 while the memory ceiling is reached.",
        Kind::Gauge,
        &[(None, u64::from(engram_graph::interp::MEMORY_CEILING_REACHED.load(Ordering::Relaxed)))],
    );
    let admission = if engram_graph::interp::MEMORY_CEILING_REACHED.load(Ordering::Relaxed) {
        crate::Admission::Refusing
    } else if engram_graph::interp::MEMORY_NARROWED.load(Ordering::Relaxed) {
        crate::Admission::Narrowed
    } else {
        crate::Admission::Open
    };
    write_metric(
        &mut out,
        "engram_memory_admission",
        "What the memory governor admits: 0 every statement, 1 one statement per realm at a time, 2 none.",
        Kind::Gauge,
        &[(None, admission.gauge())],
    );
    // Where statements' time goes (ledger L-2189).
    crate::statement_times::render(&mut out);
    // The block cache's sampled record of what it lets go of and reads again
    // (ledger L-2503).
    crate::block_returns::render(&mut out);
    render_cpu(&mut out);
    if let Some(s) = store {
        let gauges: [(&str, &str, u64); 7] = [
            ("engram_store_commit_ts", "The visible commit clock.", s.now_ts()),
            ("engram_store_gc_watermark", "The oldest pinned timestamp, or the clock.", s.gc_watermark()),
            ("engram_store_view_floor", "The oldest timestamp a point-in-time view can read.", s.view_floor()),
            ("engram_store_log_entries", "Commit-log entries appended (released ones included).", s.log_len()),
            ("engram_store_log_earliest", "The oldest commit-log entry still held.", s.log_earliest()),
            ("engram_store_segments", "Sealed segments.", s.segment_count() as u64),
            // The tail's shards keep their own counts, each written under its
            // shard's latch: summed here with no latch taken and no row
            // walked (ledger L-2653).
            (
                "engram_store_tail_versions",
                "Versions in the write tail, not yet sealed: while any are, every span read pays the merge's setup.",
                s.tail_versions() as u64,
            ),
        ];
        for (name, help, v) in gauges {
            write_metric(&mut out, name, help, Kind::Gauge, &[(None, v)]);
        }
        if let Some(Ok((proven, newer))) = s.at_rest().map(|ar| crate::at_rest::keys_newer_than_a_copy(ar.ring())) {
            let copy = if proven.is_some() { "verified" } else { "none known" };
            write_metric(
                &mut out,
                "engram_keys_newer_than_verified_copy",
                "Live keys made since a copy of the keystore was last verified (--verify-keystore-backup), which no \
                 copy known of holds: what is written under them opens with none. copy=\"none known\" with every live \
                 key where none was verified: a copy made by hand can't be seen.",
                Kind::Gauge,
                &[(Some(("copy", copy.to_string())), newer)],
            );
        }
    }
    out
}

/// What the threads have spent on a CPU and waiting for one, by pool, what
/// the process has spent, and what the CPU quota has held it back by, read
/// as the metrics are asked for (`cpu_time`). Each reads 0 where it cannot
/// be read, as off Linux, beside a gauge that says so.
fn render_cpu(out: &mut String) {
    use crate::cpu_time::{POOLS, Spent};
    let pools = crate::cpu_time::thread_pools();
    write_metric(
        out,
        "engram_thread_cpu_stat_readable",
        "1 where the threads' scheduler statistics can be read (Linux); 0 where they cannot, and the thread CPU metrics read 0.",
        Kind::Gauge,
        &[(None, u64::from(pools.is_some()))],
    );
    let spent = pools.unwrap_or_default();
    let by_pool = |of: fn(&Spent) -> u64| -> Vec<(Option<(&'static str, String)>, u64)> {
        POOLS.iter().zip(&spent).map(|(pool, s)| (Some(("threads", (*pool).to_string())), of(s) / 1_000)).collect()
    };
    write_metric(
        out,
        "engram_thread_cpu_micros_total",
        "Microseconds the process's threads have run on a CPU, by pool: engine, standby, lane, helper (a statement's parallel helpers), maintenance and other. A thread that ended counts what it had spent at the read before; one that began and ended between two reads counts in no pool.",
        Kind::Counter,
        &by_pool(|s| s.cpu_ns),
    );
    write_metric(
        out,
        "engram_thread_runqueue_wait_micros_total",
        "Microseconds the process's threads have waited on a run queue, runnable with no CPU free to them, by the same pools.",
        Kind::Counter,
        &by_pool(|s| s.wait_ns),
    );
    write_metric(
        out,
        "engram_process_cpu_micros_total",
        "Microseconds the process has run on a CPU, its ended threads included, to the clock tick; 0 where it cannot be read.",
        Kind::Counter,
        &[(None, crate::cpu_time::process_cpu_micros().unwrap_or(0))],
    );
    let throttling = crate::cpu_time::throttling();
    write_metric(
        out,
        "engram_cgroup_cpu_stat_readable",
        "1 where the cpu.stat of a cgroup setting the process a CPU quota can be read (Linux); 0 where none sets one or it cannot be read, and the cgroup CPU metrics read 0.",
        Kind::Gauge,
        &[(None, u64::from(throttling.is_some()))],
    );
    let throttling = throttling.unwrap_or_default();
    for (name, help, v) in [
        (
            "engram_cgroup_cpu_periods_total",
            "The CPU quota's periods that have passed with a thread of the quota's cgroup runnable.",
            throttling.periods,
        ),
        (
            "engram_cgroup_cpu_throttled_periods_total",
            "Of those, the periods the cgroup used its quota up in, and waited for the next.",
            throttling.throttled_periods,
        ),
        (
            "engram_cgroup_cpu_throttled_micros_total",
            "Microseconds the quota's cgroup has waited, its quota used up.",
            throttling.throttled_micros,
        ),
    ] {
        write_metric(out, name, help, Kind::Counter, &[(None, v)]);
    }
}

/// What `GET /healthz` answers: `200` and `ok`, or — once the write-ahead
/// log refuses every write, or the database is poisoned — `503` and why. A
/// database that can make nothing durable is not healthy, whether its
/// process stays up (an embedding's, poisoned) or is on its way out (the
/// binary's stop): a probe that read `ok` would send it work it cannot keep.
///
/// Nor is one a thread it cannot run without has left, ended by a panic
/// (`control::Control::must_spawn`): its maintenance, statistics, refresh or
/// watchdog no longer runs, and goes on not running until the database is
/// started again, so the check names the thread and says so.
pub fn health(store: &Store, ctl: &crate::control::Control) -> (&'static str, String) {
    if let Some(why) = store.durability_lost() {
        return (
            "503 Service Unavailable",
            format!("unavailable: the write-ahead log refuses every write ({why})\n"),
        );
    }
    if ctl.poisoned() {
        return (
            "503 Service Unavailable",
            format!("unavailable: {}\n", ctl.poison_reason().unwrap_or_default()),
        );
    }
    let ended = ctl.ended_by_a_panic();
    if !ended.is_empty() {
        return (
            "503 Service Unavailable",
            format!(
                "degraded: thread(s) {} ended by a panic, and run no more until the database is started again\n",
                ended.iter().map(|t| format!("`{t}`")).collect::<Vec<_>>().join(", ")
            ),
        );
    }
    ("200 OK", "ok\n".to_string())
}

/// How long one request may take, from its accept to its answer written.
/// Requests are answered one at a time, so this bounds what any client —
/// one that sends its request a byte at a time, or reads its answer so —
/// holds up every other scrape and the health check by. A bound on each
/// read alone let a request take up to 8 KiB of them, hours, and a liveness
/// probe on `/healthz` failed meanwhile, restarting a healthy server.
const REQUEST_DEADLINE: std::time::Duration = std::time::Duration::from_secs(5);

/// Answer one HTTP request: `GET /metrics` with the exposition, `GET
/// /healthz` with [`health`]'s answer, `GET /statement-shapes` with each
/// statement shape's own response times (ledger L-2353), anything else 404.
/// One request per connection, read and answered within [`REQUEST_DEADLINE`]
/// of its accept: each read and each write waits only for what is left of
/// it, and one that finds none left ends the request unanswered.
fn serve_one(stream: &mut TcpStream, store: &Store, ctl: &crate::control::Control) -> std::io::Result<()> {
    let deadline = std::time::Instant::now() + REQUEST_DEADLINE;
    let left = || {
        deadline
            .checked_duration_since(std::time::Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::TimedOut, "the request's deadline passed"))
    };
    let mut head = Vec::with_capacity(512);
    let mut buf = [0u8; 512];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") && head.len() < 8192 {
        stream.set_read_timeout(Some(left()?))?;
        let n = stream.read(&mut buf)?;
        if n == 0 {
            break;
        }
        head.extend_from_slice(&buf[..n]);
    }
    let line = String::from_utf8_lossy(&head);
    let mut parts = line.split_whitespace();
    let (method, path) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    let path = path.split('?').next().unwrap_or("");
    let (status, ctype, body) = match (method, path) {
        ("GET", "/metrics") => (
            "200 OK",
            "text/plain; version=0.0.4; charset=utf-8",
            render(Some(store)),
        ),
        ("GET", "/healthz") => {
            let (status, body) = health(store, ctl);
            (status, "text/plain; charset=utf-8", body)
        }
        // Each statement shape's own response times, as JSON (ledger L-2353).
        ("GET", "/statement-shapes") => (
            "200 OK",
            "application/json",
            crate::statement_times::render_shapes_json(),
        ),
        _ => ("404 Not Found", "text/plain; charset=utf-8", "not found\n".to_string()),
    };
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let mut rest = response.as_bytes();
    while !rest.is_empty() {
        stream.set_write_timeout(Some(left()?))?;
        match stream.write(rest)? {
            0 => return Err(std::io::ErrorKind::WriteZero.into()),
            n => rest = &rest[n..],
        }
    }
    stream.flush()
}

/// Serve `/metrics` on `listener` from a thread of its own. Requests are
/// answered one at a time, each within five seconds of its accept, so a slow
/// or stalled client delays the next scrape and the next health check by
/// that at most, and nothing else.
///
/// Runs for the life of the process. A database that can be closed starts
/// its listener with [`spawn_metrics_listener_on`], which a stop ends.
pub fn spawn_metrics_listener(listener: TcpListener, store: Store) -> std::io::Result<()> {
    // A control of its own that nothing stops: the listener the binary has
    // always had.
    spawn_metrics_listener_on(listener, store, &crate::control::Control::new())
}

/// [`spawn_metrics_listener`], on a thread that is `ctl`'s: a stop wakes its
/// `accept` and ends it, releasing the port, so a database that closes takes
/// its metrics listener with it.
pub fn spawn_metrics_listener_on(
    listener: TcpListener,
    store: Store,
    ctl: &std::sync::Arc<crate::control::Control>,
) -> std::io::Result<()> {
    let local = listener.local_addr().ok();
    if let Some(addr) = local {
        ctl.register_listener(addr);
    }
    let stop = std::sync::Arc::clone(ctl);
    ctl.spawn("engram-metrics", move || {
        for stream in listener.incoming() {
            if stop.stopping() {
                break;
            }
            let Ok(mut s) = stream else { continue };
            if serve_one(&mut s, &store, &stop).is_err() {
                continue;
            }
        }
        if let Some(addr) = local {
            stop.forget_listener(addr);
        }
    })
}
