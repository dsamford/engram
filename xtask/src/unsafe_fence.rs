//! `cargo xtask unsafe-fence` — `unsafe` lives in one directory and six
//! platform files, and every exported function is one guarded call.
//!
//! # Why a gate, when the workspace already denies `unsafe`
//!
//! Until the C ABI, no crate here contained `unsafe` at all: the workspace
//! lint denies it and every crate root forbids it. A C ABI cannot be written
//! without it — it reads memory it is told about — so one crate now has to
//! be allowed some, and "one crate may, under these rules" is not a thing a
//! lint level can say. A lint is switched off by one attribute, in the file
//! that wants it off, by the person who wants it off. So the rules are
//! checked from outside, over the text:
//!
//! * outside `crates/engram-capi/src/ffi/` and that crate's `tests/`, the
//!   keyword `unsafe` does not appear, nor an `extern "…"` ABI, nor either
//!   attribute that exports a symbol (`no_mangle`, `export_name`) — with
//!   exceptions, for the keyword in six platform files and for one calling
//!   convention in two of them, below;
//! * `link_section` and `link_name` appear NOWHERE: no symbol's section or
//!   link name is set by hand, inside the fence or out of it;
//! * the lint is waived only by the attributes this gate expects: the one on
//!   `mod ffi` in `crates/engram-capi/src/lib.rs`, a test file's own, because
//!   a test of a C ABI calls it, the one on `mod windows` in
//!   `crates/engram-keystore/src/lib.rs`, and in
//!   `crates/engram-server/src/lib.rs` the ones on `mod console`, `mod
//!   process_cpus_windows`, `mod process_memory_windows` and `mod service`,
//!   each under `cfg(windows)`, and on `mod process_memory_macos`, under
//!   `cfg(target_os = "macos")`;
//! * `crates/engram-keystore/src/windows.rs` may write the keyword and
//!   nothing else this gate refuses: it calls Win32 through Microsoft's own
//!   bindings (`windows-sys`) to read a file's access control list and to
//!   ask which volume a path is on, which the Unix build asks of a file's
//!   mode and its device (remediation plan M17, decision D5). It declares no
//!   foreign interface of its own, exports nothing and lays out no type, and
//!   it is compiled only on Windows: everywhere else the keystore's root
//!   forbids `unsafe` outright;
//! * `crates/engram-server/src/console.rs` may write the keyword and one
//!   calling convention, `extern "system" fn`, and nothing else this gate
//!   refuses: it registers, through `windows-sys`, the handler Windows calls
//!   when the console closes, its user logs off or the machine shuts down,
//!   which holds the process until the stop has beaconed the audit trail
//!   (R4 audit-ops) — and that handler is a function of the system's calling
//!   convention, defined there. It declares no foreign interface
//!   (`extern "…" { … }`), exports nothing, lays out no type, and is compiled
//!   only on Windows, as the keystore's file is;
//! * `crates/engram-server/src/service.rs` may write the keyword and the same
//!   one calling convention, and nothing else this gate refuses: run as a
//!   Windows service (the owner's decision of 2026-10-17, item 40), the
//!   server hands its main thread to the service control manager's
//!   dispatcher, registers the handler of the manager's controls and says
//!   its state, through `windows-sys` — and the service's main and that
//!   handler are functions of the system's calling convention, defined
//!   there. A service stop asks the stop a termination signal asks, which
//!   beacons the audit trail. Like the console file it declares no foreign
//!   interface, exports nothing, lays out no type, and is compiled only on
//!   Windows;
//! * `crates/engram-server/src/process_memory_windows.rs` and
//!   `crates/engram-server/src/process_memory_macos.rs` may write the keyword
//!   and nothing else this gate refuses: each asks its platform, through its
//!   first-party bindings (`windows-sys` on Windows, `libc` on macOS), how
//!   much memory the system holds against the process, which the memory
//!   governor compares with its ceiling (ledger L-1462), and how much the
//!   process may use, the ceiling's default (ledger L-1463), both of which
//!   Linux reads from files. Each declares no foreign interface of its own,
//!   exports nothing, lays out no type, and is compiled only on its
//!   platform;
//! * `crates/engram-server/src/process_cpus_windows.rs` may write the keyword
//!   and nothing else this gate refuses, as the memory readers may: it asks
//!   Windows, through `windows-sys`, what confines the process to fewer CPUs
//!   than the machine has, its affinity mask and its job object's CPU rate
//!   cap, which the standard library's count reads on Linux and not on
//!   Windows (ledger L-1725), so that the server sizes its engine workers and
//!   its query width to the CPUs it may use. It declares no foreign
//!   interface of its own, exports nothing, lays out no type, and is compiled
//!   only on Windows;
//! * `repr(C)` and `repr(packed)` appear NOWHERE, the C ABI crate included —
//!   which is how "the ABI has no public structs" is a checked fact and not
//!   a convention;
//! * every crate's root forbids `unsafe`, except the C ABI's, which cannot,
//!   the keystore's, which forbids it on every platform but Windows, and the
//!   server's, which forbids it on every platform but Windows and macOS; and
//!   every member's manifest takes the workspace's lints;
//! * every exported function's body is a single call into the guard, whose
//!   arguments do no work, and none is stamped out by a macro.
//!
//! # Why the rule on an export's shape, and how far it goes
//!
//! The guard is what turns a panic into a status. An export that does one
//! thing before calling it — reads a pointer, formats a message — has that
//! one thing outside `catch_unwind`, and a panic there unwinds into C. The
//! rule is on the SHAPE of the body, because "does it do any work outside
//! the guard" is not something a reviewer can be relied on to see in the
//! hundred-and-eighth function.
//!
//! "The body is a call of the guard" is not enough to say that, because a
//! call's ARGUMENTS are evaluated before the call. `guard::status(lookup(x),
//! …)` is one call of the guard, and `lookup` runs outside it. So the
//! arguments are held to shapes that do nothing: the object the call is on
//! is a single name or a literal; the error sink is exactly `unsafe {
//! ErrorOut::new(name) }`, which stores a pointer; and the body is a closure
//! written in place — `|| …` — and not an expression that produces one. And
//! `guard` has to be THE guard: a file that bound that name to something
//! else would satisfy every rule above with none of them meaning anything.
//!
//! # What can compile code in from where this gate does not look
//!
//! A scan of the fence is a scan of files. Four things make a file's text
//! not the code that is compiled, and each is refused or closed:
//!
//! * `#[path = "…"]` compiles a file as a module of another. Refused, but
//!   for a short list of tests that share a support file — each entry
//!   named, and each required to still be there.
//! * `include!` compiles a file's text in place. Refused everywhere.
//!   (`include_str!` and `include_bytes!` yield data, not code.)
//! * A macro writes code no scan reads. In the C ABI crate the macros that
//!   may be invoked and the attributes that may be applied are closed
//!   lists — the language's own and this workspace's two — so no procedural
//!   macro, from whatever dependency, can be applied there; an export
//!   attribute inside ANY macro invocation is refused; no member of the
//!   workspace is itself a procedural macro; and the C ABI crate's
//!   dependencies are a closed list too.
//! * A module this gate never heard of. The C ABI crate's root declares
//!   exactly its two modules, `safe` under `forbid` and `ffi` under its one
//!   waiver.
//!
//! # It reads tokens, not lines
//!
//! The word `unsafe` is in this file dozens of times, and in comments across
//! the tree. The scan runs on the hygiene gate's token stream, in which a
//! comment is nothing and a string is one token, so prose and fixtures are
//! not findings — and the gate proves both directions on every run: each
//! fixture holding forbidden constructs must report exactly those, each for
//! ITS reason, and the same words in comments and strings must report none.

use std::fs;
use std::path::Path;

use crate::GateResult;
use crate::hygiene::{RustToken, matching, rust_tokens};

/// The one directory `unsafe` may be written in.
const FENCE: &str = "crates/engram-capi/src/ffi/";
/// The C ABI's tests: they call it, and calling it is `unsafe`.
const CAPI_TESTS: &str = "crates/engram-capi/tests/";
/// The one file that may waive the lint, for the one module in the fence.
const CAPI_LIB: &str = "crates/engram-capi/src/lib.rs";
/// The C ABI crate's source: where the vocabulary of macros and attributes
/// is closed.
const CAPI_SRC: &str = "crates/engram-capi/src/";
/// The C ABI crate's manifest.
const CAPI_MANIFEST: &str = "crates/engram-capi/Cargo.toml";
/// The one file outside the C ABI that may write the keyword: the
/// keystore's Win32 calls (remediation plan M17, decision D5).
const PLATFORM: &str = "crates/engram-keystore/src/windows.rs";
/// Its crate's root, which waives the lint for it and for nothing else.
const KEYSTORE_LIB: &str = "crates/engram-keystore/src/lib.rs";
/// The server's one Win32 call, and the console handler it registers (R4
/// audit-ops): the keyword, and that handler's calling convention.
const CONSOLE: &str = "crates/engram-server/src/console.rs";
/// The server run as a Windows service (the owner's decision of 2026-10-17,
/// item 40): the dispatcher it hands its main thread to, the handler of the
/// service control manager's controls, and the state it says — the keyword,
/// and the convention of the two functions the manager calls, as the
/// console handler's.
const SERVICE: &str = "crates/engram-server/src/service.rs";
/// Its crate's root, which waives the lint for it, for the service and for
/// the platform readers, and for nothing else.
const SERVER_LIB: &str = "crates/engram-server/src/lib.rs";
/// The server's platform readers: its memory readers (ledgers L-1462 and
/// L-1463), how much memory Windows and macOS hold against the process,
/// which the memory governor compares with its ceiling, and how much the
/// process may use, the ceiling's default; and its CPU reader (ledger
/// L-1725), what confines the process to fewer of Windows' CPUs than the
/// machine has. Each may write the keyword, and nothing else refused
/// outside.
const READERS: [&str; 3] = [
    "crates/engram-server/src/process_cpus_windows.rs",
    "crates/engram-server/src/process_memory_windows.rs",
    "crates/engram-server/src/process_memory_macos.rs",
];

/// What a crate root that forbids `unsafe` everywhere but on some platforms
/// is to hold: that forbid, as it is written, and one waiver for each module
/// compiled only on one of those platforms, `#[cfg(<platform>)]
/// #[allow(unsafe_code)] mod <module>;`.
struct PlatformRoot {
    /// Whose root it is, for the findings.
    owner: &'static str,
    /// The inner attribute that forbids `unsafe` off the platforms.
    forbid: &'static str,
    /// Each waiver: the `cfg` predicate it is under, and the module it is on.
    waivers: &'static [(&'static str, &'static str)],
}

/// The keystore's root: off Windows it forbids `unsafe`, and on Windows it
/// waives the lint for its Win32 calls.
const KEYSTORE_RULE: PlatformRoot = PlatformRoot {
    owner: "the keystore",
    forbid: "#![cfg_attr(not(windows), forbid(unsafe_code))]",
    waivers: &[("windows", "windows")],
};

/// The server's root: off Windows and macOS it forbids `unsafe`; on Windows
/// it waives the lint for the console handler, the CPU reader, the memory
/// reader and the service, and on macOS for the memory reader.
const SERVER_RULE: PlatformRoot = PlatformRoot {
    owner: "the server",
    forbid: "#![cfg_attr(not(any(windows, target_os = \"macos\")), forbid(unsafe_code))]",
    waivers: &[
        ("windows", "console"),
        ("windows", "process_cpus_windows"),
        ("windows", "process_memory_windows"),
        ("target_os = \"macos\"", "process_memory_macos"),
        ("windows", "service"),
    ],
};
/// The one calling convention the console file and the service file may
/// write, on a function they define: the one Windows calls a console
/// handler, a service's main and its control handler with.
const CALLBACK_ABI: &str = "system";

/// The guard's entry points: an export's body is a call of one of these and
/// nothing else.
const GUARDS: &[&str] = &["call", "status", "value"];

/// The `#[path]` attributes there are, each `(file, target)`. Tests of one
/// crate that use another crate's test double or corpus, tests that share a
/// support file of their own crate's tests, and fuzz targets that run the
/// rules a crate's tests hold their seeds to: the target is a `.rs` file
/// under `crates/`, so this scan reads it like any other. A `#[path]`
/// that is not here is refused, and an entry here that is no longer in the
/// tree is a finding — a list of exceptions nobody uses is a list nobody
/// reads.
const PATH_ATTRIBUTES: &[(&str, &str)] = &[
    ("crates/engram-authz/tests/fuzz_seeds.rs", "support/catalogue.rs"),
    ("crates/engram-bao/tests/every_openbao_event_is_declared_and_fires.rs", "support/mock.rs"),
    ("crates/engram-bao/tests/live_openbao.rs", "support/live_bao.rs"),
    ("crates/engram-bao/tests/openbao.rs", "support/mock.rs"),
    ("crates/engram-bao/tests/openbao_is_asked_at_its_own_address_and_nowhere_else.rs", "support/mock.rs"),
    ("crates/engram-blob/tests/fuzz_seeds.rs", "support/decoders.rs"),
    ("crates/engram-blob/tests/hostile.rs", "support/decoders.rs"),
    ("crates/engram-bolt/tests/fuzz_seeds.rs", "support/logon.rs"),
    ("crates/engram-bolt/tests/hostile.rs", "support/bookmark.rs"),
    ("crates/engram-bolt/tests/hostile.rs", "support/logon.rs"),
    (
        "crates/engram-capi/tests/a_c_program_connects_to_an_external_embedding_service.rs",
        "../../engram/tests/support/embed_service.rs",
    ),
    ("crates/engram-crypto/tests/fuzz_seeds.rs", "support/key_row.rs"),
    (
        "crates/engram-embed/tests/a_file_that_is_not_the_model_is_refused_before_anything_is_taken_for_it.rs",
        "support/tiny.rs",
    ),
    ("crates/engram-embed/tests/a_file_that_says_more_than_may_be_is_not_read_to_its_end.rs", "support/tiny.rs"),
    ("crates/engram-embed/tests/a_text_is_cut_into_the_words_the_model_was_taught.rs", "support/tiny.rs"),
    ("crates/engram-embed/tests/a_vector_is_what_a_slow_plain_computation_gives.rs", "support/tiny.rs"),
    ("crates/engram-graph/src/columns.rs", "column_check_steps_tests.rs"),
    ("crates/engram-graph/src/interp.rs", "suffix_demands_tests.rs"),
    ("crates/engram-graph/src/interp/match_paths.rs", "match_paths_clause_tests.rs"),
    ("crates/engram-graph/src/interp/match_paths.rs", "match_paths_walk_tests.rs"),
    ("crates/engram-graph/tests/a_batchs_helpers_read_with_the_sessions_rights.rs", "support/morsel_exec.rs"),
    ("crates/engram-graph/tests/a_cached_column_answers_as_a_walk_under_random_writes.rs", "support/held_commits.rs"),
    ("crates/engram-graph/tests/a_cached_column_answers_as_a_walk_under_random_writes.rs", "support/morsel_exec.rs"),
    (
        "crates/engram-graph/tests/a_column_answers_a_commits_last_write_to_a_member_it_also_relabels.rs",
        "support/held_commits.rs",
    ),
    (
        "crates/engram-graph/tests/a_column_answers_a_commits_last_write_to_a_member_it_also_relabels.rs",
        "support/morsel_exec.rs",
    ),
    (
        "crates/engram-graph/tests/a_column_answers_as_the_records_do_whatever_order_three_commits_step_in.rs",
        "support/held_commits.rs",
    ),
    (
        "crates/engram-graph/tests/a_column_answers_as_the_records_do_whatever_order_three_commits_step_in.rs",
        "support/morsel_exec.rs",
    ),
    (
        "crates/engram-graph/tests/a_column_does_not_bring_back_a_member_a_later_commit_took_away.rs",
        "support/held_commits.rs",
    ),
    (
        "crates/engram-graph/tests/a_column_does_not_bring_back_a_member_a_later_commit_took_away.rs",
        "support/morsel_exec.rs",
    ),
    (
        "crates/engram-graph/tests/a_commit_that_steps_after_a_later_stamped_one_is_counted_on_every_path.rs",
        "support/held_commits.rs",
    ),
    (
        "crates/engram-graph/tests/a_commit_that_steps_after_a_later_stamped_one_is_counted_on_every_path.rs",
        "support/morsel_exec.rs",
    ),
    (
        "crates/engram-graph/tests/a_counter_a_morsel_worker_fires_is_in_its_statements_trace.rs",
        "support/morsel_exec.rs",
    ),
    (
        "crates/engram-graph/tests/a_declared_index_persist_tries_again_what_it_deferred_and_reads_nothing_when_idle.rs",
        "support/governor_sample.rs",
    ),
    ("crates/engram-graph/tests/a_distinct_aggregate_is_charged_for_what_it_keeps.rs", "support/morsel_exec.rs"),
    ("crates/engram-graph/tests/a_draw_is_made_for_each_row_that_asks_it.rs", "support/morsel_exec.rs"),
    ("crates/engram-graph/tests/a_grouping_keeps_only_the_groups_a_distinct_limit_reads.rs", "support/morsel_exec.rs"),
    ("crates/engram-graph/tests/a_heavy_projection_is_evaluated_by_the_workers.rs", "support/morsel_exec.rs"),
    ("crates/engram-graph/tests/a_hops_relationship_properties_are_read_from_one_record.rs", "support/morsel_exec.rs"),
    ("crates/engram-graph/tests/a_hubs_relationships_are_read_across_the_executor.rs", "support/morsel_exec.rs"),
    ("crates/engram-graph/tests/a_hubs_sort_keys_are_read_in_one_gather.rs", "support/morsel_exec.rs"),
    (
        "crates/engram-graph/tests/a_label_or_property_name_reaches_an_index_log_line_only_escaped.rs",
        "support/governor_sample.rs",
    ),
    ("crates/engram-graph/tests/a_limited_path_is_walked_from_its_sought_end.rs", "support/morsel_exec.rs"),
    ("crates/engram-graph/tests/a_loop_over_a_walk_names_its_columns_once.rs", "support/morsel_exec.rs"),
    ("crates/engram-graph/tests/a_note_older_than_what_its_column_folded_is_read_again.rs", "support/held_commits.rs"),
    ("crates/engram-graph/tests/a_note_older_than_what_its_column_folded_is_read_again.rs", "support/morsel_exec.rs"),
    (
        "crates/engram-graph/tests/a_partition_wide_sidecar_an_earlier_build_wrote_is_retired_once_its_labels_files_are_written.rs",
        "support/governor_sample.rs",
    ),
    ("crates/engram-graph/tests/a_path_is_walked_from_the_end_its_where_names_by_id.rs", "support/morsel_exec.rs"),
    (
        "crates/engram-graph/tests/a_phantom_into_a_name_never_used_is_refused_as_into_one_in_use.rs",
        "support/morsel_exec.rs",
    ),
    ("crates/engram-graph/tests/a_reply_tree_walk_runs_mid_path_on_the_pipeline.rs", "support/morsel_exec.rs"),
    ("crates/engram-graph/tests/a_seed_scan_splits_across_morsels.rs", "support/morsel_exec.rs"),
    ("crates/engram-graph/tests/a_seeks_rows_are_read_a_batch_at_a_time.rs", "support/morsel_exec.rs"),
    ("crates/engram-graph/tests/a_stage_aggregates_its_seed_shares_on_the_workers.rs", "support/morsel_exec.rs"),
    ("crates/engram-graph/tests/a_stage_drives_its_continuation_in_parallel.rs", "support/morsel_exec.rs"),
    ("crates/engram-graph/tests/a_stage_folds_its_rows_where_the_workers_make_them.rs", "support/morsel_exec.rs"),
    ("crates/engram-graph/tests/a_stage_folds_its_survivors_on_the_workers.rs", "support/morsel_exec.rs"),
    ("crates/engram-graph/tests/a_statement_counts_what_it_changed_as_neo4j_does.rs", "support/morsel_exec.rs"),
    ("crates/engram-graph/tests/a_statement_streams_its_prefix_before_a_procedure_call.rs", "support/morsel_exec.rs"),
    (
        "crates/engram-graph/tests/a_structure_kept_across_a_commit_that_records_late_answers_as_the_records.rs",
        "support/morsel_exec.rs",
    ),
    (
        "crates/engram-graph/tests/a_top_k_charges_a_shared_value_once_and_lets_it_go_with_its_last_row.rs",
        "support/morsel_exec.rs",
    ),
    ("crates/engram-graph/tests/a_top_k_over_wide_texts_holds_its_rows_and_not_its_label.rs", "support/morsel_exec.rs"),
    ("crates/engram-graph/tests/a_warmed_column_is_given_up_past_the_build_line.rs", "support/governor_sample.rs"),
    ("crates/engram-graph/tests/a_withs_where_filters_after_its_page.rs", "support/morsel_exec.rs"),
    (
        "crates/engram-graph/tests/an_adjacency_table_cut_short_below_a_late_entry_answers_as_the_records.rs",
        "support/morsel_exec.rs",
    ),
    ("crates/engram-graph/tests/an_entry_is_given_to_its_owner_and_no_other.rs", "support/morsel_exec.rs"),
    ("crates/engram-graph/tests/an_existence_test_stops_at_its_first_match.rs", "support/morsel_exec.rs"),
    ("crates/engram-graph/tests/an_unlabelled_end_warms_its_labels_columns.rs", "support/morsel_exec.rs"),
    ("crates/engram-graph/tests/durations_are_summed_and_averaged.rs", "support/morsel_exec.rs"),
    ("crates/engram-graph/tests/parallel_expand.rs", "support/morsel_exec.rs"),
    ("crates/engram-graph/tests/parallel_expand_budget_refuses_early.rs", "support/morsel_exec.rs"),
    ("crates/engram-graph/tests/parallel_fold_is_byte_identical.rs", "support/morsel_exec.rs"),
    ("crates/engram-graph/tests/pipeline_count_fold.rs", "support/morsel_exec.rs"),
    ("crates/engram-graph/tests/reading_another_namespace.rs", "support/morsel_exec.rs"),
    (
        "crates/engram-graph/tests/the_columnar_lane_answers_a_subquery_as_the_general_path_does.rs",
        "support/morsel_exec.rs",
    ),
    ("crates/engram-graph/tests/the_frontier_walk_answers_as_the_enumeration.rs", "support/morsel_exec.rs"),
    ("crates/engram-graph/tests/the_general_matcher_drives_in_parallel.rs", "support/morsel_exec.rs"),
    (
        "crates/engram-graph/tests/two_tenants_on_one_store_answer_exactly_as_each_does_alone.rs",
        "support/isolation_corpora.rs",
    ),
    ("crates/engram-graph/tests/z_bi15_join_parallelism.rs", "support/morsel_exec.rs"),
    ("crates/engram-key/tests/fuzz_seeds.rs", "support/codecs.rs"),
    ("crates/engram-keystore/tests/fuzz_seeds.rs", "support/key_table.rs"),
    ("crates/engram-objstore/tests/fuzz_seeds.rs", "support/beacon.rs"),
    (
        "crates/engram-oidc/tests/an_identity_provider_is_asked_at_its_own_address_and_nowhere_else.rs",
        "support/issuer.rs",
    ),
    ("crates/engram-oidc/tests/every_oidc_event_is_declared_and_fires.rs", "support/issuer.rs"),
    ("crates/engram-oidc/tests/tokens.rs", "support/issuer.rs"),
    ("crates/engram-server/src/built_in.rs", "../../engram-embed/tests/support/tiny.rs"),
    (
        "crates/engram-server/tests/a_close_cancels_what_a_standby_worker_still_runs_when_its_grace_ends.rs",
        "support/sized.rs",
    ),
    (
        "crates/engram-server/tests/a_close_waits_its_grace_for_a_running_statement_and_then_cancels_it.rs",
        "support/sized.rs",
    ),
    (
        "crates/engram-server/tests/a_copy_of_an_openbao_store_opens_elsewhere.rs",
        "../../engram-bao/tests/support/mock.rs",
    ),
    ("crates/engram-server/tests/a_failed_tls_handshake_frees_its_unauthenticated_slot.rs", "support/served.rs"),
    (
        "crates/engram-server/tests/a_join_by_a_correlated_equality_scans_its_label_once_in_and_out_of_a_transaction.rs",
        "support/served.rs",
    ),
    (
        "crates/engram-server/tests/a_key_table_changes_custodian_by_ceremony.rs",
        "../../engram-bao/tests/support/live_bao.rs",
    ),
    (
        "crates/engram-server/tests/a_key_table_changes_custodian_by_ceremony.rs",
        "../../engram-bao/tests/support/mock.rs",
    ),
    (
        "crates/engram-server/tests/a_keystore_backup_is_verified_without_starting_a_server.rs",
        "../../engram-bao/tests/support/mock.rs",
    ),
    (
        "crates/engram-server/tests/a_managed_delete_of_a_node_committed_after_it_began_is_retried_and_applies.rs",
        "support/served.rs",
    ),
    (
        "crates/engram-server/tests/a_raised_message_bound_reaches_no_client_before_its_logon.rs",
        "support/hostile_socket.rs",
    ),
    ("crates/engram-server/tests/a_raised_message_bound_reaches_no_client_before_its_logon.rs", "support/served.rs"),
    ("crates/engram-server/tests/a_server_stopped_and_continued_keeps_its_connections.rs", "support/served.rs"),
    (
        "crates/engram-server/tests/a_shred_is_a_shred_under_either_custodian_over_the_wire.rs",
        "../../engram-bao/tests/support/live_bao.rs",
    ),
    (
        "crates/engram-server/tests/a_shred_is_a_shred_under_either_custodian_over_the_wire.rs",
        "../../engram-bao/tests/support/mock.rs",
    ),
    ("crates/engram-server/tests/a_slow_audit_disk_refuses_no_quiet_tenants_first_record.rs", "support/slow_disk.rs"),
    ("crates/engram-server/tests/a_slow_audit_disk_refuses_no_quiet_tenants_first_record.rs", "support/trail.rs"),
    (
        "crates/engram-server/tests/a_stalled_audit_trail_withholds_each_late_logon_and_names_its_step.rs",
        "support/hostile_socket.rs",
    ),
    (
        "crates/engram-server/tests/a_stalled_audit_trail_withholds_each_late_logon_and_names_its_step.rs",
        "support/served.rs",
    ),
    (
        "crates/engram-server/tests/a_writer_and_a_new_connection_are_answered_while_reads_hold_every_worker.rs",
        "support/sized.rs",
    ),
    ("crates/engram-server/tests/administration_over_the_wire.rs", "support/served.rs"),
    (
        "crates/engram-server/tests/an_unreachable_identity_provider_does_not_stall_the_engine.rs",
        "../../engram-oidc/tests/support/issuer.rs",
    ),
    ("crates/engram-server/tests/column_encryption_over_the_wire.rs", "support/served.rs"),
    (
        "crates/engram-server/tests/custodian_paths_against_a_live_openbao.rs",
        "../../engram-bao/tests/support/live_bao.rs",
    ),
    ("crates/engram-server/tests/explain_and_profile_answer_a_plan_over_the_wire.rs", "support/served.rs"),
    ("crates/engram-server/tests/group_commit_fsyncs.rs", "support/served.rs"),
    ("crates/engram-server/tests/hostile_cases_over_a_socket.rs", "../../engram-oidc/tests/support/issuer.rs"),
    ("crates/engram-server/tests/hostile_cases_over_a_socket.rs", "support/hostile_socket.rs"),
    ("crates/engram-server/tests/hostile_cases_over_a_socket.rs", "support/served.rs"),
    (
        "crates/engram-server/tests/logons_refused_for_capacity_or_an_unavailable_provider_are_recorded_once_per_interval_with_their_count.rs",
        "../../engram-oidc/tests/support/issuer.rs",
    ),
    ("crates/engram-server/tests/maintenance_refresh.rs", "support/served.rs"),
    (
        "crates/engram-server/tests/no_arriving_tenants_record_is_refused_at_ten_thousand_tenants.rs",
        "support/slow_disk.rs",
    ),
    ("crates/engram-server/tests/no_arriving_tenants_record_is_refused_at_ten_thousand_tenants.rs", "support/trail.rs"),
    ("crates/engram-server/tests/no_credential_reaches_any_log_line.rs", "../../engram-oidc/tests/support/issuer.rs"),
    (
        "crates/engram-server/tests/no_tenant_can_stall_or_lock_out_another.rs",
        "../../engram-oidc/tests/support/issuer.rs",
    ),
    (
        "crates/engram-server/tests/one_source_cannot_fill_the_authentication_queue.rs",
        "../../engram-oidc/tests/support/issuer.rs",
    ),
    ("crates/engram-server/tests/openbao_end_to_end.rs", "../../engram-bao/tests/support/live_bao.rs"),
    ("crates/engram-server/tests/openbao_end_to_end.rs", "../../engram-bao/tests/support/mock.rs"),
    ("crates/engram-server/tests/show_constraints_answers_neo4j_5s_columns_over_the_wire.rs", "support/served.rs"),
    ("crates/engram-server/tests/single_sign_on.rs", "../../engram-oidc/tests/support/issuer.rs"),
    ("crates/engram-server/tests/single_sign_on_against_zitadel.rs", "../../engram-oidc/tests/support/zitadel.rs"),
    (
        "crates/engram-server/tests/the_audit_aggregation_arm_is_refused_in_production_and_said_elsewhere.rs",
        "support/audit_wire.rs",
    ),
    (
        "crates/engram-server/tests/the_audit_aggregation_arm_is_refused_in_production_and_said_elsewhere.rs",
        "support/trail.rs",
    ),
    (
        "crates/engram-server/tests/replies_keep_their_order_beside_a_workers_audit_hold.rs",
        "support/audit_wire.rs",
    ),
    (
        "crates/engram-server/tests/the_built_in_embedder_is_off_until_a_folder_is_named.rs",
        "../../engram-embed/tests/support/tiny.rs",
    ),
    ("crates/engram-server/tests/the_hostile_session_cases_hold_over_a_real_socket.rs", "support/hostile_socket.rs"),
    ("crates/engram-server/tests/the_hostile_session_cases_hold_over_a_real_socket.rs", "support/served.rs"),
    ("crates/engram-server/tests/the_realm_share_of_the_workers_has_an_arm_without_it.rs", "support/served.rs"),
    (
        "crates/engram-server/tests/the_release_candidate_serves_a_key_table_the_custodian_change_moved.rs",
        "../../engram-bao/tests/support/mock.rs",
    ),
    ("crates/engram-server/tests/tombstone_compaction_trigger.rs", "support/served.rs"),
    (
        "crates/engram-server/tests/two_tenants_over_bolt_answer_exactly_as_each_does_alone.rs",
        "../../engram-graph/tests/support/isolation_corpora.rs",
    ),
    ("crates/engram-server/tests/what_a_burst_from_one_address_costs_its_session_records.rs", "support/slow_disk.rs"),
    ("crates/engram-server/tests/what_a_burst_from_one_address_costs_its_session_records.rs", "support/trail.rs"),
    ("crates/engram-server/tests/what_a_denial_costs_its_reply.rs", "support/audit_wire.rs"),
    ("crates/engram-server/tests/what_a_refused_logon_costs_its_reply.rs", "support/audit_wire.rs"),
    (
        "crates/engram-server/tests/what_a_session_was_given_is_answered_or_its_connection_closed.rs",
        "support/sized.rs",
    ),
    ("crates/engram-server/tests/what_a_slow_disk_costs_the_audit_shares.rs", "support/slow_disk.rs"),
    ("crates/engram-server/tests/what_a_slow_disk_costs_the_audit_shares.rs", "support/trail.rs"),
    ("crates/engram-server/tests/what_a_stalled_audit_sync_costs_the_replies_beside_it.rs", "support/audit_wire.rs"),
    ("crates/engram-server/tests/what_aggregating_denials_costs_a_denied_statement.rs", "support/audit_wire.rs"),
    ("crates/engram-server/tests/what_an_audited_column_costs_a_statement.rs", "support/audit_wire.rs"),
    ("crates/engram-server/tests/what_m28_costs_a_denial.rs", "support/audit_wire.rs"),
    ("crates/engram-server/tests/what_the_audit_path_costs_a_denial.rs", "support/audit_wire.rs"),
    ("crates/engram-server/tests/what_the_audit_path_costs_a_denial.rs", "support/trail.rs"),
    (
        "crates/engram-server/tests/what_the_authentication_pool_costs_a_logon.rs",
        "../../engram-oidc/tests/support/issuer.rs",
    ),
    ("crates/engram-store/tests/fuzz_seeds.rs", "support/decoders.rs"),
    ("crates/engram-store/tests/hostile.rs", "support/decoders.rs"),
    ("crates/engram-store/tests/what_main_522_sealed_opens_with_its_keys.rs", "support/decoders.rs"),
    (
        "crates/engram/tests/a_closed_database_releases_its_directory_and_keeps_what_was_acknowledged.rs",
        "support/scratch.rs",
    ),
    (
        "crates/engram/tests/a_database_opted_in_to_encryption_keys_its_unique_markers_before_it_serves.rs",
        "support/scratch.rs",
    ),
    ("crates/engram/tests/a_database_whose_at_rest_marker_was_deleted_is_refused.rs", "support/scratch.rs"),
    ("crates/engram/tests/a_database_with_a_log_sink_writes_nothing_to_its_processes_stderr.rs", "support/scratch.rs"),
    ("crates/engram/tests/a_graph_no_session_opens_still_keys_its_unique_markers.rs", "support/scratch.rs"),
    ("crates/engram/tests/a_poisoned_database_answers_nothing_until_it_is_reopened.rs", "support/scratch.rs"),
    ("crates/engram/tests/a_program_backs_its_running_database_up_and_a_close_ends_it.rs", "support/administered.rs"),
    ("crates/engram/tests/a_program_names_databases_and_reads_a_csv_file.rs", "support/administered.rs"),
    ("crates/engram/tests/a_programs_own_embedder_answers_in_process.rs", "../examples/own_embedder.rs"),
    ("crates/engram/tests/a_programs_own_embedder_answers_in_process.rs", "support/scratch.rs"),
    (
        "crates/engram/tests/a_restored_database_beside_its_original_seals_nothing_under_a_key_and_nonce_of_its.rs",
        "support/administered.rs",
    ),
    (
        "crates/engram/tests/a_running_database_is_backed_up_by_its_administrator_in_process.rs",
        "support/administered.rs",
    ),
    (
        "crates/engram/tests/a_sealed_backup_opens_with_the_keys_it_was_taken_under_and_no_others.rs",
        "support/administered.rs",
    ),
    ("crates/engram/tests/a_second_databases_unique_markers_are_keyed_once_its_store_is.rs", "support/scratch.rs"),
    ("crates/engram/tests/a_test_directory_is_cleared_of_what_an_open_put_beside_it.rs", "support/scratch.rs"),
    (
        "crates/engram/tests/a_text_is_embedded_stored_indexed_and_found_with_nothing_beside_the_database.rs",
        "../../engram-embed/tests/support/tiny.rs",
    ),
    (
        "crates/engram/tests/a_text_is_embedded_stored_indexed_and_found_with_nothing_beside_the_database.rs",
        "support/scratch.rs",
    ),
    ("crates/engram/tests/a_vector_of_an_encrypted_text_is_held_to_what_the_text_is.rs", "support/scratch.rs"),
    ("crates/engram/tests/an_algorithm_in_process_is_bounded_stopped_and_kept.rs", "support/scratch.rs"),
    ("crates/engram/tests/an_embedded_database_asks_an_external_embedding_service.rs", "support/embed_service.rs"),
    ("crates/engram/tests/an_embedded_database_asks_an_external_embedding_service.rs", "support/scratch.rs"),
    ("crates/engram/tests/what_a_program_lets_go_of_inside_its_own_embedder_is_let_go_of.rs", "support/scratch.rs"),
    ("fuzz/fuzz_targets/beacon_decode.rs", "../../crates/engram-objstore/tests/support/beacon.rs"),
    ("fuzz/fuzz_targets/blob_decode.rs", "../../crates/engram-blob/tests/support/decoders.rs"),
    ("fuzz/fuzz_targets/bolt_logon.rs", "../../crates/engram-bolt/tests/support/logon.rs"),
    ("fuzz/fuzz_targets/bookmark_open.rs", "../../crates/engram-bolt/tests/support/bookmark.rs"),
    ("fuzz/fuzz_targets/catalogue_row_decode.rs", "../../crates/engram-authz/tests/support/catalogue.rs"),
    ("fuzz/fuzz_targets/key_codecs.rs", "../../crates/engram-key/tests/support/codecs.rs"),
    ("fuzz/fuzz_targets/key_row_decode.rs", "../../crates/engram-crypto/tests/support/key_row.rs"),
    ("fuzz/fuzz_targets/key_table_decode.rs", "../../crates/engram-keystore/tests/support/key_table.rs"),
    ("fuzz/fuzz_targets/log_header_decode.rs", "../../crates/engram-store/tests/support/decoders.rs"),
    ("fuzz/fuzz_targets/paged_decode.rs", "../../crates/engram-store/tests/support/decoders.rs"),
    ("fuzz/fuzz_targets/record_decode.rs", "../../crates/engram-store/tests/support/decoders.rs"),
    ("fuzz/fuzz_targets/sealed_sidecar_open.rs", "../../crates/engram-store/tests/support/decoders.rs"),
    ("fuzz/fuzz_targets/segment_decode.rs", "../../crates/engram-store/tests/support/decoders.rs"),
    ("fuzz/fuzz_targets/wal_replay.rs", "../../crates/engram-store/tests/support/decoders.rs"),
    (
        "crates/engram-graph/tests/an_index_from_an_older_file_is_built_again_and_its_file_with_it.rs",
        "support/older_range_file.rs",
    ),
    ("crates/engram-graph/tests/what_a_start_of_many_indexes_takes.rs", "support/morsel_exec.rs"),
    ("crates/engram-oidc/tests/an_identity_provider_at_localhost_is_asked_on_this_machine.rs", "support/issuer.rs"),
    (
        "crates/engram-server/tests/a_restore_given_keys_takes_no_backup_in_the_clear_unasked.rs",
        "../../engram-bao/tests/support/mock.rs",
    ),
    (
        "crates/engram-server/tests/a_terminated_server_leaves_no_lock_and_restarts_cleanly.rs",
        "../../engram-graph/tests/support/older_range_file.rs",
    ),
];

/// What the C ABI crate may depend on. A dependency is how a procedural
/// macro arrives, and a procedural macro writes code this scan never reads;
/// so a new one is added here, by someone who has looked at what it is.
const CAPI_DEPENDENCIES: &[&str] = &["engram", "engram-bolt", "engram-cypher", "engram-observe", "arc-swap"];
/// And what its tests may: the C compiler's finder, and the tests' TLS
/// harness (crates/engram-test-tls: rustls and rcgen over `ring`, whose one
/// procedural macro is arc-swap's `rustversion`), which every test that
/// serves a database connects through.
const CAPI_DEV_DEPENDENCIES: &[&str] = &["cc", "engram-test-tls"];

/// The attributes the C ABI crate's source may apply: the language's own.
/// Anything else is an attribute macro, and could write anything.
const ATTRIBUTES: &[&str] = &[
    "allow",
    "cfg",
    "deny",
    "derive",
    "doc",
    "expect",
    "forbid",
    "ignore",
    "inline",
    "must_use",
    "non_exhaustive",
    "should_panic",
    "test",
    "unsafe",
    "warn",
];

/// Attributes that have a rule of their own in this gate, in every crate:
/// they are judged by that rule, and not also as "not the language's".
const JUDGED_ELSEWHERE: &[&str] = &["export_name", "link_name", "link_section", "no_mangle", "path", "repr"];

/// The traits it may derive: the standard library's. Any other derive is a
/// procedural macro.
const DERIVES: &[&str] = &["Clone", "Copy", "Debug", "Default", "Eq", "Hash", "Ord", "PartialEq", "PartialOrd"];

/// The macros it may invoke: the standard library's, and the two this
/// workspace's observability crate defines with `macro_rules!`.
const MACROS: &[&str] = &[
    "assert",
    "assert_eq",
    "assert_ne",
    "cfg",
    "compile_error",
    "concat",
    "counted",
    "debug_assert",
    "debug_assert_eq",
    "debug_assert_ne",
    "env",
    "eprintln",
    "format",
    "format_args",
    // Data, not code: a file's text as a string, or its bytes.
    "include_bytes",
    "include_str",
    "matches",
    "panic",
    "println",
    "sometimes",
    "stringify",
    "thread_local",
    "todo",
    "unimplemented",
    "unreachable",
    "vec",
    "write",
    "writeln",
];

/// Words that can stand before `!(`, `![` or `!{` without being a macro's
/// name: `if !(a || b)`.
const KEYWORDS: &[&str] = &[
    "as", "break", "continue", "else", "for", "if", "in", "let", "loop", "match", "move", "mut", "ref", "return",
    "unsafe", "where", "while", "yield",
];

/// Where a file is, as far as the rules go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    /// Anywhere but the places below: nothing is allowed.
    Outside,
    /// The C ABI crate's root: nothing is allowed but its one waiver, and
    /// it declares exactly its two modules.
    CapiLib,
    /// The C ABI crate's source outside the fence: as `Outside`, and its
    /// macros and attributes are from the closed lists.
    CapiSafe,
    /// Inside the fence: `unsafe` is allowed, the exports are held to their
    /// shape, and the macros and attributes are from the closed lists.
    Fence,
    /// The C ABI's tests: `unsafe` and the waiver are allowed.
    Tests,
    /// The keystore's Win32 calls: the keyword is allowed, and nothing else
    /// that is refused outside.
    Platform,
    /// The keystore's root: nothing is allowed but the waiver of
    /// `mod windows`.
    KeystoreLib,
    /// The server's console handler, and the service it runs as: the
    /// keyword is allowed, and an `extern "system" fn`, and nothing else
    /// that is refused outside.
    Console,
    /// The server's platform readers, on Windows and on macOS: the keyword
    /// is allowed, and nothing else that is refused outside.
    Reader,
    /// The server's root: nothing is allowed but the waivers of
    /// `mod console`, `mod service` and the three platform readers.
    ServerLib,
}

impl Place {
    /// Whether the keyword `unsafe` is refused here: everywhere but the
    /// fence, the C ABI's tests and the six platform files — the
    /// keystore's Win32 calls (`windows.rs`), the server's console handler
    /// (`console.rs`) and the service it runs as (`service.rs`), its CPU
    /// reader (`process_cpus_windows.rs`) and its two memory readers
    /// (`process_memory_windows.rs`, `process_memory_macos.rs`).
    fn forbids_unsafe(self) -> bool {
        matches!(self, Place::Outside | Place::CapiLib | Place::CapiSafe | Place::KeystoreLib | Place::ServerLib)
    }

    /// Whether an ABI string and an export are refused here: wherever the
    /// keyword is, and in the six platform files, which call their
    /// platform through its bindings and declare no foreign interface of
    /// their own — but for the one convention of the console handler and of
    /// the service, on the functions those two files define, which the scan
    /// lets through on its own.
    fn forbids_foreign_interface(self) -> bool {
        self.forbids_unsafe() || matches!(self, Place::Platform | Place::Console | Place::Reader)
    }

    /// Whether this is the C ABI crate's own source.
    fn is_capi_source(self) -> bool {
        matches!(self, Place::CapiLib | Place::CapiSafe | Place::Fence)
    }
}

fn place(rel: &str) -> Place {
    if rel.starts_with(FENCE) {
        Place::Fence
    } else if rel.starts_with(CAPI_TESTS) {
        Place::Tests
    } else if rel == CAPI_LIB {
        Place::CapiLib
    } else if rel.starts_with(CAPI_SRC) {
        Place::CapiSafe
    } else if rel == PLATFORM {
        Place::Platform
    } else if rel == KEYSTORE_LIB {
        Place::KeystoreLib
    } else if rel == CONSOLE || rel == SERVICE {
        Place::Console
    } else if READERS.contains(&rel) {
        Place::Reader
    } else if rel == SERVER_LIB {
        Place::ServerLib
    } else {
        Place::Outside
    }
}

type Tokens = [(RustToken, usize)];

fn is_ident(t: Option<&(RustToken, usize)>, word: &str) -> bool {
    matches!(t, Some((RustToken::Ident(w), _)) if w == word)
}

fn ident(t: Option<&(RustToken, usize)>) -> Option<&str> {
    match t {
        Some((RustToken::Ident(w), _)) => Some(w.as_str()),
        _ => None,
    }
}

fn is_punct(t: Option<&(RustToken, usize)>, ch: char) -> bool {
    matches!(t, Some((RustToken::Punct(c), _)) if *c == ch)
}

fn is_open(t: Option<&(RustToken, usize)>) -> bool {
    matches!(t, Some((RustToken::Punct('(' | '[' | '{'), _)))
}

/// Every attribute in `tokens`, as the range of its `[` to its `]`.
fn attributes(tokens: &Tokens) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < tokens.len() {
        if is_punct(tokens.get(i), '#') {
            let open = if is_punct(tokens.get(i + 1), '!') { i + 2 } else { i + 1 };
            if is_punct(tokens.get(open), '[') {
                let close = matching(tokens, open);
                out.push((open, close));
                i = close + 1;
                continue;
            }
        }
        i += 1;
    }
    out
}

/// Whether `word(` … `)` inside `tokens[from..to]` holds any of `inner`.
fn call_holds(tokens: &Tokens, from: usize, to: usize, word: &str, inner: &[&str]) -> bool {
    (from..to).any(|i| {
        if !is_ident(tokens.get(i), word) || !is_punct(tokens.get(i + 1), '(') {
            return false;
        }
        let close = matching(tokens, i + 1).min(to);
        (i + 2..close).any(|j| inner.iter().any(|w| is_ident(tokens.get(j), w)))
    })
}

/// Every macro invocation in `tokens` — `name!(…)`, `name![…]`, `name!{…}`,
/// and `macro_rules! name {…}` — as the index of its name and the range of
/// its delimiters. Whatever is between those delimiters is the macro's to
/// rewrite: this scan reads the tokens, and the compiler compiles whatever
/// the macro makes of them.
fn macro_invocations(tokens: &Tokens) -> Vec<(usize, usize, usize)> {
    let mut out = Vec::new();
    for i in 0..tokens.len() {
        let Some(name) = ident(tokens.get(i)) else {
            continue;
        };
        if KEYWORDS.contains(&name) || !is_punct(tokens.get(i + 1), '!') {
            continue;
        }
        // `macro_rules! name { … }` has the macro's own name before its body.
        let open = if is_open(tokens.get(i + 2)) {
            i + 2
        } else if ident(tokens.get(i + 2)).is_some() && is_open(tokens.get(i + 3)) {
            i + 3
        } else {
            continue;
        };
        out.push((i, open, matching(tokens, open)));
    }
    out
}

/// One finding: the line, the rule's short name, and what to do about it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Finding {
    line: usize,
    rule: &'static str,
    what: String,
}

fn finding(line: usize, rule: &'static str, what: impl Into<String>) -> Finding {
    Finding {
        line,
        rule,
        what: what.into(),
    }
}

/// What one file's exports are: how many, and how many `unsafe` keywords it
/// holds — the gate's reach, as well as its findings.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Seen {
    findings: Vec<Finding>,
    unsafe_keywords: usize,
    exports: usize,
    /// The target of every `#[path]` attribute that was allowed.
    paths: Vec<String>,
}

/// The rules, over one file's text. Pure, so the gate runs it on its own
/// fixtures before it believes what it says about the tree. `paths` is the
/// `#[path]` targets this file may name.
fn scan(text: &str, at: Place, paths: &[&str]) -> Seen {
    let tokens = rust_tokens(text);
    let mut seen = Seen::default();
    let line = |i: usize| tokens.get(i).map_or(0, |t| t.1);

    // ── The keyword, and an ABI string ──────────────────────────────────
    for i in 0..tokens.len() {
        if is_ident(tokens.get(i), "unsafe") {
            seen.unsafe_keywords += 1;
            if at.forbids_unsafe() {
                seen.findings.push(finding(
                    line(i),
                    "unsafe",
                    "the keyword `unsafe`: it is written only under crates/engram-capi/src/ffi/, in \
                     crates/engram-keystore/src/windows.rs, in crates/engram-server/src/console.rs and \
                     service.rs, and in the server's platform readers, \
                     crates/engram-server/src/process_cpus_windows.rs, process_memory_windows.rs and \
                     process_memory_macos.rs",
                ));
            }
        }
        // The console handler's own convention, on a function defined there.
        let callback = at == Place::Console
            && matches!(tokens.get(i + 1), Some((RustToken::Str(abi), _)) if abi == CALLBACK_ABI)
            && is_ident(tokens.get(i + 2), "fn");
        if is_ident(tokens.get(i), "extern")
            && matches!(tokens.get(i + 1), Some((RustToken::Str(_), _)))
            && !callback
            && at.forbids_foreign_interface()
        {
            seen.findings.push(finding(
                line(i),
                "extern-abi",
                "an `extern \"…\"` ABI: a foreign interface is declared only under crates/engram-capi/src/ffi/",
            ));
        }
        // `include!` compiles another file's text here, where no scan of
        // THIS file sees it.
        if is_ident(tokens.get(i), "include") && is_punct(tokens.get(i + 1), '!') && is_open(tokens.get(i + 2)) {
            seen.findings.push(finding(
                line(i),
                "include",
                "`include!`: it compiles another file's text in place, and that text is read by no rule that \
                 reads this file. Make it a module",
            ));
        }
    }

    // ── Macros: what may be invoked in the C ABI crate ──────────────────
    let macros = macro_invocations(&tokens);
    if at.is_capi_source() {
        for (name, _, _) in &macros {
            let Some(word) = ident(tokens.get(*name)) else {
                continue;
            };
            if !MACROS.contains(&word) {
                seen.findings.push(finding(
                    line(*name),
                    "foreign-macro",
                    format!(
                        "the macro `{word}!`: the C ABI crate invokes only the standard library's macros and \
                         `counted!` and `sometimes!` — a macro writes code this gate does not read, and one \
                         from a dependency may be procedural. Write it out, or add the macro to this gate's \
                         list once it is known to be neither"
                    ),
                ));
            }
        }
    }

    // ── Attributes ──────────────────────────────────────────────────────
    for (open, close) in attributes(&tokens) {
        let head = ident(tokens.get(open + 1)).unwrap_or("");
        let exports = (open + 1..close).any(|i| is_ident(tokens.get(i), "no_mangle") || is_ident(tokens.get(i), "export_name"));
        for i in open + 1..close {
            match ident(tokens.get(i)) {
                Some(word @ ("no_mangle" | "export_name")) if at.forbids_foreign_interface() => {
                    seen.findings.push(finding(
                        line(i),
                        if word == "no_mangle" { "no_mangle" } else { "export_name" },
                        format!(
                            "the attribute `{word}`: a symbol is exported only under crates/engram-capi/src/ffi/"
                        ),
                    ));
                }
                Some(word @ ("link_section" | "link_name")) => {
                    seen.findings.push(finding(
                        line(i),
                        if word == "link_section" { "link_section" } else { "link_name" },
                        format!(
                            "the attribute `{word}`: no symbol's section or link name is set by hand, anywhere — \
                             a section is how code is run at load, and a link name is an export by another word"
                        ),
                    ));
                }
                _ => {}
            }
        }
        // `repr(C)` and `repr(packed)`: nowhere at all.
        if call_holds(&tokens, open, close, "repr", &["C", "packed"]) {
            seen.findings.push(finding(
                line(open),
                "repr",
                "`repr(C)` or `repr(packed)`: no type's layout is part of any interface here — the C ABI has \
                 no public structs, and this is how that is checked",
            ));
        }
        // The lint is waived in two places only.
        if call_holds(&tokens, open, close, "allow", &["unsafe_code"])
            || call_holds(&tokens, open, close, "expect", &["unsafe_code"])
        {
            match at {
                Place::Tests => {}
                Place::CapiLib | Place::KeystoreLib | Place::ServerLib => {
                    // Exactly `#[allow(unsafe_code)] pub mod ffi;`, or
                    // `#[cfg(windows)] #[allow(unsafe_code)] mod windows;`
                    // (in the server, `mod console;`, `mod service;` and
                    // its platform readers') — checked as a whole below;
                    // counted here.
                }
                Place::Outside
                | Place::CapiSafe
                | Place::Fence
                | Place::Platform
                | Place::Console
                | Place::Reader => seen.findings.push(finding(
                    line(open),
                    "allow-unsafe-code",
                    "the `unsafe_code` lint is waived here: only crates/engram-capi/src/lib.rs may, for `mod ffi`, \
                     crates/engram-keystore/src/lib.rs for `mod windows`, crates/engram-server/src/lib.rs for \
                     `mod console`, `mod service` and the platform readers `mod process_cpus_windows`, `mod \
                     process_memory_windows` and `mod process_memory_macos`, and a test of the C ABI for itself",
                )),
            }
        }
        // `#[path]`: the module is some other file.
        if head == "path" {
            let target = match tokens.get(open + 3) {
                Some((RustToken::Str(target), _)) => target.clone(),
                _ => String::new(),
            };
            if paths.contains(&target.as_str()) {
                seen.paths.push(target);
            } else {
                seen.findings.push(finding(
                    line(open),
                    "path-attribute",
                    format!(
                        "`#[path = \"{target}\"]`: it compiles some other file as this module, and every rule \
                         here is about where a file IS. The few tests that share a support file this way are \
                         listed in this gate, each with its target"
                    ),
                ));
            }
        }
        // The C ABI crate's attributes are the language's own.
        if at.is_capi_source() && !JUDGED_ELSEWHERE.contains(&head) {
            if !ATTRIBUTES.contains(&head) {
                seen.findings.push(finding(
                    line(open),
                    "foreign-attribute",
                    format!(
                        "the attribute `#[{head}…]`: the C ABI crate applies only the language's own attributes \
                         — any other is an attribute macro, which can write `unsafe` and exports this gate \
                         never reads. (`cfg_attr` is not on the list either: it can apply anything.)"
                    ),
                ));
            } else if head == "unsafe" && !exports {
                seen.findings.push(finding(
                    line(open),
                    "foreign-attribute",
                    "an `#[unsafe(…)]` attribute that is not `#[unsafe(no_mangle)]`: the one unsafe attribute \
                     this crate has is the one on its exports",
                ));
            } else if head == "derive" {
                for i in open + 2..close {
                    if let Some(derived) = ident(tokens.get(i)) {
                        if !DERIVES.contains(&derived) {
                            seen.findings.push(finding(
                                line(i),
                                "foreign-derive",
                                format!(
                                    "`derive({derived})`: the C ABI crate derives only the standard library's \
                                     traits — any other derive is a procedural macro"
                                ),
                            ));
                        }
                    }
                }
            }
        }
        // An export: its attribute, its place, and its shape.
        if exports {
            seen.exports += 1;
            if matches!(at, Place::Fence | Place::Tests) {
                if macros.iter().any(|(_, from, to)| *from < open && close < *to) {
                    seen.findings.push(finding(
                        line(open),
                        "export-in-macro",
                        "an export inside a macro invocation: exports are written out longhand, where this gate \
                         and the header's can read their bodies and their documentation. What a macro is \
                         handed is not what is compiled",
                    ));
                } else if let Err((rule, why)) = export_shape(&tokens, open, close) {
                    seen.findings.push(finding(line(open), rule, why));
                }
            }
        }
    }

    // ── A file with exports: `guard` is the guard ───────────────────────
    if seen.exports > 0 && matches!(at, Place::Fence | Place::Tests) {
        seen.findings.extend(guard_bindings(&tokens));
    }

    // ── The C ABI crate's root: its two modules, and its one waiver ─────
    if at == Place::CapiLib {
        let waivers = attributes(&tokens)
            .into_iter()
            .filter(|(open, close)| {
                call_holds(&tokens, *open, *close, "allow", &["unsafe_code"])
                    || call_holds(&tokens, *open, *close, "expect", &["unsafe_code"])
            })
            .collect::<Vec<_>>();
        let on_ffi = |close: usize| {
            is_ident(tokens.get(close + 1), "pub")
                && is_ident(tokens.get(close + 2), "mod")
                && is_ident(tokens.get(close + 3), "ffi")
                && is_punct(tokens.get(close + 4), ';')
        };
        match waivers.as_slice() {
            [(_, close)] if on_ffi(*close) => {}
            [] => seen.findings.push(finding(
                1,
                "allow-unsafe-code",
                "no `#[allow(unsafe_code)] pub mod ffi;`: the fence's one waiver is gone, or is written another \
                 way than this gate reads",
            )),
            _ => seen.findings.push(finding(
                waivers.first().map_or(1, |(open, _)| line(*open)),
                "allow-unsafe-code",
                "the `unsafe_code` lint is waived other than by the one `#[allow(unsafe_code)] pub mod ffi;`",
            )),
        }
        let forbids_safe = attributes(&tokens).into_iter().any(|(open, close)| {
            call_holds(&tokens, open, close, "forbid", &["unsafe_code"])
                && is_ident(tokens.get(close + 1), "mod")
                && is_ident(tokens.get(close + 2), "safe")
                && is_punct(tokens.get(close + 3), ';')
        });
        if !forbids_safe {
            seen.findings.push(finding(
                1,
                "forbid-root",
                "no `#[forbid(unsafe_code)] mod safe;`: everything that is not a pointer is to be compiled under \
                 forbid",
            ));
        }
        // Exactly those two modules. A third — declared here, or written
        // inline — is code under neither the forbid nor the fence's rules.
        for i in 0..tokens.len() {
            if is_ident(tokens.get(i), "mod")
                && !is_ident(tokens.get(i + 1), "safe")
                && !is_ident(tokens.get(i + 1), "ffi")
            {
                seen.findings.push(finding(
                    line(i),
                    "lib-modules",
                    format!(
                        "`mod {}` in the C ABI crate's root: it declares exactly `mod safe;`, under forbid, and \
                         `pub mod ffi;`, under the fence's one waiver. Everything else goes inside one of them",
                        ident(tokens.get(i + 1)).unwrap_or("?")
                    ),
                ));
            }
        }
    }
    // ── The keystore's and the server's roots: each waiver, on what, where ─
    let platform_root = match at {
        Place::KeystoreLib => Some(&KEYSTORE_RULE),
        Place::ServerLib => Some(&SERVER_RULE),
        _ => None,
    };
    if let Some(rule) = platform_root {
        seen.findings.extend(platform_root_findings(&tokens, rule));
    }
    seen.findings.sort_by_key(|f| f.line);
    seen
}

/// The tokens of `text`, without the lines they are on.
fn token_kinds(text: &str) -> Vec<RustToken> {
    rust_tokens(text).into_iter().map(|(t, _)| t).collect()
}

/// Whether `tokens` holds `want`, token for token, starting at `at`.
fn holds_at(tokens: &Tokens, at: usize, want: &[RustToken]) -> bool {
    tokens.get(at..at + want.len()).is_some_and(|got| got.iter().map(|(t, _)| t).eq(want.iter()))
}

/// What is wrong with a crate root that forbids `unsafe` everywhere but on
/// some platforms, held to `rule`: each waiver it expects is there once, on
/// its module and under its platform's `cfg`; nothing else is waived; and the
/// root holds its forbid, exactly as written.
///
/// A waiver that is not one the rule expects is refused at its own line,
/// and then a waiver missing is not said as well: the refused one may be it,
/// written another way.
fn platform_root_findings(tokens: &Tokens, rule: &PlatformRoot) -> Vec<Finding> {
    let line = |i: usize| tokens.get(i).map_or(0, |t| t.1);
    let mut out = Vec::new();
    let expected: Vec<(Vec<RustToken>, &str)> = rule
        .waivers
        .iter()
        .map(|(platform, module)| (token_kinds(&format!("#[cfg({platform})]")), *module))
        .collect();
    let mut found = vec![0usize; expected.len()];
    let waivers = attributes(tokens).into_iter().filter(|(open, close)| {
        call_holds(tokens, *open, *close, "allow", &["unsafe_code"])
            || call_holds(tokens, *open, *close, "expect", &["unsafe_code"])
    });
    for (open, close) in waivers {
        // `#[cfg(<platform>)]` just before the waiver's own `#`, and
        // `mod <module>;` just after its `]`.
        let which = expected.iter().position(|(cfg, module)| {
            open > cfg.len()
                && holds_at(tokens, open - 1 - cfg.len(), cfg)
                && is_ident(tokens.get(close + 1), "mod")
                && is_ident(tokens.get(close + 2), module)
                && is_punct(tokens.get(close + 3), ';')
        });
        match which {
            Some(k) if found[k] == 0 => found[k] = 1,
            _ => out.push(finding(
                line(open),
                "allow-unsafe-code",
                format!(
                    "the `unsafe_code` lint is waived other than by {}'s {}: {}",
                    rule.owner,
                    if expected.len() == 1 { "one waiver" } else { "waivers" },
                    rule.waivers
                        .iter()
                        .map(|(platform, module)| format!("`#[cfg({platform})] #[allow(unsafe_code)] mod {module};`"))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            )),
        }
    }
    if out.is_empty() {
        for ((platform, module), seen) in rule.waivers.iter().zip(&found) {
            if *seen == 0 {
                out.push(finding(
                    1,
                    "allow-unsafe-code",
                    format!(
                        "no `#[cfg({platform})] #[allow(unsafe_code)] mod {module};`: {}'s waiver for it is gone, \
                         or is written another way than this gate reads",
                        rule.owner
                    ),
                ));
            }
        }
    }
    // Everywhere but those platforms the root forbids it outright.
    let forbid = token_kinds(rule.forbid);
    if !(0..tokens.len()).any(|i| holds_at(tokens, i, &forbid)) {
        out.push(finding(
            1,
            "forbid-root",
            format!(
                "no `{}`: everywhere but the platforms its waivers are for, {} is to be compiled under forbid",
                rule.forbid, rule.owner
            ),
        ));
    }
    out
}

/// What is wrong with how a file that holds exports binds the name `guard`.
///
/// Every export's body is `guard::call(…)`, and that says something only if
/// `guard` is `crate::safe::guard`. A file that imported another module
/// under that name, or defined one, would pass the shape rule with exports
/// that are guarded by nothing.
fn guard_bindings(tokens: &Tokens) -> Vec<Finding> {
    let line = |i: usize| tokens.get(i).map_or(0, |t| t.1);
    let mut out = Vec::new();
    let mut imported = false;
    for i in 0..tokens.len() {
        if !is_ident(tokens.get(i), "guard") {
            continue;
        }
        // `guard::…`: a use of the name, not a binding of it.
        if is_punct(tokens.get(i + 1), ':') && is_punct(tokens.get(i + 2), ':') {
            continue;
        }
        // The statement it is in, back to the `;` or the `}` before it.
        let start = (0..i)
            .rev()
            .find(|&j| is_punct(tokens.get(j), ';') || is_punct(tokens.get(j), '}'))
            .map_or(0, |j| j + 1);
        let in_use = (start..i).any(|j| is_ident(tokens.get(j), "use"));
        if in_use {
            // `use crate::safe::guard;` or `use crate::safe::{…, guard, …};`
            // — the name itself, one level into `crate::safe`.
            let from = (start..i).find(|&j| is_ident(tokens.get(j), "use")).unwrap_or(start);
            let prefix = is_ident(tokens.get(from + 1), "crate")
                && is_punct(tokens.get(from + 2), ':')
                && is_punct(tokens.get(from + 3), ':')
                && is_ident(tokens.get(from + 4), "safe")
                && is_punct(tokens.get(from + 5), ':')
                && is_punct(tokens.get(from + 6), ':');
            let direct = prefix && i == from + 7;
            let braces = (from + 7..i).filter(|&j| is_punct(tokens.get(j), '{')).count();
            let closed = (from + 7..i).filter(|&j| is_punct(tokens.get(j), '}')).count();
            let listed = prefix
                && is_punct(tokens.get(from + 7), '{')
                && braces == 1
                && closed == 0
                && (is_punct(tokens.get(i - 1), '{') || is_punct(tokens.get(i - 1), ','));
            let plain = is_punct(tokens.get(i + 1), ',') || is_punct(tokens.get(i + 1), '}') || is_punct(tokens.get(i + 1), ';');
            if (direct || listed) && plain {
                imported = true;
            } else {
                out.push(finding(
                    line(i),
                    "guard-binding",
                    "the name `guard` is imported other than as `crate::safe::guard`: every export's body is a \
                     call of `guard::…`, and that means something only if `guard` is the guard",
                ));
            }
            continue;
        }
        if matches!(
            ident(tokens.get(i.wrapping_sub(1))),
            Some("as" | "mod" | "fn" | "let" | "mut" | "static" | "const" | "struct" | "enum" | "type" | "trait" | "union")
        ) {
            out.push(finding(
                line(i),
                "guard-binding",
                "the name `guard` is defined in a file of exports: every export's body is a call of `guard::…`, \
                 and that means something only if `guard` is `crate::safe::guard`",
            ));
        }
    }
    // Said only when nothing more specific was: a file that imports the
    // name from the wrong place has been told so already.
    if !imported && out.is_empty() {
        out.push(finding(
            1,
            "guard-binding",
            "a file of exports with no `use crate::safe::guard` (alone, or in one `use crate::safe::{…}`): what \
             its exports call as `guard::…` is not known to be the guard",
        ));
    }
    out
}

/// The top-level arguments of the call whose `(` is at `open`, as token
/// ranges. A closure's body, a block and a nested call are each inside
/// their own brackets, so a comma in one does not split it.
fn arguments(tokens: &Tokens, open: usize) -> Vec<(usize, usize)> {
    let close = matching(tokens, open);
    let mut out = Vec::new();
    let mut start = open + 1;
    let mut i = open + 1;
    while i < close {
        if is_open(tokens.get(i)) {
            i = matching(tokens, i) + 1;
            continue;
        }
        if is_punct(tokens.get(i), ',') {
            out.push((start, i));
            start = i + 1;
        }
        i += 1;
    }
    if start < close {
        out.push((start, close));
    }
    out
}

/// Whether the export whose attribute is `tokens[open..=close]` is
/// `#[unsafe(no_mangle)] pub unsafe extern "C" fn name(…) -> T { guard::…(…) }`
/// with arguments that do nothing. On refusal: the rule broken, and why.
fn export_shape(tokens: &Tokens, open: usize, close: usize) -> Result<(), (&'static str, String)> {
    let exact = close == open + 5
        && is_ident(tokens.get(open + 1), "unsafe")
        && is_punct(tokens.get(open + 2), '(')
        && is_ident(tokens.get(open + 3), "no_mangle")
        && is_punct(tokens.get(open + 4), ')');
    if !exact {
        return Err((
            "export-attribute",
            "an export's attribute is written `#[unsafe(no_mangle)]`, and this one is not: under another \
             spelling, or another name, the header's scan does not see it"
                .into(),
        ));
    }
    // Further attributes may sit between it and the item.
    let mut i = close + 1;
    while is_punct(tokens.get(i), '#') && is_punct(tokens.get(i + 1), '[') {
        i = matching(tokens, i + 1) + 1;
    }
    let header = is_ident(tokens.get(i), "pub")
        && is_ident(tokens.get(i + 1), "unsafe")
        && is_ident(tokens.get(i + 2), "extern")
        && matches!(tokens.get(i + 3), Some((RustToken::Str(abi), _)) if abi == "C")
        && is_ident(tokens.get(i + 4), "fn");
    let Some(name) = ident(tokens.get(i + 5)).filter(|_| header) else {
        return Err((
            "export-signature",
            "an export is `pub unsafe extern \"C\" fn name(…)`, and this one is not".into(),
        ));
    };
    if !is_punct(tokens.get(i + 6), '(') {
        return Err(("export-signature", format!("export `{name}` has no parameter list where one belongs")));
    }
    let params_end = matching(tokens, i + 6);
    // Past the return type to the body.
    let Some(body_open) = (params_end + 1..tokens.len()).find(|&j| is_punct(tokens.get(j), '{')) else {
        return Err(("export-signature", format!("export `{name}` has no body")));
    };
    let body_close = matching(tokens, body_open);
    let entry = ident(tokens.get(body_open + 4)).filter(|f| GUARDS.contains(f));
    let guarded = is_ident(tokens.get(body_open + 1), "guard")
        && is_punct(tokens.get(body_open + 2), ':')
        && is_punct(tokens.get(body_open + 3), ':')
        && is_punct(tokens.get(body_open + 5), '(');
    let Some(entry) = entry.filter(|_| guarded) else {
        return Err((
            "export-unguarded",
            format!(
                "export `{name}` does not begin with `guard::call(`, `guard::status(` or `guard::value(`: \
                 whatever it does first is outside the guard, and a panic there unwinds into C"
            ),
        ));
    };
    let call_open = body_open + 5;
    if matching(tokens, call_open) + 1 != body_close {
        return Err((
            "export-trailing",
            format!("export `{name}` does something after its guarded call: its body is that call and nothing else"),
        ));
    }

    // The arguments are evaluated BEFORE the guard is entered. Each must be
    // of a shape that does nothing.
    let arguments = arguments(tokens, call_open);
    let (Some(first), Some(last)) = (arguments.first(), arguments.last()) else {
        return Err(("export-closure", format!("export `{name}` calls the guard with no body")));
    };
    // The object the call is on: a name, or a literal — which the token
    // stream holds as nothing at all.
    let named = first.1 == first.0 + 1 && ident(tokens.get(first.0)).is_some_and(|w| !KEYWORDS.contains(&w));
    if !(named || first.1 == first.0) {
        return Err((
            "export-first-argument",
            format!(
                "export `{name}` passes the guard something other than a name or a literal as its first \
                 argument: an argument is evaluated before the guard is entered, so whatever that does is \
                 outside it"
            ),
        ));
    }
    if entry == "call" {
        // The error sink: exactly `unsafe { ErrorOut::new(name) }`.
        let sink = arguments.get(1).copied().unwrap_or((0, 0));
        let s = sink.0;
        let exact = sink.1 == s + 10
            && is_ident(tokens.get(s), "unsafe")
            && is_punct(tokens.get(s + 1), '{')
            && is_ident(tokens.get(s + 2), "ErrorOut")
            && is_punct(tokens.get(s + 3), ':')
            && is_punct(tokens.get(s + 4), ':')
            && is_ident(tokens.get(s + 5), "new")
            && is_punct(tokens.get(s + 6), '(')
            && ident(tokens.get(s + 7)).is_some()
            && is_punct(tokens.get(s + 8), ')')
            && is_punct(tokens.get(s + 9), '}');
        if !exact || arguments.len() != 3 {
            return Err((
                "export-error-argument",
                format!(
                    "export `{name}` passes `guard::call` something other than `unsafe {{ ErrorOut::new(name) \
                     }}` as its error sink: that expression stores a pointer and does nothing else, and \
                     anything more would run outside the guard"
                ),
            ));
        }
    } else if arguments.len() != 2 {
        return Err((
            "export-closure",
            format!("export `{name}` calls `guard::{entry}` with {} argument(s): it takes two", arguments.len()),
        ));
    }
    // The body: a closure written in place.
    let b = if is_ident(tokens.get(last.0), "move") { last.0 + 1 } else { last.0 };
    if !(is_punct(tokens.get(b), '|') && is_punct(tokens.get(b + 1), '|')) {
        return Err((
            "export-closure",
            format!(
                "export `{name}` passes the guard something other than a closure written in place (`|| …`) as \
                 its body: an expression that PRODUCES the closure runs before the guard is entered"
            ),
        ));
    }
    Ok(())
}

/// Whether a crate root forbids `unsafe`: an inner attribute
/// `#![forbid(… unsafe_code …)]`.
fn forbids_unsafe(text: &str) -> bool {
    let tokens = rust_tokens(text);
    (0..tokens.len()).any(|i| {
        is_punct(tokens.get(i), '#')
            && is_punct(tokens.get(i + 1), '!')
            && is_punct(tokens.get(i + 2), '[')
            && call_holds(&tokens, i + 2, matching(&tokens, i + 2), "forbid", &["unsafe_code"])
    })
}

/// A manifest's tables: each `[name]` and the keys under it. Enough of TOML
/// for what is asked of a manifest here, and no more: a key is what is left
/// of the first `=` or `.` on its line.
fn tables(manifest: &str) -> Vec<(String, Vec<(String, String)>)> {
    let mut out: Vec<(String, Vec<(String, String)>)> = vec![(String::new(), Vec::new())];
    for raw in manifest.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            out.push((name.trim_matches(['[', ']']).trim().to_string(), Vec::new()));
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            if let Some(table) = out.last_mut() {
                table.1.push((key.trim().to_string(), value.trim().to_string()));
            }
        }
    }
    out
}

/// What is wrong with a member's manifest: the rule, and why.
///
/// * It takes the workspace's lints. The workspace denies `unsafe_code`, and
///   a member that left `[lints]` out would be under no lint at all.
/// * It is not a procedural macro: one in this workspace could write code
///   into any member that no scan of that member reads.
/// * The C ABI crate's dependencies are the ones this gate lists.
fn manifest_findings(manifest: &str, is_capi: bool) -> Vec<(&'static str, String)> {
    let tables = tables(manifest);
    let mut out = Vec::new();
    let lints = tables.iter().find(|(name, _)| name == "lints");
    if !lints.is_some_and(|(_, keys)| keys.iter().any(|(k, v)| k == "workspace" && v == "true")) {
        out.push((
            "lints-table",
            "no `[lints] workspace = true`: the member is not under the workspace's lints, which is where \
             `unsafe_code` is denied"
                .to_string(),
        ));
    }
    for (name, keys) in &tables {
        if keys.iter().any(|(k, v)| k == "proc-macro" && v == "true") {
            out.push((
                "proc-macro",
                format!(
                    "`proc-macro = true` under `[{name}]`: a procedural macro in this workspace writes code \
                     into whichever member uses it, where no scan of that member reads it"
                ),
            ));
        }
        if !is_capi || !name.contains("dependencies") {
            continue;
        }
        let allowed: &[&str] = match name.as_str() {
            "dependencies" => CAPI_DEPENDENCIES,
            "dev-dependencies" => CAPI_DEV_DEPENDENCIES,
            _ => &[],
        };
        for (key, _) in keys {
            // `engram.workspace` and `engram` are the same dependency.
            let dependency = key.split('.').next().unwrap_or(key).trim_matches('"');
            if !allowed.contains(&dependency) {
                out.push((
                    "capi-dependency",
                    format!(
                        "`{dependency}` under `[{name}]`: the C ABI crate's dependencies are a closed list in \
                         this gate — a dependency is how a procedural macro arrives. Add it there once it is \
                         known what it is"
                    ),
                ));
            }
        }
    }
    out
}

// ─── Fixtures ───────────────────────────────────────────────────────────────

/// One of each forbidden construct, each on a line of its own, among code
/// that is none.
const VIOLATIONS: &str = r##"fn plain() -> u32 { 1 }
unsafe fn a() {}
fn b() { unsafe { a() } }
extern "C" fn c() {}
#[no_mangle]
fn d() {}
#[export_name = "e"]
fn e() {}
#[link_section = ".f"]
static F: u8 = 0;
#[link_name = "g"]
fn g() {}
#[repr(C)]
struct H(u8);
#[repr(packed)]
struct I(u8);
#[allow(unsafe_code)]
mod j {}
#[expect(unsafe_code)]
mod k {}
#[cfg_attr(feature = "x", allow(dead_code, unsafe_code))]
mod l {}
#[path = "elsewhere.rs"]
mod m;
include!("generated.rs");
"##;

/// What the scan must say about [`VIOLATIONS`] outside the fence: the line
/// and the rule of each, and nothing else.
const VIOLATIONS_FOUND: &[(usize, &str)] = &[
    (2, "unsafe"),
    (3, "unsafe"),
    (4, "extern-abi"),
    (5, "no_mangle"),
    (7, "export_name"),
    (9, "link_section"),
    (11, "link_name"),
    (13, "repr"),
    (15, "repr"),
    (17, "allow-unsafe-code"),
    (19, "allow-unsafe-code"),
    (21, "allow-unsafe-code"),
    (23, "path-attribute"),
    (25, "include"),
];

/// What it must still say about the same fixture INSIDE the fence, where
/// the keyword and an ABI are allowed: everything that is refused
/// everywhere, and the two exports, each for not being written as one.
const VIOLATIONS_FENCED: &[(usize, &str)] = &[
    (5, "export-attribute"),
    (7, "export-attribute"),
    (9, "link_section"),
    (11, "link_name"),
    (13, "repr"),
    (15, "repr"),
    (17, "allow-unsafe-code"),
    (19, "allow-unsafe-code"),
    (21, "allow-unsafe-code"),
    // `cfg_attr` can apply anything, so the C ABI crate does not use it.
    (21, "foreign-attribute"),
    (23, "path-attribute"),
    // `include!` is refused for itself, and is no macro of the list.
    (25, "foreign-macro"),
    (25, "include"),
];

/// The same words where they are not code: comments, doc comments, strings,
/// raw strings, and identifiers that only contain them.
const INNOCENT: &str = r###"//! This crate has no `unsafe`, no `extern "C"`, no #[no_mangle].
// unsafe { } and #[repr(C)] and #[allow(unsafe_code)] in a comment.
/* extern "C" fn x(); #[link_name = "y"] #[export_name = "z"] include!("w") */
#![forbid(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn)]
/// `#[link_section = ".x"]` and `#[path = "p.rs"]` in a doc comment.
fn words() -> [&'static str; 5] {
    let unsafe_code = "unsafe extern \"C\" #[no_mangle] repr(C)";
    let raw = r#"#[repr(packed)] unsafe impl Send for X {} include!("x.rs")"#;
    let not_unsafe = "allow(unsafe_code)";
    let path = "#[path = \"elsewhere.rs\"] mod m;";
    [unsafe_code, raw, not_unsafe, path, "extern"]
}
extern crate alloc;
#[repr(u8)]
enum Kind { A = 1 }
#[repr(transparent)]
struct Wrapped(u8);
const DATA: &str = include_str!("data.json");
fn negated(a: bool, b: bool) -> bool { if !(a || b) { return !(a); } matches!(a, true) }
"###;

/// The keystore's root as it is to be written: forbidden off Windows, and
/// the one module waived on it.
const KEYSTORE_ROOT: &str = "#![cfg_attr(not(windows), forbid(unsafe_code))]\n\
pub mod table;\n\
#[cfg(windows)]\n\
#[allow(unsafe_code)]\n\
mod windows;\n";

/// The same root with a second waiver, on line 7: refused, at it.
const KEYSTORE_ROOT_TWO_WAIVERS: &str = "#![cfg_attr(not(windows), forbid(unsafe_code))]\n\
pub mod table;\n\
#[cfg(windows)]\n\
#[allow(unsafe_code)]\n\
mod windows;\n\
#[cfg(windows)]\n\
#[allow(unsafe_code)]\n\
mod more;\n";

/// The server's root as it is to be written: forbidden off Windows and
/// macOS, the console module, the Windows memory reader, the service and the
/// CPU reader waived on Windows, and the macOS memory reader on macOS.
const SERVER_ROOT: &str = "#![cfg_attr(not(any(windows, target_os = \"macos\")), forbid(unsafe_code))]\n\
pub mod config;\n\
#[cfg(windows)]\n\
#[allow(unsafe_code)]\n\
mod console;\n\
#[cfg(target_os = \"macos\")]\n\
#[allow(unsafe_code)]\n\
mod process_memory_macos;\n\
#[cfg(windows)]\n\
#[allow(unsafe_code)]\n\
mod process_memory_windows;\n\
#[cfg(windows)]\n\
#[allow(unsafe_code)]\n\
mod service;\n\
#[cfg(windows)]\n\
#[allow(unsafe_code)]\n\
mod process_cpus_windows;\n";

/// The same root with the keystore's module waived in place of the
/// console's: refused, at the waiver.
const SERVER_ROOT_OTHER_MODULE: &str = "#![cfg_attr(not(any(windows, target_os = \"macos\")), forbid(unsafe_code))]\n\
pub mod config;\n\
#[cfg(windows)]\n\
#[allow(unsafe_code)]\n\
mod windows;\n\
#[cfg(target_os = \"macos\")]\n\
#[allow(unsafe_code)]\n\
mod process_memory_macos;\n\
#[cfg(windows)]\n\
#[allow(unsafe_code)]\n\
mod process_memory_windows;\n\
#[cfg(windows)]\n\
#[allow(unsafe_code)]\n\
mod service;\n\
#[cfg(windows)]\n\
#[allow(unsafe_code)]\n\
mod process_cpus_windows;\n";

/// [`SERVER_ROOT`] three ways wrong, and what must be said of each: the
/// macOS reader waived on Windows (refused at its waiver, line 7), the macOS
/// reader's waiver gone, and the forbid written as the keystore's, which
/// forbids `unsafe` on macOS, where the reader's waiver then cannot compile —
/// a gate run on any host says so before a macOS build does.
fn server_roots_wrong() -> [(String, Vec<(usize, &'static str)>); 3] {
    [
        (
            SERVER_ROOT.replace("#[cfg(target_os = \"macos\")]", "#[cfg(windows)]"),
            vec![(7, "allow-unsafe-code")],
        ),
        (
            SERVER_ROOT.replace("#[cfg(target_os = \"macos\")]\n#[allow(unsafe_code)]\nmod process_memory_macos;\n", ""),
            vec![(1, "allow-unsafe-code")],
        ),
        (
            SERVER_ROOT.replace("not(any(windows, target_os = \"macos\"))", "not(windows)"),
            vec![(1, "forbid-root")],
        ),
    ]
}

/// The console handler's one calling convention, on the function it
/// defines, beside the ones it may not write: a block of foreign
/// declarations in that convention, and a function in another.
const CALLBACK: &str = "extern \"system\" fn handler(event: u32) -> i32 { 0 }\n\
extern \"system\" { fn f(); }\n\
extern \"C\" fn g() {}\n";

/// What the scan must say about [`CALLBACK`] in the console file.
const CALLBACK_FOUND: &[(usize, &str)] = &[(2, "extern-abi"), (3, "extern-abi")];

/// Exports: two that are the shape, and every way one can fail to be.
const EXPORTS: &str = r##"use crate::safe::guard;
#[unsafe(no_mangle)]
pub unsafe extern "C" fn good(x: u64, error_out: *mut u64) -> i32 {
    guard::call(x, unsafe { ErrorOut::new(error_out) }, || Ok(()))
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn good_on_nothing(x: u64) -> i32 {
    guard::status(0, move || { let (a, b) = (x, x); Ok(()) })
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn two_statements(x: u64) -> i32 {
    let y = x;
    guard::status(y, || Ok(()))
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn unguarded(x: u64) -> i32 {
    x as i32
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn then_more(x: u64) -> i32 {
    guard::status(x, || Ok(())) + 1
}
#[no_mangle]
pub unsafe extern "C" fn old_attribute(x: u64) -> i32 {
    guard::status(x, || Ok(()))
}
#[unsafe(export_name = "engram_other")]
pub unsafe extern "C" fn under_another_name(x: u64) -> i32 {
    guard::status(x, || Ok(()))
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn work_in_the_first_argument(x: u64) -> i32 {
    guard::status(lookup(x), || Ok(()))
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn work_in_the_error_sink(x: u64, error_out: *mut u64) -> i32 {
    guard::call(x, unsafe { ErrorOut::new(checked(error_out)) }, || Ok(()))
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn a_body_that_is_made(x: u64) -> i32 {
    guard::status(x, make_the_body(x))
}
#[unsafe(no_mangle)]
pub extern "C" fn not_declared_unsafe(x: u64) -> i32 {
    guard::status(x, || Ok(()))
}
macro_rules! export {
    ($name:ident) => {
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name() -> i32 {
            guard::status(0, || Ok(()))
        }
    };
}
stamp! {
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn stamped() -> i32 {
        guard::status(0, || Ok(()))
    }
}
"##;

/// What the scan must say about [`EXPORTS`] inside the fence: each bad
/// export's line, and the rule IT breaks.
const EXPORTS_FOUND: &[(usize, &str)] = &[
    (10, "export-unguarded"),
    (15, "export-unguarded"),
    (19, "export-trailing"),
    (23, "export-attribute"),
    (27, "export-attribute"),
    (31, "export-first-argument"),
    (35, "export-error-argument"),
    (39, "export-closure"),
    (43, "export-signature"),
    (47, "foreign-macro"),
    (49, "export-in-macro"),
    (55, "foreign-macro"),
    (56, "export-in-macro"),
];

/// How many export attributes [`EXPORTS`] holds.
const EXPORTS_COUNTED: usize = 13;

/// Files of exports in which `guard` is not the guard: the text, and the
/// line the finding is on.
const GUARD_NOT_THE_GUARD: &[(&str, &str, usize)] = &[
    (
        "another module imported under the name",
        "use crate::safe::lenient as guard;\n#[unsafe(no_mangle)]\npub unsafe extern \"C\" fn f(x: u64) -> i32 {\n    \
         guard::status(x, || Ok(()))\n}\n",
        1,
    ),
    (
        "a module of that name defined in the file",
        "use crate::safe::guard;\nmod guard {}\n#[unsafe(no_mangle)]\npub unsafe extern \"C\" fn f(x: u64) -> i32 \
         {\n    guard::status(x, || Ok(()))\n}\n",
        2,
    ),
    (
        "the name imported from somewhere else",
        "use super::guard;\n#[unsafe(no_mangle)]\npub unsafe extern \"C\" fn f(x: u64) -> i32 {\n    \
         guard::status(x, || Ok(()))\n}\n",
        1,
    ),
    (
        "the name imported from a module inside the right one",
        "use crate::safe::{other::{guard}, log};\n#[unsafe(no_mangle)]\npub unsafe extern \"C\" fn f(x: u64) -> i32 \
         {\n    guard::status(x, || Ok(()))\n}\n",
        1,
    ),
];

/// The C ABI crate's own source using what it may not: a derive, an
/// attribute and a macro that are not the language's.
const FOREIGN: &str = r##"#[derive(Debug, Clone, PartialEq)]
struct A;
#[derive(Debug, Serialize)]
struct B;
#[instrument]
fn c() {}
#[cfg_attr(test, allow(dead_code))]
fn d() {}
fn e() -> String { format!("{}", vec![1].len()) }
fn f() { generate_exports!(engram_x); }
macro_rules! local { () => {}; }
#[unsafe(link_section = ".init_array")]
static G: u8 = 0;
"##;

/// What the scan must say about [`FOREIGN`] in the C ABI crate's source.
const FOREIGN_FOUND: &[(usize, &str)] = &[
    (3, "foreign-derive"),
    (5, "foreign-attribute"),
    (7, "foreign-attribute"),
    (10, "foreign-macro"),
    (11, "foreign-macro"),
    (12, "foreign-attribute"),
    (12, "link_section"),
    (12, "unsafe"),
];

/// Manifests, and what must be said of each: the text, whether it is the C
/// ABI crate's, and the rules it breaks.
const MANIFESTS: &[(&str, &str, bool, &[&str])] = &[
    (
        "a member under the workspace's lints",
        "[package]\nname = \"x\"\n\n[dependencies]\nserde = \"1\"\n\n[lints]\nworkspace = true\n",
        false,
        &[],
    ),
    (
        "a member with no lints table",
        "[package]\nname = \"x\"\n",
        false,
        &["lints-table"],
    ),
    (
        "a member whose lints are its own",
        "[package]\nname = \"x\"\n\n[lints.rust]\nunsafe_code = \"allow\"\n",
        false,
        &["lints-table"],
    ),
    (
        "a procedural macro",
        "[package]\nname = \"x\"\n\n[lib]\nproc-macro = true\n\n[lints]\nworkspace = true\n",
        false,
        &["proc-macro"],
    ),
    (
        "the C ABI crate with its own dependencies",
        "[package]\nname = \"engram-capi\"\n\n[dependencies]\nengram.workspace = true\narc-swap = \"1\"\n\n[dev-dependencies]\ncc = \
         \"1\"\n\n[lints]\nworkspace = true\n",
        true,
        &[],
    ),
    (
        "the C ABI crate with a dependency this gate does not list",
        "[package]\nname = \"engram-capi\"\n\n[dependencies]\nengram.workspace = true\nexport-macros = \"1\"\n\n[build-dependencies]\ncc \
         = \"1\"\n\n[target.'cfg(unix)'.dependencies]\nlibc = \"0.2\"\n\n[lints]\nworkspace = true\n",
        true,
        &["capi-dependency", "capi-dependency", "capi-dependency"],
    ),
];

fn rules(seen: &Seen) -> Vec<(usize, &'static str)> {
    let mut rules: Vec<(usize, &'static str)> = seen.findings.iter().map(|f| (f.line, f.rule)).collect();
    rules.sort_unstable();
    rules
}

/// The gate's own canaries: every fixture, and what must be said of it.
/// Returns how many were tried and what failed.
fn canaries() -> (usize, Vec<String>) {
    let mut tried = 0usize;
    let mut failed = Vec::new();
    let mut check = |held: bool, otherwise: String| {
        tried += 1;
        if !held {
            failed.push(otherwise);
        }
    };

    let caught = rules(&scan(VIOLATIONS, Place::Outside, &[]));
    check(
        caught == VIOLATIONS_FOUND,
        format!(
            "the fixture holds one of each forbidden construct, at {VIOLATIONS_FOUND:?}, and the scan reported \
             {caught:?}. It cannot find what it is here to find"
        ),
    );
    let fenced = rules(&scan(VIOLATIONS, Place::Fence, &[]));
    // The fence's file of exports must import the guard: that finding is
    // the fixture's lack of one, and is what the next fixture is for.
    let fenced: Vec<(usize, &str)> = fenced.into_iter().filter(|(_, rule)| *rule != "guard-binding").collect();
    check(
        fenced == VIOLATIONS_FENCED,
        format!(
            "inside the fence the fixture must still report {VIOLATIONS_FENCED:?} — a layout attribute, a \
             waiver, a link attribute, a `#[path]` and an `include!` are refused there too — and the scan \
             reported {fenced:?}"
        ),
    );
    // And in the keystore's Win32 file: the keyword alone is allowed.
    let platform = rules(&scan(VIOLATIONS, Place::Platform, &[]));
    let all_but_the_keyword: Vec<(usize, &str)> =
        VIOLATIONS_FOUND.iter().copied().filter(|(_, rule)| *rule != "unsafe").collect();
    check(
        platform == all_but_the_keyword,
        format!(
            "in {PLATFORM} the fixture must report {all_but_the_keyword:?} — everything but the keyword itself — \
             and the scan reported {platform:?}"
        ),
    );
    let allowed = scan(VIOLATIONS, Place::Outside, &["elsewhere.rs"]);
    check(
        !rules(&allowed).contains(&(23, "path-attribute")) && allowed.paths == ["elsewhere.rs"],
        format!(
            "a `#[path]` whose target the file is allowed must pass and be counted; the scan reported {:?} and \
             counted {:?}",
            rules(&allowed),
            allowed.paths
        ),
    );
    for at in [Place::Outside, Place::CapiSafe, Place::Fence, Place::Tests] {
        let innocent = scan(INNOCENT, at, &[]);
        check(
            innocent.findings.is_empty() && innocent.unsafe_keywords == 0,
            format!(
                "the forbidden words in comments, strings and longer identifiers are not code, and as {at:?} the \
                 scan reported {:?} ({} `unsafe` keyword(s)). It would fail the tree for its prose",
                rules(&innocent),
                innocent.unsafe_keywords
            ),
        );
    }
    check(
        forbids_unsafe(INNOCENT) && !forbids_unsafe(VIOLATIONS),
        "the crate-root rule must find `#![forbid(unsafe_code)]` in the fixture that has it and not in the one \
         that does not"
            .to_string(),
    );

    let shaped = scan(EXPORTS, Place::Fence, &[]);
    check(
        rules(&shaped) == EXPORTS_FOUND && shaped.exports == EXPORTS_COUNTED,
        format!(
            "of the fixture's {EXPORTS_COUNTED} exports two are a single guarded call and the rest are not, each \
             for its own reason, at {EXPORTS_FOUND:?}; the scan counted {} and reported {:?}",
            shaped.exports,
            rules(&shaped)
        ),
    );
    for (what, text, line) in GUARD_NOT_THE_GUARD {
        let found = rules(&scan(text, Place::Fence, &[]));
        check(
            found == [(*line, "guard-binding")],
            format!("{what} must be refused as `guard-binding` at line {line}, and the scan reported {found:?}"),
        );
    }

    let foreign = rules(&scan(FOREIGN, Place::CapiSafe, &[]));
    check(
        foreign == FOREIGN_FOUND,
        format!(
            "in the C ABI crate's source the fixture must report {FOREIGN_FOUND:?}, and the scan reported \
             {foreign:?}"
        ),
    );
    let elsewhere = rules(&scan(FOREIGN, Place::Outside, &[]));
    check(
        elsewhere == [(12, "link_section"), (12, "unsafe")],
        format!(
            "another crate's macros and derives are its own business: outside the C ABI crate the fixture must \
             report only its link attribute and its `unsafe`, and the scan reported {elsewhere:?}"
        ),
    );

    let root = "#[forbid(unsafe_code)]\nmod safe;\n#[allow(unsafe_code)]\npub mod ffi;\n";
    check(
        scan(root, Place::CapiLib, &[]).findings.is_empty(),
        format!("the C ABI crate's root as it should be must pass: {:?}", rules(&scan(root, Place::CapiLib, &[]))),
    );
    let keystore_root = rules(&scan(KEYSTORE_ROOT, Place::KeystoreLib, &[]));
    let keystore_two = rules(&scan(KEYSTORE_ROOT_TWO_WAIVERS, Place::KeystoreLib, &[]));
    check(
        keystore_root.is_empty() && keystore_two == [(7, "allow-unsafe-code")],
        format!(
            "the keystore root with its one waiver must report nothing, and reported {keystore_root:?}; with a \
             second, exactly one finding, at the second, and reported {keystore_two:?}"
        ),
    );
    let third = format!("{root}mod extra;\n");
    check(
        rules(&scan(&third, Place::CapiLib, &[])) == [(5, "lib-modules")],
        format!("a third module in the root must be refused: {:?}", rules(&scan(&third, Place::CapiLib, &[]))),
    );
    let inline = format!("{root}mod extra {{ pub fn f() {{}} }}\n");
    check(
        rules(&scan(&inline, Place::CapiLib, &[])) == [(5, "lib-modules")],
        format!("an inline module in the root must be refused: {:?}", rules(&scan(&inline, Place::CapiLib, &[]))),
    );

    for (what, manifest, is_capi, wanted) in MANIFESTS {
        let found: Vec<&str> = manifest_findings(manifest, *is_capi).into_iter().map(|(rule, _)| rule).collect();
        check(
            found == *wanted,
            format!("{what} must report {wanted:?}, and the manifest rule reported {found:?}"),
        );
    }

    // The server's console file: the keyword, and its handler's convention.
    let console = rules(&scan(VIOLATIONS, Place::Console, &[]));
    let callback = rules(&scan(CALLBACK, Place::Console, &[]));
    let callback_elsewhere = rules(&scan(CALLBACK, Place::Platform, &[]));
    check(
        console == all_but_the_keyword && callback == CALLBACK_FOUND && callback_elsewhere.len() == 3,
        format!(
            "in {CONSOLE} the fixture must report {all_but_the_keyword:?}, and reported {console:?}; of the \
             callback fixture only {CALLBACK_FOUND:?}, and it reported {callback:?}; and in {PLATFORM} all three \
             of its ABIs, and it reported {callback_elsewhere:?}"
        ),
    );
    let server_root = rules(&scan(SERVER_ROOT, Place::ServerLib, &[]));
    let server_other = rules(&scan(SERVER_ROOT_OTHER_MODULE, Place::ServerLib, &[]));
    check(
        server_root.is_empty() && server_other == [(4, "allow-unsafe-code")],
        format!(
            "the server root with its five waivers must report nothing, and reported {server_root:?}; with the \
             console's waiver on another module, exactly one finding, and reported {server_other:?}"
        ),
    );
    // The server's root: each memory reader waived under its own platform,
    // and the forbid off both.
    let wrong: Vec<_> = server_roots_wrong()
        .into_iter()
        .map(|(text, wanted)| (rules(&scan(&text, Place::ServerLib, &[])), wanted))
        .collect();
    check(
        wrong.iter().all(|(found, wanted)| found == wanted),
        format!(
            "the server root with the macOS reader waived on Windows, with its waiver gone, and forbidding \
             `unsafe` off Windows alone must each report what is wanted; (reported, wanted): {wrong:?}"
        ),
    );
    // The server's platform readers: the keyword, and no convention at all.
    let reader = rules(&scan(VIOLATIONS, Place::Reader, &[]));
    let reader_callback = rules(&scan(CALLBACK, Place::Reader, &[]));
    check(
        reader == all_but_the_keyword && reader_callback.len() == 3,
        format!(
            "in {READERS:?} the fixture must report {all_but_the_keyword:?}, and reported {reader:?}; and \
             all three of the callback fixture's ABIs, the console handler's included, and it reported \
             {reader_callback:?}"
        ),
    );
    (tried, failed)
}

/// The fewest canaries a run tries: the number there are. A canary deleted
/// is a rule no longer proved, and that must show.
const CANARIES: usize = 30;

pub(crate) fn gate(root: &Path) -> GateResult {
    let mut findings = Vec::new();

    // ── The gate's own canaries, before a word about the tree ────────────
    let (tried, failed) = canaries();
    for f in &failed {
        findings.push(format!("SELF-TEST FAILED: {f}. The gate's verdict on the tree means nothing"));
    }
    if tried != CANARIES {
        findings.push(format!(
            "SELF-TEST FAILED: {tried} canaries ran, and there are {CANARIES}: a rule is not being proved on its \
             fixture"
        ));
    }

    // ── The tree ─────────────────────────────────────────────────────────
    let mut files = Vec::new();
    for dir in ["crates", "xtask", "fuzz"] {
        crate::rust_files(&root.join(dir), &mut files);
    }
    files.sort();
    let (mut scanned, mut fenced_files, mut fenced_unsafe, mut exports, mut test_files) = (0usize, 0usize, 0usize, 0usize, 0usize);
    let mut paths_seen: Vec<(String, String)> = Vec::new();
    let (mut platform_files, mut platform_unsafe, mut keystore_roots) = (0usize, 0usize, 0usize);
    let (mut console_files, mut console_unsafe, mut server_roots) = (0usize, 0usize, 0usize);
    let (mut service_files, mut service_unsafe) = (0usize, 0usize);
    // Each platform reader, and the `unsafe` keywords it holds.
    let mut readers: Vec<(String, usize)> = Vec::new();
    for f in &files {
        let rel = crate::slash_path(f.strip_prefix(root).unwrap_or(f));
        let Ok(text) = fs::read_to_string(f) else {
            findings.push(format!("{rel}: could not be read, so it was not checked"));
            continue;
        };
        scanned += 1;
        let at = place(&rel);
        let allowed: Vec<&str> = PATH_ATTRIBUTES
            .iter()
            .filter(|(file, _)| *file == rel)
            .map(|(_, target)| *target)
            .collect();
        let seen = scan(&text, at, &allowed);
        match at {
            Place::Fence => {
                fenced_files += 1;
                fenced_unsafe += seen.unsafe_keywords;
                exports += seen.exports;
            }
            Place::Tests => test_files += 1,
            Place::Platform => {
                platform_files += 1;
                platform_unsafe += seen.unsafe_keywords;
            }
            Place::KeystoreLib => keystore_roots += 1,
            Place::Console if rel == SERVICE => {
                service_files += 1;
                service_unsafe += seen.unsafe_keywords;
            }
            Place::Console => {
                console_files += 1;
                console_unsafe += seen.unsafe_keywords;
            }
            Place::Reader => readers.push((rel.clone(), seen.unsafe_keywords)),
            Place::ServerLib => server_roots += 1,
            Place::Outside | Place::CapiLib | Place::CapiSafe => {}
        }
        paths_seen.extend(seen.paths.iter().map(|target| (rel.clone(), target.clone())));
        findings.extend(seen.findings.iter().map(|f| format!("{rel}:{}: {}", f.line, f.what)));
    }
    // An exception nobody uses is an exception nobody reads.
    for (file, target) in PATH_ATTRIBUTES {
        if !paths_seen.iter().any(|(f, t)| f == file && t == target) {
            findings.push(format!(
                "this gate allows `#[path = \"{target}\"]` in {file}, and it is not there: remove the entry, so \
                 the list stays a description of the tree"
            ));
        }
    }

    // ── Every crate root forbids it, except the one that cannot; and every
    //    member's manifest takes the workspace's lints ───────────────────
    let mut roots = 0usize;
    let mut other_binaries = 0usize;
    let mut manifests = 0usize;
    let mut capi_manifest_seen = false;
    for manifest in crate::member_manifests(root) {
        if manifest == root.join("Cargo.toml") {
            continue;
        }
        let Some(dir) = manifest.parent() else {
            continue;
        };
        let manifest_rel = crate::slash_path(manifest.strip_prefix(root).unwrap_or(&manifest));
        match fs::read_to_string(&manifest) {
            Ok(text) => {
                manifests += 1;
                let is_capi = manifest_rel == CAPI_MANIFEST;
                capi_manifest_seen |= is_capi;
                findings.extend(
                    manifest_findings(&text, is_capi)
                        .into_iter()
                        .map(|(_, what)| format!("{manifest_rel}: {what}")),
                );
            }
            Err(e) => findings.push(format!("{manifest_rel}: could not be read ({e}), so it was not checked")),
        }
        for name in ["lib.rs", "main.rs"] {
            let path = dir.join("src").join(name);
            let rel = crate::slash_path(path.strip_prefix(root).unwrap_or(&path));
            let Ok(text) = fs::read_to_string(&path) else {
                continue;
            };
            roots += 1;
            if rel == CAPI_LIB {
                // Its own shape is checked by the scan above.
                continue;
            }
            if !forbids_unsafe(&text) {
                findings.push(format!(
                    "{rel}: a crate root with no `#![forbid(unsafe_code)]`. Every crate but the C ABI forbids \
                     `unsafe` where the compiler can hold it to that, whatever a lint table says"
                ));
            }
        }
        let mut bins = Vec::new();
        crate::rust_files(&dir.join("src").join("bin"), &mut bins);
        other_binaries += bins.len();
    }

    // ── The reach floor ──────────────────────────────────────────────────
    if scanned < 100 {
        findings.push(format!(
            "SCANNED {scanned} file(s): too few to be this workspace. The walk is broken, and a clean result \
             over nothing is not a result"
        ));
    }
    if fenced_unsafe == 0 {
        findings.push(format!(
            "no `unsafe` was found under {FENCE}: either the C ABI is gone, or this gate has stopped seeing the \
             keyword — and those two print identically unless one of them is made an error"
        ));
    }
    if platform_files != 1 || keystore_roots != 1 || platform_unsafe == 0 {
        findings.push(format!(
            "{PLATFORM} ({platform_files} found, {platform_unsafe} `unsafe` keyword(s)) and {KEYSTORE_LIB} \
             ({keystore_roots} found) are each to be found once, the first holding the keystore's Win32 calls: \
             either they moved, or this gate has stopped seeing them, and the waiver it reads in the keystore's \
             root would hold for nothing"
        ));
    }
    if console_files != 1 || server_roots != 1 || console_unsafe == 0 {
        findings.push(format!(
            "{CONSOLE} ({console_files} found, {console_unsafe} `unsafe` keyword(s)) and {SERVER_LIB} \
             ({server_roots} found) are each to be found once, the first holding the server's console handler: \
             either they moved, or this gate has stopped seeing them, and the waiver it reads in the server's \
             root would hold for nothing"
        ));
    }
    if service_files != 1 || service_unsafe == 0 {
        findings.push(format!(
            "{SERVICE} ({service_files} found, {service_unsafe} `unsafe` keyword(s)) is to be found once, holding the \
             server's service dispatcher and control handler: either it moved, or this gate has stopped seeing it, \
             and the waiver it reads in the server's root would hold for nothing"
        ));
    }
    for reader in READERS {
        let found: Vec<usize> = readers.iter().filter(|(rel, _)| rel == reader).map(|(_, n)| *n).collect();
        if found.len() != 1 || found[0] == 0 {
            findings.push(format!(
                "{reader} ({} found, {found:?} `unsafe` keyword(s)) is to be found once, holding a platform reader's \
                 call: either it moved, or this gate has stopped seeing it, and the waiver it reads in the server's \
                 root would hold for nothing",
                found.len()
            ));
        }
    }
    let reader_unsafe: usize = readers.iter().map(|(_, n)| n).sum();
    if exports == 0 {
        findings.push(format!(
            "no `#[unsafe(no_mangle)]` export was found under {FENCE}: the export rule checked nothing"
        ));
    }
    if roots < 10 {
        findings.push(format!("only {roots} crate root(s) were found: the crate walk is broken"));
    }
    if !capi_manifest_seen {
        findings.push(format!(
            "{CAPI_MANIFEST} was not among the member manifests: the C ABI crate's dependencies were not checked"
        ));
    }

    GateResult {
        name: "unsafe-fence",
        passed: findings.is_empty(),
        scanned: format!(
            "{scanned} file(s) under crates/, xtask/ and fuzz/; {fenced_files} inside the fence holding \
             {fenced_unsafe} `unsafe` keyword(s) and {exports} export(s), each one guarded call whose arguments \
             do nothing; {PLATFORM} holding {platform_unsafe} and nothing else refused; {CONSOLE} holding \
             {console_unsafe} and its handler's convention; {SERVICE} holding {service_unsafe} and its two \
             functions' convention; the server's {} platform reader(s) holding \
             {reader_unsafe} and nothing else refused; {test_files} C ABI test file(s) exempt; {} `#[path]` \
             attribute(s), each listed; {manifests} member manifest(s) under the workspace's lints, none a \
             procedural macro; {roots} crate root(s) forbid unsafe, the keystore's off Windows and the server's \
             off Windows and macOS, or are the C ABI's ({other_binaries} further `src/bin` target(s) are held by \
             the scan and the \
             workspace lint, not by a forbid of their own); canaries: {} of {tried} proved on fixtures, each for \
             its own reason",
            readers.len(),
            paths_seen.len(),
            tried - failed.len(),
        ),
        findings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_canaries_hold() {
        let (tried, failed) = canaries();
        assert_eq!(failed, Vec::<String>::new());
        assert_eq!(tried, CANARIES, "CANARIES is the number of canaries there are: keep it so");
    }

    #[test]
    fn each_forbidden_construct_is_found_once_and_prose_is_not() {
        assert_eq!(rules(&scan(VIOLATIONS, Place::Outside, &[])), VIOLATIONS_FOUND);
        assert!(scan(INNOCENT, Place::Outside, &[]).findings.is_empty());
        assert_eq!(rules(&scan(EXPORTS, Place::Fence, &[])), EXPORTS_FOUND);
    }

    #[test]
    fn the_c_abi_root_has_exactly_its_one_waiver() {
        let good = "#[forbid(unsafe_code)]\nmod safe;\n#[allow(unsafe_code)]\npub mod ffi;\n";
        assert!(scan(good, Place::CapiLib, &[]).findings.is_empty());
        let two = "#[forbid(unsafe_code)]\nmod safe;\n#[allow(unsafe_code)]\npub mod ffi;\n#[allow(unsafe_code)]\nmod more;\n";
        assert_eq!(
            rules(&scan(two, Place::CapiLib, &[])),
            [(3, "allow-unsafe-code"), (6, "lib-modules")]
        );
        let on_safe = "#[allow(unsafe_code)]\nmod safe;\n#[forbid(unsafe_code)]\npub mod ffi;\n";
        let found = rules(&scan(on_safe, Place::CapiLib, &[]));
        assert!(found.contains(&(1, "allow-unsafe-code")), "{found:?}");
        assert!(found.contains(&(1, "forbid-root")), "{found:?}");
        let none = "mod safe;\npub mod ffi;\n";
        assert_eq!(scan(none, Place::CapiLib, &[]).findings.len(), 2);
    }

    #[test]
    fn the_keystore_root_has_exactly_its_one_waiver_and_forbids_unsafe_off_windows() {
        assert!(scan(KEYSTORE_ROOT, Place::KeystoreLib, &[]).findings.is_empty());
        assert_eq!(rules(&scan(KEYSTORE_ROOT_TWO_WAIVERS, Place::KeystoreLib, &[])), [(7, "allow-unsafe-code")]);
        // Waived on every platform, not only on Windows.
        let everywhere = "#![cfg_attr(not(windows), forbid(unsafe_code))]\n#[allow(unsafe_code)]\nmod windows;\n";
        assert_eq!(rules(&scan(everywhere, Place::KeystoreLib, &[])), [(2, "allow-unsafe-code")]);
        // Not forbidden anywhere.
        let unforbidden = "#[cfg(windows)]\n#[allow(unsafe_code)]\nmod windows;\n";
        assert_eq!(rules(&scan(unforbidden, Place::KeystoreLib, &[])), [(1, "forbid-root")]);
        // And the keyword itself is not written there.
        let keyword = "#![cfg_attr(not(windows), forbid(unsafe_code))]\n#[cfg(windows)]\n#[allow(unsafe_code)]\nmod windows;\nfn f() { unsafe { g() } }\n";
        assert_eq!(rules(&scan(keyword, Place::KeystoreLib, &[])), [(5, "unsafe")]);
    }

    #[test]
    fn the_keystores_win32_file_may_write_the_keyword_and_nothing_else() {
        let calls = "use windows_sys::Win32::Foundation::CloseHandle;\nfn f(h: *mut u8) { unsafe { CloseHandle(h.cast()) }; }\n";
        let seen = scan(calls, Place::Platform, &[]);
        assert!(seen.findings.is_empty() && seen.unsafe_keywords == 1, "{:?}", rules(&seen));
        let declared = "unsafe extern \"system\" { fn GetLastError() -> u32; }\n#[repr(C)]\nstruct S(u8);\n";
        assert_eq!(rules(&scan(declared, Place::Platform, &[])), [(1, "extern-abi"), (2, "repr")]);
    }

    #[test]
    fn the_servers_service_file_is_held_as_its_console_file_is() {
        // Its dispatcher and control handler, and the service's main: the
        // keyword, and the system's convention on the functions it defines.
        assert_eq!(place(SERVICE), Place::Console);
        assert_eq!(place(CONSOLE), Place::Console);
        let calls = "extern \"system\" fn service_main(args: u32, argv: *mut u16) {}
                     extern \"system\" fn handler(control: u32, event: u32, data: *mut u8, context: *mut u8) -> u32 { 0 }
                     fn f() { unsafe { StartServiceCtrlDispatcherW(std::ptr::null()) }; }
";
        let seen = scan(calls, place(SERVICE), &[]);
        assert!(seen.findings.is_empty() && seen.unsafe_keywords == 1, "{:?}", rules(&seen));
        // Nowhere else in the crate.
        assert_eq!(
            rules(&scan(calls, place("crates/engram-server/src/process.rs"), &[])),
            [(1, "extern-abi"), (2, "extern-abi"), (3, "unsafe")]
        );
    }

    #[test]
    fn the_servers_console_file_may_write_the_keyword_and_its_handlers_convention_and_nothing_else() {
        let calls = "extern \"system\" fn handler(event: u32) -> i32 { 0 }\n\
                     fn f() { unsafe { SetConsoleCtrlHandler(Some(handler), 1) }; }\n";
        let seen = scan(calls, Place::Console, &[]);
        assert!(seen.findings.is_empty() && seen.unsafe_keywords == 1, "{:?}", rules(&seen));
        assert_eq!(rules(&scan(CALLBACK, Place::Console, &[])), CALLBACK_FOUND);
        // Nowhere else: not in the keystore's file, nor the server's root.
        assert_eq!(rules(&scan(calls, Place::Platform, &[])), [(1, "extern-abi")]);
        assert_eq!(rules(&scan(calls, Place::Outside, &[])), [(1, "extern-abi"), (2, "unsafe")]);
        let laid_out = "#[repr(C)]\nstruct S(u8);\n#[allow(unsafe_code)]\nmod m {}\n";
        assert_eq!(rules(&scan(laid_out, Place::Console, &[])), [(1, "repr"), (3, "allow-unsafe-code")]);
    }

    #[test]
    fn the_server_root_has_exactly_its_waivers_and_forbids_unsafe_off_windows_and_macos() {
        assert!(scan(SERVER_ROOT, Place::ServerLib, &[]).findings.is_empty());
        assert_eq!(rules(&scan(SERVER_ROOT_OTHER_MODULE, Place::ServerLib, &[])), [(4, "allow-unsafe-code")]);
        for (text, wanted) in server_roots_wrong() {
            assert_eq!(rules(&scan(&text, Place::ServerLib, &[])), wanted, "{text}");
        }
        // The keystore's waiver and forbid are not the server's.
        assert_eq!(
            rules(&scan(SERVER_ROOT, Place::KeystoreLib, &[])),
            [
                (1, "forbid-root"),
                (4, "allow-unsafe-code"),
                (7, "allow-unsafe-code"),
                (10, "allow-unsafe-code"),
                (13, "allow-unsafe-code"),
                (16, "allow-unsafe-code")
            ]
        );
        // A second waiver of one module is refused, at the second.
        let twice = format!("{SERVER_ROOT}#[cfg(windows)]\n#[allow(unsafe_code)]\nmod console;\n");
        assert_eq!(rules(&scan(&twice, Place::ServerLib, &[])), [(19, "allow-unsafe-code")]);
        // The CPU reader waived under macOS, where it is not compiled, is
        // refused at its waiver, and so is its waiver gone.
        let on_macos = SERVER_ROOT.replace(
            "#[cfg(windows)]\n#[allow(unsafe_code)]\nmod process_cpus_windows;\n",
            "#[cfg(target_os = \"macos\")]\n#[allow(unsafe_code)]\nmod process_cpus_windows;\n",
        );
        assert_eq!(rules(&scan(&on_macos, Place::ServerLib, &[])), [(16, "allow-unsafe-code")]);
        let gone = SERVER_ROOT.replace("#[cfg(windows)]\n#[allow(unsafe_code)]\nmod process_cpus_windows;\n", "");
        assert_eq!(rules(&scan(&gone, Place::ServerLib, &[])), [(1, "allow-unsafe-code")]);
        // Not forbidden anywhere, the first line left empty.
        let unforbidden = SERVER_ROOT.replace("#![cfg_attr(not(any(windows, target_os = \"macos\")), forbid(unsafe_code))]", "");
        assert_eq!(rules(&scan(&unforbidden, Place::ServerLib, &[])), [(1, "forbid-root")]);
        let keyword = format!("{SERVER_ROOT}fn f() {{ unsafe {{ g() }} }}\n");
        assert_eq!(rules(&scan(&keyword, Place::ServerLib, &[])), [(18, "unsafe")]);
    }

    #[test]
    fn the_servers_platform_readers_may_write_the_keyword_and_nothing_else() {
        for reader in READERS {
            assert_eq!(place(reader), Place::Reader, "{reader}");
        }
        // Their safe siblings, which dispatch to them, are not among them.
        assert_eq!(place("crates/engram-server/src/process_memory.rs"), Place::Outside);
        assert_eq!(place("crates/engram-server/src/process_cpus.rs"), Place::Outside);
        let calls = "use windows_sys::Win32::System::Threading::GetCurrentProcess;\n\
                     fn f() -> usize { unsafe { GetCurrentProcess() } as usize }\n";
        let seen = scan(calls, Place::Reader, &[]);
        assert!(seen.findings.is_empty() && seen.unsafe_keywords == 1, "{:?}", rules(&seen));
        // A foreign block of their own, and an export.
        let declared = "unsafe extern \"system\" { fn GetCurrentProcess() -> usize; }\n\
                        #[unsafe(no_mangle)]\nfn engram_process_memory() {}\n";
        assert_eq!(rules(&scan(declared, Place::Reader, &[])), [(1, "extern-abi"), (2, "no_mangle")]);
        // Not the console handler's convention, a layout or a waiver either.
        assert_eq!(rules(&scan(CALLBACK, Place::Reader, &[])), [(1, "extern-abi"), (2, "extern-abi"), (3, "extern-abi")]);
        let laid_out = "#[repr(C)]\nstruct S(u8);\n#[allow(unsafe_code)]\nmod m {}\n";
        assert_eq!(rules(&scan(laid_out, Place::Reader, &[])), [(1, "repr"), (3, "allow-unsafe-code")]);
        // And the keyword is refused in any other file of the crate.
        assert_eq!(rules(&scan(calls, Place::Outside, &[])), [(2, "unsafe")]);
    }

    #[test]
    fn a_test_file_of_the_c_abi_may_call_it() {
        let test = "#![allow(unsafe_code)]\nfn t() { unsafe { engram_abi_version() }; }\n";
        assert!(scan(test, Place::Tests, &[]).findings.is_empty());
        // But not lay a struct out for it.
        let laid_out = "#[repr(C)]\nstruct S(u8);\n";
        assert_eq!(rules(&scan(laid_out, Place::Tests, &[])), [(1, "repr")]);
    }

    /// An argument of the guard is evaluated before the guard is entered:
    /// each shape that would do work there, and the two that do none.
    #[test]
    fn the_guards_arguments_are_held_to_shapes_that_do_nothing() {
        let export = |body: &str| {
            format!(
                "use crate::safe::guard;\n#[unsafe(no_mangle)]\npub unsafe extern \"C\" fn f(x: u64, e: *mut u64) -> \
                 i32 {{\n    {body}\n}}\n"
            )
        };
        let rule = |body: &str| rules(&scan(&export(body), Place::Fence, &[]));
        assert_eq!(rule("guard::call(x, unsafe { ErrorOut::new(e) }, || Ok(()))"), []);
        assert_eq!(rule("guard::call(0, unsafe { ErrorOut::new(e) }, move || Ok(()))"), []);
        assert_eq!(rule("guard::status(x, || Ok(()))"), []);
        assert_eq!(rule("guard::value(0, || consts::ABI_VERSION)"), []);
        // A closure whose own arguments hold commas is still one argument.
        assert_eq!(rule("guard::status(x, || run(x, 1, [2, 3], (4, 5)))"), []);

        assert_eq!(rule("guard::status(handle(x), || Ok(()))"), [(2, "export-first-argument")]);
        assert_eq!(rule("guard::status(x + 1, || Ok(()))"), [(2, "export-first-argument")]);
        assert_eq!(rule("guard::status(TABLE[x], || Ok(()))"), [(2, "export-first-argument")]);
        assert_eq!(rule("guard::call(x, ErrorOut::new(e), || Ok(()))"), [(2, "export-error-argument")]);
        assert_eq!(
            rule("guard::call(x, unsafe { ErrorOut::new(e.add(1)) }, || Ok(()))"),
            [(2, "export-error-argument")]
        );
        assert_eq!(
            rule("guard::call(x, unsafe { log(e); ErrorOut::new(e) }, || Ok(()))"),
            [(2, "export-error-argument")]
        );
        assert_eq!(rule("guard::status(x, body(x))"), [(2, "export-closure")]);
        assert_eq!(rule("guard::status(x, { prepare(x); || Ok(()) })"), [(2, "export-closure")]);
        assert_eq!(rule("guard::status(x, |y| Ok(()))"), [(2, "export-closure")]);
    }
}
