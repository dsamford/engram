#![allow(non_snake_case)]
//! Fix 91: A LEVER ONLY `cargo test` CAN REACH HAS NEVER BEEN MEASURED — and
//! this test is what stops the set of them GROWING again.
//!
//! Strategy S2 (fix 77) found two: `set_whole_label_read_max` and
//! `pipeline::set_subquery_end_gather` were declared, documented, and reachable
//! only from unit tests, so fixes 118 and 121 could not be A/B'd on the pod at
//! all — their pod numbers had been attributed by comparing two BINARIES, which
//! credits the whole delta between them to one fix.
//!
//! It recurred, silently, and was found by hand rather than by a gate:
//! `Graph::set_prop_column_epoch_currency` — fix 124's arm, which decides
//! whether a cached property column survives a commit that touched neither its
//! label's nor its property's epoch — was reachable from ONE integration test
//! and nothing else. Under a write stream that lever decides whether the
//! columnar fast paths exist at all, and it had never been run both ways on
//! the pod. It is wired now (`--no-prop-column-epoch-currency`).
//!
//! So the rule is mechanical from here. `KNOWN_UNWIRED` is the DEBT as it
//! stood when this test was written: 41 levers the server does not set. It is
//! not an approval — it is the list of things nobody can A/B on the pod today.
//! The gate is a RATCHET: a lever not on the list must be wired, and a lever
//! on the list that becomes wired must be REMOVED from it, so the debt can
//! only shrink. Auditing the 41 is separate work; making the 42nd impossible
//! is this test.

use std::collections::BTreeSet;
use std::path::PathBuf;

/// The debt, frozen at fix 91. See the module doc: shrink only.
const KNOWN_UNWIRED: &[&str] = &[
    "set_adj_cost_repair",
    "set_agg_native_key",
    "set_algo_min_vertices",
    "set_bi7_rollup",
    "set_bulk_ingest",
    "set_chain_count_fold",
    "set_columnar_agg_batch",
    "set_columnar_agg_batch_size",
    "set_columnar_column_budget_factor",
    "set_columnar_scans",
    "set_degree_aggregate",
    "set_demote_adjacency_rebuild",
    "set_detach_via_rel_ids",
    "set_edge_probe",
    "set_entity_latching",
    "set_estimate_sample_budget",
    "set_frontier_expand",
    "set_hop_reversal",
    // Off, with no flag, on purpose: a plan only one benchmark's relationship
    // names can take is no server's to turn on (ledger L-2725).
    "set_ic11_semijoin",
    "set_ic2_ordered",
    "set_ic3_datewindow",
    "set_incremental_caches",
    "set_label_epoch_atomics",
    "set_late_projection",
    "set_lean_subquery_seed",
    "set_members_batch_fold",
    "set_multistage_topk_batch",
    "set_parallel_fold_min_rows",
    "set_parallel_min_rows",
    "set_pattern_map_seek",
    "set_persist_derived",
    "set_persist_growth_interval",
    // Off, with no flag, on purpose: on, some statements are refused or
    // answered wrongly (ledger L-2726). For the tests of what is left of it.
    "set_prelude_hands_on_entities",
    "set_prop",
    "set_props",
    "set_read_set_bindings_only",
    "set_reader_rebuild_admission",
    "set_scan_resistant_rebuild",
    "set_scope_pruning",
    "set_selective_anchor",
    "set_serialisable_autocommit",
    "set_stats_delta",
    "set_vector_exact_max",
    "set_volatile_guards",
    "set_zone_provider",
];

fn crate_src(krate: &str, file: &str) -> String {
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.pop();
    p.push(krate);
    p.push("src");
    p.push(file);
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("read {}: {e}", p.display()))
}

/// Every `pub fn set_NAME(` in `text` that a serving build has. One defined
/// behind a test feature ([`behind_a_test_feature`]) is in no build the
/// server serves, so it is no lever, and no debt (ledger L-1675): see
/// [`test_only_setters`].
fn levers(text: &str) -> BTreeSet<String> {
    setters(text).into_iter().filter(|(_, gated)| !gated).map(|(name, _)| name).collect()
}

/// Every `pub fn set_NAME(` in `text` defined behind a test feature.
fn test_only_setters(text: &str) -> BTreeSet<String> {
    setters(text).into_iter().filter(|(_, gated)| *gated).map(|(name, _)| name).collect()
}

/// Every `pub fn set_NAME(` in `text`, and whether an attribute directly
/// above it puts it behind a test feature.
fn setters(text: &str) -> Vec<(String, bool)> {
    let mut out = Vec::new();
    let mut gated = false;
    for line in text.lines() {
        let t = line.trim_start();
        if t.starts_with("#[") || t.starts_with("//") {
            gated |= behind_a_test_feature(t);
            continue;
        }
        let above = std::mem::take(&mut gated);
        let Some(rest) = t.strip_prefix("pub fn set_") else {
            continue;
        };
        let Some(name) = rest.split(['(', '<']).next() else {
            continue;
        };
        // A digit is part of a name: without it `set_ic2_ordered` was never read.
        if !name.is_empty() && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_') {
            out.push((format!("set_{name}"), above));
        }
    }
    out
}

/// Whether `attribute` compiles what follows it only into a build with a
/// test feature on — `#[cfg(feature = "…-for-test")]`, or with `any(test,
/// …)` — which no serving build enables: the hygiene gate's fences hold
/// every such feature out of the server, the library and the C library.
fn behind_a_test_feature(attribute: &str) -> bool {
    attribute.starts_with("#[cfg(") && attribute.contains("-for-test\"") && !attribute.contains("not(")
}

/// `text` with every comment, string and character literal blanked to
/// spaces, line breaks kept: what is left is code, whose braces and
/// attributes can be read by line.
fn blanked(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let blank = |out: &mut String, run: &[char]| out.extend(run.iter().map(|c| if *c == '\n' { '\n' } else { ' ' }));
    let mut i = 0;
    while i < chars.len() {
        let rest = &chars[i..];
        let end = match rest {
            ['/', '/', ..] => rest.iter().position(|c| *c == '\n').unwrap_or(rest.len()),
            ['/', '*', ..] => rest.windows(2).position(|w| w == ['*', '/']).map_or(rest.len(), |n| n + 2),
            ['r', '"' | '#', ..] if i == 0 || !(chars[i - 1].is_alphanumeric() || chars[i - 1] == '_') => {
                let hashes = rest[1..].iter().take_while(|c| **c == '#').count();
                if rest.get(1 + hashes) == Some(&'"') {
                    let close: Vec<char> = std::iter::once('"').chain(std::iter::repeat_n('#', hashes)).collect();
                    let from = 2 + hashes;
                    rest[from..].windows(close.len()).position(|w| w == close.as_slice()).map_or(rest.len(), |n| from + n + close.len())
                } else {
                    0
                }
            }
            ['"', ..] => {
                let mut j = 1;
                while j < rest.len() && rest[j] != '"' {
                    j += if rest[j] == '\\' { 2 } else { 1 };
                }
                (j + 1).min(rest.len())
            }
            // An escape is at least one character past its backslash, so
            // `'\''` closes at its second quote.
            ['\'', '\\', ..] => rest.iter().skip(3).position(|c| *c == '\'').filter(|n| *n < 10).map_or(0, |n| n + 4),
            ['\'', _, '\'', ..] => 3,
            _ => 0,
        };
        if end == 0 {
            out.push(chars[i]);
            i += 1;
        } else {
            blank(&mut out, &rest[..end]);
            i += end;
        }
    }
    out
}

/// The code of `text` outside its `#[cfg(test)]` items: a test module, a
/// test helper or a test-only `use`, each from its attribute to the brace
/// or semicolon that ends it.
fn outside_test_items(text: &str) -> String {
    let code = blanked(text);
    let mut kept = String::new();
    let (mut depth, mut skip_until, mut pending) = (0i64, None::<i64>, false);
    for line in code.lines() {
        let delta = line.matches('{').count() as i64 - line.matches('}').count() as i64;
        let t = line.trim();
        if let Some(d) = skip_until {
            depth += delta;
            if depth <= d {
                skip_until = None;
            }
            continue;
        }
        if t == "#[cfg(test)]" {
            pending = true;
            continue;
        }
        if pending {
            if t.is_empty() || t.starts_with("#[") {
                continue;
            }
            pending = false;
            if delta > 0 {
                skip_until = Some(depth);
            }
            depth += delta;
            continue;
        }
        kept.push_str(line);
        kept.push('\n');
        depth += delta;
    }
    kept
}

/// Whether `code`, the server's source outside its test items
/// ([`outside_test_items`]), sets the lever `name`: a unit test that sets one
/// makes no pod run able to.
fn wired(code: &str, name: &str) -> bool {
    code.contains(&format!("{name}("))
}

/// A lever only a unit test of the server's sets is not wired: no pod run can
/// put it on the other arm (ledger L-1573). The scan read `set_X(` anywhere
/// in the server's `lib.rs`, its `#[cfg(test)]` modules included, so a test
/// that set a lever made it read as server-wired, hiding debt or making the
/// debt list read as stale; and a comment naming one did the same. Code
/// after a test module still counts.
#[test]
fn a_lever_set_only_by_a_unit_test_reads_as_unwired() {
    let server = "pub fn serve(g: &Graph) {\n    g.set_count_fold(true);\n    // with `set_entity_latching(false)`\n}\n\n\
                  #[cfg(test)]\nmod tests {\n    #[test]\n    fn arms() {\n        let brace = '}';\n        \
                  let text = \"} }\";\n        g.set_whole_label_read_max(Some(3));\n    }\n}\n\n\
                  /// After the tests: `#[cfg(test)]` in a doc comment is no attribute.\n\
                  pub fn after(g: &Graph) {\n    g.set_late_projection(true);\n}\n";
    let code = outside_test_items(server);
    assert!(wired(&code, "set_count_fold"), "a lever the server sets reads as unwired");
    assert!(
        !wired(&code, "set_whole_label_read_max"),
        "a lever only a unit test sets reads as wired by the server"
    );
    assert!(!wired(&code, "set_entity_latching"), "a lever a comment names reads as wired by the server");
    assert!(wired(&code, "set_late_projection"), "a lever the server sets after its test module reads as unwired");
}

/// A `set_…` defined behind a test feature is in no serving build, so no pod
/// run can put it on either arm: it is no lever, and no lever debt (ledger
/// L-1675). The ratchet read `race-hooks-for-test`'s hooks as levers the
/// server had yet to wire, which no build the server serves could ever wire,
/// and the debt list carried them as if it might.
#[test]
fn a_setter_behind_a_test_feature_is_no_lever() {
    let graph = "impl Graph {\n    pub fn set_count_fold(&self, on: bool) {}\n\n    \
                 /// Runs a step inside the next MERGE.\n    #[doc(hidden)]\n    \
                 #[cfg(any(test, feature = \"race-hooks-for-test\"))]\n    \
                 pub fn set_merge_race_hook_for_test(&self, hook: Option<Hook>) {}\n\n    \
                 #[cfg(feature = \"race-hooks-for-test\")]\n    \
                 pub fn set_refresh_hook_for_test(&self, hook: Option<Hook>) {}\n\n    \
                 #[cfg(not(feature = \"race-hooks-for-test\"))]\n    \
                 pub fn set_late_projection(&self, on: bool) {}\n}\n";
    let found = levers(graph);
    assert!(
        found.contains("set_count_fold") && found.contains("set_late_projection"),
        "a lever every serving build has read as none: {found:?}"
    );
    assert!(
        !found.contains("set_merge_race_hook_for_test") && !found.contains("set_refresh_hook_for_test"),
        "a setter only a test build has read as a lever: {found:?}"
    );
    let gated: Vec<String> = test_only_setters(graph).into_iter().collect();
    assert_eq!(gated, ["set_merge_race_hook_for_test", "set_refresh_hook_for_test"], "the test-only setters");
}

#[test]
fn no_new_lever_ships_unreachable_from_the_server() {
    let mut found = levers(&crate_src("engram-graph", "lib.rs"));
    found.extend(levers(&crate_src("engram-graph", "pipeline.rs")));
    let server = outside_test_items(&crate_src("engram-server", "lib.rs"));

    // A scan that finds nothing would pass every assertion below while
    // checking nothing — the vacuous-differential failure, one level up.
    assert!(
        found.len() > 60,
        "the lever scan found only {} — the `pub fn set_` shape must have changed",
        found.len()
    );
    let wired = |name: &str| wired(&server, name);
    assert!(
        wired("set_deferred_reader_fold") && wired("set_count_fold"),
        "the wiring probe itself is broken: two levers known to be server-set read as unwired"
    );

    let known: BTreeSet<&str> = KNOWN_UNWIRED.iter().copied().collect();
    let new_debt: Vec<&str> = found
        .iter()
        .map(String::as_str)
        .filter(|n| !known.contains(n) && !wired(n))
        .collect();
    assert!(
        new_debt.is_empty(),
        "these levers are declared but the SERVER never sets them, so no pod run can put them \
         on the other arm and whatever they gate cannot be measured against its own control \
         (strategy S2, fix 77 — it has already happened twice):\n  {}\n\
         Wire each into `ServerConfig` with a CLI flag, or add it to KNOWN_UNWIRED and say in \
         the commit why it can never be an arm.",
        new_debt.join("\n  ")
    );

    // The debt list must not rot: a name that is now WIRED reads as
    // outstanding debt that has in fact been paid, and a debt list that
    // overstates the debt stops being read.
    //
    // A name that is simply ABSENT is deliberately NOT an error. The list is
    // a superset across trees: the ship tree is a subset of the working tree
    // for as long as a concurrent workstream's levers have not shipped, so a
    // name can be missing here because this tree PREDATES the lever, not
    // because anyone deleted it. Failing on absence would make this test
    // untransferable between the two trees — it would have to be edited on
    // every transfer, which is how a gate becomes something people route
    // around. Absence is not debt; only a paid debt still claimed is.
    let stale: Vec<&str> = KNOWN_UNWIRED.iter().copied().filter(|n| wired(n)).collect();
    assert!(
        stale.is_empty(),
        "KNOWN_UNWIRED still lists levers the server now SETS. Remove them — a debt list that \
         overstates the debt stops being read:\n  {}",
        stale.join("\n  ")
    );

    // Nor may it list a setter only a test build has: that is debt no
    // serving build can ever pay, and the scan no longer reads it as a
    // lever, so it would sit on the list unread (ledger L-1675).
    let mut test_only = test_only_setters(&crate_src("engram-graph", "lib.rs"));
    test_only.extend(test_only_setters(&crate_src("engram-graph", "pipeline.rs")));
    let listed: Vec<&str> = KNOWN_UNWIRED.iter().copied().filter(|n| test_only.contains(*n)).collect();
    assert!(
        listed.is_empty(),
        "KNOWN_UNWIRED lists setters defined behind a test feature, which no serving build has, so none \
         can ever be an arm. Remove them:\n  {}",
        listed.join("\n  ")
    );
}
