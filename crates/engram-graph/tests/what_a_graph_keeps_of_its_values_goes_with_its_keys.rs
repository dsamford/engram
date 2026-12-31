//! What a graph keeps between statements goes as its keys do, and nothing can be added to it
//! that does not, or that nobody looked at.
//!
//! A graph's caches hold its values in the clear. `forget_all_cached` drops them as its realm
//! is shredded or it is dropped, and `forget_property` as one property is encrypted. This
//! reads the source: every field of `Graph` that is more than a number or a flag is named in
//! them, or stands below with why it need not be; and so does whatever the process keeps
//! beside its graphs. The last two tests drop a graph's pins and what a gather was told.
#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, MergeRaceHook, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// Fields that hold nothing of the graph's values, and what they hold.
const NO_VALUE: &[(&[&str], &str)] = &[
    (&["nodes", "rels", "index", "kv", "coordinate", "going"], "where the graph's rows are, and its mark"),
    (
        &["realm_statements", "index_share", "view_kept", "lives", "inflight", "unrecorded", "unnoted"],
        "counts, charges and numbers of commits",
    ),
    (
        &["alloc", "schema_fence", "lining_up", "entity_latches", "constraint_builds"],
        "latches, and the names of what is being built",
    ),
    (&["exec", "embedders", "export_sink", "csv_source", "zone_provider"], "what the server lent the graph"),
    (
        &[
            "merge_race_hook",
            "commit_record_hook",
            "predicates_built_hook",
            "column_gather_hook",
            "refresh_hook",
            "commit_window_hook",
            "range_catch_up_hook",
            "catch_up_section_hook",
            "checkpoint_hook",
            "column_rewrite_hook",
            "schema_declare_hook",
        ],
        "a test's or the server's function",
    ),
    (
        &[
            "labels",
            "types",
            "props",
            "rev_names",
            "label_sets",
            "constraint_cache",
            "range_index_cache",
            "trigram_index_cache",
            "hint_catalogue_cache",
            "declared_keys",
            "database_info",
            "retrieval_refusal",
            "wanted_indexes",
            // The full-text indexes a start still owes.
            "owed_fulltext",
        ],
        "names: of labels, types, properties, indexes, constraints and the database",
    ),
    (&["columns"], "the catalogue of its encrypted properties: which they are, and the numbers of their keys"),
    (
        &[
            "stats",
            "hop_count_memo",
            "hop_estimate_memo",
            "degree_tables",
            "degree_probes",
            "degree_rents",
            "hop_rents",
            "map_seeks",
            "index_asks",
            "adj_build_asks",
            "adj_walked_prices",
            "prop_widths",
            "prop_widths_held",
            "view_rel_counted",
            // How far a start's builds are, and which indexes are to be built again and were given up.
            "recounts",
            "warm_at",
        ],
        "counts, by names or their numbers",
    ),
    (
        &[
            "members_cache",
            "rel_members_cache",
            "adj_tables",
            "adj_cache",
            "adj_log",
            "adj_change_filter",
            "adj_served_by_the_untyped",
            "bfs_memo",
            "label_log",
            "rel_prop_log",
            "lent_adj",
            "view_adj_unseeded",
            "entities_gone",
            "walk_notes",
            "past_older_sets",
            "nodes_sealed_since_open",
        ],
        "ids of nodes and relationships, and the numbers of labels and types",
    ),
    (
        &[
            "feed_keys",
            "snapshot_log_pins",
            "range_fold_pin",
            "composite_derivation_pins",
            "label_epoch_map",
            "adj_type_epoch",
        ],
        "places in the log, and numbers of commits",
    ),
    (
        &[
            "column_keeps",
            "columns_held",
            "declared_let_go",
            "undeclared_let_go",
            "declared_let_go_named",
            "range_sidecars_looked",
            "written_beside",
            "found_named_for",
            "range_sidecar_write_failures",
            "persisted_unadoptable_at",
            "retrieval_dir",
            "retrieval_sidecars_looked",
            "retrieval_sidecar_write_failures",
        ],
        "which structures are kept, let go of or written, and when; never what is in one",
    ),
    (&["view_parent", "view_place"], "a view's handle on its graph, and its place among the views"),
    (&["id_reservations"], "ranges of ids not yet given out"),
];

/// Fields a drop of the whole graph names, and an ENCRYPT of one property need not.
const NOT_BY_PROPERTY: &[(&[&str], &str)] = &[
    (&["dict", "marker_keys"], "keys of the graph's names, which an ENCRYPT leaves as they are"),
    (&["column_sealers"], "let go of by the install itself, once the properties are gone through"),
    (&["algo_cache"], "asked by name: `forget_results_of`"),
    (&["walk_rents"], "counts of what gathers read, by the names of a label and a property"),
    (&["retrieval_persisted"], "asked by index: `forget_index_caches` and `remove_index_sidecars`"),
];

/// What the process keeps beside its graphs, by file, and why it may stand.
const BESIDE: &[(&str, &[&str], &str)] = &[
    ("engram-graph/src/algo/build_turn.rs", &["BUILDING"], "the numbers of graphs, with the names a projection is asked by"),
    ("engram-graph/src/algo/graph.rs", &["KEPT"], "a graph's go with it: `forget_kept_projections`"),
    ("engram-graph/src/algo/graph.rs", &["REALM_PROJECTION_BYTES"], "a count for each realm"),
    ("engram-graph/src/algo/kept_projections.rs", &["ROOMS"], "the numbers of what is in KEPT, and its size"),
    (
        "engram-graph/src/build_budget.rs",
        &["NAMED_IN_FLIGHT", "BLOCK_CACHE", "SCANS_SAID"],
        "names of indexes with counts, and a weak handle on the store's own cache",
    ),
    ("engram-graph/src/cdc.rs", &["UNREADABLE_TOLD"], "names and counts of what the log was told"),
    ("engram-graph/src/derived_sidecar.rs", &["WRITING"], "names of files being written"),
    ("engram-graph/src/gather_gate.rs", &["GATE"], "the numbers of graphs and columns being gathered"),
    ("engram-graph/src/going.rs", &["MARKS"], "the marks themselves"),
    (
        "engram-graph/src/identity_cache.rs",
        &["CACHE", "PUT_BY"],
        "a graph's go with it: `identity_cache::forget_coordinate`",
    ),
    (
        "engram-graph/src/interp.rs",
        &["REALM_STATEMENTS", "MATCH_START_CHUNKS", "LABEL_WHOLE_SAID"],
        "counts by realm, by graph and by a statement's digest",
    ),
    ("engram-graph/src/let_go_held.rs", &["LIST"], "weak handles, with what each was charged"),
    ("engram-graph/src/lib.rs", &["KEPT_COLUMNS"], "figures of columns, by their numbers"),
    (
        "engram-graph/src/merge_derived.rs",
        &["PERSIST_DERIVED", "RUNNING_DERIVED_WRITES"],
        "names of files, and a lock for each",
    ),
    ("engram-graph/src/schema.rs", &["BUILDS_BY_COORDINATE"], "weak handles on what is being built"),
    ("engram-graph/src/spent.rs", &["CLOCK"], "the server's clock"),
    (
        "engram-graph/src/stmt_memory.rs",
        &["REGISTRY", "REALMS", "STORMED"],
        "weak handles on meters, and counts by realm and by a statement's digest",
    ),
    ("engram-cypher/src/eval.rs", &["LIST_METER", "COPY_METER", "LIST_GROWTH"], "the engine's functions"),
];

fn source(path: &str) -> String {
    std::fs::read_to_string(format!("{}/../{path}", env!("CARGO_MANIFEST_DIR")))
        .unwrap_or_else(|e| panic!("read {path}: {e}"))
        .replace("\r\n", "\n")
}

/// Its lines as a serving build compiles them, without its test modules and its comments.
fn served(text: &str) -> Vec<&str> {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        if lines[i] == "#[cfg(test)]" {
            let mut j = i + 1;
            while j < lines.len() && lines[j].starts_with("#[") {
                j += 1;
            }
            if lines.get(j).is_some_and(|l| l.contains("mod ") && l.ends_with('{')) {
                while j < lines.len() && lines[j] != "}" {
                    j += 1;
                }
                i = j + 1;
                continue;
            }
        }
        if !lines[i].trim_start().starts_with("//") {
            out.push(lines[i]);
        }
        i += 1;
    }
    out
}

/// The lines of the block `header` opens, up to the line that closes it.
fn block<'a>(lines: &[&'a str], header: &str) -> Vec<&'a str> {
    let indent = |l: &str| l.len() - l.trim_start().len();
    let at = lines.iter().position(|l| l.trim_start() == header).unwrap_or_else(|| panic!("no `{header}`"));
    let end = lines[at + 1..]
        .iter()
        .position(|l| l.trim_start().starts_with('}') && indent(l) == indent(lines[at]))
        .unwrap_or_else(|| panic!("`{header}` has no end"));
    lines[at + 1..=at + end].to_vec()
}

/// The fields of the struct whose lines these are, each with its type.
fn fields(lines: &[&str]) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut open = false;
    for line in lines {
        if open {
            let (_, of) = out.last_mut().expect("a field was begun");
            of.push_str(line.trim());
            open = !line.trim_end().ends_with(',');
            continue;
        }
        let l = line.trim_start().trim_start_matches("pub(crate) ").trim_start_matches("pub ");
        if l.starts_with("#[") || l.is_empty() {
            continue;
        }
        let (name, of) = l.split_once(':').unwrap_or_else(|| panic!("a field is not read: `{line}`"));
        out.push((name.to_string(), of.trim().to_string()));
        open = !l.trim_end().ends_with(',');
    }
    out
}

/// Whether a type is a number or a flag, however it is shared.
fn plain(of: &str) -> bool {
    let of = of.trim_end_matches(',');
    let of = of.strip_prefix("std::sync::Arc<").and_then(|of| of.strip_suffix('>')).unwrap_or(of);
    let of = of.trim_start_matches("std::sync::atomic::");
    [
        "BoolCell",
        "UsizeCell",
        "U64Cell",
        "OptI64Cell",
        "OptUsizeCell",
        "u32",
        "u64",
        "usize",
        "bool",
        "SyncRefCell<usize>",
    ]
    .contains(&of)
        || (of.starts_with("Atomic") && !of.contains('<'))
}

/// Whether `name` stands in `body` as a field of the graph's.
fn named(body: &str, name: &str) -> bool {
    body.match_indices(&format!("self.{name}"))
        .any(|(at, found)| !body[at + found.len()..].starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_'))
}

fn reviewed(lists: &[&[(&[&str], &str)]], name: &str) -> bool {
    lists.iter().any(|list| list.iter().any(|(names, _)| names.contains(&name)))
}

/// The body of each of these, one text.
fn bodies(of: &[(&str, &str)]) -> String {
    of.iter()
        .map(|(file, header)| block(&served(&source(file)), header).iter().map(|l| l.trim()).collect::<String>())
        .collect()
}

const ALL: (&str, &str) = ("engram-graph/src/columns.rs", "pub fn forget_all_cached(&self) {");

#[test]
fn every_field_of_a_graph_that_may_hold_a_value_goes_with_its_keys() {
    let text = source("engram-graph/src/lib.rs");
    let fields = fields(&block(&served(&text), "pub struct Graph {"));
    assert!(fields.len() > 200, "the source was read wrong: {} fields", fields.len());
    // The columns' lock is taken by a function of its own.
    let all = bodies(&[ALL]).replace("self.columns_lock()", "self.prop_columns");
    let one = bodies(&[
        ("engram-graph/src/columns.rs", "pub(crate) fn forget_property(&self, t: u32) {"),
        ("engram-graph/src/lib.rs", "pub(crate) fn forget_retrieval_structures(&self, prop: &str) {"),
        ("engram-graph/src/lib.rs", "pub(crate) fn end_the_pins(&self) {"),
        (
            "engram-graph/src/rel_index.rs",
            "pub(crate) fn let_go_of_rel_indexes(&self, kept: &dyn Fn(u32, u32) -> bool) {",
        ),
        (
            "engram-graph/src/point_index.rs",
            "pub(crate) fn let_go_of_point_indexes(&self, kept: &dyn Fn(u32) -> bool) {",
        ),
    ])
    .replace("self.columns_lock()", "self.prop_columns");
    let mut kept = Vec::new();
    let mut kept_of_one = Vec::new();
    // The store is the graph's rows, sealed, and lets go of its own.
    for (name, of) in fields.iter().filter(|(name, of)| !plain(of) && name != "store") {
        if !named(&all, name) && !reviewed(&[NO_VALUE], name) {
            kept.push(format!("{name}: {of}"));
        }
        if !named(&one, name) && !reviewed(&[NO_VALUE, NOT_BY_PROPERTY], name) {
            kept_of_one.push(format!("{name}: {of}"));
        }
    }
    assert!(
        kept.is_empty(),
        "a graph keeps these past its keys and nobody has said why: {kept:?}. What may hold a value is dropped in \
         `Graph::forget_all_cached`; anything else is named in this test."
    );
    assert!(
        kept_of_one.is_empty(),
        "a graph keeps these past the ENCRYPT of a property and nobody has said why: {kept_of_one:?}. What may hold a \
         property's values is dropped in `Graph::forget_property`; anything else is named in this test."
    );
    for name in NO_VALUE.iter().chain(NOT_BY_PROPERTY).flat_map(|(names, _)| names.iter()) {
        assert!(fields.iter().any(|(field, _)| field == name), "`{name}` is reviewed here and is no field of a graph");
    }
}

/// The statics of these lines that hold more than a number, outside every `thread_local!`.
fn statics(lines: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let l = line.trim_start_matches("pub(crate) ").trim_start_matches("pub ");
        let Some(rest) = l.strip_prefix("static ") else { continue };
        if i > 0 && lines[i - 1].starts_with("#[cfg(") {
            continue;
        }
        let Some((name, _)) = rest.split_once(':') else {
            out.push(rest.to_string());
            continue;
        };
        let said: String = lines[i..].iter().take(4).map(|l| l.trim()).collect();
        let of = said.split_once(" = ").map_or(said.as_str(), |(of, _)| of);
        let holds = ["Mutex<", "RwLock<", "LazyLock<", "OnceLock<", "ArcSwap"].iter().any(|how| of.contains(how));
        if holds && !of.contains("Mutex<()>") {
            out.push(name.to_string());
        }
    }
    out
}

/// Every served source file of the two crates.
fn files() -> Vec<String> {
    let mut out = Vec::new();
    let above = format!("{}/..", env!("CARGO_MANIFEST_DIR"));
    let mut stack = vec!["engram-graph/src".to_string(), "engram-cypher/src".to_string()];
    while let Some(at) = stack.pop() {
        for entry in std::fs::read_dir(format!("{above}/{at}")).unwrap_or_else(|e| panic!("read {at}: {e}")) {
            let entry = entry.expect("an entry");
            let path = format!("{at}/{}", entry.file_name().to_string_lossy());
            if entry.file_type().expect("its type").is_dir() {
                stack.push(path);
            } else if path.ends_with(".rs") && !path.ends_with("_tests.rs") {
                out.push(path);
            }
        }
    }
    out.sort();
    out
}

#[test]
fn what_the_process_keeps_beside_its_graphs_goes_with_them_or_holds_no_value() {
    let mut met = 0;
    let mut kept = Vec::new();
    for file in files() {
        for name in statics(&served(&source(&file))) {
            met += 1;
            if !BESIDE.iter().any(|(f, names, _)| *f == file && names.contains(&name.as_str())) {
                kept.push(format!("{file}: {name}"));
            }
        }
    }
    assert!(met > 15, "the source was read wrong: {met} statics met");
    assert!(
        kept.is_empty(),
        "the process keeps these beside its graphs and nobody has said why: {kept:?}. What holds a graph's values is \
         dropped from `Graph::forget_all_cached`; anything else is named in this test."
    );
    let all = bodies(&[ALL]);
    for asked in ["forget_kept_projections(self.graph_id)", "identity_cache::forget_coordinate(self.realm(), "] {
        assert!(all.contains(asked), "`forget_all_cached` no longer asks `{asked}`");
    }
}

/// The reader itself: what is written over two lines is read whole.
#[test]
fn a_field_and_a_static_are_read_however_they_are_written() {
    let text = "    pub(crate) count: U64Cell,\n    #[cfg(test)]\n    kept:\n        Mutex<Vec<Value>>,\n    shared: \
                std::sync::Arc<std::sync::atomic::AtomicU64>,\n    held: Atomics<Value>,";
    let fields = fields(&text.lines().collect::<Vec<_>>());
    let more: Vec<&str> = fields.iter().filter(|(_, of)| !plain(of)).map(|(name, _)| name.as_str()).collect();
    assert_eq!((fields.len(), more), (4, vec!["kept", "held"]));
    let text = "static ROWS: Mutex<Vec<Value>> = Mutex::new(Vec::new());\npub static LONG:\n    LazyLock<Rows> = x;\nstatic \
                N: AtomicU64 = AtomicU64::new(0);\n    static IN_A_THREAD: Mutex<Rows> = y;";
    assert_eq!(statics(&text.lines().collect::<Vec<_>>()), ["ROWS", "LONG"]);
}

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let s = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &s, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
}

fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "UNWIND range(0, 3999) AS i CREATE (:A {i: i, p: i % 5})");
    g
}

#[test]
fn a_pin_goes_with_its_graphs_caches() {
    let g = graph();
    g.snapshot_pin("held", 600_000, 0).expect("a pin");
    assert_eq!(g.snapshots(0).len(), 1, "the premise: it is held");
    g.forget_all_cached();
    assert_eq!(g.snapshots(0).len(), 0, "a pin and what its view cached outlived the graph's keys");
}

/// A COMMIT TELLS A COLUMN BEING GATHERED WHAT IT WROTE. The drop lands after it told, and the
/// column is kept without it: a step behind, so the next statement reads again.
#[test]
fn what_a_commit_told_a_column_being_gathered_goes_too() {
    const IN_STEP: &str = "graph.property column kept in step with the commits that landed while it was read";
    let sum = parse_any("MATCH (a:A) RETURN sum(a.p) AS s").expect("parse");
    for forgets in [false, true] {
        let g = graph();
        g.set_prop_column_restamp(true);
        let told = Arc::new(Mutex::new(false));
        let tell = Arc::clone(&told);
        let hook: MergeRaceHook = Arc::new(move |g: &Graph| {
            std::thread::scope(|s| {
                s.spawn(|| {
                    g.begin_txn().expect("begin");
                    run(g, "MATCH (a:A) WHERE a.i = 7 SET a.p = 1000");
                    g.commit_txn().expect("commit");
                });
            });
            *tell.lock().expect("told") = true;
            if forgets {
                g.forget_all_cached();
            }
        });
        g.set_column_gather_hook_for_test(true, Some(hook));
        let (_, counted) = engram_observe::with_counters(|| run_stmt(&g, &sum, BTreeMap::new()).expect("the sum"));
        assert!(*told.lock().expect("told"), "the premise: a commit landed as the column was gathered");
        assert_eq!(
            counted.contains_key(IN_STEP),
            !forgets,
            "what a commit told a column being gathered stood past the graph's keys"
        );
    }
}
