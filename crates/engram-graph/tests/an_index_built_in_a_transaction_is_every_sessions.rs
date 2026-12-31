//! AN INDEX BUILT INSIDE A TRANSACTION IS EVERY SESSION'S, AND THE
//! TRANSACTION STILL SEES ITS OWN WRITES THROUGH IT.
//!
//! The index holds the label's committed members, and what the transaction has
//! deleted, made, changed, or moved into or out of the label is laid over it
//! at each look, for that transaction alone: in the next statement and in the
//! same one. Another session, on a thread of its own, sees none of it until
//! the commit, and none at all after a rollback. One case for each kind of
//! index and each change.
//!
//! And an index taken from its file inside a transaction, which is caught up
//! over the label's members or cut to them, is held to the committed ones as
//! a build is.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;
use engram_store::paged::BlockCache;

const MINE: (Realm, Namespace) = (Realm(1), Namespace(1));
const RANGE_BUILT: &str = "graph.range index builds";

type Counters = BTreeMap<String, u64>;

/// What one node holds under each index: its hue, its berth, its note.
type Words = (&'static str, &'static str, &'static str);

/// The member that stands, the node outside the label, and what a change of
/// values leaves.
const WORDS: [Words; 3] = [("opal", "dock", "zebra"), ("jade", "quay", "walrus"), ("onyx", "pier", "gecko")];
/// How many of each a session sees that no transaction has touched.
const UNTOUCHED: [i64; 3] = [1, 0, 0];

/// A change, its text, and how many of each of [`WORDS`] it leaves.
type Change = (&'static str, &'static str, [i64; 3]);
const CHANGES: [Change; 4] = [
    ("a delete", "MATCH (c:Crate {n: 7777}) DETACH DELETE c", [0, 0, 0]),
    ("a label taken off", "MATCH (c:Crate {n: 7777}) REMOVE c:Crate", [0, 0, 0]),
    ("a label put on", "MATCH (l:Loose) SET l:Crate", [1, 1, 0]),
    ("values changed", "MATCH (c:Crate {n: 7777}) SET c.hue = 'onyx', c.berth = 'pier', c.note = 'gecko'", [0, 0, 1]),
];

/// The kinds, and what counts a build of each inside the transaction.
const KINDS: [(&str, Option<&str>); 6] = [
    ("range", Some(RANGE_BUILT)),
    ("list", Some(RANGE_BUILT)),
    ("prefix", None),
    ("composite", Some(RANGE_BUILT)),
    ("text", Some("graph.trigram index built")),
    ("fulltext", Some("graph.term index built")),
];

fn ask(kind: &str, (hue, berth, note): Words) -> String {
    match kind {
        "range" => format!("MATCH (x:Crate {{hue: '{hue}'}}) RETURN count(x) AS k"),
        "list" => format!("MATCH (x:Crate) WHERE x.hue IN ['{hue}', 'none'] RETURN count(x) AS k"),
        "prefix" => format!("MATCH (x:Crate) WHERE x.hue STARTS WITH '{hue}' RETURN count(x) AS k"),
        "composite" => format!("MATCH (x:Crate {{hue: '{hue}', berth: '{berth}'}}) RETURN count(x) AS k"),
        "text" => format!("MATCH (x:Crate) WHERE x.note CONTAINS '{note}' RETURN count(x) AS k"),
        "fulltext" => {
            format!("CALL db.index.fulltext.queryNodes('crate_words', '{note}') YIELD node RETURN count(node) AS k")
        }
        other => panic!("no such kind: {other}"),
    }
}

fn run(g: &Graph, src: &str) {
    run_stmt(g, &parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}")), BTreeMap::new())
        .unwrap_or_else(|e| panic!("run `{src}`: {e}"));
}

fn commit(g: &Graph, src: &str) {
    g.begin_txn().expect("begin");
    run(g, src);
    g.commit_txn().expect("commit");
}

/// The one integer `src` answers, and what the run counted.
fn count(g: &Graph, src: &str) -> (i64, Counters) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let (rows, trace) = engram_observe::with_trace(|| {
        run_query(g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
    });
    match rows.as_slice() {
        [row] => match row.as_slice() {
            [Value::Int(n)] => (*n, trace.counters().clone()),
            other => panic!("`{src}`: not a count: {other:?}"),
        },
        other => panic!("`{src}`: not one row: {other:?}"),
    }
}

/// What `kind` answers for each of [`WORDS`].
fn all(g: &Graph, kind: &str) -> [i64; 3] {
    WORDS.map(|w| count(g, &ask(kind, w)).0)
}

/// [`all`], asked by another session, on a thread of its own.
fn all_by_another(g: &Graph, kind: &str) -> [i64; 3] {
    std::thread::scope(|s| s.spawn(|| all(g, kind)).join().expect("the other session"))
}

const MEMBERS: &str = "UNWIND range(0, 699) AS i CREATE (:Crate {n: i, hue: 'h' + toString(i % 9), \
                       berth: 'b' + toString(i % 7), note: 'plain ' + toString(i)})";
const THE_ONE: &str = "CREATE (:Crate {n: 7777, hue: 'opal', berth: 'dock', note: 'zebra'})";

/// 701 `:Crate` nodes, past the seek's floor, and one `:Loose`; an index of
/// each kind declared and none built.
fn yard() -> Graph {
    let g = Graph::new(Store::new(), MINE.0, MINE.1);
    for ddl in [
        "CREATE INDEX crate_hue FOR (c:Crate) ON (c.hue)",
        "CREATE INDEX crate_both FOR (c:Crate) ON (c.hue, c.berth)",
        "CREATE TRIGRAM INDEX crate_note FOR (c:Crate) ON (c.note)",
        "CREATE FULLTEXT INDEX crate_words FOR (c:Crate) ON EACH [c.note]",
    ] {
        run(&g, ddl);
    }
    commit(&g, MEMBERS);
    commit(&g, THE_ONE);
    commit(&g, "CREATE (:Loose {n: 8888, hue: 'jade', berth: 'quay', note: 'walrus'})");
    g
}

/// `kind`'s index built inside a transaction after each change: what the
/// transaction, another session beside it, and both after its end are
/// answered.
fn built_inside(kind: &str, commits: bool) {
    let built = KINDS.iter().find(|(k, _)| *k == kind).and_then(|(_, c)| *c);
    let mut wrong: Vec<String> = Vec::new();
    for (what, change, left) in CHANGES {
        let g = yard();
        g.begin_txn().expect("begin");
        run(&g, change);
        let (first, counters) = count(&g, &ask(kind, WORDS[0]));
        if let Some(built) = built {
            assert!(counters.contains_key(built), "set-up: the transaction built no {kind} index after {what}: {counters:#?}");
        }
        let mut say = |who: &str, got: [i64; 3], want: [i64; 3]| {
            if got != want {
                wrong.push(format!("after {what}, {who}: {got:?} for {want:?}"));
            }
        };
        say("the transaction's first look", [first, left[1], left[2]], left);
        say("the transaction", all(&g, kind), left);
        say("another session beside it", all_by_another(&g, kind), UNTOUCHED);
        let after = if commits {
            g.commit_txn().expect("commit");
            left
        } else {
            g.rollback_txn();
            UNTOUCHED
        };
        say("another session after it", all_by_another(&g, kind), after);
        say("its own session after it", all(&g, kind), after);
    }
    let end = if commits { "commits" } else { "rolls back" };
    assert!(wrong.is_empty(), "a {kind} index built in a transaction that {end} is answered wrong: {}", wrong.join("; "));
}

#[test]
fn a_range_index_built_in_a_transaction_that_rolls_back_holds_every_member() {
    built_inside("range", false);
    built_inside("list", false);
    built_inside("prefix", false);
}

#[test]
fn a_composite_index_built_in_a_transaction_that_rolls_back_holds_every_member() {
    built_inside("composite", false);
}

#[test]
fn a_text_index_built_in_a_transaction_that_rolls_back_holds_every_member() {
    built_inside("text", false);
}

#[test]
fn a_fulltext_index_built_in_a_transaction_that_rolls_back_holds_every_member_and_no_other() {
    built_inside("fulltext", false);
}

#[test]
fn an_index_built_in_a_transaction_that_commits_holds_what_it_wrote() {
    for (kind, _) in KINDS {
        built_inside(kind, true);
    }
}

/// The change and the look in ONE statement.
#[test]
fn a_statement_sees_its_own_writes_through_the_index_it_builds() {
    let mut wrong: Vec<String> = Vec::new();
    for (kind, _) in KINDS {
        for (what, change, left) in CHANGES {
            for (w, want) in WORDS.into_iter().zip(left) {
                let g = yard();
                g.begin_txn().expect("begin");
                let (n, _) = count(&g, &format!("{change} WITH count(*) AS done {}", ask(kind, w)));
                g.rollback_txn();
                if n != want {
                    wrong.push(format!("{kind}, {what}, `{}`: {n} for {want}", w.0));
                }
                let after = all_by_another(&g, kind);
                if after != UNTOUCHED {
                    wrong.push(format!("{kind}, {what}, rolled back: {after:?} for {UNTOUCHED:?}"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "a statement's own writes, or a rolled back one's: {}", wrong.join("; "));
}

#[test]
fn a_node_the_transaction_deleted_is_no_end_of_a_shortest_path() {
    // Tens for the rows, ones for the paths in them. The OPTIONAL MATCH was shown to fail; the
    // plain form is the one a client writes.
    const PATHS: [(&str, &str, [i64; 2]); 2] = [
        (
            "from a bound start, OPTIONAL",
            "MATCH (a:Crate {hue: 'start'}) \
             OPTIONAL MATCH p = shortestPath((a)-[:ROPE*1..3]->(:Crate {hue: 'opal'})) \
             RETURN 10 * count(a) + count(p) AS k",
            [11, 10],
        ),
        (
            "both ends by their keys",
            "MATCH p = shortestPath((:Crate {hue: 'start'})-[:ROPE*1..3]->(:Crate {hue: 'opal'})) RETURN count(p) AS k",
            [1, 0],
        ),
    ];
    let g = yard();
    commit(&g, "MATCH (b:Crate {n: 7777}) CREATE (:Crate {n: 6666, hue: 'start'})-[:ROPE]->(b)");
    // A rope that stands: with none left of the type a statement is answered from its count, and
    // no end is looked for.
    commit(&g, "CREATE (:Crate {n: 6667, hue: 'left'})-[:ROPE]->(:Crate {n: 6668, hue: 'right'})");
    for (form, paths, [stands, gone]) in PATHS {
        assert_eq!(count(&g, paths).0, stands, "set-up: the path stands: {form}");
        g.begin_txn().expect("begin");
        run(&g, "MATCH (c:Crate {n: 7777}) DETACH DELETE c");
        let n = count(&g, paths).0;
        g.rollback_txn();
        assert_eq!(n, gone, "a path to a node the transaction deleted, or its row lost: {form}");
        assert_eq!(count(&g, paths).0, stands, "and it stands after the rollback: {form}");
    }
}

// ─── An index taken from its file ───────────────────────────────────────────

/// A directory of its own, removed after the test.
struct TmpDir(PathBuf);

impl TmpDir {
    fn new() -> TmpDir {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "engram-idx-in-a-txn-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("mkdir");
        TmpDir(p)
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn open(dir: &Path) -> (Store, Arc<BlockCache>) {
    Store::open_paged_dir_with_wal(dir, 1 << 20, &dir.join("engram.wal")).expect("open the paged directory")
}

/// The label's members on disk, their hue's index declared, and its file:
/// the label's own, or the whole partition's.
fn on_disk(dir: &Path, whole: bool) {
    let (store, cache) = open(dir);
    let g = Graph::new(store.clone(), MINE.0, MINE.1);
    run(&g, "CREATE INDEX crate_hue FOR (c:Crate) ON (c.hue)");
    commit(&g, MEMBERS);
    commit(&g, THE_ONE);
    store.seal();
    store.spill_sealed_into_reporting(dir, &cache).expect("spill");
    let written = if whole { g.persist_indexes(dir, &["hue"]) } else { g.persist_indexes_behind(dir) };
    assert_eq!(written.expect("persist"), 1, "set-up: the index persisted");
    if !whole {
        // Another member, which only the log holds: the file is caught up
        // over it.
        commit(&g, "CREATE (:Crate {n: 5000, hue: 'jade', berth: 'b3'})");
    }
    store.sync_pending().expect("the commits are durable in the log");
}

/// `n`'s node deleted, the index of its hue taken from its file inside the
/// transaction, and the transaction rolled back: the index holds it.
fn adopted_inside(whole: bool, n: i64, hue: &str) {
    let dir = TmpDir::new();
    on_disk(&dir.0, whole);
    let (store, _cache) = open(&dir.0);
    let g = Graph::new(store, MINE.0, MINE.1);
    let by_key = format!("MATCH (x:Crate {{hue: '{hue}'}}) RETURN count(x) AS k");
    g.begin_txn().expect("begin");
    run(&g, &format!("MATCH (c:Crate {{n: {n}}}) DETACH DELETE c"));
    let (inside, c) = count(&g, &by_key);
    g.rollback_txn();
    assert_eq!(c.get(RANGE_BUILT), None, "set-up: the index was built, not taken from its file: {c:#?}");
    assert_eq!(inside, 0, "the transaction does not see its own delete");
    let after = std::thread::scope(|s| s.spawn(|| count(&g, &by_key).0).join().expect("the other session"));
    assert_eq!(after, 1, "an index taken from its file lacks a node a rolled back transaction had deleted");
}

#[test]
fn a_labels_file_caught_up_in_a_transaction_that_rolls_back_holds_every_member() {
    adopted_inside(false, 5000, "jade");
}

#[test]
fn a_partitions_file_cut_to_a_label_in_a_transaction_that_rolls_back_holds_every_member() {
    adopted_inside(true, 7777, "opal");
}

/// The one range-index file in `dir`.
fn index_file(dir: &Path) -> PathBuf {
    let mut found: Vec<PathBuf> = std::fs::read_dir(dir)
        .expect("list")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "idx"))
        .collect();
    assert_eq!(found.len(), 1, "set-up: one index file: {found:?}");
    found.remove(0)
}

/// A FILE OF THE EARLIER MARK IS NOT TAKEN: the index it holds may lack a
/// node of its label, and nothing in it says so. The first look after the
/// start builds the index from the records, and the next persist writes the
/// file again.
#[test]
fn a_labels_file_of_the_earlier_mark_is_built_again_and_replaced() {
    let dir = TmpDir::new();
    on_disk(&dir.0, false);
    let path = index_file(&dir.0);
    let bytes = std::fs::read(&path).expect("read");
    // Whether the first look after a start builds the index.
    let builds = |g: &Graph| {
        let (n, c) = count(g, &ask("range", WORDS[0]));
        assert_eq!(n, 1, "the index does not answer after the start");
        c.contains_key(RANGE_BUILT)
    };
    {
        let (store, _cache) = open(&dir.0);
        assert!(!builds(&Graph::new(store, MINE.0, MINE.1)), "set-up: the file as it was written is not taken");
    }
    let mut old = b"ENGRIDWP".to_vec();
    old.extend_from_slice(&bytes[8..]);
    std::fs::write(&path, &old).expect("an earlier build's file");
    let (store, cache) = open(&dir.0);
    let g = Graph::new(store.clone(), MINE.0, MINE.1);
    assert!(builds(&g), "an earlier build's file was taken");
    store.seal();
    store.spill_sealed_into_reporting(&dir.0, &cache).expect("spill");
    assert_eq!(g.persist_indexes_behind(&dir.0).expect("persist"), 1, "the file is not written again");
    let now = std::fs::read(index_file(&dir.0)).expect("read");
    assert_eq!(now[..8], bytes[..8], "the file written again carries another mark");
}
