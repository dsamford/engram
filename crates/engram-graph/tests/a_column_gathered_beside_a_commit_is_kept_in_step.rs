// Real threads: a commit landing while another thread gathers a column is
// the behaviour under test.
#![allow(clippy::disallowed_methods)]
//! A property column gathered while commits land is kept in step with them
//! (ledger L-2305).
//!
//! On a loaded server an application counts its parked NewsArticles once a minute:
//! `MATCH (a:Basin) WHERE (a.acornSeason IS NULL OR
//! a.chestnutReach = 'pending') AND coalesce(a.chestnutPitch, 0) >=
//! $maxAttempts .. RETURN count(a)`, 217,000 articles, 1.0 to 11.5 s a
//! count where Neo4j takes 0.5 s and the label's cached columns answer in 20
//! ms. A commit carries the columns the cache holds past itself (ledger
//! L-2217), and a column still being gathered was in no cache: it was kept
//! a step behind every commit that had landed while it was read, the next
//! count retired it and walked the label again, and beside a commit every
//! five seconds a gather of one to five rarely ended with none.
//!
//! Held here, with a hook that lands commits inside a gather, before its
//! first read or after its last: the column is kept in step with a commit
//! that touches nothing of it, with one that writes its property, and with
//! members made and deleted, and the next statement is answered from it,
//! not from a walk; what a commit changed after the gather read it is read
//! again; a step the gather cannot follow (a write outside a transaction,
//! more nodes than a fold is worth, the fold off) leaves the column a step
//! behind, as it was; a column of an indexed property, judged by its
//! epochs, does not miss a commit that landed while it was read; and every
//! write of a graph's moves its commit sequence, which that last rule
//! stands on. Every answer is held to a twin graph that keeps no column and
//! took the same writes.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, MergeRaceHook, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const SERVED: &str = "graph.property column served";
const KEPT: &str = "graph.property column kept";
const FOLDED: &str = "graph.property column folded its pending delta";
const NOTED: &str = "graph.property column gather noted before its first read";
const CARRIED: &str = "graph.property column gather carried past an untouching commit";
const DELTA: &str = "graph.property column gather noted a commit's delta";
const OUT_OF_STEP: &str = "graph.property column gather fell out of step";
const IN_STEP: &str = "graph.property column kept in step with the commits that landed while it was read";
const PAIR_NOT_TAKEN: &str = "graph.property column epoch pair not taken: a commit landed while the column was read";

const MEMBERS: i64 = 4_000;

/// The rederive count's shape: a presence column (`q`) and a value column
/// (`p`).
const COUNT: &str = "MATCH (a:A) WHERE a.q IS NULL AND coalesce(a.p, 0) >= 3 RETURN count(a) AS n";
/// The same two columns, every member's.
const SUM: &str = "MATCH (a:A) RETURN sum(a.p) AS s, count(a.q) AS q, count(a) AS n";
/// A presence column alone.
const ABSENT: &str = "MATCH (a:A) WHERE a.q IS NULL RETURN count(a) AS n";

type Rows = Vec<Vec<Value>>;

fn run(g: &Graph, src: &str) -> Rows {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    run_query(g, &q, BTreeMap::new())
        .unwrap_or_else(|e| panic!("run {src}: {e:?}"))
        .rows
}

fn traced(g: &Graph, src: &str) -> (Rows, BTreeMap<String, u64>) {
    let (r, t) = engram_observe::with_trace(|| run(g, src));
    (r, t.counters().clone())
}

fn count_of(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// A write as the server runs it: a statement in a transaction of its own.
fn commit(g: &Graph, src: &str) {
    g.begin_txn().expect("begin");
    run_stmt(g, &parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}")), BTreeMap::new())
        .unwrap_or_else(|e| panic!("run {src}: {e:?}"));
    g.commit_txn().expect("commit");
}

/// 4,000 :A, `p` = i % 5 on all but every ninth, `q` on all but every fifth;
/// 500 :B. `cache`: the column cache on with the re-stamp (the subject), or
/// off (the twin). `indexed`: an index declared on `A.p`, whose column is
/// then judged by its epochs.
fn corpus(cache: bool, indexed: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    if cache {
        g.set_prop_column_restamp(true);
    } else {
        g.set_prop_column_budget(0);
    }
    run(
        &g,
        &format!(
            "UNWIND range(0, {}) AS i CREATE (:A {{i: i, p: CASE WHEN i % 9 = 0 THEN null ELSE i % 5 END, \
             q: CASE WHEN i % 5 = 1 THEN null ELSE 'x' END}})",
            MEMBERS - 1
        ),
    );
    run(&g, "UNWIND range(0, 499) AS i CREATE (:B {i: i, z: 0})");
    let ddl = |src: &str| {
        run_stmt(&g, &parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}")), BTreeMap::new())
            .unwrap_or_else(|e| panic!("run {src}: {e:?}"));
    };
    ddl("CREATE INDEX a_i FOR (a:A) ON (a.i)");
    ddl("CREATE INDEX b_i FOR (b:B) ON (b.i)");
    if indexed {
        ddl("CREATE INDEX a_p FOR (a:A) ON (a.p)");
        // Sought once, so that the index is built and the property has its
        // change log; and the columns let go, so that the first count
        // gathers them.
        run(&g, "MATCH (a:A) WHERE a.p = 3 RETURN count(a) AS n");
        if cache {
            g.set_prop_column_budget(0);
            g.set_prop_column_budget(512 << 20);
        }
    }
    g
}

/// Run `work` on another thread while this one stands inside a gather, and
/// wait for it. A commit that cannot land there, stopped by something the
/// gathering thread holds, would wait for ever: the process ends with a
/// line saying so instead.
fn beside(g: &Graph, work: impl Fn(&Graph) + Send + Sync) {
    let (done, landed) = std::sync::mpsc::channel::<()>();
    std::thread::scope(|s| {
        s.spawn(move || {
            work(g);
            let _ = done.send(());
        });
        if landed.recv_timeout(std::time::Duration::from_secs(120)).is_err() {
            eprintln!("a commit did not land inside the gather in two minutes: the gathering thread holds what it needs");
            std::process::exit(101);
        }
    });
}

/// What the commits landed inside a gather counted, on the thread that
/// committed them: a commit's step is where a note is carried or left.
type Landed = Arc<std::sync::Mutex<BTreeMap<String, u64>>>;

fn counted_by(landed: &Landed) -> BTreeMap<String, u64> {
    landed.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Land `writes`, each a commit of its own, from another thread, inside the
/// next whole-label gather of `g`'s: before its first read, or after its
/// last and before a column is kept.
fn land(g: &Graph, before_keep: bool, writes: &[&str]) -> Landed {
    let writes: Vec<String> = writes.iter().map(|w| (*w).to_string()).collect();
    let landed = Landed::default();
    let into = Arc::clone(&landed);
    let hook: MergeRaceHook = Arc::new(move |g: &Graph| {
        beside(g, |g| {
            let ((), t) = engram_observe::with_trace(|| {
                for w in &writes {
                    commit(g, w);
                }
            });
            let mut all = into.lock().unwrap_or_else(|e| e.into_inner());
            for (k, v) in t.counters() {
                *all.entry(k.clone()).or_default() += *v;
            }
        });
    });
    g.set_column_gather_hook_for_test(before_keep, Some(hook));
    landed
}

/// The count answers as the twin's does, from the columns its last run kept
/// and no walk; and the sum over the same columns answers as the twin's
/// (it may gather a column of its own the first time it runs).
fn served_as(g: &Graph, twin: &Graph, what: &str) -> BTreeMap<String, u64> {
    let (count, c) = traced(g, COUNT);
    assert_eq!(count, run(twin, COUNT), "{what}: the count answered apart from a walk");
    assert_eq!(count_of(&c, KEPT), 0, "{what}: a column was gathered again: {c:#?}");
    assert!(count_of(&c, SERVED) >= 2, "{what}: not answered from the columns: {c:#?}");
    assert_eq!(run(g, SUM), run(twin, SUM), "{what}: the sum answered apart from a walk");
    c
}

/// The one that failed: a count, a commit of an unrelated node landing
/// inside its gather, and the same count again, which is answered from the
/// columns the first one kept.
#[test]
fn a_commit_that_touches_nothing_of_the_columns_leaves_them_current() {
    for before_keep in [false, true] {
        let what = format!("an unrelated commit, before_keep {before_keep}");
        let g = corpus(true, false);
        let twin = corpus(false, false);
        let unrelated = ["MATCH (b:B {i: 3}) SET b.z = 1", "MATCH (b:B {i: 4}) SET b.z = 2"];
        let landed = land(&g, before_keep, &unrelated);
        let (count, c) = traced(&g, COUNT);
        assert_eq!(count, run(&twin, COUNT), "{what}");
        for w in unrelated {
            commit(&twin, w);
        }
        assert!(count_of(&c, NOTED) >= 1, "{what}: the gather filed no note: {c:#?}");
        assert_eq!(count_of(&c, KEPT), 2, "{what}: the count's two columns were not kept: {c:#?}");
        assert_eq!(count_of(&c, IN_STEP), 2, "{what}: not kept in step: {c:#?}");
        let l = counted_by(&landed);
        assert_eq!(count_of(&l, CARRIED), 4, "{what}: two commits, two notes: {l:#?}");
        assert_eq!(count_of(&l, DELTA) + count_of(&l, OUT_OF_STEP), 0, "{what}: {l:#?}");
        let c = served_as(&g, &twin, &what);
        assert_eq!(count_of(&c, FOLDED), 0, "{what}: nothing was pending: {c:#?}");
        // And a commit after the gather carries the kept columns as it
        // always did.
        commit(&g, "MATCH (b:B {i: 5}) SET b.z = 3");
        commit(&twin, "MATCH (b:B {i: 5}) SET b.z = 3");
        served_as(&g, &twin, &what);
    }
}

/// A commit that writes the columns after the gather read them: the first
/// count answers what it read, and the nodes the commit changed are read
/// again into the columns for the count after.
#[test]
fn what_a_commit_changed_after_the_gather_read_it_is_read_again() {
    let writes = [
        // 6: q absent, p 1. Counted once p is 4.
        "MATCH (a:A {i: 6}) SET a.p = 4",
        // 8: q present, p 3. Counted once q is gone.
        "MATCH (a:A {i: 8}) REMOVE a.q",
        // 11: q absent. Not counted absent any more.
        "MATCH (a:A {i: 11}) SET a.q = 'y'",
        // A member made, and one deleted.
        "CREATE (:A {i: 200001, p: 4})",
        "MATCH (a:A {i: 21}) DETACH DELETE a",
        // A member that joins by its label, and one that leaves.
        "MATCH (b:B {i: 7}) SET b:A, b.p = 3",
        "MATCH (a:A {i: 26}) REMOVE a:A",
        // The same property on another label's node: noted, and nothing of
        // the label's.
        "MATCH (b:B {i: 9}) SET b.p = 100",
    ];
    for before_keep in [false, true] {
        let what = format!("writes to the columns, before_keep {before_keep}");
        let g = corpus(true, false);
        let twin = corpus(false, false);
        let before = run(&twin, COUNT);
        let landed = land(&g, before_keep, &writes);
        let (count, c) = traced(&g, COUNT);
        for w in writes {
            commit(&twin, w);
        }
        let after = run(&twin, COUNT);
        assert_ne!(before, after, "the writes do not move the count");
        // The count beside the commits answers what each of its reads
        // found, its members before them and a column after: not held here.
        let _ = count;
        assert_eq!(count_of(&c, KEPT), 2, "{what}: {c:#?}");
        assert_eq!(count_of(&c, IN_STEP), 2, "{what}: {c:#?}");
        let l = counted_by(&landed);
        assert!(count_of(&l, DELTA) >= 8, "{what}: the commits' nodes were not noted: {l:#?}");
        assert_eq!(count_of(&l, OUT_OF_STEP), 0, "{what}: {l:#?}");
        let c = served_as(&g, &twin, &what);
        assert!(count_of(&c, FOLDED) >= 2, "{what}: the pending nodes were not read again: {c:#?}");
        served_as(&g, &twin, &what);
    }
}

/// A presence column alone, its commit landing after its read.
#[test]
fn a_presence_column_is_kept_in_step_too() {
    let g = corpus(true, false);
    let twin = corpus(false, false);
    let writes = ["MATCH (a:A {i: 8}) REMOVE a.q", "MATCH (a:A {i: 11}) SET a.q = 'y'", "CREATE (:A {i: 200002})"];
    let before = run(&twin, ABSENT);
    let _ = land(&g, true, &writes);
    let (count, c) = traced(&g, ABSENT);
    assert_eq!(count, before, "the commits landed after its read");
    for w in writes {
        commit(&twin, w);
    }
    assert_eq!((count_of(&c, KEPT), count_of(&c, IN_STEP)), (1, 1), "{c:#?}");
    let (count, c) = traced(&g, ABSENT);
    assert_eq!(count, run(&twin, ABSENT));
    assert_ne!(count, before);
    assert_eq!((count_of(&c, KEPT), count_of(&c, SERVED), count_of(&c, FOLDED)), (0, 1, 1), "{c:#?}");
}

/// A step the gather cannot follow leaves the column a step behind, as it
/// always was kept: the next statement walks, and answers as the twin.
#[test]
fn a_step_the_gather_cannot_follow_leaves_the_column_behind() {
    // More nodes than a fold is worth, half of the label, written to
    // `p`: its column is left behind, and the presence column of `q`, which
    // the commit did not touch, is carried. Written a value no node holds
    // (`p` is `i % 5` or null), so that every one of them changes: a SET of
    // the value a node holds writes nothing (ledger L-2397).
    let wide = format!("UNWIND range(100, {}) AS k MATCH (a:A {{i: k}}) SET a.p = 7", 100 + MEMBERS / 2 + 50);
    for (what, writes, fold, in_step, walked) in [
        ("more nodes than half of the label", vec![wide.as_str()], true, 1, 1),
        ("the fold off", vec!["MATCH (b:B {i: 3}) SET b.z = 1"], false, 0, 2),
    ] {
        let g = corpus(true, false);
        g.set_prop_column_fold(fold);
        let twin = corpus(false, false);
        let _ = land(&g, true, &writes);
        let (_, c) = traced(&g, COUNT);
        for w in &writes {
            commit(&twin, w);
        }
        assert_eq!(count_of(&c, IN_STEP), in_step, "{what}: {c:#?}");
        assert_eq!(count_of(&c, NOTED) >= 1, fold, "{what}: {c:#?}");
        let (count, c) = traced(&g, COUNT);
        assert_eq!(count, run(&twin, COUNT), "{what}");
        assert_eq!(count_of(&c, KEPT), walked, "{what}: the columns left behind were not gathered again: {c:#?}");
        assert_eq!(run(&g, SUM), run(&twin, SUM), "{what}");
    }

    // A write outside a transaction steps the graph with no plan to carry.
    let g = corpus(true, false);
    let twin = corpus(false, false);
    let outside: MergeRaceHook = Arc::new(|g: &Graph| {
        beside(g, |g| {
            run(g, "CREATE (:A {i: 200003, p: 4})");
        });
    });
    g.set_column_gather_hook_for_test(true, Some(outside));
    let (_, c) = traced(&g, COUNT);
    run(&twin, "CREATE (:A {i: 200003, p: 4})");
    assert_eq!(count_of(&c, KEPT), 2, "{c:#?}");
    let (count, c) = traced(&g, COUNT);
    assert_eq!(count, run(&twin, COUNT), "a write outside a transaction");
    assert_eq!(count_of(&c, KEPT), 2, "a write outside a transaction: the label was not walked again: {c:#?}");
    assert_eq!(run(&g, SUM), run(&twin, SUM), "a write outside a transaction");
}

/// A commit of a quarter of the label, each node with the value written,
/// beside the gather is noted, and the next read folds it and walks nothing.
#[test]
fn a_gather_takes_as_many_carried_values_as_a_kept_column() {
    let what = "a quarter of the label written beside its gather";
    let write = format!("UNWIND range(100, {}) AS k MATCH (a:A {{i: k}}) SET a.p = 7", 99 + MEMBERS / 4);
    let (g, twin) = (corpus(true, false), corpus(false, false));
    let _ = land(&g, true, &[write.as_str()]);
    let (_, c) = traced(&g, COUNT);
    commit(&twin, &write);
    assert_eq!(count_of(&c, IN_STEP), 2, "{what}: not kept in step: {c:#?}");
    let c = served_as(&g, &twin, what);
    assert!(count_of(&c, FOLDED) >= 1, "{what}: {c:#?}");
}

/// A column of an indexed property is judged by its label's and its
/// property's epochs, which are read when it is kept: a commit that landed
/// while it was read is counted in them, and the gather read its node
/// before it. The pair is not taken then, with the notes or without.
#[test]
fn a_column_of_an_indexed_property_does_not_miss_a_commit_that_landed_while_it_was_read() {
    let writes = ["MATCH (a:A {i: 6}) SET a.p = 4", "CREATE (:A {i: 200004, p: 4})"];
    for fold in [true, false] {
        let what = format!("an indexed property, fold {fold}");
        let g = corpus(true, true);
        g.set_prop_column_fold(fold);
        let twin = corpus(false, true);
        let before = run(&twin, COUNT);
        let _ = land(&g, true, &writes);
        let (count, c) = traced(&g, COUNT);
        assert_eq!(count, before, "{what}: the commits landed after its read");
        for w in writes {
            commit(&twin, w);
        }
        assert!(count_of(&c, PAIR_NOT_TAKEN) >= 1, "{what}: {c:#?}");
        let (count, c) = traced(&g, COUNT);
        let want_count = run(&twin, COUNT);
        assert_ne!(want_count, before, "the writes do not move the count");
        assert_eq!(count, want_count, "{what}: the count missed a commit that landed while its column was read");
        assert_eq!(
            run(&g, SUM),
            run(&twin, SUM),
            "{what}: the sum missed a commit that landed while its column was read"
        );
        if fold {
            assert_eq!(count_of(&c, KEPT), 0, "{what}: a column was gathered again: {c:#?}");
            assert!(count_of(&c, FOLDED) >= 1, "{what}: {c:#?}");
        }
    }

    // With no commit landing, the pair is taken as it was: the column
    // outlives a commit that touches neither its label nor its property,
    // by its epochs.
    let g = corpus(true, true);
    let twin = corpus(false, true);
    let (_, c) = traced(&g, COUNT);
    assert_eq!(count_of(&c, PAIR_NOT_TAKEN), 0, "{c:#?}");
    commit(&g, "MATCH (b:B {i: 3}) SET b.z = 1");
    commit(&twin, "MATCH (b:B {i: 3}) SET b.z = 1");
    served_as(&g, &twin, "an indexed property, no commit landing");
}

/// THE FACT THE PAIR'S RULE STANDS ON: every write of a graph's moves its
/// commit sequence, in a transaction or outside one, so "the vintage at the
/// keep is the gather's stamp" says no write landed while the column was
/// read. A writer that did not move it would be a hole in the rule exactly
/// there. Each kind of write, both ways, and the graph's own entry for a
/// node made outside a statement.
#[test]
fn every_write_moves_the_graphs_commit_sequence() {
    let g = corpus(true, false);
    let writes = |n: i64| -> Vec<String> {
        vec![
            format!("CREATE (:A {{i: {n}, p: 1}})"),
            format!("MATCH (a:A {{i: {n}}}) SET a.p = 2"),
            format!("MATCH (a:A {{i: {n}}}) SET a.q = 'x'"),
            format!("MATCH (a:A {{i: {n}}}) REMOVE a.q"),
            format!("MATCH (a:A {{i: {n}}}) SET a:C"),
            format!("MATCH (a:A {{i: {n}}}) REMOVE a:C"),
            format!("MATCH (a:A {{i: {n}}}), (b:B {{i: 5}}) CREATE (a)-[:R {{w: 1}}]->(b)"),
            format!("MATCH (:A {{i: {n}}})-[r:R]->() SET r.w = 2"),
            format!("MATCH (:A {{i: {n}}})-[r:R]->() DELETE r"),
            format!("MERGE (m:A {{i: {}}}) ON CREATE SET m.p = 3", n + 1),
            format!("MATCH (a:A {{i: {n}}}) DETACH DELETE a"),
        ]
    };
    for (outside, n) in [(true, 300_000i64), (false, 310_000)] {
        for w in writes(n) {
            let before = g.commit_seq();
            if outside {
                run(&g, &w);
            } else {
                commit(&g, &w);
            }
            assert!(
                g.commit_seq() > before,
                "`{w}` (outside a transaction: {outside}) did not move the commit sequence from {before}"
            );
        }
    }
    let before = g.commit_seq();
    let props = BTreeMap::from([("i".to_string(), Value::Int(320_000))]);
    g.create_node(&["A".to_string()], &props).expect("a node");
    assert!(g.commit_seq() > before, "a node made through the graph did not move the commit sequence");
    // And a transaction that writes nothing is no commit: the columns kept
    // before it are served after it.
    let twin = corpus(false, false);
    let _ = traced(&g, COUNT);
    let before = g.commit_seq();
    commit(&g, "MATCH (a:A {i: 999999}) SET a.p = 1");
    assert_eq!(g.commit_seq(), before, "a transaction that wrote nothing moved the commit sequence");
    let (_, c) = traced(&g, COUNT);
    assert_eq!(count_of(&c, KEPT), 0, "{c:#?}");
    let _ = twin;
}

/// Random commits landing inside random gathers, a round at a time: every
/// answer is the twin's, and the statement after a gather is answered from
/// its columns wherever the gather could follow the commits.
#[test]
fn random_commits_inside_gathers_answer_as_a_walk() {
    let g = corpus(true, false);
    let twin = corpus(false, false);
    let mut seed: u64 = 0x2305_2305_2305_2305;
    let mut next = |n: u64| -> u64 {
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (seed >> 33) % n
    };
    let mut made = 300_000i64;
    let (mut in_step, mut regathered) = (0u64, 0u64);
    for round in 0..60 {
        // The columns let go, so that the next count gathers them.
        g.set_prop_column_budget(0);
        g.set_prop_column_budget(512 << 20);
        let mut writes: Vec<String> = Vec::new();
        for _ in 0..=next(3) {
            let i = next(MEMBERS as u64) as i64;
            writes.push(match next(9) {
                0 => format!("MATCH (a:A {{i: {i}}}) SET a.p = {}", next(7)),
                1 => format!("MATCH (a:A {{i: {i}}}) SET a.p = null"),
                2 => format!("MATCH (a:A {{i: {i}}}) REMOVE a.q"),
                3 => format!("MATCH (a:A {{i: {i}}}) SET a.q = 'r'"),
                4 => {
                    made += 1;
                    format!("CREATE (:A {{i: {made}, p: {}}})", next(6))
                }
                5 => format!("MATCH (a:A {{i: {i}}}) DETACH DELETE a"),
                6 => format!("MATCH (b:B {{i: {}}}) SET b.z = {round}", next(500)),
                7 => format!("MATCH (b:B {{i: {}}}) SET b:A, b.p = 4", next(500)),
                _ => format!("UNWIND range({i}, {}) AS k MATCH (a:A {{i: k}}) SET a.p = 6, a.q = null", i + 20),
            });
        }
        let refs: Vec<&str> = writes.iter().map(String::as_str).collect();
        let _ = land(&g, next(2) == 1, &refs);
        let (_, c) = traced(&g, COUNT);
        in_step += count_of(&c, IN_STEP);
        for w in &writes {
            commit(&twin, w);
        }
        for ask in 0..2 {
            let (count, c) = traced(&g, COUNT);
            assert_eq!(count, run(&twin, COUNT), "round {round}, ask {ask}, after {writes:?}: the count");
            assert_eq!(run(&g, SUM), run(&twin, SUM), "round {round}, ask {ask}, after {writes:?}: the sum");
            regathered += count_of(&c, KEPT);
        }
    }
    assert!(in_step >= 40, "the gathers were not kept in step: {in_step}");
    assert_eq!(regathered, 0, "a column kept in step was gathered again");
}
