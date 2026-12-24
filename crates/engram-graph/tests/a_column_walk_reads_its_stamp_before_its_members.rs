// Real threads: a commit landing while another thread walks a label is the
// behaviour under test.
#![allow(clippy::disallowed_methods)]
//! A label's column walk stamps itself before it reads the label's members,
//! so a commit that lands while it reads never leaves a column current
//! without that commit's node (ledger L-2354).
//!
//! precision_locking_churn failed about one run in a hundred: a client's
//! `MATCH (n:Churn {k, owner}) DELETE n` was acknowledged and deleted
//! nothing, the node its own CREATE had made just before. A probe that asked
//! after every create found the same miss under reads, through a cached
//! property column: a whole-label walk with no gather note (the re-stamp or
//! the fold off: the server's default) read the label's members, then the
//! stamp it keeps its columns at. A commit landing between the two was
//! counted in the stamp and absent from the members, so the columns were
//! kept current at the stamp without its node, and the committer's next
//! statement, served from them, counted the label as if the node did not
//! exist: a read-your-own-writes miss, and in a write a silently lost delete
//! or update.
//!
//! Held here, with the gather hook landing commits just after the walk read
//! its members, with the re-stamp off and on: the count after answers as a
//! twin graph that keeps no column, and the first count's own answer is the
//! members it read.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, MergeRaceHook, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const SERVED: &str = "graph.property column served";
const KEPT: &str = "graph.property column kept";

const MEMBERS: i64 = 4_000;

/// A count over two value columns, as the churn test's MATCH filters. In
/// `coalesce`, so that no seek answers it: the churn test's label stayed
/// under the seek's floor, and a filter no index serves walks the label.
const COUNT: &str = "MATCH (a:A) WHERE coalesce(a.k, 0) = 777777 AND coalesce(a.owner, -1) = 3 RETURN count(a) AS n";
/// A count over the label whole.
const ALL: &str = "MATCH (a:A) WHERE coalesce(a.owner, -1) >= 0 RETURN count(a) AS n";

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

/// 4,000 :A with `k` and `owner`. `cache`: the column cache on (the subject),
/// with the re-stamp as `restamp` says; off (the twin).
fn corpus(cache: bool, restamp: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    if cache {
        g.set_prop_column_restamp(restamp);
    } else {
        g.set_prop_column_budget(0);
    }
    run(&g, &format!("UNWIND range(0, {}) AS i CREATE (:A {{k: i, owner: i % 8}})", MEMBERS - 1));
    g
}

/// Run `work` on another thread while this one stands inside the walk, and
/// wait for it. A commit that cannot land there, stopped by something the
/// walking thread holds, would wait for ever: the process ends with a line
/// saying so instead.
fn beside(g: &Graph, work: impl Fn(&Graph) + Send + Sync) {
    let (done, landed) = std::sync::mpsc::channel::<()>();
    std::thread::scope(|s| {
        s.spawn(move || {
            work(g);
            let _ = done.send(());
        });
        if landed.recv_timeout(std::time::Duration::from_secs(120)).is_err() {
            eprintln!("a commit did not land inside the walk in two minutes: the walking thread holds what it needs");
            std::process::exit(101);
        }
    });
}

/// Land `writes`, each a commit of its own from another thread, just after
/// the next whole-label walk of `g`'s has read its members.
fn land_after_the_members(g: &Graph, writes: &[&str]) {
    let writes: Vec<String> = writes.iter().map(|w| (*w).to_string()).collect();
    let hook: MergeRaceHook = Arc::new(move |g: &Graph| {
        beside(g, |g| {
            for w in &writes {
                commit(g, w);
            }
        });
    });
    g.set_column_gather_hook_for_test(false, Some(hook));
}

/// THE MISS: a member made just after the walk read the label's members is
/// counted by the next statement. With the re-stamp off (the default), the
/// walk files no note and its own stamp is what keeps the columns; with it
/// on, the note's. Either way the count after the walk is the twin's.
#[test]
fn a_member_made_while_the_walk_read_is_counted_by_the_next_statement() {
    for restamp in [false, true] {
        let what = format!("restamp {restamp}");
        let g = corpus(true, restamp);
        let twin = corpus(false, restamp);
        let made = "CREATE (:A {k: 777777, owner: 3})";
        land_after_the_members(&g, &[made]);
        let (first, c) = traced(&g, COUNT);
        commit(&twin, made);
        // The walk read the members before the node was made: it answers
        // as they stood.
        assert_eq!(first, vec![vec![Value::Int(0)]], "{what}: the walk's own answer: {c:#?}");
        assert!(count_of(&c, KEPT) >= 1, "{what}: the walk kept no column, so nothing here is held: {c:#?}");
        // The committer's next statement finds the node it made, as the twin
        // does, however the columns are served.
        let (after, c) = traced(&g, COUNT);
        assert_eq!(after, run(&twin, COUNT), "{what}: the node made beside the walk was not counted: {c:#?}");
        assert_eq!(after, vec![vec![Value::Int(1)]], "{what}");
        assert_eq!(run(&g, ALL), run(&twin, ALL), "{what}: the label's count");
        // And the columns, kept again, serve the next count from the cache.
        let (again, c) = traced(&g, COUNT);
        assert_eq!(again, vec![vec![Value::Int(1)]], "{what}");
        assert!(count_of(&c, SERVED) >= 1, "{what}: the columns were not kept again: {c:#?}");
    }
}

/// A member deleted just after the walk read the members is not counted by
/// the next statement.
#[test]
fn a_member_deleted_while_the_walk_read_is_gone_for_the_next_statement() {
    for restamp in [false, true] {
        let what = format!("restamp {restamp}");
        let g = corpus(true, restamp);
        let twin = corpus(false, restamp);
        commit(&g, "CREATE (:A {k: 777777, owner: 3})");
        commit(&twin, "CREATE (:A {k: 777777, owner: 3})");
        let gone = "MATCH (a:A {k: 777777}) DETACH DELETE a";
        land_after_the_members(&g, &[gone]);
        let (first, _) = traced(&g, COUNT);
        commit(&twin, gone);
        let _ = first;
        let (after, c) = traced(&g, COUNT);
        assert_eq!(after, run(&twin, COUNT), "{what}: a node deleted beside the walk was counted: {c:#?}");
        assert_eq!(after, vec![vec![Value::Int(0)]], "{what}");
    }
}
