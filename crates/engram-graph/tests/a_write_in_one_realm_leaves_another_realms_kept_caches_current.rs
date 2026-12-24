#![allow(clippy::disallowed_methods)]
//! A write in one realm leaves another realm's kept caches current
//! (remediation plan M39).
//!
//! What a graph keeps between statements — an algorithm projection, the
//! relationship property values it has read, the date-ordered message index,
//! the column of a property no index covers, and a range index persisted
//! beside the store — was validated against the
//! STORE's commit clock, which every graph sharing the store moves. So one
//! tenant's commit threw away every other tenant's caches: each paid a rebuild
//! it had no reason to pay, and could time it — a statement that came back
//! slow said that some other realm had committed since the last one. They are
//! validated against the graph's own commit sequence now. Each case below has
//! its control beside it: a commit of the graph's OWN still retires what it
//! kept, or "kept" could be satisfied by a cache that never invalidates.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

type Rows = Vec<Vec<Value>>;

const MINE: (Realm, Namespace) = (Realm(1), Namespace(1));
const THEIRS: (Realm, Namespace) = (Realm(2), Namespace(1));

fn on(store: &Store, (r, n): (Realm, Namespace)) -> Graph {
    Graph::new(store.clone(), r, n)
}

fn ddl(g: &Graph, q: &str) {
    let s = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_stmt(g, &s, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{q}`: {e}"));
}

fn run(g: &Graph, q: &str) -> (Rows, BTreeMap<String, u64>) {
    let s = parse_statement(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    let (rows, t) = engram_observe::with_trace(|| {
        run_query(g, &s, BTreeMap::new())
            .unwrap_or_else(|e| panic!("run `{q}`: {e}"))
            .rows
    });
    (rows, t.counters().iter().map(|(k, v)| (k.clone(), *v)).collect())
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// Another realm's commit: a node of its own, nothing of ours.
fn they_commit(theirs: &Graph, i: usize) {
    ddl(theirs, &format!("CREATE (:Elsewhere {{i: {i}}})"));
}

// ─── The kept algorithm projection ─────────────────────────────────────────

const BUILT: &str = "algo.graph built";
const KEPT: &str = "algo.graph reused across statements: nothing committed since its build";

const WCC: &str = "CALL engram.algo.wcc.stats({nodeLabels: ['P'], relationshipTypes: ['W'], \
    orientation: 'NATURAL'}) YIELD nodeCount, relationshipCount RETURN nodeCount, relationshipCount";

/// Forty `:P` in a chain of `:W`.
fn chain(g: &Graph) {
    ddl(g, "UNWIND range(0, 39) AS i CREATE (:P {id: i})");
    ddl(
        g,
        "UNWIND range(0, 38) AS i MATCH (a:P {id: i}), (b:P {id: i + 1}) CREATE (a)-[:W]->(b)",
    );
}

// ─── The persisted range index ─────────────────────────────────────────────

const FROM_DISK: &str = "graph.range index served from disk";
const INDEX_BUILT: &str = "graph.range index builds";

/// A temp dir that removes itself; unique by pid + a process-local counter.
struct TmpDir(std::path::PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "engram-m39-{}-{}-{}",
            tag,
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

/// Our 200 `:Item {code}` and their 50, paged out, our index on `code`
/// persisted beside the segments, and the directory reopened: the server's
/// maintenance tick followed by a restart.
fn persisted(dir: &TmpDir) -> Store {
    let store = Store::new();
    let (mine, theirs) = (on(&store, MINE), on(&store, THEIRS));
    for i in 0..200 {
        ddl(&mine, &format!("CREATE (:Item {{code: 'c-{i}'}})"));
    }
    for i in 0..50 {
        ddl(&theirs, &format!("CREATE (:Item {{code: 't-{i}'}})"));
    }
    drop((mine, theirs));
    store.seal();
    let _ = store.into_paged(&dir.0, 1 << 20).expect("into_paged");
    let mine = on(&store, MINE);
    assert_eq!(mine.persist_indexes(&dir.0, &["code"]).expect("persist"), 1, "our sidecar was written");
    drop((mine, store));
    Store::open_paged_dir(&dir.0, 1 << 20).expect("reopen").0
}

fn probe(g: &Graph, code: &str) -> (Vec<u64>, BTreeMap<String, u64>) {
    let v = Value::Str(code.to_string());
    let (ids, t) = engram_observe::with_trace(|| {
        g.index_probe_eq("code", &v, None)
            .expect("probe")
            .expect("servable")
    });
    (ids, t.counters().clone())
}

#[test]
fn a_write_in_one_realm_leaves_another_realms_kept_caches_current() {
    // Both halves run before anything is asserted, so a failure names each.
    let mut failed: Vec<String> = Vec::new();

    // The kept projection.
    let store = Store::new();
    let (mine, theirs) = (on(&store, MINE), on(&store, THEIRS));
    chain(&mine);
    let (want, c) = run(&mine, WCC);
    assert_eq!(count(&c, BUILT), 1, "the first statement builds: {c:?}");
    for i in 0..3 {
        they_commit(&theirs, i);
        let (got, c) = run(&mine, WCC);
        assert_eq!(got, want);
        let (built, kept) = (count(&c, BUILT), count(&c, KEPT));
        if (built, kept) != (0, 1) {
            failed.push(format!(
                "another realm's commit #{i} threw our kept projection away: built {built}, kept {kept}"
            ));
        }
    }

    // The persisted index: opened before they write, served after.
    let dir = TmpDir::new("index");
    let reopened = persisted(&dir);
    let (mine, theirs) = (on(&reopened, MINE), on(&reopened, THEIRS));
    they_commit(&theirs, 0);
    let (ids, c) = probe(&mine, "c-7");
    let (served, built) = (count(&c, FROM_DISK), count(&c, INDEX_BUILT));
    if (served, built) != (1, 0) {
        failed.push(format!(
            "another realm's commit refused our persisted index: served {served}, built {built}"
        ));
    }
    assert_eq!(ids.len(), 1, "one of our items carries c-7: {ids:?}");
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

#[test]
fn a_commit_of_its_own_still_retires_the_kept_projection_and_the_persisted_index() {
    let store = Store::new();
    let mine = on(&store, MINE);
    chain(&mine);
    let _ = run(&mine, WCC);
    // One link of the chain goes.
    ddl(&mine, "MATCH (:P {id: 19})-[w:W]->(:P {id: 20}) DELETE w");
    let (got, c) = run(&mine, WCC);
    assert_eq!(count(&c, BUILT), 1, "our own commit must retire the projection: {c:?}");
    assert_eq!(got, vec![vec![Value::Int(40), Value::Int(38)]], "{got:?}");

    let dir = TmpDir::new("own");
    let reopened = persisted(&dir);
    let mine = on(&reopened, MINE);
    ddl(&mine, "CREATE (:Item {code: 'c-7'})");
    let (ids, c) = probe(&mine, "c-7");
    assert_eq!(count(&c, FROM_DISK), 0, "a persisted index older than our commit was served: {c:?}");
    assert_eq!(ids.len(), 2, "the index answers our new item too: {ids:?}");
}

// ─── The relationship property values already read ─────────────────────────

const SERVED: &str = "graph.relationship property served from values already read";
const DROPPED: &str = "graph.relationship property values dropped by a commit";

const MEMBERS: &str = "MATCH (f:Forum)-[m:HAS_MEMBER]->(p:Person) WHERE m.joinDate > 12 \
                       RETURN f.id AS forum, count(p) AS c ORDER BY forum";

fn memberships(g: &Graph) {
    ddl(g, "UNWIND range(0, 5) AS f CREATE (:Forum {id: f})");
    ddl(g, "UNWIND range(0, 299) AS i CREATE (:Person {id: i})");
    ddl(
        g,
        "MATCH (f:Forum), (p:Person) WHERE f.id = p.id % 6 \
         CREATE (f)-[:HAS_MEMBER {joinDate: p.id % 20}]->(p)",
    );
    let _ = g.warm();
}

#[test]
fn another_realms_commit_leaves_the_relationship_values_already_read() {
    let store = Store::new();
    let (mine, theirs) = (on(&store, MINE), on(&store, THEIRS));
    memberships(&mine);
    let (want, _) = run(&mine, MEMBERS);
    assert!(!want.is_empty(), "vacuous fixture");
    they_commit(&theirs, 0);
    let (got, c) = run(&mine, MEMBERS);
    assert_eq!(got, want);
    assert!(count(&c, SERVED) > 0, "nothing was served after their commit: {c:?}");
    assert_eq!(count(&c, DROPPED), 0, "their commit dropped our values: {c:?}");

    // The control: our own commit drops them, and the answer moves with it.
    ddl(&mine, "MATCH ()-[m:HAS_MEMBER]->() WHERE m.joinDate = 13 SET m.joinDate = 0");
    let (moved, c) = run(&mine, MEMBERS);
    assert!(count(&c, DROPPED) > 0, "our own commit did not retire the values: {c:?}");
    assert_ne!(moved, want, "a stale date was served after our own write");
}

// ─── The date-ordered per-creator message index ────────────────────────────

const DATE_INDEX: &str = "interp.pipeline date index built";

/// Person 0 knows 1-3, each the creator of twelve dated messages.
fn friends(g: &Graph) {
    // Off by default: a plan of one schema's names (ledger L-2725).
    g.set_ic2_ordered(true);
    ddl(g, "UNWIND [0, 1, 2, 3] AS i CREATE (:Person {id: i})");
    ddl(
        g,
        "MATCH (p:Person {id: 0}), (f:Person) WHERE f.id IN [1, 2, 3] CREATE (p)-[:KNOWS]->(f)",
    );
    ddl(
        g,
        "MATCH (f:Person) WHERE f.id > 0 UNWIND range(0, 11) AS k \
         CREATE (f)<-[:HAS_CREATOR]-(:Message {id: f.id * 100 + k, \
             creationDate: datetime.fromepochmillis(1300000000000 + (k + f.id) * 3600000)})",
    );
    let _ = g.warm();
}

const IC2: &str = "MATCH (:Person {id: 0})-[:KNOWS]-(friend:Person)<-[:HAS_CREATOR]-(message:Message) \
    WHERE message.creationDate <= datetime.fromepochmillis(1300000000000 + 8 * 3600000) \
    RETURN friend.id AS personId, message.id AS postOrCommentId, \
           message.creationDate AS postOrCommentCreationDate \
    ORDER BY postOrCommentCreationDate DESC, toInteger(postOrCommentId) ASC LIMIT 20";

#[test]
fn another_realms_commit_leaves_the_date_ordered_index() {
    let store = Store::new();
    let (mine, theirs) = (on(&store, MINE), on(&store, THEIRS));
    friends(&mine);
    let (want, c) = run(&mine, IC2);
    assert!(!want.is_empty(), "vacuous fixture");
    assert_eq!(count(&c, DATE_INDEX), 1, "the fast path did not build its index: {c:?}");
    they_commit(&theirs, 0);
    let (got, c) = run(&mine, IC2);
    assert_eq!(got, want);
    assert_eq!(count(&c, DATE_INDEX), 0, "their commit made us rebuild the date index: {c:?}");

    // The control: our own commit retires it — a message at the bound, the
    // newest a statement may return, so it ranks first.
    ddl(
        &mine,
        "MATCH (f:Person {id: 1}) CREATE (f)<-[:HAS_CREATOR]-(:Message {id: 199, \
         creationDate: datetime.fromepochmillis(1300000000000 + 8 * 3600000)})",
    );
    let (moved, c) = run(&mine, IC2);
    assert_eq!(count(&c, DATE_INDEX), 1, "our own commit did not retire the date index: {c:?}");
    assert!(moved.iter().any(|r| r[1] == Value::Int(199)), "our new message is missing: {moved:?}");
}

// ─── The column of a property no index covers ──────────────────────────────

const COLUMN_SERVED: &str = "graph.property column served";
const COLUMN_RETIRED: &str = "graph.property column retired by a commit";

const NICKS: &str = "MATCH (p:Person) RETURN p.nickname AS nick LIMIT 50";
const NICK_COUNT: &str = "MATCH (p:Person) WHERE p.nickname STARTS WITH 'N' RETURN count(p) AS c";

/// Three hundred `:Person`, each with a `nickname` nothing indexes: a
/// property with no change log, whose cached column had only the store's
/// clock to be judged by.
fn nicknamed(g: &Graph) {
    ddl(g, "UNWIND range(0, 299) AS i CREATE (:Person {id: i, nickname: 'N' + toString(i)})");
}

#[test]
fn another_realms_commit_leaves_the_column_of_a_property_no_index_covers() {
    let store = Store::new();
    let (mine, theirs) = (on(&store, MINE), on(&store, THEIRS));
    nicknamed(&mine);
    let mut failed: Vec<String> = Vec::new();
    for q in [NICKS, NICK_COUNT] {
        let (want, _) = run(&mine, q);
        assert!(!want.is_empty(), "vacuous fixture");
        let (_, c) = run(&mine, q);
        assert!(count(&c, COLUMN_SERVED) > 0, "`{q}` reads no kept column, so this proves nothing: {c:?}");
        for i in 0..3 {
            they_commit(&theirs, i);
            let (got, c) = run(&mine, q);
            assert_eq!(got, want);
            let (served, retired) = (count(&c, COLUMN_SERVED), count(&c, COLUMN_RETIRED));
            if served == 0 || retired != 0 {
                failed.push(format!(
                    "another realm's commit #{i} retired our nickname column under `{q}`: served {served}, \
                     retired {retired}"
                ));
            }
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));

    // The control: our own commit retires it, and the answer moves with it.
    let (before, _) = run(&mine, NICKS);
    ddl(&mine, "MATCH (p:Person {id: 7}) SET p.nickname = 'CHANGED'");
    let (after, c) = run(&mine, NICKS);
    assert!(count(&c, COLUMN_RETIRED) > 0, "our own commit did not retire the column: {c:?}");
    assert_ne!(after, before, "a stale nickname was served after our own write");
    assert!(after.contains(&vec![Value::Str("CHANGED".into())]), "our write is missing: {after:?}");
    let (counted, _) = run(&mine, NICK_COUNT);
    assert_eq!(counted, vec![vec![Value::Int(299)]], "the count still holds the nickname we replaced");
}

/// The nickname the listing answers for person 7: `0` as created, `k` once
/// commit `k` has replaced it.
fn seventh(rows: &Rows) -> u64 {
    match rows.get(7).and_then(|r| r.first()) {
        Some(Value::Str(s)) => s.strip_prefix('K').and_then(|k| k.parse().ok()).unwrap_or(0),
        other => panic!("person 7 has no nickname: {other:?}"),
    }
}

/// A transaction of `q`, committed: retried while it conflicts.
fn commit(g: &Graph, q: &str) {
    let s = parse_statement(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    loop {
        g.begin_txn().expect("begin");
        run_query(g, &s, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{q}`: {e}"));
        match g.commit_txn() {
            Ok(()) => return,
            Err(engram_graph::GraphError::TxnConflict) => continue,
            Err(e) => panic!("commit `{q}`: {e}"),
        }
    }
}

#[test]
fn a_kept_column_is_never_served_past_a_commit_that_returned_before_the_read_began() {
    // The stamp a kept column is judged by is the graph's own commit count,
    // read in one word with the commits publishing. Whether that holds with
    // commits landing beside the readers is this test: one session replaces
    // person 7's nickname again and again, another commits what touches no
    // nickname (the commit a re-stamp advances a column past), and readers
    // list the column throughout. A read begun after commit `k` returned
    // answers `k` or later, with the re-stamp off and on.
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    for restamp in [false, true] {
        let g = Arc::new(on(&Store::new(), MINE));
        nicknamed(&g);
        g.set_prop_column_restamp(restamp);
        let returned = Arc::new(AtomicU64::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let served = Arc::new(AtomicU64::new(0));
        let readers: Vec<_> = (0..3)
            .map(|_| {
                let (g, returned, stop, served) =
                    (Arc::clone(&g), Arc::clone(&returned), Arc::clone(&stop), Arc::clone(&served));
                std::thread::spawn(move || {
                    while !stop.load(Ordering::Acquire) {
                        let floor = returned.load(Ordering::Acquire);
                        let (rows, c) = run(&g, NICKS);
                        served.fetch_add(count(&c, COLUMN_SERVED), Ordering::Relaxed);
                        let got = seventh(&rows);
                        assert!(
                            got >= floor,
                            "a read begun after commit {floor} returned answered commit {got}'s nickname \
                             (re-stamp {restamp}): {c:?}"
                        );
                    }
                })
            })
            .collect();
        let beside = {
            let (g, stop) = (Arc::clone(&g), Arc::clone(&stop));
            std::thread::spawn(move || {
                let mut i = 0;
                while !stop.load(Ordering::Acquire) {
                    commit(&g, &format!("CREATE (:Elsewhere {{i: {i}}})"));
                    i += 1;
                    // Between commits the readers keep a column and are
                    // served it: a commit loop with no pause leaves no
                    // vintage standing long enough for either.
                    std::thread::sleep(std::time::Duration::from_micros(700));
                }
            })
        };
        // Two hundred replacements at the least, and on until a read has
        // been served from a kept column, the pause between them doubled
        // each two hundred, to 64 ms, within a minute (ledger L-2141): on a
        // machine whose cores are busy with other work a read could keep no
        // column inside a pause of 1 ms, and the arm, which proves something
        // only once a kept column was served, failed on its premise.
        let mut pause = std::time::Duration::from_millis(1);
        let bound = std::time::Instant::now() + std::time::Duration::from_secs(60);
        let mut k = 0u64;
        loop {
            k += 1;
            commit(&g, &format!("MATCH (p:Person {{id: 7}}) SET p.nickname = 'K{k}'"));
            returned.store(k, Ordering::Release);
            // Room for a reader to keep a column, and for the commit beside
            // to re-stamp it, before the next replacement.
            std::thread::sleep(pause);
            if k >= 200 && (served.load(Ordering::Relaxed) > 0 || std::time::Instant::now() > bound) {
                break;
            }
            if k.is_multiple_of(200) {
                pause = (pause * 2).min(std::time::Duration::from_millis(64));
            }
        }
        stop.store(true, Ordering::Release);
        for r in readers {
            r.join().expect("a reader was answered a nickname a returned commit had replaced");
        }
        beside.join().expect("the commits beside");
        assert_eq!(seventh(&run(&g, NICKS).0), k, "the last commit is not what the listing answers");
        assert!(
            served.load(Ordering::Relaxed) > 0,
            "no read was served from a kept column in {k} replacements over a minute (re-stamp {restamp}), so \
             this arm proved nothing"
        );
    }
}
