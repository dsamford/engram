//! Who may copy a cached column (ledger L-2626). A reader that may not copy
//! one, a seek, the ends of a hop or a walk over part of a label, declines
//! its fold at its look, before it reads a node, where it could not land it:
//! more than 256 notes pending, a statement holding the column, a noted node
//! below the column's last that the column does not hold, or the flag a
//! reader before it set where it found what only a copy takes. A serve of a
//! reader of the whole label copies a column at most twice for commits
//! landing during its copies before it walks its label.

use std::collections::BTreeMap;

use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_store::Store;

use crate::charge_tests::key;
use crate::{FOLD_HOOK, FOLDS_PAST_THE_LOOK, FoldAt, Graph, PropColumn, run_query, run_stmt};

/// Every member's `i` and `p`, read whole: what keeps `p`'s column.
const LIST: &str = "MATCH (a:A) RETURN a.i AS i, a.p AS p";

const DECLINED: &str = "graph.property column fold declined: its reader may not copy the column";
const IN_PLACE: &str = "graph.property column fold written where the column lies";
const SOUGHT: &str = "interp.columnar sought rows read from the cached columns";
const COPIED_HELD: &str = "graph.property column fold copied its column: a statement held it";
const WALKED: &str = "graph.property column serve walked its label past its copies";
const LOADED: &str = "interp.subquery hop loaded its far end's column whole";

/// The road II copies counted, for any why.
const COPIES: [&str; 5] = [
    COPIED_HELD,
    "graph.property column fold copied its column: more nodes than road I writes",
    "graph.property column fold copied its column: a node lost its value",
    "graph.property column fold copied its column: a node fell below its last",
    "graph.property column fold copied its column: its room was full",
];

/// 2,400 `:A`, `i` from 0, indexed, and `p` a short text on each but every
/// seventh, their writes noted on the cached columns for a fold; `p`'s
/// column kept by a read of the label.
fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_prop_column_restamp(true);
    run(
        &g,
        "UNWIND range(0, 2399) AS i \
         CREATE (:A {i: i, p: CASE WHEN i % 7 = 0 THEN null ELSE 'v' + toString(i) END})",
    );
    run_stmt(&g, &engram_cypher::parse_any("CREATE INDEX a_i FOR (a:A) ON (a.i)").expect("parse"), BTreeMap::new())
        .expect("the index");
    run(&g, LIST);
    g
}

fn run(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    run_query(g, &engram_cypher::parse_statement(q).expect("parse"), BTreeMap::new())
        .unwrap_or_else(|e| panic!("{q}: {e:?}"))
        .rows
}

/// A write as the server runs it: a statement in a transaction of its own.
fn commit(g: &Graph, q: &str) {
    g.begin_txn().expect("begin");
    run_stmt(g, &engram_cypher::parse_any(q).expect("parse"), BTreeMap::new()).unwrap_or_else(|e| panic!("{q}: {e:?}"));
    g.commit_txn().expect("commit");
}

/// A key read's answer, its trace, and how many folds on its thread went
/// past their look to their nodes.
type Seek = (Vec<Vec<Value>>, BTreeMap<String, u64>, u64);

/// A key read of member `i`'s `p` ([`Seek`]).
fn seek(g: &Graph, i: i64) -> Seek {
    let before = FOLDS_PAST_THE_LOOK.with(std::cell::Cell::get);
    let (rows, t) = engram_observe::with_trace(|| run(g, &format!("MATCH (a:A) WHERE a.i = {i} RETURN a.p AS p")));
    (rows, t.counters().clone(), FOLDS_PAST_THE_LOOK.with(std::cell::Cell::get) - before)
}

fn n(t: &BTreeMap<String, u64>, k: &str) -> u64 {
    t.get(k).copied().unwrap_or(0)
}

fn copies(t: &BTreeMap<String, u64>) -> u64 {
    COPIES.iter().map(|k| n(t, k)).sum()
}

fn text(s: &str) -> Vec<Vec<Value>> {
    vec![vec![Value::Str(s.into())]]
}

/// Whether `p`'s column carries the flag of a reader that may not copy it.
fn flagged(g: &Graph) -> bool {
    let p = key(g, "p");
    g.columns_lock().entries.get(&p).expect("p's column").needs_copy
}

/// A KEY READ WITH MORE THAN 256 NOTES PENDING READS ITS OWN ROWS AND
/// NOTHING ELSE. A commit changes 257 members; a key read finds them pending
/// at its look and declines, before it reads a noted node or decodes what a
/// commit carried, and reads its row by id.
#[test]
fn a_key_read_with_more_than_256_notes_pending_declines_before_it_reads_one() {
    let g = graph();
    commit(&g, "MATCH (a:A) WHERE a.i < 300 AND a.i % 7 <> 0 SET a.p = 'many'");
    let (rows, t, past) = seek(&g, 1);
    assert_eq!(rows, text("many"), "the key read's answer");
    assert_eq!(past, 0, "a key read read its noted nodes before it declined: {t:#?}");
    assert!(n(&t, DECLINED) >= 1, "the key read did not decline: {t:#?}");
    assert_eq!(copies(&t), 0, "a key read copied the column: {t:#?}");
}

/// AFTER A KEY READ FINDS A REMOVAL, THE NEXT DECLINES WITHOUT READING, UNTIL
/// A COPY LANDS. Member 8's `p` is removed. The first key read passes its
/// look, reads member 8, finds what only a copy takes, sets the flag and
/// reads its row by id; the next, of another member, declines at its look on
/// the flag. A read of the whole label copies the column and clears the flag;
/// a later commit is folded in place by the next key read, which is served
/// its row from the column.
#[test]
fn after_a_key_read_finds_a_removal_the_next_declines_without_reading() {
    let g = graph();
    commit(&g, "MATCH (a:A) WHERE a.i = 8 REMOVE a.p");
    let (rows, t, past) = seek(&g, 8);
    assert_eq!(rows, vec![vec![Value::Null]], "the first key read's answer");
    assert_eq!(past, 1, "the first key read did not read its node: {t:#?}");
    assert!(n(&t, DECLINED) >= 1, "the first key read did not decline: {t:#?}");
    assert!(flagged(&g), "the first key read set no flag");
    let (rows, t, past) = seek(&g, 9);
    assert_eq!(rows, text("v9"), "the second key read's answer");
    assert_eq!(past, 0, "the second key read read its nodes past the flag: {t:#?}");
    assert_eq!(copies(&t), 0, "a key read copied the column: {t:#?}");
    run(&g, LIST);
    assert!(!flagged(&g), "the copy of a read of the whole label left the flag");
    commit(&g, "MATCH (a:A) WHERE a.i = 53 SET a.p = 'after'");
    let (rows, t, _) = seek(&g, 53);
    assert_eq!(rows, text("after"), "the last key read's answer");
    assert_eq!(
        (n(&t, IN_PLACE), n(&t, DECLINED)),
        (1, 0),
        "the flag outlived the copy that cleared it: {t:#?}"
    );
    assert!(n(&t, SOUGHT) >= 1, "the last key read was not served from the column: {t:#?}");
}

/// THIRTY KEY READS ON A COLUMN WITH ONE INSERTED NODE COPY NOTHING. Member 7
/// held no `p` and is given one, below the column's last; thirty key reads at
/// once each decline at their look, reading no node, and answer by id.
#[test]
fn thirty_key_reads_on_a_column_with_an_inserted_node_decline_at_their_look() {
    let g = graph();
    commit(&g, "MATCH (a:A) WHERE a.i = 7 SET a.p = 'inserted'");
    std::thread::scope(|s| {
        let reads: Vec<_> = (0..30).map(|_| s.spawn(|| seek(&g, 7))).collect();
        for read in reads {
            let (rows, t, past) = read.join().expect("a key read");
            assert_eq!(rows, text("inserted"), "a key read's answer");
            assert_eq!(past, 0, "a key read read its nodes before it declined: {t:#?}");
            assert_eq!(copies(&t), 0, "a key read copied the column: {t:#?}");
            assert!(n(&t, DECLINED) >= 1, "a key read did not decline: {t:#?}");
        }
    });
}

/// One count of each project's open items: a hop per project, whose far
/// ends read `status` from `:Anvil`'s column.
const HOPS: &str = "MATCH (p:Aster) \
    RETURN p.id AS id, COUNT { (w:Anvil)-[:FORAGES_IN]->(p) WHERE w.status = 'open' } AS open \
    ORDER BY id";

/// THIRTY HOP READS ON A COLUMN WITH ONE INSERTED NODE COPY NOTHING, NOR
/// LOAD THE LABEL. Thirty projects of a hundred items each; every
/// thirteenth item has no `status`. A count of each project's open items
/// keeps `:Anvil`'s `status` column; item 13 is then given a status, below the
/// column's last. The next count's hops each decline at their look and gather
/// their own ends, or read them one by one: no copy is made and the label is
/// not read whole again, and the answer is the general road's.
#[test]
fn thirty_hop_reads_on_a_column_with_an_inserted_node_gather_their_own_ends() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_prop_column_restamp(true);
    let projects: Vec<u64> = (0..30i64)
        .map(|k| {
            let m = BTreeMap::from([("id".to_string(), Value::Str(format!("proj-{k:02}")))]);
            g.create_node(&["Aster".into()], &m).expect("a project")
        })
        .collect();
    for i in 0..3_000i64 {
        let mut m = BTreeMap::from([("id".to_string(), Value::Str(format!("wi-{i:05}")))]);
        if i % 13 != 0 {
            let status = if (i / 30) % 3 == 0 { "open" } else { "done" };
            m.insert("status".to_string(), Value::Str(status.into()));
        }
        let w = g.create_node(&["Anvil".into()], &m).expect("an item");
        g.create_rel(w, "FORAGES_IN", projects[(i % 30) as usize], &BTreeMap::new()).expect("its project");
    }
    let (_, warm) = engram_observe::with_trace(|| run(&g, HOPS));
    assert!(n(warm.counters(), LOADED) >= 1, "the fixture: the count kept no status column: {:#?}", warm.counters());
    commit(&g, "MATCH (w:Anvil) WHERE w.id = 'wi-00013' SET w.status = 'open'");
    let (rows, t) = engram_observe::with_trace(|| run(&g, HOPS));
    let t = t.counters().clone();
    assert_eq!(n(&t, LOADED), 0, "a hop loaded its label's column whole: {t:#?}");
    assert_eq!(copies(&t), 0, "a hop copied the column: {t:#?}");
    assert!(n(&t, DECLINED) >= 1, "no hop declined the fold: {t:#?}");
    g.set_columnar_scans(false);
    let want = run(&g, HOPS);
    g.set_columnar_scans(true);
    assert_eq!(rows, want, "the hops' answer");
}

/// A SERVE COPIES A COLUMN AT MOST TWICE FOR COMMITS LANDING DURING ITS
/// COPIES, THEN WALKS. A statement holds `p`'s column, and each copy that
/// lands is held as it lands, as a statement that read it would hold it, so
/// every fold copies; a writer lands a commit during every copy. A read of
/// the whole label makes two copies, each landing with the writer's notes
/// still pending, and then walks the label, counted, and answers every
/// commit. Holding only the first column, the second fold found its landed
/// copy held by nothing and wrote in place, so no second copy was lost.
#[test]
fn a_serve_copies_at_most_twice_for_commits_landing_during_its_copies() {
    let g = graph();
    let held = match g.prop_column("A", "p", false) {
        Some(PropColumn::Values(col)) => col,
        _ => panic!("p's column is not held"),
    };
    commit(&g, "MATCH (a:A) WHERE a.i % 50 = 3 AND a.i % 7 <> 0 SET a.p = 'first'");
    let p = key(&g, "p");
    let mut writes = 0;
    // The copies landed, each held from its landing until the read ends.
    let mut landed: Vec<PropColumn> = Vec::new();
    FOLD_HOOK.with(|h| {
        *h.borrow_mut() = Some(Box::new(move |g: &Graph, at: FoldAt| match at {
            FoldAt::Merging { .. } if writes < 5 => {
                let q = format!("MATCH (a:A) WHERE a.i % 50 = {} AND a.i % 7 <> 0 SET a.p = 'during {writes}'", 10 + writes);
                writes += 1;
                std::thread::scope(|s| {
                    s.spawn(|| commit(g, &q));
                });
            }
            FoldAt::Landed => {
                if let Some(e) = g.columns_lock().entries.get(&p) {
                    landed.push(e.col.clone());
                }
            }
            _ => {}
        }));
    });
    let (rows, t) = engram_observe::with_trace(|| run(&g, LIST));
    FOLD_HOOK.with(|h| *h.borrow_mut() = None);
    drop(held);
    let t = t.counters().clone();
    assert_eq!(
        (n(&t, COPIED_HELD), n(&t, WALKED)),
        (2, 1),
        "the serve made more than two copies lost to commits, or did not walk: {t:#?}"
    );
    for (k, text) in [(3, "first"), (10, "during 0"), (11, "during 1")] {
        let want = (0..2_400i64).filter(|i| i % 50 == k && i % 7 != 0).count();
        let got = rows.iter().filter(|r| r.get(1) == Some(&Value::Str(text.into()))).count();
        assert_eq!(got, want, "the members `{text}` holds");
    }
}

/// How often `why` of the reasons a column was not lined up for was told. The
/// process's count: another test may move it too, so it is held from below, and
/// the reason itself by the counters of this thread.
fn told(why: &str) -> u64 {
    let at = crate::counters::PROP_COLUMN_LINE_UP_WHYS.iter().position(|w| *w == why).expect("a reason");
    crate::counters::PROP_COLUMN_LINE_UPS_NOT_SERVED[at].load(std::sync::atomic::Ordering::Relaxed)
}

/// `p`'s column asked for lined up with `:A`'s members: whether it came, and the
/// thread's counters.
fn lined_up(g: &Graph) -> (bool, BTreeMap<String, u64>) {
    let members = g.members_ids(Some("A")).expect("members");
    let (col, t) = engram_observe::with_trace(|| g.prop_column_aligned("A", "p", &members));
    (col.is_some(), t.counters().clone())
}

/// A COLUMN NOT LINED UP FOR A NOTE PENDING says so: a commit lands after each of
/// a serve's folds, as often as it folds.
#[test]
fn a_column_not_lined_up_for_a_note_pending_says_so() {
    const PENDING: &str = "graph.property column not served: a delta noted since its fold";
    let g = graph();
    assert!(lined_up(&g).0, "the premise: the column is held");
    commit(&g, "MATCH (a:A) WHERE a.i = 1 SET a.p = 'first'");
    let mut writes = 0;
    FOLD_HOOK.with(|h| {
        *h.borrow_mut() = Some(Box::new(move |g: &Graph, at: FoldAt| {
            if at == FoldAt::Landed {
                // Another value each time: one it holds already is no write.
                let q = format!("MATCH (a:A) WHERE a.i = 2 SET a.p = 'after fold {writes}'");
                writes += 1;
                std::thread::scope(|s| {
                    s.spawn(|| commit(g, &q));
                });
            }
        }));
    });
    let before = told("note_pending");
    let (came, t) = lined_up(&g);
    FOLD_HOOK.with(|h| *h.borrow_mut() = None);
    assert_eq!((came, n(&t, PENDING)), (false, 1), "the premise: a note was pending after the last fold: {t:#?}");
    assert!(told("note_pending") > before, "a note pending was not told as one");
    assert!(lined_up(&g).0, "with no commit after a fold it is lined up");
}

/// A COLUMN NOT LINED UP FOR ITS COPIES LOST TO COMMITS says so: held by a
/// statement, it is copied for each fold, and a commit lands during each copy.
#[test]
fn a_column_not_lined_up_for_copies_lost_to_commits_says_so() {
    let g = graph();
    let held = g.prop_column("A", "p", false).expect("p's column is held");
    commit(&g, "MATCH (a:A) WHERE a.i = 1 SET a.p = 'first'");
    let p = key(&g, "p");
    let mut landed: Vec<PropColumn> = Vec::new();
    let mut writes = 0;
    FOLD_HOOK.with(|h| {
        *h.borrow_mut() = Some(Box::new(move |g: &Graph, at: FoldAt| match at {
            FoldAt::Merging { .. } => {
                // Another value each time: one it holds already is no write.
                let q = format!("MATCH (a:A) WHERE a.i = 2 SET a.p = 'during copy {writes}'");
                writes += 1;
                std::thread::scope(|s| {
                    s.spawn(|| commit(g, &q));
                });
            }
            FoldAt::Landed => {
                if let Some(e) = g.columns_lock().entries.get(&p) {
                    landed.push(e.col.clone());
                }
            }
            FoldAt::Read => {}
        }));
    });
    let before = told("copies");
    let (came, t) = lined_up(&g);
    FOLD_HOOK.with(|h| *h.borrow_mut() = None);
    drop(held);
    assert_eq!((came, n(&t, WALKED)), (false, 1), "the premise: its copies were lost to commits: {t:#?}");
    assert!(told("copies") > before, "copies lost to commits were not told as such");
}
