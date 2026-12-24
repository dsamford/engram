#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! A cached column's copy aligned to its label's members is kept in step by a
//! fold, not aligned afresh (ledger L-2395).
//!
//! On a loaded server statements read the columns of a label of 1.23M nodes every
//! minute, served from copies aligned to its members, and the label's writes
//! left a fold pending on those columns most minutes. The fold dropped the
//! copy, so the next read cloned 1.23M values a column to align it again: 2 s
//! against Neo4j's 166 ms. The fold now patches the copy at the nodes it
//! folded.
//!
//! Every answer here is held to a twin graph with the cache off, which takes
//! the same writes and walks every column afresh. The cases the security
//! session's review asked for are pinned: writes of every kind between reads,
//! readers holding a copy while another read folds it, an `ENCRYPT` between a
//! column's keep and its fold, and a fold in a statement whose catalogue moved
//! under it (ledger L-1899).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph, GraphError, RunError, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

const ALIGNED: &str = "graph.property column aligned";
const SERVED_ALIGNED: &str = "graph.property column served aligned";
const IN_STEP: &str = "graph.property column aligned copy kept in step by a fold";
const FOLDED: &str = "graph.property column folded its pending delta";
const KEPT: &str = "graph.property column kept";
const KEPT_NOTHING_MOVED: &str = "graph.a cache kept nothing: its statement's encrypted properties moved under it";

const MEMBERS: i64 = 3_000;

/// Column-at-a-time counts over the label: equality, IN and range filters,
/// each property read through its aligned copy.
const READS: [&str; 3] = [
    "MATCH (a:A) WHERE a.s = 'run' AND coalesce(a.n, 0) < 3 RETURN count(a) AS n",
    "MATCH (a:A) WHERE a.s IN ['run', 'fail'] AND coalesce(a.t, 0) < 500 RETURN count(a) AS n",
    "MATCH (a:A) WHERE coalesce(a.n, 0) >= 2 RETURN count(a) AS n",
];

type Rows = Result<Vec<Vec<Value>>, RunError>;

fn rows(g: &Graph, src: &str) -> Rows {
    run_query(g, &parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}")), BTreeMap::new()).map(|r| r.rows)
}

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    rows(g, src).unwrap_or_else(|e| panic!("run {src}: {e:?}"))
}

fn traced(g: &Graph, src: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let (r, t) = engram_observe::with_trace(|| run(g, src));
    (r, t.counters().clone())
}

fn count_of(t: &BTreeMap<String, u64>, k: &str) -> u64 {
    t.get(k).copied().unwrap_or(0)
}

/// Statements in one transaction, then its commit, as the server runs them.
fn commit(g: &Graph, srcs: &[&str]) {
    g.begin_txn().expect("begin");
    for src in srcs {
        run_stmt(g, &parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}")), BTreeMap::new())
            .unwrap_or_else(|e| panic!("run {src}: {e:?}"));
    }
    g.commit_txn().expect("commit");
}

fn corpus_on(g: Graph, cache: bool) -> Graph {
    if cache {
        g.set_prop_column_restamp(true);
    } else {
        g.set_prop_column_budget(0);
    }
    run(
        &g,
        &format!(
            "UNWIND range(0, {}) AS i CREATE (:A {{i: i, s: ['run', 'fail', 'done'][i % 3], n: i % 5, \
             t: CASE WHEN i % 4 = 0 THEN null ELSE i % 1000 END}})",
            MEMBERS - 1
        ),
    );
    g
}

fn corpus(cache: bool) -> Graph {
    corpus_on(Graph::new(Store::new(), Realm(1), Namespace(1)), cache)
}

/// The reads, twice: the first walks the label and keeps its columns, the
/// second keeps their aligned copies.
fn warmed(g: &Graph) {
    for _ in 0..2 {
        for r in READS {
            run(g, r);
        }
    }
}

/// A xorshift: the same rounds on every run.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// One write, and whether it may change `A`'s members: a property set,
/// nulled or removed on about 31 of the label's nodes, or set to the value it
/// holds; a node's label removed, a node deleted, a node created into the
/// label or another label's node labelled into it; or a write to another
/// label.
fn one_write(rng: &mut Rng) -> (String, bool) {
    let k = rng.below(97);
    let one = rng.below(MEMBERS as u64);
    match rng.below(11) {
        0 => (format!("MATCH (a:A) WHERE a.i % 97 = {k} SET a.s = ['run', 'fail', 'done'][{}]", rng.below(3)), false),
        1 => (format!("MATCH (a:A) WHERE a.i % 97 = {k} SET a.n = {}", rng.below(6)), false),
        2 => (format!("MATCH (a:A) WHERE a.i % 97 = {k} SET a.t = {}", rng.below(1000)), false),
        3 => (format!("MATCH (a:A) WHERE a.i % 97 = {k} REMOVE a.t"), false),
        4 => (format!("MATCH (a:A) WHERE a.i % 97 = {k} SET a.n = null"), false),
        5 => (format!("MATCH (a:A) WHERE a.i % 97 = {k} SET a.s = a.s"), false),
        6 => (format!("MATCH (a:A {{i: {one}}}) REMOVE a:A"), true),
        7 => (format!("MATCH (a:A {{i: {one}}}) DETACH DELETE a"), true),
        8 => (
            format!(
                "CREATE (:A {{i: {}, s: ['run', 'fail', 'done'][{}], n: {}, t: {}}})",
                10_000 + rng.below(1_000),
                rng.below(3),
                rng.below(6),
                rng.below(1_000)
            ),
            true,
        ),
        9 => (format!("MATCH (b:B {{n: {k}}}) SET b:A, b.s = 'run'"), true),
        _ => (format!("CREATE (:B {{n: {k}}})"), false),
    }
}

/// A write between every round of reads, one statement or two in one
/// transaction. Every read answers as the twin's walk. A copy is aligned
/// afresh only in a round whose writes may have changed `A`'s members, whose
/// copies were aligned to the members before: in every other round each fold
/// keeps the copies it touches in step.
#[test]
fn writes_between_reads_keep_the_copies_in_step() {
    let (g, oracle) = (corpus(true), corpus(false));
    warmed(&g);
    let mut rng = Rng(0x2395_0001);
    let (mut aligned, mut in_step, mut served) = (0, 0, 0);
    let (mut member_rounds, mut aligned_in_member_rounds) = (0, 0);
    let rounds = 160;
    for round in 0..rounds {
        let mut w = vec![one_write(&mut rng)];
        if rng.below(4) == 0 {
            w.push(one_write(&mut rng));
        }
        let members_moved = w.iter().any(|(_, moved)| *moved);
        let w: Vec<&str> = w.iter().map(|(s, _)| s.as_str()).collect();
        commit(&g, &w);
        commit(&oracle, &w);
        for r in READS {
            let (got, t) = traced(&g, r);
            assert_eq!(got, run(&oracle, r), "round {round}, after {w:?}: {r}");
            if members_moved {
                aligned_in_member_rounds += count_of(&t, ALIGNED);
            } else {
                assert_eq!(count_of(&t, ALIGNED), 0, "round {round}, after {w:?}: {r} aligned a copy afresh: {t:#?}");
                aligned += count_of(&t, ALIGNED);
            }
            in_step += count_of(&t, IN_STEP);
            served += count_of(&t, SERVED_ALIGNED);
        }
        member_rounds += usize::from(members_moved);
    }
    assert_eq!(aligned, 0);
    assert!(member_rounds >= 20, "{member_rounds} rounds of {rounds} changed the members");
    assert!(aligned_in_member_rounds >= 1, "no round that changed the members aligned a copy afresh");
    assert!(in_step >= rounds / 2, "{in_step} copies kept in step over {rounds} rounds");
    assert!(served >= 3 * rounds, "{served} copies served aligned over {rounds} rounds of three reads");
}

/// Two readers and a writer on one graph. The writer sets `s` to 'run' on one
/// node a commit, so the count only grows, and tallies each commit once it
/// has returned; a reader's statement holds the copies it was served while
/// the other reader's read folds the writer's commits into them. Reads are
/// read committed (the book's "how it's different"): a count sees every commit
/// returned before it began and none begun after it ended, so it lies between
/// the tally before it and the tally after it, one more for a commit
/// publishing as it ends. A copy served stale, or patched at the wrong
/// members, counts outside.
#[test]
fn readers_holding_a_copy_while_another_read_folds_it_read_it_whole() {
    const RUNNING: &str = "MATCH (a:A) WHERE a.s = 'run' AND coalesce(a.n, 0) >= 0 RETURN count(a) AS n";
    let g = Arc::new(corpus(true));
    warmed(&g);
    run(&g, RUNNING);
    let base = count(&run(&g, RUNNING));
    let landed = Arc::new(AtomicU64::new(0));
    let done = Arc::new(AtomicBool::new(false));
    let readers: Vec<_> = (0..2)
        .map(|_| {
            let (g, done, landed) = (Arc::clone(&g), Arc::clone(&done), Arc::clone(&landed));
            std::thread::spawn(move || -> Result<(u64, u64), String> {
                let (mut reads, mut in_step) = (0u64, 0u64);
                while !done.load(Ordering::Acquire) || reads < 20 {
                    let before = landed.load(Ordering::Acquire);
                    let (got, t) = traced(&g, RUNNING);
                    let after = landed.load(Ordering::Acquire);
                    let got = count(&got);
                    if got < base + before || got > base + after + 1 {
                        return Err(format!(
                            "read {reads} counted {got}: {base} held 'run', and {before} to {} commits had landed",
                            after + 1
                        ));
                    }
                    in_step += count_of(&t, IN_STEP);
                    reads += 1;
                }
                Ok((reads, in_step))
            })
        })
        .collect();
    let mut stopped: Vec<i64> = (0..MEMBERS).filter(|i| i % 3 == 2).collect();
    let mut rng = Rng(0x2395_0002);
    for _ in 0..300 {
        let y = stopped.swap_remove(rng.below(stopped.len() as u64) as usize);
        commit(&g, &[&format!("MATCH (y:A {{i: {y}}}) SET y.s = 'run'")]);
        landed.fetch_add(1, Ordering::Release);
    }
    done.store(true, Ordering::Release);
    let mut in_step = 0;
    for r in readers {
        let (_, kept) = r.join().expect("a reader").unwrap_or_else(|e| panic!("{e}"));
        in_step += kept;
    }
    assert_eq!(count(&run(&g, RUNNING)), base + 300);
    assert!(in_step >= 1, "no read folded a commit into a copy beside the other reader");
}

/// The one count a `RETURN count(..)` answers.
fn count(rows: &[Vec<Value>]) -> u64 {
    match rows {
        [row] => match row.as_slice() {
            [Value::Int(n)] => u64::try_from(*n).expect("a count"),
            other => panic!("not a count: {other:?}"),
        },
        other => panic!("not one row: {other:?}"),
    }
}

fn ring() -> Arc<KeyRing> {
    let rng = Arc::new(SystemKeyRng::new());
    Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [5; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ))
}

fn sealed(ring: &Arc<KeyRing>) -> Graph {
    Graph::new(Store::with_at_rest(AtRest::new(Arc::clone(ring), Arc::new(|| 1))), Realm(1), Namespace(1))
}

fn grants(decrypt: &[&str]) -> ColumnGrants {
    ColumnGrants { decrypt: decrypt.iter().map(|s| s.to_string()).collect(), search: Default::default() }
}

/// The catalogue with `prop` encrypted, in `state`.
fn encrypting(ring: &KeyRing, prop: &str, state: ColumnPhase) -> ColumnCatalog {
    let key = ring.create_column_key(Realm(1), 1).expect("column key");
    let mut cat = ColumnCatalog::default();
    cat.columns.insert(prop.to_string(), ColumnDef { mode: Mode::Randomized, keys: vec![key], audit_reads: false, state });
    cat
}

/// An `ENCRYPT` of a property between its column's keep and the fold of a
/// write to it: the column, its copy and the write's note go as the
/// `ENCRYPT` installs, and no read after folds, patches, serves or keeps a
/// column of it. A session holding `DECRYPT` reads its values as the twin
/// does. (A filter or a count on a RANDOMIZED property is refused to every
/// session, so no read of it could be served a copy.)
#[test]
fn an_encrypt_between_a_keep_and_its_fold_patches_and_serves_nothing() {
    let ring = ring();
    let g = corpus_on(sealed(&ring), true);
    let oracle = corpus(false);
    warmed(&g);
    let held = |g: &Graph| g.cached_prop_columns().iter().any(|(l, p, _)| l == "A" && p == "s");
    let w = ["MATCH (a:A) WHERE a.i % 97 = 5 SET a.s = 'fail'"];
    commit(&g, &w);
    commit(&oracle, &w);
    assert!(held(&g), "the column of `s` was not held before the ENCRYPT: {:?}", g.cached_prop_columns());
    ring.provision(Realm(1), 1).expect("tenant key");
    g.set_columns(encrypting(&ring, "s", ColumnPhase::Active)).expect("encrypt `s`");
    assert!(!held(&g), "a column of the encrypted property is still held: {:?}", g.cached_prop_columns());
    const WRITTEN: &str = "MATCH (a:A) WHERE a.i % 97 = 5 RETURN a.i AS i, a.s AS s ORDER BY i";
    const PRESENT: &str = "MATCH (a:A) RETURN count(a.s) AS n";
    for (who, gr) in [("a session without DECRYPT", grants(&[])), ("a DECRYPT holder", grants(&["s"]))] {
        for q in [WRITTEN, PRESENT] {
            let ((r, t), _) = g
                .with_columns(&gr, || engram_observe::with_trace(|| rows(&g, q)))
                .unwrap_or_else(|e| panic!("{who}, {q}: {e:?}"));
            let t = t.counters().clone();
            assert_eq!(count_of(&t, IN_STEP), 0, "{who}, {q}: a copy of the encrypted property was patched: {t:#?}");
            assert_eq!(count_of(&t, SERVED_ALIGNED), 0, "{who}, {q}: a copy was served: {t:#?}");
            assert_eq!(count_of(&t, FOLDED), 0, "{who}, {q}: a column was folded: {t:#?}");
            assert!(!held(&g), "{who}, {q}: the read kept a column of the encrypted property");
            if who == "a DECRYPT holder" {
                assert_eq!(r.unwrap_or_else(|e| panic!("{q}: {e:?}")), run(&oracle, q), "{who}: {q}");
            }
        }
    }
}

/// A statement whose catalogue moved under it (ledger L-1899: it read a value
/// sealed under a property encrypted since it began) folds nothing into a
/// column of another property, patches no copy and keeps no column it walked:
/// what it read is not kept (`statement_view::keeps`), and it is refused as
/// one to run again. The column and its copy wait with the write still
/// noted, and the statement run again folds it and is served the copy
/// patched.
#[test]
fn a_fold_in_a_statement_whose_catalogue_moved_folds_nothing_and_patches_nothing() {
    let ring = ring();
    ring.provision(Realm(1), 1).expect("tenant key");
    let g = corpus_on(sealed(&ring), true);
    g.set_columns(ColumnCatalog::default()).expect("columns");
    let oracle = corpus(false);
    warmed(&g);
    let w = ["MATCH (a:A) WHERE a.i % 97 = 5 SET a.n = 4"];
    commit(&g, &w);
    commit(&oracle, &w);
    let none = grants(&[]);
    let moved = encrypting(&ring, "q", ColumnPhase::Pending);
    let seen = std::sync::Mutex::new(None);
    let out = g.with_columns(&grants(&["q"]), || {
        g.set_columns(moved.clone()).expect("`q` encrypted");
        g.with_columns(&none, || run(&g, "MATCH (a:A {i: 0}) SET a.q = 'sealed'")).expect("keys");
        let _ = rows(&g, "MATCH (a:A) RETURN count(a.q) AS q");
        let (r, t) = engram_observe::with_trace(|| rows(&g, READS[2]));
        *seen.lock().expect("seen") = Some(t.counters().clone());
        r
    });
    assert!(
        matches!(out, Err(GraphError::ColumnsChanged)),
        "the statement was not refused as one whose catalogue moved: {:?}",
        out.as_ref().err()
    );
    let t = seen.lock().expect("seen").take().expect("the read ran");
    assert_eq!(count_of(&t, FOLDED), 0, "folded under a moved catalogue: {t:#?}");
    assert_eq!(count_of(&t, IN_STEP), 0, "a copy patched under a moved catalogue: {t:#?}");
    assert_eq!(count_of(&t, KEPT), 0, "a column kept under a moved catalogue: {t:#?}");
    assert!(count_of(&t, KEPT_NOTHING_MOVED) >= 1, "{t:#?}");
    let (got, t) = g.with_columns(&none, || traced(&g, READS[2])).expect("keys").0;
    assert_eq!(got, run(&oracle, READS[2]), "the statement run again");
    assert_eq!(count_of(&t, IN_STEP), 1, "the statement run again did not fold the write into the copy: {t:#?}");
    assert_eq!(count_of(&t, ALIGNED), 0, "the copy was aligned afresh: {t:#?}");
}
