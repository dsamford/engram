//! A writer's start candidates are tested from their label's columns before
//! any is read (ledger L-2232, step 2).
//!
//! A statement that writes binds its rows in the materialising matcher,
//! where a start no seek answers is its label's members, every one read so
//! that the clause's WHERE can reject it afterwards. An application's runner
//! chit sweep, `MATCH (j:Zinnia {status: 'queued'}) MATCH (l:Lapwing)
//! WHERE l.jobId = j.jobId AND l.attempt = j.attempt AND … SET …`, read all
//! 5,764 chits once for each of its 22 queued jobs: 1.7 to 3.8 s a run on
//! A loaded server, where its reading half answers in milliseconds.
//!
//! The oracle of every case is the same statement on a graph whose lever is
//! off (`Graph::set_writer_column_filter(false)`, the server's
//! `--no-writer-column-filter`), where the walk reads every member.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{
    AccessScope, ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph, GraphError, GraphTxn, QueryResult, RunError,
    Visibility, run_query, run_stmt, with_access,
};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

const TESTED: &str = "interp.materialising start candidates were tested from their label's columns";
/// One scan kept for a clause whose WHERE joins its start to the driving row
/// by an equality (ledger L-2252), and a row's lookup in it.
const KEPT: &str = "interp.materialising clause kept one scan of its start's label for its rows";
const LOOKED_UP: &str = "interp.materialising start candidates were looked up in their clause's scan";
const DROPPED: &str = "interp.materialising start candidates dropped by their label's columns";
const DECLINED: &str = "interp.materialising start candidates not tested from columns: the filter declined";
const PROJECTED: &str = "graph.projected node materialisations";
const IN_FULL: &str = "graph.nodes materialised in full";

fn params() -> BTreeMap<String, Value> {
    let mut p = BTreeMap::new();
    p.insert("before".to_string(), Value::Str("2026-11-10".into()));
    p.insert("low".to_string(), Value::Int(150));
    p
}

fn try_counted(g: &Graph, src: &str) -> (Result<QueryResult, RunError>, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    engram_observe::with_counters(|| run_query(g, &q, params()))
}

fn counted(g: &Graph, src: &str) -> (QueryResult, BTreeMap<String, u64>) {
    let (r, c) = try_counted(g, src);
    (r.unwrap_or_else(|e| panic!("run {src}: {e:?}")), c)
}

fn run(g: &Graph, src: &str) -> QueryResult {
    counted(g, src).0
}

fn count(c: &BTreeMap<String, u64>, name: &str) -> u64 {
    c.get(name).copied().unwrap_or(0)
}

/// Sixty jobs, six of them queued, and two hundred chits, three to a job's
/// id and more; every tenth chit is `:Extra` too, a third hold `opt`, four
/// hold a NaN, and the first sixty are `-[:OF]->` their job.
fn estate() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for q in [
        "UNWIND range(1, 60) AS i CREATE (:Job {jobId: 'j' + toString(i), attempt: 1, status: CASE WHEN i <= 6 THEN 'queued' ELSE \
         'done' END})",
        "UNWIND range(1, 200) AS i CREATE (:Chit {k: 'k' + toString(i), n: i, jobId: 'j' + toString(i % 80), attempt: 1 + i % 2, \
         f: CASE WHEN i % 50 = 0 THEN 0.0 / 0.0 ELSE toFloat(i) END, opt: CASE WHEN i % 3 = 0 THEN 'a' ELSE null END, \
         issuedAt: '2026-11-' + CASE WHEN i % 20 < 10 THEN '0' ELSE '1' END + toString(i % 10)})",
        "MATCH (l:Chit) WHERE l.n % 10 = 0 SET l:Extra",
        "MATCH (l:Chit) WHERE l.n <= 60 WITH l MATCH (j:Job {jobId: 'j' + toString(l.n)}) CREATE (l)-[:OF]->(j)",
    ] {
        run(&g, q);
    }
    g
}

/// The estate with the lever off: the walk reads every member as it did.
fn walked() -> Graph {
    let g = estate();
    g.set_writer_column_filter(false);
    g
}

const EVERY_NODE: &str = "MATCH (n) RETURN labels(n) AS l, coalesce(n.k, n.jobId) AS k, properties(n) AS n ORDER BY l[0], k";

/// Every node of `g`, as text: four chits hold a NaN, which is not equal to
/// itself as a value.
fn every_node(g: &Graph) -> String {
    format!("{:?}", run(g, EVERY_NODE).rows)
}

const SWEEP: &str = "MATCH (j:Job {status: 'queued'}) MATCH (l:Chit) WHERE l.jobId = j.jobId AND l.attempt = j.attempt AND l.issuedAt \
                     IS NOT NULL AND l.issuedAt < $before WITH DISTINCT j, j.attempt + 1 AS nextAttempt SET j.attempt = nextAttempt, \
                     j.status = 'requeued' RETURN j.jobId AS job ORDER BY job";

/// An application's sweep in small: each queued job's chits are found among
/// the label's columns, and only those the WHERE keeps are read. Its WHERE
/// joins the chit to the job by two equalities, so the clause keeps one
/// scan of the chits and each job looks its own up (ledger L-2252). The
/// walk reads every chit once a job. Both leave the same graph.
#[test]
fn the_chit_sweep_reads_the_chits_its_where_keeps() {
    let subject = estate();
    let (r, c) = counted(&subject, SWEEP);
    assert_eq!(count(&c, KEPT), 1, "one scan of the chits for the clause: {c:#?}");
    assert_eq!(count(&c, LOOKED_UP), 6, "a lookup for each queued job: {c:#?}");
    assert_eq!(count(&c, TESTED), 0, "no job tested the chits by itself: {c:#?}");
    // The premise of its cost: the label's columns were not held, and the
    // first test paid one pass over the label's records to build them, as a
    // read does. This step does not remove that pass.
    assert!(count(&c, "graph.property column kept") >= 1, "the columns it read were gathered and kept: {c:#?}");
    assert_eq!(count(&c, DECLINED), 0, "{c:#?}");
    assert!(count(&c, DROPPED) > 0, "the chits its conjuncts over the chit alone reject, once: {c:#?}");
    let read = count(&c, PROJECTED) + count(&c, IN_FULL);
    assert!(read < 100, "the jobs and the chits kept, not every chit a job: {read}: {c:#?}");

    let oracle = walked();
    let (or, oc) = counted(&oracle, SWEEP);
    assert_eq!(count(&oc, TESTED) + count(&oc, KEPT), 0, "the premise: with the lever off the walk reads every member: {oc:#?}");
    assert!(count(&oc, PROJECTED) + count(&oc, IN_FULL) >= 1_200, "{oc:#?}");
    assert!(!r.rows.is_empty(), "the sweep requeues a job");
    assert_eq!(r.rows, or.rows);
    assert_eq!(every_node(&subject), every_node(&oracle));
}

/// Every shape is answered as the walk answers it: a conjunct of the start
/// alone, one whose other side reads the driving row on either side of the
/// comparison, a null and a NaN, a property some members lack, a
/// disjunction, a function, a second label, a conjunct that reads a hop's
/// variable (left to the WHERE), an OPTIONAL MATCH nothing answers, a comma
/// pattern, a DELETE, and a WHERE that is no boolean (the same error). Each
/// case: the statement, and whether its candidates must be tested from
/// columns, a row at a time or by the clause's one scan (`None` where
/// another rule may answer first).
#[test]
fn every_shape_is_answered_as_the_walk_answers_it() {
    let cases: &[(&str, Option<bool>)] = &[
        ("MATCH (l:Chit) WHERE l.n > $low SET l.seen = 1 RETURN l.k AS k ORDER BY k", Some(true)),
        ("UNWIND [1, 2, 3] AS x MATCH (l:Chit) WHERE l.n = x * 10 SET l.hit = x RETURN x, l.k AS k ORDER BY x, k", Some(true)),
        (
            "MATCH (j:Job {status: 'queued'}) MATCH (l:Chit) WHERE j.jobId = l.jobId SET l.q = 1 RETURN j.jobId AS j, l.k AS k \
             ORDER BY j, k",
            Some(true),
        ),
        ("UNWIND [null, 5] AS x MATCH (l:Chit) WHERE l.n = x SET l.z = 1 RETURN x, l.k AS k ORDER BY k", Some(true)),
        ("MATCH (l:Chit) WHERE l.f = 0.0 / 0.0 SET l.nan = 1 RETURN count(l) AS n", Some(true)),
        ("MATCH (l:Chit) WHERE l.f <> l.f SET l.unlike = 1 RETURN count(l) AS n", Some(true)),
        ("MATCH (l:Chit) WHERE l.opt IS NULL SET l.o = 1 RETURN count(l) AS n", Some(true)),
        ("MATCH (l:Chit) WHERE l.opt = 'a' AND l.n < 40 SET l.a = 1 RETURN l.k AS k ORDER BY k", Some(true)),
        ("MATCH (l:Chit) WHERE l.n < 20 OR l.n > 180 SET l.edge = 1 RETURN count(l) AS n", Some(true)),
        ("MATCH (l:Chit) WHERE toUpper(l.k) STARTS WITH 'K19' SET l.up = 1 RETURN l.k AS k ORDER BY k", Some(true)),
        ("MATCH (l:Chit:Extra) WHERE l.n > 100 SET l.x = 1 RETURN l.k AS k ORDER BY k", None),
        (
            "MATCH (l:Chit)-[:OF]->(j:Job) WHERE l.n < 50 AND l.jobId = j.jobId SET l.ok = 1 RETURN l.k AS k, j.jobId AS j \
             ORDER BY k",
            Some(true),
        ),
        ("UNWIND [10, 99999] AS x OPTIONAL MATCH (l:Chit) WHERE l.n = x SET l.opt2 = x RETURN x, l.k AS k ORDER BY x", Some(true)),
        (
            "MATCH (j:Job {status: 'queued'}), (l:Chit) WHERE l.jobId = j.jobId AND l.attempt = j.attempt SET l.c = 1 RETURN \
             j.jobId AS j, l.k AS k ORDER BY j, k",
            Some(true),
        ),
        ("UNWIND [[10, 20], [30]] AS xs MATCH (l:Chit) WHERE l.n IN xs SET l.inl = 1 RETURN l.k AS k ORDER BY k", Some(false)),
        ("MATCH (l:Chit) WHERE l.n > 190 DETACH DELETE l RETURN count(*) AS n", Some(true)),
        ("MATCH (l:Chit) WHERE coalesce(l.opt, 'none') = 'none' AND l.n % 2 = 0 SET l.even = 1 RETURN count(l) AS n", Some(true)),
        ("MATCH (l:Chit) WHERE l.issuedAt < $before AND l.attempt = 2 SET l.old = 1 RETURN count(l) AS n", Some(true)),
        ("MATCH (l:Chit) WHERE l.k SET l.bad = 1 RETURN count(l) AS n", None),
    ];
    for (statement, tested) in cases {
        let (subject, oracle) = (estate(), walked());
        let (r, c) = try_counted(&subject, statement);
        let (or, oc) = try_counted(&oracle, statement);
        assert_eq!(count(&oc, TESTED) + count(&oc, KEPT), 0, "the premise: the oracle walks: {statement}");
        if let Some(tested) = tested {
            assert_eq!(count(&c, TESTED) + count(&c, KEPT) > 0, *tested, "{statement}: {c:#?}");
        }
        match (r, or) {
            (Ok(r), Ok(or)) => {
                assert_eq!(r.columns, or.columns, "{statement}");
                assert_eq!(r.rows, or.rows, "{statement}");
            }
            (Err(e), Err(oe)) => assert_eq!(format!("{e:?}"), format!("{oe:?}"), "{statement}"),
            (r, or) => panic!("{statement}: one answered and one refused: {r:?} against {or:?}"),
        }
        assert_eq!(every_node(&subject), every_node(&oracle), "{statement}");
    }
    // The cases answer something.
    let g = estate();
    assert_eq!(run(&g, "MATCH (l:Chit) WHERE l.n > $low SET l.seen = 1 RETURN count(l)").rows, [vec![Value::Int(50)]]);
    assert_eq!(run(&g, "MATCH (l:Chit) WHERE l.f = 0.0 / 0.0 SET l.nan = 1 RETURN count(l)").rows, [vec![Value::Int(0)]]);
    assert_eq!(run(&g, "MATCH (l:Chit) WHERE l.f <> l.f SET l.unlike = 1 RETURN count(l)").rows, [vec![Value::Int(4)]]);
}

/// A statement run in a transaction that is handed back uncommitted.
fn buffered(g: &Graph, src: &str) -> GraphTxn {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let txn = g.open_txn();
    let (txn, r) = g.with_txn(txn, || run_query(g, &q, params()));
    r.unwrap_or_else(|e| panic!("txn {src}: {e:?}"));
    txn
}

/// WHAT IT RECORDS, for a path with no hop. Every candidate, kept or
/// dropped: the read set is the walk's, and a member the WHERE rejected,
/// rewritten by another transaction so that it matches, aborts the
/// statement's as it does the walk's. A node of another label written
/// meanwhile aborts neither.
#[test]
fn every_candidate_is_recorded_kept_or_dropped() {
    let statement = "MATCH (l:Chit) WHERE l.n > $low SET l.seen = 1";
    let read_set = |g: &Graph| {
        g.begin_txn().expect("begin");
        let (_, c) = counted(g, statement);
        let n = g.read_set_len_for_test();
        g.rollback_txn();
        (n, c)
    };
    let (kept, c) = read_set(&estate());
    let (walk, oc) = read_set(&walked());
    assert_eq!(count(&c, TESTED), 1, "{c:#?}");
    assert_eq!(count(&oc, TESTED), 0, "{oc:#?}");
    assert_eq!(kept, walk, "the read set is the walk's");
    assert!(kept >= 200, "every chit is in it: {kept}");

    let outcome = |g: Graph, other: &str| {
        let held = buffered(&g, statement);
        run(&g, other);
        g.commit_owned(held)
    };
    let into_the_answer = "MATCH (l:Chit {k: 'k7'}) SET l.n = 1000";
    assert!(
        matches!(outcome(estate(), into_the_answer), Err(GraphError::TxnConflict)),
        "a candidate the columns dropped was not recorded"
    );
    assert!(matches!(outcome(walked(), into_the_answer), Err(GraphError::TxnConflict)), "the premise: nor by the walk");
    let apart = "MATCH (j:Job {jobId: 'j9'}) SET j.note = 'x'";
    assert!(outcome(estate(), apart).is_ok(), "a node of another label aborted it");
    assert!(outcome(walked(), apart).is_ok(), "the premise: nor the walk");
}

/// WHERE IT IS NOT TAKEN. A transaction that has written reads no column
/// (its own rows are not in them): the walk, and the same answer. A seek
/// keeps its candidates: a declared key's equality on a label past the
/// seek's floor is sought as before and nothing is tested from columns. A
/// label of a few members is walked. And
/// no index is asked for by the test itself, on a label that is most of its
/// partition, where a reading seed would probe the partition's.
#[test]
fn a_transaction_that_has_written_and_a_seek_are_as_they_were() {
    let in_a_transaction = |g: &Graph| {
        g.begin_txn().expect("begin");
        run(g, "CREATE (:Chit {k: 'new', n: 500, jobId: 'j1', attempt: 1, issuedAt: '2026-11-01'})");
        let (r, c) = counted(g, "MATCH (l:Chit) WHERE l.n > $low SET l.seen = 1 RETURN l.k AS k ORDER BY k");
        g.commit_txn().expect("commit");
        (r.rows, c)
    };
    let (rows, c) = in_a_transaction(&estate());
    let (orows, _) = in_a_transaction(&walked());
    assert_eq!(count(&c, TESTED), 0, "a transaction that has written tested its candidates from columns: {c:#?}");
    assert!(rows.contains(&vec![Value::Str("new".into())]), "its own chit is matched");
    assert_eq!(rows, orows);

    // A label past the seek's floor of 512, with a declared index on the
    // WHERE's key: the equality is carried into the map and sought.
    let big = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&big, "UNWIND range(1, 600) AS i CREATE (:Big {k: 'k' + toString(i), n: i})");
    run_stmt(&big, &parse_any("CREATE INDEX big_k FOR (b:Big) ON (b.k)").expect("parse"), BTreeMap::new()).expect("the index");
    let (r, c) = counted(&big, "MATCH (b:Big) WHERE b.k = 'k7' SET b.sought = 1 RETURN b.n");
    assert_eq!(r.rows, [vec![Value::Int(7)]]);
    assert_eq!(count(&c, "interp.matcher carried a WHERE equality into its pattern map"), 1, "{c:#?}");
    assert_eq!(count(&c, TESTED), 0, "a sought start was tested from columns: {c:#?}");

    let few = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&few, "UNWIND range(1, 20) AS i CREATE (:Few {n: i})");
    let (r, c) = counted(&few, "MATCH (f:Few) WHERE f.n > 15 SET f.seen = 1 RETURN count(f)");
    assert_eq!(r.rows, [vec![Value::Int(5)]]);
    assert_eq!(count(&c, TESTED), 0, "a label of twenty was tested from columns: {c:#?}");

    // An equality on a key no index is declared for, over a label that is
    // most of its partition: tested from columns, and no index probed.
    let most = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&most, "UNWIND range(1, 300) AS i CREATE (:Most {n: i, tag: 't' + toString(i % 7)})");
    let (r, c) = counted(&most, "MATCH (m:Most) WHERE m.tag = 't3' SET m.seen = 1 RETURN count(m)");
    assert_eq!(r.rows, [vec![Value::Int(43)]]);
    assert_eq!(count(&c, TESTED), 1, "{c:#?}");
    let asked: Vec<&String> = c.keys().filter(|k| k.contains("probed the partition's index") || k.contains("builds")).collect();
    assert!(asked.is_empty(), "the test asked for an index: {asked:?}");
}

/// AN ERROR. A conjunct that raises for a member another conjunct rejects
/// raises on neither road, whichever conjunct stands first: an AND with a
/// False operand is False though the other raises an error of value, the
/// evaluator's rule and Neo4j's (ledger L-2251; 5.26.27: `RETURN false AND
/// 1/0 > 0` and `RETURN 1/0 > 0 AND false` are both false). A conjunct that
/// raises for a member the other conjunct KEEPS raises on both roads, and
/// alike. So the columns and the walk answer the same, error or rows: chit
/// 7 divides by zero and is rejected by `l.n > $low`; chit 170 divides by
/// zero and is kept by it. Before that rule the walk raised for chit 7, the
/// columns raised with it, and for a hop's variable the walk raised where
/// the columns had dropped the row.
#[test]
fn an_error_over_the_start_is_raised_and_one_a_dropped_member_hid_is_not() {
    for statement in [
        "MATCH (l:Chit) WHERE 10 / (l.n - 7) > 0 AND l.n > $low SET l.a = 1 RETURN count(l)",
        "MATCH (l:Chit) WHERE l.n > $low AND 10 / (l.n - 7) > 0 SET l.b = 1 RETURN count(l)",
    ] {
        let (r, _) = try_counted(&estate(), statement);
        let (or, _) = try_counted(&walked(), statement);
        // 10 / (n - 7) is 0 for every chit past 150: none is kept.
        let rows = r.unwrap_or_else(|e| panic!("{statement}: a member the other conjunct rejects raised: {e}")).rows;
        assert_eq!(rows, [vec![Value::Int(0)]], "{statement}");
        let orows = or.unwrap_or_else(|e| panic!("{statement}: the walk raised for a member the other conjunct rejects: {e}")).rows;
        assert_eq!(orows, rows, "{statement}: the walk and the columns answer alike");
    }
    let kept = "MATCH (l:Chit) WHERE 10 / (l.n - 170) > 0 AND l.n > $low SET l.c = 1 RETURN count(l)";
    let (r, _) = try_counted(&estate(), kept);
    let (or, _) = try_counted(&walked(), kept);
    let (e, oe) = (r.expect_err("a division by zero for a member the other conjunct keeps"), or.expect_err("the walk raises for it too"));
    assert!(e.to_string().contains("division by zero"), "{kept}: {e}");
    assert_eq!(format!("{e:?}"), format!("{oe:?}"), "{kept}");
    // Chit 7 is `-[:OF]->` job 7, and the second conjunct divides by zero
    // for that pair; the first rejects every chit that has a job.
    let hidden = "MATCH (l:Chit)-[:OF]->(j:Job) WHERE l.n > $low AND 10 / (l.n - 7 + j.attempt - 1) > 0 SET l.d = 1 RETURN count(l)";
    let (r, c) = try_counted(&estate(), hidden);
    assert_eq!(count(&c, TESTED), 1, "{c:#?}");
    assert_eq!(r.expect("no row is emitted for a chit the columns dropped").rows, [vec![Value::Int(0)]]);
    let (or, _) = try_counted(&walked(), hidden);
    assert_eq!(
        or.unwrap_or_else(|e| panic!("the walk raised for a row its first conjunct rejects: {e}")).rows,
        [vec![Value::Int(0)]],
        "the walk answers what the columns answer"
    );
}

/// A SESSION HELD TO A SCOPE. The survivors are read through the accessor
/// every read takes, so a node the scope hides stays hidden whatever its
/// columns hold, and a property the scope denies refuses the statement
/// before it runs, as it did. Each against the lever-off run.
#[test]
fn a_scoped_session_sees_what_it_saw() {
    let scoped = |g: &Graph, scope: &Arc<AccessScope>, src: &str| {
        let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
        let (r, c) = engram_observe::with_counters(|| with_access(Some(Arc::clone(scope)), || run_query(g, &q, params())));
        (r.map(|r| r.rows).map_err(|e| e.to_string()), c)
    };
    let hides_extra = Arc::new(AccessScope {
        labels: Visibility { only: None, hidden: ["Extra".to_string()].into_iter().collect() },
        ..AccessScope::default()
    });
    let denies_opt =
        Arc::new(AccessScope { denied_props: ["opt".to_string()].into_iter().collect::<BTreeSet<_>>(), ..AccessScope::default() });
    let (subject, oracle) = (estate(), walked());

    // Every tenth chit is `:Extra`: of the fifty past 150, forty-five.
    let past = "MATCH (l:Chit) WHERE l.n > $low SET l.seen = 1 RETURN count(l)";
    let (r, c) = scoped(&subject, &hides_extra, past);
    let (or, oc) = scoped(&oracle, &hides_extra, past);
    assert_eq!(count(&c, TESTED), 1, "{c:#?}");
    assert_eq!(count(&oc, TESTED), 0, "{oc:#?}");
    assert_eq!(r, Ok(vec![vec![Value::Int(45)]]));
    assert_eq!(r, or);
    assert_eq!(every_node(&subject), every_node(&oracle), "a hidden chit was written");

    // A denied property in the WHERE: refused before anything is read.
    let by_opt = "MATCH (l:Chit) WHERE l.opt = 'a' AND l.n > $low SET l.o = 1 RETURN count(l)";
    let (r, c) = scoped(&subject, &denies_opt, by_opt);
    let (or, _) = scoped(&oracle, &denies_opt, by_opt);
    assert!(r.as_ref().is_err_and(|e| e.contains("not readable by this session")), "{r:?}");
    assert_eq!(count(&c, TESTED), 0, "{c:#?}");
    assert_eq!(r, or);
    // And one the statement does not read denies it nothing.
    let (r, c) = scoped(&subject, &denies_opt, past);
    let (or, _) = scoped(&oracle, &denies_opt, past);
    assert_eq!(count(&c, TESTED), 1, "{c:#?}");
    assert_eq!(r, or);
}

/// AN ENCRYPTED PROPERTY IS NEVER READ FROM A COLUMN HERE. The columns'
/// cache is shared by sessions of different grants, so a conjunct that names
/// an encrypted property is left to the WHERE, over records the session's
/// own grants open: with no other conjunct nothing is tested from columns,
/// and with one beside it that one alone is. A session without the grant is
/// refused as it was. Each against the lever-off run.
#[test]
fn a_conjunct_on_an_encrypted_property_is_left_to_the_where() {
    let sealed = |on: bool| {
        let rng = Arc::new(SystemKeyRng::new());
        let store = Store::with_at_rest(AtRest::new(
            Arc::new(KeyRing::new(
                Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
                Arc::new(MemoryKeyTable::new()),
                rng,
                KeyRingConfig::default(),
            )),
            Arc::new(|| 1),
        ));
        let g = Graph::new(store.clone(), Realm(7), Namespace(1));
        g.set_writer_column_filter(on);
        let ring = Arc::clone(store.at_rest().expect("at rest").ring());
        ring.provision(Realm(7), 1).expect("tenant key");
        let key = ring.create_column_key(Realm(7), 1).expect("column key");
        let mut catalog = ColumnCatalog::default();
        catalog.columns.insert("email".to_string(), ColumnDef {
            mode: Mode::Searchable,
            keys: vec![key],
            audit_reads: false,
            state: ColumnPhase::Active,
        });
        g.set_columns(catalog).expect("columns");
        g
    };
    let grants = |held: bool| {
        let of: BTreeSet<String> = if held { ["email".to_string()].into_iter().collect() } else { BTreeSet::new() };
        ColumnGrants { decrypt: of.clone(), search: of }
    };
    let as_session = |g: &Graph, held: bool, src: &str| {
        let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
        let (r, c) = engram_observe::with_counters(|| g.with_columns(&grants(held), || run_query(g, &q, BTreeMap::new())));
        (r.expect("keys").0.map(|r| r.rows).map_err(|e| e.to_string()), c)
    };
    let (subject, oracle) = (sealed(true), sealed(false));
    for g in [&subject, &oracle] {
        let seed = "UNWIND range(1, 100) AS i CREATE (:User {n: i, email: CASE WHEN i % 4 = 0 THEN null ELSE 'u' + toString(i) + '@x' END})";
        as_session(g, true, seed).0.expect("seed");
    }
    // The encrypted property alone: nothing is tested from columns.
    let alone = "MATCH (u:User) WHERE u.email IS NOT NULL SET u.m = 1 RETURN count(u)";
    let (r, c) = as_session(&subject, true, alone);
    let (or, _) = as_session(&oracle, true, alone);
    assert_eq!(count(&c, TESTED), 0, "an encrypted property was read from a column: {c:#?}");
    assert_eq!(r, Ok(vec![vec![Value::Int(75)]]));
    assert_eq!(r, or);
    // Beside another conjunct: that one is tested, the encrypted one is the
    // WHERE's still.
    let beside = "MATCH (u:User) WHERE u.email IS NOT NULL AND u.n > 60 SET u.p = 1 RETURN count(u)";
    let (r, c) = as_session(&subject, true, beside);
    let (or, _) = as_session(&oracle, true, beside);
    assert_eq!(count(&c, TESTED), 1, "{c:#?}");
    assert_eq!(count(&c, DROPPED), 60, "the sixty at or under 60, and none for its email: {c:#?}");
    assert_eq!(r, Ok(vec![vec![Value::Int(30)]]));
    assert_eq!(r, or);
    // A session without the grant is refused, as it was, and reads no column.
    let (r, c) = as_session(&subject, false, beside);
    let (or, _) = as_session(&oracle, false, beside);
    assert!(r.as_ref().is_err_and(|e| e.contains("holds no DECRYPT")), "{r:?}");
    assert_eq!(count(&c, TESTED), 0, "{c:#?}");
    assert_eq!(r, or);
}

/// WHAT IT NO LONGER RECORDS, for a path with a hop. The walk carried every
/// start through the hop before the WHERE ran, so the relationships and far
/// nodes of the starts the WHERE rejects were in its read set. The filter
/// records every start and reads the hops of the kept ones alone: the first
/// sixty chits are `-[:OF]->` a job each, the WHERE keeps nineteen, and the
/// read set is smaller by the forty-one relationships and forty-one jobs of
/// the rest. A write to a rejected start's relationship, or to its job, no
/// longer aborts the statement; a write that makes the rejected start match
/// still does, so does its DETACH DELETE (which writes the start's record),
/// and so does a write to a kept start's relationship. A decision, pinned on
/// both arms.
#[test]
fn the_hops_of_a_start_the_where_rejects_are_not_read() {
    let statement = "MATCH (l:Chit)-[r:OF]->(j:Job) WHERE l.n < 20 SET r.seen = 1";
    let read_set = |g: &Graph| {
        g.begin_txn().expect("begin");
        run(g, statement);
        let n = g.read_set_len_for_test();
        g.rollback_txn();
        n
    };
    let (kept, walk) = (read_set(&estate()), read_set(&walked()));
    assert_eq!(walk - kept, 82, "the walk's {walk} against {kept}: 41 relationships and 41 jobs of the starts rejected");
    assert!(kept >= 200 + 19, "every chit, and the kept starts' relationships: {kept}");

    let outcome = |g: Graph, other: &str| {
        let held = buffered(&g, statement);
        run(&g, other);
        g.commit_owned(held)
    };
    for (what, other, with_the_filter) in [
        ("a rejected start's relationship written", "MATCH (l:Chit {k: 'k40'})-[r:OF]->() SET r.x = 1", true),
        ("a rejected start's relationship deleted", "MATCH (l:Chit {k: 'k40'})-[r:OF]->() DELETE r", true),
        ("a rejected start's far node written", "MATCH (j:Job {jobId: 'j40'}) SET j.note = 'x'", true),
        ("a rejected start written into the answer", "MATCH (l:Chit {k: 'k40'}) SET l.n = 5", false),
        ("a rejected start detached and deleted", "MATCH (l:Chit {k: 'k40'}) DETACH DELETE l", false),
        ("a kept start's relationship written", "MATCH (l:Chit {k: 'k7'})-[r:OF]->() SET r.x = 1", false),
        ("a kept start's far node written", "MATCH (j:Job {jobId: 'j7'}) SET j.note = 'x'", false),
    ] {
        let r = outcome(estate(), other);
        assert_eq!(r.is_ok(), with_the_filter, "{what}, with the filter: {r:?}");
        let r = outcome(walked(), other);
        assert!(matches!(r, Err(GraphError::TxnConflict)), "{what}: the premise, the walk is aborted by it: {r:?}");
    }
}
