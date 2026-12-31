//! A WHERE disjunction whose every arm pins one declared property seeks that
//! property's index for the union of the arms' values (ledger L-2379).
//!
//! An application's chit sweep:
//!
//! ```text
//! MATCH (e:Bramble)
//! WHERE e.cinder_dew IS NOT NULL
//!   AND coalesce(e.cinder_spread, 0) < timestamp()
//!   AND (e.status = 'running' OR (e.status = 'failed' AND coalesce(e.chestnut_silt, '') = $podRestart))
//! RETURN e.chestnut_crest AS chestnutGirth, … ORDER BY lastActive LIMIT toInteger($limit)
//! ```
//!
//! On a loaded server `Bramble` holds 1.13M nodes and a declared index on
//! `status`, of which `running` holds 7,956 and `failed` 100,955. Neo4j
//! answers from that index, the union of the two, in 166 ms; engram walked
//! all 1.13M, up to 115 s on a cold cache, because a start was sought only by
//! a top-level `n.p = v` or `n.p IN list`, and the one conjunct here that
//! names `status` is an OR.
//!
//! Held here, on the columnar lane (the projection the statement is) and the
//! general path's seed (`Graph::set_columnar_scans(false)`): the statement
//! seeks the union and answers what the walk answers
//! (`Graph::set_property_seek(false)`); so do arms with conjuncts beside
//! their equality, three arms, an arm's IN, parameters, an OR under an AND
//! and an OR of ANDs. What does not pin one declared property in every arm
//! walks, and answers the same: an arm on another property, an arm with no
//! equality, `IS NULL`, a negation, an arm that does not pin, a key nobody
//! declared. A count and a projection over a disjunction the index answers
//! only a superset of are the walk's, so no consumer takes the union as the
//! answer. EXPLAIN describes the seek. And what a transaction that read by
//! the seek registers: each value of the union as its start's predicate, so
//! that a node another transaction makes match one arm meanwhile refuses its
//! commit under precision locking, as the IN-list's writing form is refused;
//! all of them, or no seek.
//!
//! And the writing form (ledger L-2383): a writing MATCH whose WHERE is such
//! a disjunction is taken as its IN list, sought by the list's own seek where
//! that wins and walked otherwise, and registered value by value either way,
//! so a node another transaction makes with an arm's value refuses its
//! commit exactly where the IN list's is refused, a node of a third status
//! refuses neither, and past the cap neither is sought and each registers
//! its label whole (ledger L-2521).

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, GraphError, GraphTxn, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const SEEDED: &str = "interp.a disjunction of equalities on one property seeded its index";
const UNREGISTERED: &str =
    "interp.a disjunction of equalities on one property was not sought: more values than the transaction may register";
const DECLARED: &str = "interp.seed answered by a declared index";
const LABEL: &str = "interp.seed walked its label";
const REGISTERED: &str = "graph.predicate restrictions recorded per row";

/// Brambles, past the seek's 512-member floor: `running` holds one in a
/// hundred and `failed` two, so their union (180) is well inside a
/// sixteenth of the label.
const BRAMBLES: i64 = 6_000;
/// The statement's clock.
const NOW: i64 = 50_000;

type Params = BTreeMap<String, Value>;
type Counters = BTreeMap<String, u64>;

fn s(v: &str) -> Value {
    Value::Str(v.to_string())
}

fn list(items: &[&str]) -> Value {
    Value::List(items.iter().map(|v| s(v)).collect::<Vec<_>>().into())
}

fn count(c: &Counters, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// A statement's rows and counters.
fn counted(g: &Graph, src: &str, params: &Params) -> (Vec<Vec<Value>>, Counters) {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_stmt(g, &stmt, params.clone()));
    (r.unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows, c.into_iter().collect())
}

fn run(g: &Graph, src: &str) {
    counted(g, src, &Params::new());
}

/// The brambles: `status` running, failed, paused, completed, or null (one
/// in a hundred, never stored), and one more with no status at all; a chit
/// holder on one in three; a chit end on all but one in seven; a reconcile
/// reason of `pod-restart`, `oom` or none by turns. Forty archived brambles
/// of the same statuses under another label, and the ledger a transaction
/// writes on the strength of its read.
fn estate() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    // Past the cap a label is held whole, as it is past the room for the
    // prints of values (ledger L-2770), which this does without filling.
    g.set_restrictions_cap_for_test(10_000);
    g.set_wall_ms(NOW);
    run(&g, "CREATE INDEX bramble_status FOR (e:Bramble) ON (e.status)");
    run(
        &g,
        &format!(
            "UNWIND range(1, {BRAMBLES}) AS i CREATE (:Bramble {{chestnut_crest: 'x-' + toString(i), \
             status: CASE WHEN i % 100 = 0 THEN 'running' WHEN i % 100 IN [1, 2] THEN 'failed' \
             WHEN i % 100 = 3 THEN 'paused' WHEN i % 100 = 4 THEN null ELSE 'completed' END, \
             cinder_dew: CASE WHEN i % 3 = 0 THEN 'pod-' + toString(i % 5) ELSE null END, \
             cinder_spread: CASE WHEN i % 7 = 0 THEN null ELSE i * 10 END, \
             chestnut_silt: CASE i % 4 WHEN 1 THEN 'pod-restart' WHEN 2 THEN 'oom' ELSE null END, \
             updated_at_ms: i}})"
        ),
    );
    run(
        &g,
        "CREATE (:Bramble {chestnut_crest: 'no-status', cinder_dew: 'pod-9', cinder_spread: 1, updated_at_ms: 0})",
    );
    run(
        &g,
        "UNWIND range(1, 40) AS i CREATE (:ArchivedExecution {chestnut_crest: 'a-' + toString(i), \
         status: CASE WHEN i % 2 = 0 THEN 'running' ELSE 'failed' END, cinder_dew: 'pod-1', cinder_spread: 1})",
    );
    run(&g, "CREATE (:Ledger {k: 1, n: 0})");
    g
}

fn production_params() -> Params {
    Params::from([("podRestart".to_string(), s("pod-restart")), ("limit".to_string(), Value::Int(1_000))])
}

const PRODUCTION: &str = "MATCH (e:Bramble) \
    WHERE e.cinder_dew IS NOT NULL \
      AND coalesce(e.cinder_spread, 0) < timestamp() \
      AND (e.status = 'running' OR (e.status = 'failed' AND coalesce(e.chestnut_silt, '') = $podRestart)) \
    RETURN e.chestnut_crest AS chestnutGirth, e.status AS status, coalesce(e.updated_at_ms, 0) AS lastActive \
    ORDER BY lastActive LIMIT toInteger($limit)";

/// The statement on the lane `columnar` names, sought (`seek`) or walked.
fn answer(g: &Graph, src: &str, params: &Params, columnar: bool, seek: bool) -> (Vec<Vec<Value>>, Counters) {
    g.set_columnar_scans(columnar);
    g.set_property_seek(seek);
    let out = counted(g, src, params);
    g.set_columnar_scans(true);
    g.set_property_seek(true);
    out
}

/// THE SWEEP SEEKS THE UNION AND ANSWERS WHAT THE WALK ANSWERS, on the
/// columnar projection and on the general path's seed, and at a page smaller
/// than its rows too: the seek finds the 180 running and failed brambles,
/// and the WHERE keeps those it keeps of them.
#[test]
fn the_sweep_seeks_the_union_of_its_arms_and_answers_as_the_walk_does() {
    let g = estate();
    for limit in [1_000, 10] {
        let mut p = production_params();
        p.insert("limit".to_string(), Value::Int(limit));
        for columnar in [true, false] {
            let (rows, c) = answer(&g, PRODUCTION, &p, columnar, true);
            assert_eq!(count(&c, SEEDED), 1, "columnar {columnar}, limit {limit}: {c:#?}");
            assert!(count(&c, DECLARED) >= 1, "columnar {columnar}, limit {limit}: {c:#?}");
            assert_eq!(count(&c, LABEL), 0, "columnar {columnar}, limit {limit}: the label was walked: {c:#?}");
            let (walked, wc) = answer(&g, PRODUCTION, &p, columnar, false);
            assert_eq!(count(&wc, SEEDED), 0, "the premise: the other arm walks: {wc:#?}");
            assert_eq!(rows, walked, "columnar {columnar}, limit {limit}");
            assert!(!rows.is_empty(), "the premise: the sweep finds chits to take");
            if limit == 10 {
                assert_eq!(rows.len(), 10, "columnar {columnar}: the page");
            }
        }
    }
}

/// Each shape on both lanes: whether it seeks (`Some(true)`), walks
/// (`Some(false)`) or may do either (`None`), and in every case the rows the
/// walk answers.
#[test]
fn each_shape_seeks_where_every_arm_pins_the_declared_key_and_answers_as_the_walk_does() {
    let g = estate();
    let mut p = Params::new();
    p.insert("first".to_string(), s("running"));
    p.insert("rest".to_string(), list(&["failed", "paused"]));
    p.insert("none".to_string(), Value::Null);
    let shape = |w: &str| format!("MATCH (e:Bramble) WHERE {w} RETURN e.chestnut_crest AS id ORDER BY id LIMIT 300");
    let cases: [(&str, &str, Option<bool>); 14] = [
        (
            "an arm with conjuncts beside its equality",
            "(e.status = 'failed' AND e.cinder_dew IS NOT NULL AND e.chestnut_silt = 'pod-restart') OR e.status = 'paused'",
            Some(true),
        ),
        ("three arms", "e.status = 'running' OR e.status = 'failed' OR e.status = 'paused'", Some(true)),
        (
            "an arm's IN",
            "e.status IN ['running', 'paused'] OR (e.status = 'failed' AND e.chestnut_silt = 'oom')",
            Some(true),
        ),
        ("the value written first", "'running' = e.status OR e.status = 'failed'", Some(true)),
        ("parameters, one a list", "e.status = $first OR e.status IN $rest", Some(true)),
        (
            "an OR under a top-level AND",
            "e.cinder_dew IS NOT NULL AND (e.status = 'running' OR e.status = 'failed')",
            Some(true),
        ),
        (
            "an OR of ANDs, each pinning the key",
            "(e.cinder_dew IS NOT NULL AND e.status = 'running') OR (e.status = 'failed' AND e.cinder_spread < 20000)",
            Some(true),
        ),
        ("an arm on another property", "e.status = 'running' OR e.chestnut_crest = 'x-7'", Some(false)),
        ("an arm with no equality", "e.status = 'running' OR e.cinder_spread < 100", Some(false)),
        // The nodes whose status is null, written or never written, are the
        // first arm's.
        ("an arm that asks for no status", "e.status IS NULL OR e.status = 'running'", Some(false)),
        // `NOT (a OR b)` is no superset of either arm.
        ("a negation", "NOT (e.status = 'running' OR e.status = 'failed')", Some(false)),
        (
            "an OR of ANDs, one arm not pinning the key",
            "(e.cinder_dew IS NOT NULL AND e.status = 'running') OR e.cinder_spread < 100",
            Some(false),
        ),
        ("a key nobody declared", "e.chestnut_silt = 'oom' OR e.chestnut_silt = 'none'", Some(false)),
        // A null equals nothing: the general path seeks the other value, and
        // the columnar seek declines a union that holds one.
        ("a null value", "e.status = $none OR e.status = 'running'", None),
    ];
    for (what, w, seeks) in cases {
        let src = shape(w);
        for columnar in [true, false] {
            let (rows, c) = answer(&g, &src, &p, columnar, true);
            let (walked, _) = answer(&g, &src, &p, columnar, false);
            assert_eq!(rows, walked, "{what}, columnar {columnar}: `{w}`");
            match seeks {
                Some(true) => assert_eq!(count(&c, SEEDED), 1, "{what}, columnar {columnar}: did not seek: {c:#?}"),
                Some(false) => assert_eq!(count(&c, SEEDED), 0, "{what}, columnar {columnar}: sought: {c:#?}"),
                None => {}
            }
        }
    }
}

/// NO CONSUMER TAKES THE UNION AS THE ANSWER. Of the 180 brambles running
/// or failed, the disjunction keeps the 60 running and the 60 failed for a
/// pod restart: a count from the index's union would answer 180, and a
/// projection that left the second arm's conjunct out as answered would list
/// the 60 failed for `oom`. A count, a count past a stage, `count(*)`, and a
/// projection, on both lanes, answer 120.
#[test]
fn a_count_and_a_projection_over_the_union_are_the_walks() {
    let g = estate();
    let w = "e.status = 'running' OR (e.status = 'failed' AND e.chestnut_silt = 'pod-restart')";
    let p = Params::new();
    for src in [
        format!("MATCH (e:Bramble) WHERE {w} RETURN count(e) AS n"),
        format!("MATCH (e:Bramble) WHERE {w} RETURN count(*) AS n"),
        format!("MATCH (e:Bramble) WHERE {w} WITH count(e) AS n RETURN n"),
        format!("MATCH (e:Bramble) WHERE {w} WITH e RETURN count(e) AS n"),
    ] {
        for columnar in [true, false] {
            for seek in [true, false] {
                let (rows, _) = answer(&g, &src, &p, columnar, seek);
                assert_eq!(rows, vec![vec![Value::Int(120)]], "columnar {columnar}, seek {seek}: `{src}`");
            }
        }
    }
    let src = format!("MATCH (e:Bramble) WHERE {w} RETURN e.chestnut_crest AS id, e.chestnut_silt AS why ORDER BY id");
    for columnar in [true, false] {
        let (rows, c) = answer(&g, &src, &p, columnar, true);
        assert_eq!(count(&c, SEEDED), 1, "columnar {columnar}: {c:#?}");
        assert_eq!(rows.len(), 120, "columnar {columnar}");
        assert!(!rows.iter().any(|r| r[1] == s("oom")), "columnar {columnar}: a failed bramble for oom was kept");
        assert_eq!(rows, answer(&g, &src, &p, columnar, false).0, "columnar {columnar}");
    }
}

/// EXPLAIN DESCRIBES THE SEEK: the sweep's start is described as the
/// declared index, first; a disjunction with an arm on another property, as
/// its label's walk.
#[test]
fn explain_describes_the_seek_the_seed_takes() {
    let g = estate();
    let p = production_params();
    let described = engram_graph::interp::anchor_attempts_for_test(&g, PRODUCTION, &p).expect("described");
    assert_eq!(described[0].first().copied(), Some(DECLARED), "{described:?}");
    let other = "MATCH (e:Bramble) WHERE e.status = 'running' OR e.chestnut_crest = 'x-7' RETURN e.chestnut_crest";
    let described = engram_graph::interp::anchor_attempts_for_test(&g, other, &p).expect("described");
    assert_eq!(described[0].first().copied(), Some(LABEL), "{described:?}");
}

/// A statement run inside `txn`, left open: its rows, or the error it raised.
fn run_in(g: &Graph, txn: GraphTxn, src: &str, params: &Params) -> GraphTxn {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let (txn, r) = g.with_txn(txn, || run_stmt(g, &stmt, params.clone()));
    r.unwrap_or_else(|e| panic!("run `{src}`: {e:?}"));
    txn
}

/// A statement in its own transaction, committed.
fn committed(g: &Graph, src: &str) {
    let txn = g.open_txn();
    let txn = run_in(g, txn, src, &Params::new());
    g.commit_owned(txn).unwrap_or_else(|e| panic!("commit `{src}`: {e:?}"));
}

/// T1 runs `read` (and, where it is not a write, writes the ledger on the
/// strength of it); T2 runs `other` and commits between; T1 commits. Whether
/// T1 was refused for a conflict. One graph for both, as a server holds one
/// for a namespace: two handles on one store keep two change logs, and are
/// not the race a server runs.
fn refused(g: &Graph, read: &str, params: &Params, other: &str) -> bool {
    let t1 = g.open_txn();
    let t1 = run_in(g, t1, read, params);
    committed(g, other);
    let t1 = if read.contains(" SET ") { t1 } else { run_in(g, t1, "MATCH (l:Ledger {k: 1}) SET l.n = l.n + 1", &Params::new()) };
    match g.commit_owned(t1) {
        Ok(_) => false,
        Err(GraphError::TxnConflict) => true,
        Err(e) => panic!("T1's commit after `{other}`: {e:?}"),
    }
}

/// WHAT THE SEEK REGISTERS, AND WHAT REFUSES IT. The sweep read by the
/// seek is held open while another transaction commits, then writes and
/// commits:
///
/// | The other transaction | Precision locking | Without |
/// |---|---|---|
/// | makes a bramble the second arm matches | refused | commits |
/// | makes a bramble the first arm matches | refused | commits |
/// | gives a bramble it did not read an arm's status | refused | commits |
/// | writes a bramble it read, which keeps its status | refused | (its read set's) |
/// | makes a failed bramble the second arm does not match | refused | commits |
/// | makes a bramble of a status no arm names | commits | commits |
/// | makes a failed bramble under another label | commits | commits |
///
/// Each value of the union is registered as the start's predicate, the label
/// and the key: wider than the arm it stands for, never narrower, so it
/// misses no phantom, and a failed bramble with no chit is refused as
/// well (the fifth row), which its re-run answers. The seek read only its
/// candidates, so without precision locking a node it did not read is not
/// seen. The IN-list's writing form, which registers each value of its list
/// (ledger L-2303), is refused by the first row's bramble as the
/// disjunction is. On both lanes.
#[test]
fn a_transaction_that_read_by_the_seek_is_refused_by_a_node_that_comes_to_match_an_arm() {
    let p = production_params();
    let cases: [(&str, &str, bool, Option<bool>); 7] = [
        (
            "makes a bramble the second arm matches",
            "CREATE (:Bramble {chestnut_crest: 'late-1', status: 'failed', cinder_dew: 'pod-z', \
             cinder_spread: 1, chestnut_silt: 'pod-restart', updated_at_ms: 1})",
            true,
            Some(false),
        ),
        (
            "makes a bramble the first arm matches",
            "CREATE (:Bramble {chestnut_crest: 'late-2', status: 'running', cinder_dew: 'pod-z', \
             cinder_spread: 1, updated_at_ms: 2})",
            true,
            Some(false),
        ),
        (
            "gives a bramble it did not read an arm's status",
            "MATCH (e:Bramble {chestnut_crest: 'x-5'}) SET e.status = 'failed'",
            true,
            Some(false),
        ),
        (
            "writes a bramble it read, which keeps its status",
            "MATCH (e:Bramble {chestnut_crest: 'x-300'}) SET e.note = 'seen'",
            true,
            None,
        ),
        (
            "makes a failed bramble the second arm does not match",
            "CREATE (:Bramble {chestnut_crest: 'late-3', status: 'failed'})",
            true,
            Some(false),
        ),
        (
            "makes a bramble of a status no arm names",
            "CREATE (:Bramble {chestnut_crest: 'late-4', status: 'completed', cinder_dew: 'pod-z', \
             cinder_spread: 1})",
            false,
            Some(false),
        ),
        (
            "makes a failed bramble under another label",
            "CREATE (:ArchivedExecution {chestnut_crest: 'late-5', status: 'failed', cinder_dew: 'pod-z', \
             cinder_spread: 1, chestnut_silt: 'pod-restart'})",
            false,
            Some(false),
        ),
    ];
    for columnar in [true, false] {
        for (what, other, precise, without) in cases {
            for (locking, want) in [(true, Some(precise)), (false, without)] {
                let g = estate();
                g.set_precision_locking(locking);
                g.set_columnar_scans(columnar);
                let (_, c) = counted(&g, PRODUCTION, &p);
                assert_eq!(count(&c, SEEDED), 1, "the premise, columnar {columnar}: the read seeks: {c:#?}");
                let got = refused(&g, PRODUCTION, &p, other);
                if let Some(want) = want {
                    assert_eq!(got, want, "{what}: columnar {columnar}, precision locking {locking}");
                }
            }
        }
    }
    // The IN-list's writing form, and the disjunction, against the first row.
    let (_, other, _, _) = cases[0];
    let by_list = "MATCH (e:Bramble) WHERE e.status IN ['running', 'failed'] SET e.seen = true";
    for locking in [true, false] {
        let g = estate();
        g.set_precision_locking(locking);
        assert_eq!(refused(&g, by_list, &Params::new(), other), locking, "the IN-list's writing form, precision locking {locking}");
        let g = estate();
        g.set_precision_locking(locking);
        assert_eq!(refused(&g, PRODUCTION, &p, other), locking, "the disjunction, precision locking {locking}");
    }
    // The IN-list's reading form registers no predicate (a reading
    // statement's WHERE is not among what precision locking covers): what it
    // does is reported, not held.
    let g = estate();
    g.set_precision_locking(true);
    let by_list_read = "MATCH (e:Bramble) WHERE e.status IN ['running', 'failed'] RETURN e.chestnut_crest AS id";
    eprintln!(
        "[L-2379] the IN-list's reading form, refused by a node the second arm matches: {}",
        refused(&g, by_list_read, &Params::new(), other)
    );
}

/// ALL ITS PREDICATES OR NO SEEK. Read in a transaction under precision
/// locking, the sweep registers its union's two values, on both lanes.
/// A union of more values than the transaction may still register (10,000)
/// is not sought: the label is walked, nothing is registered, and the answer
/// is the walk's. Without precision locking nothing bounds it, and it is
/// sought.
#[test]
fn a_sought_union_is_registered_whole_or_not_sought() {
    let in_a_transaction = |g: &Graph, src: &str, params: &Params| -> (Vec<Vec<Value>>, Counters, GraphTxn) {
        let stmt = parse_any(src).expect("parse");
        let txn = g.open_txn();
        let (txn, (r, c)) = g.with_txn(txn, || engram_observe::with_counters(|| run_stmt(g, &stmt, params.clone())));
        (r.expect("the read").rows, c.into_iter().collect(), txn)
    };
    let g = estate();
    g.set_precision_locking(true);
    let p = production_params();
    for columnar in [true, false] {
        g.set_columnar_scans(columnar);
        let (_, c, txn) = in_a_transaction(&g, PRODUCTION, &p);
        assert_eq!((count(&c, SEEDED), count(&c, REGISTERED)), (1, 2), "columnar {columnar}: {c:#?}");
        g.rollback_owned(txn);
    }

    // 10,001 statuses no bramble holds, and `failed`: 10,002 values.
    let many: Vec<Value> = (0..10_001).map(|k| s(&format!("none-{k}"))).collect();
    let mut wide = Params::new();
    wide.insert("many".to_string(), Value::List(many.into()));
    let src = "MATCH (e:Bramble) WHERE e.status IN $many OR e.status = 'failed' \
               RETURN e.chestnut_crest AS id ORDER BY id";
    for columnar in [true, false] {
        g.set_columnar_scans(columnar);
        g.set_precision_locking(true);
        let (rows, c, txn) = in_a_transaction(&g, src, &wide);
        assert_eq!(count(&c, UNREGISTERED), 1, "columnar {columnar}: {c:#?}");
        assert_eq!(count(&c, SEEDED) + count(&c, REGISTERED), 0, "columnar {columnar}: {c:#?}");
        assert_eq!(rows.len(), 120, "columnar {columnar}: the failed brambles");
        g.rollback_owned(txn);
        g.set_precision_locking(false);
        let (sought, c, txn) = in_a_transaction(&g, src, &wide);
        assert_eq!(count(&c, SEEDED), 1, "columnar {columnar}, precision locking off: {c:#?}");
        assert_eq!(count(&c, UNREGISTERED) + count(&c, REGISTERED), 0, "columnar {columnar}: {c:#?}");
        assert_eq!(sought, rows, "columnar {columnar}");
        g.rollback_owned(txn);
    }
    g.set_columnar_scans(true);
}

// ── The writing form (ledger L-2383) ────────────────────────────────────
//
// A writing MATCH whose WHERE is such a disjunction walked its label and
// registered nothing for it, so under precision locking it committed beside
// a node another transaction made with an arm's value, where a serial order
// would have written that node too; the same write as an IN list was
// refused for it (ledger L-2303). The disjunction is now taken as that list:
// sought by the list's own seek where it wins, walked otherwise, and either
// way registered value by value, all of them, or past the cap the label
// whole (ledger L-2521). Each form below is held to its IN list's, on one
// graph both transactions share.

const SOUGHT_BY_THE_DISJUNCTION: &str = "interp.materialising start sought by a disjunction of its WHERE on a declared key";
const SOUGHT_BY_THE_LIST: &str = "interp.materialising start sought by its WHERE's list on a declared key";
const WALKED_AND_REGISTERED_THE_DISJUNCTION: &str =
    "interp.materialising start walked its label and registered its WHERE's disjunction";
const WALKED_AND_REGISTERED_THE_LIST: &str = "interp.materialising start walked its label and registered its WHERE's list";
const LIST_NOT_SOUGHT: &str =
    "interp.materialising start not sought by its WHERE's list: more values than the transaction may register";
const WALKED_THE_DISJUNCTION_WHOLE: &str = "interp.materialising start walked its label and registered its label \
    whole: its WHERE's disjunction has more values than the transaction may register";
const WALKED_THE_LIST_WHOLE: &str = "interp.materialising start walked its label and registered its label whole: its \
    WHERE's list has more values than the transaction may register";

/// The write by the disjunction, and by its IN list: the 180 running or
/// failed brambles, which the seek beats the label for.
const SWEEP_BY_OR: &str =
    "MATCH (e:Bramble) WHERE e.status = 'running' OR e.status = 'failed' SET e.swept = true RETURN count(e) AS n";
const SWEEP_BY_LIST: &str =
    "MATCH (e:Bramble) WHERE e.status IN ['running', 'failed'] SET e.swept = true RETURN count(e) AS n";
/// The same over the 5,820 completed or failed brambles, too many for a
/// seek to beat the label: walked.
const WIDE_BY_OR: &str =
    "MATCH (e:Bramble) WHERE e.status = 'completed' OR e.status = 'failed' SET e.swept = true RETURN count(e) AS n";
const WIDE_BY_LIST: &str =
    "MATCH (e:Bramble) WHERE e.status IN ['completed', 'failed'] SET e.swept = true RETURN count(e) AS n";

/// A statement run in a transaction left open: its rows, its counters and
/// the transaction.
fn counted_in_a_transaction(g: &Graph, src: &str, params: &Params) -> (Vec<Vec<Value>>, Counters, GraphTxn) {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let txn = g.open_txn();
    let (txn, (r, c)) = g.with_txn(txn, || engram_observe::with_counters(|| run_stmt(g, &stmt, params.clone())));
    (r.unwrap_or_else(|e| panic!("run `{src}`: {e:?}")).rows, c, txn)
}

/// WHAT THE WRITE REGISTERS, BESIDE ITS LIST. Under precision locking, in a
/// transaction: the disjunction the seek beats the label for is sought by
/// its two values and registers both, as its list does; the one too wide to
/// seek walks the label and registers both, as its list does. Each writes
/// what its list writes.
#[test]
fn a_writing_disjunction_registers_its_values_as_its_list_does() {
    let g = estate();
    g.set_precision_locking(true);
    let p = Params::new();
    for (by_or, by_list, n, or_road, list_road) in [
        (SWEEP_BY_OR, SWEEP_BY_LIST, 180, SOUGHT_BY_THE_DISJUNCTION, SOUGHT_BY_THE_LIST),
        (WIDE_BY_OR, WIDE_BY_LIST, 5_820, WALKED_AND_REGISTERED_THE_DISJUNCTION, WALKED_AND_REGISTERED_THE_LIST),
    ] {
        let (rows, c, txn) = counted_in_a_transaction(&g, by_or, &p);
        assert_eq!(rows, vec![vec![Value::Int(n)]], "`{by_or}`");
        assert_eq!((count(&c, or_road), count(&c, REGISTERED)), (1, 2), "`{by_or}`: {c:#?}");
        g.rollback_owned(txn);
        let (list_rows, c, txn) = counted_in_a_transaction(&g, by_list, &p);
        assert_eq!(list_rows, rows, "`{by_list}`");
        assert_eq!((count(&c, list_road), count(&c, REGISTERED)), (1, 2), "the premise, `{by_list}`: {c:#?}");
        g.rollback_owned(txn);
    }
    // The sought disjunction counts as the read lanes' does.
    let (_, c, txn) = counted_in_a_transaction(&g, SWEEP_BY_OR, &p);
    assert_eq!(count(&c, SEEDED), 1, "{c:#?}");
    g.rollback_owned(txn);
}

/// WHAT REFUSES THE WRITE, AS ITS LIST IS REFUSED. Each form writes in a
/// transaction held open while another commits, on one graph:
///
/// | The other transaction | Precision locking | Without |
/// |---|---|---|
/// | makes a bramble of the first arm's value | refused | commits |
/// | makes a bramble of the second arm's value | refused | commits |
/// | makes a bramble of a third status | commits | commits |
///
/// Sought and walked alike, and the disjunction's outcome is its IN list's
/// in every cell. The walk records every member it read, which no node made
/// meanwhile is; only the registered values see that node.
#[test]
fn a_writing_disjunction_is_refused_by_a_phantom_exactly_as_its_list_is() {
    let g = estate();
    let made = std::cell::Cell::new(0u32);
    let make = |status: &str| {
        made.set(made.get() + 1);
        format!(
            "CREATE (:Bramble {{chestnut_crest: 'late-{}', status: '{status}', cinder_dew: 'pod-z', \
             cinder_spread: 1}})",
            made.get()
        )
    };
    for (by_or, by_list, first, second) in
        [(SWEEP_BY_OR, SWEEP_BY_LIST, "running", "failed"), (WIDE_BY_OR, WIDE_BY_LIST, "completed", "failed")]
    {
        for (what, status, precise) in [
            ("the first arm's value", first, true),
            ("the second arm's value", second, true),
            ("a third status", "paused", false),
        ] {
            for locking in [true, false] {
                g.set_precision_locking(locking);
                let by_the_or = refused(&g, by_or, &Params::new(), &make(status));
                let by_the_list = refused(&g, by_list, &Params::new(), &make(status));
                assert_eq!(by_the_or, by_the_list, "`{by_or}` against its list, {what}, precision locking {locking}");
                assert_eq!(by_the_or, precise && locking, "`{by_or}`, {what}, precision locking {locking}");
            }
        }
    }
}

/// AN UNDECLARED KEY'S DISJUNCTION, REGISTERED BY THE WALK AS ITS LIST IS
/// (the security session's review): a restriction is tested against the
/// rows a commit changes and needs no index, so the walk registers a
/// writing disjunction on `cinder_dew`, which no index declares, as the
/// IN-list walk registers the list. A bramble made meanwhile with an
/// arm's value refuses both under precision locking; one with another
/// holder refuses neither; without precision locking both commit.
///
/// Each statement must WRITE, or its transaction's predicates are tested
/// against nothing: a transaction that wrote nothing commits as read-only,
/// serializable at its snapshot (ledger L-2382). The estate gives no
/// bramble these holders, so one held by each is made first; otherwise the
/// first statement run matched nothing, and its list, run after the first
/// phantom was made, matched that and wrote.
#[test]
fn a_writing_disjunction_on_an_undeclared_key_is_refused_by_a_phantom_as_its_list_is() {
    let g = estate();
    committed(
        &g,
        "CREATE (:Bramble {chestnut_crest: 'held-q', status: 'running', cinder_dew: 'pod-q', \
         cinder_spread: 1}), (:Bramble {chestnut_crest: 'held-r', status: 'running', cinder_dew: 'pod-r', \
         cinder_spread: 1})",
    );
    let by_or = "MATCH (e:Bramble) WHERE e.cinder_dew = 'pod-q' OR e.cinder_dew = 'pod-r' \
                 SET e.swept = true RETURN count(e) AS n";
    let by_list = "MATCH (e:Bramble) WHERE e.cinder_dew IN ['pod-q', 'pod-r'] \
                   SET e.swept = true RETURN count(e) AS n";
    let made = std::cell::Cell::new(0u32);
    let make = |holder: &str| {
        made.set(made.get() + 1);
        format!(
            "CREATE (:Bramble {{chestnut_crest: 'late-u-{}', status: 'running', cinder_dew: '{holder}', \
             cinder_spread: 1}})",
            made.get()
        )
    };
    for (what, holder, precise) in [
        ("the first arm's value", "pod-q", true),
        ("the second arm's value", "pod-r", true),
        ("another holder", "pod-z", false),
    ] {
        for locking in [true, false] {
            g.set_precision_locking(locking);
            let by_the_or = refused(&g, by_or, &Params::new(), &make(holder));
            let by_the_list = refused(&g, by_list, &Params::new(), &make(holder));
            assert_eq!(by_the_or, by_the_list, "`{by_or}` against its list, {what}, precision locking {locking}");
            assert_eq!(by_the_or, precise && locking, "`{by_or}`, {what}, precision locking {locking}");
        }
    }
}

/// PAST THE CAP, AS ITS LIST IS. A disjunction of 10,002 values (10,001 no
/// bramble holds, and `failed`) is more than the transaction may still
/// register: like the IN list of the same values, it is not sought, its walk
/// registers the label whole (ledger L-2521), and it writes the 120 failed
/// brambles. A failed bramble made meanwhile then refuses both. Without
/// precision locking nothing bounds either, and both are sought.
#[test]
fn a_writing_disjunction_past_the_cap_is_not_sought_and_holds_its_label_whole_as_its_list_does() {
    let g = estate();
    let many: Vec<Value> = (0..10_001).map(|k| s(&format!("none-{k}"))).collect();
    let mut all = many.clone();
    all.push(s("failed"));
    let mut p = Params::new();
    p.insert("many".to_string(), Value::List(many.into()));
    p.insert("all".to_string(), Value::List(all.into()));
    let by_or = "MATCH (e:Bramble) WHERE e.status IN $many OR e.status = 'failed' \
                 SET e.swept = true RETURN count(e) AS n";
    let by_list = "MATCH (e:Bramble) WHERE e.status IN $all SET e.swept = true RETURN count(e) AS n";

    g.set_precision_locking(true);
    let (rows, c, txn) = counted_in_a_transaction(&g, by_or, &p);
    assert_eq!(rows, vec![vec![Value::Int(120)]]);
    assert_eq!(
        (count(&c, UNREGISTERED), count(&c, WALKED_THE_DISJUNCTION_WHOLE)),
        (1, 1),
        "the disjunction: {c:#?}"
    );
    assert_eq!(count(&c, SEEDED) + count(&c, SOUGHT_BY_THE_DISJUNCTION) + count(&c, REGISTERED), 0, "{c:#?}");
    g.rollback_owned(txn);
    let (list_rows, c, txn) = counted_in_a_transaction(&g, by_list, &p);
    assert_eq!(list_rows, rows);
    assert_eq!(
        (count(&c, LIST_NOT_SOUGHT), count(&c, WALKED_THE_LIST_WHOLE)),
        (1, 1),
        "the premise, its list: {c:#?}"
    );
    assert_eq!(count(&c, SOUGHT_BY_THE_LIST) + count(&c, REGISTERED), 0, "{c:#?}");
    g.rollback_owned(txn);

    let made = "CREATE (:Bramble {chestnut_crest: 'late-cap', status: 'failed'})";
    let by_the_or = refused(&g, by_or, &p, made);
    let made_again = "CREATE (:Bramble {chestnut_crest: 'late-cap-2', status: 'failed'})";
    let by_the_list = refused(&g, by_list, &p, made_again);
    assert_eq!((by_the_or, by_the_list), (true, true), "the label held whole refuses a bramble made meanwhile");

    g.set_precision_locking(false);
    let (rows, c, txn) = counted_in_a_transaction(&g, by_or, &p);
    assert_eq!(count(&c, SOUGHT_BY_THE_DISJUNCTION), 1, "precision locking off: {c:#?}");
    g.rollback_owned(txn);
    let (list_rows, c, txn) = counted_in_a_transaction(&g, by_list, &p);
    assert_eq!(count(&c, SOUGHT_BY_THE_LIST), 1, "precision locking off: {c:#?}");
    assert_eq!(list_rows, rows);
    g.rollback_owned(txn);
}
