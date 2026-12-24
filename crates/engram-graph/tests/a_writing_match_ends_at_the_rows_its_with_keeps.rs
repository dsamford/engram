//! A `MATCH` on the clause loop ends once the `WITH` after it has the rows it
//! keeps, where that WITH keeps the first n of them (ledger L-2335).
//!
//! A statement that may write runs every clause on the clause loop, whole.
//! An application's exposure projector and its stamp open with
//! `MATCH (a:Garnet)-[:WINTERS_IN]->(i:Sycamore) WHERE .. WITH
//! DISTINCT a LIMIT 500`: each run bound every asset that runs a scanned
//! image, in full for the projector, to keep 500. On a loaded server (build 1058)
//! the projector took a median 17 s and held 357 MB a run; in a probe at
//! 60,000 assets the head alone took 1.8 s as a writer's and 38 ms as a read.
//!
//! The oracle of each case is the same statement on a twin estate with a
//! `WITH *` between the MATCH and its WITH: a star passes every row on, so
//! the MATCH takes no cap and binds every row, as it did.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, GraphTxn, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const STOPPED: &str = "interp.a MATCH on the clause loop stopped once the WITH after it had the rows it keeps";
const PROJECTED: &str = "graph.projected node materialisations";
const IN_FULL: &str = "graph.nodes materialised in full";

/// Assets in the estate: asset `k` runs image `k`, unscanned for `k % 10 ==
/// 0`; asset `k` is gone for `k % 20 == 7`. Each asset carries 400 bytes.
const ASSETS: i64 = 2_000;

fn estate_on(store: &Store) -> Graph {
    Graph::new(store.clone(), Realm(1), Namespace(1))
}

fn estate() -> Graph {
    let g = estate_on(&Store::new());
    fill(&g);
    g
}

fn fill(g: &Graph) {
    let q = parse_statement(&format!(
        "UNWIND range(0, {}) AS k \
         CREATE (:Foxglove {{k: k, gone: CASE WHEN k % 20 = 7 THEN 1 ELSE null END, blob: $blob}}) \
                -[:RUNS]->(:Image {{d: k, scanned: CASE WHEN k % 10 = 0 THEN null ELSE 1 END}})",
        ASSETS - 1
    ))
    .expect("parse");
    run_query(g, &q, BTreeMap::from([("blob".to_string(), Value::Str("x".repeat(400)))])).expect("the estate");
}

fn traced(g: &Graph, src: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_query(g, &q, BTreeMap::new()));
    (r.unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows, c)
}

fn rows(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    traced(g, src).0
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// The statement on a fresh estate and its oracle on a twin: the two
/// answers, what each left on the assets (`ret` over every asset by `k`),
/// and the statement's counters on the estate. The oracle is the statement
/// with `WITH *` before its first WITH.
fn against_the_oracle(src: &str, ret: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    against_the_oracle_passing(src, ret, "*")
}

/// [`against_the_oracle`], the oracle's WITH passing on `pass`. A MATCH of
/// two paths keeps its relationships apart across them only in a statement
/// that projects no `*` (`enforce_clause_rel_uniqueness`), so its oracle names
/// what it passes on.
fn against_the_oracle_passing(src: &str, ret: &str, pass: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let (g, oracle) = (estate(), estate());
    let at = src.find(" WITH ").expect("a WITH");
    let starred = format!("{} WITH {pass}{}", &src[..at], &src[at..]);
    let (got, c) = traced(&g, src);
    let (want, oc) = traced(&oracle, &starred);
    assert_eq!(got, want, "the answer of {src}");
    assert_eq!(count(&oc, STOPPED), 0, "the oracle binds every row: {oc:#?}");
    let left = format!("MATCH (a:Foxglove) RETURN {ret} ORDER BY a.k");
    assert_eq!(rows(&g, &left), rows(&oracle, &left), "what {src} left");
    (got, c)
}

/// THE STAMP: a page of distinct assets that run a scanned image, stamped.
/// The same 50 assets as the walk of every one, from a few chunks of starts.
#[test]
fn the_stamp_binds_a_page_of_starts_not_the_label() {
    let (got, c) = against_the_oracle(
        "MATCH (a:Foxglove)-[:RUNS]->(i:Image) WHERE a.gone IS NULL AND i.scanned IS NOT NULL \
         WITH DISTINCT a LIMIT 50 SET a.stamped = 1 RETURN count(a) AS n",
        "a.k, a.stamped",
    );
    assert_eq!(got, [vec![Value::Int(50)]]);
    assert_eq!(count(&c, STOPPED), 1, "{c:#?}");
    // A first chunk of 50 starts and a second of 100, and the image ends read
    // before their label's columns are warmed (about 64): 1,900 starts
    // without the stop.
    let read = count(&c, PROJECTED) + count(&c, IN_FULL);
    assert!(read <= 300, "{read} nodes read to stamp 50 of {ASSETS}: {c:#?}");
}

/// THE PROJECTOR'S HEAD carries the asset on to a second MATCH and a write:
/// a page of its starts is read, not the label.
#[test]
fn a_head_that_carries_its_start_on_reads_a_page_of_them() {
    let (got, c) = against_the_oracle(
        "MATCH (a:Foxglove)-[:RUNS]->(i:Image) WHERE a.gone IS NULL AND i.scanned IS NOT NULL \
         WITH DISTINCT a LIMIT 50 \
         MATCH (a)-[:RUNS]->(img:Image) \
         WITH a, collect(img.d) AS ds \
         SET a.ds = ds, a.size = size(a.blob) RETURN count(a) AS n",
        "a.k, a.ds, a.size",
    );
    assert_eq!(got, [vec![Value::Int(50)]]);
    assert_eq!(count(&c, STOPPED), 1, "{c:#?}");
    // The 50 assets and their images again in the second MATCH beside the
    // first MATCH's page; the label's 1,900 live assets without the stop.
    let read = count(&c, PROJECTED) + count(&c, IN_FULL);
    assert!(read <= 400, "{read} nodes read to project 50 of {ASSETS} assets: {c:#?}");
}

/// A plain WITH keeps `SKIP + LIMIT` rows from the front: the match stops
/// there, and the SKIP drops the first of them as it did.
#[test]
fn a_plain_with_stops_the_match_at_its_skip_and_limit() {
    let (got, c) = against_the_oracle(
        "MATCH (a:Foxglove) WHERE a.gone IS NULL WITH a SKIP 10 LIMIT 5 SET a.paged = 1 RETURN collect(a.k) AS ks",
        "a.k, a.paged",
    );
    // The live assets in walk order are 0 to 6, 8 to 15, ..: asset 7 is gone.
    let page: Vec<Value> = (11..=15).map(Value::Int).collect();
    assert_eq!(got, [vec![Value::List(page.into())]]);
    assert_eq!(count(&c, STOPPED), 1, "{c:#?}");
}

/// Two paths: only the last path's rows are the clause's, and only they are
/// counted; the first path is bound whole, as a partial. Asset 1's one RUNS
/// relationship cannot be both paths' (relationship uniqueness spans the
/// MATCH), so the five are assets 2 to 6.
#[test]
fn only_the_last_paths_rows_are_counted() {
    let (got, c) = against_the_oracle_passing(
        "MATCH (a:Foxglove)-[:RUNS]->(i:Image), (b:Foxglove {k: 1})-[:RUNS]->(j:Image) WHERE i.scanned IS NOT NULL \
         WITH a LIMIT 5 SET a.two = 1 RETURN count(*) AS n",
        "a.k, a.two",
        "a, i, b, j",
    );
    assert_eq!(got, [vec![Value::Int(5)]]);
    assert_eq!(count(&c, STOPPED), 1, "{c:#?}");
    let two = rows(&estate_two(), "MATCH (a:Foxglove) WHERE a.two = 1 RETURN collect(a.k) AS ks");
    let page: Vec<Value> = (2..=6).map(Value::Int).collect();
    assert_eq!(two, [vec![Value::List(page.into())]]);
}

/// An estate after the two-path statement.
fn estate_two() -> Graph {
    let g = estate();
    rows(
        &g,
        "MATCH (a:Foxglove)-[:RUNS]->(i:Image), (b:Foxglove {k: 1})-[:RUNS]->(j:Image) WHERE i.scanned IS NOT NULL \
         WITH a LIMIT 5 SET a.two = 1 RETURN count(*) AS n",
    );
    g
}

/// A MATCH with no WHERE: every row it emits is one of the clause's.
#[test]
fn a_match_with_no_where_stops_at_its_with_too() {
    let (got, c) = against_the_oracle("MATCH (a:Foxglove) WITH a LIMIT 3 SET a.first = 1 RETURN count(*) AS n", "a.k, a.first");
    assert_eq!(got, [vec![Value::Int(3)]]);
    assert_eq!(count(&c, STOPPED), 1, "{c:#?}");
    let read = count(&c, PROJECTED) + count(&c, IN_FULL);
    assert!(read <= 32, "{read} starts read to keep 3: {c:#?}");
}

/// A graph's start chunk below the first chunk's floor (16) bounds the first
/// chunk too: chunks of 4 from the first, and the answer is the walk's.
#[test]
fn a_start_chunk_below_the_floor_bounds_the_first_chunk() {
    let (g, oracle) = (estate(), estate());
    g.set_match_start_chunk(4);
    oracle.set_match_start_chunk(4);
    let src = "MATCH (a:Foxglove) WHERE a.gone IS NULL WITH a LIMIT 30 SET a.small = 1 RETURN collect(a.k) AS ks";
    let (got, c) = traced(&g, src);
    let want = rows(&oracle, &src.replace(" WITH a LIMIT", " WITH * WITH a LIMIT"));
    assert_eq!(got, want);
    assert_eq!(count(&c, STOPPED), 1, "{c:#?}");
}

/// What may keep a row other than one of the first takes no cap: an ORDER
/// BY, an aggregate, a DISTINCT over what is not a bare variable, an
/// OPTIONAL MATCH. Each answers as the walk of every row does.
#[test]
fn a_with_that_may_keep_a_later_row_takes_no_cap() {
    for (src, ret) in [
        (
            "MATCH (a:Foxglove) WHERE a.gone IS NULL WITH a ORDER BY a.k DESC LIMIT 5 SET a.top = 1 RETURN collect(a.k) AS ks",
            "a.k, a.top",
        ),
        (
            "MATCH (a:Foxglove)-[:RUNS]->(i:Image) WITH a, count(i) AS n LIMIT 5 SET a.n = n RETURN count(*) AS c",
            "a.k, a.n",
        ),
        (
            "MATCH (a:Foxglove)-[:RUNS]->(i:Image) WHERE i.scanned IS NOT NULL WITH DISTINCT a.k % 7 AS r LIMIT 3 \
             CREATE (:Residue {r: r}) RETURN count(*) AS c",
            "a.k",
        ),
        (
            "MATCH (s:Foxglove {k: 1}) OPTIONAL MATCH (s)-[:RUNS]->(i:Image) WITH s, i LIMIT 1 SET s.o = 1 RETURN count(*) AS c",
            "a.k, a.o",
        ),
    ] {
        let (_, c) = against_the_oracle(src, ret);
        assert_eq!(count(&c, STOPPED), 0, "{src}: {c:#?}");
    }
}

/// Run `src` inside `txn` on `g`, leaving the transaction open.
fn run_in(g: &Graph, txn: GraphTxn, src: &str) -> GraphTxn {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (txn, r) = g.with_txn(txn, || run_query(g, &q, BTreeMap::new()));
    r.unwrap_or_else(|e| panic!("run {src}: {e:?}"));
    txn
}

/// T1 runs `statement` and stays open; T2 commits `meanwhile`; whether T1
/// then commits. One store, two graphs; the match start chunk is `chunk`,
/// and precision locking is `precise` (a graph of a test's own is made
/// without it; the server's default is on).
fn staged(chunk: Option<usize>, precise: bool, statement: &str, meanwhile: &str) -> bool {
    let store = Store::new();
    let (t1, t2) = (estate_on(&store), estate_on(&store));
    fill(&t1);
    if let Some(n) = chunk {
        t1.set_match_start_chunk(n);
    }
    t1.set_precision_locking(precise);
    t2.set_precision_locking(precise);
    let txn = run_in(&t1, t1.open_txn(), statement);
    let other = run_in(&t2, t2.open_txn(), meanwhile);
    t2.commit_owned(other).expect("T2 commits");
    t1.commit_owned(txn).is_ok()
}

/// THE READ SET IS WHAT THE MATCH READ. With no WHERE there is no column
/// test to record every candidate first: the statement records the starts it
/// bound, the first chunk's, and without precision locking a write to an
/// asset it never reached does not refuse its commit, where a write to one
/// it read still does. The premise: binding every start (a chunk of 0, one
/// chunk) records the label. Under precision locking a start of a label and
/// no map registers the label's restriction, however far the walk read, and
/// the write to the unreached asset refuses the commit as it did.
///
/// Each write adds a label, which the statement reads of every start it
/// binds: a property it never reads, changed, refuses nothing (ledger
/// L-2522).
#[test]
fn a_write_to_a_start_the_match_never_reached_does_not_refuse_its_commit() {
    const STAMP: &str = "MATCH (a:Foxglove) WITH a LIMIT 3 SET a.first = 1";
    const PAST: &str = "MATCH (a:Foxglove {k: 1999}) SET a:Tended";
    assert!(staged(None, false, STAMP, PAST), "a write past the stop refused the commit");
    assert!(
        !staged(None, false, STAMP, "MATCH (a:Foxglove {k: 10}) SET a:Tended"),
        "a write to a start it read did not refuse it"
    );
    assert!(!staged(Some(0), false, STAMP, PAST), "the premise: a walk of every start refuses a write to any");
    assert!(!staged(None, true, STAMP, PAST), "under precision locking the label's restriction refuses it, as before");
}

/// The stamp whose WHERE is tested from columns, a page of `limit` assets.
fn stamp_of(limit: &str) -> String {
    format!(
        "MATCH (a:Foxglove)-[:RUNS]->(i:Image) WHERE a.gone IS NULL AND i.scanned IS NOT NULL \
         WITH DISTINCT a LIMIT {limit} SET a.stamped = 1"
    )
}

const TESTED: &str = "interp.materialising start candidates were tested from their label's columns";
const NOTED: &str = "graph.nodes a columnar road tested noted for its transaction's commit";
const NOT_NOTED: &str = "interp.start candidates a stopped walk never reached were not noted";

/// `src` run in a transaction of its own, rolled back: what the walk noted of
/// its start's candidates and what its read set held, with its counters.
fn noted_in_a_transaction(src: &str) -> (u64, usize, BTreeMap<String, u64>) {
    let g = estate();
    g.begin_txn().expect("begin");
    let (_, c) = traced(&g, src);
    let held = g.read_set_len_for_test();
    g.rollback_txn();
    (count(&c, NOTED), held, c)
}

/// A PAGE OF A LABEL NOTES THE PAGE (ledger L-2682). The WHERE's columns drop
/// the assets that are gone before any is read, and what is noted for the
/// commit is the label as far as the walk went. The premise: walked in full,
/// the statement notes every asset.
#[test]
fn a_stopped_walk_notes_its_label_as_far_as_it_went() {
    let page = stamp_of("50");
    let (noted, held, c) = noted_in_a_transaction(&page);
    assert_eq!(count(&c, TESTED), 1, "the columns test the start: {c:#?}");
    assert_eq!(count(&c, STOPPED), 1, "{c:#?}");
    assert!((50..=500).contains(&noted), "a page of 50 noted {noted} of {ASSETS} candidates: {c:#?}");
    assert_eq!(noted + count(&c, NOT_NOTED), ASSETS as u64, "each candidate is noted once or passed over: {c:#?}");

    let (all, held_in_full, c) = noted_in_a_transaction(&page.replace(" WITH DISTINCT", " WITH * WITH DISTINCT"));
    assert_eq!(count(&c, STOPPED), 0, "{c:#?}");
    assert!(all >= ASSETS as u64, "the premise: a walk of every row notes the label: {all}");
    assert!(held < held_in_full / 2, "the page's read set holds {held} keys, the whole walk's {held_in_full}");
}

/// A RIVAL'S WRITE IN WHAT THE PAGE READ REFUSES ITS COMMIT, to an asset it
/// kept and to one its WHERE rejected on the way there; one past where the
/// walk ended does not, whether it takes an asset out of the pattern or
/// brings one in: the page's rows still match, and a LIMIT with no ORDER BY
/// may answer with them. In either mode of the commit's validation.
#[test]
fn a_write_in_the_part_a_stopped_walk_read_refuses_its_commit_and_one_past_it_does_not() {
    let page = stamp_of("50");
    let whole = page.replace(" WITH DISTINCT", " WITH * WITH DISTINCT");
    // Asset 7 is gone, and so is asset 1987.
    let reached = [
        ("an asset it kept", "MATCH (a:Foxglove {k: 1}) SET a.gone = 1"),
        ("an asset its WHERE rejected on the way", "MATCH (a:Foxglove {k: 7}) SET a.gone = null"),
    ];
    let past = [
        ("an asset taken out", "MATCH (a:Foxglove {k: 1999}) SET a.gone = 1"),
        ("an asset brought in", "MATCH (a:Foxglove {k: 1987}) SET a.gone = null"),
    ];
    for precise in [true, false] {
        for (what, write) in reached {
            assert!(!staged(None, precise, &page, write), "precise {precise}: {what}: a write in what it read was let through");
        }
        for (what, write) in past {
            assert!(staged(None, precise, &page, write), "precise {precise}: {what}: a write past the stop refused the commit");
            assert!(!staged(None, precise, &whole, write), "precise {precise}: {what}: the premise, a walk of every row refuses it");
        }
    }
}

/// A LIMIT THE ROWS DO NOT FILL stops nothing, and the answer is about the
/// whole label: every candidate is noted, those after the last start the walk
/// bound too, and a rival's write to any of them refuses the commit.
#[test]
fn a_limit_its_rows_do_not_fill_notes_the_whole_label() {
    let page = stamp_of("5000");
    let (noted, _, c) = noted_in_a_transaction(&page);
    assert_eq!((count(&c, STOPPED), count(&c, NOT_NOTED)), (0, 0), "{c:#?}");
    assert_eq!(noted, ASSETS as u64, "every candidate, once: {c:#?}");
    // Every asset past 1980 gone: the walk binds no start among them, and
    // they are noted by nothing but its end.
    let last_gone = "MATCH (a:Foxglove) WHERE a.k > 1980 SET a.gone = 1";
    for precise in [true, false] {
        for write in ["MATCH (a:Foxglove {k: 1999}) SET a.gone = null", "MATCH (a:Foxglove {k: 7}) SET a.gone = null"] {
            let store = Store::new();
            let (t1, t2) = (estate_on(&store), estate_on(&store));
            fill(&t1);
            rows(&t1, last_gone);
            t1.set_precision_locking(precise);
            t2.set_precision_locking(precise);
            let txn = run_in(&t1, t1.open_txn(), &page);
            let other = run_in(&t2, t2.open_txn(), write);
            t2.commit_owned(other).expect("T2 commits");
            assert!(
                t1.commit_owned(txn).is_err(),
                "precise {precise}: `{write}` brought in an asset a walk of the whole label had rejected, and it committed"
            );
        }
    }
}

/// Every LIMIT answers, or is refused, as the walk of every row is: one past
/// the rows, zero, one an expression gives, a null and a negative one; and
/// each leaves the same assets stamped.
#[test]
fn every_limit_answers_as_the_walk_of_every_row() {
    let outcome = |src: &str| {
        let g = estate();
        let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
        let r = run_query(&g, &q, BTreeMap::from([("n".to_string(), Value::Str("50".into()))]));
        let left = rows(&g, "MATCH (a:Foxglove) RETURN a.k, a.stamped ORDER BY a.k");
        (r.map(|r| r.rows).map_err(|e| e.to_string()), left)
    };
    for limit in ["5000", "0", "toInteger('50')", "toInteger($n)", "toInteger(null)", "toInteger('-1')", "SKIP"] {
        let src = match limit {
            "SKIP" => stamp_of("50").replace(" LIMIT 50", " SKIP 5 LIMIT 50"),
            _ => stamp_of(limit),
        };
        let src = format!("{src} RETURN count(a) AS n");
        let want = outcome(&src.replace(" WITH DISTINCT", " WITH * WITH DISTINCT"));
        assert_eq!(outcome(&src), want, "{src}");
        assert_eq!(want.0.is_err(), matches!(limit, "toInteger(null)" | "toInteger('-1')"), "{src}: {:?}", want.0);
    }
}
