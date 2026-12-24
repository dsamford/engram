// The bounded waits read the wall clock and a writer runs on a thread of its
// own; nothing here runs in the simulation.
#![allow(clippy::disallowed_methods)]
//! A seek's rows are read from its label's cached property columns, taken at
//! one vintage, where every column they read is current (ledger L-2502),
//! instead of a projected record read for each sought id.
//!
//! - Three seeks, an integer range, an equality on a key of 40 values and a
//!   string range whose ids spread over the label, each as a listing and as
//!   an aggregate, cold and warm, with the read on and off, answer the oracle
//!   computed here; warm and on, from the columns with no record read.
//! - Where the rows are read a record each, the reason is counted: a column
//!   not current, a LIMIT, two labels, a pattern read, an encrypted property.
//! - A node unlabelled, and one deleted, between the seek and the take are
//!   left out.
//! - A writer committing to the label while a read holds the columns it took
//!   is not held up by the read, and the cache letting go of every column
//!   then leaves the read's rows right.
//! - Readers racing a writer that raises a key into the range, and rewrites
//!   the version of every row in it, never read a row of two vintages, and
//!   never fewer rows than before, over 32 lanes.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use engram_crypto::column::Mode as ColumnMode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{
    ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph, ReclaimRung, SoughtColumnsAt, run_query, run_stmt,
    set_sought_columns_hook_for_test,
};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

const FROM_COLUMNS: &str = "interp.columnar sought rows read from the cached columns";
const NOT_CURRENT: &str = "interp.columnar sought rows read per id: a column not current";
const NOT_AT_ONE_VINTAGE: &str = "interp.columnar sought rows read per id: the columns not at one vintage";
const LIMIT: &str = "interp.columnar sought rows read per id: a limit";
const ENCRYPTED: &str = "interp.columnar sought rows read per id: an encrypted property";
const SHAPE: &str = "interp.columnar sought rows read per id: another shape";
const LEFT_OUT: &str = "interp.columnar sought id no longer a member was left out";
const GETS: &str = "store.projected gets";
const REASONS: [&str; 5] = [NOT_CURRENT, NOT_AT_ONE_VINTAGE, LIMIT, ENCRYPTED, SHAPE];

const N: i64 = 4_000;
const PAD: &str = "................................................";

type Params = BTreeMap<String, Value>;
type Counters = BTreeMap<String, u64>;

fn params(kv: &[(&str, Value)]) -> Params {
    kv.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()
}

fn s(v: &str) -> Value {
    Value::Str(v.to_string())
}

fn write(g: &Graph, src: &str, p: Params) {
    run_stmt(g, &parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}")), p)
        .unwrap_or_else(|e| panic!("run `{src}`: {e}"));
}

fn read(g: &Graph, src: &str, p: &Params) -> (Vec<Vec<Value>>, Counters) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let (rows, trace) = engram_observe::with_trace(|| {
        run_query(g, &q, p.clone()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
    });
    (rows, trace.counters().clone())
}

fn count_of(c: &Counters, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// The rows as text, in order: a statement without an ORDER BY is compared
/// as a set.
fn sorted(rows: &[Vec<Value>]) -> Vec<String> {
    let mut out: Vec<String> = rows.iter().map(|r| format!("{r:?}")).collect();
    out.sort();
    out
}

/// A `Tally` member as the corpus writes it: `code` runs over the label in
/// another order than the ids, so a range of codes is ids spread over the
/// label; `flag` is held by two members in three.
struct Member {
    n: i64,
    grp: String,
    code: String,
    big: String,
    flag: bool,
}

fn member(i: i64) -> Member {
    Member {
        n: i,
        grp: format!("g{}", i % 40),
        code: format!("c-{}", 10_000 + (i * 7_919) % N),
        big: format!("{i}:{PAD}"),
        flag: i % 3 != 0,
    }
}

fn tally_on(store: Store) -> Graph {
    let g = Graph::new(store, Realm(7), Namespace(1));
    g.set_prop_column_restamp(true);
    g.set_prop_column_fold(true);
    g
}

/// The `Tally` label, its three keys declared, members `0..N`, the even
/// ones `Even` too.
fn tally() -> Graph {
    let g = tally_on(Store::new());
    for key in ["n", "grp", "code"] {
        write(&g, &format!("CREATE INDEX tally_{key} FOR (t:Tally) ON (t.{key})"), Params::new());
    }
    write(
        &g,
        "UNWIND range(0, $last) AS i CREATE (:Tally {n: i, grp: 'g' + toString(i % 40), \
         code: 'c-' + toString(10000 + (i * 7919) % $n), big: toString(i) + ':' + $pad})",
        params(&[("last", Value::Int(N - 1)), ("n", Value::Int(N)), ("pad", s(PAD))]),
    );
    write(&g, "MATCH (t:Tally) WHERE t.n % 3 <> 0 SET t.flag = true", Params::new());
    write(&g, "MATCH (t:Tally) WHERE t.n % 2 = 0 SET t:Even", Params::new());
    write(&g, "MATCH (a:Tally {n: 50}), (b:Tally {n: 51}) CREATE (a)-[:NEXT]->(b)", Params::new());
    g
}

/// Every column the statements here read, kept by a walk of the label.
fn warm(g: &Graph) {
    let src = "MATCH (t:Tally) RETURN t.n AS n, t.big AS big, t.code AS code, t.grp AS grp, t.flag IS NULL AS f";
    for _ in 0..2 {
        assert!(read(g, src, &Params::new()).0.len() >= N as usize - 4);
        // The presence column, as a count's walk keeps it.
        read(g, "MATCH (t:Tally) WHERE t.flag IS NULL RETURN count(t) AS c", &Params::new());
    }
}

/// No column held.
fn cold(g: &Graph) {
    let budget = g.prop_column_budget();
    g.set_prop_column_budget(0);
    g.set_prop_column_budget(budget);
}

/// A seek, as a listing and as an aggregate, and the members it keeps.
struct Seek {
    name: &'static str,
    listing: &'static str,
    aggregate: &'static str,
    params: Params,
    keeps: fn(&Member) -> bool,
}

fn seeks() -> Vec<Seek> {
    vec![
        Seek {
            name: "an integer range",
            listing: "MATCH (t:Tally) WHERE t.n >= $lo AND t.n < $hi AND t.flag IS NOT NULL \
                      RETURN t.n AS n, t.big AS big, t.code AS code",
            aggregate: "MATCH (t:Tally) WHERE t.n >= $lo AND t.n < $hi AND t.flag IS NOT NULL \
                        RETURN count(t) AS c, sum(size(t.big)) AS s",
            params: params(&[("lo", Value::Int(0)), ("hi", Value::Int(200))]),
            keeps: |m| (0..200).contains(&m.n) && m.flag,
        },
        Seek {
            name: "an equality",
            listing: "MATCH (t:Tally) WHERE t.grp = $v RETURN t.n AS n, t.big AS big, t.code AS code",
            aggregate: "MATCH (t:Tally) WHERE t.grp = $v RETURN count(t) AS c, sum(size(t.big)) AS s",
            params: params(&[("v", s("g7"))]),
            keeps: |m| m.grp == "g7",
        },
        Seek {
            name: "a string range",
            listing: "MATCH (t:Tally) WHERE t.code >= $lo AND t.code < $hi AND t.flag IS NULL \
                      RETURN t.n AS n, t.big AS big, t.code AS code",
            aggregate: "MATCH (t:Tally) WHERE t.code >= $lo AND t.code < $hi AND t.flag IS NULL \
                        RETURN count(t) AS c, sum(size(t.big)) AS s",
            params: params(&[("lo", s("c-10000")), ("hi", s("c-10200"))]),
            keeps: |m| m.code.as_str() >= "c-10000" && m.code.as_str() < "c-10200" && !m.flag,
        },
    ]
}

/// A statement the seek declines to read from the columns, and the sought
/// members it keeps.
type ShapeCase = (&'static str, fn(i64) -> bool);

fn listing_of(kept: &[Member]) -> Vec<String> {
    sorted(&kept.iter().map(|m| vec![Value::Int(m.n), s(&m.big), s(&m.code)]).collect::<Vec<_>>())
}

fn aggregate_of(kept: &[Member]) -> Vec<String> {
    let sum: i64 = kept.iter().map(|m| m.big.chars().count() as i64).sum();
    sorted(&[vec![Value::Int(kept.len() as i64), Value::Int(sum)]])
}

#[test]
fn three_seeks_answer_alike_from_the_columns_and_a_record_each() {
    let g = tally();
    for seek in seeks() {
        let kept: Vec<Member> = (0..N).map(member).filter(|m| (seek.keeps)(m)).collect();
        assert!(kept.len() >= 50, "{}: the case keeps {} members", seek.name, kept.len());
        for (kind, src, want) in [
            ("listing", seek.listing, listing_of(&kept)),
            ("aggregate", seek.aggregate, aggregate_of(&kept)),
        ] {
            let case = format!("{} as a {kind}", seek.name);
            cold(&g);
            g.set_sought_rows_from_columns(true);
            let (rows, c) = read(&g, src, &seek.params);
            assert_eq!(sorted(&rows), want, "{case}, cold");
            assert_eq!(count_of(&c, NOT_CURRENT), 1, "{case}, cold: {c:#?}");
            assert_eq!(count_of(&c, FROM_COLUMNS), 0, "{case}, cold");
            assert!(count_of(&c, GETS) > 0, "{case}, cold: no record read: {c:#?}");

            warm(&g);
            let (rows, c) = read(&g, src, &seek.params);
            assert_eq!(sorted(&rows), want, "{case}, warm");
            assert_eq!(count_of(&c, FROM_COLUMNS), 1, "{case}, warm: not from the columns: {c:#?}");
            assert_eq!(count_of(&c, GETS), 0, "{case}, warm: a record read: {c:#?}");
            for reason in REASONS {
                assert_eq!(count_of(&c, reason), 0, "{case}, warm: {reason}");
            }

            g.set_sought_rows_from_columns(false);
            let (rows, c) = read(&g, src, &seek.params);
            g.set_sought_rows_from_columns(true);
            assert_eq!(sorted(&rows), want, "{case}, off");
            assert_eq!(count_of(&c, FROM_COLUMNS), 0, "{case}, off");
            assert!(count_of(&c, GETS) >= kept.len() as u64, "{case}, off: {c:#?}");
            for reason in REASONS {
                assert_eq!(count_of(&c, reason), 0, "{case}, off: {reason}");
            }
        }
    }
}

fn encrypted_store() -> Store {
    let rng = Arc::new(SystemKeyRng::new());
    Store::with_at_rest(AtRest::new(
        Arc::new(KeyRing::new(
            Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
            Arc::new(MemoryKeyTable::new()),
            rng,
            KeyRingConfig::default(),
        )),
        Arc::new(|| 1),
    ))
}

#[test]
fn where_the_rows_are_read_a_record_each_the_reason_is_counted() {
    let g = tally();
    warm(&g);
    let range = params(&[("lo", Value::Int(0)), ("hi", Value::Int(200))]);
    let in_range = |n: i64| (0..200).contains(&n);

    // A LIMIT reads only the records it needs, newest first (fix 114).
    let src = "MATCH (t:Tally) WHERE t.n >= $lo AND t.n < $hi RETURN t.n AS n, t.big AS big LIMIT 5";
    let (rows, c) = read(&g, src, &range);
    assert_eq!(count_of(&c, LIMIT), 1, "{c:#?}");
    assert_eq!(count_of(&c, FROM_COLUMNS), 0);
    assert_eq!(rows.len(), 5);
    for r in &rows {
        let Value::Int(n) = r[0] else { panic!("{r:?}") };
        assert!(in_range(n) && r[1] == s(&member(n).big), "{r:?}");
    }

    // Two labels, and a pattern read.
    let cases: [ShapeCase; 2] = [
        (
            "MATCH (t:Tally:Even) WHERE t.n >= $lo AND t.n < $hi RETURN t.n AS n",
            |n| n % 2 == 0,
        ),
        (
            "MATCH (t:Tally) WHERE t.n >= $lo AND t.n < $hi AND NOT EXISTS { MATCH (t)-[:NEXT]->() } RETURN t.n AS n",
            |n| n != 50,
        ),
    ];
    for (src, keeps) in cases {
        let want = sorted(&(0..200).filter(|n| keeps(*n)).map(|n| vec![Value::Int(n)]).collect::<Vec<_>>());
        let (rows, c) = read(&g, src, &range);
        assert_eq!(sorted(&rows), want, "{src}");
        assert_eq!(count_of(&c, SHAPE), 1, "{src}: {c:#?}");
        assert_eq!(count_of(&c, FROM_COLUMNS), 0, "{src}");
    }

    // A column not current.
    cold(&g);
    let src = "MATCH (t:Tally) WHERE t.n >= $lo AND t.n < $hi RETURN t.n AS n, t.big AS big";
    let (_, c) = read(&g, src, &range);
    assert_eq!(count_of(&c, NOT_CURRENT), 1, "{c:#?}");

    // An encrypted property: a graph of its own, `secret` encrypted.
    let store = encrypted_store();
    let e = tally_on(store.clone());
    let ring = Arc::clone(store.at_rest().expect("at rest").ring());
    ring.provision(Realm(7), 1).expect("tenant key");
    let key = ring.create_column_key(Realm(7), 1).expect("column key");
    let mut catalog = ColumnCatalog::default();
    catalog.columns.insert(
        "secret".to_string(),
        ColumnDef {
            mode: ColumnMode::Randomized,
            keys: vec![key],
            audit_reads: false,
            state: ColumnPhase::Active,
        },
    );
    e.set_columns(catalog).expect("columns");
    let grants = ColumnGrants {
        decrypt: vec!["secret".to_string()].into_iter().collect(),
        search: vec!["secret".to_string()].into_iter().collect(),
    };
    write(&e, "CREATE INDEX tally_n FOR (t:Tally) ON (t.n)", Params::new());
    e.with_columns(&grants, || {
        write(
            &e,
            "UNWIND range(0, 999) AS i CREATE (:Tally {n: i, secret: 's-' + toString(i)})",
            Params::new(),
        )
    })
    .expect("keys");
    let src = "MATCH (t:Tally) WHERE t.n >= $lo AND t.n < $hi RETURN t.n AS n, t.secret AS secret";
    let few = params(&[("lo", Value::Int(0)), ("hi", Value::Int(10))]);
    let warm_src = "MATCH (t:Tally) RETURN t.n AS n, t.secret AS secret";
    let ((rows, c), _) = e
        .with_columns(&grants, || {
            for _ in 0..2 {
                read(&e, warm_src, &Params::new());
            }
            read(&e, src, &few)
        })
        .expect("keys");
    let want = sorted(&(0..10).map(|n| vec![Value::Int(n), s(&format!("s-{n}"))]).collect::<Vec<_>>());
    assert_eq!(sorted(&rows), want);
    assert_eq!(count_of(&c, ENCRYPTED), 1, "{c:#?}");
    assert_eq!(count_of(&c, FROM_COLUMNS), 0);
}

/// Run `src` with `hook` armed at `at`, and see that the hook ran.
fn read_with_hook(
    g: &Graph,
    src: &str,
    p: &Params,
    at: SoughtColumnsAt,
    hook: impl FnOnce(&Graph) + 'static,
) -> (Vec<Vec<Value>>, Counters) {
    let ran = Arc::new(AtomicBool::new(false));
    let mark = Arc::clone(&ran);
    set_sought_columns_hook_for_test(Some((
        at,
        Box::new(move |g: &Graph| {
            mark.store(true, Ordering::SeqCst);
            hook(g);
        }),
    )));
    let out = read(g, src, p);
    set_sought_columns_hook_for_test(None);
    assert!(ran.load(Ordering::SeqCst), "the hook at {at:?} did not run for `{src}`");
    out
}

/// Run each write on a thread of its own, one after another: a commit of
/// another session's, landing while the read stands where it ran.
fn commit_meanwhile(g: &Graph, writes: &[&str]) {
    std::thread::scope(|sc| {
        sc.spawn(|| {
            for w in writes {
                write(g, w, Params::new());
            }
        });
    });
}

#[test]
fn a_node_unlabelled_or_deleted_between_the_seek_and_the_take_is_left_out() {
    let g = tally();
    let range = params(&[("lo", Value::Int(0)), ("hi", Value::Int(200))]);
    let all = seeks();
    let seek = &all[0];
    let mut gone_so_far: Vec<i64> = Vec::new();
    for (kind, src, gone) in [("listing", seek.listing, [1, 4]), ("aggregate", seek.aggregate, [10, 13])] {
        warm(&g);
        let writes = [
            format!("MATCH (t:Tally {{n: {}}}) REMOVE t:Tally", gone[0]),
            format!("MATCH (t:Tally {{n: {}}}) DETACH DELETE t", gone[1]),
        ];
        let (rows, c) = read_with_hook(&g, src, &range, SoughtColumnsAt::Sought, move |g| {
            commit_meanwhile(g, &[writes[0].as_str(), writes[1].as_str()]);
            // A scan of the label folds the writes, as the label's scans do: a
            // seek copies no column, and a deleted member's value is taken out
            // of a column only by a copy, which a seek declines and reads by id
            // (ledger L-2626). The take then finds the columns current.
            std::thread::scope(|sc| {
                sc.spawn(|| warm(g));
            });
        });
        gone_so_far.extend(gone);
        let kept: Vec<Member> = (0..N).map(member).filter(|m| (seek.keeps)(m) && !gone_so_far.contains(&m.n)).collect();
        let want = if kind == "listing" { listing_of(&kept) } else { aggregate_of(&kept) };
        assert_eq!(sorted(&rows), want, "{kind}: a member gone since the seek was read");
        assert_eq!(count_of(&c, FROM_COLUMNS), 1, "{kind}: not from the columns: {c:#?}");
        assert!(count_of(&c, LEFT_OUT) >= 1, "{kind}: no sought id left out: {c:#?}");
    }
}

/// The folds a seek declined for a removal, as the server counts them
/// (`engram_property_column_folds_declined_total{reader="seek",why="removed"}`).
fn seeks_declined_for_a_removal() -> u64 {
    let c = &engram_graph::counters::PROP_COLUMN_FOLDS_DECLINED;
    let reader = engram_graph::counters::PROP_COLUMN_FOLD_READERS.iter().position(|r| *r == "seek").expect("seek");
    let why = engram_graph::counters::PROP_COLUMN_FOLD_COPY_WHYS.iter().position(|w| *w == "removed").expect("removed");
    c[reader][why].load(Ordering::Relaxed)
}

/// A MEMBER DELETED BETWEEN THE SEEK AND ITS TAKE, WITH NO SCAN BETWEEN,
/// SENDS THE SEEK TO READ BY ID (ledger L-2626). The deletion leaves the
/// member's values to be taken out of every column the seek reads, which only
/// a copy does, and a seek copies no column: it declines the fold, counted as
/// a seek's for a removal, and reads its rows a record each, the deleted
/// member among none of them.
#[test]
fn a_member_deleted_between_the_seek_and_its_take_sends_the_seek_to_read_by_id() {
    let g = tally();
    let all = seeks();
    let seek = &all[0];
    let range = params(&[("lo", Value::Int(0)), ("hi", Value::Int(200))]);
    warm(&g);
    let before = seeks_declined_for_a_removal();
    let (rows, c) = read_with_hook(&g, seek.listing, &range, SoughtColumnsAt::Sought, |g| {
        commit_meanwhile(g, &["MATCH (t:Tally {n: 5}) DETACH DELETE t"]);
    });
    let kept: Vec<Member> = (0..N).map(member).filter(|m| (seek.keeps)(m) && m.n != 5).collect();
    assert_eq!(sorted(&rows), listing_of(&kept), "the seek's rows, the deleted member among none of them");
    assert_eq!(count_of(&c, FROM_COLUMNS), 0, "the seek took its rows from the columns: {c:#?}");
    assert_eq!(
        seeks_declined_for_a_removal() - before,
        1,
        "the seek's fold was not declined, once, for a removal: {c:#?}"
    );
}

#[test]
fn a_writer_is_not_held_up_by_a_read_holding_its_columns_and_a_let_go_leaves_its_rows_right() {
    let g = Arc::new(tally());
    warm(&g);
    let all = seeks();
    let seek = &all[0];
    let kept: Vec<Member> = (0..N).map(member).filter(|m| (seek.keeps)(m)).collect();
    let budget = g.prop_column_budget();
    let landed = Arc::new(AtomicBool::new(false));
    let (writer, flag) = (Arc::clone(&g), Arc::clone(&landed));
    let (rows, c) = read_with_hook(&g, seek.listing, &seek.params, SoughtColumnsAt::Taken, move |g| {
        // The read holds its columns. A writer to the label commits: were the
        // cache's lock still held, its step would wait on this thread.
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            write(&writer, "MATCH (t:Tally {n: 7}) SET t.big = 'rewritten'", Params::new());
            let _ = tx.send(());
        });
        let came = rx.recv_timeout(Duration::from_secs(60)).is_ok();
        flag.store(came, Ordering::SeqCst);
        if !came {
            // The lock is held on this thread: a let-go here would wait on it.
            return;
        }
        // Every column let go of, the read's among them, before it restricts
        // what it took.
        let _ = g.reclaim(ReclaimRung::Columns, u64::MAX);
        let _ = g.reclaim_warm(ReclaimRung::Columns, u64::MAX);
        let _ = g.reclaim_hot(ReclaimRung::Columns, u64::MAX);
        g.set_prop_column_budget(0);
    });
    g.set_prop_column_budget(budget);
    assert!(landed.load(Ordering::SeqCst), "the writer's commit waited on the read holding its columns");
    assert_eq!(sorted(&rows), listing_of(&kept), "the rows of the columns let go of");
    assert_eq!(count_of(&c, FROM_COLUMNS), 1, "not from the columns: {c:#?}");
}

const LANES: u64 = 32;
const CUT: i64 = 3_900;

/// The `Gauge` label: `i` and `g` declared, `g = i`, `ver` 0, and `big`
/// what `g` and `ver` make.
fn gauge() -> Graph {
    let g = tally_on(Store::new());
    for key in ["i", "g"] {
        write(&g, &format!("CREATE INDEX gauge_{key} FOR (t:Gauge) ON (t.{key})"), Params::new());
    }
    write(
        &g,
        "UNWIND range(0, $last) AS i CREATE (:Gauge {i: i, g: i, ver: 0, big: toString(i) + ':0:' + $pad})",
        params(&[("last", Value::Int(N - 1)), ("pad", s(PAD))]),
    );
    g
}

fn big_of(g: i64, ver: i64) -> String {
    format!("{g}:{ver}:{PAD}")
}

const GAUGE_ROWS: &str = "MATCH (t:Gauge) WHERE t.g >= $cut RETURN t.g AS g, t.ver AS ver, t.big AS big";
const GAUGE_COUNT: &str = "MATCH (t:Gauge) WHERE t.g >= $cut RETURN count(t) AS c, sum(size(t.big)) AS s";

/// The rows of one read, each of one vintage: `big` is what its `g` and its
/// `ver` make, and `g` is in the range. Their number.
fn judged(rows: &[Vec<Value>]) -> u64 {
    for r in rows {
        let (Value::Int(g), Value::Int(ver), Value::Str(big)) = (&r[0], &r[1], &r[2]) else {
            panic!("a row of another shape: {r:?}");
        };
        assert!(*g >= CUT, "a row out of the range: {r:?}");
        assert_eq!(*big, big_of(*g, *ver), "a row of two vintages: g {g}, ver {ver}");
    }
    rows.len() as u64
}

#[test]
fn readers_racing_writers_never_read_a_row_of_two_vintages() {
    let g = gauge();
    let cut = params(&[("cut", Value::Int(CUT))]);
    let from_columns = AtomicU64::new(0);
    let mut last_quiet = 0u64;
    for lane in 0..LANES {
        // Each lane starts with the columns current.
        assert_eq!(read(&g, "MATCH (t:Gauge) RETURN t.g AS g, t.ver AS ver, t.big AS big", &Params::new()).0.len(), N as usize);
        let done = AtomicBool::new(false);
        std::thread::scope(|sc| {
            sc.spawn(|| {
                // A member raised into the range, then the version of every row
                // in it rewritten, twice, without moving `g`.
                let v = (lane as i64) * 10 + 1;
                let raised = lane as i64;
                write(
                    &g,
                    "MATCH (t:Gauge {i: $i}) SET t.g = $g, t.ver = $v, t.big = toString($g) + ':' + toString($v) + ':' + $pad",
                    params(&[("i", Value::Int(raised)), ("g", Value::Int(N + raised)), ("v", Value::Int(v)), ("pad", s(PAD))]),
                );
                for k in 1..=2 {
                    write(
                        &g,
                        "MATCH (t:Gauge) WHERE t.g >= $cut SET t.ver = $v, t.big = toString(t.g) + ':' + toString($v) + ':' + $pad",
                        params(&[("cut", Value::Int(CUT)), ("v", Value::Int(v + k)), ("pad", s(PAD))]),
                    );
                }
                done.store(true, Ordering::SeqCst);
            });
            for _ in 0..2 {
                sc.spawn(|| {
                    let mut seen = 0u64;
                    loop {
                        let finished = done.load(Ordering::SeqCst);
                        let (rows, c) = read(&g, GAUGE_ROWS, &cut);
                        let n = judged(&rows);
                        assert!(n >= seen, "a reader read {n} rows after {seen}");
                        seen = n;
                        from_columns.fetch_add(count_of(&c, FROM_COLUMNS), Ordering::Relaxed);
                        if finished {
                            break;
                        }
                    }
                });
            }
            sc.spawn(|| {
                let mut seen = 0i64;
                loop {
                    let finished = done.load(Ordering::SeqCst);
                    let (rows, c) = read(&g, GAUGE_COUNT, &cut);
                    let Value::Int(n) = rows[0][0] else { panic!("{rows:?}") };
                    assert!(n >= seen, "a count of {n} after {seen}");
                    seen = n;
                    from_columns.fetch_add(count_of(&c, FROM_COLUMNS), Ordering::Relaxed);
                    if finished {
                        break;
                    }
                }
            });
        });
        // Quiet: every member raised so far is read, each row at its newest.
        let (rows, c) = read(&g, GAUGE_ROWS, &cut);
        let n = judged(&rows);
        assert_eq!(n, (N - CUT) as u64 + lane + 1, "lane {lane}");
        assert!(n > last_quiet);
        last_quiet = n;
        let newest = (lane as i64) * 10 + 3;
        assert!(rows.iter().all(|r| r[1] == Value::Int(newest)), "lane {lane}: a row behind the last rewrite");
        from_columns.fetch_add(count_of(&c, FROM_COLUMNS), Ordering::Relaxed);
    }
    assert!(from_columns.load(Ordering::Relaxed) > 0, "no read in any lane was from the columns");
}
