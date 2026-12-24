//! A correlated `EXISTS` on the AND spine of a clause's WHERE, its body's
//! start sought by one key equal to an expression of the outer row, is
//! answered by a semi-seek planned once for the clause (ledger L-2481).
//!
//! Every test runs a statement with the semi-seek on and with it off
//! (`Graph::set_exists_semi_seek`) and holds the two to the same rows, in
//! the same order, or the same error:
//! - the rows, for `EXISTS` and `NOT EXISTS`, sought by the start's map and
//!   by an equality of the body's WHERE, for keys present and absent, null,
//!   a list, `1` against a key `1.0`, 2^53 + 1 against a float key 2^53,
//!   `'7'` against `7`, NaN, duplicates and a hub key held by 2,000 starts;
//!   with a hop to an end of its own or one the row binds; under ORDER BY,
//!   LIMIT and a SET; autocommit, in a writing transaction with precision
//!   locking on and off, and in a read-only one; a conjunct that raises
//!   beside the EXISTS, and a key that raises;
//! - two bodies on one chain, alike in their starts or the same body twice,
//!   each answered by the plan made for its place on the chain, however the
//!   chain is grouped, and a body under an OR beside one on the chain;
//! - a body under OR, NOT of a conjunction, CASE or a projection is left to
//!   the general matcher, and counted as one the semi-seek would serve;
//! - what a writing transaction records: a commit made between its read and
//!   its own refuses it, or not, alike on and off, and its read set and the
//!   predicates it registers are the same;
//! - what the reader may see: a start in another realm, a deleted one, one
//!   under a hidden label, a key the scope denies or that is encrypted;
//! - what a row reads, pinned: under a uniqueness constraint the marker and
//!   one record, under an index alone one record, a null nothing.
//!
//! Synthetic estate: Planks (`k`, `ref`, `f`) and Quills (`key`, `status`,
//! `k`), Quills chained by `NEXT`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use engram_crypto::column::Mode as ColumnMode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_any};
use engram_graph::explain::{PlanOperator, describe};
use engram_graph::{
    AccessScope, ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph, GraphError, GraphTxn, Visibility, run_stmt,
    with_access,
};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

const SEMI: &str = "interp.exists answered by a planned semi-seek";
const ANTI: &str = "interp.exists answered by a planned anti-semi-seek";
const OFF_SPINE: &str = "interp.exists semi-seek would serve a body off the AND spine";
const OWNER_ONCE: &str = "interp.exists semi-seek read the marker's owner once";
const UNSERVED: &str = "interp.exists semi-seek handed a row to the hook: a key no seek serves";
const RAISED: &str = "interp.exists semi-seek handed a row to the hook: a key that raised";
const LEVER_OFF: &str = "interp.exists semi-seek declined at plan: the lever is off";
const PREFERRED: &str = "interp.exists semi-seek declined at plan: another key a seek would prefer";
const NO_KEY: &str = "interp.exists semi-seek declined at plan: no seek serves its key";
const NOT_SOUGHT: &str = "interp.exists semi-seek handed a row to the hook: the seek did not answer";
const OWN: &str = "interp.exists semi-seek declined at plan: its own conjuncts are found once for the statement";
const LEAN: &str = "interp.subquery seeded with a lean row";
const STOOD_ASIDE: &str = "interp.a lane that skips a node's expansion stood aside for a transaction recording its hops";
const RECORDED: &str = "graph.predicate restrictions recorded";
const RECORDED_PER_ROW: &str = "graph.predicate restrictions recorded per row";

type Rows = Vec<Vec<Value>>;
type Counts = BTreeMap<String, u64>;
type Params = BTreeMap<String, Value>;

/// How the Quills' `key` is served.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Catalogue {
    /// A declared index: duplicate keys and a hub key are allowed.
    Index,
    /// A uniqueness constraint, which a declared index on the same key may
    /// not stand beside.
    Constraint,
}

const CATALOGUES: [Catalogue; 2] = [Catalogue::Index, Catalogue::Constraint];

fn count(c: &Counts, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

fn exec(g: &Graph, src: &str, params: &Params) -> (Result<Rows, String>, Counts) {
    let q = parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_stmt(g, &q, params.clone()));
    (r.map(|r| r.rows).map_err(|e| e.to_string()), c.into_iter().collect())
}

fn ok(g: &Graph, src: &str) -> Rows {
    exec(g, src, &Params::new()).0.unwrap_or_else(|e| panic!("{src}: {e}"))
}

/// The DDL and the Quills: 600 keyed `q-<i>`, live unless `i` is a multiple
/// of three, chained `q-<i>` to `q-<i+1>` where `i` is a multiple of five;
/// a float key `1.0`, a float key 2^53 and an integer key `7`, all live;
/// and, where no constraint forbids them, two Quills keyed `dup`, the first
/// live, and 2,000 keyed `hub`, only the last live.
fn quills(g: &Graph, cat: Catalogue) {
    quill_keys(g, cat);
    quill_rows(g, cat);
}

/// The catalogue's declaration on the Quills' `key`.
fn quill_keys(g: &Graph, cat: Catalogue) {
    match cat {
        Catalogue::Index => ok(g, "CREATE INDEX quill_key FOR (q:Quill) ON (q.key)"),
        Catalogue::Constraint => ok(g, "CREATE CONSTRAINT quill_key_unique FOR (q:Quill) REQUIRE q.key IS UNIQUE"),
    };
}

fn quill_rows(g: &Graph, cat: Catalogue) {
    ok(
        g,
        "UNWIND range(0, 599) AS i CREATE (:Quill {key: 'q-' + toString(i), status: CASE WHEN i % 3 = 0 THEN 'gone' ELSE 'live' END, k: i % 40})",
    );
    ok(
        g,
        "UNWIND range(0, 595, 5) AS i MATCH (a:Quill {key: 'q-' + toString(i)}), (b:Quill {key: 'q-' + toString(i + 1)}) CREATE (a)-[:NEXT]->(b)",
    );
    ok(g, "CREATE (:Quill {key: 1.0, status: 'live', k: 1})");
    ok(g, "CREATE (:Quill {key: toFloat(9007199254740992), status: 'live', k: 2})");
    ok(g, "CREATE (:Quill {key: 7, status: 'live', k: 3})");
    if cat == Catalogue::Index {
        ok(g, "CREATE (:Quill {key: 'dup', status: 'live', k: 5})");
        ok(g, "CREATE (:Quill {key: 'dup', status: 'gone', k: 6})");
        ok(
            g,
            "UNWIND range(1, 2000) AS i CREATE (:Quill {key: 'hub', status: CASE WHEN i = 2000 THEN 'live' ELSE 'gone' END, k: i % 40})",
        );
    }
}

/// The Planks, `k` 0 to 39, each naming a Quill by `ref` (see `live_refs`),
/// with `f` 0.0 for `k` 10 and 1.0 for the rest.
fn planks(g: &Graph) {
    ok(g, "CREATE INDEX plank_k FOR (p:Plank) ON (p.k)");
    for (k, r) in [
        (0, "'q-1'"),
        (1, "'q-1'"),
        (2, "'q-2'"),
        (3, "'q-3'"),
        (4, "'absent-4'"),
        (6, "['q-1']"),
        (7, "1"),
        (8, "9007199254740993"),
        (9, "'7'"),
        (10, "'q-605'"),
        (11, "'dup'"),
        (12, "'hub'"),
    ] {
        let f = if k == 10 { "0.0" } else { "1.0" };
        ok(g, &format!("CREATE (:Plank {{k: {k}, ref: {r}, f: {f}}})"));
    }
    // A Plank with no `ref`: its key is null.
    ok(g, "CREATE (:Plank {k: 5, f: 1.0})");
    ok(g, "UNWIND range(13, 39) AS k CREATE (:Plank {k: k, ref: 'q-' + toString(k * 7), f: 1.0})");
}

fn estate(cat: Catalogue) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    quills(&g, cat);
    planks(&g);
    g
}

/// The Planks a live Quill holds the `ref` of, worked out here from the
/// estate's definition rather than by the engine.
fn live_refs(cat: Catalogue) -> Vec<i64> {
    let mut out = Vec::new();
    for k in 0..40i64 {
        let hit = match k {
            // q-1, q-1, q-2: live.
            0..=2 => true,
            // q-3 gone, a key no Quill holds, no ref, a list.
            3..=6 => false,
            // 1 against the key 1.0.
            7 => true,
            // 2^53 + 1 against 2^53, '7' against 7, a key no Quill holds.
            8..=10 => false,
            // dup's first and hub's last are live, where a Quill holds them.
            11 | 12 => cat == Catalogue::Index,
            _ => (k * 7) % 3 != 0,
        };
        if hit {
            out.push(k);
        }
    }
    out
}

fn ks(rows: &Rows) -> Vec<i64> {
    rows.iter()
        .map(|r| match &r[0] {
            Value::Int(k) => *k,
            other => panic!("not a k: {other:?}"),
        })
        .collect()
}

/// How a statement is run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Autocommit,
    /// In a transaction that may write, rolled back after; precision locking
    /// on or off.
    Writing { precision: bool },
    /// In a transaction opened in read access mode.
    ReadOnly,
}

const MODES: [Mode; 4] = [
    Mode::Autocommit,
    Mode::Writing { precision: true },
    Mode::Writing { precision: false },
    Mode::ReadOnly,
];

fn run_in(g: &Graph, mode: Mode, src: &str, params: &Params) -> (Result<Rows, String>, Counts) {
    match mode {
        Mode::Autocommit => exec(g, src, params),
        Mode::Writing { precision } => {
            g.set_precision_locking(precision);
            let (txn, got) = g.with_txn(g.open_txn(), || exec(g, src, params));
            g.rollback_owned(txn);
            g.set_precision_locking(false);
            got
        }
        Mode::ReadOnly => {
            let (txn, got) = g.with_txn(g.open_txn().reading_only(), || exec(g, src, params));
            g.rollback_owned(txn);
            got
        }
    }
}

/// The statement with the semi-seek on and with it off: (on, off).
#[allow(clippy::type_complexity)]
fn both(
    g: &Graph,
    mode: Mode,
    src: &str,
    params: &Params,
) -> ((Result<Rows, String>, Counts), (Result<Rows, String>, Counts)) {
    g.set_exists_semi_seek(true);
    let on = run_in(g, mode, src, params);
    g.set_exists_semi_seek(false);
    let off = run_in(g, mode, src, params);
    g.set_exists_semi_seek(true);
    (on, off)
}

const S_MAP: &str = "MATCH (p:Plank) WHERE p.k >= 0 AND EXISTS { MATCH (q:Quill {key: p.ref}) WHERE q.status = 'live' } RETURN p.k AS k ORDER BY k";

/// The shapes the semi-seek serves, each with the counter its served rows
/// step.
const SERVED: &[(&str, &str)] = &[
    (S_MAP, SEMI),
    (
        "MATCH (p:Plank) WHERE p.k >= 0 AND NOT EXISTS { MATCH (q:Quill {key: p.ref}) WHERE q.status = 'live' } RETURN p.k AS k ORDER BY k",
        ANTI,
    ),
    ("MATCH (p:Plank) WHERE p.k >= 0 AND EXISTS { (q:Quill {key: p.ref}) } RETURN p.k AS k ORDER BY k", SEMI),
    (
        "MATCH (p:Plank) WHERE p.k >= 0 AND EXISTS { MATCH (q:Quill) WHERE q.key = p.ref AND q.k <> p.k } RETURN p.k AS k ORDER BY k",
        SEMI,
    ),
    // A conjunct of the start's own: left to the statement's prefilter.
    (
        "MATCH (p:Plank) WHERE p.k >= 0 AND EXISTS { MATCH (q:Quill) WHERE q.key = p.ref AND q.status = 'live' } RETURN p.k AS k ORDER BY k",
        "",
    ),
    (
        "MATCH (p:Plank) WHERE p.k >= 0 AND NOT EXISTS { MATCH (q:Quill) WHERE p.ref = q.key } RETURN p.k AS k ORDER BY k",
        ANTI,
    ),
    (
        "MATCH (p:Plank) WHERE p.k >= 0 AND EXISTS { MATCH (q:Quill) WHERE q.key = p.ref AND q.status IN ['live'] } RETURN p.k AS k ORDER BY k",
        "",
    ),
    (
        "MATCH (p:Plank) WHERE p.k >= 0 AND EXISTS { MATCH (q:Quill {key: p.ref}) WHERE q.k = p.k } RETURN p.k AS k ORDER BY k",
        SEMI,
    ),
    (
        "MATCH (p:Plank) WHERE p.k >= 0 AND EXISTS { MATCH (q:Quill {key: p.ref})-[:NEXT]->(n:Quill) WHERE n.status = 'live' } RETURN p.k AS k ORDER BY k",
        SEMI,
    ),
    (
        "MATCH (p:Plank) MATCH (h:Quill) WHERE h.key = 'q-' + toString(p.k * 7 + 1) AND EXISTS { MATCH (q:Quill {key: p.ref})-[:NEXT]->(h) } RETURN p.k AS k, h.key AS h ORDER BY k",
        SEMI,
    ),
    ("MATCH (p:Plank) WHERE p.k >= 0 AND EXISTS { MATCH (q:Quill {key: p.ref}) WHERE q.status = 'live' } RETURN p.k AS k", SEMI),
    (
        "MATCH (p:Plank) WHERE p.k >= 0 AND EXISTS { MATCH (q:Quill {key: p.ref}) WHERE q.status = 'live' } RETURN p.k AS k ORDER BY k LIMIT 10",
        SEMI,
    ),
    (
        "MATCH (p:Plank) WHERE p.k >= 0 AND EXISTS { MATCH (q:Quill {key: p.ref}) WHERE q.status = 'live' } RETURN p.k AS k LIMIT 10",
        SEMI,
    ),
    ("MATCH (p:Plank) WHERE p.k >= 0 AND EXISTS { MATCH (q:Quill {key: p.ref}) } RETURN count(*) AS n", SEMI),
    // NaN for one row and an infinity for the rest: a value the markers may
    // not encode is handed back where no index serves it.
    ("MATCH (p:Plank) WHERE p.k >= 0 AND EXISTS { MATCH (q:Quill {key: p.f / 0.0}) } RETURN p.k AS k ORDER BY k", ""),
    (
        "MATCH (p:Plank) WHERE p.k >= 0 AND EXISTS { MATCH (q:Quill {key: p.ref}) WHERE q.status = 'live' } SET p.hit = true RETURN p.k AS k ORDER BY k",
        SEMI,
    ),
];

/// THE ORACLE: every served shape answers the same rows, in the same order,
/// with the semi-seek on as off, in every catalogue and every mode, and the
/// semi-seek answered it; the map's EXISTS answers the Planks worked out
/// from the estate.
#[test]
fn a_semi_seek_answers_every_row_as_the_general_matcher_does() {
    for cat in CATALOGUES {
        let g = estate(cat);
        for mode in MODES {
            for &(src, served_by) in SERVED {
                // A read-only transaction writes nothing.
                if matches!(mode, Mode::ReadOnly) && src.contains(" SET ") {
                    continue;
                }
                let ((on, c_on), (off, c_off)) = both(&g, mode, src, &Params::new());
                assert_eq!(on, off, "{cat:?} {mode:?}: {src}");
                assert!(on.is_ok(), "{cat:?} {mode:?}: {src}: {on:?}");
                if !served_by.is_empty() {
                    assert!(count(&c_on, served_by) >= 1, "{cat:?} {mode:?}: not served: {src}: {c_on:#?}");
                }
                // Every evaluation of the clause's WHERE asks its plan.
                assert_eq!(count(&c_on, OFF_SPINE), 0, "{cat:?} {mode:?}: a spine body counted off it: {src}");
                assert_eq!(count(&c_off, SEMI) + count(&c_off, ANTI), 0, "{cat:?} {mode:?}: served with the lever off: {src}");
                assert!(count(&c_off, LEVER_OFF) >= 1, "{cat:?} {mode:?}: the lever-off plan not counted: {src}");
            }
            let (on, _) = run_in(&g, mode, S_MAP, &Params::new());
            assert_eq!(ks(&on.expect("the map's EXISTS")), live_refs(cat), "{cat:?} {mode:?}: the estate's own answer");
        }
    }
}

/// A KEY NO SEEK SERVES IS HANDED BACK, counted by name: the list `ref` is
/// one row of the map's EXISTS; the general matcher answers it (false).
#[test]
fn a_list_key_is_handed_to_the_general_matcher_and_counted() {
    for cat in CATALOGUES {
        let g = estate(cat);
        let ((on, c), (off, _)) = both(&g, Mode::Autocommit, S_MAP, &Params::new());
        assert_eq!(on, off, "{cat:?}");
        assert_eq!(count(&c, UNSERVED), 1, "{cat:?}: the list ref, one row: {c:#?}");
        // The null ref in the map's spelling is answered, not handed back.
        assert_eq!(count(&c, SEMI), 39, "{cat:?}: every row but the list's: {c:#?}");
    }
}

/// A CONJUNCT THAT RAISES beside the EXISTS, either side, and a key that
/// raises: the same error on and off, or the same rows.
#[test]
fn an_error_beside_or_inside_the_key_is_the_general_matchers() {
    for cat in CATALOGUES {
        let g = estate(cat);
        for src in [
            "MATCH (p:Plank) WHERE 10 / p.k > 1 AND EXISTS { MATCH (q:Quill {key: p.ref}) WHERE q.status = 'live' } RETURN p.k AS k ORDER BY k",
            "MATCH (p:Plank) WHERE EXISTS { MATCH (q:Quill {key: p.ref}) WHERE q.status = 'live' } AND 10 / p.k > 1 RETURN p.k AS k ORDER BY k",
            "MATCH (p:Plank) WHERE p.k >= 0 AND EXISTS { MATCH (q:Quill {key: 'q-' + toString(10 / p.k)}) } RETURN p.k AS k ORDER BY k",
            "MATCH (p:Plank) WHERE p.k >= 0 AND EXISTS { MATCH (q:Quill {key: p.ref}) WHERE 10 / q.k > 0 } RETURN p.k AS k ORDER BY k",
        ] {
            for mode in MODES {
                let ((on, _), (off, _)) = both(&g, mode, src, &Params::new());
                assert_eq!(on, off, "{cat:?} {mode:?}: {src}");
            }
        }
        // The key that raises is handed back, and the general matcher raises.
        let ((on, c), _) = both(
            &g,
            Mode::Autocommit,
            "MATCH (p:Plank) WHERE p.k >= 0 AND EXISTS { MATCH (q:Quill {key: 'q-' + toString(10 / p.k)}) } RETURN p.k AS k ORDER BY k",
            &Params::new(),
        );
        assert!(on.is_err(), "{cat:?}: the division by zero did not raise: {on:?}");
        assert!(count(&c, RAISED) >= 1, "{cat:?}: {c:#?}");
    }
}

/// A BODY OFF THE AND SPINE (under OR, a NOT of a conjunction, a CASE, a
/// projection) is left to the general matcher, answers the same, and is
/// counted as one the semi-seek would serve.
#[test]
fn a_body_off_the_and_spine_is_declined_and_counted() {
    let g = estate(Catalogue::Constraint);
    for src in [
        "MATCH (p:Plank) WHERE p.k < 0 OR EXISTS { MATCH (q:Quill {key: p.ref}) WHERE q.status = 'live' } RETURN p.k AS k ORDER BY k",
        "MATCH (p:Plank) WHERE NOT (p.k >= 0 AND NOT EXISTS { MATCH (q:Quill {key: p.ref}) WHERE q.status = 'live' }) RETURN p.k AS k ORDER BY k",
        "MATCH (p:Plank) RETURN p.k AS k, EXISTS { MATCH (q:Quill {key: p.ref}) WHERE q.status = 'live' } AS e ORDER BY k",
        "MATCH (p:Plank) RETURN p.k AS k, CASE WHEN EXISTS { MATCH (q:Quill {key: p.ref}) } THEN 1 ELSE 0 END AS e ORDER BY k",
    ] {
        for mode in MODES {
            let ((on, c_on), (off, c_off)) = both(&g, mode, src, &Params::new());
            assert_eq!(on, off, "{mode:?}: {src}");
            assert_eq!(count(&c_on, SEMI) + count(&c_on, ANTI), 0, "{mode:?}: served off the spine: {src}");
            assert!(count(&c_on, OFF_SPINE) >= 1, "{mode:?}: not counted off the spine: {src}: {c_on:#?}");
            assert_eq!(count(&c_off, OFF_SPINE), 0, "{mode:?}: counted with the lever off: {src}");
        }
    }
}

/// A BODY WHOSE OWN CONJUNCTS ARE FOUND ONCE FOR THE STATEMENT, sought by
/// its WHERE's equality with a conjunct reading its start alone, is left to
/// that, answers the same, and records the same in a transaction.
#[test]
fn a_body_whose_own_conjuncts_are_found_once_is_left_to_that() {
    for cat in CATALOGUES {
        let g = estate(cat);
        let src = "MATCH (p:Plank) WHERE p.k >= 0 AND EXISTS { MATCH (q:Quill) WHERE q.key = p.ref AND q.status = 'live' } RETURN p.k AS k ORDER BY k";
        for mode in MODES {
            let ((on, c_on), (off, _)) = both(&g, mode, src, &Params::new());
            assert_eq!(on, off, "{cat:?} {mode:?}");
            assert_eq!(ks(&on.expect("rows")), live_refs(cat), "{cat:?} {mode:?}");
            assert_eq!(count(&c_on, SEMI), 0, "{cat:?} {mode:?}");
            assert!(count(&c_on, OWN) >= 1, "{cat:?} {mode:?}: {c_on:#?}");
        }
        let read = "MATCH (p:Plank {k: $k}) WHERE EXISTS { MATCH (q:Quill) WHERE q.key = p.ref AND q.status = 'live' } RETURN p.k AS k";
        for precision in [true, false] {
            let other = "MATCH (q:Quill {key: 'q-4'}) SET q.key = 'absent-4'";
            let (on, _) = outcome(cat, precision, true, read, 4, other, false);
            let (off, _) = outcome(cat, precision, false, read, 4, other, false);
            assert_eq!(on, off, "{cat:?} precision {precision}");
        }
    }
}

/// TWO BODIES ON ONE CHAIN, EACH ANSWERED BY THE PLAN MADE FOR ITS PLACE: an
/// `EXISTS` and a `NOT EXISTS` whose starts are written alike (`q:Quill`,
/// sought by `key`) and whose answers differ, and one `EXISTS` written
/// twice. The rows are the general matcher's and those worked out from the
/// estate, and both places are served; the body written twice is two
/// places, the second asked of the rows the first kept, each answered by
/// its own plan.
#[test]
fn each_body_on_one_chain_is_answered_by_the_plan_made_for_its_place() {
    let two = "MATCH (p:Plank) WHERE p.k >= 0 AND EXISTS { MATCH (q:Quill {key: p.ref}) WHERE q.status = 'live' } AND NOT EXISTS { MATCH (q:Quill {key: 'q-' + toString(p.k)}) WHERE q.status = 'gone' } RETURN p.k AS k ORDER BY k";
    let twice = "MATCH (p:Plank) WHERE p.k >= 0 AND EXISTS { MATCH (q:Quill {key: p.ref}) WHERE q.status = 'live' } AND EXISTS { MATCH (q:Quill {key: p.ref}) WHERE q.status = 'live' } RETURN p.k AS k ORDER BY k";
    for cat in CATALOGUES {
        let g = estate(cat);
        // `q-k` is gone where k is a multiple of 3 (`quill_rows`).
        let want: Vec<i64> = live_refs(cat).into_iter().filter(|k| k % 3 != 0).collect();
        assert!(!want.is_empty());
        for mode in MODES {
            let ((on, c), (off, _)) = both(&g, mode, two, &Params::new());
            assert_eq!(on, off, "{cat:?} {mode:?}: {two}");
            assert_eq!(ks(&on.expect("rows")), want, "{cat:?} {mode:?}: {two}");
            assert!(count(&c, SEMI) >= 1 && count(&c, ANTI) >= 1, "{cat:?} {mode:?}: each place served: {c:#?}");
            let ((on, _), (off, _)) = both(&g, mode, twice, &Params::new());
            assert_eq!(on, off, "{cat:?} {mode:?}: {twice}");
            assert_eq!(ks(&on.expect("rows")), live_refs(cat), "{cat:?} {mode:?}: {twice}");
        }
        let (_, once) = run_in(&g, Mode::Autocommit, S_MAP, &Params::new());
        let (_, two_places) = run_in(&g, Mode::Autocommit, twice, &Params::new());
        assert_eq!(
            count(&two_places, SEMI),
            count(&once, SEMI) + live_refs(cat).len() as u64,
            "{cat:?}: the second place is served for each row the first kept"
        );
    }
}

/// EVERY GROUPING OF THE CHAIN: the places a clause's semi-seeks are planned
/// at are counted along `Expr::conjuncts`, which flattens the chain, and the
/// places its WHERE asks them at along the tree as parsed; they are the same
/// places however the chain is grouped. A parenthesis builds no node, so
/// `(E2)` is `E2`, and a group is an `AND` nested where it was written. Two
/// bodies whose starts are written alike and whose answers differ, `E1` an
/// `EXISTS` (its place's plan counts `SEMI`) and `E2` a `NOT EXISTS` (`ANTI`),
/// in each of:
/// - `(a AND E1) AND (E2 AND b)`, which the planner orders `a AND b AND E1
///   AND E2` (subquery operands last), and `(a AND b) AND (E1 AND E2)`,
///   which it keeps;
/// - `a AND (b AND E1) AND E2`, nested on the right in the middle;
/// - `E1 AND (E2)`, a parenthesised single;
/// - `E1` alone, no AND: place 0;
/// - `a AND (E1 OR c) AND E2`: `E1` is under the OR, off the chain, and the
///   general matcher's, counted as a body off the spine; `E2` is answered by
///   its own place's plan. The planner orders the OR `c OR E1`, so a walk
///   that counted the OR's operands as the chain's would ask `E1` at `E2`'s
///   place.
///
/// `a` and `b` hold of every Plank, `c` of none. Each WHERE answers the rows
/// worked out from the estate and the same rows with the semi-seek off, in
/// every catalogue and mode. Autocommit evaluates each row's WHERE once,
/// which pins the counts: `E1` on the chain is answered by its plan for
/// every Plank but the list `ref`'s, or under the OR asked of the general
/// matcher for every Plank; `E2` by its plan for each Plank `E1` kept. Each
/// row's places are counted from 0 again: a row `E1` rejects passes `E2`'s
/// place unasked, and the next row's `E2` is still answered by its plan.
#[test]
fn every_grouping_of_the_chain_asks_each_body_at_the_place_it_was_planned_at() {
    const E1: &str = "EXISTS { MATCH (q:Quill {key: p.ref}) WHERE q.status = 'live' }";
    const E2: &str = "NOT EXISTS { MATCH (q:Quill {key: 'q-' + toString(p.k)}) WHERE q.status = 'gone' }";
    const PLANKS: u64 = 40;
    let (a, b, c) = ("p.k >= 0", "p.k <> -1", "p.k < 0");
    // The WHERE; whether `E1` is on the chain; whether `E2` is in it.
    let cases = [
        (format!("({a} AND {E1}) AND ({E2} AND {b})"), true, true),
        (format!("({a} AND {b}) AND ({E1} AND {E2})"), true, true),
        (format!("{a} AND ({b} AND {E1}) AND {E2}"), true, true),
        (format!("{E1} AND ({E2})"), true, true),
        (E1.to_string(), true, false),
        (format!("{a} AND ({E1} OR {c}) AND {E2}"), false, true),
    ];
    for cat in CATALOGUES {
        let g = estate(cat);
        let first = live_refs(cat);
        // `q-k` is gone where k is a multiple of 3 (`quill_rows`).
        let both_hold: Vec<i64> = first.iter().copied().filter(|k| k % 3 != 0).collect();
        assert!(!both_hold.is_empty() && both_hold != first);
        for (w, e1_on_chain, e2) in &cases {
            let src = format!("MATCH (p:Plank) WHERE {w} RETURN p.k AS k ORDER BY k");
            let want = if *e2 { &both_hold } else { &first };
            for mode in MODES {
                let ((on, c_on), (off, c_off)) = both(&g, mode, &src, &Params::new());
                assert_eq!(on, off, "{cat:?} {mode:?}: {src}");
                assert_eq!(&ks(&on.expect("rows")), want, "{cat:?} {mode:?}: {src}");
                let (semi, anti, off_chain) = (count(&c_on, SEMI), count(&c_on, ANTI), count(&c_on, OFF_SPINE));
                assert_eq!(semi >= 1, *e1_on_chain, "{cat:?} {mode:?}: E1 at its place: {src}: {c_on:#?}");
                assert_eq!(anti >= 1, *e2, "{cat:?} {mode:?}: E2 at its place: {src}: {c_on:#?}");
                assert_eq!(off_chain >= 1, !*e1_on_chain, "{cat:?} {mode:?}: E1 off the chain: {src}: {c_on:#?}");
                assert_eq!(
                    count(&c_off, SEMI) + count(&c_off, ANTI) + count(&c_off, OFF_SPINE),
                    0,
                    "{cat:?} {mode:?}: with the lever off: {src}"
                );
                if mode == Mode::Autocommit {
                    let pinned = (
                        if *e1_on_chain { PLANKS - 1 } else { 0 },
                        if *e2 { first.len() as u64 } else { 0 },
                        if *e1_on_chain { 0 } else { PLANKS },
                    );
                    assert_eq!((semi, anti, off_chain), pinned, "{cat:?}: {src}: {c_on:#?}");
                }
            }
        }
    }
}

/// ANOTHER KEY A SEEK WOULD PREFER declines the plan: with `status` under a
/// declared index the general matcher weighs it against `key`, and the
/// semi-seek leaves it to that.
#[test]
fn another_declared_key_on_the_start_declines_the_plan() {
    let g = estate(Catalogue::Index);
    ok(&g, "CREATE INDEX quill_status FOR (q:Quill) ON (q.status)");
    let ((on, c), (off, _)) = both(&g, Mode::Autocommit, S_MAP, &Params::new());
    assert_eq!(on, off);
    assert_eq!(count(&c, SEMI), 0, "{c:#?}");
    assert!(count(&c, PREFERRED) >= 1, "{c:#?}");
}

/// Every operator's details, root first.
fn details(op: &PlanOperator, out: &mut Vec<String>) {
    out.extend(op.details.clone());
    for c in &op.children {
        details(c, out);
    }
}

fn filter_text(g: &Graph, src: &str) -> String {
    let plan = describe(g, &parse_any(src).expect("parses"), &Params::new()).unwrap_or_else(|e| panic!("{src}: {e}"));
    let mut out = Vec::new();
    details(&plan.root, &mut out);
    out.join(" | ")
}

/// EXPLAIN names the conjunct it plans, and only with the lever on.
#[test]
fn explain_names_the_semi_seek() {
    let g = estate(Catalogue::Constraint);
    let on = filter_text(&g, S_MAP);
    assert!(on.contains("p.k >= 0 AND SemiSeek(q:Quill key = p.ref)"), "{on}");
    let anti = filter_text(
        &g,
        "MATCH (p:Plank) WHERE p.k >= 0 AND NOT EXISTS { MATCH (q:Quill) WHERE q.key = p.ref } RETURN p.k AS k",
    );
    assert!(anti.contains("AntiSemiSeek(q:Quill key = p.ref)"), "{anti}");
    let or = filter_text(
        &g,
        "MATCH (p:Plank) WHERE p.k < 0 OR EXISTS { MATCH (q:Quill {key: p.ref}) } RETURN p.k AS k",
    );
    assert!(!or.contains("SemiSeek"), "{or}");
    g.set_exists_semi_seek(false);
    let off = filter_text(&g, S_MAP);
    g.set_exists_semi_seek(true);
    assert!(!off.contains("SemiSeek"), "{off}");
}

// ─── Transactions ───────────────────────────────────────────────────────────

/// What a writing transaction's commit says after another commit landed
/// between its read and its own, with the read set's size and the
/// predicates it registered.
#[derive(Debug, PartialEq)]
struct Outcome {
    rows: Rows,
    refused: bool,
    read_set: usize,
    restrictions: u64,
}

/// The reader: `read` (a statement reading the EXISTS for Plank `k`), then a
/// write of its own so its commit validates; meanwhile `other` commits.
fn outcome(cat: Catalogue, precision: bool, semi: bool, read: &str, k: i64, other: &str, served: bool) -> (Outcome, Counts) {
    let g = estate(cat);
    g.set_precision_locking(precision);
    g.set_exists_semi_seek(semi);
    let mut params = Params::new();
    params.insert("k".into(), Value::Int(k));
    let txn: GraphTxn = g.open_txn();
    let (txn, (rows, counts, read_set)) = g.with_txn(txn, || {
        let (r, c) = exec(&g, read, &params);
        let rows = r.unwrap_or_else(|e| panic!("{read}: {e}"));
        let read_set = g.read_set_len_for_test();
        let (w, _) = exec(&g, "CREATE (:Mark {k: $k})", &params);
        w.expect("the reader's own write");
        (rows, c, read_set)
    });
    if semi && served {
        let interp: BTreeMap<&String, &u64> = counts.iter().filter(|(k, _)| k.starts_with("interp.")).collect();
        assert!(count(&counts, SEMI) + count(&counts, ANTI) >= 1, "{cat:?}: not served in the transaction: {read}: {interp:#?}");
        assert_eq!(count(&counts, LEAN), 0, "{cat:?}: {read}: {interp:#?}");
    }
    ok(&g, other);
    let refused = match g.commit_owned(txn) {
        Ok(()) => false,
        Err(GraphError::TxnConflict) => true,
        Err(e) => panic!("{cat:?}: {read}: {e:?}"),
    };
    let restrictions = count(&counts, RECORDED) + count(&counts, RECORDED_PER_ROW);
    (
        Outcome {
            rows,
            refused,
            read_set,
            restrictions,
        },
        counts,
    )
}

const R_EXISTS: &str = "MATCH (p:Plank {k: $k}) WHERE EXISTS { MATCH (q:Quill {key: p.ref}) WHERE q.status = 'live' } RETURN p.k AS k";
const R_NOT_EXISTS: &str = "MATCH (p:Plank {k: $k}) WHERE NOT EXISTS { MATCH (q:Quill {key: p.ref}) WHERE q.status = 'live' } RETURN p.k AS k";
const W_EXISTS: &str = "MATCH (p:Plank {k: $k}) WHERE EXISTS { MATCH (q:Quill {key: p.ref}) WHERE q.status = 'live' } SET p.seen = true RETURN p.k AS k";
const W_NOT_EXISTS: &str = "MATCH (p:Plank {k: $k}) WHERE NOT EXISTS { MATCH (q:Quill {key: p.ref}) WHERE q.status = 'live' } SET p.seen = true RETURN p.k AS k";
const R_WHERE: &str = "MATCH (p:Plank {k: $k}) WHERE EXISTS { MATCH (q:Quill) WHERE q.key = p.ref } RETURN p.k AS k";
const R_NOT_WHERE: &str = "MATCH (p:Plank {k: $k}) WHERE NOT EXISTS { MATCH (q:Quill) WHERE q.key = p.ref } RETURN p.k AS k";

/// A commit between the read and the commit, each case: (what, the reads,
/// Plank k, the other commit, refused under precision locking, refused
/// without it, `None` where the catalogue decides).
#[allow(clippy::type_complexity)]
const RACES: &[(&str, &[&str], i64, &str, Option<bool>, Option<bool>)] = &[
    (
        "a Quill's key moved TO the absent key the row sought",
        &[R_EXISTS, W_EXISTS, R_WHERE],
        4,
        "MATCH (q:Quill {key: 'q-4'}) SET q.key = 'absent-4'",
        Some(true),
        None,
    ),
    (
        "the matched Quill's key moved AWAY",
        &[R_EXISTS, W_EXISTS, R_WHERE],
        1,
        "MATCH (q:Quill {key: 'q-1'}) SET q.key = 'moved-1'",
        Some(true),
        Some(true),
    ),
    (
        "a Quill with the absent key created, under NOT EXISTS",
        &[R_NOT_EXISTS, W_NOT_EXISTS, R_NOT_WHERE],
        4,
        "CREATE (:Quill {key: 'absent-4', status: 'live', k: 0})",
        Some(true),
        None,
    ),
    (
        "the matched Quill deleted",
        &[R_EXISTS, W_EXISTS, R_WHERE],
        1,
        "MATCH (q:Quill {key: 'q-1'}) DETACH DELETE q",
        Some(true),
        Some(true),
    ),
    (
        "the matched Quill's status changed",
        &[R_EXISTS, W_EXISTS],
        1,
        "MATCH (q:Quill {key: 'q-1'}) SET q.status = 'gone'",
        Some(true),
        Some(true),
    ),
    // A body that reads the Quill's key alone (ledger L-2522): the declared
    // index's candidate is read for what the body reads of it, which the
    // change leaves, and admitted; the constraint's markers read the Quill
    // whole, and refuse.
    (
        "the matched Quill's status changed, which the body never reads",
        &[R_WHERE],
        1,
        "MATCH (q:Quill {key: 'q-1'}) SET q.status = 'gone'",
        None,
        None,
    ),
    (
        "an unrelated Quill changed",
        &[R_EXISTS, W_EXISTS, R_WHERE],
        1,
        "MATCH (q:Quill {key: 'q-2'}) SET q.status = 'gone'",
        Some(false),
        Some(false),
    ),
];

/// WHAT A WRITING TRANSACTION RECORDS: for each race, the commit is refused
/// or not with the semi-seek on as off, with precision locking on and off,
/// and the read set and the predicates registered are the same.
#[test]
fn a_commit_between_the_read_and_the_commit_refuses_alike_on_and_off() {
    for cat in CATALOGUES {
        for &(what, reads, k, other, refused_precise, refused_plain) in RACES {
            for &read in reads {
                for precision in [true, false] {
                    let (on, c_on) = outcome(cat, precision, true, read, k, other, true);
                    let (off, c_off) = outcome(cat, precision, false, read, k, other, true);
                    let interp = |c: &Counts| -> Vec<String> {
                        c.iter()
                            .filter(|(k, _)| k.starts_with("interp.") || k.starts_with("graph.predicate") || k.starts_with("graph.a "))
                            .map(|(k, v)| format!("{v} {k}"))
                            .collect()
                    };
                    assert_eq!(
                        on,
                        off,
                        "{cat:?} precision {precision}: {what}: {read}
  on: {:?}
  off: {:?}",
                        interp(&c_on),
                        interp(&c_off)
                    );
                    assert!(
                        count(&c_on, STOOD_ASIDE) <= count(&c_off, STOOD_ASIDE),
                        "{cat:?} precision {precision}: {what}: {read}: a lane stood aside for the semi-seek"
                    );
                    let want = if precision { refused_precise } else { refused_plain };
                    if let Some(w) = want {
                        assert_eq!(on.refused, w, "{cat:?} precision {precision}: {what}: {read}");
                    }
                }
            }
        }
    }
}

// ─── What the reader may see ────────────────────────────────────────────────

/// A START IN ANOTHER REALM with the key the row seeks is not seen: the
/// uniqueness constraint's markers are each realm's own, so the same key is
/// held in both, and the seek reads its own realm's.
#[test]
fn a_quill_in_another_realm_with_the_same_key_is_not_seen() {
    for cat in CATALOGUES {
        let store = Store::new();
        let g = Graph::new(store.clone(), Realm(1), Namespace(1));
        quills(&g, cat);
        planks(&g);
        let other = Graph::new(store, Realm(2), Namespace(1));
        quills(&other, cat);
        // The same keys, the constraint's included, in the other realm;
        // and the key this realm lacks.
        ok(&other, "CREATE (:Quill {key: 'absent-4', status: 'live', k: 4})");
        for mode in MODES {
            let ((on, _), (off, _)) = both(&g, mode, S_MAP, &Params::new());
            assert_eq!(on, off, "{cat:?} {mode:?}");
            assert_eq!(ks(&on.expect("rows")), live_refs(cat), "{cat:?} {mode:?}: the other realm's Quill was seen");
        }
    }
}

/// A DELETED START is not seen: deleted and committed, and deleted in the
/// reading transaction itself.
#[test]
fn a_deleted_quill_is_not_seen() {
    for cat in CATALOGUES {
        let g = estate(cat);
        ok(&g, "MATCH (q:Quill {key: 'q-2'}) DETACH DELETE q");
        let want: Vec<i64> = live_refs(cat).into_iter().filter(|&k| k != 2).collect();
        for mode in MODES {
            let ((on, _), (off, _)) = both(&g, mode, S_MAP, &Params::new());
            assert_eq!(on, off, "{cat:?} {mode:?}");
            assert_eq!(ks(&on.expect("rows")), want, "{cat:?} {mode:?}");
        }
        // Deleted in the transaction that reads.
        for semi in [true, false] {
            g.set_exists_semi_seek(semi);
            let (txn, rows) = g.with_txn(g.open_txn(), || {
                ok(&g, "MATCH (q:Quill {key: 'q-1'}) DETACH DELETE q");
                ok(&g, S_MAP)
            });
            g.rollback_owned(txn);
            let want: Vec<i64> = live_refs(cat).into_iter().filter(|&k| k > 2).collect();
            assert_eq!(ks(&rows), want, "{cat:?} semi {semi}: a Quill deleted in the transaction was seen");
        }
        g.set_exists_semi_seek(true);
    }
}

/// A NODE THAT IS NO QUILL is no candidate, whatever the seek's overlay
/// offers: a Plank the transaction wrote with a Quill's key, and a Quill
/// whose label the transaction removed.
#[test]
fn a_node_without_the_starts_label_is_not_a_candidate() {
    for cat in CATALOGUES {
        let g = estate(cat);
        let src = "MATCH (p:Plank) WHERE p.k IN [0, 1, 2, 4, 99] AND EXISTS { MATCH (q:Quill {key: p.ref}) } RETURN p.k AS k ORDER BY k";
        let mut seen = Vec::new();
        for semi in [true, false] {
            g.set_exists_semi_seek(semi);
            let (txn, (rows, c)) = g.with_txn(g.open_txn(), || {
                ok(&g, "CREATE (:Plank {k: 99, key: 'absent-4', ref: 'absent-4', f: 1.0})");
                ok(&g, "MATCH (q:Quill {key: 'q-1'}) REMOVE q:Quill SET q:Former");
                let (r, c) = exec(&g, src, &Params::new());
                (r.unwrap_or_else(|e| panic!("{src}: {e}")), c)
            });
            g.rollback_owned(txn);
            assert_eq!(ks(&rows), vec![2], "{cat:?} semi {semi}");
            if semi {
                assert!(count(&c, SEMI) >= 1, "{cat:?}: {c:#?}");
            }
            seen.push(rows);
        }
        assert_eq!(seen[0], seen[1], "{cat:?}");
        g.set_exists_semi_seek(true);
    }
}

/// A START UNDER A HIDDEN LABEL is not seen; seen again by a scope that
/// hides nothing.
#[test]
fn a_quill_under_a_hidden_label_is_not_seen() {
    for cat in CATALOGUES {
        let g = estate(cat);
        ok(&g, "MATCH (q:Quill {key: 'q-2'}) SET q:Secret");
        let hiding = Arc::new(AccessScope {
            labels: Visibility {
                only: None,
                hidden: ["Secret".to_string()].into_iter().collect(),
            },
            ..AccessScope::default()
        });
        for (scope, want) in [
            (Some(hiding), live_refs(cat).into_iter().filter(|&k| k != 2).collect::<Vec<_>>()),
            (Some(Arc::new(AccessScope::unrestricted())), live_refs(cat)),
        ] {
            for mode in MODES {
                let ((on, _), (off, _)) = with_access(scope.clone(), || both(&g, mode, S_MAP, &Params::new()));
                assert_eq!(on, off, "{cat:?} {mode:?}");
                assert_eq!(ks(&on.expect("rows")), want, "{cat:?} {mode:?}");
            }
        }
    }
}

/// THE READ-ONLY READER answers alike, and registers as the general matcher
/// does: the semi-seek registers no row's restriction in a transaction
/// opened in read access mode, which validates nothing.
#[test]
fn a_read_only_reader_answers_alike_and_registers_as_the_general_matcher() {
    for cat in CATALOGUES {
        let g = estate(cat);
        g.set_precision_locking(true);
        let ((on, c_on), (off, c_off)) = both(&g, Mode::ReadOnly, S_MAP, &Params::new());
        assert_eq!(on, off, "{cat:?}");
        assert_eq!(ks(&on.expect("rows")), live_refs(cat), "{cat:?}");
        assert_eq!(count(&c_on, RECORDED_PER_ROW), 0, "{cat:?}: {c_on:#?}");
        assert_eq!(
            count(&c_on, RECORDED) + count(&c_on, RECORDED_PER_ROW),
            count(&c_off, RECORDED) + count(&c_off, RECORDED_PER_ROW),
            "{cat:?}"
        );
    }
}

/// A KEY THE SCOPE DENIES, the start's or the row's, gives the same outcome
/// on and off; the restricted reader learns nothing a denied property
/// holds: no row, or the statement refused.
#[test]
fn a_denied_key_answers_alike_on_and_off() {
    for cat in CATALOGUES {
        let g = estate(cat);
        for denied in ["key", "ref", "status"] {
            let scope = Some(Arc::new(AccessScope {
                denied_props: [denied.to_string()].into_iter().collect::<BTreeSet<_>>(),
                ..AccessScope::default()
            }));
            for src in [
                S_MAP,
                "MATCH (p:Plank) WHERE p.k >= 0 AND EXISTS { MATCH (q:Quill) WHERE q.key = p.ref } RETURN p.k AS k ORDER BY k",
            ] {
                let reads_it = src.contains(&format!(".{denied}")) || src.contains(&format!("{{{denied}:"));
                for mode in MODES {
                    let ((on, _), (off, _)) = with_access(scope.clone(), || both(&g, mode, src, &Params::new()));
                    assert_eq!(on, off, "{cat:?} {mode:?} `{denied}` denied: {src}");
                    match &on {
                        Ok(rows) if reads_it => {
                            assert!(rows.is_empty(), "{cat:?} {mode:?} `{denied}` denied: a Quill answered: {rows:?}")
                        }
                        Ok(_) => {}
                        Err(e) => println!("{cat:?} {mode:?} `{denied}` denied, refused: {e}: {src}"),
                    }
                    if mode == Mode::Autocommit && cat == Catalogue::Constraint {
                        println!(
                            "`{denied}` denied: {} for {src}",
                            match &on {
                                Ok(rows) => format!("{} row(s)", rows.len()),
                                Err(e) => format!("refused ({e})"),
                            }
                        );
                    }
                }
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

fn grants(decrypt: &[&str], search: &[&str]) -> ColumnGrants {
    ColumnGrants {
        decrypt: decrypt.iter().map(|s| s.to_string()).collect(),
        search: search.iter().map(|s| s.to_string()).collect(),
    }
}

/// The estate with the Quills' `key` encrypted under `mode`: encrypted
/// before any Quill is written, so nothing may be declared on it; or, with
/// `declared_first`, after the uniqueness constraint was declared and the
/// Quills written.
fn encrypted_estate(mode: ColumnMode, declared_first: bool) -> Graph {
    let s = encrypted_store();
    let g = Graph::new(s.clone(), Realm(7), Namespace(1));
    let ring = Arc::clone(s.at_rest().expect("at rest").ring());
    ring.provision(Realm(7), 1).expect("tenant key");
    let k = ring.create_column_key(Realm(7), 1).expect("column key");
    let mut cat = ColumnCatalog::default();
    cat.columns.insert(
        "key".to_string(),
        ColumnDef {
            mode,
            keys: vec![k],
            audit_reads: false,
            state: ColumnPhase::Active,
        },
    );
    let writer = grants(&["key"], &["key"]);
    if declared_first {
        quill_keys(&g, Catalogue::Constraint);
        g.with_columns(&writer, || ok(&g, "UNWIND range(0, 599) AS i CREATE (:Quill {key: 'q-' + toString(i), status: CASE WHEN i % 3 = 0 THEN 'gone' ELSE 'live' END, k: i % 40})")).expect("keys");
        g.set_columns(cat).expect("columns");
    } else {
        g.set_columns(cat).expect("columns");
        let refused = g
            .with_columns(&writer, || exec(&g, "CREATE INDEX quill_key FOR (q:Quill) ON (q.key)", &Params::new()).0)
            .expect("keys")
            .0;
        assert!(refused.is_err(), "an index on the encrypted key was declared");
        g.with_columns(&writer, || ok(&g, "UNWIND range(0, 599) AS i CREATE (:Quill {key: 'q-' + toString(i), status: CASE WHEN i % 3 = 0 THEN 'gone' ELSE 'live' END, k: i % 40})")).expect("keys");
    }
    g.with_columns(&writer, || planks(&g)).expect("keys");
    g
}

/// AN ENCRYPTED KEY, encrypted before its Quills were written or after its
/// constraint was declared, gives the same outcome on and off
/// for a reader without its grants and for one with them; the semi-seek
/// answers no row of it. The reader without grants learns nothing: no row,
/// or the statement refused.
#[test]
fn an_encrypted_key_answers_alike_on_and_off() {
    for mode in [ColumnMode::Randomized, ColumnMode::Searchable] {
        for declared_first in [false, true] {
            let g = encrypted_estate(mode, declared_first);
            for (who, gr) in [
                ("no grant", grants(&[], &[])),
                ("SEARCH", grants(&[], &["key"])),
                ("DECRYPT", grants(&["key"], &["key"])),
            ] {
                for src in [
                    S_MAP,
                    "MATCH (p:Plank) WHERE p.k >= 0 AND EXISTS { MATCH (q:Quill) WHERE q.key = p.ref } RETURN p.k AS k ORDER BY k",
                ] {
                    let ((on, c_on), (off, _)) = g
                        .with_columns(&gr, || both(&g, Mode::Autocommit, src, &Params::new()))
                        .expect("keys")
                        .0;
                    assert_eq!(on, off, "{mode:?} declared first {declared_first}, {who}: {src}");
                    assert_eq!(count(&c_on, SEMI) + count(&c_on, ANTI), 0, "{mode:?} {declared_first} {who}: {c_on:#?}");
                    if who == "no grant" {
                        if let Ok(rows) = &on {
                            assert!(rows.is_empty(), "{mode:?} {declared_first}: the reader without grants: {rows:?}");
                        }
                    }
                    println!(
                        "{mode:?}, declared first {declared_first}, {who}: {}; declined at plan {}, handed back {}: {src}",
                        match &on {
                            Ok(rows) => format!("{} row(s)", rows.len()),
                            Err(e) => format!("refused ({e})"),
                        },
                        count(&c_on, NO_KEY),
                        count(&c_on, NOT_SOUGHT)
                    );
                }
            }
        }
    }
}

// ─── Reads an outer row ─────────────────────────────────────────────────────

/// What `src` reads, warmed first (the first probe of an index builds it):
/// (store gets, projected gets among them, every counter).
fn reads_of(g: &Graph, src: &str, params: &Params) -> (u64, u64, Counts) {
    exec(g, src, params).0.unwrap_or_else(|e| panic!("warm {src}: {e}"));
    let (r, c) = exec(g, src, params);
    r.unwrap_or_else(|e| panic!("{src}: {e}"));
    (count(&c, "store.gets"), count(&c, "store.projected gets"), c)
}

/// THE READS AN OUTER ROW PAYS, pinned on the estate's own rows: twelve
/// Planks naming a live Quill each, twelve naming none, twelve with no
/// `ref`, and twelve naming one Quill between them; what the body reads is
/// a group's reads less those of the rows with no `ref`, whose outer read is
/// the same and whose body reads nothing. With the semi-seek, under a
/// uniqueness constraint a row naming a Quill reads its marker and one
/// record, projected, one naming none its marker alone; under an index one
/// record and nothing. A key asked again reads as the first time.
/// (`store.gets` counts every get, a projected one among them.) The general
/// matcher's reads are printed beside, and are never fewer.
#[test]
fn the_reads_an_outer_row_pays_are_pinned() {
    let src = "MATCH (p:Plank) WHERE p.k IN $ks AND EXISTS { MATCH (q:Quill {key: p.ref}) WHERE q.status = 'live' } RETURN count(*) AS n";
    for cat in CATALOGUES {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        quills(&g, cat);
        ok(&g, "CREATE INDEX plank_k FOR (p:Plank) ON (p.k)");
        // 100..111 name a live Quill each (q-1, q-2, q-4, ...); 200..211 name
        // none; 300..311 have no ref; 400..411 all name q-1, a key asked again.
        ok(&g, "UNWIND range(0, 11) AS i CREATE (:Plank {k: 100 + i, ref: 'q-' + toString(i * 3 + 1), f: 1.0})");
        ok(&g, "UNWIND range(0, 11) AS i CREATE (:Plank {k: 200 + i, ref: 'none-' + toString(i), f: 1.0})");
        ok(&g, "UNWIND range(0, 11) AS i CREATE (:Plank {k: 300 + i, f: 1.0})");
        ok(&g, "UNWIND range(0, 11) AS i CREATE (:Plank {k: 400 + i, ref: 'q-1', f: 1.0})");
        let marker = u64::from(cat == Catalogue::Constraint);
        let arms = |first: i64| {
            let mut params = Params::new();
            params.insert("ks".into(), Value::List((first..first + 12).map(Value::Int).collect::<Vec<_>>().into()));
            g.set_exists_semi_seek(false);
            let off = reads_of(&g, src, &params);
            g.set_exists_semi_seek(true);
            let on = reads_of(&g, src, &params);
            (on, off)
        };
        // The rows with no key: the outer read, and a body that reads
        // nothing, on and off alike.
        let ((base_gets, base_projected, c_null), (null_off_gets, null_off_projected, _)) = arms(300);
        assert_eq!(count(&c_null, SEMI), 12, "{cat:?}, no key: {c_null:#?}");
        assert_eq!((base_gets, base_projected), (null_off_gets, null_off_projected), "{cat:?}, no key: on and off");
        println!("{cat:?}: 12 rows with no key read {base_gets} gets ({base_projected} projected), on and off");
        for (group, first, record, gets_marker) in [
            ("a live key", 100, 1u64, marker),
            ("an absent key", 200, 0, marker),
            ("a key asked again", 400, 1, marker),
        ] {
            let ((on_gets, on_projected, c), (off_gets, off_projected, c_off)) = arms(first);
            let (gets, projected) = (on_gets as i64 - base_gets as i64, on_projected as i64 - base_projected as i64);
            let (o_gets, o_projected) = (off_gets as i64 - base_gets as i64, off_projected as i64 - base_projected as i64);
            println!(
                "{cat:?}, {group}: 12 rows; the body read {gets} gets ({projected} projected) with the semi-seek, {o_gets} ({o_projected}) without"
            );
            let interesting = |c: &Counts| -> Vec<String> {
                c.iter()
                    .filter(|(k, _)| k.starts_with("interp.") || k.starts_with("store.") || k.starts_with("graph."))
                    .map(|(k, v)| format!("{v} {k}"))
                    .collect()
            };
            println!("  on: {:?}", interesting(&c));
            println!("  off: {:?}", interesting(&c_off));
            assert_eq!(count(&c, SEMI), 12, "{cat:?}, {group}: {c:#?}");
            assert_eq!(count(&c, LEAN), 0, "{cat:?}, {group}");
            assert_eq!(projected, 12 * record as i64, "{cat:?}, {group}: projected gets");
            assert_eq!(gets, 12 * (record + gets_marker) as i64, "{cat:?}, {group}: store gets");
            assert!(gets <= o_gets && projected <= o_projected, "{cat:?}, {group}: more than the general matcher");
            if record == 1 && cat != Catalogue::Index {
                assert_eq!(count(&c, OWNER_ONCE), 12, "{cat:?}, {group}");
            }
        }
    }
}
