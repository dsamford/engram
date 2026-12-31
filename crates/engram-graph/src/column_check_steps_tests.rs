#![allow(clippy::disallowed_methods)]
//! The check of a statement against its graph's encrypted properties is held
//! to a bound of steps ([`super::Steps`]), and shares what it knows of a value.
//!
//! NEVER RUN THESE WITHOUT THE BOUND AND THE SHARING: the deep statements here
//! would take the check past any clock, or past any memory. Each test asks a
//! small statement under a small bound first, and fails there.
//!
//! No statement here is run: the check alone is.

use super::*;

const PAST: &str = "take more steps to check";

fn graph(names: &[&str]) -> Graph {
    use engram_crypto::{KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    let store = engram_store::Store::with_at_rest(engram_store::AtRest::new(Arc::clone(&ring), Arc::new(|| 1)));
    let g = Graph::new(store, Realm(7), Namespace(1));
    ring.provision(Realm(7), 1).expect("tenant key");
    let mut cat = ColumnCatalog::default();
    for n in names {
        let k = ring.create_column_key(Realm(7), 1).expect("column key");
        cat.columns.insert(
            n.to_string(),
            ColumnDef { mode: Mode::Searchable, keys: vec![k], audit_reads: false, state: ColumnPhase::Active },
        );
    }
    g.set_columns(cat).expect("columns");
    g
}

/// The verdict on `q`, under `most` steps in the place of its own bound, and
/// the steps it took.
fn verdict(g: &Graph, q: &Query, most: Option<u64>) -> (Result<(), String>, u64) {
    STEPS_MOST_FOR_TEST.with(|m| m.set(most));
    STEPS_USED_FOR_TEST.with(|u| u.set(0));
    let said = check_query(g, q, &mut BTreeMap::new()).map(|_| ()).map_err(|e| e.to_string());
    STEPS_MOST_FOR_TEST.with(|m| m.set(None));
    (said, STEPS_USED_FOR_TEST.with(std::cell::Cell::get))
}

fn parsed(src: &str) -> Query {
    engram_cypher::parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"))
}

/// As a session that may read every column, on a stack a server's has.
fn as_reader(f: impl FnOnce(&Graph) + Send + 'static) {
    let run = move || {
        let g = graph(&["secret"]);
        let all = ColumnGrants::all(&g.column_catalog());
        let _ = g.with_columns(&all, || f(&g)).expect("keys");
    };
    std::thread::Builder::new().stack_size(16 * 1024 * 1024).spawn(run).expect("a thread").join().expect("checked");
}

/// Subqueries in one another's filters, `depth` deep, each comparing with the
/// encrypted property.
fn filters(depth: usize) -> String {
    let mut w = "b0.copy = b0.secret".to_string();
    for d in 1..depth {
        w = format!("EXISTS {{ MATCH (b{}) WHERE {w} }} AND b{d}.copy = b{d}.secret", d - 1);
    }
    format!("MATCH (b{}) WHERE {w} RETURN 1 AS one", depth - 1)
}

/// Reduces in one another's steps.
fn reduces(depth: usize) -> String {
    let mut e = "n.secret".to_string();
    for d in 0..depth {
        e = format!("reduce(a{d} = 0, x{d} IN [1] | {e})");
    }
    format!("MATCH (n) RETURN {e} AS r")
}

/// A statement is refused by name past the bound, however deep it nests.
#[test]
fn a_statement_past_the_bound_is_refused_by_name() {
    as_reader(|g| {
        // The filters are held to a smaller bound: sixteen in one another are
        // more than the parser's stack takes.
        for (what, small, deep, most) in
            [("filters", filters(4), filters(9), 2_000), ("reduces", reduces(5), reduces(24), 100_000)]
        {
            let (said, used) = verdict(g, &parsed(&small), Some(20));
            assert!(said.as_ref().is_err_and(|e| e.contains(PAST)), "{what}: {used} steps of 20 answered {said:?}");
            let (said, _) = verdict(g, &parsed(&small), None);
            assert!(!said.as_ref().is_err_and(|e| e.contains(PAST)), "{what}: under its own bound: {said:?}");
            let (said, used) = verdict(g, &parsed(&deep), Some(most));
            assert!(said.as_ref().is_err_and(|e| e.contains(PAST)), "{what}: {used} steps of {most} answered {said:?}");
            assert!(used < most * 10, "{what}: went on for {used} steps past {most}");
        }
    });
}

/// The bound changes no verdict under it, and ordinary statements come
/// nowhere near it.
#[test]
fn the_bound_changes_no_verdict_under_it() {
    as_reader(|_| {
        let g = graph(&["name", "num", "id", "age"]);
        let all = ColumnGrants::all(&g.column_catalog());
        let _ = g.with_columns(&all, || {
            let mut most = 0;
            for q in super::tests::tck_corpus() {
                let (bounded, used) = verdict(&g, &q, None);
                let (free, _) = verdict(&g, &q, Some(u64::MAX));
                assert_eq!(bounded, free, "{q:?}");
                most = most.max(used);
            }
            assert!(most > 0, "the premise: a statement was checked");
            assert!(most < STEPS_AT_LEAST / 100, "a statement of the corpus took {most} steps");
        })
        .expect("keys");
    });
}

/// A check whose statement is stopped ends within a look of it, though a look
/// ahead passes over what fails in it, and leaves nothing: asked again, it
/// says what it said.
#[test]
fn a_stopped_statements_check_ends() {
    as_reader(|g| {
        for (what, src) in [("reduces", reduces(12)), ("filters", filters(10))] {
            let q = parsed(&src);
            let (before, steps) = verdict(g, &q, None);
            assert!(steps > 3 * STEPS_A_LOOK, "the premise: {what} takes more than three looks, not {steps} steps");
            for at in [1, steps / 2] {
                let flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
                STOP_AT_FOR_TEST.with(|s| s.set(at));
                let (said, went) = crate::cancel::with_cancel(Some(flag), || verdict(g, &q, None));
                STOP_AT_FOR_TEST.with(|s| s.set(u64::MAX));
                assert_eq!(said, Err(RunError::Cancelled.to_string()), "{what}: went on, {went} steps");
                assert!(went < steps, "{what}: went on, stopped at {at} of {steps}, for {went} steps");
            }
            assert_eq!(verdict(g, &q, None), (before, steps), "{what}: asked again");
        }
    });
}

/// A value that is in a map twice is described once, and a map of it at each
/// of many stages is checked as one is at the first.
#[test]
fn a_value_held_twice_is_described_once() {
    let flow = Flow::map(BTreeMap::from([("a".to_string(), Flow::of(Holds::Value))]));
    let copy = flow.clone();
    assert!(
        Arc::ptr_eq(flow.entries.as_ref().expect("entries"), copy.entries.as_ref().expect("entries")),
        "a copy of a description copied its entries"
    );
    as_reader(|g| {
        let asked = |stages: usize, end: &str| {
            let doubled = "WITH {a: m, b: m} AS m ".repeat(stages);
            verdict(g, &parsed(&format!("MATCH (n:L) WITH {{a: n.secret, b: 1}} AS m {doubled} {end}")), None)
        };
        for end in ["RETURN 1 AS one", "RETURN 1 AS one ORDER BY m.a", "RETURN m.b.a AS x"] {
            let (at_the_first, _) = asked(1, end);
            for stages in [2, 60] {
                let (said, used) = asked(stages, end);
                assert_eq!(said, at_the_first, "{stages} stages, `{end}`");
                assert!(used < 10_000, "{stages} stages, `{end}`, took {used} steps");
            }
        }
    });
}
