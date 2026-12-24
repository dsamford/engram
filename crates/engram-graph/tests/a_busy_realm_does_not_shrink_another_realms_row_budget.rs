#![allow(clippy::disallowed_methods)]
//! A statement's share of the row budget is divided among its OWN realm's
//! statements in flight, never every tenant's (remediation plan M40).
//!
//! The share was the budget over every statement running in the process,
//! so a tenant that started statements shrank every
//! other tenant's share — a statement another realm could answer with no
//! trouble alone was refused while a neighbour was busy — and the share was
//! an exact oracle: probing where its own refusal began told a tenant how many
//! statements every other tenant was running. The bounds on `range()` and
//! `UNWIND` are probed beside it: a list is held to the configured budget and
//! an `UNWIND`'s rows to the same per-realm share, so neither threshold moves
//! with a neighbour's statements either.
//!
//! A DIFFERENTIAL, as the tenant non-interference gate is: realm 1 runs the
//! same probe with realm 2 idle and with realm 2 holding one and then three
//! statements in flight, and must be answered identically every time. Realm
//! 2's statements are held in flight deterministically — each parks inside its
//! MERGE on the race hook until released — so nothing here depends on timing.
//!
//! ITS OWN TEST BINARY, with one test: the in-flight counts are process-wide,
//! and a statement another test ran beside this one would move them.

use std::collections::BTreeMap;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use engram_cypher::parse_any;
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// Above the 1,000,000-row floor under a share, so a share divided by two is
/// visibly smaller than the budget: below the floor every share is the whole
/// budget and the case cannot tell a busy neighbour from an idle one.
const BUDGET: usize = 2_000_000;

/// 115 nodes: the probe's product is 115³ = 1,520,875 rows — inside the
/// budget, outside half of it.
const NODES: i64 = 115;

const PROBE: &str = "MATCH (a:N), (b:N), (c:N) RETURN a.v, b.v, c.v";

/// A list of 1,500,000 values, and as many rows unwound from one: each
/// inside the budget and outside half of it, as the product is.
const LIST_PROBE: &str = "RETURN size(range(1, 1500000)) AS n";
const UNWIND_PROBE: &str = "UNWIND range(1, 1500000) AS i RETURN i";

/// How realm 1's probes were answered, each `None` — it ran — or its refusal.
fn probe(g: &Graph) -> Vec<Option<String>> {
    [PROBE, LIST_PROBE, UNWIND_PROBE]
        .into_iter()
        .map(|text| {
            let q = parse_any(text).expect("parse");
            run_stmt(g, &q, BTreeMap::new()).err().map(|e| e.to_string())
        })
        .collect()
}

/// One of realm 2's statements, parked in flight inside its MERGE until
/// `release` is dropped or sent to.
struct Parked {
    thread: JoinHandle<()>,
    release: Sender<()>,
}

/// Start a MERGE on `g` that parks on the race hook, and return once it is
/// parked: it is then a statement in flight in `g`'s realm.
fn park(g: &Arc<Graph>, key: i64) -> Parked {
    let (entered_tx, entered_rx) = channel::<()>();
    let (release_tx, release_rx): (Sender<()>, Receiver<()>) = channel();
    let release_rx = Mutex::new(release_rx);
    g.set_merge_race_hook_for_test(Some(Arc::new(move |_| {
        let _ = entered_tx.send(());
        let _ = release_rx.lock().expect("lock").recv();
    })));
    let g2 = Arc::clone(g);
    let thread = std::thread::spawn(move || {
        let q = parse_any(&format!("MERGE (:X {{k: {key}}})")).expect("parse");
        run_stmt(&g2, &q, BTreeMap::new()).expect("realm 2's MERGE");
    });
    entered_rx
        .recv_timeout(std::time::Duration::from_secs(60))
        .expect("realm 2's statement reached its MERGE");
    Parked {
        thread,
        release: release_tx,
    }
}

fn release(parked: Vec<Parked>) {
    for p in parked {
        let _ = p.release.send(());
        p.thread.join().expect("realm 2's statement ended");
    }
}

#[test]
fn a_busy_realm_does_not_shrink_another_realms_row_budget() {
    let store = Store::new();
    let mine = Graph::new(store.clone(), Realm(1), Namespace(1));
    let setup = parse_any(&format!("UNWIND range(1, {NODES}) AS i CREATE (:N {{v: i}})")).expect("parse");
    run_stmt(&mine, &setup, BTreeMap::new()).expect("setup");
    // The neighbour: three graphs of realm 2, one statement parked on each,
    // so no one of its statements waits on another's MERGE.
    let theirs: Vec<Arc<Graph>> = (1..=3)
        .map(|n| Arc::new(Graph::new(store.clone(), Realm(2), Namespace(n))))
        .collect();

    // The budget is armed: a budget below the floor is every share, and the
    // probe's product is far past it.
    mine.set_row_budget(Some(10_000));
    let refused = probe(&mine)[0].clone().expect("1,520,875 rows exceed a budget of 10,000");
    assert!(refused.contains("row budget exceeded"), "{refused}");
    // And so are its two neighbours: under a budget of a million, a list of
    // a million and a half values is refused, and as many unwound rows.
    mine.set_row_budget(Some(1_000_000));
    let armed = probe(&mine);
    assert!(
        armed.iter().all(Option::is_some),
        "a probe of 1.5 million rows or values ran under a budget of a million: {armed:?}"
    );
    mine.set_row_budget(Some(BUDGET));

    // Realm 1's probes, with realm 2 idle, then busy.
    let idle = probe(&mine);
    assert_eq!(idle, vec![None, None, None], "each probe fits realm 1's budget with nothing else running");
    let mut answers = vec![(0usize, idle)];
    // Each MERGE names a key no earlier one created, so it finds nothing and
    // reaches the hook.
    let mut key = 0i64;
    for busy in [1usize, 3] {
        let parked: Vec<Parked> = theirs
            .iter()
            .take(busy)
            .map(|g| {
                key += 1;
                park(g, key)
            })
            .collect();
        answers.push((busy, probe(&mine)));
        release(parked);
    }
    for (busy, answer) in &answers {
        assert_eq!(
            answer, &answers[0].1,
            "realm 1's probes (a product, a list, an unwind) were answered differently with {busy} of \
             realm 2's statements in flight than with realm 2 idle: a busy realm shrank another realm's \
             row budget, and where realm 1's refusals begin tells it how many statements realm 2 is \
             running"
        );
    }
}
