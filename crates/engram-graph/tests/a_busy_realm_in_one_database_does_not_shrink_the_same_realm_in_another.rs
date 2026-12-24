#![allow(clippy::disallowed_methods)]
//! A statement's share of the row budget is divided among its own realm's
//! statements in flight IN ITS OWN DATABASE (remediation plan M40), never
//! among those of the same realm number in another database the process
//! holds open.
//!
//! The count a share divides by was keyed by the realm's number alone, and
//! process-wide. A program may open several databases in one process, and
//! each one's default realm is realm 1: a busy realm 1 in one database then
//! shrank realm 1's share in every other, and where its own refusals began
//! told a tenant of one database how many statements a tenant of another
//! was running — what `a_busy_realm_does_not_shrink_another_realms_row_budget`
//! pins between the realms of one database, reached across databases.
//!
//! A DIFFERENTIAL on the same shape as that test: database Y's realm 1 runs
//! the same probe with database X's realm 1 idle, and with one and then three
//! of its statements held in flight on the race hook, and must be answered
//! identically every time.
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
/// visibly smaller than the budget.
const BUDGET: usize = 2_000_000;

/// 115 nodes: the probe's product is 115³ = 1,520,875 rows — inside the
/// budget, outside half of it.
const NODES: i64 = 115;

const PROBE: &str = "MATCH (a:N), (b:N), (c:N) RETURN a.v, b.v, c.v";

/// How the probe was answered: `None` — it ran; otherwise its refusal.
fn probe(g: &Graph) -> Option<String> {
    let q = parse_any(PROBE).expect("parse");
    run_stmt(g, &q, BTreeMap::new()).err().map(|e| e.to_string())
}

/// One of database X's statements, parked in flight inside its MERGE until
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
        run_stmt(&g2, &q, BTreeMap::new()).expect("database X's MERGE");
    });
    entered_rx
        .recv_timeout(std::time::Duration::from_secs(60))
        .expect("database X's statement reached its MERGE");
    Parked {
        thread,
        release: release_tx,
    }
}

fn release(parked: Vec<Parked>) {
    for p in parked {
        let _ = p.release.send(());
        p.thread.join().expect("database X's statement ended");
    }
}

#[test]
fn a_busy_realm_in_one_database_does_not_shrink_the_same_realm_in_another() {
    // Database Y: realm 1, the probe's.
    let mine = Graph::new(Store::new(), Realm(1), Namespace(1));
    let setup = parse_any(&format!("UNWIND range(1, {NODES}) AS i CREATE (:N {{v: i}})")).expect("parse");
    run_stmt(&mine, &setup, BTreeMap::new()).expect("setup");
    // Database X: its own store, and realm 1 too — three graphs of it, one
    // statement parked on each, so no one of them waits on another's MERGE.
    let other = Store::new();
    let theirs: Vec<Arc<Graph>> = (1..=3)
        .map(|n| Arc::new(Graph::new(other.clone(), Realm(1), Namespace(n))))
        .collect();

    // The budget is armed: a budget below the floor is every share, and the
    // probe's product is far past it.
    mine.set_row_budget(Some(10_000));
    let refused = probe(&mine).expect("1,520,875 rows exceed a budget of 10,000");
    assert!(refused.contains("row budget exceeded"), "{refused}");
    mine.set_row_budget(Some(BUDGET));

    let idle = probe(&mine);
    assert_eq!(idle, None, "the probe fits the budget with nothing else running");
    let mut answers = vec![(0usize, idle)];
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
            "database Y's realm 1 was answered differently with {busy} of database X's realm-1 statements \
             in flight than with database X idle: one database's busy realm shrank another database's \
             row budget, and where its refusals begin tells it how many statements the other is running"
        );
    }
}
