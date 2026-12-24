//! A READER does not fold a label's membership; the maintenance pass does.
//!
//! A membership view is a shared base of ids plus a small overlay of what
//! changed since it was built, and a fold copies the label into a new base,
//! O(label). Done inside a reader's catch-up it was paid by every reader that
//! found the label stale at once: 150 to 300 folds of the same label in a
//! 30 s level at SF10 under writes, at 32 to 64 clients.
//!
//! What this file pins:
//!   1. A reader's catch-up past the fold threshold publishes the overlay
//!      unfolded, and answers what the old shape answers.
//!   2. The maintenance pass folds it and publishes it in place: the same
//!      members, nothing pending.
//!   3. The maintenance pass's own catch-up still folds at the threshold.
//!   4. Past the backpressure cap a reader does fold, once.
//!   5. Readers, a writer and the maintenance pass running at once leave the
//!      membership exactly what the writer wrote.
//!   6. A refold takes one of the realm's allowance for the pass, as a
//!      rebuild does; with none left it waits for a later pass.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_graph::Graph;
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// `MEMBERS_FOLD_AT`. The off-arm assertion in the first test fails if the
/// engine's threshold moves away from it.
const FOLD_AT: usize = 4_096;
/// The backpressure cap: `READER_FOLD_FACTOR` (16) times the threshold.
const CAP: usize = 16 * FOLD_AT;

const FOLDS: &str = "derived.members view folded";
const MAINT_REFOLD: &str = "graph.membership folded by maintenance";
const MAINT_CATCH_UP: &str = "graph.membership folded by the maintenance catch-up";

fn count(t: &engram_observe::Trace, name: &str) -> u64 {
    t.counters().get(name).copied().unwrap_or(0)
}

/// 100 Messages and their built membership.
fn graph(deferred: bool) -> (Graph, Vec<u64>) {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_deferred_members_fold(deferred);
    let ids = create(&g, 100);
    assert_eq!(g.members(Some("Message")).expect("members").len(), 100);
    (g, ids)
}

fn create(g: &Graph, n: usize) -> Vec<u64> {
    let message = vec!["Message".to_string()];
    let none = BTreeMap::new();
    (0..n)
        .map(|_| g.create_node(&message, &none).expect("message"))
        .collect()
}

fn sorted(mut ids: Vec<u64>) -> Vec<u64> {
    ids.sort_unstable();
    ids
}

#[test]
fn a_readers_catch_up_past_the_threshold_publishes_the_overlay_unfolded() {
    for deferred in [true, false] {
        let (g, mut ids) = graph(deferred);
        ids.extend(create(&g, FOLD_AT + 904));
        let (v, t) = engram_observe::with_trace(|| g.members(Some("Message")).expect("members"));
        assert_eq!(v.len(), ids.len());
        if deferred {
            assert_eq!(count(&t, FOLDS), 0, "a reader folded the label on its own thread");
            assert!(v.has_overlay(), "the overlay is published as it is");
        } else {
            assert_eq!(count(&t, FOLDS), 1, "on the off arm the reader folds at the threshold");
            assert!(!v.has_overlay());
        }
        assert_eq!(
            *g.members_ids(Some("Message")).expect("ids"),
            sorted(ids),
            "deferred={deferred}"
        );
    }
}

#[test]
fn the_maintenance_pass_folds_it_in_place() {
    let (g, mut ids) = graph(true);
    ids.extend(create(&g, FOLD_AT + 904));
    // Deletes too, so the folded base drops ids the old base held.
    for &id in ids.iter().step_by(9).take(50) {
        g.delete_node(id, true).expect("delete");
    }
    let gone: Vec<u64> = ids.iter().step_by(9).take(50).copied().collect();
    ids.retain(|id| !gone.contains(id));
    assert!(g.members(Some("Message")).expect("members").has_overlay());

    let (report, t) = engram_observe::with_trace(|| g.refresh_stale_derived());
    assert_eq!(report.members_refolded, 1, "{report:?}");
    assert_eq!(count(&t, MAINT_REFOLD), 1);
    let v = g.members(Some("Message")).expect("members");
    assert!(!v.has_overlay(), "the fold was published in place");
    assert_eq!(*g.members_ids(Some("Message")).expect("ids"), sorted(ids));

    let (report, t) = engram_observe::with_trace(|| g.refresh_stale_derived());
    assert_eq!(report.members_refolded, 0, "nothing left to fold");
    assert_eq!(count(&t, FOLDS), 0);
}

#[test]
fn the_maintenance_catch_up_still_folds_at_the_threshold() {
    let (g, mut ids) = graph(true);
    ids.extend(create(&g, FOLD_AT + 904));
    let (_, t) = engram_observe::with_trace(|| g.refresh_stale_derived());
    assert_eq!(count(&t, MAINT_CATCH_UP), 1, "{:?}", t.counters());
    let (v, t) = engram_observe::with_trace(|| g.members(Some("Message")).expect("members"));
    assert_eq!(count(&t, FOLDS), 0, "the reader found it folded and current");
    assert!(!v.has_overlay());
    assert_eq!(*g.members_ids(Some("Message")).expect("ids"), sorted(ids));
}

#[test]
fn past_the_cap_a_reader_folds_once() {
    let (g, mut ids) = graph(true);
    let round = 10_000;
    let mut folds = Vec::new();
    for _ in 0..7 {
        ids.extend(create(&g, round));
        let (v, t) = engram_observe::with_trace(|| g.members(Some("Message")).expect("members"));
        folds.push((count(&t, FOLDS), v.has_overlay()));
    }
    // 10,000 ids a round over the base: the overlay passes the cap (65,536)
    // in the seventh round, and only there.
    assert!(6 * round <= CAP && 7 * round > CAP);
    let mut expect = vec![(0, true); 6];
    expect.push((1, false));
    assert_eq!(folds, expect, "folds and overlays by round");
    assert_eq!(*g.members_ids(Some("Message")).expect("ids"), sorted(ids));
}

#[test]
// Real threads: the race between readers' publishes, a writer and the pass's
// refold is what is under test.
#[allow(clippy::disallowed_methods)]
fn readers_a_writer_and_the_pass_at_once_leave_the_writers_membership() {
    let (g, base) = graph(true);
    let g = Arc::new(g);
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let writer = {
        let g = Arc::clone(&g);
        std::thread::spawn(move || {
            let mut live = base;
            for _ in 0..12 {
                let made = create(&g, 1_000);
                for &id in made.iter().step_by(7) {
                    g.delete_node(id, true).expect("delete");
                }
                live.extend(made.iter().enumerate().filter(|(i, _)| i % 7 != 0).map(|(_, &id)| id));
            }
            live
        })
    };
    let readers: Vec<_> = (0..3)
        .map(|r| {
            let g = Arc::clone(&g);
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let v = g.members(Some("Message")).expect("members");
                    assert_eq!(v.iter().count(), v.len(), "reader {r}: a torn view");
                }
            })
        })
        .collect();
    let pass = {
        let g = Arc::clone(&g);
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            let mut refolds = 0;
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                refolds += g.refresh_stale_derived().members_refolded;
            }
            refolds
        })
    };
    let live = writer.join().expect("writer");
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    for r in readers {
        r.join().expect("reader");
    }
    pass.join().expect("pass");
    let live = sorted(live);
    assert_eq!(*g.members_ids(Some("Message")).expect("ids"), live);
    // A pass after the writer may refold or leave an overlay under the
    // threshold; either way the members do not move.
    g.refresh_stale_derived();
    assert_eq!(*g.members_ids(Some("Message")).expect("ids"), live);
}

#[test]
fn both_arms_answer_the_same_after_deletes_and_creates() {
    let mut answers = Vec::new();
    for deferred in [true, false] {
        let (g, mut ids) = graph(deferred);
        for round in 0..3 {
            ids.extend(create(&g, 3_000));
            let gone: Vec<u64> = ids.iter().skip(round).step_by(11).copied().collect();
            for &id in &gone {
                g.delete_node(id, true).expect("delete");
            }
            ids.retain(|id| !gone.contains(id));
            let _ = g.members(Some("Message")).expect("members");
            if round == 1 {
                g.refresh_stale_derived();
            }
        }
        let got = (*g.members_ids(Some("Message")).expect("ids")).clone();
        assert_eq!(got, sorted(ids), "deferred={deferred}");
        answers.push(got.len());
    }
    assert_eq!(answers[0], answers[1]);
}

#[test]
fn a_refold_waits_for_the_realms_allowance() {
    let (g, mut ids) = graph(true);
    ids.extend(create(&g, FOLD_AT + 904));
    assert!(g.members(Some("Message")).expect("members").has_overlay());

    // Handed no allowance (0 rows is unbounded; 0 rebuilds is none): the
    // view is left as it is, counted deferred, and answers the same.
    let (r, t) = engram_observe::with_trace(|| g.refresh_stale_derived_within(0, 0, &|| 0));
    assert_eq!((r.members_refolded, r.members_refolds_deferred), (0, 1), "{r:?}");
    assert_eq!(count(&t, FOLDS), 0, "nothing copied");
    assert!(g.members(Some("Message")).expect("members").has_overlay());
    assert_eq!(*g.members_ids(Some("Message")).expect("ids"), sorted(ids.clone()));

    // Handed one, it folds.
    let r = g.refresh_stale_derived_within(0, 1, &|| 0);
    assert_eq!((r.members_refolded, r.members_refolds_deferred), (1, 0), "{r:?}");
    assert!(!g.members(Some("Message")).expect("members").has_overlay());
    assert_eq!(*g.members_ids(Some("Message")).expect("ids"), sorted(ids));
}
