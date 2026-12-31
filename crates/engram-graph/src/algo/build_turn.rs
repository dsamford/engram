//! One projection is built once, however many runs ask for it at once: the first builds, the
//! others wait and are served what it keeps.
//!
//! A run waits ONCE, and for a build of the same graph, at the same vintage, for the same
//! projection. Where that ends with nothing kept, refused, stopped, or too large to keep, the
//! run builds for itself, beside whoever else does, and each is charged for its own. It holds
//! no lock while it waits, and hears its own stop and its own deadline.

use std::collections::BTreeSet;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use engram_observe::counted;

use super::graph::ProjectionKey;
use crate::{GraphError, cancel};

/// What is being built: of which graph, at which of its vintages, and which.
type Building = (u64, u64, ProjectionKey);

static BUILDING: Mutex<BTreeSet<Building>> = Mutex::new(BTreeSet::new());
static ENDED: Condvar = Condvar::new();

/// How long a wait goes on before the statement's stop is looked for again.
const LOOKS_EVERY: Duration = Duration::from_millis(10);

fn building() -> MutexGuard<'static, BTreeSet<Building>> {
    BUILDING.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Its holder builds a projection, until this drops, however it ends.
pub(super) struct Turn(Building);

impl Drop for Turn {
    fn drop(&mut self) {
        building().remove(&self.0);
        ENDED.notify_all();
    }
}

/// The turn to build `key` of `graph` at vintage `at`; `None` once another that was building it
/// has ended, and what it kept, if anything, is there to be looked for.
pub(super) fn turn(graph: u64, at: u64, key: &ProjectionKey) -> Result<Option<Turn>, GraphError> {
    let this: Building = (graph, at, key.clone());
    let mut now = building();
    if now.insert(this.clone()) {
        return Ok(Some(Turn(this)));
    }
    counted!("algo.graph waited for another run's build of it");
    while now.contains(&this) {
        if cancel::cancel_requested() {
            return Err(GraphError::Cancelled);
        }
        now = ENDED.wait_timeout(now, LOOKS_EVERY).unwrap_or_else(PoisonError::into_inner).0;
    }
    Ok(None)
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;
    use crate::Dir;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
    use std::sync::mpsc;

    const LONG: Duration = Duration::from_secs(20);

    fn key(weight: &str) -> ProjectionKey {
        ProjectionKey { labels: Vec::new(), types: Vec::new(), dir: Dir::Out, weight: Some(weight.to_string()) }
    }

    /// The second waits for the first, whatever became of it, and for no other's; and one told
    /// to stop as it waits stops.
    #[test]
    fn a_second_run_waits_for_the_first_and_hears_its_stop() {
        // No graph of this process has these numbers.
        let graph = u64::MAX - 1;
        let first = turn(graph, 1, &key("w")).expect("no stop").expect("the first builds");
        for (graph, at, weight) in [(graph - 1, 1, "w"), (graph, 2, "w"), (graph, 1, "v")] {
            assert!(turn(graph, at, &key(weight)).expect("no stop").is_some(), "another projection waited");
        }
        let (tx, rx) = mpsc::channel();
        let stop = Arc::new(AtomicBool::new(false));
        std::thread::scope(|s| {
            let (waits, stopped, told) = (tx.clone(), tx, Arc::clone(&stop));
            s.spawn(move || waits.send(("waits", turn(graph, 1, &key("w")).map(|t| t.is_none()))));
            s.spawn(move || {
                let _flag = engram_cypher::cancel::install(Some(told));
                stopped.send(("stopped", turn(graph, 1, &key("w")).map(|t| t.is_none())))
            });
            assert!(rx.recv_timeout(Duration::from_millis(100)).is_err(), "a second run built beside the first");
            stop.store(true, Relaxed);
            let (who, came_to) = rx.recv_timeout(LONG).expect("a run that waits hears its stop");
            assert!(who == "stopped" && matches!(came_to, Err(GraphError::Cancelled)), "{who}: {came_to:?}");
            drop(first);
            let (who, came_to) = rx.recv_timeout(LONG).expect("the wait ends with the build");
            assert!(who == "waits" && matches!(came_to, Ok(true)), "{who}: {came_to:?}");
        });
        assert!(turn(graph, 1, &key("w")).expect("no stop").is_some(), "a turn outlived its holder");
    }
}
