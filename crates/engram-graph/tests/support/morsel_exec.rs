//! The test-lane threaded executor — the server's shape: `width` scoped
//! workers drawing morsels from one cursor.
//!
//! A trace is its thread's own (`engram_observe::with_trace`), so a worker
//! traces into one of its own and its counters are added to the caller's:
//! a counter a morsel fires is in the statement's trace as it would be on
//! one thread. Without the fold, a test asserting a counter's absence under
//! this executor passed whether or not the workers fired it (ledger L-1240;
//! `a_counter_a_morsel_worker_fires_is_in_its_statements_trace`).
//!
//! Test code only; each test file that runs a graph on threads includes this
//! file by path.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};

use engram_graph::ScopedExec;

/// `width` workers over scoped threads, whose counters reach the caller's
/// trace.
#[derive(Debug)]
pub struct TestExec(pub usize);

impl ScopedExec for TestExec {
    fn width(&self) -> usize {
        self.0
    }

    fn for_each(&self, n: usize, f: &(dyn Fn(usize) + Sync)) {
        let threads = self.0.min(n).max(1);
        if threads <= 1 {
            // On the calling thread, as the server's executor runs a call
            // it has no second thread for.
            (0..n).for_each(f);
            return;
        }
        let cursor = AtomicUsize::new(0);
        let drain = || {
            loop {
                let i = cursor.fetch_add(1, Ordering::Relaxed);
                if i >= n {
                    break;
                }
                f(i);
            }
        };
        let traced = engram_observe::tracing();
        let counted: Vec<BTreeMap<String, u64>> = std::thread::scope(|s| {
            let workers: Vec<_> = (0..threads)
                .map(|_| {
                    s.spawn(|| {
                        if traced {
                            engram_observe::with_trace(drain).1.counters().clone()
                        } else {
                            drain();
                            BTreeMap::new()
                        }
                    })
                })
                .collect();
            workers
                .into_iter()
                .map(|w| w.join().unwrap_or_else(|p| std::panic::resume_unwind(p)))
                .collect()
        });
        for (k, by) in counted.into_iter().flatten() {
            engram_observe::count(&k, by);
        }
    }
}
