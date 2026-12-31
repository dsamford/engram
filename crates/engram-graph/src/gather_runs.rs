//! A gather of values split over the executor's threads: the ids cut into more runs than there
//! are threads, so that a gather begun with no helper beside it is joined by those that come
//! free as it goes on, and what it was read by told from who read each run.
//!
//! An executor gives a gather the threads that are free. Cut into one run a thread, a gather
//! that was given none read every run on its own thread to the last, though the other
//! statements' threads were free a moment after it began. The executor asks again between
//! runs, so there are to be runs left when it does.
//!
//! The runs are joined in the ids' order, whoever read them, and of the runs that fail the
//! first in that order is the gather's failure. So a run after one that failed is not begun:
//! a statement stopped, or refused its memory, hands its threads back once the runs in hand
//! have ended.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use engram_observe::counted;

use crate::gather_gate::Reads;
use crate::{GATHER_SPLIT_MIN, GraphError, ScopedExec};

/// How many runs there are for each of the executor's threads, where the ids are enough.
pub(crate) const RUNS_A_THREAD: usize = 4;

/// The most ids a run has: the next question for a helper is no further off than the reading of
/// this many records. Fewer, and more blocks are read twice, by the run that ends in one and
/// the run that begins in it.
const RUN_MOST: usize = 2_048;

/// `ids` cut for `width` threads, in their order.
pub(crate) fn cut(ids: &[u64], width: usize) -> Vec<&[u64]> {
    let run = ids.len().div_ceil(width.saturating_mul(RUNS_A_THREAD).max(1)).clamp(GATHER_SPLIT_MIN / 4, RUN_MOST);
    ids.chunks(run).collect()
}

/// What the runs of a gather made, and by whom.
pub(crate) struct Read<T> {
    /// Each run's, in the ids' order; or the first failure in that order.
    pub(crate) runs: Result<Vec<T>, GraphError>,
    /// Whether another thread than this one read any.
    pub(crate) helped: bool,
}

/// Read `runs` over `exec`, each by `read`.
pub(crate) fn read<T: Send>(
    exec: &dyn ScopedExec,
    runs: &[&[u64]],
    reads: &Reads,
    read: &(dyn Fn(&[u64]) -> Result<T, GraphError> + Sync),
) -> Read<T> {
    let slots: Vec<Mutex<Option<Result<T, GraphError>>>> = runs.iter().map(|_| Mutex::new(None)).collect();
    let failed = AtomicUsize::new(usize::MAX);
    let helped = AtomicBool::new(false);
    let own = std::thread::current().id();
    exec.for_each(runs.len(), &|k| {
        if k > failed.load(Ordering::Acquire) {
            return;
        }
        if std::thread::current().id() != own {
            helped.store(true, Ordering::Relaxed);
        }
        let got = if reads.ends_between_runs() { Err(GraphError::Cancelled) } else { read(runs[k]) };
        if got.is_err() {
            failed.fetch_min(k, Ordering::AcqRel);
        }
        *slots[k].lock().unwrap_or_else(|e| e.into_inner()) = Some(got);
    });
    let mut made = Vec::with_capacity(runs.len());
    let mut failure = None;
    for slot in slots {
        match slot.into_inner().unwrap_or_else(|e| e.into_inner()) {
            Some(Ok(part)) if failure.is_none() => made.push(part),
            Some(Err(e)) if failure.is_none() => failure = Some(e),
            Some(_) => {}
            None => counted!("graph.column gather's run not begun after one that failed"),
        }
    }
    Read {
        runs: match failure {
            None => Ok(made),
            Some(e) => Err(e),
        },
        helped: helped.into_inner(),
    }
}
