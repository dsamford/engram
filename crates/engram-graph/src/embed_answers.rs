//! What embedding providers answered a statement, kept for as long as the
//! statement runs: a text it asks for again, in a later row or because it lost
//! a race and is run again, is neither sent nor paid for twice.
//!
//! IT IS THE STATEMENT'S, and goes with it: made at the first answer, on the
//! statement's thread, handed to the workers that run parts of it, and let go
//! of as its last run ends. No other statement and no other session meets it.
//!
//! ONLY SPEED. What it holds is on the meter of the run it is used in, and it
//! takes no more than a memo may ([`crate::memo_held`]), nor more than
//! [`MOST_KEPT`]: past that an answer is not kept, and is asked for again. An
//! error is never kept.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};

use engram_cypher::VectorValue;
use engram_observe::counted;

use crate::memo_held::MemoHeld;

/// The most a statement keeps of what it was answered, in bytes.
const MOST_KEPT: u64 = 64 << 20;

/// What an answer takes beside its text's bytes and its vector's.
const ENTRY_BYTES: u64 = 128;

thread_local! {
    /// The answers of the statement this thread runs, or runs part of.
    static ANSWERS: RefCell<Option<Arc<Answers>>> = const { RefCell::new(None) };
    /// How many runs stand on this thread, one inside another.
    static RUNS: Cell<u32> = const { Cell::new(0) };
    /// Whether the statement may run again after this run ([`across_runs`]).
    static AGAIN: Cell<bool> = const { Cell::new(false) };
}

/// Which provider was asked, and for which space.
type Asked = (String, Option<String>);

/// See the module.
#[derive(Default)]
pub(crate) struct Answers(Mutex<Kept>, pub(crate) crate::embed_spaces::Spaces);

#[derive(Default)]
struct Kept {
    of: BTreeMap<Asked, BTreeMap<String, Arc<VectorValue>>>,
    bytes: u64,
    /// `bytes`, on the meter of the run that goes on.
    held: Option<MemoHeld>,
}

impl Kept {
    /// Whether `more` bytes may be held beside what is.
    fn may_hold(&mut self, more: u64) -> bool {
        let bytes = self.bytes.saturating_add(more);
        if bytes > MOST_KEPT || !self.held.get_or_insert_with(MemoHeld::new).more(more) {
            return false;
        }
        self.bytes = bytes;
        true
    }

    fn let_go(&mut self) {
        *self = Kept::default();
    }
}

impl Answers {
    fn lock(&self) -> MutexGuard<'_, Kept> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// What was answered for each of `texts`, where it was.
    pub(crate) fn known(&self, provider: &str, space: Option<&str>, texts: &[String]) -> Vec<Option<Arc<VectorValue>>> {
        let kept = self.lock();
        match kept.of.get(&(provider.to_string(), space.map(str::to_string))) {
            None => vec![None; texts.len()],
            Some(answers) => texts.iter().map(|t| answers.get(t).cloned()).collect(),
        }
    }

    /// Keep what was answered for `text`.
    pub(crate) fn keep(&self, provider: &str, space: Option<&str>, text: &str, vector: &Arc<VectorValue>) {
        let mut kept = self.lock();
        let bytes = text.len() as u64 + crate::stmt_memory::value_bytes(&engram_cypher::Value::Vector(Arc::clone(vector)));
        if !kept.may_hold(bytes.saturating_add(ENTRY_BYTES)) {
            counted!("graph.embed answers not kept for the rest of their statement");
            return;
        }
        kept.of
            .entry((provider.to_string(), space.map(str::to_string)))
            .or_default()
            .insert(text.to_string(), Arc::clone(vector));
    }

    /// A run begins: what the runs before it left is held by its statement's
    /// meter now, or let go of where there is no room.
    fn run_begins(&self) {
        let mut kept = self.lock();
        let bytes = std::mem::take(&mut kept.bytes);
        if !kept.may_hold(bytes) {
            kept.let_go();
        }
    }

    /// The run is over, and its meter ends: nothing is on it.
    fn run_ends(&self) {
        self.lock().held = None;
    }
}

/// The answers of the statement on this thread: made where it has none yet,
/// `None` where no statement runs.
pub(crate) fn current() -> Option<Arc<Answers>> {
    if let Some(answers) = ANSWERS.with(|a| a.borrow().clone()) {
        return Some(answers);
    }
    if RUNS.with(Cell::get) == 0 {
        return None;
    }
    let made = Arc::new(Answers::default());
    ANSWERS.with(|a| *a.borrow_mut() = Some(Arc::clone(&made)));
    Some(made)
}

/// The answers of the statement on this thread, where it asked for any.
pub(crate) fn met() -> Option<Arc<Answers>> {
    ANSWERS.with(|a| a.borrow().clone())
}

/// The statement's rows want for the room these answers take: they go.
pub(crate) fn let_go_for_room() {
    let answers = ANSWERS.with(|a| a.try_borrow().ok().and_then(|a| a.clone()));
    // One being read or added to stays: whoever has it is not this thread.
    if let Some(mut kept) = answers.as_ref().and_then(|a| a.0.try_lock().ok()) {
        kept.let_go();
    }
}

/// One run of a statement on this thread, until dropped ([`run`]).
#[must_use]
pub(crate) struct Run(());

/// A statement begins to run on this thread. To be dropped before its meter.
pub(crate) fn run() -> Run {
    let first = RUNS.with(|r| r.replace(r.get() + 1)) == 0;
    if first && AGAIN.with(Cell::get) {
        if let Some(answers) = ANSWERS.with(|a| a.borrow().clone()) {
            answers.run_begins();
        }
    }
    Run(())
}

impl Drop for Run {
    fn drop(&mut self) {
        let left = RUNS.with(|r| {
            r.set(r.get().saturating_sub(1));
            r.get()
        });
        if left != 0 {
            return;
        }
        if AGAIN.with(Cell::get) {
            if let Some(answers) = ANSWERS.with(|a| a.borrow().clone()) {
                answers.run_ends();
            }
        } else {
            drop(ANSWERS.with(|a| a.borrow_mut().take()));
        }
    }
}

/// A statement that may be run several times, until dropped ([`across_runs`]).
#[must_use]
pub struct AcrossRuns(());

/// From here to the drop of what this answers, the runs on this thread are one
/// statement's, run again where it lost a race: what a provider answered one
/// of them the next is answered too.
pub fn across_runs() -> AcrossRuns {
    AGAIN.with(|a| a.set(true));
    AcrossRuns(())
}

impl Drop for AcrossRuns {
    fn drop(&mut self) {
        AGAIN.with(|a| a.set(false));
        drop(ANSWERS.with(|a| a.borrow_mut().take()));
    }
}

/// Hands each worker the statement's answers.
pub(crate) struct CarryAnswers {
    pub(crate) inner: Arc<dyn crate::ScopedExec>,
    pub(crate) answers: Arc<Answers>,
}

impl crate::ScopedExec for CarryAnswers {
    fn width(&self) -> usize {
        self.inner.width()
    }

    fn for_each(&self, n: usize, f: &(dyn Fn(usize) + Sync)) {
        /// Puts back what the thread had, however the part ends.
        struct Back(Option<Arc<Answers>>);
        impl Drop for Back {
            fn drop(&mut self) {
                let had = self.0.take();
                ANSWERS.with(|a| *a.borrow_mut() = had);
            }
        }
        self.inner.for_each(n, &|i| {
            let _back = Back(ANSWERS.with(|a| a.replace(Some(Arc::clone(&self.answers)))));
            f(i);
        });
    }
}
