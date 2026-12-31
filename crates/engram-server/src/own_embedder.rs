//! A program's own embedding function, called so that nothing of the database
//! waits for it but the statement that asked.
//!
//! A program that embeds the database gives it functions that turn text into
//! vectors ([`ServerConfig::own_embedders`](crate::ServerConfig::own_embedders)).
//! What such a function does is not the database's to know: it may block for
//! ever, panic, or call back into the database. So it never runs on the thread
//! of a statement. It runs on threads of its own, and the statement waits for
//! its answer as it waits for anything: until it is told to stop.
//!
//! * **A statement that ends while it waits** goes on at once. The call goes
//!   on too, since nothing can end a function from outside, and is LOST: what
//!   it answers is thrown away. While [`MOST_LOST`] lost calls of a function
//!   stand, or [`MOST_LOST_BYTES`] are held by them, it is not called again,
//!   and a statement that asks it is refused.
//! * **At most [`MOST_CALLS`] calls** of one function run at once; what is
//!   asked past that waits its turn. One call holds at most
//!   [`MOST_CALL_BYTES`], a text longer than that by itself apart: a batch that
//!   would hold more is asked for in several. So what calls that nobody waits
//!   for hold, off every statement's meter, is at most the two together, and
//!   that only where 64 statements ended at once. What a call holds is reckoned
//!   as it begins: its texts, and as many coordinates of four bytes a text as
//!   the function says it answers, or as a vector may have at most, each as
//!   often as it copies them.
//! * **A panic** is caught where the call began, and is the failure of the
//!   statement that asked. What it says is not passed on: it may hold the text.
//! * **The threads are the database's** ([`Control::spawn_sized`]), so a close
//!   waits for them, and one that ends with nothing left running has made the
//!   last call of the function there will be. While a call stands the close
//!   says so, and keeps the data directory.
//! * **A call back into the database** from such a thread would wait for a
//!   worker while a worker waits for it. Whoever takes such calls asks
//!   [`called_from_an_embedder_of`] first and refuses.

use std::cell::Cell;
use std::collections::VecDeque;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak};
use std::time::Duration;

use engram_graph::embed::{EmbedError, Embedded, Embedder, MAX_DIMENSION};

use crate::control::Control;

/// How many calls of one function run at once.
pub const MOST_CALLS: usize = 64;

/// How many calls of one function may stand that no statement waits for,
/// before it is not called again.
pub const MOST_LOST: usize = 16;

/// How much the calls of one function that no statement waits for may hold,
/// before it is not called again.
pub const MOST_LOST_BYTES: u64 = 64 << 20;

/// How much one call is given to hold, unless a single text is more.
pub const MOST_CALL_BYTES: u64 = 4 << 20;

/// What a text or a vector takes beside its own bytes.
const ITEM_BYTES: u64 = 24;

/// The most of what a function says of its failure that is passed on, in bytes.
pub const MOST_SAID: usize = 1024;

/// How often a statement that waits looks whether it was told to stop.
const LOOK: Duration = Duration::from_millis(20);

/// How long a thread with nothing to do stays for the next call.
const IDLE: Duration = Duration::from_secs(10);

/// The stack of a thread a program's function runs on.
const STACK_BYTES: usize = 8 << 20;

thread_local! {
    /// The database whose embedder runs on this thread: the address of its
    /// control, or 0.
    static SERVES: Cell<usize> = const { Cell::new(0) };
}

fn address_of(ctl: *const Control) -> usize {
    ctl as usize
}

/// Whether the calling thread runs an embedding function of the database
/// `ctl` belongs to.
pub fn called_from_an_embedder_of(ctl: &Arc<Control>) -> bool {
    SERVES.with(Cell::get) == address_of(Arc::as_ptr(ctl))
}

/// `named`, each called as this module says. `logged`: whether each call
/// writes the line a server's own providers write.
pub(crate) fn installed(
    named: &[(String, Arc<dyn Embedder>)],
    ctl: &Arc<Control>,
    logged: bool,
) -> Vec<(String, Arc<dyn Embedder>)> {
    named
        .iter()
        .map(|(name, own)| {
            // Asked once, here: it is the program's code too.
            let (dimension, copies, space) =
                catch_unwind(AssertUnwindSafe(|| (own.dimension(), own.copies().max(1), own.space()))).unwrap_or((None, 1, None));
            let coordinates = dimension.unwrap_or(MAX_DIMENSION).min(MAX_DIMENSION) as u64;
            let calls = Arc::new(Calls {
                name: name.clone(),
                own: Arc::clone(own),
                ctl: Arc::downgrade(ctl),
                state: Mutex::new(State::default()),
                work: Condvar::new(),
            });
            // At a stop the threads with nothing to do end at once.
            let stopped = Arc::clone(&calls);
            ctl.wake_at_stop(move || {
                lock(&stopped.state).stopping = true;
                stopped.work.notify_all();
            });
            let embedder: Arc<dyn Embedder> = Arc::new(OwnEmbedder {
                calls,
                dimension,
                copies,
                space,
                a_vector: (coordinates * 4 + ITEM_BYTES).saturating_mul(copies as u64),
                logged,
            });
            (name.clone(), embedder)
        })
        .collect()
}

struct OwnEmbedder {
    calls: Arc<Calls>,
    dimension: Option<usize>,
    copies: usize,
    space: Option<String>,
    /// What a vector of its takes while it is called, in bytes.
    a_vector: u64,
    logged: bool,
}

impl OwnEmbedder {
    /// `texts` in calls that hold [`MOST_CALL_BYTES`] each at most.
    fn in_calls(&self, texts: &[String], space: Option<&str>) -> Result<Embedded, EmbedError> {
        let mut answered: Option<Embedded> = None;
        let mut from = 0;
        while from < texts.len() || answered.is_none() {
            // A function that answers at once is waited for by no look.
            if engram_graph::cancel_requested() {
                return Err(EmbedError::Unavailable(format!(
                    "the statement was ended before `{}` was asked for all of its texts",
                    self.calls.name
                )));
            }
            let (mut to, mut bytes) = (from, 0u64);
            while let Some(text) = texts.get(to) {
                let more = (text.len() as u64).saturating_add(ITEM_BYTES + self.a_vector);
                if to > from && bytes.saturating_add(more) > MOST_CALL_BYTES {
                    break;
                }
                bytes = bytes.saturating_add(more);
                to += 1;
            }
            let part = self.calls.ask(&texts[from..to], space, bytes)?;
            if part.vectors.len() != to - from {
                return Err(EmbedError::Refused(format!(
                    "`{}` answered {} vectors for {} texts",
                    self.calls.name,
                    part.vectors.len(),
                    to - from
                )));
            }
            answered = Some(match answered.take() {
                None => part,
                Some(mut whole) if whole.space == part.space => {
                    whole.vectors.extend(part.vectors);
                    whole
                }
                Some(_) => {
                    return Err(EmbedError::Refused(format!("`{}` answered in two spaces", self.calls.name)));
                }
            });
            from = to;
        }
        answered.ok_or_else(|| EmbedError::Refused(format!("`{}` was asked for nothing", self.calls.name)))
    }
}

impl Embedder for OwnEmbedder {
    fn embed(&self, texts: &[String], space: Option<&str>) -> Result<Embedded, EmbedError> {
        let said = self.in_calls(texts, space);
        if self.logged {
            match &said {
                Ok(e) => crate::embed::log_answered(&self.calls.name, bounded(&e.space, 128), texts),
                Err(e) => crate::embed::log_not_answered(&self.calls.name, texts.len(), e),
            }
        }
        said
    }

    fn dimension(&self) -> Option<usize> {
        self.dimension
    }

    fn copies(&self) -> usize {
        self.copies
    }

    fn space(&self) -> Option<String> {
        self.space.clone()
    }
}

/// `None` where the function panicked.
type Said = Option<Result<Embedded, EmbedError>>;

/// Nobody has begun it.
const QUEUED: u8 = 0;
/// The function runs, and its statement waits.
const RUNNING: u8 = 1;
/// The function runs, and nobody waits.
const LOST: u8 = 2;
/// The function has returned.
const RETURNED: u8 = 3;

/// One call of the function.
struct Call {
    texts: Vec<String>,
    space: Option<String>,
    /// What it holds, as reckoned when it began.
    bytes: u64,
    /// Changed only under the state's lock.
    stage: AtomicU8,
    reply: SyncSender<Said>,
}

#[derive(Default)]
struct State {
    queue: VecDeque<Arc<Call>>,
    /// The threads there are, and of them those that wait for a call.
    threads: usize,
    idle: usize,
    /// The calls that run and nobody waits for.
    lost: usize,
    /// What they hold.
    lost_bytes: u64,
    stopping: bool,
}

/// The calls of one function.
struct Calls {
    name: String,
    own: Arc<dyn Embedder>,
    /// Weakly: the control's list of what a stop wakes holds this.
    ctl: Weak<Control>,
    state: Mutex<State>,
    work: Condvar,
}

fn lock(state: &Mutex<State>) -> MutexGuard<'_, State> {
    state.lock().unwrap_or_else(|e| e.into_inner())
}

/// `said`, no longer than `most` bytes.
fn bounded(said: &str, most: usize) -> &str {
    let mut end = said.len().min(most);
    while !said.is_char_boundary(end) {
        end -= 1;
    }
    &said[..end]
}

impl Calls {
    /// One call, waited for until it is answered or the statement is told to
    /// stop.
    fn ask(self: &Arc<Self>, texts: &[String], space: Option<&str>, bytes: u64) -> Result<Embedded, EmbedError> {
        let (reply, answer) = sync_channel(1);
        let call = Arc::new(Call {
            texts: texts.to_vec(),
            space: space.map(str::to_string),
            bytes,
            stage: AtomicU8::new(QUEUED),
            reply,
        });
        let one_more = {
            let mut state = lock(&self.state);
            if state.lost >= MOST_LOST {
                return Err(EmbedError::Unavailable(format!(
                    "`{}` has {} calls that never returned to a statement that has ended, and is not called \
                     again before one of them does",
                    self.name, state.lost
                )));
            }
            if state.lost_bytes >= MOST_LOST_BYTES {
                return Err(EmbedError::Unavailable(format!(
                    "`{}` holds {} MiB for calls that never returned to a statement that has ended, and is not \
                     called again before one of them does",
                    self.name,
                    state.lost_bytes >> 20
                )));
            }
            state.queue.push_back(Arc::clone(&call));
            let one_more = state.queue.len() > state.idle && state.threads < MOST_CALLS;
            state.threads += usize::from(one_more);
            one_more
        };
        if one_more && !self.start() {
            let mut state = lock(&self.state);
            state.threads -= 1;
            // Another thread may have taken it, and will answer it.
            if take_back(&mut state, &call) {
                return Err(EmbedError::Unavailable(format!("`{}` has no thread to run on", self.name)));
            }
        }
        self.work.notify_one();
        self.wait_for(&call, &answer)
    }

    fn wait_for(&self, call: &Arc<Call>, answer: &Receiver<Said>) -> Result<Embedded, EmbedError> {
        loop {
            match answer.recv_timeout(LOOK) {
                Ok(Some(Ok(embedded))) => return Ok(embedded),
                Ok(Some(Err(EmbedError::Unavailable(why)))) => {
                    return Err(EmbedError::Unavailable(bounded(&why, MOST_SAID).to_string()));
                }
                Ok(Some(Err(EmbedError::Refused(why)))) => {
                    return Err(EmbedError::Refused(bounded(&why, MOST_SAID).to_string()));
                }
                Ok(None) | Err(RecvTimeoutError::Disconnected) => {
                    return Err(EmbedError::Refused(format!("`{}` panicked", self.name)));
                }
                Err(RecvTimeoutError::Timeout) if engram_graph::cancel_requested() => {
                    self.leave(call);
                    return Err(EmbedError::Unavailable(format!(
                        "the statement was ended while it waited for `{}`",
                        self.name
                    )));
                }
                Err(RecvTimeoutError::Timeout) => {}
            }
        }
    }

    /// The statement of `call` waits no longer.
    fn leave(&self, call: &Arc<Call>) {
        let mut state = lock(&self.state);
        if take_back(&mut state, call) {
            return;
        }
        if call.stage.load(Ordering::Relaxed) == RUNNING {
            call.stage.store(LOST, Ordering::Relaxed);
            state.lost += 1;
            state.lost_bytes = state.lost_bytes.saturating_add(call.bytes);
        }
    }

    /// Start one more thread; `false` where none could be.
    fn start(self: &Arc<Self>) -> bool {
        let Some(ctl) = self.ctl.upgrade() else {
            return false;
        };
        let (calls, serves) = (Arc::clone(self), address_of(Arc::as_ptr(&ctl)));
        ctl.spawn_sized(format!("embed-{}", self.name), Some(STACK_BYTES), move || {
            SERVES.with(|s| s.set(serves));
            calls.run();
        })
        .is_ok()
    }

    /// A thread: one call after another, until there is none for a while or
    /// the database stops. A stop ends no call that is queued: its statement
    /// still runs, and is answered.
    fn run(&self) {
        while let Some(call) = self.next() {
            let said = match catch_unwind(AssertUnwindSafe(|| self.own.embed(&call.texts, call.space.as_deref()))) {
                Ok(said) => Some(said),
                Err(payload) => {
                    // Kept for ever: what it holds may panic as it goes.
                    std::mem::forget(payload);
                    None
                }
            };
            let waited_for = {
                let mut state = lock(&self.state);
                let lost = call.stage.swap(RETURNED, Ordering::Relaxed) == LOST;
                if lost {
                    state.lost -= 1;
                    state.lost_bytes = state.lost_bytes.saturating_sub(call.bytes);
                }
                !lost
            };
            if waited_for {
                // Its statement may have left meanwhile: then nobody reads it.
                let _ = call.reply.try_send(said);
            }
        }
    }

    /// The next call to run, or `None` where the thread is to end.
    fn next(&self) -> Option<Arc<Call>> {
        let mut state = lock(&self.state);
        let mut waited = false;
        loop {
            if let Some(call) = state.queue.pop_front() {
                call.stage.store(RUNNING, Ordering::Relaxed);
                return Some(call);
            }
            if state.stopping || waited {
                state.threads -= 1;
                return None;
            }
            state.idle += 1;
            let (held, slept) = self.work.wait_timeout(state, IDLE).unwrap_or_else(|e| e.into_inner());
            state = held;
            state.idle -= 1;
            waited = slept.timed_out();
        }
    }
}

/// Take `call` out of the queue: `false` where it is not in it any more.
fn take_back(state: &mut State, call: &Arc<Call>) -> bool {
    let before = state.queue.len();
    state.queue.retain(|queued| !Arc::ptr_eq(queued, call));
    state.queue.len() < before
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    use std::time::Instant;

    use super::*;

    /// Answers once it is let go.
    #[derive(Default)]
    struct Held {
        go: AtomicBool,
        running: AtomicUsize,
        called: AtomicUsize,
    }

    impl Embedder for Held {
        fn embed(&self, texts: &[String], _space: Option<&str>) -> Result<Embedded, EmbedError> {
            self.running.fetch_add(1, Ordering::SeqCst);
            self.called.fetch_add(1, Ordering::SeqCst);
            while !self.go.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(1));
            }
            self.running.fetch_sub(1, Ordering::SeqCst);
            Ok(Embedded { space: "s@1".into(), vectors: vec![vec![1.0]; texts.len()] })
        }
    }

    fn until(what: &str, holds: impl Fn() -> bool) {
        for _ in 0..10_000 {
            if holds() {
                return;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        panic!("never came: {what}");
    }

    /// Ask as a statement does that is told to stop once `runs` holds.
    fn ask_and_leave(own: &Arc<dyn Embedder>, runs: impl Fn() -> bool + Send) -> Result<Embedded, EmbedError> {
        let flag = Arc::new(AtomicBool::new(false));
        std::thread::scope(|s| {
            let stop = Arc::clone(&flag);
            s.spawn(move || {
                until("the call runs", runs);
                stop.store(true, Ordering::SeqCst);
            });
            engram_graph::with_cancel(Some(flag), || own.embed(&["a".to_string()], None))
        })
    }

    #[test]
    fn past_so_many_lost_calls_a_function_is_not_called_and_once_they_return_it_is() {
        let ctl = Control::new();
        let held = Arc::new(Held::default());
        let own = installed(&[("p".to_string(), Arc::clone(&held) as Arc<dyn Embedder>)], &ctl, false)
            .remove(0)
            .1;
        for n in 1..=MOST_LOST {
            let e = ask_and_leave(&own, || held.running.load(Ordering::SeqCst) == n)
                .expect_err("its statement was ended");
            assert!(e.to_string().contains("was ended while it waited"), "{e}");
        }
        // Told to stop after a while, so that one more call is no endless wait.
        let began = Instant::now();
        let e = ask_and_leave(&own, || began.elapsed() > Duration::from_secs(1)).expect_err("one more is refused");
        assert!(e.to_string().contains("is not called again"), "a call past the bound of lost ones: {e}");
        assert_eq!(held.running.load(Ordering::SeqCst), MOST_LOST);

        // A close finds them, by the function's name.
        ctl.stop();
        let left = ctl.join(Duration::from_millis(50));
        assert_eq!(left.len(), MOST_LOST, "{left:?}");
        assert!(left.iter().all(|t| t == "embed-p"), "{left:?}");

        held.go.store(true, Ordering::SeqCst);
        until("a call after they returned", || own.embed(&["a".to_string()], None).is_ok());
        assert!(ctl.join(Duration::from_secs(20)).is_empty(), "a thread outlived the stop");
    }

    /// Notes how many texts each call has.
    #[derive(Default)]
    struct Counts(Mutex<Vec<usize>>);

    impl Embedder for Counts {
        fn embed(&self, texts: &[String], _space: Option<&str>) -> Result<Embedded, EmbedError> {
            self.0.lock().expect("the list").push(texts.len());
            Ok(Embedded { space: "s@1".into(), vectors: texts.iter().map(|t| vec![t.len() as f32]).collect() })
        }
    }

    #[test]
    fn a_batch_is_asked_for_in_calls_that_hold_no_more_than_one_may() {
        let ctl = Control::new();
        let counts = Arc::new(Counts::default());
        let own = installed(&[("p".to_string(), Arc::clone(&counts) as Arc<dyn Embedder>)], &ctl, false)
            .remove(0)
            .1;
        // A mebibyte of text each, but the last, which is more than a call may
        // hold and is one by itself.
        let mut texts = vec!["x".repeat(1 << 20); 7];
        texts.push("y".repeat(5 << 20));
        let answered = own.embed(&texts, None).expect("answered");
        assert_eq!(*counts.0.lock().expect("the list"), [3, 3, 1, 1], "a call was given more than one may hold");
        let lengths: Vec<f32> = answered.vectors.iter().map(|v| v[0]).collect();
        assert_eq!(lengths, texts.iter().map(|t| t.len() as f32).collect::<Vec<_>>(), "each text its own vector");
        ctl.stop();
        assert!(ctl.join(Duration::from_secs(20)).is_empty());
    }

    /// Has its statement told to stop in the first call, and answers at once.
    #[derive(Default)]
    struct Ends {
        flag: Arc<AtomicBool>,
        calls: AtomicUsize,
    }

    impl Embedder for Ends {
        fn embed(&self, texts: &[String], _space: Option<&str>) -> Result<Embedded, EmbedError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.flag.store(true, Ordering::SeqCst);
            Ok(Embedded { space: "s@1".into(), vectors: vec![vec![1.0]; texts.len()] })
        }
    }

    #[test]
    fn a_statement_that_ended_asks_for_no_more_of_its_batch() {
        let ctl = Control::new();
        let ends = Arc::new(Ends::default());
        let own = installed(&[("p".to_string(), Arc::clone(&ends) as Arc<dyn Embedder>)], &ctl, false).remove(0).1;
        // Two calls at the least.
        let texts = vec!["x".repeat(3 << 20); 4];
        let e = engram_graph::with_cancel(Some(Arc::clone(&ends.flag)), || own.embed(&texts, None))
            .expect_err("a batch was asked for to its end for a statement that had ended");
        assert!(e.to_string().contains("was ended"), "{e}");
        assert_eq!(ends.calls.load(Ordering::SeqCst), 1, "a call was made after the statement had ended");
        ctl.stop();
        assert!(ctl.join(Duration::from_secs(20)).is_empty());
    }

    /// Every thread there may be is taken: a call that waits its turn when its
    /// statement ends is taken back. It is never made, and counts as no lost one.
    #[test]
    fn a_call_that_waits_its_turn_goes_with_its_statement() {
        let ctl = Control::new();
        let held = Arc::new(Held::default());
        let own = installed(&[("p".to_string(), Arc::clone(&held) as Arc<dyn Embedder>)], &ctl, false).remove(0).1;
        std::thread::scope(|s| {
            for _ in 0..MOST_CALLS {
                s.spawn(|| own.embed(&["a".to_string()], None).expect("answered in the end"));
            }
            until("every thread is taken", || held.running.load(Ordering::SeqCst) == MOST_CALLS);
            let mut refusals = Vec::new();
            for _ in 0..=MOST_LOST {
                let began = Instant::now();
                refusals.push(ask_and_leave(&own, || began.elapsed() > Duration::from_millis(50)));
            }
            // Let go before anything is asserted, or a failure would wait here.
            held.go.store(true, Ordering::SeqCst);
            for refused in refusals {
                let e = refused.expect_err("its statement was ended");
                assert!(e.to_string().contains("was ended while it waited"), "a call that never ran is a lost one: {e}");
            }
        });
        ctl.stop();
        assert!(ctl.join(Duration::from_secs(20)).is_empty());
        assert_eq!(held.called.load(Ordering::SeqCst), MOST_CALLS, "a call was made that nobody waited for");
    }

    /// Panics once it is let go.
    #[derive(Default)]
    struct Falls {
        go: AtomicBool,
        running: AtomicUsize,
    }

    impl Embedder for Falls {
        fn embed(&self, _texts: &[String], _space: Option<&str>) -> Result<Embedded, EmbedError> {
            self.running.fetch_add(1, Ordering::SeqCst);
            while !self.go.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(1));
            }
            panic!("the function fell")
        }
    }

    #[test]
    fn a_lost_call_that_panics_is_lost_no_longer() {
        let ctl = Control::new();
        let falls = Arc::new(Falls::default());
        let own = installed(&[("p".to_string(), Arc::clone(&falls) as Arc<dyn Embedder>)], &ctl, false).remove(0).1;
        for n in 1..=MOST_LOST {
            ask_and_leave(&own, || falls.running.load(Ordering::SeqCst) == n).expect_err("its statement was ended");
        }
        let began = Instant::now();
        let e = ask_and_leave(&own, || began.elapsed() > Duration::from_secs(1)).expect_err("one more is refused");
        assert!(e.to_string().contains("is not called again"), "THE CONTROL: they count as lost: {e}");
        falls.go.store(true, Ordering::SeqCst);
        until("a call after they panicked", || {
            own.embed(&["a".to_string()], None).is_err_and(|e| e.to_string().contains("panicked"))
        });
        ctl.stop();
        assert!(ctl.join(Duration::from_secs(20)).is_empty());
    }

    #[test]
    fn past_so_many_bytes_of_lost_calls_a_function_is_not_called() {
        let ctl = Control::new();
        let held = Arc::new(Held::default());
        let own = installed(&[("p".to_string(), Arc::clone(&held) as Arc<dyn Embedder>)], &ctl, false)
            .remove(0)
            .1;
        // One text of the whole bound, lost.
        let flag = Arc::new(AtomicBool::new(false));
        let long = ["x".repeat(MOST_LOST_BYTES as usize)];
        std::thread::scope(|s| {
            let (stop, held) = (Arc::clone(&flag), Arc::clone(&held));
            s.spawn(move || {
                until("the call runs", || held.running.load(Ordering::SeqCst) == 1);
                stop.store(true, Ordering::SeqCst);
            });
            engram_graph::with_cancel(Some(flag), || own.embed(&long, None)).expect_err("its statement was ended");
        });
        let began = Instant::now();
        let e = ask_and_leave(&own, || began.elapsed() > Duration::from_secs(1)).expect_err("one more is refused");
        assert!(e.to_string().contains("64 MiB"), "a call past what lost ones may hold: {e}");
        held.go.store(true, Ordering::SeqCst);
        until("a call after it returned", || own.embed(&["a".to_string()], None).is_ok());
        ctl.stop();
        assert!(ctl.join(Duration::from_secs(20)).is_empty());
    }

    #[test]
    fn what_a_function_says_is_bounded_and_cut_between_characters() {
        assert_eq!(bounded("abc", 8), "abc");
        assert_eq!(bounded("aéb", 2), "a");
        assert_eq!(bounded("aéb", 3), "aé");
    }
}
