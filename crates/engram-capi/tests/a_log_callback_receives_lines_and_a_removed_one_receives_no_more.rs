//! A log callback installed through the C ABI receives the database's lines
//! — on a thread of the library's own — and, once removed, is never called
//! again.
//!
//! # What this guards
//!
//! A callback into the host is the one place this library runs someone
//! else's code, and each property below is one a host relies on without
//! being able to check it:
//!
//! * **It is called off the engine's threads.** A line is written wherever
//!   it was decided — a worker mid-commit, the flusher. A callback run there
//!   could stall a commit for as long as the host's logger took. So lines
//!   are queued, and one thread of the library's delivers them.
//! * **A slow callback loses lines; it does not stall the database.** The
//!   queue is bounded. When it is full a line is dropped and counted. The
//!   test blocks the callback, writes far more lines than the queue holds,
//!   and requires both that the writer was never held up and that the drops
//!   were counted.
//! * **Removal is synchronous.** When the removing call returns, the
//!   callback is not running and never will again — so the host may free
//!   what `user` points to. The test removes the callback while it is
//!   inside a call and requires that the call had finished first.
//! * **The callback cannot remove itself**, because that removal would be
//!   waiting for itself. It is refused instead of deadlocked.
//!
//! The lines the test counts are ones it writes itself, through the sink the
//! database's own lines are written through (`engram_observe::log`), each
//! marked so that a line an engine thread happens to write meanwhile is not
//! mistaken for one of them. What a REMOVED callback must not receive is
//! any line at all, the database's included.
//!
//! The sink is the process's, so this is one test in a binary of its own.

// The test sleeps while it waits for another thread to act, which is what
// waiting for another thread is.
#![allow(unsafe_code, clippy::disallowed_methods)]

mod common;

use std::ffi::c_void;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::Duration;

use common::*;
use engram_observe::log::{Level, line};

/// What marks a line as one of the test's own.
const MARK: &str = "capi-log-test: ";

/// What the callback has been given, and the switches the test controls it
/// with.
struct Seen {
    /// The test's own lines, as they arrived.
    lines: Mutex<Vec<(i32, String)>>,
    /// How many of the test's own lines have been delivered.
    marked: AtomicU64,
    /// How many times the callback has been called at all.
    calls: AtomicU64,
    /// The name of the thread the callback last ran on.
    thread: Mutex<Option<String>>,
    /// While set, the callback blocks inside its call.
    hold: Mutex<bool>,
    released: Condvar,
    /// Whether a call is in progress right now.
    inside: AtomicBool,
    /// What the callback was told when it tried to remove itself.
    self_removal: AtomicI32,
    try_self_removal: AtomicBool,
}

static SEEN: Seen = Seen {
    lines: Mutex::new(Vec::new()),
    marked: AtomicU64::new(0),
    calls: AtomicU64::new(0),
    thread: Mutex::new(None),
    hold: Mutex::new(false),
    released: Condvar::new(),
    inside: AtomicBool::new(false),
    self_removal: AtomicI32::new(-1),
    try_self_removal: AtomicBool::new(false),
};

/// The token the test passes as `user`, to see it come back.
static USER: u8 = 0x5A;

unsafe extern "C" fn on_line(user: *mut c_void, level: i32, text: *const u8, len: usize) {
    SEEN.inside.store(true, Ordering::SeqCst);
    assert_eq!(user.cast_const().cast::<u8>(), &raw const USER, "`user` came back as it was given");
    // SAFETY: the library hands the callback `len` readable bytes with a NUL
    // after them, valid until the callback returns.
    let bytes = unsafe { std::slice::from_raw_parts(text, len + 1) };
    assert_eq!(bytes[len], 0, "a line has a NUL after it");
    let text = String::from_utf8_lossy(&bytes[..len]).into_owned();
    *SEEN.thread.lock().expect("thread") = std::thread::current().name().map(str::to_string);
    if SEEN.try_self_removal.swap(false, Ordering::SeqCst) {
        // SAFETY: a null callback and a null `user` are what removal takes.
        let status = unsafe { engram_log_set_callback(None, ptr::null_mut(), ENGRAM_LOG_DEBUG, ptr::null_mut()) };
        SEEN.self_removal.store(status, Ordering::SeqCst);
    }
    let mut held = SEEN.hold.lock().expect("hold");
    while *held {
        held = SEEN.released.wait(held).expect("released");
    }
    drop(held);
    SEEN.calls.fetch_add(1, Ordering::SeqCst);
    if let Some(own) = text.strip_prefix(MARK) {
        SEEN.lines.lock().expect("lines").push((level, own.to_string()));
        SEEN.marked.fetch_add(1, Ordering::SeqCst);
    }
    SEEN.inside.store(false, Ordering::SeqCst);
}

fn install(min_level: i32) -> Result<(), Failure> {
    // SAFETY: `on_line` may be called from any thread, and `USER` is a
    // static.
    checked(|e| unsafe {
        engram_log_set_callback(Some(on_line), (&raw const USER).cast_mut().cast::<c_void>(), min_level, e)
    })
}

fn remove() -> Result<(), Failure> {
    // SAFETY: a null callback and a null `user` are what removal takes.
    checked(|e| unsafe { engram_log_set_callback(None, ptr::null_mut(), ENGRAM_LOG_DEBUG, e) })
}

/// Write one of the test's own lines, as the database writes its own.
fn write(level: Level, text: &str) {
    line(level, format_args!("{MARK}{text}"));
}

fn marked() -> u64 {
    SEEN.marked.load(Ordering::SeqCst)
}

/// Wait until `count` of the test's own lines have been delivered in all.
fn delivered(count: u64) {
    for _ in 0..1000 {
        if marked() >= count {
            return;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    panic!("{} of the test's lines were delivered, and {count} were expected", marked());
}

fn lines() -> Vec<(i32, String)> {
    SEEN.lines.lock().expect("lines").clone()
}

#[test]
fn a_log_callback_receives_lines_and_a_removed_one_receives_no_more() {
    assert_eq!(install(9).expect_err("no such level").code, code(ErrorCode::InvalidArgument));
    install(ENGRAM_LOG_DEBUG).expect("the callback is installed");
    let db = open_memory();

    // Lines arrive: whole, in order, each with its level — on the library's
    // own thread, not the one that wrote them — and each one line, a control
    // character it was written with, the NUL here, as its escape (ledger
    // L-1999), so a host's `%s` prints all of it.
    write(Level::Warn, "a warning, with a \0 in it");
    write(Level::Info, "then an informational line");
    write(Level::Error, "then an error");
    write(Level::Debug, "then a diagnostic");
    delivered(4);
    assert_eq!(
        lines(),
        [
            (ENGRAM_LOG_WARN, "a warning, with a \\u{0} in it".to_string()),
            (ENGRAM_LOG_INFO, "then an informational line".to_string()),
            (ENGRAM_LOG_ERROR, "then an error".to_string()),
            (ENGRAM_LOG_DEBUG, "then a diagnostic".to_string()),
        ]
    );
    assert_eq!(
        SEEN.thread.lock().expect("thread").as_deref(),
        Some("engram-log-pump"),
        "the callback runs on the library's own thread, not an engine's and not the caller's"
    );

    // The callback cannot remove itself: refused, not deadlocked.
    SEEN.try_self_removal.store(true, Ordering::SeqCst);
    write(Level::Info, "the line that tries");
    delivered(5);
    assert_eq!(
        SEEN.self_removal.load(Ordering::SeqCst),
        code(ErrorCode::InvalidArgument),
        "a callback that removes itself would wait for itself"
    );
    // It was refused, so it is still installed.
    write(Level::Info, "still installed");
    delivered(6);

    // A minimum level: lines below it are dropped before they are made.
    install(ENGRAM_LOG_WARN).expect("installed again, at a higher level");
    write(Level::Info, "informational: below the minimum");
    write(Level::Error, "an error: above it");
    delivered(7);
    assert_eq!(lines().last(), Some(&(ENGRAM_LOG_ERROR, "an error: above it".to_string())));
    assert_eq!(marked(), 7, "a line below the minimum was delivered");
    install(ENGRAM_LOG_DEBUG).expect("and back");

    // A slow callback: lines are dropped and counted, and nobody waits.
    let dropped_before = counter(ENGRAM_COUNTER_LOG_LINES_DROPPED);
    *SEEN.hold.lock().expect("hold") = true;
    for i in 0..5000 {
        // If the writer were made to wait for the callback, this loop would
        // never end: the callback is held until after it.
        write(Level::Info, &format!("flood {i}"));
    }
    let dropped = counter(ENGRAM_COUNTER_LOG_LINES_DROPPED) - dropped_before;
    assert!(
        dropped >= 3000,
        "5000 lines were written into a queue of about a thousand behind a blocked callback, and only {dropped} \
         were dropped"
    );
    *SEEN.hold.lock().expect("hold") = false;
    SEEN.released.notify_all();
    delivered(7 + 5000u64.saturating_sub(dropped));
    let flooded = lines().iter().filter(|(_, text)| text.starts_with("flood ")).count() as u64;
    assert!(
        flooded < 5000 && flooded + dropped >= 5000,
        "every line was delivered or counted as dropped: {flooded} delivered, {dropped} dropped"
    );
    // The first line was delivered: the queue drops what does not fit, not
    // what was already in it.
    assert!(lines().contains(&(ENGRAM_LOG_INFO, "flood 0".to_string())));

    // Removal waits for a call in progress, and nothing arrives after it.
    let before = marked();
    *SEEN.hold.lock().expect("hold") = true;
    write(Level::Info, "the line in flight");
    for _ in 0..1000 {
        if SEEN.inside.load(Ordering::SeqCst) {
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(SEEN.inside.load(Ordering::SeqCst), "the callback never started on the line in flight");
    std::thread::scope(|scope| {
        let remover = scope.spawn(|| {
            remove().expect("the callback is removed");
            // The promise: by the time removal returns, no call is running.
            assert!(
                !SEEN.inside.load(Ordering::SeqCst),
                "removal returned while the callback was still running"
            );
        });
        std::thread::sleep(Duration::from_millis(150));
        assert!(!remover.is_finished(), "removal returned without waiting for the call in flight");
        *SEEN.hold.lock().expect("hold") = false;
        SEEN.released.notify_all();
    });
    assert_eq!(marked(), before + 1, "the line in flight was delivered");

    // Removed: no line reaches it — the test's, or the database's own as it
    // runs a statement, closes, and another opens.
    let calls_at_removal = SEEN.calls.load(Ordering::SeqCst);
    write(Level::Error, "written after the removal: this one goes to standard error");
    let s = session(db).expect("a session");
    exec(s, "CREATE (:Quiet)").expect("a statement");
    assert_eq!(close_session(s), 0);
    close(db).expect("the database closes");
    let other = open_memory();
    close(other).expect("another opens and closes");
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(
        SEEN.calls.load(Ordering::SeqCst),
        calls_at_removal,
        "a removed callback was called again"
    );

    // Removing what is not installed is nothing, and succeeds.
    remove().expect("removing nothing");
    assert_eq!(live_handles(), 0);
}
