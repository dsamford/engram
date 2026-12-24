//! The host's log callback, and the thread that calls it.
//!
//! # Why a thread
//!
//! The database writes a log line on whatever thread decided it — an engine
//! worker in the middle of a commit, the flusher, the maintenance thread.
//! Calling a host's function pointer from there would run the host's code on
//! an engine thread, for as long as the host liked, under whatever the host
//! chose to take: a callback that logs through a runtime with a global lock,
//! or that calls back into the library, would stall a commit or deadlock it.
//!
//! So a line is never delivered where it is written. The sink the engine
//! sees does one thing — `try_send` into a bounded queue — and returns. One
//! thread this library owns takes lines off the queue and calls the host,
//! with no engine lock anywhere near it.
//!
//! # Every line is delivered or counted
//!
//! The queue is bounded because the alternative is unbounded memory behind a
//! slow callback. When it is full the line is DROPPED — the engine is never
//! made to wait for a host's logger — and the drop is counted, where the
//! host can read it (`ENGRAM_COUNTER_LOG_LINES_DROPPED`). A log that lost
//! lines and says how many is a log; one that silently blocked the database
//! is an outage.
//!
//! "Counted" is held to by construction rather than by remembering to count
//! at each place a line can be lost. A [`Line`] counts ITSELF as dropped
//! when it is destroyed without having been handed to the host — refused by
//! a full queue, sent to a pump that had gone, or still queued behind the
//! message that stops the pump. There is no path on which a line vanishes
//! and the counter does not move.
//!
//! # Removing the callback
//!
//! Returns only once the pump has stopped: after it, the host's function is
//! not running and will not be called again, so the host may free whatever
//! its `user` pointer names. The one caller that cannot be given that is the
//! callback itself, which would be waiting for itself; it is refused.
//!
//! # Replacing the callback
//!
//! The new callback's thread is started BEFORE the old callback is stopped.
//! Starting a thread is the one step of a replacement that can fail, and it
//! is taken while there is still something to fall back to: if it fails,
//! nothing was changed, and the callback that was installed still is. Once
//! it has succeeded nothing after it can fail.

use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};
use std::thread::{JoinHandle, ThreadId};

use engram::{Error, ErrorCode, LogLevel, LogSink};
use engram_observe::{counted, sometimes};

use super::consts;
use super::observe::counters;

/// How many lines may wait for the host's callback.
const QUEUE: usize = 1024;

/// Where the pump delivers a line: the host's function, as the ffi module
/// holds it.
pub(crate) trait Deliver: Send + 'static {
    /// One line. `line` has a NUL after it that its length does not count.
    fn deliver(&self, level: i32, line: &[u8]);
}

/// One line on its way to the host: its level, and its text with the NUL a
/// C program's `%s` wants after it.
///
/// Destroyed without having been delivered, it counts itself as dropped.
/// See the module documentation.
struct Line {
    level: i32,
    text: Vec<u8>,
    delivered: bool,
}

impl Line {
    fn new(level: i32, line: &str) -> Line {
        let mut text = Vec::with_capacity(line.len() + 1);
        text.extend_from_slice(line.as_bytes());
        text.push(0);
        Line {
            level,
            text,
            delivered: false,
        }
    }
}

impl Drop for Line {
    fn drop(&mut self) {
        if !self.delivered {
            counters::bump(&counters::LOG_LINES_DROPPED);
            counted!("capi.log lines dropped");
            sometimes!("capi.a log line was dropped");
        }
    }
}

enum Message {
    Line(Line),
    /// The callback is being removed: deliver nothing more.
    Stop,
}

/// What the engine writes a line to: the queue's sending end.
struct QueueSink {
    queue: SyncSender<Message>,
}

fn level_number(level: LogLevel) -> i32 {
    match level {
        LogLevel::Error => consts::ENGRAM_LOG_ERROR,
        LogLevel::Warn => consts::ENGRAM_LOG_WARN,
        LogLevel::Info => consts::ENGRAM_LOG_INFO,
        LogLevel::Debug => consts::ENGRAM_LOG_DEBUG,
    }
}

impl LogSink for QueueSink {
    fn log(&self, level: LogLevel, line: &str) {
        // Full, or the pump has gone: the line comes back in the error and
        // is destroyed here, undelivered — which is where it is counted.
        // Never waited on.
        if let Err(TrySendError::Full(refused) | TrySendError::Disconnected(refused)) =
            self.queue.try_send(Message::Line(Line::new(level_number(level), line)))
        {
            drop(refused);
        }
    }
}

struct Pump {
    queue: SyncSender<Message>,
    thread: JoinHandle<()>,
    id: ThreadId,
}

/// The pump that is running, if a callback is installed. Its mutex is held
/// across an install and a removal, so two of them cannot interleave — and
/// it is only ever TRIED: a removal holds it while it waits for the pump,
/// and a callback that asked for it meanwhile would be the pump waiting for
/// the thread that is waiting for the pump.
static PUMP: Mutex<Option<Pump>> = Mutex::new(None);

fn pump_slot() -> Result<MutexGuard<'static, Option<Pump>>, Error> {
    match PUMP.try_lock() {
        Ok(slot) => Ok(slot),
        Err(TryLockError::Poisoned(poisoned)) => Ok(poisoned.into_inner()),
        Err(TryLockError::WouldBlock) => {
            counters::bump(&counters::BUSY_REFUSALS);
            Err(Error::new(
                ErrorCode::Busy,
                "the log callback is being installed or removed by another call: nothing was done, and \
                 nothing waited",
            ))
        }
    }
}

fn pump(lines: Receiver<Message>, host: impl Deliver) {
    while let Ok(message) = lines.recv() {
        match message {
            Message::Line(mut line) => {
                let text = line.text.split_last().map_or(&[][..], |(_, text)| text);
                host.deliver(line.level, text);
                line.delivered = true;
            }
            Message::Stop => break,
        }
    }
    // The callback is being removed. A line can still be in the queue
    // behind the stop: its writer had already picked up the sink when the
    // sink was taken away. It is not delivered — the remover was promised
    // that — so it is taken off the queue here and destroyed, which counts
    // it. One written later still finds no pump and is counted where it is
    // refused.
    while let Ok(message) = lines.try_recv() {
        drop(message);
    }
}

fn level_of(min_level: i32) -> Result<LogLevel, Error> {
    match min_level {
        consts::ENGRAM_LOG_ERROR => Ok(LogLevel::Error),
        consts::ENGRAM_LOG_WARN => Ok(LogLevel::Warn),
        consts::ENGRAM_LOG_INFO => Ok(LogLevel::Info),
        consts::ENGRAM_LOG_DEBUG => Ok(LogLevel::Debug),
        other => Err(Error::new(
            ErrorCode::InvalidArgument,
            format!(
                "{other} is not a log level: ENGRAM_LOG_ERROR (0), ENGRAM_LOG_WARN (1), ENGRAM_LOG_INFO (2) or \
                 ENGRAM_LOG_DEBUG (3)"
            ),
        )),
    }
}

/// Refuse a caller that IS the callback: removing or replacing the pump
/// from the pump's own thread would wait for the call it is made from.
fn not_from_the_callback(running: &Option<Pump>) -> Result<(), Error> {
    if running.as_ref().is_some_and(|pump| pump.id == std::thread::current().id()) {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "the log callback cannot remove or replace itself: the call would wait for the callback it is \
             running in to return",
        ));
    }
    Ok(())
}

/// Stop the pump that is running, if one is, and wait for it. After this
/// the host's function is not running and will not be called. Cannot fail:
/// the one refusal a removal has ([`not_from_the_callback`]) is asked first.
fn stop(running: &mut Option<Pump>) {
    let Some(pump) = running.take() else {
        return;
    };
    // The engine goes back to standard error, and to keeping every line. A
    // writer that had already picked this sink up may still put a line in
    // the queue; the pump counts it.
    engram_observe::log::set_sink(None);
    engram_observe::log::set_min_level(LogLevel::Debug);
    // A BLOCKING send, and the only one: the remover waits for room, behind
    // the lines already queued, which are delivered first.
    let _ = pump.queue.send(Message::Stop);
    // An error here would mean the pump's thread panicked. That cannot be a
    // panic out of the host's callback: the callback is `extern "C"`, so a
    // Rust panic in it aborts the process at its own boundary, and anything
    // else that unwinds through it is undefined behaviour the header
    // forbids. It would be a panic in this module's own loop, and either
    // way the thread has ended, which is all a removal waits for.
    let _ = pump.thread.join();
}

#[cfg(test)]
static FAIL_THE_NEXT_START: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Start a pump's thread.
fn start(lines: Receiver<Message>, host: impl Deliver) -> Result<JoinHandle<()>, Error> {
    let not_started = |why: &str| {
        Error::new(
            ErrorCode::Internal,
            format!(
                "the log pump's thread could not be started: {why}. Nothing was changed: a callback that was \
                 installed still is"
            ),
        )
    };
    #[cfg(test)]
    if FAIL_THE_NEXT_START.swap(false, std::sync::atomic::Ordering::SeqCst) {
        return Err(not_started("a test asked for this start to fail"));
    }
    std::thread::Builder::new()
        .name("engram-log-pump".to_string())
        .spawn(move || pump(lines, host))
        .map_err(|e| not_started(&e.to_string()))
}

/// Install `host` as where the database's log lines go, with lines less
/// important than `min_level` dropped before they are rendered. A callback
/// already installed is removed, and waited for — once the new one's thread
/// has started: if it cannot be, the old callback stays installed.
pub(crate) fn install(host: impl Deliver, min_level: i32) -> Result<(), Error> {
    let level = level_of(min_level)?;
    let mut running = pump_slot()?;
    not_from_the_callback(&running)?;
    // The one step that can fail, taken while nothing has been changed.
    let (queue, lines) = sync_channel(QUEUE);
    let thread = start(lines, host)?;
    let id = thread.thread().id();
    stop(&mut running);
    engram_observe::log::set_min_level(level);
    engram_observe::log::set_sink(Some(Arc::new(QueueSink { queue: queue.clone() })));
    *running = Some(Pump { queue, thread, id });
    Ok(())
}

/// Remove the callback. Returns once it is not running and will not be
/// called again; the database's lines go back to standard error.
pub(crate) fn remove() -> Result<(), Error> {
    let mut running = pump_slot()?;
    not_from_the_callback(&running)?;
    stop(&mut running);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;
    use std::sync::mpsc::{Sender, channel};
    use std::time::Duration;

    /// The pump and the drop counter are the process's: the tests here take
    /// turns.
    static TURN: Mutex<()> = Mutex::new(());

    /// What marks a line as one of these tests' own: other tests in this
    /// binary open databases, and a database logs.
    const MARK: &str = "safe::log::tests: ";

    /// A host that passes the tests' own lines to a channel.
    struct Recorder(Sender<(i32, String)>, &'static str);

    impl Deliver for Recorder {
        fn deliver(&self, level: i32, line: &[u8]) {
            let text = String::from_utf8_lossy(line);
            if let Some(own) = text.strip_prefix(MARK) {
                let _ = self.0.send((level, format!("{}: {own}", self.1)));
            }
        }
    }

    fn dropped() -> u64 {
        counters::LOG_LINES_DROPPED.load(Ordering::Relaxed)
    }

    /// What guards "every line is delivered or counted": a line that
    /// reached the queue behind the message that stops the pump is not
    /// delivered — the remover was promised no more calls — and IS counted.
    #[test]
    fn a_line_queued_behind_the_stop_is_not_delivered_and_is_counted() {
        let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
        let (queue, lines) = sync_channel(QUEUE);
        let (seen, received) = channel();
        let line = |text: &str| Message::Line(Line::new(consts::ENGRAM_LOG_INFO, &format!("{MARK}{text}")));
        for message in [line("before the stop"), Message::Stop, line("behind it"), line("and another")] {
            assert!(queue.try_send(message).is_ok(), "the queue has room");
        }
        let before = dropped();

        // The pump, run here: it returns when it meets the stop.
        pump(lines, Recorder(seen, "host"));

        let delivered: Vec<(i32, String)> = received.try_iter().collect();
        assert_eq!(delivered, [(consts::ENGRAM_LOG_INFO, "host: before the stop".to_string())]);
        assert_eq!(
            dropped() - before,
            2,
            "two lines were queued behind the stop: neither was delivered, and each is counted"
        );
        // One written after the pump has gone is counted where it is
        // refused.
        QueueSink { queue }.log(LogLevel::Info, "after the pump has gone");
        assert_eq!(dropped() - before, 3);
    }

    /// A line the queue has no room for is counted, once.
    #[test]
    fn a_line_a_full_queue_refuses_is_counted_once() {
        let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
        let (queue, lines) = sync_channel(1);
        let sink = QueueSink { queue };
        let before = dropped();
        sink.log(LogLevel::Info, "takes the one place");
        sink.log(LogLevel::Info, "has none");
        assert_eq!(dropped() - before, 1, "the refused line, and only it");
        // The line that was queued is delivered, and is not counted.
        let (seen, _received) = channel();
        drop(sink);
        pump(lines, Recorder(seen, "host"));
        assert_eq!(dropped() - before, 1, "a delivered line was counted as dropped");
    }

    /// What guards "a callback that cannot be started leaves the installed
    /// one in place": the replacement's thread fails to start, the install
    /// says so, and the callback that was there still receives lines.
    #[test]
    fn a_callback_that_cannot_be_started_leaves_the_installed_one_in_place() {
        let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
        let (seen, received) = channel();
        install(Recorder(seen.clone(), "first"), consts::ENGRAM_LOG_DEBUG).expect("the first callback");

        FAIL_THE_NEXT_START.store(true, Ordering::SeqCst);
        let refused = install(Recorder(seen.clone(), "second"), consts::ENGRAM_LOG_DEBUG);
        let e = refused.expect_err("its thread could not be started");
        assert_eq!(e.code(), ErrorCode::Internal);
        assert!(e.message().contains("still is"), "{}", e.message());

        // The first is still the callback: a line written now reaches it.
        engram_observe::log::line(LogLevel::Warn, format_args!("{MARK}after the failed replacement"));
        let got = received.recv_timeout(Duration::from_secs(10));
        assert_eq!(
            got.ok(),
            Some((consts::ENGRAM_LOG_WARN, "first: after the failed replacement".to_string())),
            "the callback that was installed was removed by a replacement that failed"
        );

        // And a replacement that can start takes over from it.
        install(Recorder(seen, "second"), consts::ENGRAM_LOG_DEBUG).expect("the second callback");
        engram_observe::log::line(LogLevel::Warn, format_args!("{MARK}after the replacement"));
        assert_eq!(
            received.recv_timeout(Duration::from_secs(10)).ok(),
            Some((consts::ENGRAM_LOG_WARN, "second: after the replacement".to_string()))
        );
        remove().expect("removed");
        remove().expect("removing nothing is nothing");
    }
}
