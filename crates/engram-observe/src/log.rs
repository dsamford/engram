//! Where an operator's log line goes, when the process is not the server's.
//!
//! # Why this exists
//!
//! Every diagnostic this workspace writes — a boot notice, a weakened
//! default, a compaction's timing, a refused connection — was an `eprintln!`.
//! That is the right destination for a server binary, whose stderr is its
//! log, and the wrong one for a library: an application that embeds the
//! database owns its own stderr, and a database that writes there cannot be
//! routed, filtered or silenced by the program it is part of.
//!
//! So a line goes through [`line()`] instead. With no sink installed it is
//! written to stderr as `eprintln!` wrote it, and with one installed
//! ([`set_sink`]) it is handed to the sink and stderr is left alone. Either
//! way it is ONE line ([`one_line`], ledger L-1999): a control character its
//! arguments carried is written as its escape, so no name a client chose can
//! start a line of its own, whatever path it took to the line. What is meant
//! to span lines says so ([`block`]).
//!
//! # What a line may carry
//!
//! The rules the print macros were held to still hold, because
//! [`log_line!`](crate::log_line) is on the same list the hygiene gate
//! scans: a statement reaches a log only by its shape, a client's text
//! ([`ClientText`](crate::ClientText)) only escaped, and no secret type can
//! be formatted at all. The sink sees the rendered line and nothing else.
//!
//! # Cost
//!
//! No line is written on a per-row path. A line is rendered once, and copied
//! again only when it holds a control character; the check for a sink is a
//! single relaxed load.
//!
//! # Scope
//!
//! The sink is the PROCESS's, like the counters: a line's call site does not
//! know which database it is speaking for, and the lines that matter to an
//! operator name their subject themselves. Two databases in one process
//! share it.

use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, RwLock};

/// How much a line matters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// The database cannot go on as it was: a durability failure, a refused
    /// boot.
    Error = 0,
    /// Something an operator should act on, and the database goes on.
    Warn = 1,
    /// What the database did or decided: the default.
    Info = 2,
    /// Diagnostics an operator switched on.
    Debug = 3,
}

impl Level {
    /// The level's name, as a sink would print it.
    pub fn name(self) -> &'static str {
        match self {
            Level::Error => "error",
            Level::Warn => "warn",
            Level::Info => "info",
            Level::Debug => "debug",
        }
    }
}

/// Where lines go when a program does not want them on stderr.
///
/// Called on whatever thread wrote the line, with no lock of the engine's
/// held. An implementation must not call back into the database.
pub trait LogSink: Send + Sync {
    /// One rendered line, without its trailing newline.
    fn log(&self, level: Level, line: &str);
}

static INSTALLED: AtomicBool = AtomicBool::new(false);
static MIN_LEVEL: AtomicU8 = AtomicU8::new(Level::Debug as u8);
static SINK: RwLock<Option<Arc<dyn LogSink>>> = RwLock::new(None);

/// How many lines a sink has been handed, for a test or an A/B arm to prove
/// the sink was in circuit rather than assume it.
pub static LINES_TO_SINK: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Install `sink` for the whole process, or with `None` put lines back on
/// stderr. Returns the sink it replaced.
pub fn set_sink(sink: Option<Arc<dyn LogSink>>) -> Option<Arc<dyn LogSink>> {
    let mut slot = SINK.write().unwrap_or_else(|e| e.into_inner());
    INSTALLED.store(sink.is_some(), Ordering::Release);
    std::mem::replace(&mut *slot, sink)
}

/// Lines less important than `level` are dropped before they are rendered.
/// The default keeps everything.
pub fn set_min_level(level: Level) {
    MIN_LEVEL.store(level as u8, Ordering::Release);
}

/// Whether a line at `level` would be written. One relaxed load.
pub fn enabled(level: Level) -> bool {
    level as u8 <= MIN_LEVEL.load(Ordering::Relaxed)
}

/// Write one line: to the installed sink, or to stderr when there is none.
///
/// Takes `fmt::Arguments` so nothing is rendered for a line that is dropped.
/// What it writes is one physical line, [`one_line`]'s: a line feed or an
/// ESC sequence in an argument, a label's or a property's that reached it
/// by a path no site escaped, cannot forge or erase the line after it
/// (remediation gate G9, ledger L-1999).
pub fn line(level: Level, args: std::fmt::Arguments<'_>) {
    if !enabled(level) {
        return;
    }
    let rendered = std::fmt::format(args);
    let text = one_line(&rendered);
    if INSTALLED.load(Ordering::Relaxed) {
        let sink = SINK.read().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(sink) = sink {
            LINES_TO_SINK.fetch_add(1, Ordering::Relaxed);
            sink.log(level, &text);
            return;
        }
    }
    eprintln!("{text}");
}

/// `text` as one physical line: each character
/// [`escape_for_log`](crate::escape_for_log) writes as an escape — a control
/// (`\n`, `\r`, `\t`, ESC, DEL, C1) or one that reorders or breaks a line as
/// it is displayed — written the same way, and everything else, the
/// backslash included, as it is. The backslash is left alone so a line a
/// site escaped already, which holds no control, passes through unchanged;
/// a site that names a client's text still escapes it, which also makes its
/// backslashes unambiguous. Borrowed when there is nothing to escape.
pub fn one_line(text: &str) -> std::borrow::Cow<'_, str> {
    if !text.chars().any(crate::is_log_control) {
        return std::borrow::Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() + 16);
    for c in text.chars() {
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if crate::is_log_control(c) => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    std::borrow::Cow::Owned(out)
}

/// Write `text`, which spans lines on purpose and is the program's own,
/// never a client's — a command's usage — as one [`line()`] per line it
/// holds.
pub fn block(level: Level, text: &str) {
    for l in text.lines() {
        line(level, format_args!("{l}"));
    }
}

/// Write an informational line through [`line()`]. Takes what `eprintln!`
/// takes, and with no sink installed writes what `eprintln!` wrote.
#[macro_export]
macro_rules! log_line {
    ($($arg:tt)*) => {
        $crate::log::line($crate::log::Level::Info, ::std::format_args!($($arg)*))
    };
}

/// [`log_line!`] for a line an operator should act on, while the database
/// goes on: a refusal, a weakened default, a stall.
#[macro_export]
macro_rules! log_warn {
    ($($arg:tt)*) => {
        $crate::log::line($crate::log::Level::Warn, ::std::format_args!($($arg)*))
    };
}

/// [`log_line!`] for a failure the database cannot go on from as it was.
#[macro_export]
macro_rules! log_error {
    ($($arg:tt)*) => {
        $crate::log::line($crate::log::Level::Error, ::std::format_args!($($arg)*))
    };
}

/// [`log_line!`] for a diagnostic an operator switched on: a plan dump, a
/// trace, a phase timing.
#[macro_export]
macro_rules! log_debug {
    ($($arg:tt)*) => {
        $crate::log::line($crate::log::Level::Debug, ::std::format_args!($($arg)*))
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct Keep(Mutex<Vec<(Level, String)>>);
    impl LogSink for Keep {
        fn log(&self, level: Level, line: &str) {
            self.0
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push((level, line.to_string()));
        }
    }

    // One test, because the sink is the process's: two tests installing
    // their own would each see the other's lines.
    #[test]
    fn a_line_goes_to_the_sink_installed_and_back_to_stderr_when_it_is_removed() {
        let keep = Arc::new(Keep(Mutex::new(Vec::new())));
        let before = LINES_TO_SINK.load(Ordering::Relaxed);
        assert!(set_sink(Some(keep.clone())).is_none());
        crate::log_line!("compacted in {} ms", 12);
        line(Level::Error, format_args!("the WAL did not sync"));
        // One physical line, whatever its arguments carried (ledger L-1999):
        // a line feed, a carriage return, an ESC sequence and a line
        // separator written as escapes, a backslash as it was.
        crate::log_line!("label {} done", "x\r\n[engram-server] forged\u{1b}[2K\\y\u{2028}");
        // What spans lines on purpose, a line at a time.
        block(Level::Warn, "usage:\n  first\n  second");
        set_min_level(Level::Warn);
        crate::log_line!("dropped: below the minimum");
        set_min_level(Level::Debug);
        assert!(set_sink(None).is_some(), "the sink installed comes back");
        crate::log_line!("this one is stderr's");
        let got = keep.0.lock().unwrap_or_else(|e| e.into_inner()).clone();
        assert_eq!(
            got,
            vec![
                (Level::Info, "compacted in 12 ms".to_string()),
                (Level::Error, "the WAL did not sync".to_string()),
                (Level::Info, "label x\\r\\n[engram-server] forged\\u{1b}[2K\\y\\u{2028} done".to_string()),
                (Level::Warn, "usage:".to_string()),
                (Level::Warn, "  first".to_string()),
                (Level::Warn, "  second".to_string()),
            ],
            "a line reached the sink otherwise than as one escaped line, or a block otherwise than a line at a time"
        );
        assert_eq!(LINES_TO_SINK.load(Ordering::Relaxed) - before, 6);
    }
}
