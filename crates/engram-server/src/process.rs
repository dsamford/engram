//! The server binary's process: the database it serves, and the one way it
//! stops.
//!
//! # One stop, whatever asks for it
//!
//! Two things end a serving process: a termination signal (SIGTERM, which a
//! Kubernetes pod stop and `systemctl stop` send; SIGINT, Ctrl-C; on Windows
//! Ctrl-Break, and a service stop when it runs as a service,
//! [`run_as_service`]), and a write-ahead log that can no longer make anything
//! durable — the data's or the audit trail's. The second used to abort the
//! process where it stood, or, where a refused append was caught on a
//! worker, to leave it up refusing every write while it went on answering
//! reads: a process that passes a liveness probe and vouches for what a
//! restart will not have.
//!
//! Both now take the same path, [`serve_until_stopped`]'s:
//!
//! 1. nothing more is taken — a log that refused a write has the database
//!    answer nothing from that moment (its control is poisoned);
//! 2. the database stops as [`Host::shutdown`] stops one: every statement
//!    already given is answered (or, past [`STOP_GRACE`], cancelled), the
//!    WAL synced, its audit trail beaconed, every thread joined;
//! 3. every other audit trail the process started is closed
//!    ([`audit::close_every_trail`]);
//! 4. the data directory's lock is released — only once every thread that
//!    could write has joined. `std::process::exit` runs no destructors, so a
//!    process that exited holding it would leave its LOCK record behind, for
//!    the next start to take over as a holder that died (or, on a filesystem
//!    that keeps no file locks, to be refused by). A stop that could not join
//!    every thread keeps the lock, and says so: two writers on one log is the
//!    failure the lock exists for.
//!
//! The binary then exits with [`Stopped::exit_code`].

use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::Duration;

use engram_key::{Namespace, Realm};
use engram_store::Store;
use engram_store::dirlock::DirLock;

use crate::audit;
use crate::host::{Host, HostOptions, ShutdownReport};
use crate::ServerConfig;

/// The exit status of a stop that finished: every thread joined, the WAL
/// synced and every audit trail beaconed.
pub const EXIT_STOPPED: i32 = 0;

/// The exit status of a stop asked for by a signal that did not finish: a
/// thread still running, a closing sync refused, or an audit beacon that
/// was not confirmed in time.
pub const EXIT_STOP_INCOMPLETE: i32 = 1;

/// The exit status of a process stopped because a write-ahead log — the
/// data's or the audit trail's — refused a write: nothing after the refusal
/// was acknowledged, and a restart recovers what was durable.
pub const EXIT_LOG_REFUSED: i32 = 3;

/// How long a stop waits for the statements the database was already given
/// before it cancels what still runs. The rest of the stop is bounded too —
/// [`Host::shutdown`]'s wait for cancelled statements, and the audit trail's
/// ten seconds for its last beacon — so a stop ends inside the thirty
/// seconds a Kubernetes pod is given before it is killed.
pub const STOP_GRACE: Duration = Duration::from_secs(5);

/// Why the process was asked to stop, by whom first.
struct Asked {
    code: i32,
    why: String,
}

/// Run `main` as the Windows service the service control manager started
/// this process as (`--service`; the owner's decision of 2026-10-17, item
/// 40): the main thread is the manager's dispatcher's until the service has
/// stopped, and `main` runs again on the service's own thread, where
/// [`running_as_service`] is true. A service stop is then a stop like a
/// termination signal's (`stop_on_termination_signals`), and the binary
/// says the service has stopped ([`service_stopped`]) before it exits.
/// Refused by name where the manager did not start the process, and
/// anywhere but on Windows, where the platform's own service manager stops
/// the process with a termination signal.
pub fn run_as_service(main: fn() -> std::io::Result<()>) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        crate::service::run(main)
    }
    #[cfg(not(windows))]
    {
        let _ = main;
        Err(std::io::Error::other(
            "--service runs the server as a Windows service, and this is not Windows: run it under the \
             platform's own service manager (systemd, launchd), which stops it with a termination signal",
        ))
    }
}

/// Whether this process runs as a Windows service ([`run_as_service`]).
pub fn running_as_service() -> bool {
    #[cfg(windows)]
    {
        crate::service::running()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Say the Windows service this process runs as has stopped, with the
/// stop's exit status `code`: called just before the process exits, so the
/// service control manager hears the service stop rather than its process
/// end. Nothing in a process not run as a service.
pub fn service_stopped(code: i32) {
    #[cfg(windows)]
    crate::service::stopped(code);
    #[cfg(not(windows))]
    let _ = code;
}

/// The first stop asked for. Later asks are kept out: the first says why the
/// process ended.
static ASKED: Mutex<Option<Asked>> = Mutex::new(None);

/// Wakes [`serve_until_stopped`] when a stop is asked.
static WAKE: Condvar = Condvar::new();

/// Whether a database is served through [`serve_until_stopped`] — which
/// then does the stopping — rather than still booting toward it.
static SERVING: AtomicBool = AtomicBool::new(false);

/// Set as [`serve_until_stopped`] comes to the last phase of a stop, the next
/// start's range-index files: from then on the stop may take that much longer
/// ([`crate::signalled_stop_bound`]).
static WRITING_FILES: AtomicBool = AtomicBool::new(false);

/// Whether a stop has come to its last phase, everything before it done.
pub(crate) fn writing_files() -> bool {
    WRITING_FILES.load(Ordering::Acquire)
}

/// Ask the process to stop, for `why`, ending with `code` (one of the
/// `EXIT_*` constants). From any thread: the stop runs on the thread inside
/// [`serve_until_stopped`]. The first ask is the one kept.
pub fn ask_stop(code: i32, why: &str) {
    let mut asked = ASKED.lock().unwrap_or_else(|e| e.into_inner());
    if asked.is_none() {
        *asked = Some(Asked {
            code,
            why: why.to_string(),
        });
    }
    WAKE.notify_all();
}

/// The code the first stop was asked with ([`ask_stop`]), if one was.
#[cfg(windows)]
pub(crate) fn asked_code() -> Option<i32> {
    ASKED.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|a| a.code)
}

/// The status a console close, logoff or shutdown ends the process with,
/// once every audit trail was closed with `closed`: the code the stop was
/// first `asked` with when that is not an orderly stop's — a log's refusal
/// is [`EXIT_LOG_REFUSED`] however the process then ends — and otherwise
/// [`EXIT_STOP_INCOMPLETE`] unless every trail confirmed its last beacon:
/// those `closed` closed, and — `unconfirmed`, the stops of the process
/// that ended without one ([`audit::stops_unconfirmed`]) — every one closed
/// before it. A database's own stop that failed and was joined before the
/// console closed is in no list `closed` reads, and its process exited 0.
#[cfg(any(windows, test))]
pub(crate) fn console_exit_code(asked: Option<i32>, closed: &Result<usize, String>, unconfirmed: usize) -> i32 {
    match asked {
        Some(code) if code != EXIT_STOPPED => code,
        _ if closed.is_ok() && unconfirmed == 0 => EXIT_STOPPED,
        _ => EXIT_STOP_INCOMPLETE,
    }
}

/// Whether a database is served through [`serve_until_stopped`], so a stop
/// asked with [`ask_stop`] is carried out by it. `false` while the binary is
/// still checking its arguments or opening its store: a signal then ends the
/// process the old way, keeping the lock, since the open may be writing.
pub fn serving() -> bool {
    SERVING.load(Ordering::Acquire)
}

/// What a stop did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stopped {
    /// The code the stop was asked with.
    pub asked: i32,
    /// Why it was asked.
    pub why: String,
    /// What the database's shutdown did.
    pub report: ShutdownReport,
    /// Every other audit trail the process started: how many were closed
    /// and beaconed, or why one was not.
    pub trails: Result<usize, String>,
    /// Whether the directories' locks were released, every one of them.
    /// `false` when there was none, and when a thread that could write was
    /// still running.
    pub lock_released: bool,
}

impl Stopped {
    /// The status the process exits with: the code a log's refusal asked
    /// for; otherwise [`EXIT_STOPPED`] for a stop that finished and
    /// [`EXIT_STOP_INCOMPLETE`] for one that did not.
    pub fn exit_code(&self) -> i32 {
        if self.asked != EXIT_STOPPED {
            return self.asked;
        }
        if self.report.complete() && self.trails.is_ok() {
            EXIT_STOPPED
        } else {
            EXIT_STOP_INCOMPLETE
        }
    }
}

/// Let go of `locks`, the last taken first: a start that takes the data
/// directory's and then the log directory's finds both free, never the first
/// free and the second still held.
fn release(mut locks: Vec<DirLock>) {
    while let Some(l) = locks.pop() {
        drop(l);
    }
}

/// Keep `locks` until the process ends, which `exit` does without running
/// destructors: a thread that could write under them is still running.
fn keep(locks: Vec<DirLock>) {
    for l in locks {
        let _ = l.leak();
    }
}

/// Serve the database `make_store` opens on `listener`, with `cfg`, until a
/// stop is asked ([`ask_stop`]: a termination signal, or a write-ahead log
/// that refused a write), then stop it and release `locks` — the data
/// directory's, and a paged store's log directory's when its log is kept
/// apart — once nothing that could write is still running. Every lock is
/// kept or released together, on every path out: a log directory let go of
/// while a thread that could write its log still ran would admit a second
/// server to the same log.
///
/// The database is a [`Host`] started with `opts`. Once it has booted and
/// its listener accepts, this says `listening on` with the scheme and the
/// address, the line a script waits for; a boot that fails never says it.
/// Under
/// [`crate::control::FatalPolicy::Abort`] — the binary's — a durability
/// failure no longer aborts the process: it poisons the database, so nothing
/// more is answered, and asks this stop with [`EXIT_LOG_REFUSED`].
///
/// Returns once stopped; the caller exits with [`Stopped::exit_code`]. A
/// boot that fails returns its error, the locks released when nothing it
/// started is running, and kept when the error is a
/// [`crate::host::StartIncomplete`], or when the listener's serve failed and
/// the stop that followed could not join every thread: a thread it started
/// did not end, and may still write.
pub fn serve_until_stopped(
    listener: TcpListener,
    make_store: impl FnOnce() -> (Store, Realm, Namespace) + Send + 'static,
    cfg: ServerConfig,
    opts: HostOptions,
    locks: impl IntoIterator<Item = DirLock>,
) -> std::io::Result<Stopped> {
    let locks: Vec<DirLock> = locks.into_iter().collect();
    SERVING.store(true, Ordering::Release);
    // A boot that fails has stopped what it started (`Host::start`), so the
    // locks go with its error, as they do when this frame unwinds — unless
    // a thread it started would not end, which keeps them as a stop that
    // could not join one does.
    let host = match Host::start(make_store, cfg, opts) {
        Ok(h) => h,
        Err(e) => {
            if e.get_ref().is_some_and(|inner| inner.is::<crate::host::StartIncomplete>()) {
                keep(locks);
            } else {
                release(locks);
            }
            return Err(e);
        }
    };
    if host.control().fatal_policy() == crate::control::FatalPolicy::Abort {
        host.control().set_abort_by(|why: &str| ask_stop(EXIT_LOG_REFUSED, why));
    }
    let served = match host.serve(listener) {
        Ok(h) => h,
        Err(e) => {
            let report = host.shutdown(STOP_GRACE);
            if report.still_running.is_empty() {
                release(locks);
            } else {
                // Something that could write is still running: the locks are
                // kept, as at any stop that could not join it.
                keep(locks);
            }
            return Err(e);
        }
    };
    // Said only now, with the boot done and the accept loop started (ledger
    // L-1631): scripts and tests wait for this line and take the server to
    // be ready when it comes. Said right after the bind, it came before the
    // keys, the audit trail, the store and the TLS configuration were set
    // up, so a connection made on it waited in the listener's backlog, and a
    // boot refused after the bind had said it was listening.
    engram_observe::log_line!(
        "[engram-server] listening on {}://{}",
        if served.tls() { "bolt+s" } else { "bolt" },
        served.local_addr()
    );
    // Wait for the stop. The accept loop ends only with a stop; one that
    // ended without being asked is asked for here, so the process does not
    // go on serving no one.
    let (code, why) = {
        let mut asked = ASKED.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(a) = asked.as_ref() {
                break (a.code, a.why.clone());
            }
            if !served.accepting() {
                *asked = Some(Asked {
                    code: EXIT_STOP_INCOMPLETE,
                    why: "the listener stopped accepting connections".to_string(),
                });
                continue;
            }
            asked = WAKE
                .wait_timeout(asked, Duration::from_millis(500))
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    };
    engram_observe::log_line!(
        "[engram-server] stopping ({why}): the statements already given are answered, then the audit trail is closed"
    );
    // Kept with all the files below are made of, but as a Windows service,
    // which writes none.
    let report = if running_as_service() {
        host.shutdown(STOP_GRACE)
    } else {
        host.shutdown_for_index_files(STOP_GRACE)
    };
    let trails = audit::close_every_trail(crate::STOP_WITHIN);
    // The next start's range-index files (ledger L-2707), last: all that must
    // be durable is, so a kill from here on loses files and nothing else; and
    // the locks still held, so nobody opens the directory meanwhile. None where
    // something still runs, nor as a Windows service, whose manager was told
    // how long its stop takes before anything was known of these.
    if !running_as_service() {
        WRITING_FILES.store(true, Ordering::Release);
        let _ = host.write_index_files();
    }
    // Released only when nothing that could write is left: every engine
    // worker, the flusher, maintenance and the audit trail joined.
    let lock_released = if locks.is_empty() {
        false
    } else if report.still_running.is_empty() {
        release(locks);
        true
    } else {
        let held: Vec<String> = locks.iter().map(|l| l.path().display().to_string()).collect();
        engram_observe::log_warn!(
            "[engram-server] the data directory's lock is KEPT: {} still running after the stop ({}), and a \
             thread that could write must not have a second server start under it. Held until this process \
             ends: {}. The next start then takes each over by itself: nothing needs removing",
            report.still_running.len(),
            report.still_running.join(", "),
            held.join(" and ")
        );
        keep(locks);
        false
    };
    let stopped = Stopped {
        asked: code,
        why,
        report,
        trails,
        lock_released,
    };
    match (&stopped.trails, stopped.report.audit_beaconed) {
        (Err(e), _) => engram_observe::log_line!("[engram-server] stopped, but {e}"),
        (Ok(_), Some(false)) => {
            engram_observe::log_line!("[engram-server] stopped, but the audit trail did not confirm its last beacon")
        }
        (Ok(n), beaconed) => engram_observe::log_line!(
            "[engram-server] stopped: {} audit trail(s) made durable and beaconed",
            n + usize::from(beaconed == Some(true))
        ),
    }
    Ok(stopped)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A console close, logoff or shutdown ends the process with the code
    /// its stop was first asked with, when that is not an orderly stop's: a
    /// write-ahead log's refusal asks for [`EXIT_LOG_REFUSED`], the status
    /// the operations page promises, and the console's stop exited 0 or 1
    /// over it. And once a trail of the process has ended a stop without
    /// confirming its last beacon, it exits incomplete, though no trail is
    /// left to close: the database's own stop failed and was joined before
    /// the console closed, and the close of every trail found none.
    #[test]
    fn a_console_close_exits_with_the_code_its_stop_was_asked_with_and_never_0_after_an_unconfirmed_stop() {
        let closed: Result<usize, String> = Ok(0);
        let unclosed: Result<usize, String> = Err("1 of 1 audit trail(s) did not confirm a beacon".into());
        assert_eq!(
            console_exit_code(Some(EXIT_LOG_REFUSED), &closed, 0),
            EXIT_LOG_REFUSED,
            "a console close during a stop a log's refusal asked for lost its status"
        );
        assert_eq!(console_exit_code(Some(EXIT_LOG_REFUSED), &unclosed, 1), EXIT_LOG_REFUSED);
        assert_eq!(
            console_exit_code(Some(EXIT_STOPPED), &closed, 1),
            EXIT_STOP_INCOMPLETE,
            "a console close after a stop whose trail confirmed no beacon exited as if every trail had"
        );
        assert_eq!(console_exit_code(None, &closed, 1), EXIT_STOP_INCOMPLETE);
        // The control: an orderly stop whose trails all confirmed theirs, and
        // one whose close of them did not.
        assert_eq!(console_exit_code(Some(EXIT_STOPPED), &closed, 0), EXIT_STOPPED);
        assert_eq!(console_exit_code(None, &closed, 0), EXIT_STOPPED);
        assert_eq!(console_exit_code(None, &unclosed, 1), EXIT_STOP_INCOMPLETE);
    }
}
