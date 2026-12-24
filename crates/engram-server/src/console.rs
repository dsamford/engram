//! Windows' console events that end the process: its console window closed,
//! its user logging off, the machine shutting down (R4 audit-ops). Windows
//! ends the process as soon as a handler of one of these returns — or, if
//! none returns, about five seconds on — so a stop that only sets a flag, as
//! the termination signals' does, is cut off before the audit trail publishes
//! its last beacon, and up to `beacon_interval_secs` of the chain is left
//! unattested.
//!
//! The handler registered here does no work of its own: for one of those
//! three events it asks for the same stop the signals ask for, and holds the
//! process until the stop thread says the audit trails are closed, or until
//! Windows' deadline. Ctrl-C and Ctrl-Break are left to the C runtime, which
//! raises SIGINT and SIGBREAK for the signal path, and the process lives on
//! until that stop ends it.
//!
//! Run as a Windows service, the handler passes every event on and asks for
//! no stop: a service has no console to close, Windows sends its process a
//! logoff whenever any user logs off the machine, and its shutdown comes as a
//! service control, whose stop tells the service control manager what it
//! does (`service.rs`).
//!
//! # Why `unsafe` is written here
//!
//! Registering the handler is a foreign call, and a foreign call is `unsafe`.
//! So this file is the one place in this crate that `unsafe` may appear,
//! compiled only on Windows, and `cargo xtask unsafe-fence` holds it to that:
//! it declares no foreign interface of its own (the call is `windows-sys`'s),
//! lays out no type, and defines one function with the system's calling
//! convention — the handler Windows calls. It is waived by exactly one
//! attribute, on `mod console` in the crate root. Every block says why its
//! call is sound, and `clippy::undocumented_unsafe_blocks` refuses one that
//! does not.

#![deny(clippy::undocumented_unsafe_blocks)]

use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use windows_sys::Win32::System::Console::{
    CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT, SetConsoleCtrlHandler,
};
use windows_sys::core::BOOL;

/// How long Windows waits on a handler of an event that ends the process
/// before it ends the process anyway: five seconds for a console close.
pub(crate) const OS_DEADLINE: Duration = Duration::from_secs(5);

/// How long the stop a console event asks for may take to close every audit
/// trail: inside [`OS_DEADLINE`], with room for the stop thread to see the
/// ask (it looks every 100 ms) and for the process to exit.
pub(crate) const CONSOLE_STOP_WITHIN: Duration = Duration::from_secs(4);

/// Whether console event `event` ends the process, so its handler must hold
/// the process until the stop has beaconed the chain: a console close, a
/// logoff or a shutdown. Ctrl-C and Ctrl-Break do not end it here.
///
/// Nor does any event end a process run as a Windows service (`service`):
/// Windows sends a service's process a logoff whenever any user logs off the
/// machine, naming none, and the service goes on serving; its shutdown comes
/// as a service control as well, whose stop tells the service control manager
/// it is pending and then that the service has stopped (`crate::service`);
/// and it has no console to close. Each is passed on, as a service that
/// registers no handler has it passed on, and the process is not ended.
fn ends_the_process(event: u32, service: bool) -> bool {
    !service && matches!(event, CTRL_CLOSE_EVENT | CTRL_LOGOFF_EVENT | CTRL_SHUTDOWN_EVENT)
}

/// A stop asked for by a console event: asked by the handler, on the thread
/// Windows runs it on, and carried out by the stop thread.
pub(crate) struct ConsoleStop {
    /// The flag the termination signals set too, which the stop thread
    /// watches.
    asked: Arc<AtomicBool>,
    /// Whether an event that ends the process asked.
    ending: AtomicBool,
    /// Whether the process runs as a Windows service ([`ends_the_process`]).
    service: bool,
    /// Whether the stop has closed the audit trails; the handler waits on it.
    done: Mutex<bool>,
    wake: Condvar,
}

impl ConsoleStop {
    /// A stop that sets `asked` when an event that ends the process comes.
    pub(crate) fn new(asked: Arc<AtomicBool>) -> ConsoleStop {
        ConsoleStop {
            asked,
            ending: AtomicBool::new(false),
            service: false,
            done: Mutex::new(false),
            wake: Condvar::new(),
        }
    }

    /// [`ConsoleStop::new`], for a process run as a Windows service
    /// (`crate::service`), whose stops come as service controls.
    pub(crate) fn for_a_service(asked: Arc<AtomicBool>) -> ConsoleStop {
        ConsoleStop {
            service: true,
            ..ConsoleStop::new(asked)
        }
    }

    /// The handler's part, for console event `event`: `false` for one the
    /// signal path takes; for one that ends the process, ask for the stop and
    /// wait until it is done or `within` has passed, then `true` — and
    /// Windows ends the process. No I/O: a flag, and a wait.
    pub(crate) fn on_event(&self, event: u32, within: Duration) -> bool {
        if !ends_the_process(event, self.service) {
            return false;
        }
        // `ending` before `asked`, so the stop thread that sees the ask
        // sees whose it is.
        self.ending.store(true, SeqCst);
        self.asked.store(true, SeqCst);
        let deadline = Instant::now() + within;
        let mut done = self.done.lock().unwrap_or_else(|e| e.into_inner());
        while !*done {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            done = self.wake.wait_timeout(done, left).unwrap_or_else(|e| e.into_inner()).0;
        }
        true
    }

    /// The stop thread's part, once a stop is asked: when an event that ends
    /// the process asked for it, `close` the audit trails and let the
    /// handler return, handing back what `close` said; `None` when the stop
    /// is a signal's. The server's `close` ends the process itself, with
    /// the stop's status, before the handler hears.
    pub(crate) fn carry_out<T>(&self, close: impl FnOnce() -> T) -> Option<T> {
        if !self.ending.load(SeqCst) {
            return None;
        }
        let closed = close();
        *self.done.lock().unwrap_or_else(|e| e.into_inner()) = true;
        self.wake.notify_all();
        Some(closed)
    }
}

/// The process's console stop, once [`register`] has run.
static STOP: OnceLock<ConsoleStop> = OnceLock::new();

/// Have the console events that end the process ask for the stop `asked`
/// starts, and hold the process until [`ConsoleStop::carry_out`] has closed
/// the audit trails or [`OS_DEADLINE`] has passed — none of them, in a
/// process run as a Windows `service` ([`ends_the_process`]). Once per
/// process.
pub(crate) fn register(asked: Arc<AtomicBool>, service: bool) -> std::io::Result<()> {
    let stop = if service {
        ConsoleStop::for_a_service(asked)
    } else {
        ConsoleStop::new(asked)
    };
    if STOP.set(stop).is_err() {
        return Ok(());
    }
    // SAFETY: `handler` has exactly the signature the routine takes, and as
    // a function it lives as long as the process; the call reads nothing
    // else and keeps nothing but that pointer.
    let registered = unsafe { SetConsoleCtrlHandler(Some(handler), 1) };
    if registered == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// The process's console stop, if [`register`] has run.
pub(crate) fn stop() -> Option<&'static ConsoleStop> {
    STOP.get()
}

/// What Windows calls, on a thread of its own, for each console event:
/// nonzero once the event is handled here, zero to pass it on.
extern "system" fn handler(event: u32) -> BOOL {
    match STOP.get() {
        Some(stop) if stop.on_event(event, OS_DEADLINE) => 1,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]

    use super::*;
    use engram_audit::{AuditEvent, BeaconStore, FileBeacons};
    use engram_key::Realm;
    use windows_sys::Win32::System::Console::{CTRL_BREAK_EVENT, CTRL_C_EVENT};

    /// Every console event that ends the process asks for the stop: a
    /// console close, a logoff and a shutdown, each taken here and held.
    /// Ctrl-C and Ctrl-Break are passed on, untouched: the C runtime raises
    /// them as SIGINT and SIGBREAK, and the signal path stops the process.
    #[test]
    fn every_console_event_that_ends_the_process_asks_for_a_stop() {
        for event in [CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT] {
            let asked = Arc::new(AtomicBool::new(false));
            let stop = ConsoleStop::new(Arc::clone(&asked));
            // Done already, so the handler's wait ends at once.
            assert_eq!(stop.carry_out(|| ()), None, "a stop nobody asked for was carried out");
            *stop.done.lock().expect("done") = true;
            assert!(stop.on_event(event, OS_DEADLINE), "console event {event} was not taken");
            assert!(asked.load(SeqCst), "console event {event} did not ask for a stop");
            assert_eq!(stop.carry_out(|| 7), Some(7), "the stop console event {event} asked for was not carried out");
        }
        for event in [CTRL_C_EVENT, CTRL_BREAK_EVENT] {
            let asked = Arc::new(AtomicBool::new(false));
            let stop = ConsoleStop::new(Arc::clone(&asked));
            assert!(!stop.on_event(event, OS_DEADLINE), "console event {event} was kept from the signal path");
            assert!(!asked.load(SeqCst), "console event {event} asked for the console's stop");
            assert_eq!(stop.carry_out(|| ()), None, "a signal's stop was carried out as the console's");
        }
    }

    /// Run as a service, no console event asks for a stop, and each is
    /// passed on. Windows sends a service's process a logoff whenever any
    /// user logs off the machine — an administrator ending a remote desktop
    /// session — naming none, and the service is not ending; its shutdown
    /// comes as a service control as well, which tells the service control
    /// manager the stop is pending. Taken here, a logoff stopped the
    /// service, and its exit, made past the manager, read to the manager as
    /// a crash to recover from.
    #[test]
    fn run_as_a_service_a_logoff_asks_for_no_stop() {
        for event in [CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT, CTRL_CLOSE_EVENT, CTRL_C_EVENT, CTRL_BREAK_EVENT] {
            let asked = Arc::new(AtomicBool::new(false));
            let stop = ConsoleStop::for_a_service(Arc::clone(&asked));
            *stop.done.lock().expect("done") = true;
            assert!(!stop.on_event(event, OS_DEADLINE), "console event {event} was taken from a service");
            assert!(!asked.load(SeqCst), "console event {event} asked a service to stop");
            assert_eq!(stop.carry_out(|| ()), None, "a service carried out a console event's stop");
        }
    }

    /// A console close ends the process when its handler returns, so the
    /// handler holds the process until the stop has beaconed the chain: its
    /// last records attested, as after a SIGTERM, inside Windows' deadline.
    /// The stop thread's part closes this test's own trail, where the
    /// server's closes every trail the process holds.
    #[test]
    fn a_console_close_is_mapped_to_a_stop_that_beacons_the_chain() {
        let dir = std::env::temp_dir().join(format!("engram-console-close-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let data = dir.join("data");
        let sec = crate::config::SecurityConfig {
            data_dir: Some(data.clone()),
            ..crate::config::SecurityConfig::default()
        };
        let place = sec.audit_place().expect("a trail beside the data directory");
        std::fs::create_dir_all(dir.join("data.keys")).expect("the keystore's directory");
        let ring = crate::audit::open_ring(&crate::at_rest::default_keys(&data), Some(&data)).expect("the keys");
        let boot = crate::audit::BootReport {
            source: sec.source_name(),
            digest: sec.digest(),
            weakened: Vec::new(),
        };
        let trail = crate::audit::start(&sec.audit, &place, ring, boot).expect("the trail");
        for i in 0..3 {
            trail
                .durable(Realm(3), None, Some(i), AuditEvent::tls_refused(), Duration::from_secs(5))
                .expect("durable");
        }

        // Read, never opened for writing: the trail is still running.
        let wal = place.dir.join("audit.wal");
        let chain_len = || {
            let scan = engram_log::Wal::scan_file(&wal).expect("read the chain");
            scan.anchor.first_seq + scan.entries.len() as u64
        };
        let latest = || FileBeacons::new(&place.beacons).latest().expect("the beacons").expect("a beacon");
        assert!(latest().len < chain_len(), "the chain's last records were attested before any stop");

        let asked = Arc::new(AtomicBool::new(false));
        let console = Arc::new(ConsoleStop::new(Arc::clone(&asked)));
        // The stop thread, as `stop_on_termination_signals` runs it.
        let stopper = {
            let (console, trail) = (Arc::clone(&console), trail.clone());
            std::thread::spawn(move || {
                let deadline = Instant::now() + Duration::from_secs(10);
                while !asked.load(SeqCst) && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(10));
                }
                console.carry_out(|| trail.stop(CONSOLE_STOP_WITHIN))
            })
        };
        let started = Instant::now();
        assert!(console.on_event(CTRL_CLOSE_EVENT, OS_DEADLINE), "a console close was not taken");
        let held = started.elapsed();
        // Windows ends the process here. Held until the beacon was out: the
        // latest attests the last record.
        let (attested, len) = (latest().len, chain_len());
        assert_eq!(
            stopper.join().expect("the stop thread"),
            Some(true),
            "the stop a console close asked for did not beacon the trail"
        );
        let _ = std::fs::remove_dir_all(&dir);
        assert!(held < OS_DEADLINE, "the handler held the process {held:?}, past Windows' deadline");
        assert_eq!(attested, len, "the handler returned with the chain's last records unattested");
    }
}
