//! Windows: the server run as a service (the owner's decision of 2026-10-17,
//! item 40). Started by the service control manager with `--service`, the
//! process hands its main thread to the manager's dispatcher, which runs the
//! server on the service's own thread and calls the control handler
//! registered here for each control the manager sends.
//!
//! A service stop — `sc stop`, the Services console, a shutdown of the
//! machine — is a stop like a termination signal's: the handler says the
//! stop is pending and how long it may take, and asks for the same stop the
//! signals ask for (`stop_on_termination_signals`). What the server was given
//! is answered, the write-ahead log synced, every audit trail made durable
//! and its last beacon published, every thread joined and the data
//! directory's lock released, and the service then says it has stopped,
//! with the stop's status. Run otherwise, a service stop ended the process
//! where it stood, as a kill does: the last beacon was never published, and
//! up to `beacon_interval_secs` of the chain could be cut from its end
//! unseen.
//!
//! # Why `unsafe` is written here
//!
//! Handing the main thread to the dispatcher, registering the handler and
//! saying the service's state are foreign calls, and a foreign call is
//! `unsafe`. So this file, as the console handler's is, is one of the places
//! in this crate that `unsafe` may appear, compiled only on Windows, and
//! `cargo xtask unsafe-fence` holds it to that: it declares no foreign
//! interface of its own (the calls are `windows-sys`'s), lays out no type,
//! and defines two functions with the system's calling convention — the
//! service's main, which the dispatcher calls, and the control handler. It
//! is waived by exactly one attribute, on `mod service` in the crate root.
//! Every block says why its call is sound, and
//! `clippy::undocumented_unsafe_blocks` refuses one that does not.

#![deny(clippy::undocumented_unsafe_blocks)]

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex, OnceLock};

use windows_sys::Win32::Foundation::{
    ERROR_CALL_NOT_IMPLEMENTED, ERROR_FAILED_SERVICE_CONTROLLER_CONNECT, ERROR_SERVICE_SPECIFIC_ERROR, NO_ERROR,
};
use windows_sys::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_PRESHUTDOWN, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP,
    SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_PRESHUTDOWN, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP,
    SERVICE_RUNNING, SERVICE_STATUS, SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_TABLE_ENTRYW,
    SERVICE_WIN32_OWN_PROCESS, SetServiceStatus, StartServiceCtrlDispatcherW,
};
use windows_sys::core::PWSTR;

/// The name the service is dispatched and its handler registered under. A
/// service of its own process is the only one its process runs, so the
/// manager reads neither name; each must still be a string.
const NAME: &str = "engram";

/// [`NAME`], as the manager reads strings: UTF-16, ending in a zero.
fn wide_name() -> Vec<u16> {
    NAME.encode_utf16().chain(std::iter::once(0)).collect()
}

/// What a service says to the manager: its state, and the wait it asks for.
pub(crate) type Report = Box<dyn Fn(State) + Send + Sync>;

/// A stop asked for by a service control: asked by the handler, on the
/// thread the manager calls it on, and carried out by the stop thread the
/// termination signals' flag wakes.
pub(crate) struct ServiceStop {
    /// The flag the termination signals set too, which the stop thread
    /// watches.
    asked: Arc<AtomicBool>,
    /// What the service says to the manager: its state, and the wait it
    /// asks for.
    report: Report,
}

/// What the service says to the service control manager.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum State {
    /// Serving, taking stops and shutdowns.
    Running,
    /// Stopping, within this many milliseconds.
    StopPending(u32),
    /// Stopped, with this exit status: told the manager as the service's
    /// own error ([`status_of`]).
    Stopped(u32),
}

impl ServiceStop {
    /// A stop that sets `asked` when the manager asks the service to stop,
    /// and says what it does through `report`.
    pub(crate) fn new(asked: Arc<AtomicBool>, report: Report) -> ServiceStop {
        ServiceStop { asked, report }
    }

    /// The handler's part, for service control `control`: what the handler
    /// answers the manager. A stop, a shutdown or the warning before one
    /// says the stop is pending, within the bound a signalled stop is held
    /// to, and asks for that stop; an interrogation is answered by the
    /// state last said; anything else is not taken. No I/O: a flag, and the
    /// state said.
    pub(crate) fn on_control(&self, control: u32) -> u32 {
        match control {
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN | SERVICE_CONTROL_PRESHUTDOWN => {
                let bound = u32::try_from(crate::SIGNALLED_STOP_BOUND.as_millis()).unwrap_or(u32::MAX);
                (self.report)(State::StopPending(bound));
                self.asked.store(true, SeqCst);
                NO_ERROR
            }
            SERVICE_CONTROL_INTERROGATE => NO_ERROR,
            _ => ERROR_CALL_NOT_IMPLEMENTED,
        }
    }
}

/// The process's service stop, once [`register`] has run.
static STOP: OnceLock<ServiceStop> = OnceLock::new();

/// A stop the manager asked for before [`register`] ran — while the server
/// read its arguments — given to the stop's flag when it does.
static ASKED_EARLY: AtomicBool = AtomicBool::new(false);

/// Have a service stop ask for the stop `asked` starts. Once per process; a
/// process not run as a service is never sent one.
pub(crate) fn register(asked: Arc<AtomicBool>) {
    // Registered first, then the early ask read: a handler that found no
    // stop registered says so first and then looks again, so one of the
    // two sees the other.
    let _ = STOP.set(ServiceStop::new(Arc::clone(&asked), Box::new(say)));
    if ASKED_EARLY.load(SeqCst) {
        asked.store(true, SeqCst);
    }
}

/// The handle the manager gave the service's handler, as an address: what
/// the service's state is said through. `0` until the service's main has
/// registered its handler, and in a process not run as a service.
static HANDLE: AtomicUsize = AtomicUsize::new(0);

/// Whether this process's main is the dispatcher's: its server runs as a
/// service.
static RUNNING: AtomicBool = AtomicBool::new(false);

/// The server's main, for the service's main to run.
static MAIN: OnceLock<fn() -> std::io::Result<()>> = OnceLock::new();

/// What the server's main returned, once the service's main has run it.
static RESULT: Mutex<Option<std::io::Result<()>>> = Mutex::new(None);

/// Run `main` as the service the service control manager started this
/// process as: the main thread is the dispatcher's until the service has
/// stopped, and `main` runs on the service's own thread. `Err` naming why
/// when the manager did not start it.
pub(crate) fn run(main: fn() -> std::io::Result<()>) -> std::io::Result<()> {
    let _ = MAIN.set(main);
    let mut name = wide_name();
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: std::ptr::null_mut(),
            lpServiceProc: None,
        },
    ];
    // SAFETY: `table` is the two entries the dispatcher reads — the service
    // and the zeroed one that ends the table — and lives, with the name it
    // points at, until the call returns, which is once the service has
    // stopped; `service_main` has exactly the signature the entry takes,
    // and as a function lives as long as the process.
    let dispatched = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    if dispatched == 0 {
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() == i32::try_from(ERROR_FAILED_SERVICE_CONTROLLER_CONNECT).ok() {
            return Err(std::io::Error::other(
                "--service runs the server as a Windows service, which only the service control manager starts: \
                 install it as one (sc.exe create, or New-Service) and start it there, or start the server without \
                 --service",
            ));
        }
        return Err(std::io::Error::other(format!(
            "the service control manager's dispatcher could not be started: {e}"
        )));
    }
    RESULT
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
        .unwrap_or_else(|| Err(std::io::Error::other("the service's main never ran the server")))
}

/// Whether this process runs as a service: its main is the dispatcher's.
pub(crate) fn running() -> bool {
    RUNNING.load(SeqCst)
}

/// Say the service has stopped, with the stop's exit code `code`, when this
/// process runs as one: before the process exits, so the manager hears the
/// service stop rather than its process end.
pub(crate) fn stopped(code: i32) {
    say(State::Stopped(u32::from_ne_bytes(code.to_ne_bytes())));
}

/// Say `state` to the manager, through the handle its handler was given;
/// nothing in a process not run as a service.
fn say(state: State) {
    let handle = HANDLE.load(SeqCst);
    if handle == 0 {
        return;
    }
    let status = status_of(state);
    // SAFETY: `handle` is the one the manager returned when the handler was
    // registered, kept as an address and never freed (the manager owns
    // it); `status` is a whole status, read for the call's length.
    let _ = unsafe { SetServiceStatus(handle as *mut core::ffi::c_void, &status) };
}

/// The status the manager is told for `state`. A stop's exit status is the
/// service's own error, not a Win32 one, which the manager would name by its
/// Win32 meaning: no error for a stop that finished (0), and otherwise
/// `ERROR_SERVICE_SPECIFIC_ERROR` carrying the status.
fn status_of(state: State) -> SERVICE_STATUS {
    let (current, accepted, wait) = match state {
        State::Running => (SERVICE_RUNNING, SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_PRESHUTDOWN, 0),
        State::StopPending(within) => (SERVICE_STOP_PENDING, 0, within),
        State::Stopped(_) => (SERVICE_STOPPED, 0, 0),
    };
    let (win32, own) = match state {
        State::Stopped(code) if code != 0 => (ERROR_SERVICE_SPECIFIC_ERROR, code),
        _ => (NO_ERROR, 0),
    };
    SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: current,
        dwControlsAccepted: accepted,
        dwWin32ExitCode: win32,
        dwServiceSpecificExitCode: own,
        dwCheckPoint: u32::from(matches!(state, State::StopPending(_))),
        dwWaitHint: wait,
    }
}

/// What the dispatcher calls, on the service's own thread: register the
/// handler, say the service runs, and run the server's main; then say it
/// has stopped, as its main's end says, when the main returns rather than
/// ends the process.
extern "system" fn service_main(_args: u32, _argv: *mut PWSTR) {
    RUNNING.store(true, SeqCst);
    let name = wide_name();
    // SAFETY: `name` is a string ending in a zero, read for the call's
    // length; `handler` has exactly the signature the routine takes, and as
    // a function lives as long as the process; no context is handed over.
    let handle = unsafe { RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(handler), std::ptr::null()) };
    if handle.is_null() {
        *RESULT.lock().unwrap_or_else(|e| e.into_inner()) = Some(Err(std::io::Error::last_os_error()));
        return;
    }
    HANDLE.store(handle as usize, SeqCst);
    say(State::Running);
    let result = match MAIN.get() {
        Some(main) => main(),
        None => Err(std::io::Error::other("the service has no main to run")),
    };
    say(State::Stopped(u32::from(result.is_err())));
    *RESULT.lock().unwrap_or_else(|e| e.into_inner()) = Some(result);
}

/// What the manager calls, on its own thread, for each control it sends the
/// service: its answer ([`ServiceStop::on_control`]). A stop asked before
/// the stop thread registered is kept for it.
extern "system" fn handler(control: u32, _event: u32, _data: *mut core::ffi::c_void, _context: *mut core::ffi::c_void) -> u32 {
    match STOP.get() {
        Some(stop) => stop.on_control(control),
        None => {
            let early = ServiceStop::new(Arc::new(AtomicBool::new(false)), Box::new(say));
            let answer = early.on_control(control);
            if early.asked.load(SeqCst) {
                ASKED_EARLY.store(true, SeqCst);
                if let Some(stop) = STOP.get() {
                    stop.asked.store(true, SeqCst);
                }
            }
            answer
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::Services::SERVICE_CONTROL_PAUSE;

    /// The states a stop said.
    fn said() -> (Arc<Mutex<Vec<State>>>, Report) {
        let kept: Arc<Mutex<Vec<State>>> = Arc::default();
        let into = Arc::clone(&kept);
        (kept, Box::new(move |s| into.lock().unwrap_or_else(|e| e.into_inner()).push(s)))
    }

    /// A service stop, a shutdown and the warning before one each ask for
    /// the stop the termination signals ask for, and say it is pending
    /// within the signalled stop's bound. An interrogation asks nothing,
    /// and a control the service does not take is refused as one it does
    /// not.
    #[test]
    fn a_service_stop_asks_for_the_stop_the_termination_signals_ask_for() {
        for control in [SERVICE_CONTROL_STOP, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_PRESHUTDOWN] {
            let asked = Arc::new(AtomicBool::new(false));
            let (kept, report) = said();
            let stop = ServiceStop::new(Arc::clone(&asked), report);
            assert_eq!(stop.on_control(control), NO_ERROR, "service control {control} was not taken");
            assert!(asked.load(SeqCst), "service control {control} did not ask for the stop");
            let bound = u32::try_from(crate::SIGNALLED_STOP_BOUND.as_millis()).expect("milliseconds");
            assert_eq!(
                *kept.lock().expect("said"),
                vec![State::StopPending(bound)],
                "service control {control} did not say the stop is pending, within the signalled stop's bound"
            );
        }
        let asked = Arc::new(AtomicBool::new(false));
        let (kept, report) = said();
        let stop = ServiceStop::new(Arc::clone(&asked), report);
        assert_eq!(stop.on_control(SERVICE_CONTROL_INTERROGATE), NO_ERROR);
        assert_eq!(stop.on_control(SERVICE_CONTROL_PAUSE), ERROR_CALL_NOT_IMPLEMENTED, "a pause was taken");
        assert!(!asked.load(SeqCst), "an interrogation or a pause asked for a stop");
        assert!(kept.lock().expect("said").is_empty(), "an interrogation or a pause said a state");
    }

    /// A service that stopped says how: with no error when its stop
    /// finished, and otherwise with an error of the service's own, whose
    /// code is the process's exit status. The manager reads the Win32 field
    /// as a Win32 error: a stop that did not finish (1) was told it as
    /// "Incorrect function", and a log's refusal (3) as "The system cannot
    /// find the path specified".
    #[test]
    fn a_stopped_service_says_its_exit_status_as_its_own_error() {
        let ok = status_of(State::Stopped(0));
        assert_eq!((ok.dwCurrentState, ok.dwWin32ExitCode, ok.dwServiceSpecificExitCode), (SERVICE_STOPPED, NO_ERROR, 0));
        for code in [crate::process::EXIT_STOP_INCOMPLETE, crate::process::EXIT_LOG_REFUSED, 2] {
            let code = u32::try_from(code).expect("an exit status");
            let stopped = status_of(State::Stopped(code));
            assert_eq!(stopped.dwCurrentState, SERVICE_STOPPED);
            assert_eq!(
                (stopped.dwWin32ExitCode, stopped.dwServiceSpecificExitCode),
                (ERROR_SERVICE_SPECIFIC_ERROR, code),
                "exit status {code} was told the manager as a Win32 error"
            );
        }
    }

    /// Run by anything but the service control manager, `--service` is
    /// refused by name: the dispatcher has no manager to connect to.
    #[test]
    fn a_service_the_manager_did_not_start_is_refused_by_name() {
        fn never() -> std::io::Result<()> {
            panic!("the server's main ran with no service control manager")
        }
        let refused = run(never).expect_err("a service run with no service control manager");
        assert!(refused.to_string().contains("service control manager"), "{refused}");
        assert!(!running());
    }
}
