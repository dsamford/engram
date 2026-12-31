//! What the C ABI registers about itself (D3), and the counters a host can
//! read.
//!
//! # Two kinds of counter, because they answer two questions
//!
//! `counted!` writes into a trace that only a test installs: it is how a test
//! proves a refusal happened, and it costs a flag read when nothing is
//! tracing. The atomics in [`counters`] are the process's: a host that wants
//! to know whether its binding ever raced two threads onto one session reads
//! one through `engram_library_counter`, in production, where no trace is.

//!
//! # Every canary is an executed change
//!
//! A canary is a deliberate violation of a gate, which must make the gate
//! fail. One that is only described — "remove `catch_unwind` and see" — is
//! a sentence, and proves nothing until someone does it. So each canary
//! here is the name of an entry in the executed canary registry,
//! `xtask/canaries/c-abi.toml` and `g1-client-values.toml`: the change
//! itself, which `cargo xtask canaries` makes, runs the entry's tests
//! against, requires to fail, and reverts. `cargo xtask d3` refuses a canary
//! that names no entry, and a test of this crate
//! (`the_c_abi_registers_all_four_things`) checks the same of this one.

use engram_observe::{Canary, Gate, Registration, Subsystem};

/// Process-wide counters, monotonic, never read by anything that decides.
pub mod counters {
    use std::sync::atomic::{AtomicU64, Ordering};

    use crate::safe::consts;

    /// Panics caught at the boundary and answered as a status.
    pub static PANICS_CAUGHT: AtomicU64 = AtomicU64::new(0);
    /// Handles refused: freed, never issued, or of another kind.
    pub static STALE_HANDLES: AtomicU64 = AtomicU64::new(0);
    /// Calls refused because their object was in use on another thread.
    pub static BUSY_REFUSALS: AtomicU64 = AtomicU64::new(0);
    /// Log lines dropped because the host's callback had not caught up.
    pub static LOG_LINES_DROPPED: AtomicU64 = AtomicU64::new(0);
    /// Handles issued since the library was loaded.
    pub static HANDLES_ISSUED: AtomicU64 = AtomicU64::new(0);

    /// The counter `which` names (`ENGRAM_COUNTER_*`), or `None` for a
    /// number that names none.
    pub fn read(which: u32) -> Option<u64> {
        let counter = match which {
            consts::ENGRAM_COUNTER_PANICS_CAUGHT => &PANICS_CAUGHT,
            consts::ENGRAM_COUNTER_STALE_HANDLES => &STALE_HANDLES,
            consts::ENGRAM_COUNTER_BUSY_REFUSALS => &BUSY_REFUSALS,
            consts::ENGRAM_COUNTER_LOG_LINES_DROPPED => &LOG_LINES_DROPPED,
            consts::ENGRAM_COUNTER_HANDLES_ISSUED => &HANDLES_ISSUED,
            _ => return None,
        };
        Some(counter.load(Ordering::Relaxed))
    }

    pub(crate) fn bump(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }
}

/// The C ABI, as a registered subsystem.
pub struct CAbi;

impl Subsystem for CAbi {
    const NAME: &'static str = "capi";

    fn register() -> Registration {
        Registration::new()
            // Between a database opening and its handle being issued: a
            // crash here must leave a directory the next open takes, with
            // no handle anywhere that names the one that was lost.
            .crash_point("capi.a database is open and its handle is not yet issued")
            .sometimes("capi.a stale handle was refused")
            .sometimes("capi.a handle of another kind was refused")
            .sometimes("capi.a busy object was refused")
            .sometimes("capi.a panic was caught at the boundary")
            .sometimes("capi.a log line was dropped")
            .sometimes("capi.an entity in the parameters was refused")
            .sometimes("capi.a temporal out of its bounds in the parameters was refused")
            .sometimes("capi.a result was read the other way")
            .sometimes("capi.a value nested past the limit was refused")
            .sometimes("capi.a closing session's open transaction was rolled back")
            .counter("capi.handles issued")
            .counter("capi.handles freed")
            .counter("capi.panics caught")
            .counter("capi.stale handles refused")
            .counter("capi.busy refusals")
            .counter("capi.log lines dropped")
            .counter("capi.rows encoded")
            .gate(
                Gate::new(
                    "a freed, stale or wrong-kind handle is refused, never dereferenced",
                    Canary::new("d3-a-handle-is-looked-up-by-its-slot-alone"),
                )
                .and_canary(Canary::new("d3-a-handle-is-looked-up-without-its-kind")),
            )
            .gate(Gate::new(
                "two threads on one session get busy, never a wait and never a race",
                Canary::new("d3-a-latch-waits-for-its-holder"),
            ))
            .gate(Gate::new(
                "a panic never crosses the boundary: it is a status, a fixed message, and one broken object",
                Canary::new("d3-an-export-body-runs-unguarded"),
            ))
            .gate(Gate::new(
                "every value survives the full encoding, and the compatible one is Bolt's bytes",
                Canary::new("d3-a-path-is-written-as-its-list"),
            ))
            .gate(Gate::new(
                "a parameter is what Bolt would take: an entity in it is refused by the same decoder",
                Canary::new("g1-the-c-abi-decodes-a-callers-entity"),
            ))
            .gate(
                Gate::new(
                    "unsafe is in one directory, and every export is one guarded call whose arguments do nothing",
                    Canary::new("d3-the-fence-misses-an-include"),
                )
                .and_canary(Canary::new("d3-the-fence-misses-work-after-an-exports-guard")),
            )
            .gate(
                Gate::new(
                    "the header, the snapshot and the error codes are the source's, and the ABI's version moves when they do",
                    Canary::new("d3-the-abi-check-takes-an-undocumented-export"),
                )
                .and_canary(Canary::new("d3-a-bless-with-no-snapshot-is-taken")),
            )
            .gate(
                Gate::new(
                    "what a host's embedding function did not write is not believed",
                    Canary::new("d3-a-coordinate-a-c-embedder-never-wrote-is-a-zero"),
                ),
            )
    }
}
