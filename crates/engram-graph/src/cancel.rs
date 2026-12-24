//! Statement cancellation, with no clock in the engine (remediation plan H11).
//!
//! A statement can be stopped by something other than the thread running
//! it: the server's watchdog when it runs past its timeout, the connection's
//! reader when its client sends RESET or goes away, the watchdog again when
//! its session's credential expires or its sessions are revoked. Each sets
//! the statement's flag, an [`AtomicBool`] it owns; the engine only reads it.
//!
//! # Where the flag is read
//!
//! At the checkpoints that already exist — every row-budget check
//! (`interp::held_check`) — and in the loops that have none: each
//! algorithm's iteration loop (a single-pass one every
//! `VERTICES_PER_CHECK` vertices), a projection's build, the breadth-first
//! walk's sources and levels, each procedure call, each batch of a column
//! rewrite (an `ENCRYPT`'s backfill, a `DECRYPT FORCE`, a reseal, a dropped
//! key's values deleted from the clear) and each part of the id space a
//! count of a property's values, or a rewrite's look for what it has left,
//! reads of the property's column, the statement's own entry and end.
//! The engine keeps no time: what decides that a statement has run
//! too long is the server's, which has a clock.
//!
//! Some sit in inner loops that had no checkpoint, a departure from the
//! performance budget RP3's "never per row in an inner loop that has no
//! checkpoint today", each because nothing else bounds how long its loop
//! runs:
//!
//! - a streamed chain's, once per row a clause takes: it materialises
//!   nothing, so no row budget is checked in it. Amortised over the scan that
//!   clause runs for that row, never once per row it emits.
//! - each write clause's (`CREATE`, `MERGE`, `SET`, `REMOVE`, `DELETE`,
//!   `FOREACH`), once per row it writes, and a `DELETE`'s once per node or
//!   relationship it deletes: the rows were materialised under their
//!   checkpoints, but a `MERGE` on an unindexed label matches every row
//!   against every node it has made so far.
//! - a pattern's start candidates, every `VERTICES_PER_CHECK` of them:
//!   a label scan that binds no hop reaches no other checkpoint.
//! - the expression evaluator's, once every
//!   [`engram_cypher::cancel::ITEMS_PER_CHECK`] items of a comprehension, a
//!   `reduce`, a list predicate or a `range()`: one row's expression can loop
//!   for as long as a statement may run.
//!
//! # What a checkpoint costs
//!
//! A thread-local access, a borrow of its cell, a test that a flag is
//! installed, and one relaxed load of the flag — the flag lives in
//! [`engram_cypher::cancel`], where the evaluator's loops can read it too.
//! Measured against none by a build with the `no-cancel-checkpoints` feature,
//! which compiles every checkpoint out (`tests/cancellation_checkpoint_cost.rs`).
//! No serving build may enable it. The hygiene gate refuses it in any serving
//! crate's manifest, as a default, under another feature's name, in any
//! dependency table, and in the repository's cargo configuration, build
//! scripts and workflows, which may not ask for `--all-features` either. A
//! build asked for it on the command line is not refused by the gate: the
//! server's boot refuses to serve it, naming the switch, unless it is told it
//! serves a measurement ([`crate::measurement_build`]).
//!
//! # What a stopped statement answers
//!
//! Nothing it computed. A loop that sees the flag stops where it is and may
//! hand back a partial result; [`crate::run_stmt`] reads the flag once more
//! when the statement ends, and a set flag turns whatever came back —
//! partial rows, an error a loop raised on the way out — into
//! [`crate::RunError::Cancelled`]. A partial answer is never sent, and never
//! kept for a later statement: a projection or an algorithm result built
//! under a set flag is not cached.
//!
//! # Carried to morsel workers
//!
//! Like the access scope (`access::CarryAccess`), the flag rides to
//! every worker the morsel executor runs part of the statement on
//! (`CarryCancel`), so a parallel stage stops as a serial one does.

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use engram_observe::sometimes;

// The flag is held where the evaluator reads it (`engram_cypher::cancel`);
// `current` is what a morsel worker is handed.
pub(crate) use engram_cypher::cancel::current;
pub use engram_cypher::cancel::{CHECKPOINTS_COMPILED_OUT, cancel_requested, with_cancel};

/// A checkpoint: [`crate::RunError::Cancelled`] once the flag is set. In a
/// build with the checkpoints compiled out (`no-cancel-checkpoints`, a
/// measurement build's only) it is `Ok` and reads nothing.
#[cfg_attr(feature = "no-cancel-checkpoints", inline(always))]
pub(crate) fn check() -> Result<(), crate::RunError> {
    if cfg!(feature = "no-cancel-checkpoints") {
        return Ok(());
    }
    if cancel_requested() {
        sometimes!("interp.a cancelled statement stopped at a checkpoint", true);
        return Err(crate::RunError::Cancelled);
    }
    Ok(())
}

/// How many vertices a single-pass algorithm loop walks between two reads of
/// the flag: a power of two, so the test is a mask, and small enough that a
/// pass over a dense graph still stops within milliseconds of its flag.
pub(crate) const VERTICES_PER_CHECK: u32 = 1024;

/// Whether the loop at vertex `v` should read the flag now.
#[inline]
pub(crate) fn every(v: u32) -> bool {
    v & (VERTICES_PER_CHECK - 1) == 0
}

/// The morsel executor, handing each worker the statement's flag, as
/// [`crate::access::CarryAccess`] hands it the statement's scope.
pub(crate) struct CarryCancel {
    pub(crate) inner: Arc<dyn crate::ScopedExec>,
    pub(crate) flag: Arc<AtomicBool>,
}

impl crate::ScopedExec for CarryCancel {
    fn width(&self) -> usize {
        self.inner.width()
    }

    fn for_each(&self, n: usize, f: &(dyn Fn(usize) + Sync)) {
        // Every morsel still runs, its own checkpoints stopping it: a caller
        // may expect each morsel to have filled its slot, and one skipped
        // here would be a slot left empty rather than a statement stopped.
        let flag = &self.flag;
        self.inner.for_each(n, &|i| with_cancel(Some(Arc::clone(flag)), || f(i)));
    }
}
