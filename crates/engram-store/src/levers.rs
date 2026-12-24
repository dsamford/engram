//! The measurement lever for the plaintext refusal (remediation plan V12,
//! RP8), compiled only into a build with the `plaintext-refusal-lever`
//! feature.
//!
//! A sealed store's segment may hold no value in the clear: decoding a block
//! of one refuses a version whose value is in the clear unless its kind's
//! writer seals it, or it is a structural row's empty value (M20). RP8
//! budgets that at "within P3's noise: one branch per read". The branch is
//! taken per version a block decode reads, and a block is decoded once per
//! cache miss, so its cost is a sealed paged read's — P3's shape. This lever,
//! pulled per thread, decodes a sealed store's blocks without the refusal,
//! for the same-binary A/B against it; a store whose blocks decode so serves
//! whatever a writer with the integrity key and no seal put there, which is
//! why no serving build holds it.
//!
//! The arms are told apart by counters fired in both directions: under a
//! trace, each block of a sealed store's file decoded counts [`REFUSING`] or
//! [`NOT_REFUSING`]. Both arms read the lever once per block and make the
//! same counter call.
//!
//! The hygiene gate refuses the feature in any crate but this one and
//! engram-bench, which forwards it to `refusalcost`'s build, and in any
//! dependency table but this crate's own tests'.

use std::cell::Cell;

/// Counted under a trace by each block of a sealed store's file decoded
/// with the refusal, as every serving build decodes it.
pub const REFUSING: &str = "store.blocks of a sealed store decoded refusing a value in the clear";

/// Counted under a trace by each one decoded without it, a measurement arm.
pub const NOT_REFUSING: &str = "store.blocks of a sealed store decoded without the plaintext refusal, a measurement arm";

thread_local! {
    static NOT_REFUSING_ARM: Cell<bool> = const { Cell::new(false) };
}

/// Run `f` with the blocks this thread decodes refusing a value in the clear
/// in a sealed store's file (`true`, as a serving build does) or not.
pub fn with_plaintext_refusal<R>(on: bool, f: impl FnOnce() -> R) -> R {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            NOT_REFUSING_ARM.with(|c| c.set(self.0));
        }
    }
    let _restore = Restore(NOT_REFUSING_ARM.with(|c| c.replace(!on)));
    f()
}

/// Whether the blocks this thread decodes refuse a value in the clear.
#[inline]
pub(crate) fn refusing() -> bool {
    !NOT_REFUSING_ARM.with(Cell::get)
}
