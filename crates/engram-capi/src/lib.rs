//! Engram's C ABI: the library, as `engram_c` and one header.
//!
//! Every language that can call C can embed Engram through this crate. It is
//! built on the `engram` library crate and adds nothing to what a database
//! does: every exported function is a thin, checked way of calling a
//! function that crate already has.
//!
//! The interface itself — its conventions, how long what it hands out lives,
//! and the layout of Engram Value Encoding 1, precisely enough to write a
//! decoder from — is documented on the [`ffi`] module. That text is also
//! what `include/engram.h` opens with: the header is generated from this
//! crate's source, so the two cannot come to differ.
//!
//! # How the crate is laid out, and why
//!
//! ```text
//! src/safe/   everything that is not a pointer         #[forbid(unsafe_code)]
//! src/ffi/    the exported functions, and the two       #[allow(unsafe_code)]
//!             files that touch a caller's memory
//! ```
//!
//! The workspace denies `unsafe`, and every other crate in it forbids it,
//! but for the keystore's one Win32 file, which the same gate fences. A
//! C ABI cannot: it reads memory it is told about and writes through
//! pointers it is given. So the `unsafe` is fenced into one directory, and
//! held there by a gate (`cargo xtask unsafe-fence`) rather than by habit.
//!
//! Inside the fence the discipline is narrow. An exported function's whole
//! body is ONE call into the guard, which catches a panic and turns every
//! outcome into a status — so no export can do work outside it. A caller's
//! bytes are only ever seen through a closure the borrow cannot leave. An
//! out-parameter is checked for null before anything is done, and written
//! unaligned. Every `unsafe` block says which promise in the header it rests
//! on. The handle table, the encoder, the reader, the writer, the options
//! and the log pump are ordinary safe Rust, and are tested as such.
//!
//! # What keeps the header true
//!
//! `cargo xtask capi-abi` renders `include/engram.h` from the exports and
//! fails when the checked-in copy differs; it keeps a snapshot of every
//! prototype in `abi/abi-0.txt` and refuses an addition without a minor
//! version or a removal without a major one; and it holds
//! `abi/error-codes.txt` to the library's error codes, append-only. A test
//! then compares the header with what the built library actually exports.
//!
//! # What the caller's stack bears
//!
//! A statement runs on one of the database's own worker threads, with a
//! stack the engine chose. The caller's thread marshals bytes and waits. This
//! crate asks no platform how large the host's stack is, and has no platform
//! dependency at all: the header says what a thread needs, and a test holds
//! every call to that figure on a thread of that size.
//!
//! Writing a row in the full encoding, reading a value and freeing a result
//! are loops. Reading a parameter and writing a row in the compatible encoding
//! recurse, a level for each list or map, to `ENGRAM_MAX_DEPTH`. Opening and
//! closing a database run on the caller's thread too.

#![deny(unsafe_op_in_unsafe_fn, improper_ctypes_definitions)]
#![deny(clippy::undocumented_unsafe_blocks, clippy::missing_safety_doc)]

// The guard turns a panic into a status with `catch_unwind`, and that needs
// a panic to unwind. Built to abort, a panic would end the host's process
// from inside a library call — the one thing this crate promises not to do.
#[cfg(panic = "abort")]
compile_error!(
    "engram-capi must be built with panic = \"unwind\": its guard turns a panic into an error code with \
     catch_unwind, and under panic = \"abort\" a panic would end the host's process instead"
);

#[forbid(unsafe_code)]
mod safe;

#[allow(unsafe_code)]
pub mod ffi;

pub use safe::consts::*;
pub use safe::observe::{CAbi, counters};
