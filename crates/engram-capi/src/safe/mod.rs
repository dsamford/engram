//! Everything the C ABI does that is not a pointer.
//!
//! This module is compiled under `#[forbid(unsafe_code)]`. The handle table,
//! the objects behind the handles, the encoder, the reader and the writer,
//! the guard, the options, the log pump — all of it is ordinary Rust that
//! takes slices and returns values, and none of it can be made unsound by
//! being called wrongly.
//!
//! What it cannot do is read a `(pointer, length)` a C program passed, or
//! write through a pointer it was given. That is the `ffi` module's whole
//! job, and the only thing in this crate that is not checked by the
//! compiler.

pub(crate) mod consts;
pub(crate) mod database;
pub(crate) mod embed;
pub(crate) mod errors;
pub(crate) mod eve;
pub(crate) mod guard;
pub(crate) mod handles;
pub(crate) mod log;
pub(crate) mod memory;
pub(crate) mod objects;
pub(crate) mod observe;
pub(crate) mod options;
pub(crate) mod reader;
pub(crate) mod results;
pub(crate) mod server;
pub(crate) mod session;
pub(crate) mod tools;
pub(crate) mod writer;

/// This library's version, with the NUL a C program's `%s` wants after it.
pub(crate) const VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), "\0");

/// The version's text, without its NUL.
pub(crate) fn version() -> &'static [u8] {
    VERSION.as_bytes().split_last().map_or(&[], |(_, text)| text)
}
