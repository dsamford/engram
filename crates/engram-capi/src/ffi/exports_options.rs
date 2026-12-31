//! Options: how a database is opened, said as keys and values.
//!
//! ```text
//! storage                  memory (the default) | durable | paged
//! path                     the data directory, for durable and paged
//! cache_bytes              the block cache's size, for paged
//! security                 off (the default) | defaults | file | toml
//! security.file            the configuration file, for security = file
//! security.toml            the configuration text, for security = toml
//! default_graph.realm      the realm a session is bound to when it names
//! default_graph.namespace    none, and the namespace: 1 and 1 unless set
//! on_fatal                 poison (the default) | abort
//! handoff_spin             how many times a call looks for its reply before
//!                            its thread parks; 0 parks at once
//! embed_provider           an embedding service `ai.text.embed` asks, by its
//!                            specification: see
//!                            engram_options_add_embed_provider
//! embed_builtin            the folder of a model this build knows: `builtin`
//!                            for `ai.text.embed`, computed in this process
//! embed_builtin_own        the same, of a model of your own
//! embed_builtin_length     with embed_builtin_own: how many numbers its
//!                            vectors are cut to, where it says they may be
//! ```
//!
//! Every other key is one of the database's settings, by its name —
//! `workers`, `row_budget`, `group_commit` and some eighty more. A key that
//! is neither is refused when it is SET, with the closest setting's name in
//! the message: nothing is opened on a misspelt option.

use std::ffi::c_void;

use super::callback::{EngramEmbedCallback, HostEmbedding};
use super::marshal::{ErrorOut, Out, with_text};
use super::{EngramError, EngramOptions};
use crate::safe::{consts, embed, guard, options};

/// New options: a database in memory, authenticating nobody, every setting
/// at its default.
///
/// `options_out` receives the handle. Free it with `engram_options_free`;
/// opening a database does not consume it.
///
/// # Safety
///
/// `options_out` is a required out-parameter (rule 2). `error_out` may be
/// null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_options_new(options_out: *mut EngramOptions, error_out: *mut EngramError) -> i32 {
    guard::call(
        0,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `options_out` is writable, as this function's
            // contract in engram.h requires (rule 2).
            let out = unsafe { Out::new("options_out", options_out) }?;
            out.put(options::new()?);
            Ok(())
        },
    )
}

/// Set one option. See the top of this section for the keys.
///
/// A key that does not exist is refused with `ENGRAM_ERR_UNKNOWN_OPTION`,
/// and a value the key cannot hold with `ENGRAM_ERR_BAD_OPTION_VALUE` — here,
/// not at the open. A key set twice keeps the last value. Keys that do not
/// fit together — a `path` with `storage` left at `memory` — are refused by
/// `engram_database_open`, before it opens anything.
///
/// # Safety
///
/// `key` and `value` are inputs of `key_len` and `value_len` bytes (rule 1).
/// `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_options_set(
    options: EngramOptions,
    key: *const u8,
    key_len: usize,
    value: *const u8,
    value_len: usize,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        options,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `key` is readable for `key_len` bytes and `value` for
            // `value_len`, for the whole call, as this function's contract
            // in engram.h requires (rule 1); neither borrow leaves its
            // closure.
            unsafe {
                with_text("key", key, key_len, |key| {
                    with_text("value", value, value_len, |value| options::set(options, key, value))
                })
            }
        },
    )
}

/// Have `ai.text.embed` and `ai.text.embedBatch` ask an embedding service
/// outside the process, in every database opened with these options
/// afterwards.
///
/// `spec` is what the server takes as `--embed-provider`: `key=value` pairs
/// with commas between, as in
/// `name=docs,url=https://embed.example/v1,space=bge-m3@1,model=bge-m3,ca=ca.pem`.
/// Its files are read during this call. A service that cannot be used is
/// refused here, with `ENGRAM_ERR_BAD_OPTION_VALUE`; nothing is sent.
///
/// EVERY TEXT a statement asks a vector for is sent to the host it names, over
/// `https` verified against the authority in `ca`, or over `http` to this
/// machine alone. No redirect is followed. Nothing but your program names one:
/// there is no default, and no environment variable is read.
///
/// `key` is the service's credential, of the kind `key_kind` says (an
/// `ENGRAM_EMBED_KEY_*`); with `ENGRAM_EMBED_KEY_NONE` it is not read, and the
/// specification names a file for it or the service wants none. The library
/// keeps a copy of its own until the databases are closed and these options are
/// freed, and writes it to no log and no error.
///
/// Each call adds a service. Of one name the last given is kept, an embedding
/// function of yours included. Without a key in memory,
/// `engram_options_set` with the key `embed_provider` does the same.
///
/// # Safety
///
/// `spec` and `key` are inputs of `spec_len` and `key_len` bytes (rule 1), but
/// `key` of the kind `ENGRAM_EMBED_KEY_NONE`, which may be anything.
/// `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_options_add_embed_provider(
    options: EngramOptions,
    spec: *const u8,
    spec_len: usize,
    key_kind: i32,
    key: *const u8,
    key_len: usize,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        options,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `spec` is readable for `spec_len` bytes and `key` for
            // `key_len`, for the whole call, as this function's contract in
            // engram.h requires (rule 1); neither borrow leaves its closure.
            unsafe {
                with_text("spec", spec, spec_len, |spec| {
                    // Of this kind `key` may be anything at all.
                    if key_kind == consts::ENGRAM_EMBED_KEY_NONE {
                        return options::add_embed_provider(options, spec, key_kind, "");
                    }
                    with_text("key", key, key_len, |key| {
                        options::add_embed_provider(options, spec, key_kind, key)
                    })
                })
            }
        },
    )
}

/// Give the database a function of yours that turns text into vectors, or -
/// with a null `callback` - take the one of that name away again.
///
/// It is what `ai.text.embed(text, name)` and `ai.text.embedBatch` call, in
/// every database opened with these options afterwards, on every graph of it,
/// whether a statement comes from this process or over Bolt. `space` names
/// what its vectors are comparable with, a model and its version say; a
/// statement that asks for another is refused. `dimension` is how many
/// coordinates each has, 1 to 4096. A name set twice keeps the last. A name
/// that is empty, longer than 128 bytes or holds a control character is
/// refused with `ENGRAM_ERR_BAD_OPTION_VALUE`, and so is `builtin`, the name of
/// the library's own (`embed_builtin`).
///
/// The function is called from threads the library owns, each with a stack of
/// 8 MiB, never from one that runs a statement and never while the database
/// holds a lock, and FROM SEVERAL AT ONCE: up to 64, as many as statements ask
/// it. The texts of one `ai.text.embedBatch` may come in several calls. It may
/// take its time. A statement that is ended meanwhile stops waiting; the call
/// goes on, and what it answers is thrown away. While 16 such calls stand, or
/// hold 64 MiB, the function is not called again.
///
/// It may not call back into the database that calls it: every call on a
/// session of that database but `engram_session_stop`, closing the session too,
/// opening one and closing the database are refused with `ENGRAM_ERR_BUSY` from
/// inside it, and nothing is done.
///
/// What `user` points at may be freed once these options are freed or the
/// name was taken away from them, and `engram_database_close` has answered
/// `ENGRAM_OK` or `ENGRAM_ERR_POISONED` for every database opened with them:
/// by then every call has returned and there is none after it. After
/// `ENGRAM_ERR_CLOSE_INCOMPLETE` a call may still be running.
///
/// # Safety
///
/// `name` and `space` are inputs of `name_len` and `space_len` bytes (rule
/// 1). `callback`, if not null, must be a function that may be called from
/// other threads, several at once, with `user` as its first argument, until
/// what is said above has happened; that returns normally from every call (see
/// `engram_embed_callback`); and that writes nothing outside the room it is
/// given. `user` is passed back to it and is never read or written by the
/// library; it may be null. `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_options_set_embedder(
    options: EngramOptions,
    name: *const u8,
    name_len: usize,
    space: *const u8,
    space_len: usize,
    dimension: u32,
    callback: EngramEmbedCallback,
    user: *mut c_void,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        options,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: the caller promised `callback` may be called with `user`
            // from the library's threads until every database opened with it is
            // closed, which is the whole of `HostEmbedding::new`'s contract.
            let host = callback.map(|function| unsafe { HostEmbedding::new(function, user) });
            // SAFETY: `name` is readable for `name_len` bytes and `space` for
            // `space_len`, for the whole call, as this function's contract in
            // engram.h requires (rule 1); neither borrow leaves its closure.
            unsafe {
                with_text("name", name, name_len, |name| {
                    with_text("space", space, space_len, |space| {
                        let own = host.map(|host| embed::of_host(host, space, dimension)).transpose()?;
                        options::set_embedder(options, name, own)
                    })
                })
            }
        },
    )
}

/// Free options.
///
/// # Safety
///
/// Always safe to call: it takes no pointer. A handle that is not live
/// options is refused, not used.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_options_free(options: EngramOptions) -> i32 {
    guard::status(options, || options::free(options))
}
