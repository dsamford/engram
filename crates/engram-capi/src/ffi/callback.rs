//! Calling the host's functions: its log function and its embedding ones.
//!
//! The one place this library calls INTO the host. Everything about when —
//! never on an engine thread, a line on the pump thread and off a bounded
//! queue, texts on a thread the library keeps for them — is the safe side's
//! (`safe::log`, `safe::embed`); what is here is the function pointers, the
//! `user` pointer that goes back to each unread, and the calls.

use std::ffi::c_void;

use crate::safe::embed::Ask;
use crate::safe::log::Deliver;

// The documentation below is the header's, so it is written for a C
// program. For a Rust reader: this is an `Option` of a function pointer, a
// null one is `None`, and `engram_log_set_callback` takes `None` to mean
// "remove the callback".

/// A function of yours that takes the database's log lines: see
/// `engram_log_set_callback`.
///
/// `user` is the pointer you gave when you installed it, handed back
/// unread. `level` is an `ENGRAM_LOG_*`. `line` is `len` bytes of UTF-8 with
/// a NUL after them, and is valid only until the function returns.
///
/// The function MUST return normally. Nothing may unwind out of it: a C++
/// exception that leaves it, or a `longjmp` across it, is undefined
/// behaviour — the frames it would pass through are the library's, and are
/// not built to be unwound by either. Catch whatever your logger can throw
/// inside the function. A callback written in Rust that panics ends the
/// process: the panic is stopped at the function's own boundary by an
/// abort, not handed to the library.
pub type EngramLogCallback = Option<unsafe extern "C" fn(user: *mut c_void, level: i32, line: *const u8, len: usize)>;

/// A host's callback and the pointer it asked to be given back.
pub(super) struct HostCallback {
    function: unsafe extern "C" fn(user: *mut c_void, level: i32, line: *const u8, len: usize),
    user: *mut c_void,
}

impl HostCallback {
    /// # Safety
    ///
    /// `function` must be callable from a thread this library owns, with
    /// `user` as its first argument, for as long as the callback is
    /// installed — that is, until `engram_log_set_callback` is called again
    /// and has returned — and must return normally from every call: it must
    /// not unwind. `user` is never read or written here: it is only handed
    /// back.
    pub(super) unsafe fn new(
        function: unsafe extern "C" fn(user: *mut c_void, level: i32, line: *const u8, len: usize),
        user: *mut c_void,
    ) -> HostCallback {
        HostCallback { function, user }
    }
}

// SAFETY: a `HostCallback` is moved to the pump thread and used only there.
// The function pointer is plain data. The `user` pointer is never
// dereferenced by this library — it is passed back to the host's own
// function — and whoever made the value promised (`HostCallback::new`) that
// the function may be called with it from a thread this library owns.
unsafe impl Send for HostCallback {}

impl Deliver for HostCallback {
    fn deliver(&self, level: i32, line: &[u8]) {
        // SAFETY: the function and `user` were promised callable from this
        // thread while the callback is installed (`HostCallback::new`), and
        // the pump — the only caller — is stopped and joined before an
        // install or a removal returns. `line` is valid for `line.len()`
        // bytes for the duration of the call, which is all the header gives
        // the host. The function was promised not to unwind; the header
        // says so to whoever wrote it.
        unsafe { (self.function)(self.user, level, line.as_ptr(), line.len()) }
    }
}

/// A function of yours that turns texts into vectors: see
/// `engram_options_set_embedder`.
///
/// `user` is the pointer you gave when you installed it, handed back unread.
/// `texts` and `text_lens` are `count` pointers and `count` lengths, at least
/// one: text `i` is `text_lens[i]` bytes of UTF-8 at `texts[i]`, with NO NUL
/// after them. An empty text has the length 0 and a pointer that is not null
/// and points at nothing to read. `vectors` has room for `vectors_len` floats,
/// `count` times the dimension you installed it with: write vector `i` at `i`
/// times the dimension, every coordinate of every vector, and return
/// `ENGRAM_OK`. All of this memory is the library's and valid only until the
/// function returns: free none of it and keep no pointer to it.
///
/// A coordinate you leave unwritten, or that is not a finite number, fails
/// the statement. To say that you cannot answer, return
/// `ENGRAM_EMBED_UNAVAILABLE` or `ENGRAM_EMBED_REFUSED`, and write why to
/// `message`, UTF-8 of at most `message_len` bytes, ended by a NUL where it
/// is shorter. The reason goes to whoever ran the statement, over Bolt too.
///
/// The function MUST return normally. Nothing may unwind out of it: a C++
/// exception that leaves it, or a `longjmp` across it, is undefined
/// behaviour. A callback written in Rust that panics ends the process.
pub type EngramEmbedCallback = Option<
    unsafe extern "C" fn(
        user: *mut c_void,
        texts: *const *const u8,
        text_lens: *const usize,
        count: usize,
        vectors: *mut f32,
        vectors_len: usize,
        message: *mut u8,
        message_len: usize,
    ) -> i32,
>;

/// The type of a host's embedding function.
type EmbedFunction =
    unsafe extern "C" fn(*mut c_void, *const *const u8, *const usize, usize, *mut f32, usize, *mut u8, usize) -> i32;

/// A host's embedding function and the pointer it asked to be given back.
pub(super) struct HostEmbedding {
    function: EmbedFunction,
    user: *mut c_void,
}

impl HostEmbedding {
    /// # Safety
    ///
    /// `function` must be callable from threads this library owns, from
    /// several at once, with `user` as its first argument, for as long as a
    /// database opened with it is not closed; and must return normally from
    /// every call, having written nothing outside the room it was given.
    /// `user` is never read or written here: it is only handed back.
    pub(super) unsafe fn new(function: EmbedFunction, user: *mut c_void) -> HostEmbedding {
        HostEmbedding { function, user }
    }
}

// SAFETY: the function pointer is plain data, and the `user` pointer is never
// dereferenced by this library: it is passed back to the host's own function.
// Whoever made the value promised (`HostEmbedding::new`) that the function may
// be called with it from any thread this library owns.
unsafe impl Send for HostEmbedding {}
// SAFETY: as for `Send`; and it was promised that it may be called from
// several threads at once, which is all a shared reference to it is used for.
unsafe impl Sync for HostEmbedding {}

impl Ask for HostEmbedding {
    fn ask(&self, texts: &[String], vectors: &mut [f32], message: &mut [u8]) -> i32 {
        let at: Vec<*const u8> = texts.iter().map(|t| t.as_ptr()).collect();
        let lens: Vec<usize> = texts.iter().map(String::len).collect();
        // SAFETY: the function and `user` were promised callable from any
        // thread of the library's until the databases opened with it are
        // closed (`HostEmbedding::new`), and a close returns success only
        // once every such call has. `at` and `lens` hold `texts.len()`
        // entries each, every pointer valid for its length, and `vectors`
        // and `message` are writable for the lengths passed; all of them live
        // until the call returns, which is all the header gives the host.
        // The function was promised not to unwind and to write only there.
        unsafe {
            (self.function)(
                self.user,
                at.as_ptr(),
                lens.as_ptr(),
                texts.len(),
                vectors.as_mut_ptr(),
                vectors.len(),
                message.as_mut_ptr(),
                message.len(),
            )
        }
    }
}
