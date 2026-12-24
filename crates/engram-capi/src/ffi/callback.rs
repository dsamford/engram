//! Calling the host's log function.
//!
//! The one place this library calls INTO the host. Everything about when —
//! on the pump thread, off a bounded queue, never on an engine thread — is
//! the safe side's (`safe::log`); what is here is the function pointer, the
//! `user` pointer that goes back to it unread, and the call.

use std::ffi::c_void;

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
