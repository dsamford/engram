//! Reading what a C program passed in, and writing what it is owed back.
//!
//! This is the only free-form `unsafe` in the crate: every exported function
//! reaches a caller's memory through something here, and nothing here does
//! more than move bytes.
//!
//! # A borrow never outlives the call
//!
//! A `(pointer, length)` from C is valid for the call it was passed to and
//! not a moment longer — the caller may free it as soon as the function
//! returns. So nothing here hands back a slice. [`with_bytes`] and
//! [`with_text`] take a closure and run it on the slice: the borrow is the
//! closure's argument, its lifetime is one the closure cannot name, and the
//! compiler refuses any attempt to keep it. What must outlive the call is
//! copied, by code that says so.
//!
//! # An out-parameter is checked once, before anything is done
//!
//! [`Out::new`] is where a null out-pointer is refused, and an export makes
//! every `Out` it needs FIRST — before it runs a statement or makes a
//! handle. A statement that ran and then had nowhere to put its result
//! would have to leak the result or throw it away; refused at the top, it
//! never ran. Writes are unaligned, because a caller in another language may
//! have packed the variable it pointed at.

use engram::{Error, ErrorCode};

use crate::safe::guard::ErrorSink;

fn null(what: &str) -> Error {
    Error::new(ErrorCode::NullPointer, format!("`{what}` is null, and this call needs it"))
}

/// Run `f` on the `len` bytes at `ptr`. The slice is `f`'s argument and
/// cannot leave it.
///
/// # Safety
///
/// When `len` is not 0, `ptr` must be valid for reading `len` bytes for the
/// whole of this call, and nothing may write to them during it. When `len`
/// is 0, `ptr` is not read and may be anything, null included.
pub(super) unsafe fn with_bytes<R>(
    what: &str,
    ptr: *const u8,
    len: usize,
    f: impl FnOnce(&[u8]) -> Result<R, Error>,
) -> Result<R, Error> {
    if len == 0 {
        return f(&[]);
    }
    if ptr.is_null() {
        return Err(Error::new(
            ErrorCode::NullPointer,
            format!("`{what}` is null and its length is {len}: only an empty one may be null"),
        ));
    }
    if isize::try_from(len).is_err() {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("`{what}` has the length {len}, which no object in memory has"),
        ));
    }
    // SAFETY: `ptr` is non-null, and this function's caller promised it is
    // valid for reading `len` bytes for the whole call and not written to
    // meanwhile; `len` fits an `isize`. `u8` has no alignment or validity
    // requirement. The slice lives for `f` and no longer.
    let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
    f(bytes)
}

/// [`with_bytes`], for text: the bytes must be UTF-8, and are handed to `f`
/// as a `str`. An interior NUL is a character like any other.
///
/// # Safety
///
/// As [`with_bytes`].
pub(super) unsafe fn with_text<R>(
    what: &str,
    ptr: *const u8,
    len: usize,
    f: impl FnOnce(&str) -> Result<R, Error>,
) -> Result<R, Error> {
    // SAFETY: this function's contract is `with_bytes`'s, passed on.
    unsafe {
        with_bytes(what, ptr, len, |bytes| match std::str::from_utf8(bytes) {
            Ok(text) => f(text),
            Err(e) => Err(Error::new(
                ErrorCode::InvalidUtf8,
                format!("`{what}` is not UTF-8: byte {} begins no character", e.valid_up_to()),
            )),
        })
    }
}

/// A copy of the `len` floats at `ptr`.
///
/// A copy, not a borrow, for two reasons: what takes a vector takes it
/// owned, and a caller in another language may hand over a pointer that is
/// not aligned for a float — which a slice may not be made over, and which
/// an unaligned read does not mind.
///
/// # Safety
///
/// When `len` is not 0, `ptr` must be valid for reading `len` 32-bit floats
/// for the whole of this call. It need not be aligned. When `len` is 0,
/// `ptr` is not read.
pub(super) unsafe fn copy_floats(what: &str, ptr: *const f32, len: usize) -> Result<Vec<f32>, Error> {
    if len == 0 {
        return Ok(Vec::new());
    }
    if ptr.is_null() {
        return Err(Error::new(
            ErrorCode::NullPointer,
            format!("`{what}` is null and its length is {len}: only an empty one may be null"),
        ));
    }
    let mut floats = Vec::new();
    floats.try_reserve_exact(len).map_err(|_| {
        Error::new(
            ErrorCode::InvalidArgument,
            format!("`{what}` has {len} coordinates, which is more than there is memory for"),
        )
    })?;
    for i in 0..len {
        // SAFETY: `ptr` is non-null and valid for reading `len` floats, by
        // this function's contract, and `i < len`, so `ptr.add(i)` is inside
        // that object; the read is unaligned, so alignment is not assumed.
        // Every bit pattern is an `f32`.
        floats.push(unsafe { ptr.add(i).read_unaligned() });
    }
    Ok(floats)
}

/// A caller's out-parameter that the call needs: checked to be non-null
/// when it is made, written when the call has its answer.
pub(super) struct Out<T>(*mut T);

impl<T: Copy> Out<T> {
    /// # Safety
    ///
    /// `ptr` must be null — which is refused — or valid for writing one `T`
    /// for as long as the returned value is used. It need not be aligned.
    pub(super) unsafe fn new(what: &str, ptr: *mut T) -> Result<Out<T>, Error> {
        if ptr.is_null() {
            return Err(null(what));
        }
        Ok(Out(ptr))
    }

    /// Write the answer.
    pub(super) fn put(&self, value: T) {
        // SAFETY: the pointer is non-null, and whoever made this `Out`
        // promised it is valid for writing one `T` while the `Out` is in
        // use; the write is unaligned, so alignment is not assumed.
        unsafe { self.0.write_unaligned(value) }
    }
}

/// A caller's out-parameter that the call can do without: written when it
/// is not null, and never refused.
pub(super) struct OptionalOut<T>(*mut T);

impl<T: Copy> OptionalOut<T> {
    /// # Safety
    ///
    /// `ptr` must be null or valid for writing one `T` for as long as the
    /// returned value is used. It need not be aligned.
    pub(super) unsafe fn new(ptr: *mut T) -> OptionalOut<T> {
        OptionalOut(ptr)
    }

    /// Write the answer, if the caller asked for it.
    pub(super) fn put(&self, value: T) {
        if self.0.is_null() {
            return;
        }
        // SAFETY: the pointer is non-null here, and whoever made this value
        // promised a non-null one is valid for writing one `T` while it is
        // in use; the write is unaligned.
        unsafe { self.0.write_unaligned(value) }
    }
}

/// A pair of out-parameters that receive borrowed bytes: where they are, and
/// how many. How long the bytes live is the header's contract for the
/// function that hands them out, and is said there.
pub(super) struct BytesOut {
    ptr: Out<*const u8>,
    len: Out<usize>,
}

impl BytesOut {
    /// # Safety
    ///
    /// As [`Out::new`], for each of the two pointers.
    pub(super) unsafe fn new(what: &str, ptr: *mut *const u8, len: *mut usize) -> Result<BytesOut, Error> {
        // SAFETY: this function's contract is `Out::new`'s, for both.
        unsafe {
            Ok(BytesOut {
                ptr: Out::new(what, ptr)?,
                len: Out::new(what, len)?,
            })
        }
    }

    /// Hand the bytes to the caller. For text, a NUL follows them that the
    /// length does not count; the safe side put it there.
    pub(super) fn put(&self, bytes: &[u8]) {
        self.ptr.put(bytes.as_ptr());
        self.len.put(bytes.len());
    }
}

/// [`BytesOut`], for a call that can do without them: both written, or — if
/// either pointer is null — neither.
pub(super) struct OptionalBytesOut {
    ptr: *mut *const u8,
    len: *mut usize,
}

impl OptionalBytesOut {
    /// # Safety
    ///
    /// Each pointer must be null or valid for writing one value of its type
    /// for as long as the returned value is used.
    pub(super) unsafe fn new(ptr: *mut *const u8, len: *mut usize) -> OptionalBytesOut {
        OptionalBytesOut { ptr, len }
    }

    /// Hand the bytes to the caller, if it asked for them.
    pub(super) fn put(&self, bytes: &[u8]) {
        if self.ptr.is_null() || self.len.is_null() {
            return;
        }
        // SAFETY: both pointers are non-null here, and whoever made this
        // value promised non-null ones are valid for writing while it is in
        // use; the writes are unaligned.
        unsafe {
            self.ptr.write_unaligned(bytes.as_ptr());
            self.len.write_unaligned(bytes.len());
        }
    }
}

/// A buffer of the caller's that the call fills.
pub(super) struct Buffer {
    ptr: *mut u8,
    capacity: usize,
}

impl Buffer {
    /// # Safety
    ///
    /// When `capacity` is not 0, `ptr` must be valid for writing `capacity`
    /// bytes for as long as the returned value is used, and what is copied
    /// into it must not overlap it. When `capacity` is 0, `ptr` is not
    /// written and may be null.
    pub(super) unsafe fn new(what: &str, ptr: *mut u8, capacity: usize) -> Result<Buffer, Error> {
        if capacity != 0 && ptr.is_null() {
            return Err(Error::new(
                ErrorCode::NullPointer,
                format!("`{what}` is null and its capacity is {capacity}: only an empty one may be null"),
            ));
        }
        Ok(Buffer { ptr, capacity })
    }

    /// Copy `text` and a NUL into the buffer, when it has room for both.
    /// `false`, and nothing written, when it has not.
    pub(super) fn put_text(&self, text: &[u8]) -> bool {
        if self.capacity <= text.len() {
            return false;
        }
        // SAFETY: the buffer is non-null (its capacity is not 0, so `new`
        // refused a null one) and whoever made it promised it is valid for
        // writing `capacity` bytes, which is more than `text.len()`; `text`
        // is this library's own memory and cannot overlap the caller's
        // buffer. The NUL goes at `text.len()`, which is below `capacity`.
        unsafe {
            std::ptr::copy_nonoverlapping(text.as_ptr(), self.ptr, text.len());
            self.ptr.add(text.len()).write(0);
        }
        true
    }
}

/// The empty text: no bytes, at an address with a NUL at it, so that even
/// "nothing" can be printed with `%s`.
pub(super) fn empty_text() -> &'static [u8] {
    &b"\0"[..0]
}

/// A caller's `error_out`: null, or where its error handle goes.
pub(super) struct ErrorOut(*mut u64);

impl ErrorOut {
    /// # Safety
    ///
    /// `ptr` must be null or valid for writing one `u64` until the guard it
    /// is given to returns. It need not be aligned.
    pub(super) unsafe fn new(ptr: *mut u64) -> ErrorOut {
        ErrorOut(ptr)
    }
}

impl ErrorSink for ErrorOut {
    fn wanted(&self) -> bool {
        !self.0.is_null()
    }

    fn put(self, error: u64) {
        if self.0.is_null() {
            return;
        }
        // SAFETY: the pointer is non-null here, and whoever made this value
        // promised a non-null one is valid for writing one `u64` until the
        // guard returns, which is where this runs; the write is unaligned.
        unsafe { self.0.write_unaligned(error) }
    }
}

/// A C boolean: 1 or 0.
pub(super) fn flag(value: bool) -> i32 {
    i32::from(value)
}

/// A C boolean, read strictly: 0 is false, 1 is true, and anything else is
/// refused — a caller that passed 2 meant something this library does not
/// know.
pub(super) fn truth(what: &str, value: i32) -> Result<bool, Error> {
    match value {
        0 => Ok(false),
        1 => Ok(true),
        other => Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("`{what}` is a boolean, 0 or 1, and {other} was given"),
        )),
    }
}
