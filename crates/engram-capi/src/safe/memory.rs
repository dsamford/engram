//! Memory a caller sizes, asked for so that running out is an answer.
//!
//! # Why this exists
//!
//! Rust's collections abort the process when an allocation fails. For a
//! program that is no objection; for a library loaded into someone else's
//! process it is the one way left to end that process from inside a call —
//! and the header says no function does.
//!
//! Most of what this crate allocates is sized by the engine: a row that
//! already exists in memory, an error's message. Running out there is the
//! engine running out, and the header says so. A few allocations are sized
//! by the CALLER, with a number it chose or bytes it supplied:
//!
//! * the copy `engram_reader_open` takes of the caller's bytes;
//! * the buffer `engram_result_fetch` fills, as large as the limits the
//!   caller passed allow;
//! * the text and the vectors a reader hands out, whose sizes are read from
//!   bytes the caller supplied;
//! * what a writer holds, which is as large as what the caller writes.
//!
//! Those go through here, with `try_reserve`: a size there is no memory for
//! is refused with a code, and nothing was done.

use engram::{Error, ErrorCode};

#[cfg(test)]
thread_local! {
    /// A test's ceiling on one reservation, in bytes: anything larger is
    /// refused as if the allocator had. `None` outside the tests that set
    /// it.
    static CEILING: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

/// Refuse every reservation larger than `bytes` on this thread until it is
/// set back to `None`: how a test meets an allocator that has run out,
/// without running a machine out of memory to do it.
#[cfg(test)]
pub(crate) fn set_ceiling(bytes: Option<usize>) {
    CEILING.with(|c| c.set(bytes));
}

fn refused(what: &str, bytes: usize) -> Error {
    Error::new(
        ErrorCode::InvalidArgument,
        format!("there is no memory for {what}: {bytes} byte(s) were needed. Nothing was done"),
    )
}

/// Make room in `buffer` for `additional` more elements, or refuse.
pub(crate) fn reserve<T>(buffer: &mut Vec<T>, additional: usize, what: &str) -> Result<(), Error> {
    let bytes = additional.saturating_mul(std::mem::size_of::<T>());
    #[cfg(test)]
    if CEILING.with(std::cell::Cell::get).is_some_and(|ceiling| bytes > ceiling) {
        return Err(refused(what, bytes));
    }
    buffer.try_reserve(additional).map_err(|_| refused(what, bytes))
}

/// A copy of `bytes`, or a refusal.
pub(crate) fn copy_of(bytes: &[u8], what: &str) -> Result<Vec<u8>, Error> {
    let mut copy = Vec::new();
    reserve(&mut copy, bytes.len(), what)?;
    copy.extend_from_slice(bytes);
    Ok(copy)
}

/// Append `bytes` to `buffer`, or refuse and leave it as it was.
pub(crate) fn append(buffer: &mut Vec<u8>, bytes: &[u8], what: &str) -> Result<(), Error> {
    reserve(buffer, bytes.len(), what)?;
    buffer.extend_from_slice(bytes);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_size_there_is_no_memory_for_is_refused_and_nothing_is_changed() {
        // More than any address space holds: the allocator itself refuses.
        let mut buffer: Vec<u64> = vec![1, 2, 3];
        let e = reserve(&mut buffer, usize::MAX / 4, "a test's buffer").expect_err("no such memory");
        assert_eq!(e.code(), ErrorCode::InvalidArgument);
        assert!(e.message().contains("a test's buffer"), "{}", e.message());
        assert_eq!(buffer, [1, 2, 3]);

        // And a test's ceiling stands in for an allocator that has run out.
        set_ceiling(Some(8));
        let refused = copy_of(&[0u8; 64], "a copy");
        let mut held = vec![9u8];
        let appended = append(&mut held, &[0u8; 64], "more");
        set_ceiling(None);
        assert_eq!(refused.expect_err("above the ceiling").code(), ErrorCode::InvalidArgument);
        assert_eq!(appended.expect_err("above the ceiling").code(), ErrorCode::InvalidArgument);
        assert_eq!(held, [9], "a refused append changed the buffer");
        assert_eq!(copy_of(&[7u8; 64], "a copy").expect("under no ceiling"), [7u8; 64]);
    }
}
