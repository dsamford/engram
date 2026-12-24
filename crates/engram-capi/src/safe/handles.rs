//! The handle table: what a `uint64_t` in a C program names.
//!
//! # Why a handle is a number and not a pointer
//!
//! A pointer handed to C is a promise the library cannot keep: the program
//! frees it and uses it again, or passes a session where a result belongs,
//! and the library dereferences whatever is at that address. A handle is
//! looked up, and a lookup can say no.
//!
//! So a handle is `kind:8 | generation:24 | index:32`. The index finds a
//! slot. The slot holds an object that remembers the WHOLE handle it was
//! issued under, and a lookup compares all sixty-four bits: a handle that
//! was freed finds an empty slot or a later generation's object, a handle of
//! another kind finds an object that is not the kind the call takes, and a
//! number the library never issued finds nothing. Each is an error code.
//! None is a dereference. Zero is never a handle — kind zero does not exist.
//!
//! # Why a lookup takes no lock
//!
//! Every call starts with one, on every thread. Under one lock, two threads
//! running statements on two sessions would meet on it at every call — the
//! contention the engine's own read paths were rebuilt to remove. So the
//! slots sit in chunks that are allocated once and never moved, the
//! directory of chunks is a fixed array of `OnceLock`s, and each slot is an
//! `ArcSwapOption`: a lookup is two atomic loads and a reference count. The
//! free list is under a mutex, and only creating and freeing touch it.
//!
//! # What a lookup hands back
//!
//! An `Arc` of the entry. A handle freed on one thread while another is in
//! the middle of a call on it does not pull the object out from under that
//! call: the slot is emptied, later lookups fail, and the object is dropped
//! when the call in flight returns.

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use arc_swap::ArcSwapOption;
use engram::{Error, ErrorCode};
use engram_observe::{counted, sometimes};

use super::objects::Object;
use super::observe::counters;

/// What kind of object a handle names. The number is the handle's top byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// An error: immutable, and safe to read from any thread.
    Error = 1,
    /// A database's options, being built.
    Options = 2,
    /// An open database.
    Database = 3,
    /// A session.
    Session = 4,
    /// A statement's result.
    Result = 5,
    /// A reader over bytes the caller supplied.
    Reader = 6,
    /// A writer of Engram Value Encoding 1.
    Writer = 7,
    /// A Bolt listener.
    Server = 8,
}

impl Kind {
    /// What a person calls it, for a refusal that names both kinds.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Kind::Error => "error",
            Kind::Options => "options",
            Kind::Database => "database",
            Kind::Session => "session",
            Kind::Result => "result",
            Kind::Reader => "reader",
            Kind::Writer => "writer",
            Kind::Server => "server",
        }
    }
}

const GENERATION_BITS: u32 = 24;
/// The last generation a slot may issue. A slot that reaches it is retired —
/// never put back on the free list — because the next generation would be
/// one already issued, and a handle freed sixteen million reuses ago would
/// name the object in it.
const LAST_GENERATION: u32 = (1 << GENERATION_BITS) - 1;

fn pack(kind: Kind, generation: u32, index: u32) -> u64 {
    ((kind as u64) << 56) | (u64::from(generation) << 32) | u64::from(index)
}

fn index_of(handle: u64) -> u32 {
    (handle & 0xFFFF_FFFF) as u32
}

/// An object in the table, with the handle it was issued under.
pub(crate) struct Entry {
    handle: u64,
    kind: Kind,
    /// Set when a call on this object panicked. Every later call is refused
    /// ([`ErrorCode::Panicked`]) except the one that frees it: what a panic
    /// left half-done is not something to run a statement on.
    broken: AtomicBool,
    object: Object,
}

impl Entry {
    /// The object.
    pub(crate) fn object(&self) -> &Object {
        &self.object
    }

    /// Whether a call on this object panicked. For the one caller that is
    /// let through to a broken object — its free — and has to know.
    pub(crate) fn is_broken(&self) -> bool {
        self.broken.load(Ordering::Acquire)
    }
}

struct Slot {
    /// The generation the slot issues next. Read and written only under the
    /// free list's mutex; an atomic so the slot can sit in a shared array.
    generation: AtomicU32,
    entry: ArcSwapOption<Entry>,
}

/// The first chunk's size, as a power of two. Each later chunk doubles, so
/// twenty-seven chunks cover every 32-bit index and a program with a
/// handful of handles holds one small allocation.
const BASE_BITS: u32 = 6;
const BASE: u64 = 1 << BASE_BITS;
const CHUNKS: usize = (32 - BASE_BITS + 1) as usize;

/// Which chunk an index is in, and where in it.
fn locate(index: u32) -> (usize, usize) {
    let n = u64::from(index) + BASE;
    let chunk = 63 - n.leading_zeros() - BASE_BITS;
    let offset = n - (BASE << chunk);
    (chunk as usize, offset as usize)
}

struct Free {
    /// Indexes whose slot is empty and may be issued again.
    free: Vec<u32>,
    /// The first index never issued.
    next: u32,
}

struct Table {
    chunks: [OnceLock<Box<[Slot]>>; CHUNKS],
    free: Mutex<Free>,
    live: AtomicU64,
}

static TABLE: Table = Table {
    chunks: [const { OnceLock::new() }; CHUNKS],
    free: Mutex::new(Free {
        free: Vec::new(),
        next: 0,
    }),
    live: AtomicU64::new(0),
};

fn slot(index: u32) -> Option<&'static Slot> {
    let (chunk, offset) = locate(index);
    TABLE.chunks.get(chunk)?.get()?.get(offset)
}

/// The entry `handle` names, if it names one: the slot's object was issued
/// under exactly these sixty-four bits.
fn live_entry(handle: u64) -> Option<Arc<Entry>> {
    let entry = slot(index_of(handle))?.entry.load_full()?;
    (entry.handle == handle).then_some(entry)
}

fn stale(wanted: &str) -> Error {
    counters::bump(&counters::STALE_HANDLES);
    counted!("capi.stale handles refused");
    sometimes!("capi.a stale handle was refused");
    Error::new(
        ErrorCode::InvalidHandle,
        format!(
            "the handle names no live object: it was freed, or was never issued. The call takes {wanted} \
             handle"
        ),
    )
}

fn wrong_kind(found: Kind, wanted: &str) -> Error {
    counters::bump(&counters::STALE_HANDLES);
    counted!("capi.stale handles refused");
    sometimes!("capi.a handle of another kind was refused");
    Error::new(
        ErrorCode::InvalidHandle,
        format!(
            "this is {} {} handle, and the call takes {wanted} handle",
            article(found.name()),
            found.name()
        ),
    )
}

fn article(noun: &str) -> &'static str {
    if noun.starts_with(['a', 'e', 'i', 'o', 'u']) { "an" } else { "a" }
}

fn broken() -> Error {
    Error::new(
        ErrorCode::Panicked,
        "an earlier call on this object panicked inside the library: it is broken, and can only be freed",
    )
}

fn wanted(kinds: &[Kind]) -> String {
    let names: Vec<String> = kinds
        .iter()
        .map(|k| format!("{} {}", article(k.name()), k.name()))
        .collect();
    names.join(" or ")
}

/// The object `handle` names, when it is one of `kinds`. Refused — with a
/// code, never a dereference — when it names nothing, names another kind,
/// or names an object a panic broke.
pub(crate) fn get(handle: u64, kinds: &[Kind]) -> Result<Arc<Entry>, Error> {
    let entry = get_even_if_broken(handle, kinds)?;
    if entry.broken.load(Ordering::Acquire) {
        return Err(broken());
    }
    Ok(entry)
}

/// [`get`], for the one caller that may have a broken object: its free.
pub(crate) fn get_even_if_broken(handle: u64, kinds: &[Kind]) -> Result<Arc<Entry>, Error> {
    let Some(entry) = live_entry(handle) else {
        return Err(stale(&wanted(kinds)));
    };
    if !kinds.contains(&entry.kind) {
        return Err(wrong_kind(entry.kind, &wanted(kinds)));
    }
    Ok(entry)
}

/// Put `object` in the table and return its handle.
pub(crate) fn insert(kind: Kind, object: Object) -> Result<u64, Error> {
    let mut free = TABLE.free.lock().unwrap_or_else(|e| e.into_inner());
    let index = match free.free.pop() {
        Some(index) => index,
        None => {
            if free.next == u32::MAX {
                return Err(Error::new(
                    ErrorCode::Internal,
                    "the handle table is full: four billion handles are live or retired",
                ));
            }
            let index = free.next;
            free.next += 1;
            index
        }
    };
    let (chunk, offset) = locate(index);
    let Some(directory) = TABLE.chunks.get(chunk) else {
        return Err(Error::new(ErrorCode::Internal, "a handle's index is past the table"));
    };
    let slots = directory.get_or_init(|| {
        (0..(BASE << chunk))
            .map(|_| Slot {
                generation: AtomicU32::new(0),
                entry: ArcSwapOption::const_empty(),
            })
            .collect()
    });
    let Some(slot) = slots.get(offset) else {
        return Err(Error::new(ErrorCode::Internal, "a handle's index is past its chunk"));
    };
    let handle = pack(kind, slot.generation.load(Ordering::Relaxed), index);
    slot.entry.store(Some(Arc::new(Entry {
        handle,
        kind,
        broken: AtomicBool::new(false),
        object,
    })));
    TABLE.live.fetch_add(1, Ordering::Relaxed);
    counters::bump(&counters::HANDLES_ISSUED);
    counted!("capi.handles issued");
    Ok(handle)
}

/// Take `handle`'s object out of the table. The handle names nothing from
/// here on; the object lives until the last call holding it returns.
///
/// Emptying the slot and advancing its generation happen under the free
/// list's mutex, so two threads freeing one handle cannot both succeed.
pub(crate) fn remove(handle: u64, kinds: &[Kind]) -> Result<Arc<Entry>, Error> {
    let mut free = TABLE.free.lock().unwrap_or_else(|e| e.into_inner());
    let index = index_of(handle);
    let Some(slot) = slot(index) else {
        return Err(stale(&wanted(kinds)));
    };
    let entry = match slot.entry.load_full() {
        Some(entry) if entry.handle == handle => entry,
        _ => return Err(stale(&wanted(kinds))),
    };
    if !kinds.contains(&entry.kind) {
        return Err(wrong_kind(entry.kind, &wanted(kinds)));
    }
    slot.entry.store(None);
    let generation = slot.generation.load(Ordering::Relaxed);
    if generation < LAST_GENERATION {
        slot.generation.store(generation + 1, Ordering::Relaxed);
        free.free.push(index);
    }
    TABLE.live.fetch_sub(1, Ordering::Relaxed);
    counted!("capi.handles freed");
    Ok(entry)
}

/// Mark the object `handle` names broken, if it names one. What the guard
/// does to the object a panic happened on.
pub(crate) fn mark_broken(handle: u64) {
    if let Some(entry) = live_entry(handle) {
        entry.broken.store(true, Ordering::Release);
    }
}

/// How many handles are live: issued and not yet freed.
pub(crate) fn live() -> u64 {
    TABLE.live.load(Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_index_finds_its_chunk_and_every_32_bit_index_has_one() {
        assert_eq!(locate(0), (0, 0));
        assert_eq!(locate(63), (0, 63));
        assert_eq!(locate(64), (1, 0));
        assert_eq!(locate(191), (1, 127));
        assert_eq!(locate(192), (2, 0));
        let (chunk, offset) = locate(u32::MAX);
        assert!(chunk < CHUNKS, "the last index has a chunk: {chunk}");
        assert!((offset as u64) < (BASE << chunk));
        // Consecutive indexes are consecutive slots, with no gap and no
        // overlap, across the first few chunk boundaries.
        let mut expected = (0usize, 0usize);
        for index in 0..5000u32 {
            assert_eq!(locate(index), expected, "index {index}");
            expected.1 += 1;
            if expected.1 as u64 == (BASE << expected.0) {
                expected = (expected.0 + 1, 0);
            }
        }
    }

    use crate::safe::objects::Latch;
    use crate::safe::writer::Writer;

    fn a_writer() -> u64 {
        insert(Kind::Writer, Object::Writer(Latch::new(Writer::default()))).expect("a handle")
    }

    /// The lookup the gate forbids: by slot alone, the generation ignored.
    fn by_slot_alone(handle: u64) -> Option<Arc<Entry>> {
        slot(index_of(handle))?.entry.load_full()
    }

    /// CANARY for "a freed, stale or wrong-kind handle is refused, never
    /// dereferenced". The violation is applied — the handle is looked up by
    /// its slot, with no comparison of the sixty-four bits it was issued
    /// under — and the stale handle is shown to reach the object that took
    /// its slot. So the refusal the tests of this crate see is the
    /// generation's doing, and a lookup without it would be caught.
    #[test]
    fn canary_a_lookup_by_slot_alone_hands_a_freed_handle_the_object_that_took_its_slot() {
        // Other tests share the table and may take the freed slot first: so
        // this is tried until a handle of this test's own takes it.
        for _ in 0..200 {
            let stale = a_writer();
            remove(stale, &[Kind::Writer]).expect("freed");
            let mut issued = Vec::new();
            let reused = (0..64).find_map(|_| {
                let next = a_writer();
                issued.push(next);
                (index_of(next) == index_of(stale)).then_some(next)
            });
            let verdict = reused.map(|reused| {
                assert_ne!(stale, reused, "one slot, and another generation");
                let reached = by_slot_alone(stale).expect("the slot holds an object");
                (
                    reached.handle == reused,
                    get(stale, &[Kind::Writer]).err().map(|e| e.code()),
                )
            });
            for handle in issued {
                remove(handle, &[Kind::Writer]).expect("freed");
            }
            if let Some((violation_reaches_the_new_object, as_it_is)) = verdict {
                assert!(
                    violation_reaches_the_new_object,
                    "a lookup by slot alone must hand the stale handle the slot's new object: that is the defect \
                     the generation exists to prevent"
                );
                assert_eq!(as_it_is, Some(ErrorCode::InvalidHandle), "and the lookup as it is refuses it");
                return;
            }
        }
        panic!("in 200 attempts a freed slot was never reissued to this test: the canary could not be applied");
    }

    /// CANARY for the same gate's other half. The violation — a lookup that
    /// does not compare kinds — finds a writer under a handle a session was
    /// asked for; the lookup as it is refuses it by name.
    #[test]
    fn canary_a_lookup_that_ignores_the_kind_takes_a_handle_of_any_kind() {
        let writer = a_writer();
        let found = live_entry(writer).expect("a lookup with no kind in it finds the object");
        assert!(found.kind == Kind::Writer, "and it is a writer, where a session was asked for");
        let refused = get(writer, &[Kind::Session]).err().expect("of another kind");
        assert_eq!(refused.code(), ErrorCode::InvalidHandle);
        assert!(refused.message().contains("a writer"), "{}", refused.message());
        remove(writer, &[Kind::Writer]).expect("freed");
    }

    #[test]
    fn a_handle_is_its_three_parts_and_never_zero() {
        let h = pack(Kind::Session, 7, 42);
        assert_eq!(h >> 56, 4);
        assert_eq!((h >> 32) & 0xFF_FFFF, 7);
        assert_eq!(index_of(h), 42);
        assert_ne!(pack(Kind::Error, 0, 0), 0, "kind zero does not exist, so no handle is zero");
    }
}
