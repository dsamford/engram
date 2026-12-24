//! The pull-reader: reading Engram Value Encoding 1 one value at a time.
//!
//! # What it is for
//!
//! A C program that wants a row's third column as an integer should not
//! have to write a PackStream decoder to get it. The reader is that decoder,
//! turned inside out: it sits on the next value, says what kind it is, and
//! each `engram_read_*` call takes one value and moves on.
//!
//! # How containers work
//!
//! Reading a list's header ENTERS the list: the reader says how many
//! elements it has, and the next that-many reads are its elements. When the
//! last is read the reader is back in whatever held the list, with nothing
//! for the caller to close. A map is the same with twice the count — a key,
//! which is a string, then its value. A node is entered too: after its id
//! come its labels, a list of strings, and its properties, a map; the
//! element-id string the encoding carries after them is stepped over when
//! the properties are finished, so a caller never meets it.
//!
//! # It does not recurse, and it does not trust its bytes
//!
//! The frames of the containers it is inside are a `Vec`. Skipping a value —
//! however deep — is a loop with a count of values still to step over. Every
//! read is bounds-checked against the buffer: a reader over bytes a caller
//! supplied is reading untrusted input, and a truncated or malformed buffer
//! is answered with a code and a byte offset.
//!
//! # A read that fails moves nothing
//!
//! Every read is a transaction ([`attempt`]): where the reader is, and the
//! containers it is inside, are noted before it and put back if it fails —
//! for ANY reason, not only "that is not the kind you asked for". A reader
//! left in the middle of a value it refused would answer the next call from
//! there: over the two bytes `C9 05` — a 16-bit integer cut short — a first
//! `engram_read_int64` fails, and a second would then read the `05` as the
//! integer five. A wrong answer with a status of OK is the worst thing this
//! interface could hand back, so a failed read is always as if never made.
//!
//! # Where the text it hands out lives
//!
//! A string in the encoding has no NUL after it, and a C program is promised
//! one. So each string read is copied into an arena with its NUL, and the
//! pointer handed out is into the arena — which keeps every string it was
//! given until the result moves to its next row, or the reader is freed.
//! The arena's chunks are never grown in place, so an earlier pointer is not
//! moved by a later read.

use engram::{Error, ErrorCode};
use engram_bolt::packstream::{
    SIG_DATE, SIG_DATETIME_OFFSET, SIG_DATETIME_ZONE_ID, SIG_DURATION, SIG_LOCAL_DATETIME, SIG_LOCAL_TIME,
    SIG_NODE, SIG_RELATIONSHIP, SIG_TIME, SIG_VECTOR,
};

use super::eve::{SIG_DATETIME_ZONED, SIG_MATRIX, SIG_PATH_FULL, SIG_PEER, SIG_SPARSE};
use super::handles::{self, Kind};
use super::objects::{Latch, Object};
use super::{consts, memory};

// ─── The arena ──────────────────────────────────────────────────────────────

/// The smallest chunk the arena allocates.
const ARENA_CHUNK: usize = 4096;

/// Text and vectors handed out by a reader, kept where they will not move.
#[derive(Default)]
pub(crate) struct Scratch {
    /// Each chunk is filled up to the capacity it was made with and never
    /// past it, so nothing in it is ever reallocated.
    text: Vec<Vec<u8>>,
    /// One allocation a vector: they are large, and read rarely.
    floats: Vec<Vec<f32>>,
}

impl Scratch {
    /// Forget everything handed out. The pointers a caller still holds are
    /// dead from here — which is what the header says a `next_row` does.
    pub(crate) fn clear(&mut self) {
        self.text.truncate(1);
        if let Some(first) = self.text.first_mut() {
            first.clear();
        }
        self.floats.clear();
    }

    /// Keep `bytes`, with a NUL after them, and return where they are.
    ///
    /// The length is one the bytes being read declared, so the room for it
    /// is asked for, not assumed: a string there is no memory to copy is
    /// refused.
    fn keep(&mut self, bytes: &[u8]) -> Result<&[u8], Error> {
        let need = bytes.len().saturating_add(1);
        let room = self.text.last().is_some_and(|chunk| chunk.capacity() - chunk.len() >= need);
        if !room {
            let mut chunk = Vec::new();
            memory::reserve(&mut chunk, need.max(ARENA_CHUNK), "the text a reader hands out")?;
            memory::reserve(&mut self.text, 1, "the text a reader hands out")?;
            self.text.push(chunk);
        }
        let Some(chunk) = self.text.last_mut() else {
            return Ok(&[]);
        };
        let start = chunk.len();
        chunk.extend_from_slice(bytes);
        chunk.push(0);
        Ok(&chunk[start..start + bytes.len()])
    }

    fn keep_floats(&mut self, floats: Vec<f32>) -> Result<&[f32], Error> {
        memory::reserve(&mut self.floats, 1, "a vector's coordinates")?;
        self.floats.push(floats);
        Ok(self.floats.last().map_or(&[], Vec::as_slice))
    }
}

// ─── The cursor ─────────────────────────────────────────────────────────────

/// A container the reader is inside.
#[derive(Debug, Clone, Copy)]
struct Frame {
    /// Values of it still to be read.
    remaining: u64,
    /// Values the encoding carries after those, which the reader steps over
    /// when the last is read: a node's element id.
    tail: u8,
}

/// Where a reader is in its bytes.
#[derive(Debug, Clone, Default)]
pub(crate) struct Cursor {
    at: usize,
    frames: Vec<Frame>,
    /// Where it was when the read in progress began ([`Cursor::mark`]).
    marked_at: usize,
    /// The frames it had then. Kept between reads so that noting them costs
    /// a copy of a few words and no allocation.
    marked: Vec<Frame>,
}

impl Cursor {
    /// On nothing: every read is refused until it is positioned.
    pub(crate) fn nowhere() -> Cursor {
        Cursor::default()
    }

    /// At `at`, with `values` values to read from there. `u64::MAX` is
    /// "until the bytes end", for a reader over a caller's buffer.
    pub(crate) fn at(at: usize, values: u64) -> Cursor {
        Cursor {
            at,
            frames: vec![Frame {
                remaining: values,
                tail: 0,
            }],
            marked_at: at,
            marked: Vec::new(),
        }
    }

    /// Note where the cursor is, for [`Cursor::rewind`].
    fn mark(&mut self) {
        self.marked_at = self.at;
        self.marked.clear();
        self.marked.extend_from_slice(&self.frames);
    }

    /// Put the cursor back where [`Cursor::mark`] noted it.
    fn rewind(&mut self) {
        self.at = self.marked_at;
        std::mem::swap(&mut self.frames, &mut self.marked);
    }
}

/// Run one read as a transaction: if it fails, the cursor is where it was
/// before it. See the module documentation for why every failure, and not
/// only a wrong kind, must leave the reader unmoved.
pub(crate) fn attempt<R>(
    bytes: &[u8],
    cursor: &mut Cursor,
    read: impl FnOnce(&mut Reader<'_>) -> Result<R, Error>,
) -> Result<R, Error> {
    cursor.mark();
    let answered = read(&mut Reader::new(bytes, cursor));
    if answered.is_err() {
        cursor.rewind();
    }
    answered
}

/// "Until the bytes end".
const OPEN_ENDED: u64 = u64::MAX;

fn malformed(at: usize, what: &str) -> Error {
    Error::new(
        ErrorCode::InvalidArgument,
        format!("the bytes are not Engram Value Encoding 1: {what} at byte {at}"),
    )
}

fn nothing_left() -> Error {
    Error::new(
        ErrorCode::EndOfData,
        "nothing is left to read here: the row, list or map is finished, or no row is positioned",
    )
}

/// What a value's first bytes say it is.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Head {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    /// A string of this many bytes, which follow.
    Str(usize),
    /// A byte array of this many bytes, which follow.
    Bytes(usize),
    /// A list of this many values, which follow.
    List(u64),
    /// A map of this many entries, which follow.
    Map(u64),
    /// A structure of this many fields, which follow, and its tag.
    Struct(u8, u8),
}

/// The name of a kind, for a refusal that says what was there.
fn kind_name(kind: i32) -> &'static str {
    match kind {
        consts::ENGRAM_KIND_NULL => "null",
        consts::ENGRAM_KIND_BOOL => "a boolean",
        consts::ENGRAM_KIND_INT => "an integer",
        consts::ENGRAM_KIND_FLOAT => "a float",
        consts::ENGRAM_KIND_STRING => "a string",
        consts::ENGRAM_KIND_LIST => "a list",
        consts::ENGRAM_KIND_MAP => "a map",
        consts::ENGRAM_KIND_NODE => "a node",
        consts::ENGRAM_KIND_RELATIONSHIP => "a relationship",
        consts::ENGRAM_KIND_PATH => "a path",
        consts::ENGRAM_KIND_DATE => "a date",
        consts::ENGRAM_KIND_TIME => "a time",
        consts::ENGRAM_KIND_LOCAL_TIME => "a local time",
        consts::ENGRAM_KIND_DATETIME => "a datetime",
        consts::ENGRAM_KIND_LOCAL_DATETIME => "a local datetime",
        consts::ENGRAM_KIND_DURATION => "a duration",
        consts::ENGRAM_KIND_PEER => "a peer",
        consts::ENGRAM_KIND_VECTOR => "a vector",
        consts::ENGRAM_KIND_MATRIX => "a matrix",
        consts::ENGRAM_KIND_SPARSE => "a sparse vector",
        _ => "nothing",
    }
}

/// An instant, as `engram_read_datetime` hands it out.
pub(crate) struct Instant<'s> {
    /// Seconds since the epoch, in UTC.
    pub(crate) seconds: i64,
    /// Nanoseconds within the second.
    pub(crate) nanos: u32,
    /// The offset from UTC it is shown at, in seconds.
    pub(crate) offset: i32,
    /// The named zone it was given in, if it has one.
    pub(crate) zone: Option<&'s [u8]>,
}

/// A reader over `bytes`, at `cursor`.
pub(crate) struct Reader<'a> {
    bytes: &'a [u8],
    cursor: &'a mut Cursor,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(bytes: &'a [u8], cursor: &'a mut Cursor) -> Reader<'a> {
        Reader { bytes, cursor }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let end = self.cursor.at.checked_add(n).filter(|end| *end <= self.bytes.len());
        let Some(end) = end else {
            return Err(malformed(self.bytes.len(), "the bytes end in the middle of a value"));
        };
        let taken = &self.bytes[self.cursor.at..end];
        self.cursor.at = end;
        Ok(taken)
    }

    fn byte(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }

    fn be16(&mut self) -> Result<u16, Error> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn be32(&mut self) -> Result<u32, Error> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn be64(&mut self) -> Result<[u8; 8], Error> {
        let b = self.take(8)?;
        let mut eight = [0u8; 8];
        eight.copy_from_slice(b);
        Ok(eight)
    }

    /// The next value's head: its marker and size, and for a scalar the
    /// value itself. Moves past them, and not past a string's or a byte
    /// array's contents.
    fn head(&mut self) -> Result<Head, Error> {
        let at = self.cursor.at;
        let marker = self.byte()?;
        Ok(match marker {
            0xC0 => Head::Null,
            0xC2 => Head::Bool(false),
            0xC3 => Head::Bool(true),
            0x00..=0x7F => Head::Int(i64::from(marker)),
            0xF0..=0xFF => Head::Int(i64::from(marker as i8)),
            0xC8 => Head::Int(i64::from(self.byte()? as i8)),
            0xC9 => Head::Int(i64::from(self.be16()? as i16)),
            0xCA => Head::Int(i64::from(self.be32()? as i32)),
            0xCB => Head::Int(i64::from_be_bytes(self.be64()?)),
            0xC1 => Head::Float(f64::from_be_bytes(self.be64()?)),
            0x80..=0x8F => Head::Str(usize::from(marker & 0x0F)),
            0xD0 => Head::Str(usize::from(self.byte()?)),
            0xD1 => Head::Str(usize::from(self.be16()?)),
            0xD2 => Head::Str(self.be32()? as usize),
            0xCC => Head::Bytes(usize::from(self.byte()?)),
            0xCD => Head::Bytes(usize::from(self.be16()?)),
            0xCE => Head::Bytes(self.be32()? as usize),
            0x90..=0x9F => Head::List(u64::from(marker & 0x0F)),
            0xD4 => Head::List(u64::from(self.byte()?)),
            0xD5 => Head::List(u64::from(self.be16()?)),
            0xD6 => Head::List(u64::from(self.be32()?)),
            0xA0..=0xAF => Head::Map(u64::from(marker & 0x0F)),
            0xD8 => Head::Map(u64::from(self.byte()?)),
            0xD9 => Head::Map(u64::from(self.be16()?)),
            0xDA => Head::Map(u64::from(self.be32()?)),
            0xB0..=0xBF => Head::Struct(marker & 0x0F, self.byte()?),
            other => return Err(malformed(at, &format!("the marker 0x{other:02X} is not one"))),
        })
    }

    /// The kind a head is, as `ENGRAM_KIND_*`.
    fn kind_of(head: Head, at: usize) -> Result<i32, Error> {
        Ok(match head {
            Head::Null => consts::ENGRAM_KIND_NULL,
            Head::Bool(_) => consts::ENGRAM_KIND_BOOL,
            Head::Int(_) => consts::ENGRAM_KIND_INT,
            Head::Float(_) => consts::ENGRAM_KIND_FLOAT,
            Head::Str(_) => consts::ENGRAM_KIND_STRING,
            Head::List(_) => consts::ENGRAM_KIND_LIST,
            Head::Map(_) => consts::ENGRAM_KIND_MAP,
            Head::Bytes(_) => {
                return Err(malformed(
                    at,
                    "a byte array where a value belongs (one is only ever a field of a vector, a matrix or \
                     a sparse vector)",
                ));
            }
            Head::Struct(_, tag) => match tag {
                SIG_NODE => consts::ENGRAM_KIND_NODE,
                SIG_RELATIONSHIP => consts::ENGRAM_KIND_RELATIONSHIP,
                SIG_PATH_FULL => consts::ENGRAM_KIND_PATH,
                SIG_PEER => consts::ENGRAM_KIND_PEER,
                SIG_DATE => consts::ENGRAM_KIND_DATE,
                SIG_TIME => consts::ENGRAM_KIND_TIME,
                SIG_LOCAL_TIME => consts::ENGRAM_KIND_LOCAL_TIME,
                SIG_DATETIME_OFFSET | SIG_DATETIME_ZONE_ID | SIG_DATETIME_ZONED => consts::ENGRAM_KIND_DATETIME,
                SIG_LOCAL_DATETIME => consts::ENGRAM_KIND_LOCAL_DATETIME,
                SIG_DURATION => consts::ENGRAM_KIND_DURATION,
                SIG_VECTOR => consts::ENGRAM_KIND_VECTOR,
                SIG_MATRIX => consts::ENGRAM_KIND_MATRIX,
                SIG_SPARSE => consts::ENGRAM_KIND_SPARSE,
                other => {
                    return Err(malformed(at, &format!("the structure 0x{other:02X} is no value")));
                }
            },
        })
    }

    /// Whether a value is there to read; refused when none is.
    fn ready(&self) -> Result<(), Error> {
        match self.cursor.frames.last() {
            Some(frame) if frame.remaining > 0 => {
                if self.cursor.at >= self.bytes.len() {
                    if frame.remaining == OPEN_ENDED && self.cursor.frames.len() == 1 {
                        return Err(nothing_left());
                    }
                    return Err(malformed(self.bytes.len(), "the bytes end where a value was promised"));
                }
                Ok(())
            }
            _ => Err(nothing_left()),
        }
    }

    /// Step over `values` values, however deep. A loop, never a recursion.
    fn skip_values(&mut self, values: u64) -> Result<(), Error> {
        let mut owed = values;
        while owed > 0 {
            owed -= 1;
            match self.head()? {
                Head::Str(n) | Head::Bytes(n) => {
                    self.take(n)?;
                }
                Head::List(n) => owed = owed.saturating_add(n),
                Head::Map(n) => owed = owed.saturating_add(n.saturating_mul(2)),
                Head::Struct(fields, _) => owed = owed.saturating_add(u64::from(fields)),
                Head::Null | Head::Bool(_) | Head::Int(_) | Head::Float(_) => {}
            }
        }
        Ok(())
    }

    /// Leave every container whose last value has been read, stepping over
    /// what the encoding carries after it.
    fn settle(&mut self) -> Result<(), Error> {
        while self.cursor.frames.len() > 1 {
            let Some(frame) = self.cursor.frames.last().copied() else {
                break;
            };
            if frame.remaining > 0 {
                break;
            }
            self.skip_values(u64::from(frame.tail))?;
            self.cursor.frames.pop();
        }
        Ok(())
    }

    /// One value of the container the reader is in has been taken.
    fn took_one(&mut self) {
        if let Some(frame) = self.cursor.frames.last_mut() {
            if frame.remaining != OPEN_ENDED {
                frame.remaining = frame.remaining.saturating_sub(1);
            }
        }
    }

    /// A scalar was read: count it, and leave what it finished.
    fn consumed(&mut self) -> Result<(), Error> {
        self.took_one();
        self.settle()
    }

    /// A container was entered: it is one value of its parent, and its own
    /// values come next.
    fn enter(&mut self, remaining: u64, tail: u8) -> Result<(), Error> {
        self.took_one();
        self.cursor.frames.push(Frame { remaining, tail });
        self.settle()
    }

    /// Read the next value's head, or put the reader back and refuse when it
    /// is not the kind `reads` reads.
    fn expect(&mut self, reads: &str, accept: impl FnOnce(Head) -> bool) -> Result<Head, Error> {
        self.ready()?;
        let start = self.cursor.at;
        let head = self.head()?;
        if accept(head) {
            return Ok(head);
        }
        self.cursor.at = start;
        let found = Reader::kind_of(head, start).map(kind_name).unwrap_or("a byte array");
        Err(Error::new(
            ErrorCode::WrongKind,
            format!("the next value is {found}, and {reads}"),
        ))
    }

    /// One integer field of a structure being read.
    fn field_int(&mut self, tag: u8, what: &str) -> Result<i64, Error> {
        let at = self.cursor.at;
        match self.head()? {
            Head::Int(i) => Ok(i),
            _ => Err(malformed(at, &format!("the {what} of structure 0x{tag:02X} is not an integer"))),
        }
    }

    /// One string field of a structure being read.
    fn field_text(&mut self, tag: u8, what: &str) -> Result<&'a [u8], Error> {
        let at = self.cursor.at;
        match self.head()? {
            Head::Str(n) => {
                let text = self.take(n)?;
                std::str::from_utf8(text)
                    .map_err(|_| Error::new(ErrorCode::InvalidUtf8, format!("the {what} at byte {at} is not UTF-8")))?;
                Ok(text)
            }
            _ => Err(malformed(at, &format!("the {what} of structure 0x{tag:02X} is not a string"))),
        }
    }

    /// One byte-array field of a structure being read.
    fn field_bytes(&mut self, tag: u8, what: &str) -> Result<&'a [u8], Error> {
        let at = self.cursor.at;
        match self.head()? {
            Head::Bytes(n) => self.take(n),
            _ => Err(malformed(at, &format!("the {what} of structure 0x{tag:02X} is not a byte array"))),
        }
    }

    fn fields(at: usize, tag: u8, found: u8, wanted: u8) -> Result<(), Error> {
        if found == wanted {
            return Ok(());
        }
        Err(malformed(
            at,
            &format!("structure 0x{tag:02X} has {found} field(s), where it has {wanted}"),
        ))
    }

    // ── What the exported functions call ────────────────────────────────

    /// The kind of the next value, or `ENGRAM_KIND_END` when the row — or
    /// the buffer — has no more. Reads nothing.
    pub(crate) fn kind(&mut self) -> Result<i32, Error> {
        match self.ready() {
            Ok(()) => {}
            // "Nothing left" is an answer here, not a refusal — but bytes
            // that end where a value was promised are still malformed.
            Err(e) if e.code() == ErrorCode::EndOfData => return Ok(consts::ENGRAM_KIND_END),
            Err(e) => return Err(e),
        }
        let start = self.cursor.at;
        let head = self.head();
        self.cursor.at = start;
        Reader::kind_of(head?, start)
    }

    /// Step over the next value, whatever it is.
    pub(crate) fn skip(&mut self) -> Result<(), Error> {
        self.ready()?;
        self.skip_values(1)?;
        self.consumed()
    }

    /// The next value's own bytes, and step over it.
    pub(crate) fn raw(&mut self) -> Result<&'a [u8], Error> {
        self.ready()?;
        let start = self.cursor.at;
        self.skip_values(1)?;
        let encoded = &self.bytes[start..self.cursor.at];
        self.consumed()?;
        Ok(encoded)
    }

    /// Read a `null`.
    pub(crate) fn null(&mut self) -> Result<(), Error> {
        self.expect("engram_read_null reads a null", |h| matches!(h, Head::Null))?;
        self.consumed()
    }

    /// Read a boolean.
    pub(crate) fn bool(&mut self) -> Result<bool, Error> {
        let head = self.expect("engram_read_bool reads a boolean", |h| matches!(h, Head::Bool(_)))?;
        self.consumed()?;
        Ok(matches!(head, Head::Bool(true)))
    }

    /// Read an integer.
    pub(crate) fn int(&mut self) -> Result<i64, Error> {
        let head = self.expect("engram_read_int64 reads an integer", |h| matches!(h, Head::Int(_)))?;
        self.consumed()?;
        match head {
            Head::Int(i) => Ok(i),
            _ => Ok(0),
        }
    }

    /// Read a float. An integer is not one: the two are kept apart.
    pub(crate) fn float(&mut self) -> Result<f64, Error> {
        let head = self.expect("engram_read_float64 reads a float", |h| matches!(h, Head::Float(_)))?;
        self.consumed()?;
        match head {
            Head::Float(f) => Ok(f),
            _ => Ok(0.0),
        }
    }

    /// Read a string: a value, or a map's key.
    pub(crate) fn string<'s>(&mut self, scratch: &'s mut Scratch) -> Result<&'s [u8], Error> {
        let at = self.cursor.at;
        let head = self.expect("engram_read_string reads a string", |h| matches!(h, Head::Str(_)))?;
        let Head::Str(n) = head else {
            return Ok(&[]);
        };
        let text = self.take(n)?;
        if std::str::from_utf8(text).is_err() {
            return Err(Error::new(
                ErrorCode::InvalidUtf8,
                format!("the string at byte {at} is not UTF-8"),
            ));
        }
        self.consumed()?;
        scratch.keep(text)
    }

    /// Enter a list: its element count. The next that-many values are its
    /// elements.
    pub(crate) fn list(&mut self) -> Result<u64, Error> {
        let head = self.expect("engram_read_list reads a list", |h| matches!(h, Head::List(_)))?;
        let Head::List(n) = head else {
            return Ok(0);
        };
        self.enter(n, 0)?;
        Ok(n)
    }

    /// Enter a map: its entry count. The next values are a key and its
    /// value, that many times.
    pub(crate) fn map(&mut self) -> Result<u64, Error> {
        let head = self.expect("engram_read_map reads a map", |h| matches!(h, Head::Map(_)))?;
        let Head::Map(n) = head else {
            return Ok(0);
        };
        self.enter(n.saturating_mul(2), 0)?;
        Ok(n)
    }

    /// Enter a node: its id. The next two values are its labels — a list of
    /// strings — and its properties, a map.
    pub(crate) fn node(&mut self) -> Result<u64, Error> {
        let at = self.cursor.at;
        let head = self.expect("engram_read_node reads a node", |h| {
            matches!(h, Head::Struct(_, SIG_NODE))
        })?;
        let Head::Struct(fields, tag) = head else {
            return Ok(0);
        };
        Reader::fields(at, tag, fields, 4)?;
        let id = self.field_int(tag, "id")?;
        // Labels and properties are the caller's to read; the element id
        // after them is stepped over.
        self.enter(2, 1)?;
        u64::try_from(id).map_err(|_| malformed(at, "a node's id is negative"))
    }

    /// Enter a relationship: its id, the ids of the nodes it starts and ends
    /// at, and its type. The next value is its properties, a map.
    pub(crate) fn relationship<'s>(&mut self, scratch: &'s mut Scratch) -> Result<(u64, u64, u64, &'s [u8]), Error> {
        let at = self.cursor.at;
        let head = self.expect("engram_read_relationship reads a relationship", |h| {
            matches!(h, Head::Struct(_, SIG_RELATIONSHIP))
        })?;
        let Head::Struct(fields, tag) = head else {
            return Ok((0, 0, 0, &[]));
        };
        Reader::fields(at, tag, fields, 8)?;
        let negative = |_| malformed(at, "a relationship's id is negative");
        let id = u64::try_from(self.field_int(tag, "id")?).map_err(negative)?;
        let start = u64::try_from(self.field_int(tag, "start")?).map_err(negative)?;
        let end = u64::try_from(self.field_int(tag, "end")?).map_err(negative)?;
        let rel_type = self.field_text(tag, "type")?;
        // The properties are the caller's to read; the three element ids
        // after them are stepped over.
        self.enter(1, 3)?;
        Ok((id, start, end, scratch.keep(rel_type)?))
    }

    /// Enter a path: how many nodes and relationships it holds. The next
    /// that-many values are they, alternating, a node first and last.
    pub(crate) fn path(&mut self) -> Result<u64, Error> {
        let at = self.cursor.at;
        let head = self.expect(
            "engram_read_path reads a path (in the compatible encoding a path is a list: read it with \
             engram_read_list)",
            |h| matches!(h, Head::Struct(_, SIG_PATH_FULL)),
        )?;
        let Head::Struct(fields, tag) = head else {
            return Ok(0);
        };
        Reader::fields(at, tag, fields, 1)?;
        let inner = self.cursor.at;
        let Head::List(n) = self.head()? else {
            return Err(malformed(inner, "a path's field is not a list"));
        };
        self.enter(n, 0)?;
        Ok(n)
    }

    /// Enter a peer: the realm and namespace it was read from. The next
    /// value is the node or relationship itself.
    pub(crate) fn peer(&mut self) -> Result<(u32, u32), Error> {
        let at = self.cursor.at;
        let head = self.expect(
            "engram_read_peer reads a peer (in the compatible encoding a peer is its node or relationship)",
            |h| matches!(h, Head::Struct(_, SIG_PEER)),
        )?;
        let Head::Struct(fields, tag) = head else {
            return Ok((0, 0));
        };
        Reader::fields(at, tag, fields, 3)?;
        let out_of_range = |_| malformed(at, "a peer's realm or namespace is not a 32-bit number");
        let realm = u32::try_from(self.field_int(tag, "realm")?).map_err(out_of_range)?;
        let namespace = u32::try_from(self.field_int(tag, "namespace")?).map_err(out_of_range)?;
        self.enter(1, 0)?;
        Ok((realm, namespace))
    }

    /// Read a structure whose fields are all integers.
    fn ints<const N: usize>(&mut self, reads: &str, want: u8) -> Result<[i64; N], Error> {
        let at = self.cursor.at;
        let head = self.expect(reads, |h| matches!(h, Head::Struct(_, tag) if tag == want))?;
        let Head::Struct(fields, tag) = head else {
            return Ok([0; N]);
        };
        Reader::fields(at, tag, fields, N as u8)?;
        let mut values = [0i64; N];
        for value in &mut values {
            *value = self.field_int(tag, "field")?;
        }
        self.consumed()?;
        Ok(values)
    }

    /// Read a date: days since 1970-01-01.
    pub(crate) fn date(&mut self) -> Result<i64, Error> {
        let [days] = self.ints::<1>("engram_read_date reads a date", SIG_DATE)?;
        Ok(days)
    }

    /// Read a time of day with its UTC offset: nanoseconds since midnight,
    /// and the offset in seconds.
    pub(crate) fn time(&mut self) -> Result<(i64, i32), Error> {
        let at = self.cursor.at;
        let [nanos, offset] = self.ints::<2>("engram_read_time reads a time", SIG_TIME)?;
        let offset = i32::try_from(offset).map_err(|_| malformed(at, "a time's offset is not a 32-bit number"))?;
        Ok((nanos, offset))
    }

    /// Read a time of day with no offset: nanoseconds since midnight.
    pub(crate) fn local_time(&mut self) -> Result<i64, Error> {
        let [nanos] = self.ints::<1>("engram_read_local_time reads a local time", SIG_LOCAL_TIME)?;
        Ok(nanos)
    }

    /// Read an instant: seconds since the epoch, nanoseconds within the
    /// second, the offset it is shown at, and the named zone it was given
    /// in, if it has one.
    ///
    /// Three structures are an instant. The compatible encoding's two each
    /// carry half of it — an offset, or a zone name — as Bolt does; the full
    /// encoding's own carries both.
    pub(crate) fn datetime<'s>(&mut self, scratch: &'s mut Scratch) -> Result<Instant<'s>, Error> {
        let at = self.cursor.at;
        let head = self.expect("engram_read_datetime reads a datetime", |h| {
            matches!(
                h,
                Head::Struct(_, SIG_DATETIME_OFFSET | SIG_DATETIME_ZONE_ID | SIG_DATETIME_ZONED)
            )
        })?;
        let Head::Struct(fields, tag) = head else {
            return Ok(Instant {
                seconds: 0,
                nanos: 0,
                offset: 0,
                zone: None,
            });
        };
        Reader::fields(at, tag, fields, if tag == SIG_DATETIME_ZONED { 4 } else { 3 })?;
        let seconds = self.field_int(tag, "seconds")?;
        let nanos = u32::try_from(self.field_int(tag, "nanoseconds")?)
            .map_err(|_| malformed(at, "a datetime's nanoseconds are not a 32-bit number"))?;
        let offset_of = |i: i64| i32::try_from(i).map_err(|_| malformed(at, "a datetime's offset is not a 32-bit number"));
        let (offset, zone) = match tag {
            SIG_DATETIME_OFFSET => (offset_of(self.field_int(tag, "offset")?)?, None),
            SIG_DATETIME_ZONE_ID => (0, Some(self.field_text(tag, "zone")?)),
            _ => {
                let offset = offset_of(self.field_int(tag, "offset")?)?;
                (offset, Some(self.field_text(tag, "zone")?))
            }
        };
        self.consumed()?;
        let zone = match zone {
            Some(zone) => Some(scratch.keep(zone)?),
            None => None,
        };
        Ok(Instant {
            seconds,
            nanos,
            offset,
            zone,
        })
    }

    /// Read a date and time with no offset: seconds since the epoch as if
    /// UTC, and nanoseconds within the second.
    pub(crate) fn local_datetime(&mut self) -> Result<(i64, u32), Error> {
        let at = self.cursor.at;
        let [seconds, nanos] =
            self.ints::<2>("engram_read_local_datetime reads a local datetime", SIG_LOCAL_DATETIME)?;
        let nanos =
            u32::try_from(nanos).map_err(|_| malformed(at, "a local datetime's nanoseconds are not a 32-bit number"))?;
        Ok((seconds, nanos))
    }

    /// Read a duration: months, days, seconds and nanoseconds, kept apart.
    pub(crate) fn duration(&mut self) -> Result<(i64, i64, i64, i32), Error> {
        let at = self.cursor.at;
        let [months, days, seconds, nanos] = self.ints::<4>("engram_read_duration reads a duration", SIG_DURATION)?;
        let nanos = i32::try_from(nanos).map_err(|_| malformed(at, "a duration's nanoseconds are not a 32-bit number"))?;
        Ok((months, days, seconds, nanos))
    }

    /// Read a vector as 32-bit floats. A vector held at another coordinate
    /// type is converted; one held wider than a float loses what a float
    /// cannot hold, and its exact coordinates are in its bytes.
    pub(crate) fn vector_f32<'s>(&mut self, scratch: &'s mut Scratch) -> Result<&'s [f32], Error> {
        let at = self.cursor.at;
        let head = self.expect(
            "engram_read_vector_f32 reads a vector (in the compatible encoding a vector is a list of numbers)",
            |h| matches!(h, Head::Struct(_, SIG_VECTOR)),
        )?;
        let Head::Struct(fields, tag) = head else {
            return Ok(&[]);
        };
        Reader::fields(at, tag, fields, 2)?;
        let marker = match self.field_bytes(tag, "coordinate type")? {
            [marker] => *marker,
            _ => return Err(malformed(at, "a vector's coordinate type is not one byte")),
        };
        let data = self.field_bytes(tag, "coordinates")?;
        let width = match marker {
            0xC8 => 1,
            0xC9 => 2,
            0xCA | 0xC6 => 4,
            0xCB | 0xC1 => 8,
            other => {
                return Err(malformed(at, &format!("0x{other:02X} is not a vector's coordinate type")));
            }
        };
        if data.len() % width != 0 {
            return Err(malformed(at, "a vector's bytes are not a whole number of coordinates"));
        }
        // As many floats as the bytes being read say: asked for, not assumed.
        let mut floats: Vec<f32> = Vec::new();
        memory::reserve(&mut floats, data.len() / width, "a vector's coordinates")?;
        floats.extend(data.chunks_exact(width).map(|c| {
            match (marker, c) {
                (0xC8, [a]) => f32::from(*a as i8),
                (0xC9, [a, b]) => f32::from(i16::from_be_bytes([*a, *b])),
                (0xCA, [a, b, c, d]) => i32::from_be_bytes([*a, *b, *c, *d]) as f32,
                (0xC6, [a, b, c, d]) => f32::from_be_bytes([*a, *b, *c, *d]),
                (0xCB, [a, b, c, d, e, f, g, h]) => i64::from_be_bytes([*a, *b, *c, *d, *e, *f, *g, *h]) as f32,
                (_, [a, b, c, d, e, f, g, h]) => f64::from_be_bytes([*a, *b, *c, *d, *e, *f, *g, *h]) as f32,
                _ => 0.0,
            }
        }));
        self.consumed()?;
        scratch.keep_floats(floats)
    }
}

// ─── A reader over a caller's bytes ─────────────────────────────────────────

/// A reader a caller opened over bytes of its own: a copy of them, where the
/// reader is in them, and what it has handed out.
pub(crate) struct ReaderState {
    bytes: Vec<u8>,
    cursor: Cursor,
    scratch: Scratch,
}

/// Open a reader over a copy of `bytes`, at the first value in them. The
/// copy is as large as the caller's bytes, so the room for it is asked for:
/// a buffer there is no memory to copy is refused, with nothing opened.
pub(crate) fn open(bytes: &[u8]) -> Result<u64, Error> {
    let state = ReaderState {
        bytes: memory::copy_of(bytes, "a reader's copy of the bytes it was opened over")?,
        cursor: Cursor::at(0, OPEN_ENDED),
        scratch: Scratch::default(),
    };
    handles::insert(Kind::Reader, Object::Reader(Latch::new(state)))
}

/// Free a reader.
pub(crate) fn free(reader: u64) -> Result<(), Error> {
    let entry = handles::get_even_if_broken(reader, &[Kind::Reader])?;
    let state = entry.object().reader()?.take()?;
    handles::remove(reader, &[Kind::Reader])?;
    drop(state);
    Ok(())
}

/// Run `read` on the reader `handle` names: a reader over a caller's bytes,
/// or a result that is being read by cursor and is on a row.
pub(crate) fn with<R>(
    handle: u64,
    read: impl FnOnce(&mut Reader<'_>, &mut Scratch) -> Result<R, Error>,
) -> Result<R, Error> {
    let entry = handles::get(handle, &[Kind::Reader, Kind::Result])?;
    match entry.object() {
        Object::Reader(latch) => latch.with(|state| {
            let ReaderState { bytes, cursor, scratch } = state;
            attempt(bytes, cursor, |reader| read(reader, scratch))
        }),
        other => other.result()?.with(|state| {
            let (bytes, cursor, scratch) = state.row_reader()?;
            attempt(bytes, cursor, |reader| read(reader, scratch))
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::safe::eve::{self, Encoding};
    use engram_cypher::Value;
    use std::collections::BTreeMap;
    use std::sync::Arc;

    fn encoded(v: &Value) -> Vec<u8> {
        let mut out = Vec::new();
        eve::encode_value(v, Encoding::Full, &mut out).expect("encodes");
        out
    }

    fn node(id: u64) -> Value {
        Value::Node {
            id,
            labels: vec!["Person".to_string(), "Admin".to_string()],
            props: [
                ("name".to_string(), Value::Str("Ada".to_string())),
                ("tags".to_string(), Value::List(Arc::new(vec![Value::Int(1), Value::Int(2)]))),
            ]
            .into_iter()
            .collect::<BTreeMap<_, _>>(),
        }
    }

    #[test]
    fn a_node_is_entered_and_left_without_the_caller_meeting_its_element_id() {
        let bytes = encoded(&Value::List(Arc::new(vec![node(7), Value::Int(99)])));
        let mut cursor = Cursor::at(0, OPEN_ENDED);
        let mut scratch = Scratch::default();
        let mut r = Reader::new(&bytes, &mut cursor);
        assert_eq!(r.kind().expect("kind"), consts::ENGRAM_KIND_LIST);
        assert_eq!(r.list().expect("a list"), 2);
        assert_eq!(r.kind().expect("kind"), consts::ENGRAM_KIND_NODE);
        assert_eq!(r.node().expect("a node"), 7);
        assert_eq!(r.list().expect("labels"), 2);
        assert_eq!(r.string(&mut scratch).expect("label"), b"Person");
        assert_eq!(r.string(&mut scratch).expect("label"), b"Admin");
        assert_eq!(r.map().expect("properties"), 2);
        assert_eq!(r.string(&mut scratch).expect("key"), b"name");
        assert_eq!(r.string(&mut scratch).expect("value"), b"Ada");
        assert_eq!(r.string(&mut scratch).expect("key"), b"tags");
        assert_eq!(r.list().expect("tags"), 2);
        assert_eq!(r.int().expect("1"), 1);
        assert_eq!(r.int().expect("2"), 2);
        // The properties are finished: the element id was stepped over, and
        // the reader is on the list's second element.
        assert_eq!(r.int().expect("the value after the node"), 99);
        assert_eq!(r.kind().expect("kind"), consts::ENGRAM_KIND_END);
        assert_eq!(r.int().expect_err("nothing left").code(), ErrorCode::EndOfData);
    }

    #[test]
    fn a_read_of_the_wrong_kind_is_refused_and_moves_nothing() {
        let bytes = encoded(&Value::Str("text".to_string()));
        let mut cursor = Cursor::at(0, OPEN_ENDED);
        let mut scratch = Scratch::default();
        let mut r = Reader::new(&bytes, &mut cursor);
        let e = r.int().expect_err("a string is not an integer");
        assert_eq!(e.code(), ErrorCode::WrongKind);
        assert!(e.message().contains("a string"), "{}", e.message());
        assert_eq!(r.string(&mut scratch).expect("still there"), b"text");
    }

    #[test]
    fn skipping_steps_over_a_whole_value_and_raw_hands_back_exactly_its_bytes() {
        let first = node(1);
        let bytes = [encoded(&first), encoded(&Value::Int(5))].concat();
        let mut cursor = Cursor::at(0, OPEN_ENDED);
        let mut r = Reader::new(&bytes, &mut cursor);
        assert_eq!(r.raw().expect("the node's bytes"), encoded(&first));
        assert_eq!(r.int().expect("after it"), 5);

        let mut cursor = Cursor::at(0, OPEN_ENDED);
        let mut r = Reader::new(&bytes, &mut cursor);
        r.skip().expect("skipped");
        assert_eq!(r.int().expect("after it"), 5);
    }

    #[test]
    fn bytes_cut_short_anywhere_are_refused_with_a_code_and_never_read_past() {
        let whole = encoded(&Value::List(Arc::new(vec![
            node(3),
            Value::Str("a string long enough to have a length byte".to_string()),
            Value::Float(2.5),
        ])));
        for cut in 0..whole.len() {
            let bytes = &whole[..cut];
            let mut cursor = Cursor::at(0, OPEN_ENDED);
            let mut r = Reader::new(bytes, &mut cursor);
            match r.skip() {
                Err(e) => assert!(
                    matches!(e.code(), ErrorCode::InvalidArgument | ErrorCode::EndOfData),
                    "cut at {cut}: {e}"
                ),
                Ok(()) => panic!("a value cut at {cut} of {} was skipped whole", whole.len()),
            }
        }
    }

    /// What guards "a failed read moves nothing", for every way a read can
    /// fail and not only a wrong kind. Each case fails TWICE the same way —
    /// a reader left mid-value would answer the second differently — and the
    /// value after the bad one is then still where it was.
    #[test]
    fn a_read_that_fails_for_any_reason_leaves_the_reader_where_it_was() {
        // The bytes end inside a value: a 16-bit integer with one byte of
        // its two. Left after the marker, a retry would read 5.
        let cut = [0xC9u8, 0x05];
        let mut cursor = Cursor::at(0, OPEN_ENDED);
        for attempt_number in 0..3 {
            let e = attempt(&cut, &mut cursor, |r| r.int()).expect_err("an integer cut short is not an integer");
            assert_eq!(e.code(), ErrorCode::InvalidArgument, "attempt {attempt_number}: {e}");
            assert_eq!(cursor.at, 0, "attempt {attempt_number} moved the reader");
        }
        assert_eq!(attempt(&cut, &mut cursor, |r| r.kind()).expect_err("still malformed").code(), ErrorCode::InvalidArgument);

        // Text that is not UTF-8, then an integer. The string's bytes were
        // taken before they were checked.
        let not_text = [0x82u8, 0xFF, 0xFE, 0x07];
        let mut cursor = Cursor::at(0, OPEN_ENDED);
        let mut scratch = Scratch::default();
        for _ in 0..2 {
            let e = attempt(&not_text, &mut cursor, |r| r.string(&mut scratch).map(<[u8]>::len))
                .expect_err("not UTF-8");
            assert_eq!(e.code(), ErrorCode::InvalidUtf8);
        }
        attempt(&not_text, &mut cursor, |r| r.skip()).expect("the bad string can still be stepped over");
        assert_eq!(attempt(&not_text, &mut cursor, |r| r.int()).expect("the value after it"), 7);

        // A list of a time whose offset is no 32-bit number, then 9. The
        // time's fields were read, and the container it is in counted it,
        // before the offset was found wanting.
        let mut in_list = vec![0x92u8, 0xB2, SIG_TIME, 0x01, 0xCB];
        in_list.extend_from_slice(&(1i64 << 32).to_be_bytes());
        in_list.push(0x09);
        let mut cursor = Cursor::at(0, OPEN_ENDED);
        assert_eq!(attempt(&in_list, &mut cursor, |r| r.list()).expect("the list"), 2);
        for _ in 0..2 {
            let e = attempt(&in_list, &mut cursor, |r| r.time()).expect_err("an offset of 2^32 seconds");
            assert_eq!(e.code(), ErrorCode::InvalidArgument, "{e}");
            assert!(e.message().contains("offset"), "{e}");
        }
        assert_eq!(attempt(&in_list, &mut cursor, |r| r.kind()).expect("a kind"), consts::ENGRAM_KIND_TIME);
        attempt(&in_list, &mut cursor, |r| r.skip()).expect("stepped over");
        assert_eq!(attempt(&in_list, &mut cursor, |r| r.int()).expect("the list's second element"), 9);
        assert_eq!(attempt(&in_list, &mut cursor, |r| r.kind()).expect("a kind"), consts::ENGRAM_KIND_END);

        // A node whose id is a string: refused in a field, after the node's
        // header was read. The containers the reader is inside are put back
        // too, not only its position.
        let bad_node = [0x91u8, 0xB4, SIG_NODE, 0x81, b'x', 0x90, 0xA0, 0x80];
        let mut cursor = Cursor::at(0, OPEN_ENDED);
        assert_eq!(attempt(&bad_node, &mut cursor, |r| r.list()).expect("the list"), 1);
        let depth = cursor.frames.len();
        for _ in 0..2 {
            let e = attempt(&bad_node, &mut cursor, |r| r.node()).expect_err("a node's id is an integer");
            assert_eq!(e.code(), ErrorCode::InvalidArgument, "{e}");
            assert_eq!(cursor.frames.len(), depth, "a refused read left the reader inside what it refused");
        }
        attempt(&bad_node, &mut cursor, |r| r.skip()).expect("stepped over whole");
        assert_eq!(attempt(&bad_node, &mut cursor, |r| r.kind()).expect("a kind"), consts::ENGRAM_KIND_END);
    }

    /// What guards "a size the bytes declare is asked for, not assumed": a
    /// reader's copy, the text it hands out and a vector's floats each
    /// refuse, with a code, when there is no memory for them.
    #[test]
    fn what_a_reader_copies_is_refused_when_there_is_no_memory_for_it() {
        memory::set_ceiling(Some(32));
        let opened = open(&[0u8; 4096]);
        let mut scratch = Scratch::default();
        let kept = scratch.keep(&[b'x'; 8192]).map(<[u8]>::len);
        let floats = {
            // A vector of 1000 32-bit floats.
            let mut bytes = vec![0xB2u8, SIG_VECTOR, 0xCC, 0x01, 0xC6, 0xCD, 0x0F, 0xA0];
            bytes.extend_from_slice(&[0u8; 4000]);
            let mut cursor = Cursor::at(0, OPEN_ENDED);
            let mut scratch = Scratch::default();
            let read = attempt(&bytes, &mut cursor, |r| r.vector_f32(&mut scratch).map(<[f32]>::len));
            (read, cursor.at)
        };
        memory::set_ceiling(None);
        assert_eq!(opened.expect_err("no memory for the copy").code(), ErrorCode::InvalidArgument);
        assert_eq!(kept.expect_err("no memory for the text").code(), ErrorCode::InvalidArgument);
        assert_eq!(floats.0.expect_err("no memory for the floats").code(), ErrorCode::InvalidArgument);
        assert_eq!(floats.1, 0, "the refused vector is still there to read");
    }

    #[test]
    fn text_handed_out_stays_where_it_is_while_more_is_read() {
        let mut scratch = Scratch::default();
        let first = scratch.keep(b"first").expect("kept").as_ptr();
        // More than a chunk's worth, so the arena has to grow.
        for i in 0..2000 {
            let text = format!("string number {i}");
            assert_eq!(scratch.keep(text.as_bytes()).expect("kept"), text.as_bytes());
        }
        let again = scratch.text.first().map(|c| c.as_ptr());
        assert_eq!(again, Some(first), "the first chunk was reallocated under a pointer handed out");
        assert_eq!(scratch.text.first().map(|c| &c[..6]), Some(&b"first\0"[..]));
    }
}
