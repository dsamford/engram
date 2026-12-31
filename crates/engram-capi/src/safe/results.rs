//! A statement's result, as a caller holds it.
//!
//! # Two ways to read one, and why a result is only ever read one way
//!
//! **By chunk.** `engram_result_fetch` hands back one buffer holding many
//! rows, already encoded: a binding decodes it in its own language, in one
//! pass, with one call across the boundary for thousands of rows. This is
//! the fast way, and the one a binding should be built on.
//!
//! **By cursor.** `engram_result_next_row` moves to a row and the
//! `engram_read_*` functions take its values one at a time. This is the way
//! for a C program, which would otherwise need a decoder.
//!
//! The two keep different positions — a chunk is the next N rows, a cursor
//! is one row and a place in it — and a result read both ways would have to
//! say what a fetch means while a row is half read. It does not: the first
//! call decides, and the other family is refused from then on
//! ([`ErrorCode::WrongMode`]).
//!
//! # What is already in memory
//!
//! The engine materialises a whole result before it answers, so a result
//! here holds every row from the start: the row count is exact, and a fetch
//! never waits on the engine. The row budget bounds how large that can be.
//! Rows are ENCODED lazily, a chunk or a row at a time, into a buffer the
//! result reuses.
//!
//! # A row that cannot be encoded is passed over
//!
//! A row can hold a value this encoding refuses: one nested deeper than
//! `ENGRAM_MAX_DEPTH`. The fetch, or the `next_row`, that reaches it fails
//! and says why — and MOVES PAST it. Left on it, every later call would fail
//! on the same row for ever, and the rows after it could never be read: one
//! unreadable row would cost the caller the rest of the result. So the
//! failure is that row's, once, and the next call begins with the row after
//! it. The row count still counts it.
//!
//! # The chunk's memory is asked for
//!
//! A chunk is as large as the limits the caller passed allow — with none,
//! the whole result. Each row is encoded on its own, into a buffer as large
//! as that one row, and appended to the chunk with room that is asked for:
//! when there is none, the chunk ends with the rows it has, or the fetch is
//! refused if it has none. Nothing is passed over for that: the row is
//! there to fetch again with a smaller limit.

use engram::{Counters, Error, ErrorCode, ResultSet};
use engram_cypher::Value;
use engram_observe::sometimes;

use super::consts;
use super::errors::{nul_terminated, text_of};
use super::eve::{self, Encoding};
use super::handles::{self, Kind};
use super::memory;
use super::objects::{Latch, Object};
use super::reader::{Cursor, Scratch};

/// Room kept at the front of the chunk buffer for the list header that is
/// only known once the rows are counted: a header is at most five bytes.
const HEAD_ROOM: usize = 5;

/// How many bytes the header of a list of `rows` rows takes.
fn header_len(rows: usize) -> usize {
    match rows {
        0..=15 => 1,
        16..=0xFF => 2,
        0x100..=0xFFFF => 3,
        _ => 5,
    }
}

/// Where a result's rows come from.
enum Rows {
    /// A statement's, as the library returned them: read in place, never
    /// copied.
    Set(ResultSet),
    /// Rows this crate built: a report, a single node.
    Own(Vec<Vec<Value>>),
    /// Taken apart: the result is being dropped.
    Gone,
}

impl Rows {
    fn len(&self) -> usize {
        match self {
            Rows::Set(set) => set.len(),
            Rows::Own(rows) => rows.len(),
            Rows::Gone => 0,
        }
    }

    fn row(&self, i: usize) -> Option<&[Value]> {
        match self {
            Rows::Set(set) => set.engine_rows().get(i).map(Vec::as_slice),
            Rows::Own(rows) => rows.get(i).map(Vec::as_slice),
            Rows::Gone => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// Nothing has been read yet.
    Undecided,
    /// Being read by chunk.
    Chunk,
    /// Being read by cursor.
    Cursor,
}

/// A result. See the module documentation.
pub(crate) struct ResultState {
    rows: Rows,
    /// The column names, each with its NUL. Never changed after the result
    /// is made, which is what lets a name's pointer live as long as the
    /// result.
    names: Vec<Vec<u8>>,
    encoding: Encoding,
    mode: Mode,
    /// The next row to hand out.
    next: usize,
    /// The chunk last fetched.
    chunk: Vec<u8>,
    /// The row the cursor is on, encoded — or, for a result read by chunk,
    /// the one row being encoded before it is appended to the chunk.
    row: Vec<u8>,
    cursor: Cursor,
    scratch: Scratch,
}

impl Drop for ResultState {
    fn drop(&mut self) {
        // Taken apart with a loop: a deep value's own destructor recurses,
        // and this runs on the caller's stack.
        match std::mem::replace(&mut self.rows, Rows::Gone) {
            Rows::Set(set) => {
                for row in set.into_rows() {
                    eve::dismantle(row.into_values().into_iter().map(engram::Value::into_engine));
                }
            }
            Rows::Own(rows) => {
                for row in rows {
                    eve::dismantle(row);
                }
            }
            Rows::Gone => {}
        }
    }
}

fn wrong_mode(what: &str) -> Error {
    sometimes!("capi.a result was read the other way");
    Error::new(ErrorCode::WrongMode, what)
}

impl ResultState {
    /// The imported identities (ledger L-2348) of the result's nodes, where a
    /// statement's result has any.
    fn node_identities(&self) -> Option<std::sync::Arc<std::collections::BTreeMap<u64, String>>> {
        match &self.rows {
            Rows::Set(set) if !set.node_identities().is_empty() => Some(std::sync::Arc::clone(set.node_identities())),
            _ => None,
        }
    }

    /// The number the element ids of the result's own entities name, where it
    /// is of a database beside a home.
    fn ids_number(&self) -> Option<u32> {
        match &self.rows {
            Rows::Set(set) => set.ids_number(),
            _ => None,
        }
    }

    fn new(columns: &[String], rows: Rows) -> ResultState {
        ResultState {
            rows,
            names: columns.iter().map(|c| nul_terminated(c)).collect(),
            encoding: Encoding::Full,
            mode: Mode::Undecided,
            next: 0,
            chunk: Vec::new(),
            row: Vec::new(),
            cursor: Cursor::nowhere(),
            scratch: Scratch::default(),
        }
    }

    fn column_count(&self) -> usize {
        self.names.len()
    }

    fn column_name(&self, index: usize) -> Result<&[u8], Error> {
        match self.names.get(index) {
            Some(name) => Ok(text_of(name)),
            None => Err(Error::new(
                ErrorCode::InvalidArgument,
                format!("the result has {} column(s), and column {index} was asked for", self.names.len()),
            )),
        }
    }

    fn row_count(&self) -> u64 {
        self.rows.len() as u64
    }

    /// What the statement changed: nothing, for rows this crate built.
    fn counters(&self) -> Counters {
        match &self.rows {
            Rows::Set(set) => set.summary().counters,
            Rows::Own(_) | Rows::Gone => Counters::default(),
        }
    }

    fn set_encoding(&mut self, encoding: Encoding) -> Result<(), Error> {
        if self.mode != Mode::Undecided {
            return Err(wrong_mode(
                "the encoding is chosen before the first row is read, and this result has been read from",
            ));
        }
        self.encoding = encoding;
        Ok(())
    }

    /// The next rows, as one encoded list of rows, and how many it holds.
    ///
    /// At most `max_rows` rows (0: no limit) and — unless a single row is
    /// larger — at most `max_bytes` bytes (0: no limit). A chunk always
    /// holds at least one row while any is left: a row larger than
    /// `max_bytes` is returned alone rather than never.
    ///
    /// A row that cannot be encoded ends the chunk before it; the fetch that
    /// would BEGIN with it fails, and passes over it (see the module
    /// documentation).
    fn fetch(&mut self, max_rows: usize, max_bytes: usize) -> Result<(&[u8], usize), Error> {
        match self.mode {
            Mode::Cursor => {
                return Err(wrong_mode(
                    "this result is being read by cursor (engram_result_next_row): it cannot also be fetched \
                     in chunks",
                ));
            }
            Mode::Undecided | Mode::Chunk => self.mode = Mode::Chunk,
        }
        self.chunk.clear();
        self.chunk.resize(HEAD_ROOM, 0);
        // A list's header counts in 32 bits: that many rows a chunk.
        let limit = if max_rows == 0 { u32::MAX as usize } else { max_rows.min(u32::MAX as usize) };
        let mut taken = 0usize;
        // A node goes out under its imported identity where it has one
        // (ledger L-2348).
        let _identities = eve::NodeIdentities::install(self.node_identities(), self.ids_number());
        while taken < limit {
            let Some(row) = self.rows.row(self.next + taken) else {
                break;
            };
            // One row, on its own: nothing of it reaches the chunk unless
            // all of it does.
            self.row.clear();
            match eve::encode_row(row, self.encoding, &mut self.row) {
                Ok(()) => {}
                // A row that cannot be encoded fails the fetch that would
                // begin with it, and is passed over: the next fetch begins
                // with the row after it. Rows before it in this chunk are
                // still handed out, and the fetch after them meets it.
                Err(e) if taken == 0 => {
                    self.next += 1;
                    self.row.clear();
                    return Err(e);
                }
                Err(_) => break,
            }
            if max_bytes != 0
                && taken > 0
                && self.chunk.len() - HEAD_ROOM + self.row.len() + header_len(taken + 1) > max_bytes
            {
                break;
            }
            match memory::append(&mut self.chunk, &self.row, "a chunk of rows") {
                Ok(()) => {}
                // No memory for even one row: refused, and the row is still
                // the next one — it is not the row that is at fault.
                Err(e) if taken == 0 => {
                    self.row.clear();
                    return Err(e);
                }
                Err(_) => break,
            }
            taken += 1;
        }
        self.row.clear();
        let mut header = Vec::with_capacity(HEAD_ROOM);
        eve::list_header(taken, &mut header)?;
        let start = HEAD_ROOM - header.len();
        let Some(slot) = self.chunk.get_mut(start..HEAD_ROOM) else {
            return Err(Error::new(ErrorCode::Internal, "a chunk's header did not fit its room"));
        };
        slot.copy_from_slice(&header);
        self.next += taken;
        Ok((&self.chunk[start..], taken))
    }

    /// Move the cursor to the next row. `false` when there is none.
    fn next_row(&mut self) -> Result<bool, Error> {
        match self.mode {
            Mode::Chunk => {
                return Err(wrong_mode(
                    "this result is being fetched in chunks (engram_result_fetch): it cannot also be read by \
                     cursor",
                ));
            }
            Mode::Undecided | Mode::Cursor => self.mode = Mode::Cursor,
        }
        // Everything handed out for the last row is dead from here.
        self.scratch.clear();
        self.row.clear();
        let Some(row) = self.rows.row(self.next) else {
            self.cursor = Cursor::nowhere();
            return Ok(false);
        };
        let columns = row.len() as u64;
        let _identities = eve::NodeIdentities::install(match &self.rows {
            Rows::Set(set) if !set.node_identities().is_empty() => Some(std::sync::Arc::clone(set.node_identities())),
            _ => None,
        }, self.ids_number());
        if let Err(e) = eve::encode_row(row, self.encoding, &mut self.row) {
            // Passed over: the cursor is on no row, and the next call moves
            // to the row after this one.
            self.next += 1;
            self.row.clear();
            self.cursor = Cursor::nowhere();
            return Err(e);
        }
        // The cursor starts INSIDE the row's list, on its first column:
        // a caller reads values, not the list that holds them.
        let mut header = Vec::with_capacity(HEAD_ROOM);
        eve::list_header(row.len(), &mut header)?;
        self.cursor = Cursor::at(header.len(), columns);
        self.next += 1;
        Ok(true)
    }

    /// The row the cursor is on, for the reader: its bytes, where the
    /// cursor is in them, and where what it hands out is kept.
    pub(crate) fn row_reader(&mut self) -> Result<(&[u8], &mut Cursor, &mut Scratch), Error> {
        if self.mode == Mode::Chunk {
            return Err(wrong_mode(
                "this result is being fetched in chunks (engram_result_fetch): its values are in the chunks, \
                 and the engram_read_* functions read a row the cursor is on",
            ));
        }
        Ok((&self.row, &mut self.cursor, &mut self.scratch))
    }
}

fn issue(columns: &[String], rows: Rows) -> Result<u64, Error> {
    handles::insert(Kind::Result, Object::Result(Latch::new(ResultState::new(columns, rows))))
}

/// A result handle for what a statement returned.
pub(crate) fn of_set(set: ResultSet) -> Result<u64, Error> {
    let columns = set.columns().to_vec();
    issue(&columns, Rows::Set(set))
}

/// A result handle for rows this crate built.
pub(crate) fn of_rows(columns: &[&str], rows: Vec<Vec<Value>>) -> Result<u64, Error> {
    let columns: Vec<String> = columns.iter().map(|c| (*c).to_string()).collect();
    issue(&columns, Rows::Own(rows))
}

fn with<R>(result: u64, f: impl FnOnce(&mut ResultState) -> Result<R, Error>) -> Result<R, Error> {
    let entry = handles::get(result, &[Kind::Result])?;
    entry.object().result()?.with(f)
}

/// How many columns the result has.
pub(crate) fn column_count(result: u64) -> Result<usize, Error> {
    with(result, |r| Ok(r.column_count()))
}

/// Column `index`'s name, handed to `put`.
pub(crate) fn column_name(result: u64, index: usize, put: impl FnOnce(&[u8])) -> Result<(), Error> {
    with(result, |r| {
        put(r.column_name(index)?);
        Ok(())
    })
}

/// How many rows the result has, read or not.
pub(crate) fn row_count(result: u64) -> Result<u64, Error> {
    with(result, |r| Ok(r.row_count()))
}

/// How many of `which` (`ENGRAM_CHANGE_*`) the result's statement changed.
pub(crate) fn change(result: u64, which: u32) -> Result<u64, Error> {
    let c = with(result, |r| Ok(r.counters()))?;
    Ok(match which {
        consts::ENGRAM_CHANGE_NODES_CREATED => c.nodes_created,
        consts::ENGRAM_CHANGE_NODES_DELETED => c.nodes_deleted,
        consts::ENGRAM_CHANGE_RELATIONSHIPS_CREATED => c.relationships_created,
        consts::ENGRAM_CHANGE_RELATIONSHIPS_DELETED => c.relationships_deleted,
        consts::ENGRAM_CHANGE_PROPERTIES_SET => c.properties_set,
        consts::ENGRAM_CHANGE_LABELS_ADDED => c.labels_added,
        consts::ENGRAM_CHANGE_LABELS_REMOVED => c.labels_removed,
        consts::ENGRAM_CHANGE_INDEXES_ADDED => c.indexes_added,
        consts::ENGRAM_CHANGE_INDEXES_REMOVED => c.indexes_removed,
        consts::ENGRAM_CHANGE_CONSTRAINTS_ADDED => c.constraints_added,
        consts::ENGRAM_CHANGE_CONSTRAINTS_REMOVED => c.constraints_removed,
        other => {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                format!("{other} names no change: see the ENGRAM_CHANGE_* constants"),
            ));
        }
    })
}

/// Choose the encoding rows are read in.
pub(crate) fn set_encoding(result: u64, mode: u32) -> Result<(), Error> {
    let encoding = Encoding::from_number(mode)?;
    with(result, |r| r.set_encoding(encoding))
}

/// Fetch the next chunk, handed to `put` with its row count.
pub(crate) fn fetch(
    result: u64,
    max_rows: usize,
    max_bytes: usize,
    put: impl FnOnce(&[u8], usize),
) -> Result<(), Error> {
    with(result, |r| {
        let (chunk, rows) = r.fetch(max_rows, max_bytes)?;
        put(chunk, rows);
        Ok(())
    })
}

/// Move the cursor to the next row.
pub(crate) fn next_row(result: u64) -> Result<bool, Error> {
    with(result, |r| r.next_row())
}

/// Free the result.
pub(crate) fn free(result: u64) -> Result<(), Error> {
    let entry = handles::get_even_if_broken(result, &[Kind::Result])?;
    let state = entry.object().result()?.take()?;
    handles::remove(result, &[Kind::Result])?;
    drop(state);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use engram_bolt::packstream::Decoder;
    use std::sync::Arc;

    fn rows(n: i64) -> ResultState {
        let rows = (0..n)
            .map(|i| vec![Value::Int(i), Value::Str(format!("row {i}"))])
            .collect();
        ResultState::new(&["i".to_string(), "s".to_string()], Rows::Own(rows))
    }

    fn decode(chunk: &[u8]) -> Vec<Value> {
        let mut d = Decoder::new(chunk);
        let v = d.decode().expect("decodes").into_value().expect("a value");
        assert!(d.done(), "bytes follow the chunk's list");
        match v {
            Value::List(rows) => rows.to_vec(),
            other => panic!("a chunk is a list, got {other:?}"),
        }
    }

    #[test]
    fn chunks_hand_out_every_row_once_in_order_whatever_the_limits() {
        for (max_rows, max_bytes) in [(0, 0), (1, 0), (7, 0), (0, 1), (0, 40), (3, 25), (1000, 1000)] {
            let mut r = rows(50);
            let mut seen = Vec::new();
            loop {
                let (chunk, n) = r.fetch(max_rows, max_bytes).expect("a chunk");
                let decoded = decode(chunk);
                assert_eq!(decoded.len(), n, "the count and the list agree");
                if max_rows != 0 {
                    assert!(n <= max_rows);
                }
                if max_bytes != 0 && n > 1 {
                    assert!(chunk.len() <= max_bytes, "{} bytes in a chunk bounded to {max_bytes}", chunk.len());
                }
                if n == 0 {
                    assert_eq!(chunk, [0x90], "the end is an empty list");
                    break;
                }
                seen.extend(decoded);
            }
            let expected: Vec<Value> = (0..50)
                .map(|i| Value::List(Arc::new(vec![Value::Int(i), Value::Str(format!("row {i}"))])))
                .collect();
            assert_eq!(seen, expected, "limits ({max_rows}, {max_bytes})");
        }
    }

    /// A value nested one level deeper than the encoding takes.
    fn too_deep() -> Value {
        let mut v = Value::Int(1);
        for _ in 0..=eve::MAX_DEPTH {
            v = Value::List(Arc::new(vec![v]));
        }
        v
    }

    /// Five rows, of which the third (`2`) cannot be encoded.
    fn rows_with_one_unreadable() -> ResultState {
        let rows = (0..5)
            .map(|i| vec![Value::Int(i), if i == 2 { too_deep() } else { Value::Null }])
            .collect();
        ResultState::new(&["i".to_string(), "v".to_string()], Rows::Own(rows))
    }

    fn first_columns(chunk: &[u8]) -> Vec<Value> {
        decode(chunk)
            .into_iter()
            .map(|row| match row {
                Value::List(columns) => columns[0].clone(),
                other => panic!("a row is a list, got {other:?}"),
            })
            .collect()
    }

    /// What guards "one unreadable row does not cost the rest": the fetch
    /// that meets it fails ONCE, and the rows after it are then read.
    #[test]
    fn a_row_that_cannot_be_encoded_fails_one_fetch_and_is_passed_over() {
        let mut r = rows_with_one_unreadable();
        // The chunk ends before the bad row, with the rows it has.
        let (chunk, n) = r.fetch(0, 0).expect("the rows before it");
        assert_eq!((n, first_columns(chunk)), (2, vec![Value::Int(0), Value::Int(1)]));
        // The fetch that begins with it fails, and says why.
        let e = r.fetch(0, 0).expect_err("the row cannot be encoded");
        assert_eq!(e.code(), ErrorCode::NotSupported, "{e}");
        // Once. The next fetch is the rows after it.
        let (chunk, n) = r.fetch(0, 0).expect("the fetch after the one that failed");
        assert_eq!((n, first_columns(chunk)), (2, vec![Value::Int(3), Value::Int(4)]));
        assert_eq!(r.fetch(0, 0).expect("the end").1, 0);
        assert_eq!(r.row_count(), 5, "the row count still counts the row that was passed over");
    }

    /// The same, by cursor: `next_row` fails on the row, once, and the next
    /// call is on the row after it.
    #[test]
    fn a_row_that_cannot_be_encoded_fails_one_next_row_and_is_passed_over() {
        let mut r = rows_with_one_unreadable();
        let mut seen = Vec::new();
        let mut failures = 0;
        for _ in 0..10 {
            match r.next_row() {
                Ok(true) => {
                    let (bytes, cursor, _) = r.row_reader().expect("a row");
                    seen.push(crate::safe::reader::attempt(bytes, cursor, |reader| reader.int()).expect("i"));
                }
                Ok(false) => break,
                Err(e) => {
                    assert_eq!(e.code(), ErrorCode::NotSupported, "{e}");
                    failures += 1;
                    // The cursor is on no row: there is nothing to read.
                    let (bytes, cursor, _) = r.row_reader().expect("the reader");
                    let read = crate::safe::reader::attempt(bytes, cursor, |reader| reader.int());
                    assert_eq!(read.expect_err("no row").code(), ErrorCode::EndOfData);
                }
            }
        }
        assert_eq!((seen, failures), (vec![0, 1, 3, 4], 1));
    }

    /// What guards "a chunk's memory is asked for": with no memory for a
    /// row the fetch is refused with a code, and the row is still the next.
    #[test]
    fn a_chunk_there_is_no_memory_for_is_refused_and_no_row_is_lost() {
        let mut r = rows(50);
        memory::set_ceiling(Some(4));
        let refused = r.fetch(0, 0).map(|(_, n)| n);
        memory::set_ceiling(None);
        assert_eq!(refused.expect_err("no memory for one row").code(), ErrorCode::InvalidArgument);
        let (chunk, n) = r.fetch(0, 0).expect("with memory");
        assert_eq!(n, 50, "the refused fetch passed over a row");
        assert_eq!(first_columns(chunk).first(), Some(&Value::Int(0)));
    }

    #[test]
    fn a_result_is_read_one_way_and_the_other_is_refused() {
        let mut r = rows(3);
        r.fetch(1, 0).expect("a chunk");
        assert_eq!(r.next_row().expect_err("by chunk already").code(), ErrorCode::WrongMode);
        assert_eq!(r.row_reader().err().map(|e| e.code()), Some(ErrorCode::WrongMode));
        assert_eq!(
            r.set_encoding(Encoding::Compat).expect_err("too late").code(),
            ErrorCode::WrongMode
        );

        let mut r = rows(3);
        r.set_encoding(Encoding::Compat).expect("before anything is read");
        assert!(r.next_row().expect("a row"));
        assert_eq!(r.fetch(1, 0).expect_err("by cursor already").code(), ErrorCode::WrongMode);
    }

    #[test]
    fn a_column_past_the_last_is_refused_by_number() {
        let r = rows(1);
        assert_eq!(r.column_name(1).expect("the second"), b"s");
        let e = r.column_name(2).expect_err("there are two");
        assert_eq!(e.code(), ErrorCode::InvalidArgument);
        assert!(e.message().contains("2 column(s)"), "{}", e.message());
    }
}
