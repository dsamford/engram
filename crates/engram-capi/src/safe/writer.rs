//! The writer: building Engram Value Encoding 1 one value at a time.
//!
//! # What it is for
//!
//! A statement's parameters are one encoded map. A C program should be able
//! to build that map — a name, a value, a list of three floats — without
//! knowing what byte begins a list of three. The writer is the encoder,
//! turned inside out: say what comes next, and it appends the bytes.
//!
//! # It counts, so the bytes it hands out decode
//!
//! A list is opened with its length, and the writer then OWES that many
//! values; a map owes a key and a value for each entry, and a key is a
//! string. Asked for its bytes while something is still owed, it refuses and
//! says how much — a caller that wrote two of a list's three elements is
//! told so here, rather than by the decoder as "the bytes end in the middle
//! of a value". Nesting past the encoding's bound is refused where the
//! container is opened, for the same reason.
//!
//! What it does not check is meaning: a writer will build a list where a
//! statement wants a map. Whatever takes the bytes checks that.

use engram::{Error, ErrorCode};
use engram_bolt::packstream::{
    SIG_DATE, SIG_DATETIME_OFFSET, SIG_DATETIME_ZONE_ID, SIG_DURATION, SIG_LOCAL_DATETIME, SIG_LOCAL_TIME,
    SIG_TIME, SIG_VECTOR,
};

use super::eve::{self, MAX_DEPTH};
use super::handles::{self, Kind};
use super::memory;
use super::objects::{Latch, Object};

/// A container the writer is inside.
#[derive(Debug, Clone, Copy)]
struct Frame {
    /// Values still owed to it. For a map, keys and values both count.
    owed: u64,
    /// Whether it is a map: every other value in it is a key.
    map: bool,
}

/// A writer. See the module documentation.
#[derive(Debug, Default)]
pub(crate) struct Writer {
    out: Vec<u8>,
    frames: Vec<Frame>,
}

fn misuse(what: String) -> Error {
    Error::new(ErrorCode::InvalidArgument, what)
}

/// Room for the largest thing written without a length of the caller's: a
/// structure of four 64-bit integers, or a container's header.
const SMALL: usize = 64;

/// The most a size header counts: lists, maps, strings and byte arrays are
/// sized in 32 bits.
const MOST: usize = u32::MAX as usize;

/// A count or a length the caller passed that the encoding has no header
/// for. The caller's mistake, and answered as one: it is their number.
fn too_many(what: &str, count: usize) -> Error {
    misuse(format!(
        "{what} of {count} is more than the encoding can say: a size is at most 2^32 - 1"
    ))
}

impl Writer {
    /// A value is about to be written: refuse one that cannot go where the
    /// writer is.
    fn before(&self, is_string: bool) -> Result<(), Error> {
        if let Some(frame) = self.frames.last() {
            // In a map, the values owed are even at a key and odd at a
            // value.
            if frame.map && frame.owed % 2 == 0 && !is_string {
                return Err(misuse(
                    "the writer is at a map's key, and a key is a string: write it with engram_write_string"
                        .to_string(),
                ));
            }
        }
        Ok(())
    }

    /// A value was written: count it, and leave every container it
    /// finished.
    fn after(&mut self) {
        if let Some(frame) = self.frames.last_mut() {
            frame.owed = frame.owed.saturating_sub(1);
        }
        while self.frames.last().is_some_and(|frame| frame.owed == 0) {
            self.frames.pop();
        }
    }

    /// A container is about to be opened: it is a value where the writer
    /// is, and it must not nest past the bound.
    fn open(&mut self, owed: u64, map: bool) -> Result<(), Error> {
        self.before(false)?;
        if self.frames.len() >= MAX_DEPTH {
            return Err(misuse(format!(
                "a value nested deeper than {MAX_DEPTH} levels (ENGRAM_MAX_DEPTH) is refused"
            )));
        }
        // The container is one value of whatever holds it, counted now;
        // what it holds comes next.
        if let Some(frame) = self.frames.last_mut() {
            frame.owed = frame.owed.saturating_sub(1);
        }
        self.frames.push(Frame { owed, map });
        while self.frames.last().is_some_and(|frame| frame.owed == 0) {
            self.frames.pop();
        }
        Ok(())
    }

    /// Make room for `bytes` more, or refuse with nothing written. What a
    /// writer holds grows with what the caller writes, so every write asks:
    /// one small value can be the one that has to double a large buffer.
    fn room(&mut self, bytes: usize) -> Result<(), Error> {
        memory::reserve(&mut self.out, bytes, "what the writer holds")
    }

    fn scalar(&mut self, write: impl FnOnce(&mut Vec<u8>) -> Result<(), Error>) -> Result<(), Error> {
        self.before(false)?;
        self.room(SMALL)?;
        write(&mut self.out)?;
        self.after();
        Ok(())
    }

    /// A structure of integers. It is one value, and opens no container the
    /// caller fills — but it is one level of nesting, and is held to the
    /// bound like any other.
    fn ints(&mut self, tag: u8, fields: &[i64]) -> Result<(), Error> {
        self.before(false)?;
        if self.frames.len() >= MAX_DEPTH {
            return Err(misuse(format!(
                "a value nested deeper than {MAX_DEPTH} levels (ENGRAM_MAX_DEPTH) is refused"
            )));
        }
        self.room(SMALL)?;
        eve::struct_header(tag, fields.len() as u8, &mut self.out);
        for field in fields {
            eve::int(*field, &mut self.out);
        }
        self.after();
        Ok(())
    }

    /// Forget everything written.
    pub(crate) fn reset(&mut self) {
        self.out.clear();
        self.frames.clear();
    }

    /// What has been written — refused while a list or a map is still owed
    /// values, because bytes handed out then would not decode.
    pub(crate) fn bytes(&self) -> Result<&[u8], Error> {
        if let Some(frame) = self.frames.last() {
            let what = if frame.map { "map" } else { "list" };
            return Err(misuse(format!(
                "the writer is {} container(s) deep, and its innermost {what} is still owed {} value(s): \
                 its bytes would not decode",
                self.frames.len(),
                frame.owed
            )));
        }
        Ok(&self.out)
    }

    /// Write `null`.
    pub(crate) fn null(&mut self) -> Result<(), Error> {
        self.scalar(|out| {
            out.push(0xC0);
            Ok(())
        })
    }

    /// Write a boolean.
    pub(crate) fn bool(&mut self, value: bool) -> Result<(), Error> {
        self.scalar(|out| {
            out.push(if value { 0xC3 } else { 0xC2 });
            Ok(())
        })
    }

    /// Write an integer.
    pub(crate) fn int(&mut self, value: i64) -> Result<(), Error> {
        self.scalar(|out| {
            eve::int(value, out);
            Ok(())
        })
    }

    /// Write a float.
    pub(crate) fn float(&mut self, value: f64) -> Result<(), Error> {
        self.scalar(|out| {
            eve::float(value, out);
            Ok(())
        })
    }

    /// Write a string: a value, or a map's key.
    pub(crate) fn string(&mut self, value: &str) -> Result<(), Error> {
        self.before(true)?;
        if value.len() > MOST {
            return Err(too_many("a string's length in bytes", value.len()));
        }
        // As long as the caller's text: asked for, and refused with nothing
        // written when there is no memory for it.
        self.room(value.len().saturating_add(SMALL))?;
        eve::string(value, &mut self.out)?;
        self.after();
        Ok(())
    }

    /// Open a list of `count` values, which are written next.
    pub(crate) fn list(&mut self, count: usize) -> Result<(), Error> {
        self.before(false)?;
        if count > MOST {
            return Err(too_many("a list's count", count));
        }
        let mut header = Vec::with_capacity(5);
        eve::list_header(count, &mut header)?;
        self.room(SMALL)?;
        self.open(count as u64, false)?;
        self.out.extend_from_slice(&header);
        Ok(())
    }

    /// Open a map of `count` entries: a key and a value each, written next.
    pub(crate) fn map(&mut self, count: usize) -> Result<(), Error> {
        self.before(false)?;
        if count > MOST {
            return Err(too_many("a map's count", count));
        }
        let mut header = Vec::with_capacity(5);
        eve::map_header(count, &mut header)?;
        self.room(SMALL)?;
        self.open((count as u64).saturating_mul(2), true)?;
        self.out.extend_from_slice(&header);
        Ok(())
    }

    /// Write a date: days since 1970-01-01.
    pub(crate) fn date(&mut self, days: i64) -> Result<(), Error> {
        self.ints(SIG_DATE, &[days])
    }

    /// Write a time of day with a UTC offset.
    pub(crate) fn time(&mut self, nanos: i64, offset_seconds: i32) -> Result<(), Error> {
        self.ints(SIG_TIME, &[nanos, i64::from(offset_seconds)])
    }

    /// Write a time of day with no offset.
    pub(crate) fn local_time(&mut self, nanos: i64) -> Result<(), Error> {
        self.ints(SIG_LOCAL_TIME, &[nanos])
    }

    /// Write an instant: at an offset, or — with a zone name — in a named
    /// zone.
    ///
    /// A zoned instant is written as Bolt's zone-id structure, because that
    /// is the one a parameter may be, and that structure has no field for an
    /// offset. One given with both is refused rather than written without
    /// its offset: a value that silently lost half of itself on the way in
    /// is not the value the caller wrote.
    pub(crate) fn datetime(
        &mut self,
        epoch_seconds: i64,
        nanos: u32,
        offset_seconds: i32,
        zone: &str,
    ) -> Result<(), Error> {
        if zone.is_empty() {
            return self.ints(
                SIG_DATETIME_OFFSET,
                &[epoch_seconds, i64::from(nanos), i64::from(offset_seconds)],
            );
        }
        if offset_seconds != 0 {
            return Err(misuse(format!(
                "a datetime in the named zone `{zone}` is written with no offset — the zone decides it — \
                 and {offset_seconds} was given: pass 0, or no zone"
            )));
        }
        self.before(false)?;
        if self.frames.len() >= MAX_DEPTH {
            return Err(misuse(format!(
                "a value nested deeper than {MAX_DEPTH} levels (ENGRAM_MAX_DEPTH) is refused"
            )));
        }
        self.room(zone.len().saturating_add(SMALL))?;
        eve::struct_header(SIG_DATETIME_ZONE_ID, 3, &mut self.out);
        eve::int(epoch_seconds, &mut self.out);
        eve::int(i64::from(nanos), &mut self.out);
        eve::string(zone, &mut self.out)?;
        self.after();
        Ok(())
    }

    /// Write a date and time with no offset.
    pub(crate) fn local_datetime(&mut self, epoch_seconds: i64, nanos: u32) -> Result<(), Error> {
        self.ints(SIG_LOCAL_DATETIME, &[epoch_seconds, i64::from(nanos)])
    }

    /// Write a duration.
    pub(crate) fn duration(&mut self, months: i64, days: i64, seconds: i64, nanos: i32) -> Result<(), Error> {
        self.ints(SIG_DURATION, &[months, days, seconds, i64::from(nanos)])
    }

    /// Write a vector of 32-bit floats: an embedding. Refused when it has no
    /// coordinate, or one that is not finite — the engine holds no such
    /// vector, and the decoder that takes these bytes would refuse it with
    /// less to say.
    pub(crate) fn vector_f32(&mut self, coordinates: &[f32]) -> Result<(), Error> {
        if coordinates.is_empty() || coordinates.iter().any(|x| !x.is_finite()) {
            return Err(misuse(
                "a vector has at least one coordinate, and every one is finite".to_string(),
            ));
        }
        self.before(false)?;
        if self.frames.len() >= MAX_DEPTH {
            return Err(misuse(format!(
                "a value nested deeper than {MAX_DEPTH} levels (ENGRAM_MAX_DEPTH) is refused"
            )));
        }
        // Checked, and its memory asked for, before a byte is written: a
        // refusal leaves the writer exactly as it was.
        let Some(size) = coordinates.len().checked_mul(4).filter(|size| *size <= MOST) else {
            return Err(misuse("a vector of more than 2^30 coordinates is refused".to_string()));
        };
        let mut data: Vec<u8> = Vec::new();
        memory::reserve(&mut data, size, "a vector's coordinates")?;
        data.extend(coordinates.iter().flat_map(|x| x.to_be_bytes()));
        self.room(size.saturating_add(SMALL))?;
        eve::struct_header(SIG_VECTOR, 2, &mut self.out);
        eve::bytes(&[0xC6], &mut self.out)?;
        eve::bytes(&data, &mut self.out)?;
        self.after();
        Ok(())
    }
}

/// A new, empty writer.
pub(crate) fn new() -> Result<u64, Error> {
    handles::insert(Kind::Writer, Object::Writer(Latch::new(Writer::default())))
}

/// Run `f` on the writer `handle` names.
pub(crate) fn with<R>(handle: u64, f: impl FnOnce(&mut Writer) -> Result<R, Error>) -> Result<R, Error> {
    let entry = handles::get(handle, &[Kind::Writer])?;
    entry.object().writer()?.with(f)
}

/// Free a writer.
pub(crate) fn free(writer: u64) -> Result<(), Error> {
    let entry = handles::get_even_if_broken(writer, &[Kind::Writer])?;
    let state = entry.object().writer()?.take()?;
    handles::remove(writer, &[Kind::Writer])?;
    drop(state);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use engram_bolt::packstream::{Decoder, decode_client_value};
    use engram_cypher::Value;

    fn decoded(w: &Writer) -> Value {
        let bytes = w.bytes().expect("nothing owed");
        let mut d = Decoder::client_input(bytes);
        let v = decode_client_value(d.decode().expect("decodes")).expect("a value");
        assert!(d.done(), "the writer wrote more than one value");
        v
    }

    #[test]
    fn what_the_writer_builds_is_what_the_servers_decoder_reads() {
        let mut w = Writer::default();
        w.map(3).expect("map");
        w.string("name").expect("key");
        w.string("Ada").expect("value");
        w.string("born").expect("key");
        w.int(1815).expect("value");
        w.string("tags").expect("key");
        w.list(3).expect("list");
        w.null().expect("null");
        w.bool(true).expect("bool");
        w.float(0.5).expect("float");
        let Value::Map(m) = decoded(&w) else {
            panic!("not a map");
        };
        assert_eq!(m.get("name"), Some(&Value::Str("Ada".into())));
        assert_eq!(m.get("born"), Some(&Value::Int(1815)));
        assert_eq!(
            m.get("tags"),
            Some(&Value::List(std::sync::Arc::new(vec![
                Value::Null,
                Value::Bool(true),
                Value::Float(0.5)
            ])))
        );
    }

    #[test]
    fn bytes_are_refused_while_a_container_is_owed_values() {
        let mut w = Writer::default();
        w.list(3).expect("list");
        w.int(1).expect("one");
        let e = w.bytes().expect_err("two are owed");
        assert_eq!(e.code(), ErrorCode::InvalidArgument);
        assert!(e.message().contains("owed 2"), "{}", e.message());
        w.int(2).expect("two");
        w.int(3).expect("three");
        assert_eq!(w.bytes().expect("complete"), &[0x93, 1, 2, 3]);
    }

    #[test]
    fn a_maps_key_is_a_string_or_the_write_is_refused_and_writes_nothing() {
        let mut w = Writer::default();
        w.map(1).expect("map");
        let before = w.out.clone();
        assert_eq!(w.int(1).expect_err("not a key").code(), ErrorCode::InvalidArgument);
        assert_eq!(w.list(0).expect_err("not a key").code(), ErrorCode::InvalidArgument);
        assert_eq!(w.out, before, "a refused write left bytes behind");
        w.string("k").expect("a key");
        w.int(1).expect("its value");
        assert_eq!(w.bytes().expect("complete"), &[0xA1, 0x81, b'k', 1]);
    }

    #[test]
    fn an_empty_container_is_finished_the_moment_it_is_opened() {
        let mut w = Writer::default();
        w.list(2).expect("list");
        w.list(0).expect("an empty list");
        w.map(0).expect("an empty map");
        assert_eq!(w.bytes().expect("complete"), &[0x92, 0x90, 0xA0]);
    }

    #[test]
    fn nesting_past_the_bound_is_refused_where_the_container_is_opened() {
        let mut w = Writer::default();
        for _ in 0..MAX_DEPTH {
            w.list(1).expect("within the bound");
        }
        assert_eq!(w.list(1).expect_err("one too deep").code(), ErrorCode::InvalidArgument);
        assert_eq!(w.date(1).expect_err("a structure is a level too").code(), ErrorCode::InvalidArgument);
        w.int(1).expect("a scalar at the bottom");
        assert_eq!(w.bytes().expect("complete").len(), MAX_DEPTH + 1);
    }

    #[test]
    fn temporal_values_and_vectors_decode_as_what_was_written() {
        let mut w = Writer::default();
        w.list(8).expect("list");
        w.date(19_000).expect("date");
        w.time(1, 3600).expect("time");
        w.local_time(2).expect("local time");
        w.datetime(10, 20, 3600, "").expect("offset datetime");
        w.datetime(10, 20, 0, "Europe/Berlin").expect("zoned datetime");
        w.local_datetime(30, 40).expect("local datetime");
        w.duration(1, 2, 3, 4).expect("duration");
        w.vector_f32(&[0.25, -1.5]).expect("vector");
        let Value::List(items) = decoded(&w) else {
            panic!("not a list");
        };
        assert_eq!(items[0], Value::Date(19_000));
        assert_eq!(
            items[1],
            Value::Time {
                nanos: 1,
                offset_seconds: 3600
            }
        );
        assert_eq!(items[2], Value::LocalTime(2));
        assert_eq!(
            items[3],
            Value::DateTime {
                epoch_seconds: 10,
                nanos: 20,
                offset_seconds: 3600,
                zone: None
            }
        );
        assert_eq!(
            items[4],
            Value::DateTime {
                epoch_seconds: 10,
                nanos: 20,
                // The zone's offset at that instant (ledger L-2271): the
                // structure carries none, and the decoder takes the zone's.
                offset_seconds: 3600,
                zone: Some("Europe/Berlin".into())
            }
        );
        assert_eq!(
            items[5],
            Value::LocalDateTime {
                epoch_seconds: 30,
                nanos: 40
            }
        );
        assert_eq!(
            items[6],
            Value::Duration {
                months: 1,
                days: 2,
                seconds: 3,
                nanos: 4
            }
        );
        assert_eq!(
            items[7],
            Value::Vector(std::sync::Arc::new(engram_cypher::VectorValue::F32(vec![0.25, -1.5])))
        );
    }

    /// What guards "a count the encoding cannot say is the caller's mistake":
    /// a list or a map of more than 2^32 - 1 is refused as an invalid
    /// argument — the caller passed the number — with nothing written, and
    /// not as a defect of the library.
    #[cfg(target_pointer_width = "64")]
    #[test]
    fn a_count_past_what_a_header_can_say_is_the_callers_mistake_and_writes_nothing() {
        let most = u32::MAX as usize;
        for open in [Writer::list as fn(&mut Writer, usize) -> Result<(), Error>, Writer::map] {
            let mut w = Writer::default();
            let e = open(&mut w, most + 1).expect_err("one more than a header can count");
            assert_eq!(e.code(), ErrorCode::InvalidArgument, "{e}");
            assert!(e.message().contains("2^32 - 1"), "{}", e.message());
            assert!(w.out.is_empty() && w.frames.is_empty(), "a refused container was opened");
            // The largest count there is a header for is taken.
            open(&mut w, most).expect("the most a header can count");
        }
    }

    /// What guards "what a writer holds is asked for": text and a vector as
    /// large as the caller's are refused, with a code and nothing written,
    /// when there is no memory for them.
    #[test]
    fn what_a_writer_is_given_is_refused_when_there_is_no_memory_for_it() {
        let mut w = Writer::default();
        w.list(2).expect("a list");
        let before = (w.out.clone(), w.frames.len());
        memory::set_ceiling(Some(64));
        let text = w.string(&"x".repeat(4096));
        let vector = w.vector_f32(&[0.5; 1024]);
        memory::set_ceiling(None);
        assert_eq!(text.expect_err("no memory for the text").code(), ErrorCode::InvalidArgument);
        assert_eq!(vector.expect_err("no memory for the vector").code(), ErrorCode::InvalidArgument);
        assert_eq!((w.out.clone(), w.frames.len()), before, "a refused write changed the writer");
        // And with memory, the same writes are taken.
        w.string(&"x".repeat(4096)).expect("the text");
        w.vector_f32(&[0.5; 1024]).expect("the vector");
        assert!(w.bytes().is_ok());
    }

    #[test]
    fn a_zoned_datetime_given_an_offset_too_is_refused_rather_than_written_without_it() {
        let mut w = Writer::default();
        let e = w.datetime(1, 0, 3600, "Europe/Berlin").expect_err("both");
        assert_eq!(e.code(), ErrorCode::InvalidArgument);
        assert!(w.out.is_empty());
        assert_eq!(w.vector_f32(&[]).expect_err("empty").code(), ErrorCode::InvalidArgument);
        assert_eq!(w.vector_f32(&[f32::NAN]).expect_err("not finite").code(), ErrorCode::InvalidArgument);
    }
}
