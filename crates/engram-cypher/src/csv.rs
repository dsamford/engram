//! The records of a CSV file, from its bytes: what `LOAD CSV` makes its rows
//! of. Pure: it is handed bytes a piece at a time and opens nothing.
//!
//! THE RULES are Neo4j's, read from its source (release/5.26.0:
//! `BufferedCharSeeker`, `CSVResources`, `LoadCSVPipe`) and not measured:
//!
//! - fields are parted by one character, records by a line's end: `\n`, `\r` or
//!   the two together. An empty line is no record;
//! - a field that BEGINS with a quote is quoted: the delimiter and a line's end
//!   are its text there, `""` and `\"` are a quote in it and `\\` a backslash.
//!   A quote anywhere else is text. Nothing may stand between its closing quote
//!   and the delimiter;
//! - an empty field is null, a quoted empty one is the empty string. Nothing is
//!   trimmed and nothing converted: every other field is a string;
//! - with headers, a record of fewer fields leaves the rest null, and what one
//!   has beyond the headers is left out. An empty header is the key `""`; of two
//!   alike the last holds the field.
//!
//! What is stricter here: the text is UTF-8 or refused, where Neo4j puts a
//! replacement for what is not; and a record is held to bounds of its own, so
//! that a quote nobody closed costs one record's worth and not the file's.
//!
//! No refusal tells what the file holds: it names the line and the kind.

use std::collections::BTreeMap;

use engram_observe::counted;

use crate::value::Value;

/// The most text one record holds, in bytes.
pub const RECORD_BYTES_MAX: usize = 16 * 1024 * 1024;
/// The most fields one record has.
pub const RECORD_FIELDS_MAX: usize = 16_384;
/// The most text a record of headers holds, in bytes.
pub const HEADER_BYTES_MAX: usize = 1024 * 1024;

const BOM: [u8; 3] = [0xEF, 0xBB, 0xBF];

/// Why a file is refused, and at which of its lines, from 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CsvFault {
    /// The line the fault is on; for a quote never closed, the one it opened.
    pub line: u64,
    /// What the fault is.
    pub kind: CsvFaultKind,
}

/// The kinds of fault a file's text has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CsvFaultKind {
    /// A field that is not UTF-8.
    NotUtf8,
    /// Text between a closing quote and the delimiter.
    TextAfterQuote,
    /// A quoted field the file ends in.
    UnclosedQuote,
    /// A record past [`RECORD_BYTES_MAX`].
    RecordTooLong,
    /// A record past [`RECORD_FIELDS_MAX`].
    TooManyFields,
    /// Headers past [`HEADER_BYTES_MAX`].
    HeadersTooLong,
}

impl std::fmt::Display for CsvFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let line = self.line;
        match self.kind {
            CsvFaultKind::NotUtf8 => write!(f, "line {line}: a field is not UTF-8"),
            CsvFaultKind::TextAfterQuote => write!(f, "line {line}: text between a field's closing quote and what ends the field"),
            CsvFaultKind::UnclosedQuote => write!(f, "line {line}: a quote opened here is never closed"),
            CsvFaultKind::RecordTooLong => {
                write!(f, "line {line}: a record is longer than {} MiB; a quote never closed is the usual cause", RECORD_BYTES_MAX >> 20)
            }
            CsvFaultKind::TooManyFields => write!(f, "line {line}: a record has more than {RECORD_FIELDS_MAX} fields"),
            CsvFaultKind::HeadersTooLong => write!(f, "line {line}: the headers are longer than {} MiB", HEADER_BYTES_MAX >> 20),
        }
    }
}

impl std::error::Error for CsvFault {}

/// Whether `c` may part fields: not what else has a meaning in the text.
#[must_use]
pub fn may_part_fields(c: char) -> bool {
    !matches!(c, '"' | '\\' | '\n' | '\r' | '\u{FEFF}')
}

/// Where in a field the next byte falls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum At {
    /// At its first byte.
    Start,
    /// In one that did not begin with a quote.
    Bare,
    /// Between its quotes.
    Quoted,
    /// After a backslash between its quotes.
    Escape,
    /// After a quote between its quotes: its end, or the first of two.
    Quote,
    /// After its closing quote, this many bytes into the delimiter.
    After(usize),
}

/// A file's records, one after another, from its pieces.
#[derive(Debug)]
pub struct CsvReader {
    delimiter: Vec<u8>,
    /// The fields of the record being read, or of the one last read, end to end.
    text: Vec<u8>,
    /// Each field's end in `text`, and whether it was quoted.
    ends: Vec<(usize, bool)>,
    at: At,
    /// Whether the record in `text` was handed out.
    told: bool,
    /// How much of the byte order mark the file has begun with; `None` once
    /// that is settled.
    mark: Option<usize>,
    line: u64,
    /// The last byte was a `\r`: a `\n` after it is the same line's end.
    after_cr: bool,
    /// The line the quoted field being read began on.
    opened: u64,
    /// The line the record begins on.
    began: u64,
}

/// What a call of [`CsvReader::read`] came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CsvStep {
    /// A record is whole: [`CsvReader::record`] is it.
    Record,
    /// The piece is used up, and the record goes on in the next.
    More,
    /// The file is at its end.
    End,
}

impl CsvReader {
    /// A reader at a file's first byte. `None` for a delimiter that
    /// [`may_part_fields`] says no to.
    #[must_use]
    pub fn new(delimiter: char) -> Option<CsvReader> {
        may_part_fields(delimiter).then(|| CsvReader {
            delimiter: delimiter.to_string().into_bytes(),
            text: Vec::new(),
            ends: Vec::new(),
            at: At::Start,
            told: false,
            mark: Some(0),
            line: 1,
            after_cr: false,
            opened: 1,
            began: 1,
        })
    }

    /// Read on in `piece`, whose used part is taken off its front, to the end
    /// of a record or of the piece. `last`: nothing comes after `piece`; to be
    /// called on, with what is left of it, until it answers [`CsvStep::End`].
    ///
    /// # Errors
    ///
    /// The file's fault. Nothing is to be read after one.
    pub fn read(&mut self, piece: &mut &[u8], last: bool) -> Result<CsvStep, CsvFault> {
        if std::mem::take(&mut self.told) {
            self.text.clear();
            self.ends.clear();
            self.began = self.line;
        }
        self.pass_the_mark(piece, last);
        while let Some(&b) = piece.first() {
            match self.at {
                At::Start if b == b'"' => {
                    self.at = At::Quoted;
                    self.opened = self.line;
                    self.took(piece, 1);
                }
                At::Start | At::Bare => {
                    if matches!(b, b'\n' | b'\r') {
                        let empty = self.at == At::Start && self.ends.is_empty();
                        self.took(piece, 1);
                        if empty {
                            self.began = self.line;
                            continue;
                        }
                        return self.ends_record(false);
                    }
                    // To the next byte that may be the delimiter's last: a
                    // delimiter is whole when it is, since no character's
                    // bytes lie inside another's.
                    let tail = self.delimiter.last().copied().unwrap_or(b',');
                    let run = piece.iter().position(|b| *b == tail || matches!(b, b'\n' | b'\r'));
                    let ends = run.is_some_and(|i| piece[i] == tail);
                    let n = run.map_or(piece.len(), |i| i + usize::from(ends));
                    self.keep(piece, n)?;
                    self.at = At::Bare;
                    let from = self.ends.last().map_or(0, |(e, _)| *e);
                    if ends && self.text[from..].ends_with(&self.delimiter) {
                        self.text.truncate(self.text.len() - self.delimiter.len());
                        self.ends_field(false)?;
                    }
                }
                At::Quoted => match b {
                    b'"' => {
                        self.at = At::Quote;
                        self.took(piece, 1);
                    }
                    b'\\' => {
                        self.at = At::Escape;
                        self.took(piece, 1);
                    }
                    _ => {
                        let run = piece.iter().position(|b| matches!(b, b'"' | b'\\')).unwrap_or(piece.len());
                        self.keep(piece, run)?;
                    }
                },
                At::Escape => {
                    // Before anything else a backslash is text.
                    if !matches!(b, b'"' | b'\\') {
                        self.put(b'\\')?;
                    } else {
                        self.keep(piece, 1)?;
                    }
                    self.at = At::Quoted;
                }
                At::Quote if b == b'"' => {
                    self.keep(piece, 1)?;
                    self.at = At::Quoted;
                }
                At::Quote => self.at = At::After(0),
                At::After(0) if matches!(b, b'\n' | b'\r') => {
                    self.took(piece, 1);
                    return self.ends_record(true);
                }
                At::After(n) => {
                    if self.delimiter.get(n) != Some(&b) {
                        return Err(self.fault(CsvFaultKind::TextAfterQuote));
                    }
                    self.took(piece, 1);
                    if n + 1 == self.delimiter.len() {
                        self.ends_field(true)?;
                    } else {
                        self.at = At::After(n + 1);
                    }
                }
            }
        }
        if !last {
            return Ok(CsvStep::More);
        }
        match self.at {
            At::Start if self.ends.is_empty() => Ok(CsvStep::End),
            At::Start | At::Bare => self.ends_record(false),
            At::Quote | At::After(0) => self.ends_record(true),
            At::After(_) => Err(self.fault(CsvFaultKind::TextAfterQuote)),
            At::Quoted | At::Escape => Err(CsvFault { line: self.opened, kind: CsvFaultKind::UnclosedQuote }),
        }
    }

    /// The record [`CsvReader::read`] last answered [`CsvStep::Record`] for.
    #[must_use]
    pub fn record(&self) -> CsvRecord<'_> {
        CsvRecord { text: &self.text, ends: &self.ends, line: self.began }
    }

    /// The memory the reader holds, in bytes.
    #[must_use]
    pub fn held(&self) -> usize {
        self.text.capacity() + self.ends.capacity() * std::mem::size_of::<(usize, bool)>()
    }

    /// Leave out the byte order mark a file may begin with, in however many
    /// pieces it comes. What began as one and is none is the first field's.
    fn pass_the_mark(&mut self, piece: &mut &[u8], last: bool) {
        while let Some(n) = self.mark {
            match piece.first() {
                Some(b) if *b == BOM[n] => {
                    *piece = &piece[1..];
                    self.mark = (n + 1 < BOM.len()).then_some(n + 1);
                }
                None if !last => return,
                _ => {
                    self.mark = None;
                    if n > 0 {
                        self.text.extend_from_slice(&BOM[..n]);
                        self.at = At::Bare;
                    }
                }
            }
        }
    }

    fn fault(&self, kind: CsvFaultKind) -> CsvFault {
        CsvFault { line: self.line, kind }
    }

    /// `n` bytes of `piece` are read: the lines in them counted, and they gone.
    fn took(&mut self, piece: &mut &[u8], n: usize) {
        let (used, rest) = piece.split_at(n);
        for b in used {
            match b {
                b'\n' if self.after_cr => {}
                b'\n' | b'\r' => self.line += 1,
                _ => {}
            }
            self.after_cr = *b == b'\r';
        }
        *piece = rest;
    }

    /// The first `n` bytes of `piece` are the field's.
    fn keep(&mut self, piece: &mut &[u8], n: usize) -> Result<(), CsvFault> {
        if self.text.len() + n > RECORD_BYTES_MAX {
            counted!("csv.a record past its bound was refused");
            return Err(CsvFault { line: self.began, kind: CsvFaultKind::RecordTooLong });
        }
        self.text.extend_from_slice(&piece[..n]);
        self.took(piece, n);
        Ok(())
    }

    /// One byte the field has beside what is read.
    fn put(&mut self, b: u8) -> Result<(), CsvFault> {
        if self.text.len() >= RECORD_BYTES_MAX {
            return Err(CsvFault { line: self.began, kind: CsvFaultKind::RecordTooLong });
        }
        self.text.push(b);
        Ok(())
    }

    fn ends_field(&mut self, quoted: bool) -> Result<(), CsvFault> {
        if self.ends.len() >= RECORD_FIELDS_MAX {
            return Err(CsvFault { line: self.began, kind: CsvFaultKind::TooManyFields });
        }
        let from = self.ends.last().map_or(0, |(e, _)| *e);
        // Each field by itself: two that are not UTF-8 may be it together.
        if std::str::from_utf8(&self.text[from..]).is_err() {
            return Err(CsvFault { line: self.began, kind: CsvFaultKind::NotUtf8 });
        }
        self.ends.push((self.text.len(), quoted));
        self.at = At::Start;
        Ok(())
    }

    fn ends_record(&mut self, quoted: bool) -> Result<CsvStep, CsvFault> {
        self.ends_field(quoted)?;
        self.told = true;
        Ok(CsvStep::Record)
    }
}

/// One record: its fields in their order.
#[derive(Debug, Clone, Copy)]
pub struct CsvRecord<'a> {
    text: &'a [u8],
    ends: &'a [(usize, bool)],
    line: u64,
}

impl<'a> CsvRecord<'a> {
    /// The fields; `None` for an empty one that was not quoted.
    pub fn fields(self) -> impl Iterator<Item = Option<&'a str>> {
        let mut from = 0;
        self.ends.iter().map(move |(end, quoted)| {
            let field = std::str::from_utf8(&self.text[from..*end]).unwrap_or_default();
            from = *end;
            (*quoted || !field.is_empty()).then_some(field)
        })
    }

    /// The line it begins on, from 1.
    #[must_use]
    pub fn line(self) -> u64 {
        self.line
    }

    /// How many fields it has.
    #[must_use]
    pub fn len(self) -> usize {
        self.ends.len()
    }

    /// Whether it has none, which no record of a file is.
    #[must_use]
    pub fn is_empty(self) -> bool {
        self.ends.is_empty()
    }

    /// The bytes of its text, to be charged before a value is made of it.
    #[must_use]
    pub fn text_bytes(self) -> usize {
        self.text.len()
    }

    /// It as a row's value without headers: a list of its fields.
    #[must_use]
    pub fn as_list(self) -> Value {
        Value::List(self.fields().map(value_of).collect::<Vec<_>>().into())
    }
}

fn value_of(field: Option<&str>) -> Value {
    field.map_or(Value::Null, |f| Value::Str(f.to_string()))
}

/// A file's first record, for a row's value with headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CsvHeaders {
    /// Each header, and which field it names.
    at: BTreeMap<String, usize>,
    bytes: usize,
}

impl CsvHeaders {
    /// The headers `record` gives.
    ///
    /// # Errors
    ///
    /// They hold more than [`HEADER_BYTES_MAX`].
    pub fn of(record: CsvRecord<'_>) -> Result<CsvHeaders, CsvFault> {
        if record.text_bytes() > HEADER_BYTES_MAX {
            return Err(CsvFault { line: record.line, kind: CsvFaultKind::HeadersTooLong });
        }
        let at: BTreeMap<String, usize> =
            record.fields().enumerate().map(|(i, f)| (f.unwrap_or_default().to_string(), i)).collect();
        let bytes = at.keys().map(String::len).sum();
        Ok(CsvHeaders { at, bytes })
    }

    /// How many keys a row's map has.
    #[must_use]
    pub fn len(&self) -> usize {
        self.at.len()
    }

    /// Whether there are none, which no record gives.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.at.is_empty()
    }

    /// The bytes of the keys, which every row's map has a copy of: to be
    /// charged with [`CsvRecord::text_bytes`] before one is made.
    #[must_use]
    pub fn text_bytes(&self) -> usize {
        self.bytes
    }

    /// `record` as a row's value: a map of its fields by header.
    #[must_use]
    pub fn as_map(&self, record: CsvRecord<'_>) -> Value {
        let fields: Vec<Option<&str>> = record.fields().collect();
        Value::Map(self.at.iter().map(|(h, i)| (h.clone(), value_of(fields.get(*i).copied().flatten()))).collect())
    }
}
