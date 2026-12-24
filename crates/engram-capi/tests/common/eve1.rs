//! A decoder for Engram Value Encoding 1, written from its specification.
//!
//! # Why the tests have a decoder of their own
//!
//! The crate has an encoder and a reader; a test that checked one with the
//! other would pass for any encoding the two agreed on, the wrong one
//! included. This decoder shares no code with either. It was written from
//! the layout in the `ffi` module's documentation — the text `engram.h`
//! opens with — so it is also the proof that the layout is specified
//! precisely enough to write a decoder from: where it could not be written
//! without reading the encoder, the documentation was wrong and was fixed.
//!
//! It decodes into the engine's own value type, so that what came across the
//! C ABI can be compared, with `==`, with what the library returned in Rust.
//! A structure or a marker it does not know is a panic: in a test, an
//! unexpected byte is a failure, not something to skip.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::{MatrixCodes, MatrixValue, SparseValue, Value, VectorValue};

/// A position in bytes being decoded.
pub struct Decoder<'a> {
    bytes: &'a [u8],
    at: usize,
    /// The deepest nesting reached, for the tests of the depth bound.
    pub deepest: usize,
    depth: usize,
}

/// What a value's head says follows it.
enum Head {
    Value(Value),
    Str(usize),
    Bytes(usize),
    List(usize),
    Map(usize),
    Struct(usize, u8),
}

impl<'a> Decoder<'a> {
    pub fn new(bytes: &'a [u8]) -> Decoder<'a> {
        Decoder {
            bytes,
            at: 0,
            deepest: 0,
            depth: 0,
        }
    }

    pub fn done(&self) -> bool {
        self.at == self.bytes.len()
    }

    /// How many bytes have been decoded.
    pub fn consumed(&self) -> usize {
        self.at
    }

    fn take(&mut self, n: usize) -> &'a [u8] {
        let taken = self
            .bytes
            .get(self.at..self.at + n)
            .unwrap_or_else(|| panic!("the bytes end at {} and {n} more were promised at {}", self.bytes.len(), self.at));
        self.at += n;
        taken
    }

    fn uint(&mut self, width: usize) -> usize {
        self.take(width).iter().fold(0usize, |n, b| (n << 8) | usize::from(*b))
    }

    fn head(&mut self) -> Head {
        let marker = self.take(1)[0];
        match marker {
            0xC0 => Head::Value(Value::Null),
            0xC2 => Head::Value(Value::Bool(false)),
            0xC3 => Head::Value(Value::Bool(true)),
            0x00..=0x7F => Head::Value(Value::Int(i64::from(marker))),
            0xF0..=0xFF => Head::Value(Value::Int(i64::from(marker as i8))),
            0xC8 => Head::Value(Value::Int(i64::from(self.take(1)[0] as i8))),
            0xC9 => Head::Value(Value::Int(i64::from(i16::from_be_bytes(self.take(2).try_into().expect("2"))))),
            0xCA => Head::Value(Value::Int(i64::from(i32::from_be_bytes(self.take(4).try_into().expect("4"))))),
            0xCB => Head::Value(Value::Int(i64::from_be_bytes(self.take(8).try_into().expect("8")))),
            0xC1 => Head::Value(Value::Float(f64::from_be_bytes(self.take(8).try_into().expect("8")))),
            0x80..=0x8F => Head::Str(usize::from(marker & 0x0F)),
            0xD0 => Head::Str(self.uint(1)),
            0xD1 => Head::Str(self.uint(2)),
            0xD2 => Head::Str(self.uint(4)),
            0xCC => Head::Bytes(self.uint(1)),
            0xCD => Head::Bytes(self.uint(2)),
            0xCE => Head::Bytes(self.uint(4)),
            0x90..=0x9F => Head::List(usize::from(marker & 0x0F)),
            0xD4 => Head::List(self.uint(1)),
            0xD5 => Head::List(self.uint(2)),
            0xD6 => Head::List(self.uint(4)),
            0xA0..=0xAF => Head::Map(usize::from(marker & 0x0F)),
            0xD8 => Head::Map(self.uint(1)),
            0xD9 => Head::Map(self.uint(2)),
            0xDA => Head::Map(self.uint(4)),
            0xB0..=0xBF => Head::Struct(usize::from(marker & 0x0F), self.take(1)[0]),
            other => panic!("0x{other:02X} at byte {} is no marker", self.at - 1),
        }
    }

    fn int(&mut self) -> i64 {
        match self.value() {
            Value::Int(i) => i,
            other => panic!("an integer field holds {other:?}"),
        }
    }

    fn string(&mut self) -> String {
        match self.value() {
            Value::Str(s) => s,
            other => panic!("a string field holds {other:?}"),
        }
    }

    fn byte_array(&mut self) -> &'a [u8] {
        match self.head() {
            Head::Bytes(n) => self.take(n),
            _ => panic!("a byte-array field at byte {} holds something else", self.at),
        }
    }

    fn open(&mut self) {
        self.depth += 1;
        self.deepest = self.deepest.max(self.depth);
    }

    fn list(&mut self, n: usize) -> Vec<Value> {
        self.open();
        let items = (0..n).map(|_| self.value()).collect();
        self.depth -= 1;
        items
    }

    fn map(&mut self, n: usize) -> BTreeMap<String, Value> {
        self.open();
        let mut entries = BTreeMap::new();
        let mut last: Option<String> = None;
        for _ in 0..n {
            let key = self.string();
            if let Some(before) = &last {
                assert!(before.as_bytes() < key.as_bytes(), "a map's keys ascend: `{before}` then `{key}`");
            }
            last = Some(key.clone());
            let value = self.value();
            entries.insert(key, value);
        }
        self.depth -= 1;
        entries
    }

    fn fields(&self, tag: u8, found: usize, wanted: usize) {
        assert_eq!(found, wanted, "structure 0x{tag:02X} has {found} fields");
    }

    /// Decode one value.
    pub fn value(&mut self) -> Value {
        match self.head() {
            Head::Value(v) => v,
            Head::Str(n) => Value::Str(String::from_utf8(self.take(n).to_vec()).expect("a string is UTF-8")),
            Head::Bytes(_) => panic!("a byte array where a value belongs, at byte {}", self.at),
            Head::List(n) => Value::List(Arc::new(self.list(n))),
            Head::Map(n) => Value::Map(self.map(n)),
            Head::Struct(n, tag) => {
                self.open();
                let value = self.structure(n, tag);
                self.depth -= 1;
                value
            }
        }
    }

    fn structure(&mut self, n: usize, tag: u8) -> Value {
        match tag {
            // node
            0x4E => {
                self.fields(tag, n, 4);
                let id = self.int() as u64;
                let labels = match self.value() {
                    Value::List(labels) => labels
                        .iter()
                        .map(|l| match l {
                            Value::Str(s) => s.clone(),
                            other => panic!("a label is {other:?}"),
                        })
                        .collect(),
                    other => panic!("a node's labels are {other:?}"),
                };
                let Value::Map(props) = self.value() else {
                    panic!("a node's properties are not a map");
                };
                let element_id = self.string();
                assert!(
                    element_id == format!("n:{id}") || (element_id.starts_with("n:") && element_id.ends_with(&format!(":{id}"))),
                    "a node's element id is `{element_id}` and its id {id}"
                );
                Value::Node { id, labels, props }
            }
            // relationship
            0x52 => {
                self.fields(tag, n, 8);
                let (id, src, dst) = (self.int() as u64, self.int() as u64, self.int() as u64);
                let rel_type = self.string();
                let Value::Map(props) = self.value() else {
                    panic!("a relationship's properties are not a map");
                };
                let (element_id, start_id, end_id) = (self.string(), self.string(), self.string());
                assert!(element_id.starts_with("r:") && element_id.ends_with(&format!(":{id}")), "{element_id}");
                assert!(start_id.starts_with("n:") && start_id.ends_with(&format!(":{src}")), "{start_id}");
                assert!(end_id.starts_with("n:") && end_id.ends_with(&format!(":{dst}")), "{end_id}");
                Value::Rel {
                    id,
                    src,
                    dst,
                    rel_type,
                    props,
                }
            }
            // path
            0xE0 => {
                self.fields(tag, n, 1);
                match self.value() {
                    Value::List(elements) => Value::Path(elements),
                    other => panic!("a path's field is {other:?}"),
                }
            }
            // peer
            0xE1 => {
                self.fields(tag, n, 3);
                let (realm, ns) = (self.int() as u32, self.int() as u32);
                Value::Peer {
                    realm,
                    ns,
                    value: Box::new(self.value()),
                }
            }
            0x44 => {
                self.fields(tag, n, 1);
                Value::Date(self.int())
            }
            0x54 => {
                self.fields(tag, n, 2);
                Value::Time {
                    nanos: self.int(),
                    offset_seconds: self.int() as i32,
                }
            }
            0x74 => {
                self.fields(tag, n, 1);
                Value::LocalTime(self.int())
            }
            0x49 => {
                self.fields(tag, n, 3);
                Value::DateTime {
                    epoch_seconds: self.int(),
                    nanos: self.int() as u32,
                    offset_seconds: self.int() as i32,
                    zone: None,
                }
            }
            // Bolt's zoned datetime: the compatible encoding's, with no
            // offset.
            0x69 => {
                self.fields(tag, n, 3);
                Value::DateTime {
                    epoch_seconds: self.int(),
                    nanos: self.int() as u32,
                    offset_seconds: 0,
                    zone: Some(self.string()),
                }
            }
            // The full encoding's zoned datetime: offset and zone both.
            0xE2 => {
                self.fields(tag, n, 4);
                Value::DateTime {
                    epoch_seconds: self.int(),
                    nanos: self.int() as u32,
                    offset_seconds: self.int() as i32,
                    zone: Some(self.string()),
                }
            }
            0x64 => {
                self.fields(tag, n, 2);
                Value::LocalDateTime {
                    epoch_seconds: self.int(),
                    nanos: self.int() as u32,
                }
            }
            0x45 => {
                self.fields(tag, n, 4);
                Value::Duration {
                    months: self.int(),
                    days: self.int(),
                    seconds: self.int(),
                    nanos: self.int() as i32,
                }
            }
            // vector
            0x56 => {
                self.fields(tag, n, 2);
                let &[kind] = self.byte_array() else {
                    panic!("a vector's coordinate type is not one byte");
                };
                let data = self.byte_array();
                let vector = match kind {
                    0xC8 => VectorValue::I8(data.iter().map(|b| *b as i8).collect()),
                    0xC9 => VectorValue::I16(data.chunks_exact(2).map(|c| i16::from_be_bytes(c.try_into().expect("2"))).collect()),
                    0xCA => VectorValue::I32(data.chunks_exact(4).map(|c| i32::from_be_bytes(c.try_into().expect("4"))).collect()),
                    0xCB => VectorValue::I64(data.chunks_exact(8).map(|c| i64::from_be_bytes(c.try_into().expect("8"))).collect()),
                    0xC6 => VectorValue::F32(data.chunks_exact(4).map(|c| f32::from_be_bytes(c.try_into().expect("4"))).collect()),
                    0xC1 => VectorValue::F64(data.chunks_exact(8).map(|c| f64::from_be_bytes(c.try_into().expect("8"))).collect()),
                    other => panic!("0x{other:02X} is no coordinate type"),
                };
                Value::Vector(Arc::new(vector))
            }
            // matrix
            0xE3 => {
                self.fields(tag, n, 5);
                let (rows, dim, held) = (self.int() as usize, self.int() as usize, self.int());
                let codes = self.byte_array();
                let scales = self.byte_array();
                let codes = match held {
                    0 => {
                        assert_eq!(codes.len(), rows * dim * 2);
                        assert!(scales.is_empty());
                        MatrixCodes::F16(codes.chunks_exact(2).map(|c| u16::from_be_bytes(c.try_into().expect("2"))).collect())
                    }
                    1 => {
                        assert_eq!(codes.len(), rows * dim);
                        assert_eq!(scales.len(), rows * 4);
                        MatrixCodes::I8 {
                            codes: codes.iter().map(|b| *b as i8).collect(),
                            scales: scales.chunks_exact(4).map(|c| f32::from_be_bytes(c.try_into().expect("4"))).collect(),
                        }
                    }
                    2 => {
                        assert_eq!(codes.len(), rows * dim.div_ceil(64) * 8);
                        assert!(scales.is_empty());
                        MatrixCodes::Bin(codes.chunks_exact(8).map(|c| u64::from_be_bytes(c.try_into().expect("8"))).collect())
                    }
                    other => panic!("a matrix held as {other}"),
                };
                Value::Matrix(Arc::new(MatrixValue { rows, dim, codes }))
            }
            // sparse vector
            0xE4 => {
                self.fields(tag, n, 2);
                let terms: Vec<u32> = self
                    .byte_array()
                    .chunks_exact(4)
                    .map(|c| u32::from_be_bytes(c.try_into().expect("4")))
                    .collect();
                let weights: Vec<f32> = self
                    .byte_array()
                    .chunks_exact(4)
                    .map(|c| f32::from_be_bytes(c.try_into().expect("4")))
                    .collect();
                assert_eq!(terms.len(), weights.len(), "a sparse vector has a weight for each term");
                Value::Sparse(Arc::new(SparseValue { terms, weights }))
            }
            other => panic!("0x{other:02X} is no structure of the encoding"),
        }
    }
}

/// The one value `bytes` are.
pub fn decode(bytes: &[u8]) -> Value {
    let mut d = Decoder::new(bytes);
    let v = d.value();
    assert!(d.done(), "{} byte(s) follow the value", bytes.len() - d.at);
    v
}

/// A chunk: a list of rows, each a list of column values.
pub fn decode_chunk(bytes: &[u8]) -> Vec<Vec<Value>> {
    let Value::List(rows) = decode(bytes) else {
        panic!("a chunk is a list");
    };
    rows.iter()
        .map(|row| match row {
            Value::List(columns) => columns.to_vec(),
            other => panic!("a row is a list, and this one is {other:?}"),
        })
        .collect()
}
