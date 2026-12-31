//! Engram Value Encoding 1: the one set of bytes a value is, in and out.
//!
//! The layout is specified in the crate's documentation, precisely enough to
//! write a decoder from. This module is its encoder, the decoding of what a
//! caller passes in, and the bound both are held to.
//!
//! # The encoder does not recurse
//!
//! It runs on the caller's thread, and the caller's thread is the host's: a
//! JVM thread with a megabyte of stack, a fibre with less. A value's depth is
//! decided by the statement that built it, and a recursive encoder turns a
//! deep one into a stack overflow — which is not a panic, cannot be caught,
//! and takes the host's process with it. So the full encoding is written
//! with an explicit work stack, on the heap, and a value nested past
//! [`MAX_DEPTH`] is refused by name before a byte of it is written.
//!
//! The compatible encoding IS the Bolt server's encoder, called, so that its
//! bytes are the wire's by construction rather than by a second
//! implementation agreeing with the first. That encoder recurses. It is
//! therefore only ever called on a value whose depth was measured first —
//! by a loop — and found within the same bound.
//!
//! # Dropping does not recurse either
//!
//! A deep value's destructor is the same recursion with no code to bound.
//! [`dismantle`] takes a result's values apart with a work stack, so freeing
//! a result is as safe on a small stack as encoding it.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram::{Error, ErrorCode, Param, Params};
use engram_bolt::packstream::{
    self, Decoder, PackError, SIG_DATE, SIG_DATETIME_OFFSET, SIG_DURATION,
    SIG_LOCAL_DATETIME, SIG_LOCAL_TIME, SIG_NODE, SIG_RELATIONSHIP, SIG_TIME, SIG_VECTOR,
};
use engram_cypher::{MatrixCodes, Value, VectorValue};
use engram_observe::{counted, sometimes};

use super::consts;

/// The deepest a value nests: `ENGRAM_MAX_DEPTH`.
pub(crate) const MAX_DEPTH: usize = consts::ENGRAM_MAX_DEPTH as usize;

/// The Bolt protocol version the compatible encoding is the bytes of. A
/// vector is a list of numbers to a Bolt 5 peer, which is what every driver
/// in the field decodes.
const COMPAT_BOLT_MAJOR: u8 = 5;

/// A path, in the full encoding: one field, the list of its nodes and
/// relationships, alternating, starting and ending with a node.
pub(crate) const SIG_PATH_FULL: u8 = 0xE0;
/// A peer, in the full encoding: realm, namespace, and the node or
/// relationship.
pub(crate) const SIG_PEER: u8 = 0xE1;
/// An instant with a named zone, in the full encoding: seconds, nanoseconds,
/// offset in seconds, zone name.
pub(crate) const SIG_DATETIME_ZONED: u8 = 0xE2;
/// A matrix, in the full encoding: rows, dimension, how the codes are held,
/// the codes, the per-row scales.
pub(crate) const SIG_MATRIX: u8 = 0xE3;
/// A sparse vector, in the full encoding: term ids, weights.
pub(crate) const SIG_SPARSE: u8 = 0xE4;

/// Which bytes a result is read as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Encoding {
    /// Nothing lost: `ENGRAM_ENC_FULL`.
    Full,
    /// What a Bolt 5 driver is sent: `ENGRAM_ENC_COMPAT`.
    Compat,
}

impl Encoding {
    /// The encoding `mode` names, or a refusal that says which there are.
    pub(crate) fn from_number(mode: u32) -> Result<Encoding, Error> {
        match mode {
            consts::ENGRAM_ENC_FULL => Ok(Encoding::Full),
            consts::ENGRAM_ENC_COMPAT => Ok(Encoding::Compat),
            other => Err(Error::new(
                ErrorCode::InvalidArgument,
                format!("{other} is not an encoding: ENGRAM_ENC_FULL (0) or ENGRAM_ENC_COMPAT (1)"),
            )),
        }
    }
}

fn too_deep() -> Error {
    sometimes!("capi.a value nested past the limit was refused");
    Error::new(
        ErrorCode::NotSupported,
        format!(
            "a value nested deeper than {MAX_DEPTH} levels (ENGRAM_MAX_DEPTH) cannot be encoded: return \
             it flatter"
        ),
    )
}

fn unencodable(what: &str) -> Error {
    Error::new(ErrorCode::Internal, format!("a value could not be encoded: {what}"))
}

// ─── The markers ────────────────────────────────────────────────────────────

/// A size header: a tiny marker below 16, then 8-, 16- and 32-bit forms.
pub(crate) fn size(len: usize, tiny: u8, sized: u8, out: &mut Vec<u8>) -> Result<(), Error> {
    if len < 16 {
        out.push(tiny | (len as u8));
    } else if len <= 0xFF {
        out.push(sized);
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(sized + 1);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else if let Ok(len) = u32::try_from(len) {
        out.push(sized + 2);
        out.extend_from_slice(&len.to_be_bytes());
    } else {
        return Err(unencodable("a container of more than 2^32 - 1 entries has no size header"));
    }
    Ok(())
}

/// A list's header.
pub(crate) fn list_header(len: usize, out: &mut Vec<u8>) -> Result<(), Error> {
    size(len, 0x90, 0xD4, out)
}

/// A map's header.
pub(crate) fn map_header(len: usize, out: &mut Vec<u8>) -> Result<(), Error> {
    size(len, 0xA0, 0xD8, out)
}

/// A structure's header: at most fifteen fields, then its tag.
pub(crate) fn struct_header(tag: u8, fields: u8, out: &mut Vec<u8>) {
    out.push(0xB0 | (fields & 0x0F));
    out.push(tag);
}

/// An integer, in the fewest bytes that hold it.
pub(crate) fn int(i: i64, out: &mut Vec<u8>) {
    match i {
        -16..=127 => out.push(i as u8),
        -128..=-17 => {
            out.push(0xC8);
            out.push(i as u8);
        }
        -32_768..=32_767 => {
            out.push(0xC9);
            out.extend_from_slice(&(i as i16).to_be_bytes());
        }
        -2_147_483_648..=2_147_483_647 => {
            out.push(0xCA);
            out.extend_from_slice(&(i as i32).to_be_bytes());
        }
        _ => {
            out.push(0xCB);
            out.extend_from_slice(&i.to_be_bytes());
        }
    }
}

/// A float: always eight bytes.
pub(crate) fn float(f: f64, out: &mut Vec<u8>) {
    out.push(0xC1);
    out.extend_from_slice(&f.to_be_bytes());
}

/// A string: its UTF-8 bytes under a size header.
pub(crate) fn string(s: &str, out: &mut Vec<u8>) -> Result<(), Error> {
    size(s.len(), 0x80, 0xD0, out)?;
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

/// A byte array: `CC`, `CD` or `CE` and an 8-, 16- or 32-bit length. It has
/// no tiny form.
pub(crate) fn bytes(b: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
    if b.len() <= 0xFF {
        out.push(0xCC);
        out.push(b.len() as u8);
    } else if b.len() <= 0xFFFF {
        out.push(0xCD);
        out.extend_from_slice(&(b.len() as u16).to_be_bytes());
    } else if let Ok(len) = u32::try_from(b.len()) {
        out.push(0xCE);
        out.extend_from_slice(&len.to_be_bytes());
    } else {
        return Err(unencodable("a byte array of more than 2^32 - 1 bytes has no size header"));
    }
    out.extend_from_slice(b);
    Ok(())
}

fn id(v: u64, what: &str) -> Result<i64, Error> {
    i64::try_from(v).map_err(|_| unencodable(&format!("{what} is past the signed 64-bit range")))
}

/// The id of an entity of namespace `ns`: negative for one in no graph, which
/// `db.schema.visualization()` made up.
fn entity_id(ns: Option<u32>, v: u64, what: &str) -> Result<i64, Error> {
    engram_cypher::made_up::signed(ns, v).map_or_else(|| id(v, what), Ok)
}

/// An element id: `n:<id>` in the result's own graph, `n:<namespace>:<id>`
/// for an entity read from another, and `n:-<id>` for one in no graph.
fn element_id(kind: char, ns: Option<u32>, id: u64) -> String {
    if let Some(id) = engram_cypher::made_up::signed(ns, id) {
        return format!("{kind}:{id}");
    }
    match ns {
        None => format!("{kind}:{id}"),
        Some(ns) => format!("{kind}:{ns}:{id}"),
    }
}

thread_local! {
    /// While a result's rows are encoded, the imported identity (ledger
    /// L-2348) of each of its nodes that has one, as the engine read it with
    /// the result (`ResultSet::node_identities`). Unset: every node is `n:<id>`.
    static NODE_IDENTITIES: std::cell::RefCell<Option<std::sync::Arc<BTreeMap<u64, String>>>> =
        const { std::cell::RefCell::new(None) };
    /// And the number its own element ids name, of a database beside a home
    /// (`ResultSet::ids_number`). Unset: they name none.
    static OWN_NUMBER: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
}

/// The number an element id of an entity of `ns` names: its own namespace's
/// where it is another graph's, else the result's own.
fn number_of(ns: Option<u32>) -> Option<u32> {
    ns.or_else(|| OWN_NUMBER.with(std::cell::Cell::get))
}

/// Installs a result's node identities for the rows encoded while it lives,
/// and takes them away when dropped, however the encoding ends.
pub(crate) struct NodeIdentities {
    /// The number for the compatible encoding, which is Bolt's encoder and
    /// asks one of its own.
    _bolts: packstream::OwnNumber,
}

impl NodeIdentities {
    /// `None` (a result with no imported identities) installs nothing, and so
    /// does no `number`.
    pub(crate) fn install(identities: Option<std::sync::Arc<BTreeMap<u64, String>>>, number: Option<u32>) -> Self {
        OWN_NUMBER.with(|cell| cell.set(number));
        if let Some(m) = identities {
            NODE_IDENTITIES.with(|cell| *cell.borrow_mut() = Some(m));
        }
        NodeIdentities {
            _bolts: packstream::OwnNumber::install(number),
        }
    }
}

impl Drop for NodeIdentities {
    fn drop(&mut self) {
        NODE_IDENTITIES.with(|cell| *cell.borrow_mut() = None);
        OWN_NUMBER.with(|cell| cell.set(None));
    }
}

/// A node's element id: its imported identity where the result holds one (this
/// graph's nodes only; another namespace's keep `n:<ns>:<id>`), else `n:<id>`.
fn node_element_id(ns: Option<u32>, id: u64) -> String {
    if ns.is_none() {
        let imported = NODE_IDENTITIES.with(|cell| cell.borrow().as_ref().and_then(|m| m.get(&id).cloned()));
        if let Some(imported) = imported {
            return imported;
        }
    }
    element_id('n', number_of(ns), id)
}

// ─── The full encoding ──────────────────────────────────────────────────────

/// One thing left to write.
enum Task<'a> {
    /// A value.
    Value(&'a Value),
    /// A peer's node or relationship: its element ids name its namespace.
    PeerEntity(&'a Value, u32),
    /// A map's key.
    Key(&'a str),
    /// A property map.
    Props(&'a BTreeMap<String, Value>),
    /// Text made here: an element id.
    Text(String),
    /// A container is finished.
    Close,
}

/// The containers open around what is being written, and the bound on them.
struct Depth(usize);

impl Depth {
    fn open(&mut self) -> Result<(), Error> {
        if self.0 >= MAX_DEPTH {
            return Err(too_deep());
        }
        self.0 += 1;
        Ok(())
    }

    fn close(&mut self) {
        self.0 = self.0.saturating_sub(1);
    }
}

fn node<'a>(
    node_id: u64,
    labels: &'a [String],
    props: &'a BTreeMap<String, Value>,
    ns: Option<u32>,
    depth: &mut Depth,
    stack: &mut Vec<Task<'a>>,
    out: &mut Vec<u8>,
) -> Result<(), Error> {
    depth.open()?;
    struct_header(SIG_NODE, 4, out);
    int(entity_id(ns, node_id, "a node's id")?, out);
    depth.open()?;
    list_header(labels.len(), out)?;
    for label in labels {
        string(label, out)?;
    }
    depth.close();
    // Last in, first out: the properties are written next, then the element
    // id, and then the structure is closed.
    stack.push(Task::Close);
    stack.push(Task::Text(node_element_id(ns, node_id)));
    stack.push(Task::Props(props));
    Ok(())
}

// Nine, where clippy's default is seven: the three ids and the type are the
// relationship's own fields, and bundling them would only rename them.
#[allow(clippy::too_many_arguments)]
fn relationship<'a>(
    rel_id: u64,
    src: u64,
    dst: u64,
    rel_type: &str,
    props: &'a BTreeMap<String, Value>,
    ns: Option<u32>,
    depth: &mut Depth,
    stack: &mut Vec<Task<'a>>,
    out: &mut Vec<u8>,
) -> Result<(), Error> {
    depth.open()?;
    struct_header(SIG_RELATIONSHIP, 8, out);
    int(entity_id(ns, rel_id, "a relationship's id")?, out);
    int(entity_id(ns, src, "a relationship's start")?, out);
    int(entity_id(ns, dst, "a relationship's end")?, out);
    string(rel_type, out)?;
    stack.push(Task::Close);
    stack.push(Task::Text(node_element_id(ns, dst)));
    stack.push(Task::Text(node_element_id(ns, src)));
    stack.push(Task::Text(element_id('r', number_of(ns), rel_id)));
    stack.push(Task::Props(props));
    Ok(())
}

fn items<'a>(values: &'a [Value], depth: &mut Depth, stack: &mut Vec<Task<'a>>, out: &mut Vec<u8>) -> Result<(), Error> {
    depth.open()?;
    list_header(values.len(), out)?;
    stack.push(Task::Close);
    stack.extend(values.iter().rev().map(Task::Value));
    Ok(())
}

/// A vector, as Bolt 6 packs one: the marker of its coordinate type, then
/// its coordinates big-endian at that width.
fn vector(v: &VectorValue, depth: &mut Depth, out: &mut Vec<u8>) -> Result<(), Error> {
    let (marker, data): (u8, Vec<u8>) = match v {
        VectorValue::I8(c) => (0xC8, c.iter().map(|x| *x as u8).collect()),
        VectorValue::I16(c) => (0xC9, c.iter().flat_map(|x| x.to_be_bytes()).collect()),
        VectorValue::I32(c) => (0xCA, c.iter().flat_map(|x| x.to_be_bytes()).collect()),
        VectorValue::I64(c) => (0xCB, c.iter().flat_map(|x| x.to_be_bytes()).collect()),
        VectorValue::F32(c) => (0xC6, c.iter().flat_map(|x| x.to_be_bytes()).collect()),
        VectorValue::F64(c) => (0xC1, c.iter().flat_map(|x| x.to_be_bytes()).collect()),
    };
    depth.open()?;
    struct_header(SIG_VECTOR, 2, out);
    bytes(&[marker], out)?;
    bytes(&data, out)?;
    depth.close();
    Ok(())
}

fn scalar_struct(tag: u8, fields: &[i64], depth: &mut Depth, out: &mut Vec<u8>) -> Result<(), Error> {
    depth.open()?;
    struct_header(tag, fields.len() as u8, out);
    for field in fields {
        int(*field, out);
    }
    depth.close();
    Ok(())
}

fn full(value: &Value, out: &mut Vec<u8>) -> Result<(), Error> {
    let mut stack = vec![Task::Value(value)];
    let mut depth = Depth(0);
    while let Some(task) = stack.pop() {
        let v = match task {
            Task::Close => {
                depth.close();
                continue;
            }
            Task::Key(k) => {
                string(k, out)?;
                continue;
            }
            Task::Text(s) => {
                string(&s, out)?;
                continue;
            }
            Task::Props(m) => {
                depth.open()?;
                map_header(m.len(), out)?;
                stack.push(Task::Close);
                for (k, v) in m.iter().rev() {
                    stack.push(Task::Value(v));
                    stack.push(Task::Key(k));
                }
                continue;
            }
            Task::PeerEntity(v, ns) => {
                match v {
                    Value::Node { id, labels, props } => {
                        node(*id, labels, props, Some(ns), &mut depth, &mut stack, out)?;
                    }
                    Value::Rel {
                        id,
                        src,
                        dst,
                        rel_type,
                        props,
                    } => relationship(*id, *src, *dst, rel_type, props, Some(ns), &mut depth, &mut stack, out)?,
                    other => stack.push(Task::Value(other)),
                }
                continue;
            }
            Task::Value(v) => v,
        };
        match v {
            Value::Null => out.push(0xC0),
            Value::Bool(false) => out.push(0xC2),
            Value::Bool(true) => out.push(0xC3),
            Value::Int(i) => int(*i, out),
            Value::Float(f) => float(*f, out),
            Value::Str(s) => string(s, out)?,
            Value::List(values) => items(values, &mut depth, &mut stack, out)?,
            Value::Path(values) => {
                depth.open()?;
                struct_header(SIG_PATH_FULL, 1, out);
                stack.push(Task::Close);
                items(values, &mut depth, &mut stack, out)?;
            }
            Value::Map(m) => stack.push(Task::Props(m)),
            Value::Node { id, labels, props } => node(*id, labels, props, None, &mut depth, &mut stack, out)?,
            Value::Rel {
                id,
                src,
                dst,
                rel_type,
                props,
            } => relationship(*id, *src, *dst, rel_type, props, None, &mut depth, &mut stack, out)?,
            Value::Peer { realm, ns, value } => {
                depth.open()?;
                struct_header(SIG_PEER, 3, out);
                int(i64::from(*realm), out);
                int(i64::from(*ns), out);
                stack.push(Task::Close);
                stack.push(Task::PeerEntity(value, *ns));
            }
            Value::Date(days) => scalar_struct(SIG_DATE, &[*days], &mut depth, out)?,
            Value::Time { nanos, offset_seconds } => {
                scalar_struct(SIG_TIME, &[*nanos, i64::from(*offset_seconds)], &mut depth, out)?;
            }
            Value::LocalTime(nanos) => scalar_struct(SIG_LOCAL_TIME, &[*nanos], &mut depth, out)?,
            Value::DateTime {
                epoch_seconds,
                nanos,
                offset_seconds,
                zone,
            } => match zone {
                None => scalar_struct(
                    SIG_DATETIME_OFFSET,
                    &[*epoch_seconds, i64::from(*nanos), i64::from(*offset_seconds)],
                    &mut depth,
                    out,
                )?,
                Some(zone) => {
                    depth.open()?;
                    struct_header(SIG_DATETIME_ZONED, 4, out);
                    int(*epoch_seconds, out);
                    int(i64::from(*nanos), out);
                    int(i64::from(*offset_seconds), out);
                    string(zone, out)?;
                    depth.close();
                }
            },
            Value::LocalDateTime { epoch_seconds, nanos } => {
                scalar_struct(SIG_LOCAL_DATETIME, &[*epoch_seconds, i64::from(*nanos)], &mut depth, out)?;
            }
            Value::Duration {
                months,
                days,
                seconds,
                nanos,
            } => scalar_struct(
                SIG_DURATION,
                &[*months, *days, *seconds, i64::from(*nanos)],
                &mut depth,
                out,
            )?,
            Value::Vector(v) => vector(v, &mut depth, out)?,
            Value::Point(p) => {
                depth.open()?;
                packstream::encode_point(p, out);
                depth.close();
            }
            Value::Matrix(m) => {
                let (held, data, scales): (i64, Vec<u8>, Vec<u8>) = match &m.codes {
                    MatrixCodes::F16(c) => (0, c.iter().flat_map(|x| x.to_be_bytes()).collect(), Vec::new()),
                    MatrixCodes::I8 { codes, scales } => (
                        1,
                        codes.iter().map(|x| *x as u8).collect(),
                        scales.iter().flat_map(|x| x.to_be_bytes()).collect(),
                    ),
                    MatrixCodes::Bin(c) => (2, c.iter().flat_map(|x| x.to_be_bytes()).collect(), Vec::new()),
                };
                depth.open()?;
                struct_header(SIG_MATRIX, 5, out);
                int(id(m.rows as u64, "a matrix's row count")?, out);
                int(id(m.dim as u64, "a matrix's dimension")?, out);
                int(held, out);
                bytes(&data, out)?;
                bytes(&scales, out)?;
                depth.close();
            }
            Value::Sparse(s) => {
                let terms: Vec<u8> = s.terms.iter().flat_map(|x| x.to_be_bytes()).collect();
                let weights: Vec<u8> = s.weights.iter().flat_map(|x| x.to_be_bytes()).collect();
                depth.open()?;
                struct_header(SIG_SPARSE, 2, out);
                bytes(&terms, out)?;
                bytes(&weights, out)?;
                depth.close();
            }
        }
    }
    Ok(())
}

// ─── The compatible encoding ────────────────────────────────────────────────

/// Whether `value`, in the COMPATIBLE encoding, opens no more than
/// [`MAX_DEPTH`] containers — measured by a loop, before the encoder that
/// recurses is let near it.
///
/// Each kind is counted as the MOST containers either encoding opens for
/// it, so the measure is never below what is about to be written. For most
/// kinds that is the full encoding's count: a path is a structure holding a
/// list there (two) and a bare list here (one). A matrix is the one kind the
/// compatible encoding makes DEEPER: one structure of byte arrays in the
/// full encoding, a list of lists of floats in this one — two levels, and
/// counted as two.
fn within_depth(value: &Value) -> bool {
    let mut stack: Vec<(&Value, usize)> = vec![(value, 0)];
    while let Some((v, around)) = stack.pop() {
        let inside = match v {
            Value::Null | Value::Bool(_) | Value::Int(_) | Value::Float(_) | Value::Str(_) => around,
            Value::List(values) => {
                stack.extend(values.iter().map(|v| (v, around + 1)));
                around + 1
            }
            // The structure, and the list in it.
            Value::Path(values) => {
                stack.extend(values.iter().map(|v| (v, around + 2)));
                around + 2
            }
            Value::Map(m) => {
                stack.extend(m.values().map(|v| (v, around + 1)));
                around + 1
            }
            // The structure, and the property map in it.
            Value::Node { props, .. } | Value::Rel { props, .. } => {
                stack.extend(props.values().map(|v| (v, around + 2)));
                around + 2
            }
            Value::Peer { value, .. } => {
                stack.push((value, around + 1));
                around + 1
            }
            // A list of rows, each a list of floats.
            Value::Matrix(_) => around + 2,
            // Structures of scalars and byte arrays; and a vector or a
            // sparse vector, which the compatible encoding writes as one
            // list or one map.
            _ => around + 1,
        };
        if inside > MAX_DEPTH {
            return false;
        }
    }
    true
}

fn compat(value: &Value, out: &mut Vec<u8>) -> Result<(), Error> {
    if !within_depth(value) {
        return Err(too_deep());
    }
    packstream::encode_value_for(value, out, COMPAT_BOLT_MAJOR).map_err(|e| unencodable(&e.to_string()))
}

// ─── Values and rows ────────────────────────────────────────────────────────

/// Append one value's bytes to `out`.
pub(crate) fn encode_value(value: &Value, encoding: Encoding, out: &mut Vec<u8>) -> Result<(), Error> {
    match encoding {
        Encoding::Full => full(value, out),
        Encoding::Compat => compat(value, out),
    }
}

/// Append one row to `out`: a list of its column values.
pub(crate) fn encode_row(row: &[Value], encoding: Encoding, out: &mut Vec<u8>) -> Result<(), Error> {
    list_header(row.len(), out)?;
    for value in row {
        encode_value(value, encoding, out)?;
    }
    counted!("capi.rows encoded");
    Ok(())
}

// ─── What a caller passes in ────────────────────────────────────────────────

fn refused(what: &str, e: PackError) -> Error {
    match e {
        // An entity where a value belongs. Bolt answers this as a type
        // error, with this message; so does this.
        PackError::NotAParameter { .. } => {
            sometimes!("capi.an entity in the parameters was refused");
            Error::from_status("Neo.ClientError.Statement.TypeError", e.to_string(), None)
        }
        // A temporal out of the bounds a calendar and a clock have (ledger
        // L-2271): well formed, and no value the engine holds. Bolt answers
        // this as an argument error that names the field; so does this.
        PackError::OutOfBounds { .. } => {
            sometimes!("capi.a temporal out of its bounds in the parameters was refused");
            Error::from_status("Neo.ClientError.Statement.ArgumentError", e.to_string(), None)
        }
        other => Error::new(
            ErrorCode::InvalidArgument,
            format!("{what} are not Engram Value Encoding 1: {other}"),
        ),
    }
}

/// The one value `encoded` holds, decoded as a server decodes what a client
/// sent: a node, a relationship or a path in it — at any depth — is refused,
/// and so is nesting past the wire's bound.
fn decode_one(what: &str, encoded: &[u8]) -> Result<Value, Error> {
    let mut decoder = Decoder::client_input(encoded);
    let pack = decoder.decode().map_err(|e| refused(what, e))?;
    let value = packstream::decode_client_value(pack).map_err(|e| refused(what, e))?;
    if !decoder.done() {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            format!(
                "{what} are one value, and {} byte(s) follow it",
                encoded.len().saturating_sub(decoder.consumed())
            ),
        ));
    }
    Ok(value)
}

fn param(value: Value) -> Result<Param, Error> {
    Param::from_value(engram::Value::from_engine(value).view())
}

/// A map from names to values: a statement's parameters, or a node's
/// properties. No bytes at all is the empty map.
pub(crate) fn decode_map(what: &str, encoded: &[u8]) -> Result<Params, Error> {
    if encoded.is_empty() {
        return Ok(Params::new());
    }
    let Value::Map(entries) = decode_one(what, encoded)? else {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("{what} are one map from names to values"),
        ));
    };
    let entries = entries
        .into_iter()
        .map(|(name, value)| param(value).map(|p| (name, p)))
        .collect::<Result<BTreeMap<String, Param>, Error>>()?;
    Ok(Params::from(entries))
}

/// A list of values: a procedure's arguments. No bytes at all is the empty
/// list.
pub(crate) fn decode_list(what: &str, encoded: &[u8]) -> Result<Vec<Param>, Error> {
    if encoded.is_empty() {
        return Ok(Vec::new());
    }
    let Value::List(values) = decode_one(what, encoded)? else {
        return Err(Error::new(ErrorCode::InvalidArgument, format!("{what} are one list")));
    };
    values.iter().cloned().map(param).collect()
}

/// A list of strings: labels, property names. No bytes at all is the empty
/// list.
pub(crate) fn decode_strings(what: &str, encoded: &[u8]) -> Result<Vec<String>, Error> {
    if encoded.is_empty() {
        return Ok(Vec::new());
    }
    let Value::List(values) = decode_one(what, encoded)? else {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("{what} are one list of strings"),
        ));
    };
    values
        .iter()
        .map(|v| match v {
            Value::Str(s) => Ok(s.clone()),
            other => Err(Error::new(
                ErrorCode::InvalidArgument,
                format!("{what} are one list of strings, and it holds a {}", other.type_name()),
            )),
        })
        .collect()
}

/// One value: what a property is compared with.
pub(crate) fn decode_value(what: &str, encoded: &[u8]) -> Result<Param, Error> {
    if encoded.is_empty() {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("{what} is one value, and no bytes were given"),
        ));
    }
    param(decode_one(what, encoded)?)
}

// ─── Dropping ───────────────────────────────────────────────────────────────

/// Drop `values` without recursing into them. See the module documentation.
pub(crate) fn dismantle(values: impl IntoIterator<Item = Value>) {
    let mut stack: Vec<Value> = Vec::new();
    for value in values {
        stack.push(value);
        while let Some(v) = stack.pop() {
            match v {
                // A list someone else still holds is theirs to drop.
                Value::List(shared) | Value::Path(shared) => {
                    if let Ok(owned) = Arc::try_unwrap(shared) {
                        stack.extend(owned);
                    }
                }
                Value::Map(m) => stack.extend(m.into_values()),
                Value::Node { props, .. } | Value::Rel { props, .. } => stack.extend(props.into_values()),
                Value::Peer { value, .. } => stack.push(*value),
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nested(levels: usize) -> Value {
        let mut v = Value::Int(1);
        for _ in 0..levels {
            v = Value::List(Arc::new(vec![v]));
        }
        v
    }

    #[test]
    fn a_value_at_the_limit_is_encoded_and_one_past_it_is_refused_in_both_encodings() {
        for encoding in [Encoding::Full, Encoding::Compat] {
            let mut out = Vec::new();
            encode_value(&nested(MAX_DEPTH), encoding, &mut out).expect("at the limit");
            assert_eq!(out.len(), MAX_DEPTH + 1, "one byte a level, and the integer");
            let e = encode_value(&nested(MAX_DEPTH + 1), encoding, &mut Vec::new()).expect_err("past it");
            assert_eq!(e.code(), ErrorCode::NotSupported, "{encoding:?}");
            assert!(e.message().contains("ENGRAM_MAX_DEPTH"), "{}", e.message());
        }
    }

    /// A result of a database beside a home says so in each element id of its
    /// own, in both encodings, and only while it is encoded.
    #[test]
    fn an_element_id_names_the_database_its_result_is_of() {
        let node = Value::Node { id: 12, labels: vec!["Crate".into()], props: BTreeMap::new() };
        let holds = |out: &[u8], text: &str| out.windows(text.len()).any(|w| w == text.as_bytes());
        for encoding in [Encoding::Full, Encoding::Compat] {
            let encoded = || {
                let mut out = Vec::new();
                encode_row(std::slice::from_ref(&node), encoding, &mut out).expect("a row");
                out
            };
            {
                let _of = NodeIdentities::install(None, Some(7));
                assert!(holds(&encoded(), "n:7:12"), "an element id does not name its result's database: {encoding:?}");
            }
            let home = encoded();
            assert!(holds(&home, "n:12") && !holds(&home, "n:7:12"), "a result of a home names a database: {encoding:?}");
        }
    }

    /// A matrix of one row of two half floats.
    fn matrix() -> Value {
        Value::Matrix(Arc::new(engram_cypher::MatrixValue {
            rows: 1,
            dim: 2,
            codes: MatrixCodes::F16(vec![0, 0]),
        }))
    }

    fn wrapped(mut v: Value, lists: usize) -> Value {
        for _ in 0..lists {
            v = Value::List(Arc::new(vec![v]));
        }
        v
    }

    /// How deep encoded bytes actually nest: the most containers open at
    /// once. Read from the bytes, so it is the encoder's output that is
    /// measured and not this module's opinion of it.
    fn depth_of(bytes: &[u8]) -> usize {
        // Values still owed by each open container.
        let mut open: Vec<u64> = Vec::new();
        let mut deepest = 0;
        let mut at = 0;
        while at < bytes.len() {
            let marker = bytes[at];
            at += 1;
            let be = |from: usize, width: usize| {
                bytes[from..from + width].iter().fold(0u64, |n, b| (n << 8) | u64::from(*b))
            };
            let entered = match marker {
                0x90..=0x9F => Some(u64::from(marker & 0x0F)),
                0xD4 => {
                    at += 1;
                    Some(be(at - 1, 1))
                }
                0xA0..=0xAF => Some(u64::from(marker & 0x0F) * 2),
                0xB0..=0xBF => {
                    at += 1;
                    Some(u64::from(marker & 0x0F))
                }
                0xC1 | 0xCB => {
                    at += 8;
                    None
                }
                0xC8 => {
                    at += 1;
                    None
                }
                0xC9 => {
                    at += 2;
                    None
                }
                0xCA => {
                    at += 4;
                    None
                }
                0x80..=0x8F => {
                    at += usize::from(marker & 0x0F);
                    None
                }
                0xCC => {
                    at += 1 + be(at, 1) as usize;
                    None
                }
                0x00..=0x7F | 0xF0..=0xFF | 0xC0 | 0xC2 | 0xC3 => None,
                other => panic!("this test's walker does not read the marker 0x{other:02X}"),
            };
            if let Some(owed) = open.last_mut() {
                *owed -= 1;
            }
            if let Some(values) = entered {
                open.push(values);
                deepest = deepest.max(open.len());
            }
            while open.last() == Some(&0) {
                open.pop();
            }
        }
        deepest
    }

    /// What guards "no value nests deeper than ENGRAM_MAX_DEPTH, in either
    /// encoding": the compatible encoding writes a matrix as a list of
    /// lists, two levels where the full encoding has one, and a measure that
    /// counted it as one would let a matrix inside 63 lists out as 65.
    #[test]
    fn a_matrix_is_two_levels_in_the_compatible_encoding_and_is_measured_as_two() {
        // The measure of the bytes is right: one list is one level.
        assert_eq!(depth_of(&[0x91, 0x91, 0x01]), 2);

        let mut alone = Vec::new();
        encode_value(&matrix(), Encoding::Compat, &mut alone).expect("a matrix");
        assert_eq!(depth_of(&alone), 2, "a matrix in the compatible encoding is a list of lists");

        // The most lists a matrix fits in: two fewer than the limit.
        let mut out = Vec::new();
        encode_value(&wrapped(matrix(), MAX_DEPTH - 2), Encoding::Compat, &mut out).expect("exactly at the limit");
        assert_eq!(depth_of(&out), MAX_DEPTH);

        // One more list: within the limit in the full encoding, where a
        // matrix is one structure, and one past it in the compatible one.
        let over = wrapped(matrix(), MAX_DEPTH - 1);
        let mut full = Vec::new();
        encode_value(&over, Encoding::Full, &mut full).expect("the full encoding has room for it");
        assert_eq!(depth_of(&full), MAX_DEPTH);
        let e = encode_value(&over, Encoding::Compat, &mut Vec::new())
            .expect_err("a matrix inside 63 lists is 65 levels of compatible encoding");
        assert_eq!(e.code(), ErrorCode::NotSupported, "{e}");
        assert!(e.message().contains("ENGRAM_MAX_DEPTH"), "{}", e.message());

        // Nothing the compatible encoder is given comes out deeper than the
        // limit, whatever is at the bottom: every kind that is a container
        // there, inside as many lists as are accepted.
        let vector = Value::Vector(Arc::new(VectorValue::F32(vec![0.5, 1.5])));
        for (what, inner) in [("a matrix", matrix()), ("a vector", vector), ("a list", nested(1))] {
            for lists in MAX_DEPTH - 3..=MAX_DEPTH + 1 {
                let mut out = Vec::new();
                if encode_value(&wrapped(inner.clone(), lists), Encoding::Compat, &mut out).is_ok() {
                    assert!(
                        depth_of(&out) <= MAX_DEPTH,
                        "{what} inside {lists} lists was written {} levels deep",
                        depth_of(&out)
                    );
                }
            }
        }
    }

    /// CANARY for "every value survives the full encoding": the violation —
    /// writing a path as the bare list of its elements, which is what the
    /// compatible encoding does on purpose — is applied, and the reader is
    /// shown to tell the two apart. A test that compared decoded paths
    /// through a decoder blind to that difference would prove nothing.
    #[test]
    fn canary_a_path_written_as_its_list_is_read_back_as_a_list_and_not_a_path() {
        use crate::safe::reader::{Cursor, attempt};
        let node = Value::Node {
            id: 1,
            labels: Vec::new(),
            props: BTreeMap::new(),
        };
        let path = Value::Path(Arc::new(vec![node]));
        let kind_in = |encoding| {
            let mut bytes = Vec::new();
            encode_value(&path, encoding, &mut bytes).expect("encodes");
            let mut cursor = Cursor::at(0, u64::MAX);
            attempt(&bytes, &mut cursor, |r| r.kind()).expect("a kind")
        };
        assert_eq!(kind_in(Encoding::Full), consts::ENGRAM_KIND_PATH);
        assert_eq!(kind_in(Encoding::Compat), consts::ENGRAM_KIND_LIST, "the violation is not detectable");
    }

    /// CANARY for "a parameter is what Bolt would take": the violation —
    /// decoding what a caller passes with the decoder a server reads its OWN
    /// values with — is applied, and it takes the node that the client-input
    /// decoder refuses. So the refusal this crate's tests see is the
    /// decoder's doing, and would be lost with it.
    #[test]
    fn canary_the_servers_own_decoder_would_take_a_node_as_a_parameter() {
        let node = Value::Node {
            id: 7,
            labels: vec!["Person".to_string()],
            props: BTreeMap::new(),
        };
        let mut encoded = Vec::new();
        encode_value(&node, Encoding::Full, &mut encoded).expect("encodes");
        let violated = Decoder::new(&encoded).decode().and_then(packstream::decode_value);
        assert!(matches!(violated, Ok(Value::Node { id: 7, .. })), "{violated:?}");
        assert_eq!(decode_one("a value", &encoded).expect_err("an entity").code(), ErrorCode::Type);
    }

    #[test]
    fn a_value_far_deeper_than_any_stack_is_refused_and_dropped_without_recursing() {
        // Deep enough that a recursive encoder, a recursive measure or a
        // recursive drop would overflow this test's stack.
        let deep = nested(2_000_000);
        assert!(!within_depth(&deep));
        assert!(encode_value(&deep, Encoding::Full, &mut Vec::new()).is_err());
        assert!(encode_value(&deep, Encoding::Compat, &mut Vec::new()).is_err());
        dismantle([deep]);
    }

    #[test]
    fn the_full_encoding_of_a_plain_value_is_the_wire_encoding_of_it() {
        let v = Value::Map(
            [
                ("n".to_string(), Value::Int(-17)),
                ("s".to_string(), Value::Str("x".repeat(20))),
                (
                    "l".to_string(),
                    Value::List(Arc::new(vec![Value::Null, Value::Bool(true), Value::Float(1.5)])),
                ),
                (
                    "d".to_string(),
                    Value::Duration {
                        months: 1,
                        days: 2,
                        seconds: 3,
                        nanos: 4,
                    },
                ),
            ]
            .into_iter()
            .collect(),
        );
        let (mut mine, mut wire) = (Vec::new(), Vec::new());
        encode_value(&v, Encoding::Full, &mut mine).expect("encodes");
        packstream::encode_value(&v, &mut wire).expect("encodes");
        assert_eq!(mine, wire);
    }

    #[test]
    fn a_node_in_what_a_caller_passes_is_refused_as_bolt_refuses_it() {
        let node = Value::Node {
            id: 7,
            labels: vec!["Person".to_string()],
            props: BTreeMap::new(),
        };
        let mut encoded = Vec::new();
        encode_value(
            &Value::Map([("who".to_string(), node)].into_iter().collect()),
            Encoding::Full,
            &mut encoded,
        )
        .expect("encodes");
        let e = decode_map("the parameters", &encoded).expect_err("an entity is not a parameter");
        assert_eq!(e.code(), ErrorCode::Type);
        assert_eq!(e.status(), Some("Neo.ClientError.Statement.TypeError"));
        assert!(e.message().contains("elementId()"), "{}", e.message());
    }

    #[test]
    fn what_a_caller_passes_is_one_value_of_the_shape_asked_for() {
        assert!(decode_map("the parameters", &[]).expect("no bytes is no parameters").is_empty());
        assert_eq!(
            decode_map("the parameters", &[0x91, 0x01]).expect_err("a list").code(),
            ErrorCode::InvalidArgument
        );
        assert_eq!(
            decode_map("the parameters", &[0xA0, 0xA0]).expect_err("two maps").code(),
            ErrorCode::InvalidArgument
        );
        assert_eq!(
            decode_map("the parameters", &[0xA1, 0x81]).expect_err("cut short").code(),
            ErrorCode::InvalidArgument
        );
        assert_eq!(
            decode_strings("the labels", &[0x92, 0x81, b'A', 0x81, b'B']).expect("two labels"),
            ["A", "B"]
        );
        assert_eq!(
            decode_strings("the labels", &[0x91, 0x01]).expect_err("an integer").code(),
            ErrorCode::InvalidArgument
        );
    }
}
