//! PackStream v2 — the codec, and the thirteen structures the driver
//! actually decodes (tags verified from neo4j-driver 5.28.3's source, per
//! the plan's census).
//!
//! Values encode from and decode to [`engram_cypher::Value`]; graph entities
//! carry the Bolt-5 `element_id` STRING alongside the legacy integer id,
//! because `elementId()` is the corpus's primary identity (65 sites) and the
//! Bolt 4.x Node structure's lack of it is why 5.0 is the FLOOR.

use std::collections::BTreeMap;

use engram_cypher::Value;

/// Why a decode refused. Positioned, and never a guess: a truncated stream
/// is `Truncated`, an unknown marker names the byte.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackError {
    /// More bytes were needed.
    Truncated {
        /// Offset at which the stream ended early.
        at: usize,
    },
    /// A marker byte this decoder does not know.
    UnknownMarker {
        /// The byte.
        marker: u8,
        /// Offset.
        at: usize,
    },
    /// A structure with an unexpected tag or field count.
    BadStructure {
        /// The tag.
        tag: u8,
        /// What was wrong.
        detail: String,
    },
    /// Nesting deeper than [`MAX_DEPTH`].
    ///
    /// A separate variant rather than a `BadStructure`, because this one is
    /// reached by hostile input rather than by a malformed message, and an
    /// operator reading a log needs to tell "a driver sent something odd" from
    /// "someone is trying to overflow the stack".
    TooDeep {
        /// The limit that was exceeded.
        limit: u32,
        /// Offset at which the limit was hit.
        at: usize,
    },
    /// A string that was not UTF-8.
    BadUtf8 {
        /// Offset.
        at: usize,
    },
    /// A value that cannot be REPRESENTED on the wire (should be unreachable
    /// from the engine's own values; kept for the encoder's totality).
    Unrepresentable(String),
    /// A structure a client sent where only a value may be: a node,
    /// relationship or path — an entity whose id, labels and endpoints the
    /// client chose — or a structure with no value mapping at all. See
    /// [`decode_client_value`]. The message around it was read whole, so the
    /// stream is intact and a server answers it as a failed request.
    NotAParameter {
        /// The structure's tag.
        tag: u8,
    },
    /// A temporal structure with a field no calendar or clock has: a DATE
    /// past the years a date has, an offset past 18:00, a zone id that
    /// names no zone (ledger L-2271). The message around it was read whole,
    /// so the stream is intact and a server answers it as a failed request,
    /// with the code the same value gets when its constructor refuses it.
    OutOfBounds {
        /// The structure's tag.
        tag: u8,
        /// The field, by Bolt's name for it.
        field: &'static str,
        /// What it is, and what it may be.
        detail: String,
    },
    /// More values than the decoder was allowed to build
    /// ([`Decoder::with_value_cap`]). Refused as the next value is reached,
    /// before it is built. The message around it was read whole, so the
    /// stream is intact.
    TooManyValues {
        /// The cap.
        limit: usize,
        /// Offset of the first value past it.
        at: usize,
    },
}

impl std::fmt::Display for PackError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PackError::Truncated { at } => write!(f, "stream truncated at byte {at}"),
            PackError::UnknownMarker { marker, at } => {
                write!(f, "unknown PackStream marker 0x{marker:02X} at byte {at}")
            }
            PackError::BadStructure { tag, detail } => {
                write!(f, "bad structure 0x{tag:02X}: {detail}")
            }
            PackError::TooDeep { limit, at } => {
                write!(f, "nesting deeper than {limit} at byte {at}")
            }
            PackError::BadUtf8 { at } => write!(f, "invalid UTF-8 at byte {at}"),
            PackError::Unrepresentable(d) => write!(f, "unrepresentable on the wire: {d}"),
            PackError::NotAParameter { tag } if ENTITY_TAGS.contains(tag) => write!(
                f,
                "a node, relationship or path cannot be passed as a parameter (structure \
                 0x{tag:02X}); name an entity by its elementId() instead"
            ),
            PackError::NotAParameter { tag } => write!(
                f,
                "structure 0x{tag:02X} has no value here and cannot be passed as a parameter"
            ),
            PackError::TooManyValues { limit, at } => {
                write!(f, "more than {limit} values in one message, at byte {at}")
            }
            PackError::OutOfBounds { tag, field, detail } => {
                let what = match *tag {
                    SIG_DATE => "a Date",
                    SIG_TIME => "a Time",
                    SIG_LOCAL_TIME => "a LocalTime",
                    SIG_LOCAL_DATETIME => "a LocalDateTime",
                    SIG_DURATION => "a Duration",
                    _ => "a DateTime",
                };
                if matches!(*tag, SIG_POINT_2D | SIG_POINT_3D) {
                    return write!(f, "a Point (structure 0x{tag:02X}) is refused: its `{field}` {detail}");
                }
                write!(f, "{what} (structure 0x{tag:02X}) is out of a temporal's bounds: its `{field}` {detail}")
            }
        }
    }
}

impl std::error::Error for PackError {}

// ─── Structure tags (verified against the installed driver) ────────────────

/// `Node` — 4 fields: id, labels, properties, element_id.
pub const SIG_NODE: u8 = 0x4E;
/// `Relationship` — 8 fields.
pub const SIG_RELATIONSHIP: u8 = 0x52;
/// `UnboundRelationship` — 4 fields.
pub const SIG_UNBOUND_REL: u8 = 0x72;
/// `Path` — 3 fields.
pub const SIG_PATH: u8 = 0x50;
/// `Date` — days since epoch.
pub const SIG_DATE: u8 = 0x44;
/// `Time` — nanos + tz offset seconds.
pub const SIG_TIME: u8 = 0x54;
/// `LocalTime`.
pub const SIG_LOCAL_TIME: u8 = 0x74;
/// `DateTime` with zone offset.
pub const SIG_DATETIME_OFFSET: u8 = 0x49;
/// `DateTime` with zone id.
pub const SIG_DATETIME_ZONE_ID: u8 = 0x69;
/// `LocalDateTime`.
pub const SIG_LOCAL_DATETIME: u8 = 0x64;
/// `Duration`.
pub const SIG_DURATION: u8 = 0x45;
/// `Point2D` (FC-7: must round-trip).
pub const SIG_POINT_2D: u8 = 0x58;
/// `Point3D`.
pub const SIG_POINT_3D: u8 = 0x59;
/// `Vector` (Bolt 6.0): `(type_marker, data)` — a homogeneous numeric vector
/// whose elements are packed big-endian in `data` at the width `type_marker`
/// names (`C8`/`C9`/`CA`/`CB` int8..int64, `C6` float32, `C1` float64; the
/// marker is not repeated in `data`). Decoded into a VECTOR value of that
/// coordinate type, and a VECTOR is sent back as one to a 6.0 peer.
pub const SIG_VECTOR: u8 = 0x56;
/// `UnsupportedType` (Bolt 6.0): `(name, minimum_protocol_major,
/// minimum_protocol_minor, extra{message})` — what a server sends in place
/// of a value the negotiated version cannot carry. Named here so a client
/// of this crate can recognise it; this server never has cause to emit it
/// (every value it holds has a 5.0 encoding).
pub const SIG_UNSUPPORTED_TYPE: u8 = 0x3F;

/// The structures that carry an entity's identity. A client that sends one
/// names an entity by an id it chose; see [`decode_client_value`].
const ENTITY_TAGS: [u8; 4] = [SIG_NODE, SIG_RELATIONSHIP, SIG_UNBOUND_REL, SIG_PATH];

/// The structures a client may send as a value: the temporal set, points and
/// vectors. An allow-list, so a tag added to [`decode_value`] later is not a
/// parameter until someone decides it should be.
const CLIENT_VALUE_TAGS: [u8; 10] = [
    SIG_POINT_2D,
    SIG_POINT_3D,
    SIG_DATE,
    SIG_TIME,
    SIG_LOCAL_TIME,
    SIG_DATETIME_OFFSET,
    SIG_DATETIME_ZONE_ID,
    SIG_LOCAL_DATETIME,
    SIG_DURATION,
    SIG_VECTOR,
];

/// A decoded PackStream item: a value, or a structure (message or graph
/// type) with its tag and fields.
#[derive(Debug, Clone, PartialEq)]
pub enum Pack {
    /// A plain value.
    Value(Value),
    /// A byte array (markers `CC`/`CD`/`CE`). Kept apart from [`Value`]
    /// because the engine has no bytes type: as a parameter it becomes a
    /// list of the byte values, and inside a [`SIG_VECTOR`] structure it is
    /// the packed element data.
    Bytes(Vec<u8>),
    /// A structure.
    Struct {
        /// The signature byte.
        tag: u8,
        /// The fields, in order.
        fields: Vec<Pack>,
    },
}

impl Pack {
    /// The value inside, or a refusal naming the structure.
    pub fn into_value(self) -> Result<Value, PackError> {
        match self {
            Pack::Value(v) => Ok(v),
            Pack::Bytes(b) => Ok(Value::List(
                b.into_iter().map(|x| Value::Int(i64::from(x))).collect::<Vec<_>>().into(),
            )),
            Pack::Struct { tag, .. } => Err(PackError::BadStructure {
                tag,
                detail: "expected a plain value".into(),
            }),
        }
    }
}

// ─── Encoding ───────────────────────────────────────────────────────────────

/// Encode one value, for a Bolt 6.0 peer (a VECTOR as the `Vector` struct).
pub fn encode_value(v: &Value, out: &mut Vec<u8>) -> Result<(), PackError> {
    encode_in(v, out, true)
}

/// Encode one value for a peer that negotiated Bolt `major`: 6 and above
/// receive a VECTOR as the `Vector` struct, with its coordinate type; an
/// older peer, which cannot decode that struct, receives its coordinates as
/// a list of numbers — what this server sent before it had the type. (Neo4j
/// sends such a peer a placeholder map instead; a list keeps the numbers.)
pub fn encode_value_for(v: &Value, out: &mut Vec<u8>, major: u8) -> Result<(), PackError> {
    encode_in(v, out, major >= 6)
}

/// A point: its system's number and its coordinates, `Point2D` or `Point3D`.
pub fn encode_point(p: &engram_cypher::PointValue, out: &mut Vec<u8>) {
    let (tag, fields) = if p.z().is_some() { (SIG_POINT_3D, 4) } else { (SIG_POINT_2D, 3) };
    encode_struct_header(tag, fields, out);
    encode_int(i64::from(p.srid().id()), out);
    for c in [Some(p.x()), Some(p.y()), p.z()].into_iter().flatten() {
        out.push(0xC1);
        out.extend_from_slice(&c.to_be_bytes());
    }
}

/// A point a peer sent, held to what `point()` holds one to. A field that is of no
/// number's kind is a malformed structure; a number that makes no point is
/// refused by its name, and its session goes on.
fn decode_point(tag: u8, fields: Vec<Pack>) -> Result<Value, PackError> {
    let (srid, coordinates) = if tag == SIG_POINT_3D {
        let [srid, x, y, z] = take_fields::<4>(tag, fields)?;
        (srid, vec![x, y, z])
    } else {
        let [srid, x, y] = take_fields::<3>(tag, fields)?;
        (srid, vec![x, y])
    };
    let srid = field_int(srid, tag, "srid")?;
    let coordinates = coordinates
        .into_iter()
        .zip(["x", "y", "z"])
        .map(|(c, name)| match decode_value(c) {
            Ok(Value::Float(f)) => Ok(f),
            Ok(Value::Int(i)) => Ok(i as f64),
            _ => Err(PackError::BadStructure {
                tag,
                detail: name.to_string(),
            }),
        })
        .collect::<Result<Vec<f64>, PackError>>()?;
    let Some(srid) = engram_cypher::Srid::from_id(srid) else {
        return Err(PackError::OutOfBounds {
            tag,
            field: "srid",
            detail: "is none of 4326, 4979, 7203 and 9157".into(),
        });
    };
    engram_cypher::PointValue::new(srid, &coordinates).map(Value::Point).map_err(|e| PackError::OutOfBounds {
        tag,
        field: e.field,
        detail: e.why,
    })
}

fn encode_in(v: &Value, out: &mut Vec<u8>, bolt6: bool) -> Result<(), PackError> {
    match v {
        // Bolt has no matrix type: an Engram MATRIX travels as its rows,
        // decoded, a list of lists of floats.
        Value::Matrix(m) => encode_in(&engram_cypher::eval::matrix_as_list(m), out, bolt6)?,
        // Nor a sparse type: a SPARSE travels as its {term: weight} map.
        Value::Sparse(s) => encode_in(&s.to_map(), out, bolt6)?,
        Value::Point(p) => encode_point(p, out),
        Value::Vector(x) => {
            if !bolt6 {
                return encode_in(&Value::List(x.to_values().into()), out, bolt6);
            }
            use engram_cypher::VectorValue as V;
            let (marker, data): (u8, Vec<u8>) = match &**x {
                V::I8(c) => (0xC8, c.iter().map(|x| *x as u8).collect()),
                V::I16(c) => (0xC9, c.iter().flat_map(|x| x.to_be_bytes()).collect()),
                V::I32(c) => (0xCA, c.iter().flat_map(|x| x.to_be_bytes()).collect()),
                V::I64(c) => (0xCB, c.iter().flat_map(|x| x.to_be_bytes()).collect()),
                V::F32(c) => (0xC6, c.iter().flat_map(|x| x.to_be_bytes()).collect()),
                V::F64(c) => (0xC1, c.iter().flat_map(|x| x.to_be_bytes()).collect()),
            };
            encode_struct_header(SIG_VECTOR, 2, out);
            encode_bytes(&[marker], out);
            encode_bytes(&data, out);
        }
        Value::Null => out.push(0xC0),
        Value::Bool(false) => out.push(0xC2),
        Value::Bool(true) => out.push(0xC3),
        Value::Int(i) => encode_int(*i, out),
        Value::Float(f) => {
            out.push(0xC1);
            out.extend_from_slice(&f.to_be_bytes());
        }
        Value::Str(s) => encode_string(s, out),
        Value::List(items) => {
            encode_size(items.len(), 0x90, 0xD4, out);
            for item in (items).iter() {
                encode_in(item, out, bolt6)?;
            }
        }
        // A PATH is packed as its `[node, rel, node, …]` trail list for now — a
        // faithful, non-crashing shape. The dedicated Bolt Path struct (SIG_PATH:
        // unique-node list + unbound-rel list + index sequence) is a follow-up;
        // no current caller round-trips a path through Bolt.
        Value::Path(items) => {
            encode_size(items.len(), 0x90, 0xD4, out);
            for item in (items).iter() {
                encode_in(item, out, bolt6)?;
            }
        }
        Value::Map(entries) => encode_map(entries, out, bolt6)?,
        Value::Node { id, labels, props } => encode_node(*id, labels, props, None, out, bolt6)?,
        // An entity read from another namespace goes out as the structure it
        // is, with element ids that name its namespace: `n:<ns>:<id>`, never
        // the local `n:<id>` a driver would take for another entity.
        Value::Peer { ns, value, .. } => match value.as_ref() {
            Value::Node { id, labels, props } => {
                encode_node(*id, labels, props, Some(*ns), out, bolt6)?
            }
            Value::Rel {
                id,
                src,
                dst,
                rel_type,
                props,
            } => encode_rel(*id, *src, *dst, rel_type, props, Some(*ns), out, bolt6)?,
            other => encode_in(other, out, bolt6)?,
        },
        Value::Date(days) => {
            encode_struct_header(SIG_DATE, 1, out);
            encode_int(*days, out);
        }
        Value::Time {
            nanos,
            offset_seconds,
        } => {
            encode_struct_header(SIG_TIME, 2, out);
            encode_int(*nanos, out);
            encode_int(i64::from(*offset_seconds), out);
        }
        Value::LocalTime(nanos) => {
            encode_struct_header(SIG_LOCAL_TIME, 1, out);
            encode_int(*nanos, out);
        }
        Value::DateTime {
            epoch_seconds,
            nanos,
            offset_seconds,
            zone,
        } => match zone {
            None => {
                encode_struct_header(SIG_DATETIME_OFFSET, 3, out);
                encode_int(*epoch_seconds, out);
                encode_int(i64::from(*nanos), out);
                encode_int(i64::from(*offset_seconds), out);
            }
            Some(z) => {
                encode_struct_header(SIG_DATETIME_ZONE_ID, 3, out);
                encode_int(*epoch_seconds, out);
                encode_int(i64::from(*nanos), out);
                encode_string(z, out);
            }
        },
        Value::LocalDateTime {
            epoch_seconds,
            nanos,
        } => {
            encode_struct_header(SIG_LOCAL_DATETIME, 2, out);
            encode_int(*epoch_seconds, out);
            encode_int(i64::from(*nanos), out);
        }
        Value::Duration {
            months,
            days,
            seconds,
            nanos,
        } => {
            encode_struct_header(SIG_DURATION, 4, out);
            encode_int(*months, out);
            encode_int(*days, out);
            encode_int(*seconds, out);
            encode_int(i64::from(*nanos), out);
        }
        Value::Rel {
            id,
            src,
            dst,
            rel_type,
            props,
        } => encode_rel(*id, *src, *dst, rel_type, props, None, out, bolt6)?,
    }
    Ok(())
}

/// An element id: `n:<id>` for this namespace, `n:<ns>:<id>` for another's.
fn element_id(kind: char, ns: Option<u32>, id: u64) -> String {
    // One in no graph: its id is negative, and names no namespace.
    if let Some(id) = engram_cypher::made_up::signed(ns, id) {
        return format!("{kind}:{id}");
    }
    match ns {
        None => format!("{kind}:{id}"),
        Some(ns) => format!("{kind}:{ns}:{id}"),
    }
}

/// How the record being encoded learns a node's imported identity (ledger
/// L-2348): asked of the session's graph, which alone knows.
pub type NodeIdentityResolver = Box<dyn Fn(u64) -> Option<String>>;

thread_local! {
    /// While a server encodes a session's records, the imported identity a
    /// node of the session's own graph carries in place of `n:<id>`
    /// ([`NodeIdentities::install`]). Unset: every node is `n:<id>`.
    static NODE_IDENTITIES: std::cell::RefCell<Option<NodeIdentityResolver>> = const { std::cell::RefCell::new(None) };
}

/// Installs a [`NodeIdentityResolver`] for the records encoded while it
/// lives, and takes it away when dropped, however the encoding ends.
pub struct NodeIdentities(());

impl NodeIdentities {
    /// `None` (a graph with no imported identities) installs nothing, and
    /// encoding is exactly what it was.
    pub fn install(resolver: Option<NodeIdentityResolver>) -> Self {
        if let Some(r) = resolver {
            NODE_IDENTITIES.with(|cell| *cell.borrow_mut() = Some(r));
        }
        NodeIdentities(())
    }
}

impl Drop for NodeIdentities {
    fn drop(&mut self) {
        NODE_IDENTITIES.with(|cell| *cell.borrow_mut() = None);
    }
}

thread_local! {
    /// While a server encodes the records of a database that is no
    /// namespace's own, the number its element ids name
    /// ([`OwnNumber::install`]). Unset: they are `n:<id>` and `r:<id>`.
    static OWN_NUMBER: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
}

/// Has the element ids encoded while it lives name the graph they are of, and
/// stops when dropped, however the encoding ends.
pub struct OwnNumber(());

impl OwnNumber {
    /// `None` (a namespace's own graph) leaves encoding exactly as it was.
    pub fn install(number: Option<u32>) -> Self {
        OWN_NUMBER.with(|cell| cell.set(number));
        OwnNumber(())
    }
}

impl Drop for OwnNumber {
    fn drop(&mut self) {
        OWN_NUMBER.with(|cell| cell.set(None));
    }
}

/// The number an element id names: another namespace's, or the graph's own
/// where its ids name it.
fn number_of(ns: Option<u32>) -> Option<u32> {
    ns.or_else(|| OWN_NUMBER.with(std::cell::Cell::get))
}

/// A node's element id on the wire: its imported identity where the installed
/// resolver knows one (this namespace's nodes only; another namespace's keep
/// `n:<ns>:<id>`), else the graph's own.
fn node_element_id(ns: Option<u32>, id: u64) -> String {
    if ns.is_none() {
        let imported = NODE_IDENTITIES.with(|cell| cell.borrow().as_ref().and_then(|r| r(id)));
        if let Some(imported) = imported {
            return imported;
        }
    }
    element_id('n', number_of(ns), id)
}

fn encode_node(
    id: u64,
    labels: &[String],
    props: &BTreeMap<String, Value>,
    ns: Option<u32>,
    out: &mut Vec<u8>,
    bolt6: bool,
) -> Result<(), PackError> {
    let iid = engram_cypher::made_up::signed(ns, id)
        .map_or_else(|| i64::try_from(id), Ok)
        .map_err(|_| PackError::Unrepresentable("node id past i64".into()))?;
    encode_struct_header(SIG_NODE, 4, out);
    encode_int(iid, out);
    encode_size(labels.len(), 0x90, 0xD4, out);
    for l in labels {
        encode_string(l, out);
    }
    // Fix 88: the properties are encoded IN PLACE. Wrapping them in a
    // `Value::Map(props.clone())` deep-copied every property string of
    // every node and relationship on the wire — 1,144 fat projects per
    // project listing, each cloned to be written once and dropped.
    encode_map(props, out, bolt6)?;
    encode_string(&node_element_id(ns, id), out);
    Ok(())
}

// Eight, where clippy's default is seven: the three ids and the type are the
// relationship's own fields, and bundling them would only rename them.
#[allow(clippy::too_many_arguments)]
fn encode_rel(
    id: u64,
    src: u64,
    dst: u64,
    rel_type: &str,
    props: &BTreeMap<String, Value>,
    ns: Option<u32>,
    out: &mut Vec<u8>,
    bolt6: bool,
) -> Result<(), PackError> {
    let as_i = |v: u64, what: &str| {
        engram_cypher::made_up::signed(ns, v)
            .map_or_else(|| i64::try_from(v), Ok)
            .map_err(|_| PackError::Unrepresentable(format!("{what} past i64")))
    };
    encode_struct_header(SIG_RELATIONSHIP, 8, out);
    encode_int(as_i(id, "rel id")?, out);
    encode_int(as_i(src, "src id")?, out);
    encode_int(as_i(dst, "dst id")?, out);
    encode_string(rel_type, out);
    encode_map(props, out, bolt6)?;
    encode_string(&element_id('r', number_of(ns), id), out);
    encode_string(&node_element_id(ns, src), out);
    encode_string(&node_element_id(ns, dst), out);
    Ok(())
}

/// Encode a structure with pre-encoded fields.
pub fn encode_struct(tag: u8, fields: &[Pack], out: &mut Vec<u8>) -> Result<(), PackError> {
    encode_struct_header(tag, fields.len(), out);
    for f in fields {
        match f {
            Pack::Value(v) => encode_value(v, out)?,
            Pack::Bytes(b) => encode_bytes(b, out),
            Pack::Struct { tag, fields } => encode_struct(*tag, fields, out)?,
        }
    }
    Ok(())
}

fn encode_struct_header(tag: u8, len: usize, out: &mut Vec<u8>) {
    debug_assert!(len <= 15, "no Bolt structure has more than 15 fields");
    out.push(0xB0 | (len as u8));
    out.push(tag);
}

fn encode_int(i: i64, out: &mut Vec<u8>) {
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

/// A byte array: `CC`/`CD`/`CE` with an 8/16/32-bit length (no tiny form).
fn encode_bytes(b: &[u8], out: &mut Vec<u8>) {
    match b.len() {
        n if n <= 0xFF => {
            out.push(0xCC);
            out.push(n as u8);
        }
        n if n <= 0xFFFF => {
            out.push(0xCD);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            out.push(0xCE);
            out.extend_from_slice(&(n as u32).to_be_bytes());
        }
    }
    out.extend_from_slice(b);
}

/// A map's entries, keys as strings, values recursively — the properties of
/// a node or relationship encode through here without a copy (fix 88).
fn encode_map(
    entries: &BTreeMap<String, Value>,
    out: &mut Vec<u8>,
    bolt6: bool,
) -> Result<(), PackError> {
    encode_size(entries.len(), 0xA0, 0xD8, out);
    for (k, val) in entries {
        encode_string(k, out);
        encode_in(val, out, bolt6)?;
    }
    Ok(())
}

fn encode_string(s: &str, out: &mut Vec<u8>) {
    let b = s.as_bytes();
    encode_size(b.len(), 0x80, 0xD0, out);
    out.extend_from_slice(b);
}

/// Size headers share a shape: tiny marker for < 16, then 8/16/32-bit forms.
fn encode_size(len: usize, tiny_base: u8, sized_base: u8, out: &mut Vec<u8>) {
    if len < 16 {
        out.push(tiny_base | (len as u8));
    } else if len <= 0xFF {
        out.push(sized_base);
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(sized_base + 1);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(sized_base + 2);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    }
}

/// Encode a LIST size header — RECORD's row list is assembled by hand in
/// the server (values pre-encoded), so the header is exposed.
pub fn encode_size_public(len: usize, out: &mut Vec<u8>) {
    encode_size(len, 0x90, 0xD4, out);
}

// ─── Decoding ───────────────────────────────────────────────────────────────

/// The deepest container nesting this decoder will build.
///
/// PackStream costs ONE BYTE per level — `0x91` is a one-element list, `0xB1` a
/// one-field structure — so an unbounded decoder turns a 64 KiB message into
/// 64k stack frames. A Rust stack overflow is not a catchable panic: it is
/// `SIGSEGV`/`abort()`, which takes the whole process and every other session
/// with it. Pre-authentication, from one packet.
///
/// 64 is far above anything a driver produces (a RECORD carrying a path of
/// nodes-with-properties is ~5) and far below the ~10k frames a 2 MiB stack
/// holds, so it separates "hostile" from "unusual" with room on both sides.
///
/// The limit is enforced DURING decode, before the nested value is built —
/// checking a finished `Pack` would be too late twice over: the recursion that
/// built it has already run, and dropping it recurses again.
pub const MAX_DEPTH: u32 = 64;

/// The deepest container nesting a client builds of a server's reply
/// ([`Decoder::of_a_reply`]): a plan is two containers an operator, its map
/// and its list of children, so [`MAX_DEPTH`] reads one of thirty-one
/// operators and this one of two hundred and fifty-five.
///
/// Reckoned for the 2 MiB a thread has where nobody says otherwise: a level
/// is some 2.5 KiB unoptimised, so this is 1.3 MiB. A deeper reply is refused
/// as [`PackError::TooDeep`].
pub const REPLY_DEPTH: u32 = 512;

/// The containers a marker can open.
enum Opened {
    List,
    Map,
    Struct,
}

/// A positioned decoder over a byte slice.
pub struct Decoder<'a> {
    buf: &'a [u8],
    at: usize,
    /// Containers currently open. See [`MAX_DEPTH`].
    depth: u32,
    /// The most that may be: [`MAX_DEPTH`], or [`REPLY_DEPTH`].
    deepest: u32,
    /// How an item of a list or map becomes a value — they are mapped as
    /// they are read, so this is where a structure nested in one is decided.
    item: fn(Pack) -> Result<Value, PackError>,
    /// The values it may still build, under a cap, and the cap. See
    /// [`Decoder::with_value_cap`].
    values_left: Option<(usize, usize)>,
}

impl<'a> Decoder<'a> {
    /// Over `buf`, mapping every structure a value can be — nodes,
    /// relationships and paths included — as a driver reading a server's
    /// results does ([`decode_value`]).
    pub fn new(buf: &'a [u8]) -> Decoder<'a> {
        Decoder {
            buf,
            at: 0,
            depth: 0,
            deepest: MAX_DEPTH,
            item: decode_value,
            values_left: None,
        }
    }

    /// Read what a SERVER answered, to [`REPLY_DEPTH`]: for a client alone,
    /// which `cargo xtask hygiene` holds it to. What a client sends is read to
    /// [`MAX_DEPTH`] and no deeper.
    pub fn of_a_reply(mut self) -> Decoder<'a> {
        self.deepest = REPLY_DEPTH;
        self
    }

    /// Over `buf`, which a CLIENT sent: an item of a list or map is mapped by
    /// [`decode_client_value`], so a node, relationship or path at any depth
    /// fails the decode with [`PackError::NotAParameter`]. A server decodes
    /// every message it reads with this one.
    pub fn client_input(buf: &'a [u8]) -> Decoder<'a> {
        Decoder {
            item: decode_client_value,
            ..Decoder::new(buf)
        }
    }

    /// Build at most `cap` values — every item counts, a structure, list or
    /// map and each field, element, key and value inside it — refusing the
    /// next with [`PackError::TooManyValues`] before it is built.
    ///
    /// The message cap bounds a message's BYTES, and one byte is a value: a
    /// list of one-byte integers is a value a byte, each tens of bytes once
    /// built, so a message's bytes alone do not bound what decoding it
    /// costs. A server holds a peer that has not authenticated to a small
    /// cap of both (remediation plan M6).
    pub fn with_value_cap(mut self, cap: usize) -> Decoder<'a> {
        self.values_left = Some((cap, cap));
        self
    }

    /// Go one level deeper, refusing past the deepest it reads. The one place
    /// that counts a level up: each container's reader goes through here, reads
    /// what it holds in a function of its own, and counts the level down
    /// again whatever that answered. Not a closure run inside this one: an
    /// unoptimised build keeps both frames, and all [`Decoder::decode`] holds,
    /// once for each level.
    fn enter(&mut self) -> Result<(), PackError> {
        if self.depth >= self.deepest {
            return Err(PackError::TooDeep {
                limit: self.deepest,
                at: self.at,
            });
        }
        self.depth += 1;
        Ok(())
    }

    /// Bytes consumed so far.
    pub fn consumed(&self) -> usize {
        self.at
    }

    /// Whether the input is fully consumed.
    pub fn done(&self) -> bool {
        self.at == self.buf.len()
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], PackError> {
        let s = self
            .buf
            .get(self.at..self.at + n)
            .ok_or(PackError::Truncated { at: self.buf.len() })?;
        self.at += n;
        Ok(s)
    }

    fn byte(&mut self) -> Result<u8, PackError> {
        Ok(self.take(1)?[0])
    }

    /// Decode one item.
    pub fn decode(&mut self) -> Result<Pack, PackError> {
        let at = self.at;
        if let Some((left, limit)) = self.values_left.as_mut() {
            if *left == 0 {
                return Err(PackError::TooManyValues { limit: *limit, at });
            }
            *left -= 1;
        }
        let marker = self.byte()?;
        match self.opened(marker)? {
            None => self.scalar(marker, at),
            Some((Opened::List, n)) => self.list(n),
            Some((Opened::Map, n)) => self.map(n),
            Some((Opened::Struct, n)) => self.structure(n),
        }
    }

    /// The container `marker` opens, and of how many; `None` where it opens
    /// none.
    fn opened(&mut self, marker: u8) -> Result<Option<(Opened, usize)>, PackError> {
        Ok(Some(match marker {
            0x90..=0x9F => (Opened::List, (marker & 0x0F) as usize),
            0xD4 => (Opened::List, self.byte()? as usize),
            0xD5 => (Opened::List, u16::from_be_bytes(self.take(2)?.try_into().expect("2")) as usize),
            0xD6 => (Opened::List, u32::from_be_bytes(self.take(4)?.try_into().expect("4")) as usize),
            0xA0..=0xAF => (Opened::Map, (marker & 0x0F) as usize),
            0xD8 => (Opened::Map, self.byte()? as usize),
            0xD9 => (Opened::Map, u16::from_be_bytes(self.take(2)?.try_into().expect("2")) as usize),
            0xDA => (Opened::Map, u32::from_be_bytes(self.take(4)?.try_into().expect("4")) as usize),
            0xB0..=0xBF => (Opened::Struct, (marker & 0x0F) as usize),
            _ => return Ok(None),
        }))
    }

    /// An item that holds no other. Apart from [`Decoder::decode`], which is
    /// entered once for each level: this one's frame is gone before the next.
    fn scalar(&mut self, marker: u8, at: usize) -> Result<Pack, PackError> {
        Ok(match marker {
            0xC0 => Pack::Value(Value::Null),
            0xC2 => Pack::Value(Value::Bool(false)),
            0xC3 => Pack::Value(Value::Bool(true)),
            0x00..=0x7F => Pack::Value(Value::Int(i64::from(marker))),
            0xF0..=0xFF => Pack::Value(Value::Int(i64::from(marker as i8))),
            0xC8 => Pack::Value(Value::Int(i64::from(self.byte()? as i8))),
            0xC9 => {
                let b = self.take(2)?;
                Pack::Value(Value::Int(i64::from(i16::from_be_bytes(
                    b.try_into().expect("2"),
                ))))
            }
            0xCA => {
                let b = self.take(4)?;
                Pack::Value(Value::Int(i64::from(i32::from_be_bytes(
                    b.try_into().expect("4"),
                ))))
            }
            0xCB => {
                let b = self.take(8)?;
                Pack::Value(Value::Int(i64::from_be_bytes(b.try_into().expect("8"))))
            }
            0xC1 => {
                let b = self.take(8)?;
                Pack::Value(Value::Float(f64::from_be_bytes(b.try_into().expect("8"))))
            }
            0xCC => {
                let n = self.byte()? as usize;
                Pack::Bytes(self.take(n)?.to_vec())
            }
            0xCD => {
                let n = u16::from_be_bytes(self.take(2)?.try_into().expect("2")) as usize;
                Pack::Bytes(self.take(n)?.to_vec())
            }
            0xCE => {
                let n = u32::from_be_bytes(self.take(4)?.try_into().expect("4")) as usize;
                Pack::Bytes(self.take(n)?.to_vec())
            }
            0x80..=0x8F => self.string_value((marker & 0x0F) as usize, at)?,
            0xD0 => {
                let n = self.byte()? as usize;
                self.string_value(n, at)?
            }
            0xD1 => {
                let n = u16::from_be_bytes(self.take(2)?.try_into().expect("2")) as usize;
                self.string_value(n, at)?
            }
            0xD2 => {
                let n = u32::from_be_bytes(self.take(4)?.try_into().expect("4")) as usize;
                self.string_value(n, at)?
            }
            other => return Err(PackError::UnknownMarker { marker: other, at }),
        })
    }

    fn string_value(&mut self, n: usize, at: usize) -> Result<Pack, PackError> {
        let bytes = self.take(n)?;
        let s = std::str::from_utf8(bytes).map_err(|_| PackError::BadUtf8 { at })?;
        Ok(Pack::Value(Value::Str(s.to_string())))
    }

    fn list(&mut self, n: usize) -> Result<Pack, PackError> {
        self.enter()?;
        let items = self.items(n);
        self.depth -= 1;
        Ok(Pack::Value(Value::List(items?.into())))
    }

    fn items(&mut self, n: usize) -> Result<Vec<Value>, PackError> {
        let mut items = Vec::with_capacity(n.min(1024));
        for _ in 0..n {
            items.push(self.element()?);
        }
        Ok(items)
    }

    /// One value inside a list or a map. Entity structures nest inside record
    /// rows and lists — an element decodes through the STRUCTURE mapping, not
    /// just the scalar path.
    fn element(&mut self) -> Result<Value, PackError> {
        let one = self.decode()?;
        (self.item)(one)
    }

    fn map(&mut self, n: usize) -> Result<Pack, PackError> {
        self.enter()?;
        let entries = self.entries(n);
        self.depth -= 1;
        Ok(Pack::Value(Value::Map(entries?)))
    }

    fn entries(&mut self, n: usize) -> Result<BTreeMap<String, Value>, PackError> {
        let mut entries = BTreeMap::new();
        for _ in 0..n {
            let k = self.key()?;
            entries.insert(k, self.element()?);
        }
        Ok(entries)
    }

    fn key(&mut self) -> Result<String, PackError> {
        match self.decode()?.into_value()? {
            Value::Str(s) => Ok(s),
            other => Err(PackError::Unrepresentable(format!(
                "a map key must be a string, got {}",
                other.type_name()
            ))),
        }
    }

    fn structure(&mut self, n: usize) -> Result<Pack, PackError> {
        let tag = self.byte()?;
        self.enter()?;
        let fields = self.fields(n);
        self.depth -= 1;
        Ok(Pack::Struct { tag, fields: fields? })
    }

    fn fields(&mut self, n: usize) -> Result<Vec<Pack>, PackError> {
        let mut fields = Vec::with_capacity(n);
        for _ in 0..n {
            fields.push(self.decode()?);
        }
        Ok(fields)
    }
}

/// Decode a value a CLIENT sent: RUN's parameters, and every extras map.
///
/// [`decode_value`] maps Node and Relationship structures to entity values,
/// because a driver reads them in results. From a client, the same mapping
/// hands the engine an entity whose id, labels and endpoints the client chose,
/// and nothing the engine did bound it: `endNode($r)` fetched whatever node
/// the id named, past the session's scope (the posture review's H2). So this
/// maps only what a client can mean by a value — plain values, byte arrays,
/// the temporal set and vectors — and refuses every other structure by tag,
/// with [`PackError::NotAParameter`]: a node, relationship, unbound
/// relationship or path, and any tag it does not know. Neo4j refuses them as
/// parameters too. A client names an entity by its `elementId()`, a string.
///
/// "At any depth" is the [`Decoder::client_input`]'s half: lists and maps are
/// mapped as they are read, through here. A [`Pack`] from [`Decoder::new`]
/// has already mapped its nested entities, which is why a server never makes
/// one (`cargo xtask hygiene` holds it to that).
pub fn decode_client_value(pack: Pack) -> Result<Value, PackError> {
    match pack {
        Pack::Struct { tag, .. } if !CLIENT_VALUE_TAGS.contains(&tag) => {
            Err(PackError::NotAParameter { tag })
        }
        // An allowed structure's fields are integers, strings and bytes;
        // anything else in one is refused by `decode_value` as malformed.
        other => decode_value(other),
    }
}

/// Decode a full graph value — structures for Node/Relationship decode into
/// [`Value`]; other structures refuse by tag. This is a DRIVER's mapping, for
/// a server's results: what a server reads from a client goes through
/// [`decode_client_value`] instead.
pub fn decode_value(pack: Pack) -> Result<Value, PackError> {
    match pack {
        Pack::Value(v) => Ok(v),
        Pack::Bytes(b) => Pack::Bytes(b).into_value(),
        Pack::Struct {
            tag: SIG_VECTOR,
            fields,
        } => {
            let [marker, data] = take_fields::<2>(SIG_VECTOR, fields)?;
            // The marker travels either as the integer value of the byte or as
            // a one-byte array; both spellings exist among drivers.
            let marker = match marker {
                Pack::Value(Value::Int(m)) if (0..=255).contains(&m) => m as u8,
                Pack::Bytes(b) if b.len() == 1 => b[0],
                _ => {
                    return Err(PackError::BadStructure {
                        tag: SIG_VECTOR,
                        detail: "type_marker".into(),
                    });
                }
            };
            let Pack::Bytes(data) = data else {
                return Err(PackError::BadStructure {
                    tag: SIG_VECTOR,
                    detail: "data must be a byte array".into(),
                });
            };
            let width = match marker {
                0xC8 => 1,
                0xC9 => 2,
                0xCA => 4,
                0xCB => 8,
                0xC6 => 4,
                0xC1 => 8,
                other => {
                    return Err(PackError::BadStructure {
                        tag: SIG_VECTOR,
                        detail: format!("unknown element type marker {other:#04X}"),
                    });
                }
            };
            if data.len() % width != 0 {
                return Err(PackError::BadStructure {
                    tag: SIG_VECTOR,
                    detail: format!(
                        "{} data byte(s) is not a whole number of {width}-byte elements",
                        data.len()
                    ),
                });
            }
            use engram_cypher::VectorValue as V;
            let chunks = data.chunks_exact(width);
            let vector = match marker {
                0xC8 => V::I8(chunks.map(|c| c[0] as i8).collect()),
                0xC9 => V::I16(chunks.map(|c| i16::from_be_bytes([c[0], c[1]])).collect()),
                0xCA => V::I32(chunks.map(|c| i32::from_be_bytes([c[0], c[1], c[2], c[3]])).collect()),
                0xCB => V::I64(chunks.map(|c| i64::from_be_bytes(c.try_into().expect("8"))).collect()),
                0xC6 => V::F32(chunks.map(|c| f32::from_be_bytes([c[0], c[1], c[2], c[3]])).collect()),
                _ => V::F64(chunks.map(|c| f64::from_be_bytes(c.try_into().expect("8"))).collect()),
            };
            // A VECTOR is never empty, and its floats are finite: Neo4j's
            // rules for the value, so a parameter cannot smuggle in one the
            // engine could not have built.
            if vector.is_empty() || vector.to_f64().iter().any(|x| !x.is_finite()) {
                return Err(PackError::BadStructure {
                    tag: SIG_VECTOR,
                    detail: "a vector has at least one coordinate, and every float is finite"
                        .into(),
                });
            }
            Ok(Value::Vector(std::sync::Arc::new(vector)))
        }
        Pack::Struct {
            tag: SIG_NODE,
            fields,
        } => {
            let [id, labels, props, _eid] = take_fields::<4>(SIG_NODE, fields)?;
            let Value::Int(id) = decode_value(id)? else {
                return Err(PackError::BadStructure {
                    tag: SIG_NODE,
                    detail: "id".into(),
                });
            };
            let Value::List(ls) = decode_value(labels)? else {
                return Err(PackError::BadStructure {
                    tag: SIG_NODE,
                    detail: "labels".into(),
                });
            };
            let Value::Map(props) = decode_value(props)? else {
                return Err(PackError::BadStructure {
                    tag: SIG_NODE,
                    detail: "props".into(),
                });
            };
            let mut labels = Vec::with_capacity(ls.len());
            for l in (ls).iter().cloned() {
                match l {
                    Value::Str(s) => labels.push(s),
                    _ => {
                        return Err(PackError::BadStructure {
                            tag: SIG_NODE,
                            detail: "label type".into(),
                        });
                    }
                }
            }
            Ok(Value::Node {
                id: id as u64,
                labels,
                props,
            })
        }
        Pack::Struct {
            tag: SIG_RELATIONSHIP,
            fields,
        } => {
            let [id, src, dst, typ, props, _eid, _seid, _deid] =
                take_fields::<8>(SIG_RELATIONSHIP, fields)?;
            let as_int = |p: Pack, what: &str| match decode_value(p) {
                Ok(Value::Int(v)) => Ok(v as u64),
                _ => Err(PackError::BadStructure {
                    tag: SIG_RELATIONSHIP,
                    detail: what.to_string(),
                }),
            };
            let (id, src, dst) = (as_int(id, "id")?, as_int(src, "src")?, as_int(dst, "dst")?);
            let Value::Str(rel_type) = decode_value(typ)? else {
                return Err(PackError::BadStructure {
                    tag: SIG_RELATIONSHIP,
                    detail: "type".into(),
                });
            };
            let Value::Map(props) = decode_value(props)? else {
                return Err(PackError::BadStructure {
                    tag: SIG_RELATIONSHIP,
                    detail: "props".into(),
                });
            };
            Ok(Value::Rel {
                id,
                src,
                dst,
                rel_type,
                props,
            })
        }
        Pack::Struct {
            tag: tag @ (SIG_POINT_2D | SIG_POINT_3D),
            fields,
        } => decode_point(tag, fields),
        Pack::Struct {
            tag: SIG_DATE,
            fields,
        } => {
            let [days] = take_fields::<1>(SIG_DATE, fields)?;
            in_bounds(SIG_DATE, Value::Date(field_int(days, SIG_DATE, "days")?))
        }
        Pack::Struct {
            tag: SIG_TIME,
            fields,
        } => {
            let [nanos, offset] = take_fields::<2>(SIG_TIME, fields)?;
            in_bounds(
                SIG_TIME,
                Value::Time {
                    nanos: field_int(nanos, SIG_TIME, "nanos")?,
                    offset_seconds: offset_of(field_int(offset, SIG_TIME, "offset")?, SIG_TIME)?,
                },
            )
        }
        Pack::Struct {
            tag: SIG_LOCAL_TIME,
            fields,
        } => {
            let [nanos] = take_fields::<1>(SIG_LOCAL_TIME, fields)?;
            in_bounds(SIG_LOCAL_TIME, Value::LocalTime(field_int(nanos, SIG_LOCAL_TIME, "nanos")?))
        }
        Pack::Struct {
            tag: SIG_DATETIME_OFFSET,
            fields,
        } => {
            let [secs, nanos, offset] = take_fields::<3>(SIG_DATETIME_OFFSET, fields)?;
            in_bounds(
                SIG_DATETIME_OFFSET,
                Value::DateTime {
                    epoch_seconds: field_int(secs, SIG_DATETIME_OFFSET, "seconds")?,
                    nanos: nanos_of(field_int(nanos, SIG_DATETIME_OFFSET, "nanos")?, SIG_DATETIME_OFFSET)?,
                    offset_seconds: offset_of(field_int(offset, SIG_DATETIME_OFFSET, "offset")?, SIG_DATETIME_OFFSET)?,
                    zone: None,
                },
            )
        }
        Pack::Struct {
            tag: SIG_DATETIME_ZONE_ID,
            fields,
        } => {
            let [secs, nanos, zone] = take_fields::<3>(SIG_DATETIME_ZONE_ID, fields)?;
            let Value::Str(z) = decode_value(zone)? else {
                return Err(PackError::BadStructure {
                    tag: SIG_DATETIME_ZONE_ID,
                    detail: "zone id".into(),
                });
            };
            let epoch_seconds = field_int(secs, SIG_DATETIME_ZONE_ID, "seconds")?;
            let nanos = nanos_of(field_int(nanos, SIG_DATETIME_ZONE_ID, "nanos")?, SIG_DATETIME_ZONE_ID)?;
            // The instant and its nanoseconds first, by their own bounds.
            in_bounds(
                SIG_DATETIME_ZONE_ID,
                Value::DateTime {
                    epoch_seconds,
                    nanos,
                    offset_seconds: 0,
                    zone: None,
                },
            )?;
            // THE ZONE IS RESOLVED HERE (ledger L-2271). The structure
            // carries a UTC instant and a zone's id, and the value holds the
            // zone's offset at that instant beside the id, as the engine's
            // own constructor builds it. It was decoded with offset 0: a
            // zoned DateTime parameter read back at the UTC wall clock
            // ("09:00:00Z[Europe/Paris]" for 10:00 in Paris). An id written
            // as an offset is an offset; an id that names no zone is
            // refused, as Neo4j refuses one.
            // The id in the table's spelling (it is matched without regard
            // to case, and held as the table spells it); an offset's
            // spelling, as written or once spelled (`z`), is an offset.
            let spelled = engram_cypher::eval::zone_spelling(&z);
            let (offset_seconds, zone) = match engram_cypher::temporal::parse_zone(spelled.unwrap_or(&z)) {
                Some((Some(offset), None, "")) => (offset, None),
                _ => match spelled {
                    Some(id) => match engram_cypher::eval::zone_offset_at_instant(id, epoch_seconds) {
                        Some(offset) => (offset, Some(id.to_string())),
                        // A zone the table holds, whose rules do not reach
                        // the instant, is the instant's fault, not the id's.
                        None => {
                            return Err(PackError::OutOfBounds {
                                tag: SIG_DATETIME_ZONE_ID,
                                field: "seconds",
                                detail: format!("is {epoch_seconds}: past what the zone's rules reach"),
                            });
                        }
                    },
                    None => {
                        return Err(PackError::OutOfBounds {
                            tag: SIG_DATETIME_ZONE_ID,
                            field: "tz_id",
                            detail: format!("is `{}`, which names no time zone this server knows", shown(&z)),
                        });
                    }
                },
            };
            in_bounds(
                SIG_DATETIME_ZONE_ID,
                Value::DateTime {
                    epoch_seconds,
                    nanos,
                    offset_seconds,
                    zone,
                },
            )
        }
        Pack::Struct {
            tag: SIG_LOCAL_DATETIME,
            fields,
        } => {
            let [secs, nanos] = take_fields::<2>(SIG_LOCAL_DATETIME, fields)?;
            in_bounds(
                SIG_LOCAL_DATETIME,
                Value::LocalDateTime {
                    epoch_seconds: field_int(secs, SIG_LOCAL_DATETIME, "seconds")?,
                    nanos: nanos_of(field_int(nanos, SIG_LOCAL_DATETIME, "nanos")?, SIG_LOCAL_DATETIME)?,
                },
            )
        }
        Pack::Struct {
            tag: SIG_DURATION,
            fields,
        } => {
            let [months, days, seconds, nanos] = take_fields::<4>(SIG_DURATION, fields)?;
            // The nanoseconds are the 64 bits the wire carries, carried into
            // the seconds: cast to 32 bits, 5,000,000,000 was 705,032,704.
            engram_cypher::temporal::duration_of(
                field_int(months, SIG_DURATION, "months")?,
                field_int(days, SIG_DURATION, "days")?,
                field_int(seconds, SIG_DURATION, "seconds")?,
                field_int(nanos, SIG_DURATION, "nanos")?,
            )
            .map_err(|e| PackError::OutOfBounds {
                tag: SIG_DURATION,
                field: e.field,
                detail: e.why,
            })
        }
        Pack::Struct { tag, .. } => Err(PackError::BadStructure {
            tag,
            detail: "no value mapping for this structure".into(),
        }),
    }
}

/// A temporal a structure's fields made, held to the bounds a calendar and
/// a clock have (`engram_cypher::temporal::check`, ledger L-2271): the one
/// function text and a map are held to as well.
fn in_bounds(tag: u8, v: Value) -> Result<Value, PackError> {
    match engram_cypher::temporal::check(&v) {
        Ok(()) => Ok(v),
        Err(e) => Err(PackError::OutOfBounds {
            tag,
            field: e.field,
            detail: e.why,
        }),
    }
}

/// A structure's `tz_offset_seconds`, in the 32 bits an offset is held in:
/// a cast wrapped any 64-bit count into one.
fn offset_of(seconds: i64, tag: u8) -> Result<i32, PackError> {
    i32::try_from(seconds).map_err(|_| PackError::OutOfBounds {
        tag,
        field: "tz_offset_seconds",
        detail: format!("is {seconds}: an offset is within 18:00 of UTC, 64800 seconds either way"),
    })
}

/// A structure's nanoseconds of a second, in the 32 bits they are held in:
/// a cast wrapped a negative count, or one past them, into a count no
/// instant has.
fn nanos_of(nanos: i64, tag: u8) -> Result<u32, PackError> {
    u32::try_from(nanos).map_err(|_| PackError::OutOfBounds {
        tag,
        field: "nanoseconds",
        detail: format!("is {nanos}: the nanoseconds of a second are 0 to 999999999"),
    })
}

/// A client's zone id as its own FAILURE shows it: the characters a zone
/// id is made of, anything else a `?`, and no more than 64 of them.
fn shown(id: &str) -> String {
    id.chars()
        .take(64)
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '+' | '-' | ':') { c } else { '?' })
        .collect()
}

fn field_int(p: Pack, tag: u8, what: &str) -> Result<i64, PackError> {
    match decode_value(p) {
        Ok(Value::Int(v)) => Ok(v),
        _ => Err(PackError::BadStructure {
            tag,
            detail: what.to_string(),
        }),
    }
}

fn take_fields<const N: usize>(tag: u8, fields: Vec<Pack>) -> Result<[Pack; N], PackError> {
    let n = fields.len();
    fields.try_into().map_err(|_| PackError::BadStructure {
        tag,
        detail: format!("expected {N} fields, got {n}"),
    })
}
