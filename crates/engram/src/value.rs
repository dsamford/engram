//! Values: what a statement returns, and what it is given.
//!
//! # Two types, on purpose
//!
//! A [`Value`] is what comes OUT of the database: anything a statement can
//! return, including nodes, relationships and paths. A [`Param`] is what
//! goes IN: anything a statement can be given — and a node, a relationship
//! or a path is not one of those. Over Bolt that is a rule the server
//! enforces on every message; here it is a type that has no way to say it.
//!
//! # Reading a value costs nothing
//!
//! A result's values are the engine's own, moved into the [`Row`] that holds
//! them — not converted, not copied. [`Value::view`] gives a borrowed
//! [`ValueRef`] over one: a string is a `&str` into the row, a list is a
//! slice of it, a node's properties are the map the engine built. Nothing is
//! allocated to look.
//!
//! [`ValueRef`] is `#[non_exhaustive]`: the engine has grown value kinds
//! before (vectors, sparse vectors) and will again, and a new one must not
//! break a program that did not ask for it.
//!
//! [`Row`]: crate::Row

use std::collections::BTreeMap;

use engram_cypher::Value as Engine;

use crate::error::{Error, ErrorCode};

/// The deepest a [`Param`] may nest: how many levels a parameter may have,
/// where a list, a map, a temporal value and a vector are each one level
/// and a scalar is none. `[[1]]` has two; `[date]` has two.
///
/// It is the bound the engine holds a request to, less the two levels the
/// request itself is — the statement's message, and the map its parameters
/// travel in. A parameter nested deeper is refused here, never sent: sent,
/// it would be a malformed request, and the engine ends the session of a
/// caller that sends one.
pub const MAX_PARAM_DEPTH: usize = engram_bolt::packstream::MAX_DEPTH as usize - 2;

/// What kind of value a [`Value`] is. The numbers are the C ABI's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[repr(u8)]
pub enum ValueKind {
    /// `null`.
    Null = 0,
    /// A boolean.
    Bool = 1,
    /// A 64-bit integer.
    Int = 2,
    /// A 64-bit float.
    Float = 3,
    /// A string.
    Str = 4,
    /// A list of values.
    List = 5,
    /// A map from strings to values.
    Map = 6,
    /// A node: its id, labels and properties as the statement saw them.
    Node = 7,
    /// A relationship: its id, endpoints, type and properties.
    Relationship = 8,
    /// A path: nodes and relationships, alternating.
    Path = 9,
    /// A date.
    Date = 10,
    /// A time of day with a UTC offset.
    Time = 11,
    /// A time of day with no offset.
    LocalTime = 12,
    /// An instant, with a UTC offset and possibly a named zone.
    DateTime = 13,
    /// A date and time with no offset.
    LocalDateTime = 14,
    /// A duration.
    Duration = 15,
    /// A node or relationship read from another namespace.
    Peer = 16,
    /// A dense vector.
    Vector = 17,
    /// A matrix: several vectors of one dimension.
    Matrix = 18,
    /// A sparse vector.
    Sparse = 19,
    /// A point.
    Point = 20,
}

/// A value a statement returned.
///
/// Owned. Look at it with [`Value::view`]; the typed readers
/// ([`Value::as_int`] and the rest) are shorthand for the common cases.
#[derive(Debug, Clone, PartialEq)]
pub struct Value(pub(crate) Engine);

impl Value {
    /// A borrowed view: match on it to read the value.
    pub fn view(&self) -> ValueRef<'_> {
        ValueRef::of(&self.0)
    }

    /// What kind of value this is.
    pub fn kind(&self) -> ValueKind {
        self.view().kind()
    }

    /// Whether it is `null`.
    pub fn is_null(&self) -> bool {
        matches!(self.0, Engine::Null)
    }

    /// The boolean, if it is one.
    pub fn as_bool(&self) -> Option<bool> {
        self.view().as_bool()
    }

    /// The integer, if it is one.
    pub fn as_int(&self) -> Option<i64> {
        self.view().as_int()
    }

    /// The float, if it is one. An integer is NOT a float here: Cypher
    /// keeps the two apart, and so does this.
    pub fn as_float(&self) -> Option<f64> {
        self.view().as_float()
    }

    /// The string, if it is one.
    pub fn as_str(&self) -> Option<&str> {
        self.view().as_str()
    }

    /// The engine's own value. Not part of the stable API: it is here for
    /// the C ABI, which encodes it, and for nothing else.
    #[doc(hidden)]
    pub fn as_engine(&self) -> &Engine {
        &self.0
    }

    /// See [`Value::as_engine`].
    #[doc(hidden)]
    pub fn from_engine(v: Engine) -> Value {
        Value(v)
    }

    /// See [`Value::as_engine`].
    #[doc(hidden)]
    pub fn into_engine(self) -> Engine {
        self.0
    }
}

impl std::fmt::Display for Value {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.view().fmt(f)
    }
}

/// A borrowed view of a value. See the module documentation.
#[derive(Debug, Clone, Copy, PartialEq)]
#[non_exhaustive]
pub enum ValueRef<'a> {
    /// `null`.
    Null,
    /// A boolean.
    Bool(bool),
    /// A 64-bit integer.
    Int(i64),
    /// A 64-bit float.
    Float(f64),
    /// A string.
    Str(&'a str),
    /// A list.
    List(ListRef<'a>),
    /// A map.
    Map(MapRef<'a>),
    /// A node.
    Node(NodeRef<'a>),
    /// A relationship.
    Relationship(RelationshipRef<'a>),
    /// A path.
    Path(PathRef<'a>),
    /// A date: days since 1970-01-01.
    Date {
        /// Days since the epoch.
        days: i64,
    },
    /// A time of day with a UTC offset.
    Time {
        /// Nanoseconds since midnight.
        nanos: i64,
        /// The offset from UTC, in seconds.
        offset_seconds: i32,
    },
    /// A time of day with no offset.
    LocalTime {
        /// Nanoseconds since midnight.
        nanos: i64,
    },
    /// An instant.
    DateTime {
        /// Seconds since the epoch, UTC.
        epoch_seconds: i64,
        /// Nanoseconds within the second.
        nanos: u32,
        /// The offset from UTC it is shown at, in seconds.
        offset_seconds: i32,
        /// The named zone it was given in, if any.
        zone: Option<&'a str>,
    },
    /// A date and time with no offset.
    LocalDateTime {
        /// Seconds since the epoch, as if UTC.
        epoch_seconds: i64,
        /// Nanoseconds within the second.
        nanos: u32,
    },
    /// A duration. The four parts are kept apart, as Cypher keeps them: a
    /// month is not a number of days.
    Duration {
        /// Months.
        months: i64,
        /// Days.
        days: i64,
        /// Seconds.
        seconds: i64,
        /// Nanoseconds.
        nanos: i32,
    },
    /// A node or relationship read from another namespace
    /// (`USE NAMESPACE`), with where it came from.
    Peer(PeerRef<'a>),
    /// A dense vector.
    Vector(VectorRef<'a>),
    /// A matrix: several vectors of one dimension (a late-interaction
    /// embedding).
    Matrix(MatrixRef<'a>),
    /// A sparse vector.
    Sparse(SparseRef<'a>),
    /// A point, in one of four coordinate systems.
    Point(engram_cypher::PointValue),
}

impl<'a> ValueRef<'a> {
    pub(crate) fn of(v: &'a Engine) -> ValueRef<'a> {
        match v {
            Engine::Null => ValueRef::Null,
            Engine::Bool(b) => ValueRef::Bool(*b),
            Engine::Int(i) => ValueRef::Int(*i),
            Engine::Float(f) => ValueRef::Float(*f),
            Engine::Str(s) => ValueRef::Str(s),
            Engine::List(items) => ValueRef::List(ListRef(items.as_slice())),
            Engine::Path(items) => ValueRef::Path(PathRef(items.as_slice())),
            Engine::Map(m) => ValueRef::Map(MapRef(m)),
            Engine::Node { id, labels, props } => ValueRef::Node(NodeRef {
                id: *id,
                labels,
                props,
            }),
            Engine::Rel {
                id,
                src,
                dst,
                rel_type,
                props,
            } => ValueRef::Relationship(RelationshipRef {
                id: *id,
                start: *src,
                end: *dst,
                rel_type,
                props,
            }),
            Engine::Date(days) => ValueRef::Date { days: *days },
            Engine::Time {
                nanos,
                offset_seconds,
            } => ValueRef::Time {
                nanos: *nanos,
                offset_seconds: *offset_seconds,
            },
            Engine::LocalTime(nanos) => ValueRef::LocalTime { nanos: *nanos },
            Engine::DateTime {
                epoch_seconds,
                nanos,
                offset_seconds,
                zone,
            } => ValueRef::DateTime {
                epoch_seconds: *epoch_seconds,
                nanos: *nanos,
                offset_seconds: *offset_seconds,
                zone: zone.as_deref(),
            },
            Engine::LocalDateTime {
                epoch_seconds,
                nanos,
            } => ValueRef::LocalDateTime {
                epoch_seconds: *epoch_seconds,
                nanos: *nanos,
            },
            Engine::Duration {
                months,
                days,
                seconds,
                nanos,
            } => ValueRef::Duration {
                months: *months,
                days: *days,
                seconds: *seconds,
                nanos: *nanos,
            },
            Engine::Peer { realm, ns, value } => ValueRef::Peer(PeerRef {
                realm: *realm,
                namespace: *ns,
                value,
            }),
            Engine::Vector(x) => ValueRef::Vector(VectorRef(x)),
            Engine::Matrix(m) => ValueRef::Matrix(MatrixRef(m)),
            Engine::Sparse(s) => ValueRef::Sparse(SparseRef(s)),
            Engine::Point(p) => ValueRef::Point(*p),
        }
    }

    /// What kind of value this is.
    pub fn kind(&self) -> ValueKind {
        match self {
            ValueRef::Null => ValueKind::Null,
            ValueRef::Bool(_) => ValueKind::Bool,
            ValueRef::Int(_) => ValueKind::Int,
            ValueRef::Float(_) => ValueKind::Float,
            ValueRef::Str(_) => ValueKind::Str,
            ValueRef::List(_) => ValueKind::List,
            ValueRef::Map(_) => ValueKind::Map,
            ValueRef::Node(_) => ValueKind::Node,
            ValueRef::Relationship(_) => ValueKind::Relationship,
            ValueRef::Path(_) => ValueKind::Path,
            ValueRef::Date { .. } => ValueKind::Date,
            ValueRef::Time { .. } => ValueKind::Time,
            ValueRef::LocalTime { .. } => ValueKind::LocalTime,
            ValueRef::DateTime { .. } => ValueKind::DateTime,
            ValueRef::LocalDateTime { .. } => ValueKind::LocalDateTime,
            ValueRef::Duration { .. } => ValueKind::Duration,
            ValueRef::Peer(_) => ValueKind::Peer,
            ValueRef::Vector(_) => ValueKind::Vector,
            ValueRef::Matrix(_) => ValueKind::Matrix,
            ValueRef::Sparse(_) => ValueKind::Sparse,
            ValueRef::Point(_) => ValueKind::Point,
        }
    }

    /// Whether it is `null`.
    pub fn is_null(&self) -> bool {
        matches!(self, ValueRef::Null)
    }

    /// The boolean, if it is one.
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            ValueRef::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// The integer, if it is one.
    pub fn as_int(&self) -> Option<i64> {
        match self {
            ValueRef::Int(i) => Some(*i),
            _ => None,
        }
    }

    /// The float, if it is one.
    pub fn as_float(&self) -> Option<f64> {
        match self {
            ValueRef::Float(f) => Some(*f),
            _ => None,
        }
    }

    /// The string, if it is one.
    pub fn as_str(&self) -> Option<&'a str> {
        match self {
            ValueRef::Str(s) => Some(s),
            _ => None,
        }
    }

    /// The list, if it is one.
    pub fn as_list(&self) -> Option<ListRef<'a>> {
        match self {
            ValueRef::List(l) => Some(*l),
            _ => None,
        }
    }

    /// The map, if it is one.
    pub fn as_map(&self) -> Option<MapRef<'a>> {
        match self {
            ValueRef::Map(m) => Some(*m),
            _ => None,
        }
    }

    /// The node, if it is one.
    pub fn as_node(&self) -> Option<NodeRef<'a>> {
        match self {
            ValueRef::Node(n) => Some(*n),
            _ => None,
        }
    }

    /// The relationship, if it is one.
    pub fn as_relationship(&self) -> Option<RelationshipRef<'a>> {
        match self {
            ValueRef::Relationship(r) => Some(*r),
            _ => None,
        }
    }

    /// The path, if it is one.
    pub fn as_path(&self) -> Option<PathRef<'a>> {
        match self {
            ValueRef::Path(p) => Some(*p),
            _ => None,
        }
    }

    /// An owned copy of the value.
    pub fn to_owned(&self) -> Value {
        Value(self.engine().into_owned())
    }

    fn engine(&self) -> std::borrow::Cow<'a, Engine> {
        use std::borrow::Cow;
        match self {
            ValueRef::Null => Cow::Owned(Engine::Null),
            ValueRef::Bool(b) => Cow::Owned(Engine::Bool(*b)),
            ValueRef::Int(i) => Cow::Owned(Engine::Int(*i)),
            ValueRef::Float(f) => Cow::Owned(Engine::Float(*f)),
            ValueRef::Str(s) => Cow::Owned(Engine::Str((*s).to_string())),
            ValueRef::List(l) => Cow::Owned(Engine::List(std::sync::Arc::new(l.0.to_vec()))),
            ValueRef::Path(p) => Cow::Owned(Engine::Path(std::sync::Arc::new(p.0.to_vec()))),
            ValueRef::Map(m) => Cow::Owned(Engine::Map(m.0.clone())),
            ValueRef::Node(n) => Cow::Owned(Engine::Node {
                id: n.id,
                labels: n.labels.clone(),
                props: n.props.clone(),
            }),
            ValueRef::Relationship(r) => Cow::Owned(Engine::Rel {
                id: r.id,
                src: r.start,
                dst: r.end,
                rel_type: r.rel_type.clone(),
                props: r.props.clone(),
            }),
            ValueRef::Date { days } => Cow::Owned(Engine::Date(*days)),
            ValueRef::Time {
                nanos,
                offset_seconds,
            } => Cow::Owned(Engine::Time {
                nanos: *nanos,
                offset_seconds: *offset_seconds,
            }),
            ValueRef::LocalTime { nanos } => Cow::Owned(Engine::LocalTime(*nanos)),
            ValueRef::DateTime {
                epoch_seconds,
                nanos,
                offset_seconds,
                zone,
            } => Cow::Owned(Engine::DateTime {
                epoch_seconds: *epoch_seconds,
                nanos: *nanos,
                offset_seconds: *offset_seconds,
                zone: zone.map(str::to_string),
            }),
            ValueRef::LocalDateTime {
                epoch_seconds,
                nanos,
            } => Cow::Owned(Engine::LocalDateTime {
                epoch_seconds: *epoch_seconds,
                nanos: *nanos,
            }),
            ValueRef::Duration {
                months,
                days,
                seconds,
                nanos,
            } => Cow::Owned(Engine::Duration {
                months: *months,
                days: *days,
                seconds: *seconds,
                nanos: *nanos,
            }),
            ValueRef::Peer(p) => Cow::Owned(Engine::Peer {
                realm: p.realm,
                ns: p.namespace,
                value: Box::new(p.value.clone()),
            }),
            ValueRef::Vector(v) => Cow::Owned(Engine::Vector(std::sync::Arc::clone(v.0))),
            ValueRef::Matrix(m) => Cow::Owned(Engine::Matrix(std::sync::Arc::clone(m.0))),
            ValueRef::Sparse(s) => Cow::Owned(Engine::Sparse(std::sync::Arc::clone(s.0))),
            ValueRef::Point(p) => Cow::Owned(Engine::Point(*p)),
        }
    }
}

impl std::fmt::Display for ValueRef<'_> {
    /// The value as JSON-like text, for a person: what a log line or a test
    /// failure should show. Not a serialisation: nodes are shown with their
    /// ids and labels, which JSON has no shape for.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ValueRef::Null => f.write_str("null"),
            ValueRef::Bool(b) => write!(f, "{b}"),
            ValueRef::Int(i) => write!(f, "{i}"),
            ValueRef::Float(x) => write!(f, "{x:?}"),
            ValueRef::Str(s) => write!(f, "{s:?}"),
            ValueRef::List(l) => {
                f.write_str("[")?;
                for (i, v) in l.iter().enumerate() {
                    if i > 0 {
                        f.write_str(", ")?;
                    }
                    v.fmt(f)?;
                }
                f.write_str("]")
            }
            ValueRef::Map(m) => m.fmt(f),
            ValueRef::Node(n) => {
                write!(f, "(#{}", n.id)?;
                for l in n.labels() {
                    write!(f, ":{l}")?;
                }
                write!(f, " {})", n.properties())
            }
            ValueRef::Relationship(r) => write!(
                f,
                "(#{})-[#{}:{} {}]->(#{})",
                r.start,
                r.id,
                r.rel_type,
                r.properties(),
                r.end
            ),
            ValueRef::Path(p) => {
                f.write_str("<")?;
                for (i, v) in p.elements().enumerate() {
                    if i > 0 {
                        f.write_str(" ")?;
                    }
                    v.fmt(f)?;
                }
                f.write_str(">")
            }
            ValueRef::Peer(p) => write!(f, "{}/{}:{}", p.realm, p.namespace, p.value()),
            other => write!(f, "{}", engram_cypher::json::to_json(&other.engine())),
        }
    }
}

/// A list's elements.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ListRef<'a>(&'a [Engine]);

impl<'a> ListRef<'a> {
    /// How many elements it has.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether it has none.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The `i`th element.
    pub fn get(&self, i: usize) -> Option<ValueRef<'a>> {
        self.0.get(i).map(ValueRef::of)
    }

    /// Its elements, in order.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = ValueRef<'a>> + 'a {
        self.0.iter().map(ValueRef::of)
    }
}

/// A map's entries, in key order.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MapRef<'a>(&'a BTreeMap<String, Engine>);

impl<'a> MapRef<'a> {
    /// How many entries it has.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether it has none.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The value at `key`.
    pub fn get(&self, key: &str) -> Option<ValueRef<'a>> {
        self.0.get(key).map(ValueRef::of)
    }

    /// Its entries, in key order.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = (&'a str, ValueRef<'a>)> + 'a {
        self.0.iter().map(|(k, v)| (k.as_str(), ValueRef::of(v)))
    }
}

impl std::fmt::Display for MapRef<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("{")?;
        for (i, (k, v)) in self.iter().enumerate() {
            if i > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{k}: {v}")?;
        }
        f.write_str("}")
    }
}

/// A node, as the statement that returned it saw it: a snapshot, not a
/// handle. Its id means something in its own graph only.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct NodeRef<'a> {
    id: u64,
    labels: &'a Vec<String>,
    props: &'a BTreeMap<String, Engine>,
}

impl<'a> NodeRef<'a> {
    /// The node's id in its graph.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// Its labels.
    pub fn labels(&self) -> impl ExactSizeIterator<Item = &'a str> + 'a {
        self.labels.iter().map(String::as_str)
    }

    /// Whether it carries `label`.
    pub fn has_label(&self, label: &str) -> bool {
        self.labels.iter().any(|l| l == label)
    }

    /// Its properties.
    pub fn properties(&self) -> MapRef<'a> {
        MapRef(self.props)
    }

    /// One property.
    pub fn get(&self, key: &str) -> Option<ValueRef<'a>> {
        self.props.get(key).map(ValueRef::of)
    }
}

/// A relationship, as the statement that returned it saw it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RelationshipRef<'a> {
    id: u64,
    start: u64,
    end: u64,
    rel_type: &'a String,
    props: &'a BTreeMap<String, Engine>,
}

impl<'a> RelationshipRef<'a> {
    /// The relationship's id in its graph.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// The id of the node it starts at.
    pub fn start(&self) -> u64 {
        self.start
    }

    /// The id of the node it ends at.
    pub fn end(&self) -> u64 {
        self.end
    }

    /// Its type.
    pub fn rel_type(&self) -> &'a str {
        self.rel_type
    }

    /// Its properties.
    pub fn properties(&self) -> MapRef<'a> {
        MapRef(self.props)
    }

    /// One property.
    pub fn get(&self, key: &str) -> Option<ValueRef<'a>> {
        self.props.get(key).map(ValueRef::of)
    }
}

/// A path: a node, then a relationship and a node for every hop.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PathRef<'a>(&'a [Engine]);

impl<'a> PathRef<'a> {
    /// How many hops it has: its relationships.
    pub fn len(&self) -> usize {
        self.0.len() / 2
    }

    /// Whether it is a single node and no hop.
    pub fn is_empty(&self) -> bool {
        self.0.len() <= 1
    }

    /// Its nodes and relationships, alternating, starting with a node.
    pub fn elements(&self) -> impl ExactSizeIterator<Item = ValueRef<'a>> + 'a {
        self.0.iter().map(ValueRef::of)
    }

    /// Its nodes, in order.
    pub fn nodes(&self) -> impl Iterator<Item = NodeRef<'a>> + 'a {
        self.0.iter().filter_map(|v| ValueRef::of(v).as_node())
    }

    /// Its relationships, in order.
    pub fn relationships(&self) -> impl Iterator<Item = RelationshipRef<'a>> + 'a {
        self.0
            .iter()
            .filter_map(|v| ValueRef::of(v).as_relationship())
    }
}

/// A node or relationship of another namespace, with where it came from.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PeerRef<'a> {
    realm: u32,
    namespace: u32,
    value: &'a Engine,
}

impl<'a> PeerRef<'a> {
    /// The realm it was read from.
    pub fn realm(&self) -> u32 {
        self.realm
    }

    /// The namespace it was read from.
    pub fn namespace(&self) -> u32 {
        self.namespace
    }

    /// The node or relationship itself. Its id is the OTHER graph's.
    pub fn value(&self) -> ValueRef<'a> {
        ValueRef::of(self.value)
    }
}

/// A dense vector.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct VectorRef<'a>(&'a std::sync::Arc<engram_cypher::VectorValue>);

impl VectorRef<'_> {
    /// Its dimension.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether it has no coordinates (never, once built).
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// What its coordinates are stored as: `INTEGER8`, `FLOAT32`, and so on.
    pub fn coordinate_type(&self) -> &'static str {
        self.0.coordinate()
    }

    /// Its coordinates, widened to `f64`.
    pub fn to_f64(&self) -> Vec<f64> {
        use engram_cypher::VectorValue as V;
        match &**self.0 {
            V::I8(v) => v.iter().map(|x| f64::from(*x)).collect(),
            V::I16(v) => v.iter().map(|x| f64::from(*x)).collect(),
            V::I32(v) => v.iter().map(|x| f64::from(*x)).collect(),
            V::I64(v) => v.iter().map(|x| *x as f64).collect(),
            V::F32(v) => v.iter().map(|x| f64::from(*x)).collect(),
            V::F64(v) => v.clone(),
        }
    }

    /// Its coordinates as `f32`, when that is how they are stored: the
    /// shape an embedding is, with nothing copied.
    pub fn as_f32(&self) -> Option<&[f32]> {
        match &**self.0 {
            engram_cypher::VectorValue::F32(v) => Some(v.as_slice()),
            _ => None,
        }
    }
}

/// A matrix: several vectors of one dimension.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MatrixRef<'a>(&'a std::sync::Arc<engram_cypher::MatrixValue>);

impl MatrixRef<'_> {
    /// How many vectors it holds.
    pub fn rows(&self) -> usize {
        self.0.rows
    }

    /// Their dimension.
    pub fn dim(&self) -> usize {
        self.0.dim
    }

    /// The matrix as a list of lists of floats: what a Bolt client is sent.
    pub fn to_lists(&self) -> Value {
        Value(engram_cypher::eval::matrix_as_list(self.0))
    }
}

/// A sparse vector: term ids, ascending, each with a weight.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SparseRef<'a>(&'a std::sync::Arc<engram_cypher::SparseValue>);

impl<'a> SparseRef<'a> {
    /// Its term ids, ascending.
    pub fn terms(&self) -> &'a [u32] {
        &self.0.terms
    }

    /// One weight per term.
    pub fn weights(&self) -> &'a [f32] {
        &self.0.weights
    }
}

/// A value a statement can be GIVEN: a parameter.
///
/// There is no node, relationship or path here. A statement's parameters
/// are data, never an entity another statement returned — over Bolt the
/// server refuses one, and here there is no way to build one.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum Param {
    /// `null`.
    Null,
    /// A boolean.
    Bool(bool),
    /// A 64-bit integer.
    Int(i64),
    /// A 64-bit float.
    Float(f64),
    /// A string.
    Str(String),
    /// A list.
    List(Vec<Param>),
    /// A map.
    Map(BTreeMap<String, Param>),
    /// A date: days since 1970-01-01.
    Date {
        /// Days since the epoch.
        days: i64,
    },
    /// A time of day with a UTC offset.
    Time {
        /// Nanoseconds since midnight.
        nanos: i64,
        /// The offset from UTC, in seconds.
        offset_seconds: i32,
    },
    /// A time of day with no offset.
    LocalTime {
        /// Nanoseconds since midnight.
        nanos: i64,
    },
    /// An instant.
    DateTime {
        /// Seconds since the epoch, UTC.
        epoch_seconds: i64,
        /// Nanoseconds within the second.
        nanos: u32,
        /// The offset from UTC, in seconds.
        offset_seconds: i32,
        /// A named zone, if the instant was given in one.
        zone: Option<String>,
    },
    /// A date and time with no offset.
    LocalDateTime {
        /// Seconds since the epoch, as if UTC.
        epoch_seconds: i64,
        /// Nanoseconds within the second.
        nanos: u32,
    },
    /// A duration.
    Duration {
        /// Months.
        months: i64,
        /// Days.
        days: i64,
        /// Seconds.
        seconds: i64,
        /// Nanoseconds.
        nanos: i32,
    },
    /// A dense vector of 32-bit floats: an embedding.
    Vector(Vec<f32>),
}

impl Param {
    /// `around` is how many levels enclose this value.
    pub(crate) fn into_engine(self, around: usize) -> Result<Engine, Error> {
        // Everything but a scalar is a level of its own: a list and a map
        // plainly, and a temporal value and a vector because each travels
        // as a structure.
        let is_level = !matches!(
            self,
            Param::Null | Param::Bool(_) | Param::Int(_) | Param::Float(_) | Param::Str(_)
        );
        if is_level && around + 1 > MAX_PARAM_DEPTH {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                format!("a parameter nested deeper than {MAX_PARAM_DEPTH} levels is refused"),
            ));
        }
        let depth = around;
        Ok(match self {
            Param::Null => Engine::Null,
            Param::Bool(b) => Engine::Bool(b),
            Param::Int(i) => Engine::Int(i),
            Param::Float(f) => Engine::Float(f),
            Param::Str(s) => Engine::Str(s),
            Param::List(items) => Engine::List(std::sync::Arc::new(
                items
                    .into_iter()
                    .map(|p| p.into_engine(depth + 1))
                    .collect::<Result<Vec<_>, _>>()?,
            )),
            Param::Map(m) => Engine::Map(
                m.into_iter()
                    .map(|(k, v)| v.into_engine(depth + 1).map(|v| (k, v)))
                    .collect::<Result<BTreeMap<_, _>, _>>()?,
            ),
            Param::Date { days } => Engine::Date(days),
            Param::Time {
                nanos,
                offset_seconds,
            } => Engine::Time {
                nanos,
                offset_seconds,
            },
            Param::LocalTime { nanos } => Engine::LocalTime(nanos),
            Param::DateTime {
                epoch_seconds,
                nanos,
                offset_seconds,
                zone,
            } => Engine::DateTime {
                epoch_seconds,
                nanos,
                offset_seconds,
                zone,
            },
            Param::LocalDateTime {
                epoch_seconds,
                nanos,
            } => Engine::LocalDateTime {
                epoch_seconds,
                nanos,
            },
            Param::Duration {
                months,
                days,
                seconds,
                nanos,
            } => Engine::Duration {
                months,
                days,
                seconds,
                nanos,
            },
            Param::Vector(v) => {
                if v.is_empty() || v.iter().any(|x| !x.is_finite()) {
                    return Err(Error::new(
                        ErrorCode::InvalidArgument,
                        "a vector parameter has at least one coordinate, and every one is finite",
                    ));
                }
                Engine::Vector(std::sync::Arc::new(engram_cypher::VectorValue::F32(v)))
            }
        })
    }

    /// The parameter a returned value is, when it is data: a scalar, a
    /// temporal value, or a list or map of those. A node, a relationship, a
    /// path or a peer is refused — pass its id, or the property you mean.
    pub fn from_value(v: ValueRef<'_>) -> Result<Param, Error> {
        Ok(match v {
            ValueRef::Null => Param::Null,
            ValueRef::Bool(b) => Param::Bool(b),
            ValueRef::Int(i) => Param::Int(i),
            ValueRef::Float(f) => Param::Float(f),
            ValueRef::Str(s) => Param::Str(s.to_string()),
            ValueRef::List(l) => {
                Param::List(l.iter().map(Param::from_value).collect::<Result<_, _>>()?)
            }
            ValueRef::Map(m) => Param::Map(
                m.iter()
                    .map(|(k, v)| Param::from_value(v).map(|p| (k.to_string(), p)))
                    .collect::<Result<_, _>>()?,
            ),
            ValueRef::Date { days } => Param::Date { days },
            ValueRef::Time {
                nanos,
                offset_seconds,
            } => Param::Time {
                nanos,
                offset_seconds,
            },
            ValueRef::LocalTime { nanos } => Param::LocalTime { nanos },
            ValueRef::DateTime {
                epoch_seconds,
                nanos,
                offset_seconds,
                zone,
            } => Param::DateTime {
                epoch_seconds,
                nanos,
                offset_seconds,
                zone: zone.map(str::to_string),
            },
            ValueRef::LocalDateTime {
                epoch_seconds,
                nanos,
            } => Param::LocalDateTime {
                epoch_seconds,
                nanos,
            },
            ValueRef::Duration {
                months,
                days,
                seconds,
                nanos,
            } => Param::Duration {
                months,
                days,
                seconds,
                nanos,
            },
            ValueRef::Vector(x) => match x.as_f32() {
                Some(v) => Param::Vector(v.to_vec()),
                None => Param::List(x.to_f64().into_iter().map(Param::Float).collect()),
            },
            other => {
                return Err(Error::new(
                    ErrorCode::InvalidArgument,
                    format!(
                        "a {:?} cannot be passed as a parameter: pass its id or the property you mean",
                        other.kind()
                    ),
                ));
            }
        })
    }
}

impl From<bool> for Param {
    fn from(v: bool) -> Param {
        Param::Bool(v)
    }
}
impl From<i64> for Param {
    fn from(v: i64) -> Param {
        Param::Int(v)
    }
}
impl From<i32> for Param {
    fn from(v: i32) -> Param {
        Param::Int(i64::from(v))
    }
}
impl From<u32> for Param {
    fn from(v: u32) -> Param {
        Param::Int(i64::from(v))
    }
}
impl From<f64> for Param {
    fn from(v: f64) -> Param {
        Param::Float(v)
    }
}
impl From<&str> for Param {
    fn from(v: &str) -> Param {
        Param::Str(v.to_string())
    }
}
impl From<String> for Param {
    fn from(v: String) -> Param {
        Param::Str(v)
    }
}
impl<T: Into<Param>> From<Option<T>> for Param {
    fn from(v: Option<T>) -> Param {
        v.map_or(Param::Null, Into::into)
    }
}
impl<T: Into<Param>> From<Vec<T>> for Param {
    fn from(v: Vec<T>) -> Param {
        Param::List(v.into_iter().map(Into::into).collect())
    }
}
impl<T: Into<Param>> From<BTreeMap<String, T>> for Param {
    fn from(v: BTreeMap<String, T>) -> Param {
        Param::Map(v.into_iter().map(|(k, v)| (k, v.into())).collect())
    }
}

/// A statement's parameters, by name.
///
/// ```
/// use engram::Params;
/// let p = Params::new().with("name", "Ada").with("born", 1815);
/// assert_eq!(p.len(), 2);
/// ```
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Params(pub(crate) BTreeMap<String, Param>);

impl Params {
    /// No parameters.
    pub fn new() -> Params {
        Params::default()
    }

    /// These parameters and one more. A name given twice keeps the last.
    pub fn with(mut self, name: impl Into<String>, value: impl Into<Param>) -> Params {
        self.0.insert(name.into(), value.into());
        self
    }

    /// Set one parameter.
    pub fn set(&mut self, name: impl Into<String>, value: impl Into<Param>) -> &mut Params {
        self.0.insert(name.into(), value.into());
        self
    }

    /// How many parameters there are.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn into_engine(self) -> Result<BTreeMap<String, Engine>, Error> {
        self.0
            .into_iter()
            .map(|(k, v)| v.into_engine(0).map(|v| (k, v)))
            .collect()
    }
}

impl From<()> for Params {
    fn from((): ()) -> Params {
        Params::new()
    }
}

impl<K: Into<String>, V: Into<Param>, const N: usize> From<[(K, V); N]> for Params {
    fn from(pairs: [(K, V); N]) -> Params {
        Params(
            pairs
                .into_iter()
                .map(|(k, v)| (k.into(), v.into()))
                .collect(),
        )
    }
}

impl From<BTreeMap<String, Param>> for Params {
    fn from(m: BTreeMap<String, Param>) -> Params {
        Params(m)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_parameter_nested_past_the_limit_is_refused_not_sent() {
        // Exactly at the bound, and one past it — with a scalar inside, and
        // with a temporal value, which is a level of its own. (That the
        // engine TAKES what passes here is checked where a statement is run
        // with it: `a_session_runs_statements_and_reads_what_they_return`.)
        let nested = |lists: usize, inside: Param| {
            let mut p = inside;
            for _ in 0..lists {
                p = Param::List(vec![p]);
            }
            Params::new().with("deep", p).into_engine()
        };
        assert!(nested(MAX_PARAM_DEPTH, Param::Int(1)).is_ok());
        assert!(nested(MAX_PARAM_DEPTH - 1, Param::Date { days: 1 }).is_ok());
        for refused in [
            nested(MAX_PARAM_DEPTH + 1, Param::Int(1)),
            nested(MAX_PARAM_DEPTH, Param::Date { days: 1 }),
            nested(MAX_PARAM_DEPTH, Param::Vector(vec![1.0])),
        ] {
            assert_eq!(refused.expect_err("too deep").code(), ErrorCode::InvalidArgument);
        }
    }

    #[test]
    fn an_entity_cannot_be_turned_into_a_parameter() {
        let node = Value(Engine::Node {
            id: 7,
            labels: vec!["Person".into()],
            props: BTreeMap::new(),
        });
        let e = Param::from_value(node.view()).expect_err("a node is not data");
        assert_eq!(e.code(), ErrorCode::InvalidArgument);
        assert!(Param::from_value(Value(Engine::Int(7)).view()).is_ok());
    }

    #[test]
    fn a_view_reads_a_value_without_owning_it() {
        let v = Value(Engine::List(std::sync::Arc::new(vec![
            Engine::Int(1),
            Engine::Str("two".into()),
            Engine::Null,
        ])));
        let list = v.view().as_list().expect("a list");
        assert_eq!(list.len(), 3);
        assert_eq!(list.get(0).and_then(|x| x.as_int()), Some(1));
        assert_eq!(list.get(1).and_then(|x| x.as_str()), Some("two"));
        assert!(list.get(2).is_some_and(|x| x.is_null()));
        assert_eq!(v.to_string(), "[1, \"two\", null]");
        assert_eq!(v.kind(), ValueKind::List);
    }

    #[test]
    fn a_vector_parameter_with_a_non_finite_coordinate_is_refused() {
        assert!(Param::Vector(vec![0.1, f32::NAN]).into_engine(1).is_err());
        assert!(Param::Vector(vec![]).into_engine(1).is_err());
        assert!(Param::Vector(vec![0.1, 0.2]).into_engine(1).is_ok());
    }
}
