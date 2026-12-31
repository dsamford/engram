//! `db.schema.nodeTypeProperties()` and `db.schema.relTypeProperties()`: which
//! properties the nodes of each set of labels, and the relationships of each
//! type, hold, and of what types, read off the graph as it is.
//!
//! # What a session is told
//!
//! What it could read by `MATCH`, and nothing more. The catalogue declares both
//! [`AsReturned`](engram_proc::PropertyReads::AsReturned): the statement's
//! rewrite lets them past, on the word that each entity is held to the scope
//! here, as an export holds it. So a node whose labels the scope does not show,
//! a relationship of a type it does not show and one with an end it does not
//! are passed over before anything of them is counted; and an entity is read as
//! `RETURN n` reads it ([`Graph::node`], `RelRow::to_value`), without a property
//! the scope denies and without an encrypted one the session cannot open. A
//! property that is `mandatory` is so of what the session sees.
//!
//! No value leaves: a name, a type's name and a yes or a no do.
//!
//! # What it costs
//!
//! Every node, or every relationship, is read once, a chunk at a time, with a
//! stop heard at each. What is held is one entry for each set of labels or type
//! and one for each property of it, charged to the statement as they come.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};

use engram_cypher::Value;
use engram_cypher::ast::Expr;

use crate::export::IdWalk;
use crate::interp::{Row, held_check};
use crate::procbind::{Binding, ProcRow, emit_procedure_rows};
use crate::stmt_memory::Charge;
use crate::{Graph, RunError};

/// What one entry is charged besides its name.
const ENTRY_BYTES: usize = 128;

/// What the entities alike in labels or in type hold.
#[derive(Default)]
struct Shape {
    /// How many there are.
    entities: u64,
    /// Their properties, by name.
    props: BTreeMap<String, Held>,
}

/// One property of a [`Shape`].
#[derive(Default)]
struct Held {
    /// How many of the entities hold it.
    entities: u64,
    /// The types it is held as.
    types: BTreeSet<&'static str>,
}

impl Held {
    fn take(&mut self, v: &Value) {
        self.entities += 1;
        self.types.extend(stored_type(v));
    }
}

/// The shapes found so far, by labels or by type.
struct Shapes<'g, K> {
    graph: &'g Graph,
    of: BTreeMap<K, Shape>,
    entries: usize,
    held: Charge,
}

impl<'g, K: Ord> Shapes<'g, K> {
    fn new(graph: &'g Graph) -> Shapes<'g, K> {
        Shapes { graph, of: BTreeMap::new(), entries: 0, held: Charge::new() }
    }

    /// Counts one entity of the shape `key`, whose names are `key_bytes` long.
    fn take(&mut self, key: K, key_bytes: usize, props: &BTreeMap<String, Value>) -> Result<(), RunError> {
        let Shapes { graph, of, entries, held } = self;
        let mut grows = |bytes: usize| {
            *entries += 1;
            held_check(graph, held, *entries, || (ENTRY_BYTES + bytes) as u64)
        };
        let shape = match of.entry(key) {
            Entry::Occupied(e) => e.into_mut(),
            Entry::Vacant(e) => {
                grows(key_bytes)?;
                e.insert(Shape::default())
            }
        };
        shape.entities += 1;
        for (name, v) in props {
            if let Some(p) = shape.props.get_mut(name) {
                p.take(v);
            } else {
                grows(name.len())?;
                shape.props.entry(name.clone()).or_default().take(v);
            }
        }
        Ok(())
    }

    /// The rows: one for each property of each shape, and one without a
    /// property for a shape that has none. `named`: the columns that name it.
    fn rows(self, named: impl Fn(&K) -> Vec<(&'static str, Value)>) -> Vec<ProcRow> {
        let mut out = Vec::new();
        for (key, shape) in &self.of {
            let mut push = |name: Value, types: Value, mandatory: bool| {
                let mut row = named(key);
                row.push(("propertyName", name));
                row.push(("propertyTypes", types));
                row.push(("mandatory", Value::Bool(mandatory)));
                out.push(ProcRow(row));
            };
            if shape.props.is_empty() {
                push(Value::Null, Value::Null, false);
            }
            for (name, p) in &shape.props {
                let types: Vec<Value> = p.types.iter().map(|t| Value::Str((*t).to_string())).collect();
                push(Value::Str(name.clone()), Value::List(types.into()), p.entities == shape.entities);
            }
        }
        out
    }
}

/// The name Neo4j's procedures have for the type a property is stored as;
/// `None` for what no property is.
fn stored_type(v: &Value) -> Option<&'static str> {
    Some(match v {
        Value::Bool(_) => "Boolean",
        Value::Int(_) => "Long",
        Value::Float(_) => "Double",
        Value::Str(_) => "String",
        Value::Point(_) => "Point",
        Value::Date(_) => "Date",
        Value::Time { .. } => "Time",
        Value::LocalTime(_) => "LocalTime",
        Value::DateTime { .. } => "DateTime",
        Value::LocalDateTime { .. } => "LocalDateTime",
        Value::Duration { .. } => "Duration",
        Value::Vector(_) => "Vector",
        Value::Matrix(_) => "Matrix",
        Value::Sparse(_) => "Sparse",
        Value::List(items) => list_type(items),
        Value::Null
        | Value::Map(_)
        | Value::Path(_)
        | Value::Node { .. }
        | Value::Rel { .. }
        | Value::Peer { .. } => return None,
    })
}

/// A list's: of its elements' where they are alike, integers beside floats
/// being floats.
fn list_type(items: &[Value]) -> &'static str {
    let kinds: BTreeSet<&'static str> = items.iter().filter_map(stored_type).collect();
    let mut kinds = kinds.into_iter();
    match (kinds.next(), kinds.next(), kinds.next()) {
        // Neo4j keeps an empty list as one of strings.
        (None | Some("String"), None, _) => "StringArray",
        (Some("Boolean"), None, _) => "BooleanArray",
        (Some("Long"), None, _) => "LongArray",
        (Some("Double"), None, _) | (Some("Double"), Some("Long"), None) => "DoubleArray",
        (Some("Point"), None, _) => "PointArray",
        (Some("Date"), None, _) => "DateArray",
        (Some("Time"), None, _) => "TimeArray",
        (Some("LocalTime"), None, _) => "LocalTimeArray",
        (Some("DateTime"), None, _) => "DateTimeArray",
        (Some("LocalDateTime"), None, _) => "LocalDateTimeArray",
        (Some("Duration"), None, _) => "DurationArray",
        _ => "AnyArray",
    }
}

/// `` :`Name` ``, as both write a label or a type.
fn quoted(name: &str) -> String {
    format!(":`{}`", name.replace('`', "``"))
}

/// Run the call `sig` names: the graph is read once, whatever the number of
/// rows it is called for, and not at all for none.
pub(crate) fn run(
    graph: &Graph,
    sig: &engram_proc::ProcedureSignature,
    bindings: &[Binding],
    where_: Option<&Expr>,
    rows: &[Row],
    params: &BTreeMap<String, Value>,
) -> Result<Vec<Row>, RunError> {
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let found = if sig.name == "db.schema.nodetypeproperties" { of_nodes(graph)? } else { of_relationships(graph)? };
    emit_procedure_rows(graph, rows, bindings, where_, params, |_| {
        Ok(found.iter().map(|r| ProcRow(r.0.clone())).collect())
    })
}

fn of_nodes(graph: &Graph) -> Result<Vec<ProcRow>, RunError> {
    let scope = crate::access::current();
    let mut shapes: Shapes<'_, Vec<String>> = Shapes::new(graph);
    // Every node is what was read, for a transaction that validates its reads.
    graph.note_label_count_read(None);
    let mut walk = IdWalk::new(graph, &graph.nodes, Vec::new(), graph.minted_end("node"));
    loop {
        crate::cancel::check()?;
        let chunk = walk.next_chunk()?;
        if chunk.is_empty() {
            break;
        }
        for id in chunk {
            let Some(Value::Node { mut labels, props, .. }) = graph.node(id)? else {
                continue;
            };
            if scope.as_ref().is_some_and(|s| !s.labels.sees(&labels)) {
                continue;
            }
            labels.sort();
            let bytes = labels.iter().map(|l| l.len() + std::mem::size_of::<String>()).sum();
            shapes.take(labels, bytes, &props)?;
        }
    }
    Ok(shapes.rows(|labels| {
        vec![
            ("nodeType", Value::Str(labels.iter().map(|l| quoted(l)).collect())),
            ("nodeLabels", Value::List(labels.iter().cloned().map(Value::Str).collect::<Vec<_>>().into())),
        ]
    }))
}

fn of_relationships(graph: &Graph) -> Result<Vec<ProcRow>, RunError> {
    let scope = crate::access::current();
    let mut shapes: Shapes<'_, String> = Shapes::new(graph);
    if graph.records_hop_reads() {
        // Every relationship is, of any type.
        graph.note_hop_type_read(&[]);
    }
    let mut walk = IdWalk::new(graph, &graph.rels, Vec::new(), graph.minted_end("rel"));
    let ends_only = BTreeSet::new();
    loop {
        crate::cancel::check()?;
        let chunk = walk.next_chunk()?;
        if chunk.is_empty() {
            break;
        }
        for id in chunk {
            // Its type and its ends first: nothing more is read of one the
            // scope does not show.
            if let Some(s) = &scope {
                let Some(ends) = graph.rel_projected(id, &ends_only)? else {
                    continue;
                };
                if !s.types.sees(std::slice::from_ref(&ends.rel_type))
                    || !graph.export_sees_node(s, ends.src)?
                    || !graph.export_sees_node(s, ends.dst)?
                {
                    continue;
                }
            }
            let Some(rel) = graph.rel(id)? else {
                continue;
            };
            // Made as `RETURN r` makes it: a property the scope denies is
            // dropped on the way out.
            let Value::Rel { rel_type, props, .. } = rel.to_value() else {
                continue;
            };
            let bytes = rel_type.len();
            shapes.take(rel_type, bytes, &props)?;
        }
    }
    Ok(shapes.rows(|rel_type| vec![("relType", Value::Str(quoted(rel_type)))]))
}
