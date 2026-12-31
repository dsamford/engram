//! `db.schema.visualization()`: a picture of the graph's schema, one node for
//! each label in use and one relationship for each way a type runs between two
//! of them. They are in no graph: `engram_cypher::made_up` says what they are
//! and how each is kept from being taken for a stored one.
//!
//! As in Neo4j, a type runs from every label a node it starts at has to every
//! label a node it ends at has, whether or not one relationship of it joins
//! those two.
//!
//! # What a session is told
//!
//! What it could find by `MATCH`, and nothing more, as `schema_properties` is:
//! the catalogue declares the call
//! [`AsReturned`](engram_proc::PropertyReads::AsReturned), so what is counted is
//! held to the scope here. A label is in use where a node the scope shows has
//! it, and a relationship counts where the scope shows its type and both its
//! ends. The indexes and constraints written on a node are those `SHOW INDEXES`
//! and `SHOW CONSTRAINTS` list to the session. Nothing of a property's value is
//! read, and an id is made of the names it stands for alone.
//!
//! # What it costs
//!
//! Every relationship is read once, its type and its ends alone, and the labels
//! of its ends; to a session that sees some labels only, every node's labels
//! too. A stop is heard at each chunk of ids and at each row of the picture.
//! What is held is charged as it comes: the labels of the ends met lately, the
//! labels each type runs between, and the picture.

use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;
use std::sync::Arc;

use engram_cypher::ast::Expr;
use engram_cypher::{Value, made_up};

use crate::access::AccessScope;
use crate::export::IdWalk;
use crate::interp::Row;
use crate::procbind::{Binding, ProcRow, emit_procedure_rows};
use crate::stmt_memory::Charge;
use crate::{Graph, RunError};

/// What one entry is charged besides its names.
const ENTRY_BYTES: usize = 128;

/// What a made-up node or relationship is charged besides its names: its value,
/// and the map of its properties.
const ENTITY_BYTES: usize = 640;

/// How many nodes' labels are kept at hand: the ends of relationships recur.
const NEAR_NODES: usize = 8_192;

/// A node's labels, or `None` of one that is gone or hidden.
type Labels = Option<Rc<Vec<String>>>;

/// The labels a type's relationships start at and end at.
#[derive(Default)]
struct Ends {
    from: BTreeSet<String>,
    to: BTreeSet<String>,
}

struct Reader<'g> {
    graph: &'g Graph,
    scope: Option<Arc<AccessScope>>,
    near: BTreeMap<u64, Labels>,
    near_bytes: usize,
    bytes: usize,
    held: Charge,
}

impl Reader<'_> {
    /// Charge an entry of `bytes`.
    fn grow(&mut self, bytes: usize) -> Result<(), RunError> {
        self.bytes = self.bytes.saturating_add(bytes);
        self.settle()
    }

    fn settle(&mut self) -> Result<(), RunError> {
        self.held.set(self.bytes.saturating_add(self.near_bytes) as u64)
    }

    /// The labels of node `id`, where the session sees it.
    fn labels_of(&mut self, id: u64) -> Result<Labels, RunError> {
        if let Some(known) = self.near.get(&id) {
            return Ok(known.clone());
        }
        let labels = match self.graph.node_projected(id, &BTreeSet::new())? {
            Some(Value::Node { labels, .. }) if self.scope.as_ref().is_none_or(|s| s.labels.sees(&labels)) => {
                Some(Rc::new(labels))
            }
            _ => None,
        };
        if self.near.len() >= NEAR_NODES {
            self.near.clear();
            self.near_bytes = 0;
        }
        let names: usize = labels.iter().flat_map(|l| l.iter()).map(|l| l.len() + std::mem::size_of::<String>()).sum();
        self.near_bytes += ENTRY_BYTES + names;
        self.near.insert(id, labels.clone());
        self.settle()?;
        Ok(labels)
    }

    /// The labels in use, among the nodes the session sees.
    fn labels_in_use(&mut self) -> Result<BTreeSet<String>, RunError> {
        let graph = self.graph;
        // Which labels each node has is what was read, for a transaction that
        // validates its reads: another's first node of a label, made or given
        // it, would have been told of.
        graph.note_every_label_read();
        let mut found = BTreeSet::new();
        if self.scope.as_ref().is_none_or(|s| s.labels.is_all()) {
            for (label, _) in graph.label_histogram()? {
                self.grow(ENTRY_BYTES + label.len())?;
                found.insert(label);
            }
            return Ok(found);
        }
        let mut walk = IdWalk::new(graph, &graph.nodes, Vec::new(), graph.minted_end("node"));
        loop {
            crate::cancel::check()?;
            let chunk = walk.next_chunk()?;
            if chunk.is_empty() {
                return Ok(found);
            }
            for id in chunk {
                let Some(labels) = self.labels_of(id)? else {
                    continue;
                };
                for label in labels.iter().filter(|l| !found.contains(*l)).cloned().collect::<Vec<_>>() {
                    self.grow(ENTRY_BYTES + label.len())?;
                    found.insert(label);
                }
            }
        }
    }

    /// The labels each type runs between, among the relationships the session
    /// sees.
    fn types_in_use(&mut self) -> Result<BTreeMap<String, Ends>, RunError> {
        let graph = self.graph;
        if graph.records_hop_reads() {
            // Every relationship is, of any type.
            graph.note_hop_type_read(&[]);
        }
        let mut types: BTreeMap<String, Ends> = BTreeMap::new();
        let ends_only = BTreeSet::new();
        let mut walk = IdWalk::new(graph, &graph.rels, Vec::new(), graph.minted_end("rel"));
        loop {
            crate::cancel::check()?;
            let chunk = walk.next_chunk()?;
            if chunk.is_empty() {
                return Ok(types);
            }
            for id in chunk {
                let Some(rel) = graph.rel_projected(id, &ends_only)? else {
                    continue;
                };
                if self.scope.as_ref().is_some_and(|s| !s.types.sees(std::slice::from_ref(&rel.rel_type))) {
                    continue;
                }
                // Both ends, or it is as if it were not there.
                let (Some(from), Some(to)) = (self.labels_of(rel.src)?, self.labels_of(rel.dst)?) else {
                    continue;
                };
                let ends = types.entry(rel.rel_type).or_default();
                let mut new = 0;
                for (labels, met) in [(&from, &mut ends.from), (&to, &mut ends.to)] {
                    for label in labels.iter() {
                        if !met.contains(label) {
                            new += ENTRY_BYTES + label.len();
                            met.insert(label.clone());
                        }
                    }
                }
                if new > 0 {
                    self.grow(new)?;
                }
            }
        }
    }
}

/// What is declared of each label's nodes, as the session may see it.
#[derive(Default)]
struct Declared {
    /// The properties of each index no constraint owns, joined by commas.
    indexes: BTreeMap<String, Vec<Value>>,
    /// Each constraint, as Neo4j writes one.
    constraints: BTreeMap<String, Vec<Value>>,
}

impl Declared {
    fn read(graph: &Graph) -> Result<Declared, RunError> {
        let mut out = Declared::default();
        for row in graph.show_schema("INDEXES", None, false)?.1 {
            // By their places in `show_columns::OF_INDEXES`: what each is over, and no owner.
            let [_, _, _, _, _, Value::Str(entity), Value::List(labels), Value::List(props), _, Value::Null, ..] =
                row.as_slice()
            else {
                continue;
            };
            if entity != "NODE" {
                continue;
            }
            let texts = |vs: &[Value]| -> Vec<String> {
                vs.iter()
                    .filter_map(|v| match v {
                        Value::Str(s) => Some(s.clone()),
                        _ => None,
                    })
                    .collect()
            };
            let joined = texts(props).join(",");
            for label in texts(labels) {
                out.indexes.entry(label).or_default().push(Value::Str(joined.clone()));
            }
        }
        for (on_relationships, label, text) in graph.constraints_in_words()? {
            if !on_relationships {
                out.constraints.entry(label).or_default().push(Value::Str(text));
            }
        }
        Ok(out)
    }

    /// What the lists on `label`'s node hold, in bytes.
    fn bytes(&self, label: &str) -> usize {
        let texts = self.indexes.get(label).into_iter().chain(self.constraints.get(label)).flatten();
        texts
            .map(|v| match v {
                Value::Str(s) => std::mem::size_of::<Value>() + s.len(),
                _ => std::mem::size_of::<Value>(),
            })
            .sum()
    }

    /// The node that stands for `label`.
    fn node(&self, id: u64, label: &str) -> Value {
        let listed = |of: &BTreeMap<String, Vec<Value>>| Value::List(of.get(label).cloned().unwrap_or_default().into());
        let props = BTreeMap::from([
            ("name".to_string(), Value::Str(label.to_string())),
            ("indexes".to_string(), listed(&self.indexes)),
            ("constraints".to_string(), listed(&self.constraints)),
        ]);
        made_up::node(id, label, props)
    }
}

/// What a label's node is named for its id, before the label.
const NODE: &str = "node";

/// The id of what `names` name, none of `taken`.
fn id_of(names: &[&str], taken: &mut BTreeSet<u64>) -> u64 {
    let mut again = 0;
    loop {
        let id = made_up::id(names, again);
        if taken.insert(id) {
            return id;
        }
        again += 1;
    }
}

/// The picture: its nodes and its relationships, each in the order of names.
fn picture(graph: &Graph) -> Result<(Vec<Value>, Vec<Value>), RunError> {
    let mut reader = Reader {
        graph,
        scope: crate::access::current(),
        near: BTreeMap::new(),
        near_bytes: 0,
        bytes: 0,
        held: Charge::new(),
    };
    let mut labels = reader.labels_in_use()?;
    let types = reader.types_in_use()?;
    // One an end was found to have since the labels were read is in use too.
    for ends in types.values() {
        labels.extend(ends.from.iter().chain(&ends.to).cloned());
    }
    reader.near.clear();
    reader.near_bytes = 0;

    let declared = Declared::read(graph)?;
    let mut taken = BTreeSet::new();
    let mut ids: BTreeMap<&str, u64> = BTreeMap::new();
    let mut nodes = Vec::with_capacity(labels.len());
    let mut by_id: BTreeMap<u64, Value> = BTreeMap::new();
    let mut node_bytes = 0;
    for label in &labels {
        let bytes = ENTITY_BYTES + 3 * label.len() + declared.bytes(label);
        reader.grow(bytes)?;
        node_bytes += bytes;
        let id = id_of(&[NODE, label], &mut taken);
        ids.insert(label, id);
        let node = declared.node(id, label);
        by_id.insert(id, node.clone());
        nodes.push(node);
    }

    let mut taken = BTreeSet::new();
    let mut rels = Vec::new();
    for (rel_type, ends) in &types {
        for from in &ends.from {
            crate::cancel::check()?;
            for to in &ends.to {
                reader.grow(ENTITY_BYTES + 2 * rel_type.len())?;
                let (Some(src), Some(dst)) = (ids.get(from.as_str()), ids.get(to.as_str())) else {
                    continue;
                };
                let id = id_of(&["relationship", rel_type, from, to], &mut taken);
                let props = BTreeMap::from([("name".to_string(), Value::Str(rel_type.clone()))]);
                rels.push(made_up::relationship(id, *src, *dst, rel_type, props));
            }
        }
    }
    let mut held = Charge::new();
    if !rels.is_empty() && held.hold_for_a_memo(node_bytes as u64) {
        crate::interp::keep_the_picture(by_id, held);
    }
    Ok((nodes, rels))
}

/// Run the call: the graph is read once, whatever the number of rows it is
/// called for, and not at all for none.
pub(crate) fn run(
    graph: &Graph,
    bindings: &[Binding],
    where_: Option<&Expr>,
    rows: &[Row],
    params: &BTreeMap<String, Value>,
) -> Result<Vec<Row>, RunError> {
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let (nodes, rels) = picture(graph)?;
    let (nodes, rels) = (Value::List(nodes.into()), Value::List(rels.into()));
    emit_procedure_rows(graph, rows, bindings, where_, params, |_| {
        Ok(vec![ProcRow(vec![("nodes", nodes.clone()), ("relationships", rels.clone())])])
    })
}

/// The picture's node whose id is `id`, for `startNode` and `endNode` of one of
/// its relationships: as the statement was shown it, where its thread keeps it,
/// else made again; null where no label the session may be told of has it.
pub(crate) fn node_of(graph: &Graph, id: u64) -> Result<Value, RunError> {
    if let Some(shown) = crate::interp::node_of_the_picture(id) {
        return Ok(shown);
    }
    let scope = crate::access::current();
    let hidden = |l: &str| scope.as_ref().is_some_and(|s| s.labels.hidden.contains(l));
    let label = graph.label_names_in_store().into_iter().find(|l| made_up::id(&[NODE, l], 0) == id && !hidden(l));
    match label {
        Some(label) => Ok(Declared::read(graph)?.node(id, &label)),
        None => Ok(Value::Null),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Visibility, with_access};
    use engram_key::{Namespace, Realm};
    use engram_store::Store;

    /// A relationship a session is answered has ends it sees, so what an end's
    /// id names is asked here of an id it was not answered.
    #[test]
    fn an_end_names_no_label_the_session_may_not_see() {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        let made = engram_cypher::parse_statement("CREATE (:Boat), (:Tug)").expect("parses");
        crate::run_query(&g, &made, BTreeMap::new()).expect("made");
        let id = made_up::id(&[NODE, "Tug"], 0);
        assert_ne!(node_of(&g, id).expect("read"), Value::Null, "the control: the label is there");
        let scope = AccessScope {
            labels: Visibility { only: None, hidden: BTreeSet::from(["Tug".to_string()]) },
            ..AccessScope::default()
        };
        let told = with_access(Some(Arc::new(scope)), || node_of(&g, id)).expect("read");
        assert_eq!(told, Value::Null, "an end names a hidden label");
    }
}
