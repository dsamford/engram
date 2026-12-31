//! A PATTERN OF ONE HOP WHOSE RELATIONSHIP HAS A VALUE SOUGHT BY A DECLARED INDEX (`MATCH ()-[r:T {p:
//! $v}]->()`, `WHERE r.p > $v`): the relationships the index names are read and offered to the
//! pattern, as [`super::RelHop`] offers one named by its id, instead of every one of the type.
//!
//! WHAT THE INDEX NAMES ARE CANDIDATES ([`crate::rel_index`]). Each is held to the pattern's types, map,
//! direction and ends and to the whole WHERE, so the rows are those of the walk: a relationship in a
//! pattern without a direction gives its two rows and a loop its one, and an end the session may not
//! see gives none.
//!
//! A path of more hops, one with a name, and a hop of a length are matched as without an index.

use std::collections::{BTreeMap, BTreeSet};

use engram_cypher::stmt::{Clause, NodePattern, PathPattern, RelPattern};
use engram_cypher::{BinOp, Expr, Value};
use engram_observe::counted;
use engram_store::IndexKey;

use super::index_page::reach;
use super::{Row, RunError, contains_opaque, eval_expr, free_vars_of, has_identity_eq, id_seek_expr, inline_index_key, prop_eq_candidates};
use crate::rel_index::KeyRange;
use crate::{Dir, Graph};

/// As many candidates are always worth reading rather than a type's every relationship; past it, an
/// eighth of the type's.
const WORTH_READING: usize = 256;

/// The most candidates there are, whatever the type's size: they are held as ids before one is read.
const MOST_READ: usize = 65_536;

/// The most candidates where an end of the hop is bound or says which node it is, whose own
/// relationships may be few.
const BESIDE_A_KNOWN_END: usize = 8;

/// What a pattern or a WHERE asks of a relationship's property.
enum Asked<'q> {
    /// That it is this value.
    One(&'q Expr),
    /// That it is one of this list.
    Each(&'q Expr),
    /// How it compares with this, or that it begins with it.
    Compared(BinOp, &'q Expr),
}

impl<'q> Asked<'q> {
    fn by(&self) -> &'q Expr {
        match self {
            Asked::One(e) | Asked::Each(e) | Asked::Compared(_, e) => e,
        }
    }
}

/// The one hop of `path` whose relationship may be sought: of named types and no length.
fn the_hop(path: &PathPattern) -> Option<(&RelPattern, &NodePattern)> {
    let [(rel, end)] = path.hops.as_slice() else {
        return None;
    };
    let plain = path.var.is_none() && path.shortest.is_none() && rel.length.is_none() && !rel.types.is_empty();
    plain.then_some((rel, end))
}

/// What is asked of the properties of `rel`, by its map and by each condition of `where_` that has to
/// hold: every relationship of a row satisfies each of them.
fn conditions<'q>(rel: &'q RelPattern, where_: Option<&'q Expr>) -> Vec<(&'q str, Asked<'q>)> {
    let mut all = Vec::new();
    if let Some(Expr::Map(entries)) = &rel.props {
        all.extend(entries.iter().map(|(p, e)| (p.as_str(), Asked::One(e))));
    }
    let Some(var) = rel.var.as_deref() else {
        return all;
    };
    fn of<'e>(e: &'e Expr, var: &str) -> Option<&'e str> {
        match e {
            Expr::Prop(base, p) if matches!(base.as_ref(), Expr::Var(v) if v == var) => Some(p.as_str()),
            _ => None,
        }
    }
    for c in where_.map(Expr::conjuncts).into_iter().flatten() {
        match c {
            Expr::In(one, list) => all.extend(of(one, var).map(|p| (p, Asked::Each(list.as_ref())))),
            Expr::Bin(op, a, b) => {
                let turned = match op {
                    BinOp::Eq => Some(BinOp::Eq),
                    BinOp::Lt => Some(BinOp::Gt),
                    BinOp::Le => Some(BinOp::Ge),
                    BinOp::Gt => Some(BinOp::Lt),
                    BinOp::Ge => Some(BinOp::Le),
                    _ => None,
                };
                let asked = |op: BinOp, e| if op == BinOp::Eq { Asked::One(e) } else { Asked::Compared(op, e) };
                if let Some(p) = of(a, var).filter(|_| turned.is_some() || *op == BinOp::StartsWith) {
                    all.push((p, asked(*op, b.as_ref())));
                } else if let (Some(p), Some(op)) = (of(b, var), turned) {
                    all.push((p, asked(op, a.as_ref())));
                }
            }
            _ => {}
        }
    }
    all
}

/// The ranges of an index that hold every value `asked` is true of, and whether one is of values with
/// no order. `None` where no range says.
fn ranges(asked: &Asked<'_>, value: &Value) -> Option<(Vec<KeyRange>, bool)> {
    let no_order = crate::unordered_key::has_no_order;
    match asked {
        Asked::One(_) => Some((Graph::equality_probes(value)?, no_order(value))),
        Asked::Each(_) => {
            let Value::List(items) = value else {
                return None;
            };
            if items.len() > MOST_READ {
                return None;
            }
            let (mut all, mut by_a_digest) = (Vec::new(), false);
            // Nothing is equal to a null.
            for v in items.iter().filter(|v| !matches!(v, Value::Null)) {
                all.extend(Graph::equality_probes(v)?);
                by_a_digest |= no_order(v);
            }
            Some((all, by_a_digest))
        }
        Asked::Compared(BinOp::StartsWith, _) => {
            let Value::Str(begins) = value else {
                return None;
            };
            // No text has this byte.
            let past = [begins.as_bytes(), &[0xFF]].concat();
            Some((vec![(IndexKey::Str(begins.as_bytes().to_vec()), IndexKey::Str(past))], false))
        }
        Asked::Compared(op, _) => Some((reach(*op, &Graph::index_key_of(value)?), false)),
    }
}

/// Whether a declared index over each of `types` has `prop` first, that the session may know of.
fn is_declared(graph: &Graph, types: &[String], prop: &str) -> Result<bool, RunError> {
    let declared = graph.hint_catalogue()?;
    Ok(types.iter().all(|ty| declared.is_over_relationships(ty, prop))
        && crate::access::sees_schema(true, types, std::slice::from_ref(&prop.to_string())))
}

/// How many relationships there are of `types`, where they are enough for an index to be made: as few
/// as a label's that are read whole are read whole.
fn of_types(graph: &Graph, types: &[String]) -> Option<usize> {
    let n = graph.count_hop(&[], Dir::Out, types, &[]).ok()?;
    (n >= crate::PROPERTY_SEEK_MIN_LABEL).then(|| usize::try_from(n).unwrap_or(usize::MAX))
}

/// Whether an end of the hop of `path` is bound before it, by what `is_known` says of its name, or says
/// which node it is: the walk reads the relationships of that node alone.
fn has_a_known_end(path: &PathPattern, end: &NodePattern, where_: Option<&Expr>, is_known: &dyn Fn(&str) -> bool) -> bool {
    [&path.start, end].into_iter().any(|node| {
        let by_name = |v: &String| {
            is_known(v)
                || !prop_eq_candidates(where_, v).is_empty()
                || where_.is_some_and(|w| has_identity_eq(w) && id_seek_expr(Some(w), v).is_some())
        };
        inline_index_key(node).is_some() || node.var.as_ref().is_some_and(by_name)
    })
}

/// The relationships a declared index names for the hop of `path` under `row`, where they are few
/// enough to be read. `is_known`: whether a node by this name is bound before the path.
fn named(
    graph: &Graph,
    path: &PathPattern,
    where_: Option<&Expr>,
    row: &Row,
    params: &BTreeMap<String, Value>,
    is_known: &dyn Fn(&str) -> bool,
) -> Result<Option<Vec<u64>>, RunError> {
    let Some((rel, end)) = the_hop(path) else {
        return Ok(None);
    };
    if !graph.relationship_indexes_enabled() || !graph.property_seek_enabled() || rel.var.as_deref().is_some_and(|v| row.contains_key(v)) {
        return Ok(None);
    }
    // An end bound to what is no node: the matcher says what is wrong with it.
    let is_no_node = |node: &NodePattern| {
        node.var.as_ref().and_then(|v| row.get(v)).is_some_and(|bound| !matches!(bound, Value::Node { .. }))
    };
    let asked = conditions(rel, where_);
    if asked.is_empty() || is_no_node(&path.start) || is_no_node(end) {
        return Ok(None);
    }
    let known_end = has_a_known_end(path, end, where_, is_known);
    // The walk registers that end's relationships for the commit; a seek would have to register every one
    // of the types, and be refused for a write to any.
    if known_end && graph.validates_reads() {
        return Ok(None);
    }
    let mut most = None;
    let mut best: Option<Vec<u64>> = None;
    for (prop, asked) in &asked {
        let by = asked.by();
        let mut reads = Vec::new();
        free_vars_of(by, &mut reads);
        if !reads.iter().all(|v| row.contains_key(v)) || contains_opaque(by) || by.calls_nondeterministic() {
            continue;
        }
        if !is_declared(graph, &rel.types, prop)? {
            continue;
        }
        // One that can't be told raises where the pattern or the WHERE is asked of a relationship.
        let Some((ranges, by_a_digest)) = eval_expr(graph, by, row, params).ok().and_then(|value| ranges(asked, &value)) else {
            continue;
        };
        let most = match most {
            Some(most) => most,
            None => {
                let Some(n) = of_types(graph, &rel.types) else {
                    return Ok(None);
                };
                let is = if known_end { BESIDE_A_KNOWN_END } else { (n / 8).clamp(WORTH_READING, MOST_READ) };
                *most.insert(is)
            }
        };
        // One node's own relationships are read sooner than an index over the whole type is made.
        if known_end && !graph.is_sought_by_an_index(&rel.types, prop, false)? {
            continue;
        }
        let mut ids: BTreeSet<u64> = BTreeSet::new();
        let mut every_type = true;
        for ty in rel.types.iter().collect::<BTreeSet<_>>() {
            match graph.rels_by_value(ty, prop, &ranges, by_a_digest, most)? {
                Some(of_it) => ids.extend(of_it),
                None => {
                    every_type = false;
                    break;
                }
            }
        }
        if every_type && best.as_ref().is_none_or(|b| ids.len() < b.len()) {
            best = Some(ids.into_iter().collect());
        }
    }
    Ok(best)
}

/// THE RELATIONSHIPS THE HOP OF `path` CAN BE MADE OF under `row`, by a declared index: every one that
/// gives a row, and others. `None` where the path is matched as without one.
///
/// A transaction that validates what it reads has every relationship of the types registered, as the
/// walk of them registers it ([`Graph::note_rels_whole`]): one that comes to hold the value beside it
/// refuses its commit.
pub(super) fn sought_rels(
    graph: &Graph,
    path: &PathPattern,
    where_: Option<&Expr>,
    row: &Row,
    params: &BTreeMap<String, Value>,
) -> Result<Option<Vec<u64>>, RunError> {
    let Some(ids) = named(graph, path, where_, row, params, &|v| row.contains_key(v))? else {
        return Ok(None);
    };
    if graph.validates_reads() && !graph.note_rels_whole(&path.hops[0].0.types)? {
        return Ok(None);
    }
    counted!("interp.relationships sought by a declared index");
    counted!("interp.relationships read that a declared index named", ids.len() as u64);
    Ok(Some(ids))
}

/// Whether the one hop of `clause` is one [`sought_rels`] is to seek under `row`: a columnar stage
/// reads every relationship of its types, and leaves it to the matcher.
pub(crate) fn is_sought_for(graph: &Graph, clause: &Clause, row: &Row, params: &BTreeMap<String, Value>) -> Result<bool, RunError> {
    let Clause::Match { pattern, where_, .. } = clause else {
        return Ok(false);
    };
    let [path] = pattern.paths.as_slice() else {
        return Ok(false);
    };
    Ok(named(graph, path, where_.as_ref(), row, params, &|v| row.contains_key(v))?.is_some())
}

/// Whether a hop of `q` is one [`sought_rels`] is to seek: the columnar recognisers read every
/// relationship of its types, and leave the statement to the matcher. `clauses`, those of `q`.
pub(super) fn leads(graph: &Graph, clauses: &[Clause], params: &BTreeMap<String, Value>) -> Result<bool, RunError> {
    let mut before: BTreeSet<&str> = BTreeSet::new();
    for clause in clauses {
        let Clause::Match { pattern, where_, .. } = clause else {
            continue;
        };
        let names = |path: &'_ PathPattern| -> Vec<String> {
            path.hops.iter().filter_map(|(_, n)| n.var.clone()).chain(path.start.var.clone()).collect()
        };
        for (i, path) in pattern.paths.iter().enumerate() {
            let Some((rel, end)) = the_hop(path) else {
                continue;
            };
            let beside = |v: &str| {
                before.contains(v)
                    || pattern.paths.iter().enumerate().any(|(j, other)| j != i && names(other).iter().any(|name| name == v))
            };
            if named(graph, path, where_.as_ref(), &Row::default(), params, &beside)?.is_some() {
                return Ok(true);
            }
            // An equality with what a row before it says is sought a row at a time.
            let own: Vec<String> = names(path).into_iter().chain(rel.var.clone()).collect();
            if own.iter().any(|v| beside(v)) {
                continue;
            }
            for (prop, asked) in conditions(rel, where_.as_ref()) {
                let mut reads = Vec::new();
                free_vars_of(asked.by(), &mut reads);
                // Nor by a value `named` does not seek by.
                let of_a_row = !reads.is_empty()
                    && !reads.iter().any(|v| own.contains(v))
                    && !contains_opaque(asked.by())
                    && !matches!(asked, Asked::Compared(..));
                if of_a_row
                    && graph.relationship_indexes_enabled()
                    && graph.property_seek_enabled()
                    && graph.view_ts().is_none()
                    && is_declared(graph, &rel.types, prop)?
                    && of_types(graph, &rel.types).is_some()
                    && graph.is_sought_by_an_index(&rel.types, prop, !has_a_known_end(path, end, where_.as_ref(), &beside))?
                {
                    return Ok(true);
                }
            }
        }
        for path in &pattern.paths {
            before.extend(path.start.var.as_deref());
            before.extend(path.hops.iter().filter_map(|(_, n)| n.var.as_deref()));
        }
    }
    Ok(false)
}
