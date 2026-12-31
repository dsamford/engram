//! A MATCH OF NODES NEAR A PLACE, or in a box, or at one point, where a point index is declared: the
//! nodes the index names are bound first, and the statement runs over them as it is written.
//!
//! `point.distance(n.p, $c) < $r`, `<=` and both turned round, `point.withinBBox(n.p, $a, $b)`, and
//! `n.p = $c`: conditions of the first MATCH that every row of it satisfies, of a node with a declared
//! label; and of a later MATCH whose place an earlier clause gave ([`starts_later`]). What the index
//! names are candidates ([`crate::point_index`]). Each is a row with the node in
//! its name, and to a pattern a name that is bound is the node it is held to: its labels, its map and
//! the whole WHERE are asked of it, as of any other. The rows are those of the label's walk, in its
//! order, which is that of the ids.
//!
//! Not in a transaction that validates what it reads, which `run_single` asks first: a node that comes
//! to lie in the box beside it would refuse nothing, where the walk of the label registers it.

use std::collections::{BTreeMap, BTreeSet};

use engram_cypher::stmt::{Clause, NodePattern, Pattern, Projection, SingleQuery};
use engram_cypher::{BinOp, Expr, Value};
use engram_observe::counted;

use super::{
    Projected, Row, RunError, clause_mentions, contains_opaque, eval_expr, free_vars_of, has_identity_eq, held_check, id_seek_expr,
    inline_index_key, mat_node, prop_eq_candidates, run_single, with_is_breaker,
};
use crate::point_index::{Area, of_a_box, of_a_reach};
use crate::schema::HintCatalogue;
use crate::{Graph, stmt_memory};

/// As many candidates are always worth reading rather than a label's every node; past it, an eighth of
/// the label's.
const WORTH_READING: usize = 256;

/// The most candidates there are, whatever the label's size.
const MOST_READ: usize = 65_536;

/// The most rows of the clauses before a MATCH that its nodes are sought for, each row's by themselves.
const FEW_ROWS: usize = 64;

/// What a condition asks of a node's point.
enum Asked<'q> {
    /// That it is this one.
    At(&'q Expr),
    /// That it is in the box between these.
    Between(&'q Expr, &'q Expr),
    /// That it is no further from the first than the second.
    Near(&'q Expr, &'q Expr),
}

impl Asked<'_> {
    /// Whether it asks one thing of every node: it reads nothing but the names `is_known` says are bound.
    fn is_constant(&self, is_known: &dyn Fn(&str) -> bool) -> bool {
        let one = |e: &Expr| {
            let mut free = Vec::new();
            free_vars_of(e, &mut free);
            free.iter().all(|v| is_known(v)) && !contains_opaque(e) && !e.calls_nondeterministic()
        };
        match self {
            Asked::At(e) => one(e),
            Asked::Between(a, b) | Asked::Near(a, b) => one(a) && one(b),
        }
    }

    /// The boxes that hold every point it is true of; `None` where none says, or a value of it is none
    /// that can be asked: whoever asks it of a node raises what is wrong with it.
    fn areas(&self, value: &dyn Fn(&Expr) -> Option<Value>) -> Option<Vec<Area>> {
        let point = |e: &Expr| match value(e)? {
            Value::Point(p) => Some(p),
            _ => None,
        };
        match self {
            Asked::At(e) => {
                let p = point(e)?;
                Some(vec![Area { of: p.srid(), x: (p.x(), p.x()), y: (p.y(), p.y()) }])
            }
            Asked::Between(low, high) => of_a_box(&point(low)?, &point(high)?),
            Asked::Near(from, reach) => {
                let reach = match value(reach)? {
                    Value::Int(i) => i as f64,
                    Value::Float(f) => f,
                    _ => return None,
                };
                of_a_reach(&point(from)?, reach)
            }
        }
    }
}

/// The property `e` is of the variable `var`, if it is one.
fn of<'e>(e: &'e Expr, var: &str) -> Option<&'e str> {
    match e {
        Expr::Prop(base, p) if matches!(base.as_ref(), Expr::Var(v) if v == var) => Some(p.as_str()),
        _ => None,
    }
}

/// The property of `var` whose distance `e` is, and from where.
fn distance_of<'e>(e: &'e Expr, var: &str) -> Option<(&'e str, &'e Expr)> {
    let Expr::Call { name, args, .. } = e else {
        return None;
    };
    let [a, b] = args.as_slice() else {
        return None;
    };
    if !name.eq_ignore_ascii_case("point.distance") {
        return None;
    }
    of(a, var).map(|p| (p, b)).or_else(|| of(b, var).map(|p| (p, a)))
}

/// What is asked of the points of `node`, named `var`, by its map and by each condition that has to hold.
fn conditions<'q>(node: &'q NodePattern, var: &str, where_: Option<&'q Expr>) -> Vec<(&'q str, Asked<'q>)> {
    let mut all = Vec::new();
    if let Some(Expr::Map(entries)) = &node.props {
        all.extend(entries.iter().map(|(p, e)| (p.as_str(), Asked::At(e))));
    }
    for c in where_.map(Expr::conjuncts).into_iter().flatten() {
        match c {
            Expr::Call { name, args, .. } if name.eq_ignore_ascii_case("point.withinbbox") => {
                if let [p, low, high] = args.as_slice() {
                    all.extend(of(p, var).map(|p| (p, Asked::Between(low, high))));
                }
            }
            Expr::Bin(op, a, b) => {
                let (a, b) = match op {
                    BinOp::Gt | BinOp::Ge => (b.as_ref(), a.as_ref()),
                    _ => (a.as_ref(), b.as_ref()),
                };
                match op {
                    BinOp::Eq => {
                        all.extend(of(a, var).map(|p| (p, Asked::At(b))));
                        all.extend(of(b, var).map(|p| (p, Asked::At(a))));
                    }
                    BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
                        all.extend(distance_of(a, var).map(|(p, from)| (p, Asked::Near(from, b))));
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
    all
}

/// A condition of the first MATCH: the node it is of, the node's name, the property, what is asked.
struct Condition<'q> {
    node: &'q NodePattern,
    var: &'q str,
    prop: &'q str,
    asked: Asked<'q>,
}

/// Every node of `pattern`, as often as it is written.
fn nodes_of(pattern: &Pattern) -> Vec<&NodePattern> {
    pattern.paths.iter().flat_map(|path| std::iter::once(&path.start).chain(path.hops.iter().map(|(_, node)| node))).collect()
}

/// What is asked of the points of each labelled node of `nodes` that has a name.
fn asked_of<'q>(nodes: &[&'q NodePattern], where_: Option<&'q Expr>) -> Vec<Condition<'q>> {
    let mut asked = Vec::new();
    for &node in nodes {
        if let Some(var) = node.var.as_deref().filter(|_| !node.labels.is_empty()) {
            asked.extend(conditions(node, var, where_).into_iter().map(|(prop, asked)| Condition { node, var, prop, asked }));
        }
    }
    asked
}

/// The declared point index over a label of `c`'s node and its property, that the session may know of:
/// by the label.
fn declared_for<'q>(declared: &HintCatalogue, c: &Condition<'q>) -> Option<&'q String> {
    c.node.labels.iter().find(|label| {
        declared.is_point(label, c.prop)
            && crate::access::sees_schema(false, std::slice::from_ref(*label), std::slice::from_ref(&c.prop.to_string()))
    })
}

/// The rows `q` is to run over in place of `seed`, a node of its first MATCH bound in each to one a
/// point index names, and what they are charged; `None` where it runs as it is.
pub(super) fn starts(
    graph: &Graph,
    q: &SingleQuery,
    params: &BTreeMap<String, Value>,
    seed: &Row,
) -> Result<Option<(Vec<Row>, stmt_memory::Charge)>, RunError> {
    match q.clauses.first() {
        Some(Clause::Match { optional: false, pattern, where_ }) => bound(graph, pattern, where_.as_ref(), params, std::slice::from_ref(seed)),
        _ => Ok(None),
    }
}

/// What is left to run, its rows, and what they are charged.
type Later = (SingleQuery, Vec<Row>, stmt_memory::Charge);

/// A PLACE FROM AN EARLIER CLAUSE (`WITH point({..}) AS here MATCH (n:Shop) WHERE point.distance(n.at,
/// here) < 500`, `UNWIND $places AS here MATCH ..`, `MATCH (h:Hotel {id: $id}) MATCH (n:Shop) WHERE ..
/// h.at ..`): what stands before that MATCH is run alone, the MATCH and the rest over its rows, and in
/// each the nodes are sought by the place it has. `None` where `q`, which writes nothing, runs as it is.
///
/// FOR A FEW ROWS ALONE, and the clauses before are asked for one more than that at most: past it they
/// have been run for nothing, and as little of them as that. So a WITH that sorts, groups or skips has
/// to say itself that it leaves few.
pub(super) fn starts_later(
    graph: &Graph,
    q: &SingleQuery,
    params: &BTreeMap<String, Value>,
    seed: &Row,
) -> Result<Option<Later>, RunError> {
    let mut before: BTreeSet<String> = seed.keys().cloned().collect();
    let mut found = None;
    if !graph.property_seek_enabled() || graph.in_txn_with_writes() {
        return Ok(None);
    }
    for (i, clause) in q.clauses.iter().enumerate() {
        if let (1.., Clause::Match { optional: false, pattern, where_ }) = (i, clause) {
            let nodes = nodes_of(pattern);
            let asked = asked_of(&nodes, where_.as_ref());
            // A node that may be bound already begins the pattern better, or is the one asked.
            let is_new = !nodes.iter().any(|n| n.var.as_ref().is_some_and(|v| before.contains(v)));
            if is_new && !asked.is_empty() {
                let declared = graph.hint_catalogue()?;
                for c in &asked {
                    let Some(label) = declared_for(&declared, c).filter(|_| c.asked.is_constant(&|v| before.contains(v))) else {
                        continue;
                    };
                    // Cut for nothing where no index will be asked: what is left is read by no column.
                    let members = graph.count_label_nodes(label);
                    if members >= crate::PROPERTY_SEEK_MIN_LABEL && graph.has_a_point_index(c.prop)? {
                        found = Some((i, pattern, where_.as_ref()));
                        break;
                    }
                }
                if found.is_some() {
                    break;
                }
            }
        }
        match clause {
            Clause::With { proj, .. } => before.extend(proj.items.iter().filter_map(|item| item.alias.clone())),
            Clause::Unwind { alias, .. } => {
                before.insert(alias.clone());
            }
            _ => {}
        }
        match clause_mentions(clause) {
            Some(names) => before.extend(names),
            None => return Ok(None),
        }
    }
    let Some((at, pattern, where_)) = found else {
        return Ok(None);
    };
    // The clauses before are run apart, and again where that comes to nothing: not where they ask for an embedding.
    if q.clauses[..at].iter().any(|c| c.effects().asks_a_provider()) {
        return Ok(None);
    }
    let one_more = Some(Expr::Int(FEW_ROWS as i64 + 1));
    let mut head = q.clauses[..at].to_vec();
    match head.last() {
        Some(Clause::With { proj, where_: None }) if !proj.star => {
            let mut proj = proj.clone();
            match proj.limit.as_ref().map(|limit| eval_expr(graph, limit, seed, params)) {
                Some(Ok(Value::Int(n))) if (0..=FEW_ROWS as i64).contains(&n) => {}
                None if !with_is_breaker(&proj) => proj.limit = one_more,
                _ => return Ok(None),
            }
            head.pop();
            head.push(Clause::Return { proj });
        }
        Some(last) => {
            // Everything there is, of which there has to be something.
            let has_a_name = match last {
                Clause::Unwind { .. } => true,
                Clause::Match { pattern, .. } => nodes_of(pattern).iter().any(|n| n.var.is_some()),
                _ => false,
            };
            if !has_a_name {
                return Ok(None);
            }
            head.push(Clause::Return {
                proj: Projection { distinct: false, star: true, items: Vec::new(), order: Vec::new(), skip: None, limit: one_more },
            });
        }
        None => return Ok(None),
    }
    // What fails here may be of a row the whole never comes to: the statement as it is written says so.
    let Ok(rows) = run_single(graph, &SingleQuery { clauses: head }, params, vec![seed.clone()]) else {
        return Ok(None);
    };
    if rows.rows.is_empty() || rows.rows.len() > FEW_ROWS {
        return Ok(None);
    }
    let rows = Projected { columns: rows.columns, rows: rows.rows }.into_rows()?;
    counted!("interp.the clauses before a place that is sought were run apart");
    let rest = SingleQuery { clauses: q.clauses[at..].to_vec() };
    if let Some((rows, held)) = bound(graph, pattern, where_, params, &rows)? {
        return Ok(Some((rest, rows, held)));
    }
    let mut held = stmt_memory::Charge::new();
    held.set(stmt_memory::rows_bytes(&rows))?;
    Ok(Some((rest, rows, held)))
}

/// `seeds`, each once for every node a point index names under it for one name of `pattern`, the same
/// for all, with the node in that name. `None` where for one of them none does.
fn bound(
    graph: &Graph,
    pattern: &Pattern,
    where_: Option<&Expr>,
    params: &BTreeMap<String, Value>,
    seeds: &[Row],
) -> Result<Option<(Vec<Row>, stmt_memory::Charge)>, RunError> {
    let mut named: Vec<(&Row, &str, Vec<u64>)> = Vec::new();
    let mut all = 0;
    for seed in seeds {
        let Some((var, ids)) = sought(graph, pattern, where_, params, seed)? else {
            return Ok(None);
        };
        all += ids.len();
        if all > MOST_READ || named.first().is_some_and(|(_, first, _)| *first != var) {
            return Ok(None);
        }
        named.push((seed, var, ids));
    }
    counted!("interp.nodes sought by a point index", named.len() as u64);
    counted!("interp.nodes read that a point index named", all as u64);
    let mut held = stmt_memory::Charge::new();
    let mut rows: Vec<Row> = Vec::new();
    let mut read = 0u32;
    for (seed, var, ids) in &named {
        for &id in ids {
            if crate::cancel::every(read) {
                crate::cancel::check()?;
            }
            read += 1;
            // Gone since, or not the session's to see.
            let Some(node) = mat_node(graph, id, None)? else {
                continue;
            };
            let mut row = (*seed).clone();
            row.insert(var.to_string(), node);
            rows.push(row);
            held_check(graph, &mut held, rows.len(), || rows.last().map_or(0, stmt_memory::row_bytes))?;
        }
    }
    // To a pattern a name bound to nothing is a node that is not there.
    if let (true, Some((seed, var, _))) = (rows.is_empty(), named.first()) {
        let mut none = (*seed).clone();
        none.insert(var.to_string(), Value::Null);
        rows.push(none);
    }
    Ok(Some((rows, held)))
}

/// The nodes a point index names for one of `pattern`'s under `seed`, by the index that names the
/// fewest, and that node's name. `None` where none does, or none is worth it.
fn sought<'q>(
    graph: &Graph,
    pattern: &'q Pattern,
    where_: Option<&'q Expr>,
    params: &BTreeMap<String, Value>,
    seed: &Row,
) -> Result<Option<(&'q str, Vec<u64>)>, RunError> {
    let nodes = nodes_of(pattern);
    let asked = asked_of(&nodes, where_);
    if asked.is_empty() || !graph.property_seek_enabled() || graph.in_txn_with_writes() {
        return Ok(None);
    }
    let declared = graph.hint_catalogue()?;
    let value = |e: &Expr| eval_expr(graph, e, seed, params).ok();
    let mut best: Option<(&str, Vec<u64>)> = None;
    for c in &asked {
        let Some(label) = declared_for(&declared, c).filter(|_| c.asked.is_constant(&|v| seed.contains_key(v))) else {
            continue;
        };
        let members = graph.count_label_nodes(label);
        if members < crate::PROPERTY_SEEK_MIN_LABEL {
            continue;
        }
        let Some(areas) = c.asked.areas(&value) else {
            continue;
        };
        let most = (usize::try_from(members).unwrap_or(usize::MAX) / 8).clamp(WORTH_READING, MOST_READ);
        if let Some(ids) = graph.nodes_in(c.prop, &areas, most)? {
            if best.as_ref().is_none_or(|(_, b)| ids.len() < b.len()) {
                best = Some((c.var, ids));
            }
        }
    }
    let Some((var, ids)) = best else {
        return Ok(None);
    };
    // A node that says by something else which it is may be one alone, and begins the pattern better.
    let of_a_point = |node: &NodePattern, p: &str| asked.iter().any(|c| std::ptr::eq(c.node, node) && c.prop == p && declared_for(&declared, c).is_some());
    let says_which = |node: &NodePattern| {
        inline_index_key(node).is_some_and(|k| !of_a_point(node, &k))
            || node.var.as_ref().is_some_and(|v| {
                prop_eq_candidates(where_, v).iter().any(|(p, _)| !of_a_point(node, p))
                    || where_.is_some_and(|w| has_identity_eq(w) && id_seek_expr(Some(w), v).is_some())
            })
    };
    if nodes.iter().any(|node| says_which(node)) {
        return Ok(None);
    }
    Ok(Some((var, ids)))
}
