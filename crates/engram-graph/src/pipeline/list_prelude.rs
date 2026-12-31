//! A LIST MADE FIRST, and then read only by `IN`.
//!
//! `MATCH (a:A) WHERE .. WITH collect(a.k) AS ks MATCH <chain> WHERE x.k IN ks ..`
//! is two statements: the first gives one row, whatever it finds, and all the
//! second needs of it is a list to test values against. The first is run as it
//! is written, by whatever road answers it; its list rides into the rest as a
//! parameter under a name no statement can write; and the rest, no longer
//! begun by a WITH the pipeline has no shape for, is planned as a statement of
//! its own.
//!
//! PROVEN FROM THE STATEMENT ([`shape`]), or the statement is left as it is:
//! - every item of the WITH is `collect([DISTINCT] v.p)` of a node or a
//!   relationship. With no other item beside them the row is always exactly
//!   one. No WHERE, DISTINCT, ORDER BY, SKIP or LIMIT;
//! - what follows reads each list as the right side of an `IN` and in no other
//!   way ([`only_in_reads`]), writes and binds no such name, and holds it in no
//!   subquery;
//! - no row of what follows could leave by a null of one condition before
//!   another raises for it ([`a_null_may_hide_an_error_in`]): the pipeline asks
//!   them one by one;
//! - with parameters in the lists' places nothing of it reads their names, and
//!   the pipeline may claim it ([`may_claim_pipeline`], which runs nothing). So
//!   a list isn't made for a rest the general plan would answer anyway.
//!
//! TOLD BY THE VALUES ([`made_first`]): a property that holds a list, a point or
//! a vector makes a list this leaves.
//!
//! Off with [`Graph::set_list_prelude`].

use std::sync::atomic::Ordering::Relaxed;

use super::*;
use crate::stmt_memory::{Charge, value_bytes};

/// A statement whose first clause makes lists the rest reads only by `IN`.
struct Shape {
    /// The first clause as a statement of its own: one row of lists.
    make: SingleQuery,
    /// What follows it, each list's name a parameter.
    rest: SingleQuery,
    /// The parameters, in the order of the lists.
    lists: Vec<String>,
}

/// The lists made, and the statement left.
pub(super) struct Made {
    pub(super) rest: SingleQuery,
    pub(super) params: BTreeMap<String, Value>,
    /// What the lists hold, charged for as long as the rest runs.
    pub(super) held: Charge,
}

/// `q` taken apart after its first clause's lists, where its text proves that
/// the rest can tell the lists from nothing else. Nothing is run.
fn shape(graph: &Graph, q: &SingleQuery) -> Option<Shape> {
    if !graph.list_prelude_enabled() || graph.prelude_hands_on_entities() {
        return None;
    }
    let [Clause::Match { optional: false, pattern, where_ }, Clause::With { proj, where_: None }, rest @ ..] = q.clauses.as_slice() else {
        return None;
    };
    if proj.star || proj.distinct || !proj.order.is_empty() || proj.skip.is_some() || proj.items.is_empty() {
        return None;
    }
    if proj.limit.is_some() {
        return None;
    }
    // The nodes, and the relationships of one step: a walk's is a list of them.
    let entities: BTreeSet<&str> = pattern
        .paths
        .iter()
        .flat_map(|p| {
            let hops = p.hops.iter().flat_map(|(r, n)| r.var.iter().filter(move |_| r.length.is_none()).chain(&n.var));
            p.start.var.iter().chain(hops)
        })
        .map(String::as_str)
        .collect();
    let mut made: Vec<ProjItem> = Vec::with_capacity(proj.items.len());
    let mut lists: Vec<String> = Vec::with_capacity(proj.items.len());
    let mut places: BTreeMap<String, Expr> = BTreeMap::new();
    for (i, it) in proj.items.iter().enumerate() {
        let Expr::Call { name, args, star: false, .. } = &it.expr else {
            return None;
        };
        let [of] = args.as_slice() else {
            return None;
        };
        let (var, key) = prop_of_var(of)?;
        if name != "collect" || !entities.contains(var) || graph.is_encrypted_property(key) {
            return None;
        }
        let column = it.alias.clone().or_else(|| it.text.clone()).unwrap_or_else(|| column_name(&it.expr, i));
        if !only_in_reads(rest, &column) {
            return None;
        }
        if clauses_subquery_mention_var(rest, &column) || writes_the_name(rest, &column, true) || a_pattern_binds(rest, &column) {
            return None;
        }
        let place = format!("\0__prelude_{column}");
        places.insert(column.clone(), Expr::Param(place.clone()));
        lists.push(place);
        made.push(ProjItem { expr: it.expr.clone(), alias: Some(column), text: it.text.clone() });
    }
    let left: Vec<Clause> = rest.iter().map(|c| subst_clause_exprs(c, &places)).collect();
    // The names are gone from everything that follows: a form the substitution
    // doesn't look into, which still reads one, would read a name of nothing.
    if places.keys().any(|column| clauses_mention_var(&left, column)) {
        return None;
    }
    let make = SingleQuery {
        clauses: vec![
            Clause::Match { optional: false, pattern: pattern.clone(), where_: where_.clone() },
            Clause::Return {
                proj: Projection { distinct: false, star: false, items: made, order: Vec::new(), skip: None, limit: None },
            },
        ],
    };
    Some(Shape { make, rest: SingleQuery { clauses: left }, lists })
}

/// Whether a pattern of `clauses` binds `name`, as a node, a relationship or a
/// path.
fn a_pattern_binds(clauses: &[Clause], name: &str) -> bool {
    let is = |v: &Option<String>| v.as_deref() == Some(name);
    clauses.iter().any(|c| match c {
        Clause::Match { pattern, .. } => pattern
            .paths
            .iter()
            .any(|p| is(&p.var) || is(&p.start.var) || p.hops.iter().any(|(r, n)| is(&r.var) || is(&n.var))),
        _ => false,
    })
}

/// The conditions of `clauses`' MATCHes, each WHERE's by itself.
fn conditions(clauses: &[Clause]) -> impl Iterator<Item = Vec<Expr>> + '_ {
    clauses.iter().filter_map(|c| match c {
        Clause::Match { where_: Some(w), .. } => {
            let mut all = Vec::new();
            conjuncts_of(w, &mut all);
            Some(all)
        }
        _ => None,
    })
}

/// Whether a WHERE of `rest` has several conditions one of which may raise an
/// error, which a null of another beside it would hide where they are asked one
/// by one: `null AND <error>` raises.
fn a_null_may_hide_an_error_in(rest: &[Clause], params: &BTreeMap<String, Value>) -> bool {
    // Whether there is such a relationship is true or false.
    let is_a_pattern = |e: &Expr| match e {
        Expr::Not(x) => matches!(**x, Expr::PatternPredicate(_)),
        e => matches!(e, Expr::PatternPredicate(_)),
    };
    conditions(rest)
        .any(|all| all.len() > 1 && !all.iter().all(|e| is_a_pattern(e) || crate::far_ends::cannot_raise(e, params)))
}

/// The parameters `e` compares with, each taken for a list, which stands on
/// either side of a comparison and of an `IN`: for asking by its form alone
/// whether a condition may raise.
fn compared_with(e: &Expr, out: &mut BTreeMap<String, Value>) {
    match e {
        Expr::Param(name) => {
            out.insert(name.clone(), Value::List(Vec::new().into()));
        }
        Expr::And(l, r) | Expr::Or(l, r) | Expr::Xor(l, r) | Expr::Bin(_, l, r) | Expr::In(l, r) => {
            compared_with(l, out);
            compared_with(r, out);
        }
        Expr::Not(x) | Expr::IsNull { of: x, .. } => compared_with(x, out),
        Expr::List(items) => items.iter().for_each(|x| compared_with(x, out)),
        _ => {}
    }
}

/// Whether [`made_first`] would make `q`'s lists, read without running
/// anything: what EXPLAIN says of it.
pub(super) fn may_be_made(graph: &Graph, q: &SingleQuery) -> Result<bool, RunError> {
    let Some(list) = shape(graph, q) else {
        return Ok(false);
    };
    let mut params = BTreeMap::new();
    conditions(&list.rest.clauses).flatten().for_each(|e| compared_with(&e, &mut params));
    if a_null_may_hide_an_error_in(&list.rest.clauses, &params) {
        return Ok(false);
    }
    may_claim_pipeline(graph, &list.rest)
}

/// `q`'s first clause run, and its lists put in the rest. `None`, and the
/// statement as it was, where [`shape`] doesn't take it, the pipeline has no
/// road for the rest, or a list holds a value that is no plain one.
pub(super) fn made_first(graph: &Graph, q: &SingleQuery, params: &BTreeMap<String, Value>) -> Result<Option<Made>, RunError> {
    let Some(Shape { make, rest, lists }) = shape(graph, q) else {
        return Ok(None);
    };
    let mut known = params.clone();
    known.extend(lists.iter().map(|l| (l.clone(), Value::List(Vec::new().into()))));
    if a_null_may_hide_an_error_in(&rest.clauses, &known) {
        counted!("interp.pipeline list prelude left: a null of one condition would hide the error of another");
        return Ok(None);
    }
    if !engram_observe::with_suppressed_trace(|| may_claim_pipeline(graph, &rest))? {
        counted!("interp.pipeline list prelude left: the pipeline has no road for what follows the list");
        return Ok(None);
    }
    // Its own scans and streams aren't the statement's: suppressed, as the
    // scalar prelude's are.
    let mut out = engram_observe::with_suppressed_trace(|| {
        crate::interp::run_query(graph, &engram_cypher::stmt::Query::Single(make), params.clone())
    })?;
    let Some(row) = out.rows.pop() else {
        return Ok(None);
    };
    if !out.rows.is_empty() || row.len() != lists.len() || !row.iter().all(is_a_plain_list) {
        counted!("interp.pipeline list prelude left: a list holds a value that is no plain one");
        return Ok(None);
    }
    let mut held = Charge::new();
    held.set(row.iter().map(value_bytes).fold(0u64, u64::saturating_add))?;
    let mut params = known;
    params.extend(lists.into_iter().zip(row));
    Ok(Some(Made { rest, params, held }))
}

/// The rest answered, or declined as it ran though its shape was the
/// pipeline's: then the general plan makes the list again, and the first one
/// was made for nothing. Counted, since the claim is made on that not being so.
pub(super) fn ran(answered: bool) {
    if answered {
        counted!("interp.pipeline list prelude served");
        crate::counters::LISTS_MADE_FIRST.fetch_add(1, Relaxed);
    } else {
        counted!("interp.pipeline list prelude made for nothing: what follows the list declined as it ran");
        crate::counters::LISTS_MADE_FIRST_FOR_NOTHING.fetch_add(1, Relaxed);
    }
}

/// A list, none too, of values that are each a null, a boolean, a number, a
/// string or a time.
fn is_a_plain_list(v: &Value) -> bool {
    let plain = |v: &Value| match v {
        Value::Null | Value::Bool(_) | Value::Int(_) | Value::Float(_) | Value::Str(_) => true,
        other => crate::seek_kinds::is_a_time(other),
    };
    matches!(v, Value::List(items) if items.iter().all(plain))
}
