//! WHAT A BODY HAS FROM AROUND IS ONE VALUE. A CALL's body and a subquery expression's run once for a row of the
//! statement around, so a name they take from it is the same for all their own rows: `CALL (i) { MATCH (n) RETURN
//! count(n) + i AS x }` has one answer, whatever the MATCH finds, and nothing where it finds nothing but `i`.
//!
//! A name stays that one value through a MATCH that uses it and a WITH that hands it on, under its own name or another
//! (`WITH i, n`, `WITH i AS k`), and through one that says nothing of it, where the parser hands it on (engram-cypher's
//! `clause/lasting.rs`). One the body makes itself is its own, though it be called the same: an UNWIND's, a
//! YIELD's, what a CALL in it returns, and every other `WITH … AS i`, `WITH i + 1 AS i` too.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use engram_cypher::Expr;
use engram_cypher::stmt::{Clause, Projection, Query, SingleQuery};

use super::{
    PlainNames, Row, contains_aggregate, free_vars_but, holds_an_entity, is_aggregate_name, projected_name,
    row_as_the_arms_before_left_it, writes_so_far,
};
use crate::{Graph, RunError};

/// The names that hold one value for a whole body where one of its clauses begins, each by the name it came in under.
pub(super) type OneValue = BTreeMap<String, String>;

/// `names`, as a body begins with them.
pub(super) fn as_it_begins<'n>(names: impl IntoIterator<Item = &'n String>) -> OneValue {
    names.into_iter().map(|n| (n.clone(), n.clone())).collect()
}

/// Which of `one` hold one value behind `c`.
pub(super) fn after(c: &Clause, one: &OneValue) -> OneValue {
    let mut left = one.clone();
    match c {
        Clause::With { proj, .. } => {
            if !proj.star {
                left.clear();
            }
            for it in &proj.items {
                let Some(name) = projected_name(it) else { continue };
                let from = match it.reads() {
                    Expr::Var(v) => one.get(v),
                    _ => None,
                };
                match from {
                    Some(from) => left.insert(name.to_string(), from.clone()),
                    None => left.remove(name),
                };
            }
        }
        Clause::Unwind { alias, .. } => {
            left.remove(alias);
        }
        Clause::CallProcedure { yields, .. } => {
            yields.iter().for_each(|(column, alias)| {
                left.remove(alias.as_ref().unwrap_or(column));
            });
        }
        Clause::CallSubquery { query, .. } => {
            let arms = match query.as_ref() {
                Query::Single(q) => std::slice::from_ref(q),
                Query::Union { arms, .. } => arms.as_slice(),
            };
            for arm in arms {
                if let Some(Clause::Return { proj }) = arm.clauses.last() {
                    proj.items.iter().filter_map(projected_name).for_each(|name| {
                        left.remove(name);
                    });
                }
            }
        }
        Clause::Search(s) => {
            if let Some(score) = &s.score {
                left.remove(score);
            }
        }
        Clause::Named(n) => return after(&n.clause, one),
        _ => {}
    }
    left
}

/// Whether `e` reads one of `one` outside its aggregates.
pub(super) fn reads_one(e: &Expr, one: &OneValue) -> bool {
    if one.is_empty() {
        return false;
    }
    let aggregates = |x: &Expr| matches!(x, Expr::Call { name, star, .. } if *star || is_aggregate_name(name));
    let mut read = Vec::new();
    free_vars_but(e, &aggregates, &mut Vec::new(), &mut read);
    read.iter().any(|v| one.contains_key(v))
}

/// The projection of `c`, if one of its columns aggregates.
fn aggregating(c: &Clause) -> Option<&Projection> {
    match c {
        Clause::Return { proj } | Clause::With { proj, .. } => {
            proj.items.iter().any(|it| contains_aggregate(&it.expr)).then_some(proj)
        }
        _ => None,
    }
}

thread_local! {
    /// What the body that runs on this thread has from around, by the names its aggregating columns read it under.
    ///
    /// THIS THREAD'S, AND NO OTHER ASKS FOR IT. An aggregate over no row is made where its projection ends
    /// (`StreamProjector::finish`, `project`), on the thread that runs the body. A stage shared out to workers gives
    /// each of them a projector of its own, whose groups are merged into the body's and never ended there
    /// (`fold_rows_parallel`, `parallel_aggregate_stage`); and a body that runs on a worker holds its own there.
    static HELD: RefCell<Option<Kept>> = const { RefCell::new(None) };
}

/// What a body has from around.
#[derive(Clone)]
struct Kept {
    /// By the names it came in under.
    row: Row,
    /// Each name an aggregating column reads, and the one it came in under.
    names: BTreeMap<String, String>,
    /// The body, where it writes and there is a node or a relationship among them, and how much the statement had
    /// written as it began: they are read again where it has written since.
    again: Option<(Rc<SingleQuery>, u64)>,
}

/// Puts back what a body around this one had.
pub(super) struct Held(Option<Kept>);

impl Drop for Held {
    fn drop(&mut self) {
        HELD.with(|h| *h.borrow_mut() = self.0.take());
    }
}

/// Hold, while `q` runs over `rows`, what its one row gives a column that aggregates: [`row`] has it where the body's
/// own rows are none. Where no such column reads any of it nothing is held, and never what a body around this one has.
pub(super) fn hold(q: &SingleQuery, rows: &[Row]) -> Result<Held, RunError> {
    let held = given_by(q, rows)?;
    Ok(Held(HELD.with(|h| h.replace(held))))
}

/// What [`hold`] holds.
fn given_by(q: &SingleQuery, rows: &[Row]) -> Result<Option<Kept>, RunError> {
    let [around] = rows else { return Ok(None) };
    if around.is_empty() || !q.clauses.iter().any(|c| aggregating(c).is_some()) {
        return Ok(None);
    }
    let names: BTreeSet<String> = around.keys().cloned().collect();
    let mut one = as_it_begins(&names);
    // By the name a column reads; `None` for one that stands for this here and for that there.
    let mut read: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut asked = false;
    for c in &q.clauses {
        if let Some(proj) = aggregating(c) {
            // `has_subquery`: a question of names, which a body hides.
            let reads = |e: &Expr| contains_aggregate(e) && (reads_one(e, &one) || e.has_subquery());
            if proj.items.iter().any(|it| reads(&it.expr)) {
                asked = true;
                for (name, from) in &one {
                    let known = read.entry(name.clone()).or_insert_with(|| Some(from.clone()));
                    if known.as_ref() != Some(from) {
                        *known = None;
                    }
                }
            }
        }
        one = after(c, &one);
    }
    if !asked {
        return Ok(None);
    }
    let (mut row, mut names) = (Row::new(), BTreeMap::new());
    let mut entities = false;
    for (name, from) in read {
        let Some((from, v)) = from.and_then(|from| around.get(&from).map(|v| (from, v))) else { continue };
        entities = entities || holds_an_entity(v, &mut 0)?;
        row.insert(from.clone(), v.clone());
        names.insert(name, from);
    }
    let again = (entities && q.may_write()).then(|| (Rc::new(q.clone()), writes_so_far()));
    Ok(Some(Kept { row, names, again }))
}

/// The row a body's aggregate over no row stands on: what the body has from around, a node as it stands by now.
pub(super) fn row(graph: &Graph) -> Result<Row, RunError> {
    let Some(kept) = HELD.with(|h| h.borrow().clone()) else { return Ok(Row::new()) };
    let written = match &kept.again {
        Some((body, began)) => row_as_the_arms_before_left_it(graph, &kept.row, body, *began, &PlainNames::default())?,
        None => None,
    };
    let from = written.as_ref().unwrap_or(&kept.row);
    Ok(kept.names.iter().filter_map(|(name, came)| from.get(came).map(|v| (name.clone(), v.clone()))).collect())
}
