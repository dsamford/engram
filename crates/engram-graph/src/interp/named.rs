//! Names chosen at run time ([`engram_cypher::NamedClause`]): put into the
//! statement before anything reads it, where its parameters give them, and row
//! by row where a row does.
//!
//! WHAT RUNS IS THE ORDINARY CLAUSE. Nothing after [`settled`] meets a name it
//! does not know but one from a row, and that one is met here alone: each row
//! runs its clause with its own names in it, by the function that runs every
//! written one. So the rights asked of a write, the constraints, what a commit
//! is held to and what is encrypted are asked of a name as if it had been
//! written, and there is no rule of theirs here.

use std::cell::Cell;
use std::collections::BTreeMap;

use engram_cypher::stmt::named::{holds_an_open_name, names_given};
use engram_cypher::stmt::{Clause, NameAt, NamePlace, NamedClause, ProjItem, Projection, Query, SingleQuery};
use engram_cypher::{Expr, Value};

use super::{
    Inside, PlainNames, Reads, RenewedRow, RowReads, demands_after, held_check, path_vars, read_before,
    read_what_was_written, run_single_seeded, writes_so_far,
};
use crate::interp::Row;
use crate::{Graph, GraphError, RunError};

/// The names a statement that chooses names may add to the dictionary: they
/// are there for good, whether its writes stay or not, and a column of a file
/// may hold as many as it has rows.
pub(crate) const NEW_NAMES_MAX: u32 = 1_000;

thread_local! {
    /// The names the statement on this thread may still add; `None` for one
    /// that chooses none, whose names are its own text's.
    static MAY_ADD: Cell<Option<u32>> = const { Cell::new(None) };
}

/// For as long as this lives, the statement on this thread adds at most
/// [`NEW_NAMES_MAX`] names.
pub(super) struct Bounded(Option<u32>);

impl Bounded {
    fn begin() -> Bounded {
        // One inside another counts on: a statement a statement runs.
        Bounded(MAY_ADD.with(|m| {
            let was = m.get();
            m.set(Some(was.unwrap_or(NEW_NAMES_MAX)));
            was
        }))
    }
}

impl Drop for Bounded {
    fn drop(&mut self) {
        if self.0.is_none() {
            MAY_ADD.with(|m| m.set(None));
        }
    }
}

/// A name is about to be added to the dictionary: refused past the bound of a
/// statement that chooses names, before anything of it is stored.
pub(crate) fn one_more_name() -> Result<(), GraphError> {
    MAY_ADD.with(|m| match m.get() {
        None => Ok(()),
        Some(0) => {
            engram_observe::counted!("interp.a statement that chooses names was refused past its bound of new ones");
            Err(GraphError::BadPropertyValue(format!(
                "a statement that chooses names by an expression may add {NEW_NAMES_MAX} new labels, types and property \
                 names, and this one would add more: names stay when the data goes"
            )))
        }
        Some(left) => {
            m.set(Some(left - 1));
            Ok(())
        }
    })
}

/// `query` with the names its parameters give put in, and the bound on new
/// names it runs under; `None` for one that chooses none.
pub(super) fn settled(
    graph: &Graph,
    query: &Query,
    params: &BTreeMap<String, Value>,
) -> Result<Option<(Query, Bounded)>, RunError> {
    if !query.arms().iter().any(|a| holds_an_open_name(&a.clauses)) {
        return Ok(None);
    }
    let bounded = Bounded::begin();
    let mut q = query.clone();
    settle_query(graph, &mut q, params)?;
    Ok(Some((q, bounded)))
}

fn settle_query(graph: &Graph, q: &mut Query, params: &BTreeMap<String, Value>) -> Result<(), RunError> {
    match q {
        Query::Single(s) => settle(graph, &mut s.clauses, params),
        Query::Union { arms, .. } => arms.iter_mut().try_for_each(|a| settle(graph, &mut a.clauses, params)),
    }
}

fn settle(graph: &Graph, clauses: &mut [Clause], params: &BTreeMap<String, Value>) -> Result<(), RunError> {
    for c in clauses {
        match c {
            Clause::CallSubquery { query, .. } => settle_query(graph, query, params)?,
            Clause::Foreach { updates, .. } => settle(graph, updates, params)?,
            Clause::Named(n) => {
                let places = std::mem::take(&mut n.places);
                for p in places {
                    if p.name.names_a_variable() || p.name.draws() {
                        n.places.push(p);
                    } else {
                        put(graph, n, &p, &Row::new(), params)?;
                    }
                }
                if n.places.is_empty() {
                    let whole = std::mem::replace(&mut n.clause, Clause::Finish);
                    *c = whole;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// The names `p` gives for `row`.
fn given(graph: &Graph, p: &NamePlace, row: &Row, params: &BTreeMap<String, Value>) -> Result<Vec<String>, RunError> {
    let v = super::eval_expr(graph, &p.name, row, params)?;
    names_given(p.at, &v).map_err(|e| RunError::Semantic(e.to_string()))
}

fn put(
    graph: &Graph,
    n: &mut NamedClause,
    p: &NamePlace,
    row: &Row,
    params: &BTreeMap<String, Value>,
) -> Result<(), RunError> {
    let names = given(graph, p, row, params)?;
    n.put_in(p, &names).map_err(|e| RunError::Semantic(e.to_string()))
}

/// `q` for its checks: each clause that takes names from its rows as the
/// clause it is without them, behind an UNWIND of what gives them. A
/// relationship has one type, whichever its row gives, so one stands for it: a
/// MERGE is refused for having none.
pub(super) fn as_written(q: &SingleQuery) -> SingleQuery {
    let mut clauses = Vec::with_capacity(q.clauses.len() + 1);
    for (i, c) in q.clauses.iter().enumerate() {
        match c {
            Clause::Named(n) => {
                let names = n.places.iter().map(|p| p.name.clone()).collect();
                clauses.push(Clause::Unwind { expr: Expr::List(names), alias: format!("\u{0}names{i}") });
                let mut whole = NamedClause { clause: n.clause.clone(), places: Vec::new(), called: None };
                for p in n.places.iter().filter(|p| matches!(p.at, NameAt::Type { .. })) {
                    // A name of the engine's own, which no statement writes. A
                    // place the clause does not have is refused as it runs.
                    let _ = whole.put_in(p, &["\u{0}type".to_string()]);
                }
                clauses.push(whole.clause);
            }
            c => clauses.push(c.clone()),
        }
    }
    SingleQuery { clauses }
}

/// The variables `c` binds, but for the hidden ones it alone reads.
fn binds(c: &Clause) -> Vec<String> {
    match c {
        Clause::Match { pattern, .. } => {
            pattern.paths.iter().flat_map(path_vars).filter(|v| !v.starts_with(engram_cypher::ANY_OF)).collect()
        }
        Clause::Create { pattern } => pattern.paths.iter().flat_map(path_vars).collect(),
        Clause::Merge { path, .. } => path_vars(path),
        _ => Vec::new(),
    }
}

/// What a MATCH that leaves no name answers for each thing it finds: its rows
/// are counted, and hold nothing.
const FOUND: &str = "\u{0}found";

/// The clause of one row's names, and the names and variables it was made for.
struct Made {
    names: Vec<Vec<String>>,
    vars: Vec<String>,
    query: SingleQuery,
}

impl Made {
    fn of(n: &NamedClause, names: Vec<Vec<String>>, vars: Vec<String>) -> Result<Made, RunError> {
        let mut whole = NamedClause { clause: n.clause.clone(), places: Vec::new(), called: None };
        for (p, names) in n.places.iter().zip(&names) {
            whole.put_in(p, names).map_err(|e| RunError::Semantic(e.to_string()))?;
        }
        // What the row held and what the clause binds, each under its own name.
        let mut out = vars.clone();
        for v in binds(&whole.clause) {
            if !out.contains(&v) {
                out.push(v);
            }
        }
        let mut items: Vec<ProjItem> = out
            .iter()
            .map(|v| ProjItem { expr: Expr::Var(v.clone()), alias: Some(v.clone()), text: None })
            .collect();
        // One that finds goes on once for each thing found, named or not.
        if items.is_empty() && matches!(whole.clause, Clause::Match { .. }) {
            items.push(ProjItem { expr: Expr::Int(1), alias: Some(FOUND.to_string()), text: None });
        }
        // A row that holds nothing and a clause that names nothing leave an
        // empty row, which no RETURN gives: the update ends the query.
        let mut clauses = vec![whole.clause];
        if !items.is_empty() {
            let proj = Projection { distinct: false, star: false, items, order: Vec::new(), skip: None, limit: None };
            clauses.push(Clause::Return { proj });
        }
        Ok(Made { names, vars, query: SingleQuery { clauses } })
    }
}

/// A clause whose names come from its rows: run for one row after another, a
/// later one seeing what an earlier one wrote, and answered with what each
/// leaves. `after`: the clauses after it. `plain`: the names of `rows` that
/// hold no entity ([`super::names_without_entities`]). `writes`: whether the
/// clauses it stands among write.
pub(super) fn run(
    graph: &Graph,
    n: &NamedClause,
    rows: Vec<Row>,
    params: &BTreeMap<String, Value>,
    after: &[Clause],
    plain: &PlainNames,
    writes: bool,
) -> Result<Vec<Row>, RunError> {
    engram_observe::counted!("interp.a clause took its names from its rows");
    let began = writes_so_far();
    // Whatever the clause reads of a row an earlier one wrote is read again.
    let reads = Reads::Everything;
    // And so is what lies in the lists, maps and paths the clause or its names
    // read: to the clause as it runs for this row, what earlier rows wrote was
    // there as it began, and it looks for none of it.
    let written = as_written(&SingleQuery { clauses: vec![Clause::Named(Box::new(n.clone()))] });
    let inner = [Reads::of(&demands_after(&written.clauses))];
    let mut inside = Inside::since(began, plain);
    let mut held = crate::stmt_memory::Charge::new();
    let mut out: Vec<Row> = Vec::with_capacity(rows.len());
    let mut last: Option<Made> = None;
    // Whether the labels of the names of `last` are held whole.
    let held_whole = Cell::new(false);
    for mut row in rows {
        crate::cancel::check()?;
        let mut at = RowReads::begin();
        read_before(graph, &mut row, &reads, began, &mut at)?;
        let renewed = inside.row(graph, &row, &inner, &mut at)?;
        let seen = renewed.as_ref().map_or(&row, |f| &f.row);
        let names = n.places.iter().map(|p| given(graph, p, seen, params)).collect::<Result<Vec<_>, _>>()?;
        let vars: Vec<String> = row.keys().cloned().collect();
        let made = match last.take() {
            Some(m) if m.names == names && m.vars == vars => m,
            _ => {
                let m = Made::of(n, names, vars)?;
                super::note_a_named_look(graph, &m.query, &m.vars, params);
                held_whole.set(false);
                m
            }
        };
        // The row goes on with the lists it came with, which the rows share.
        let seed = match &renewed {
            Some(f) => f.row.clone(),
            None => std::mem::take(&mut row),
        };
        super::note_a_named_look_of_a_row(graph, &made.query, &seed, params, writes, &held_whole);
        let ran = run_single_seeded(graph, &made.query, params, vec![seed], std::rc::Rc::clone(plain))?;
        if made.query.clauses.len() == 1 {
            out.push(Row::new());
        }
        for values in ran.rows {
            let mut left = Row::new();
            for (k, v) in ran.columns.iter().zip(values).filter(|(k, _)| k.as_str() != FOUND) {
                left.insert(k.clone(), v);
            }
            RenewedRow::give_back(renewed.as_ref(), &mut left, &row);
            out.push(left);
        }
        last = Some(made);
        let len = out.len();
        held_check(graph, &mut held, len, || out.last().map_or(0, crate::stmt_memory::row_bytes))?;
    }
    drop(inside);
    read_what_was_written(graph, &mut out, began, after, plain)?;
    Ok(out)
}
