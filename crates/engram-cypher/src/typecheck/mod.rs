//! A statement-wide type check, as Neo4j 5.26.27's compiler makes one before a statement runs (ledger L-2366).
//!
//! Neo4j refuses a statement whose types cannot fit before it runs anything ("Type mismatch: expected Integer but was
//! Float"), through variables, subqueries, comprehensions and aggregates, and through the types of the parameters the
//! driver sent. engram answers such a statement at run time, and only on the rows that reach the mismatch. This pass
//! gives the verdict Neo4j's compiler gives: [`check`] returns the first [`Mismatch`] it finds.
//!
//! **It refuses only a definite mismatch, and only one Neo4j was measured to refuse.** Every rule is a measured table
//! (the `measured` tables, generated from Neo4j's own answers on a corpus of constant statements): at a site, the kinds of value
//! that were tried and the kinds that compiled. A value is refused at a site only where every kind it may have was
//! tried there and none compiled. A kind never tried there, a type the pass cannot settle, a function it has no table
//! for, an engram extension, a property, a parameter bound to a Float, null or bytes: each is ANY, and passes. A value
//! in a property's position (`CREATE (:T {k: v})`, `SET n.k = v`) is never refused: Neo4j checks a stored value's
//! type when the statement runs.
//!
//! **It is bounded and cannot fail.** It walks the parsed statement once, no deeper than [`MAX_DEPTH`]: past it the
//! rest is ANY. It never panics. A `Mismatch` says where and what types, from the pass's own words: no text of the
//! statement and no value of a parameter is in it.
//!
//! The server runs it as `[diagnostics] type_check` says: `"report"` counts and logs what it would refuse, and
//! `"refuse"` refuses it (the book's Cypher support, "The type check Neo4j's compiler makes").

mod measured;

use std::collections::BTreeMap;

use crate::ast::{BinOp, Expr};
use crate::stmt::{
    Clause, Gives, MatchPaths, NodePattern, PathPattern, PathSelector, PathStep, Pattern, Projection, Query,
    RelPattern, SetItem, SingleQuery, Stmt, SubqueryBody,
};
use crate::value::Value;

/// How deep the pass walks an expression or a nesting of subqueries; past it, the rest is ANY.
pub const MAX_DEPTH: usize = 256;

// The kinds, a bit each, in `measured::PROBES`'s order.
const INT: u32 = 1 << 0;
const FLOAT: u32 = 1 << 1;
const STR: u32 = 1 << 2;
const BOOL: u32 = 1 << 3;
const NULL: u32 = 1 << 4;
const L_INT: u32 = 1 << 5;
const L_FLOAT: u32 = 1 << 6;
const L_STR: u32 = 1 << 7;
const L_ANY: u32 = 1 << 8;
const L_NOTHING: u32 = 1 << 9;
const MAP: u32 = 1 << 10;
const DATE: u32 = 1 << 11;
const ZONED_DATETIME: u32 = 1 << 12;
const LOCAL_DATETIME: u32 = 1 << 13;
const ZONED_TIME: u32 = 1 << 14;
const LOCAL_TIME: u32 = 1 << 15;
const DURATION: u32 = 1 << 16;
const NODE: u32 = 1 << 18;
const REL: u32 = 1 << 19;
const PATH: u32 = 1 << 20;
/// Every list kind: a list whose elements the pass does not know is any of them.
const LISTS: u32 = L_INT | L_FLOAT | L_STR | L_ANY | L_NOTHING;
const NUMBERS: u32 = INT | FLOAT;
const TEMPORALS: u32 = DATE | ZONED_DATETIME | LOCAL_DATETIME | ZONED_TIME | LOCAL_TIME;

/// The kinds of value an expression may have: a set of the probe kinds, or ANY; and whether it is worked out and not
/// written as a literal, so that a list or a map of it may stand for more (`also`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Ty(Option<u32>, bool);

impl Ty {
    /// Any value at all: what the pass cannot settle.
    pub const ANY: Ty = Ty(None, false);

    const fn of(kinds: u32) -> Ty {
        Ty(Some(kinds), false)
    }

    /// The same kinds, of a value that is worked out.
    const fn worked_out(self) -> Ty {
        Ty(self.0, true)
    }

    /// A number for the type, the same for the same type and another for another: its kinds' bits, or `u64::MAX`
    /// for ANY. What a verdict is kept by, with the statement's text.
    #[must_use]
    pub fn tag(self) -> u64 {
        self.0.map_or(u64::MAX, u64::from)
    }

    fn union(self, other: Ty) -> Ty {
        match (self.0, other.0) {
            (Some(a), Some(b)) => Ty(Some(a | b), self.1 || other.1),
            _ => Ty::ANY,
        }
    }

    /// The kinds, where every one is known.
    fn kinds(self) -> Option<u32> {
        self.0
    }

    /// Whether every kind is one of `of`.
    fn within(self, of: u32) -> bool {
        self.0.is_some_and(|k| k != 0 && k & !of == 0)
    }

    /// The type of an element of a list of this type.
    fn element(self) -> Ty {
        match self.0 {
            Some(k) if k == L_INT => Ty::of(INT),
            Some(k) if k == L_FLOAT => Ty::of(FLOAT),
            Some(k) if k == L_STR => Ty::of(STR),
            _ => Ty::ANY,
        }
    }

    /// Its kinds' names, for a [`Mismatch`].
    fn named(self) -> String {
        match self.0 {
            None => "ANY".to_string(),
            Some(k) => {
                let names: Vec<&str> =
                    measured::PROBES.iter().enumerate().filter(|(i, _)| k & (1 << i) != 0).map(|(_, n)| *n).collect();
                names.join(" | ")
            }
        }
    }
}

/// What the pass refuses: at which site, and the types it found there. Built from the pass's own words alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mismatch {
    /// The site, as the pass names it: `an argument of substring()`, `a slice bound`, `WHERE`.
    pub site: String,
    /// The types the value there may have.
    pub got: String,
}

impl std::fmt::Display for Mismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Type mismatch at {}: no type it may have is one the site takes ({})", self.site, self.got)
    }
}

/// The type a parameter's value has to the check, as Neo4j 5.26.27's compiler types the same value (measured,
/// 2026-11-29): an Integer, a String, a Boolean, a temporal or a duration as itself; a list as a list, of Strings
/// where every element is a non-null String; a map as a map; a Float, null and every value whose typing was not
/// measured as ANY, since Neo4j's compiler never refuses those for their type. A list or a map is widened as one that
/// is not written in the statement is (`widened`).
#[must_use]
pub fn param_type(v: &Value) -> Ty {
    widened(match v {
        Value::Int(_) => Ty::of(INT),
        Value::Str(_) => Ty::of(STR),
        Value::Bool(_) => Ty::of(BOOL),
        Value::Map(_) => Ty::of(MAP),
        Value::Date(_) => Ty::of(DATE),
        Value::DateTime { .. } => Ty::of(ZONED_DATETIME),
        Value::LocalDateTime { .. } => Ty::of(LOCAL_DATETIME),
        Value::Time { .. } => Ty::of(ZONED_TIME),
        Value::LocalTime(_) => Ty::of(LOCAL_TIME),
        Value::Duration { .. } => Ty::of(DURATION),
        Value::List(items) if !items.is_empty() && items.iter().all(|x| matches!(x, Value::Str(_))) => Ty::of(L_STR),
        Value::List(_) => Ty::of(LISTS),
        _ => Ty::ANY,
    })
}

/// A list or a map not written in the statement as a literal, as Neo4j's compiler takes one (measured, 2026-11-29): a
/// list may stand where a Boolean is wanted (Cypher 5 coerces it: `WHERE $p` compiles with a list bound, `WHERE [1]` is
/// refused), and a map where a node or a relationship is (they are maps to its types: `elementId($p)`, `DELETE $p` and
/// `$p:Label` compile with a map bound). So a parameter's or a variable's list may also be a Boolean, and its map also a
/// node or a relationship; a literal is exactly what it is.
fn widened(t: Ty) -> Ty {
    match t.kinds() {
        Some(k) => Ty::of(also(k)),
        None => Ty::ANY,
    }
}

/// `kinds`, and what a list or a map among them may stand for where it is no literal: a Boolean, a node or a
/// relationship.
fn also(kinds: u32) -> u32 {
    let mut w = kinds;
    if kinds & LISTS != 0 {
        w |= BOOL;
    }
    if kinds & MAP != 0 {
        w |= NODE | REL;
    }
    w
}

/// The verdict Neo4j's compiler gives `stmt` run with parameters of the types `params` names (a parameter it does not
/// name is ANY): `Err` with the first mismatch, or `Ok`.
pub fn check(stmt: &Stmt, params: &BTreeMap<String, Ty>) -> Result<(), Mismatch> {
    let Stmt::Query(q) = stmt else {
        return Ok(());
    };
    let mut cx = Cx { params, depth: 0 };
    query(q, &Scope::new(), &mut cx).map(|_| ())
}

type Scope = BTreeMap<String, Ty>;

struct Cx<'a> {
    params: &'a BTreeMap<String, Ty>,
    depth: usize,
}

/// A measured site: refused where every kind `ty` may have was measured there and none compiled. The lists and maps
/// measured there were literals, so one that is worked out (`labels(n)`, a comprehension) passes where what it may
/// also stand for compiled.
fn at(site: impl FnOnce() -> String, ty: Ty, measured: u32, compiled: u32) -> Result<(), Mismatch> {
    let Some(k) = ty.kinds() else {
        return Ok(());
    };
    let taken = if ty.1 { also(k) } else { k };
    if k != 0 && k & !measured == 0 && taken & compiled == 0 {
        return Err(Mismatch { site: site(), got: ty.named() });
    }
    Ok(())
}

fn form(kind: &str, name: &str, ty: Ty, site: &str) -> Result<(), Mismatch> {
    match measured::FORMS.iter().find(|(k, f, _, _)| *k == kind && *f == name) {
        Some((_, _, m, c)) => at(|| site.to_string(), ty, *m, *c),
        None => Ok(()),
    }
}

/// The columns a query returns, each of every type an arm of its UNION gives it. A query that ends in no RETURN
/// returns none: the names it bound are its own.
fn query(q: &Query, outer: &Scope, cx: &mut Cx<'_>) -> Result<Scope, Mismatch> {
    let arms = match q {
        Query::Single(s) => std::slice::from_ref(s),
        Query::Union { arms, .. } => arms.as_slice(),
    };
    let mut columns: Option<Scope> = None;
    for arm in arms {
        let left = single(arm, outer, cx)?;
        let given = if matches!(arm.clauses.last(), Some(Clause::Return { .. })) { left } else { Scope::new() };
        columns = Some(match columns {
            None => given,
            Some(before) => {
                let both = before.into_iter().filter_map(|(name, t)| {
                    let other = *given.get(&name)?;
                    Some((name, t.union(other)))
                });
                both.collect()
            }
        });
    }
    Ok(columns.unwrap_or_default())
}

/// A query's clauses in order, each in the scope the ones before it left; the scope its last projection leaves.
fn single(q: &SingleQuery, outer: &Scope, cx: &mut Cx<'_>) -> Result<Scope, Mismatch> {
    if cx.depth > MAX_DEPTH {
        return Ok(Scope::new());
    }
    cx.depth += 1;
    let mut sc = outer.clone();
    for c in &q.clauses {
        clause(c, &mut sc, cx)?;
    }
    cx.depth -= 1;
    Ok(sc)
}

fn clause(c: &Clause, sc: &mut Scope, cx: &mut Cx<'_>) -> Result<(), Mismatch> {
    match c {
        Clause::Match { pattern: p, where_, .. } => {
            bind_pattern(p, sc, cx)?;
            if let Some(w) = where_ {
                let t = ty(w, sc, cx)?;
                form("context", "where", t, "WHERE")?;
            }
        }
        Clause::MatchPaths(m) => match_paths(m, sc, cx)?,
        Clause::Named(n) => {
            for p in &n.places {
                ty(&p.name, sc, cx)?;
            }
            clause(&n.clause, sc, cx)?;
        }
        Clause::Unwind { expr, alias } => {
            let t = ty(expr, sc, cx)?;
            form("context", "unwind", t, "UNWIND")?;
            sc.insert(alias.clone(), t.element());
        }
        Clause::With { proj, where_ } => {
            *sc = projection(proj, sc, cx)?;
            if let Some(w) = where_ {
                let t = ty(w, sc, cx)?;
                form("context", "where", t, "WHERE")?;
            }
        }
        Clause::Return { proj } => *sc = projection(proj, sc, cx)?,
        Clause::Create { pattern: p } => bind_pattern(p, sc, cx)?,
        Clause::Merge { path, on_create, on_match } => {
            bind_path(path, sc, cx)?;
            for s in on_create.iter().chain(on_match) {
                set_item(s, sc, cx)?;
            }
        }
        Clause::Set { items } => {
            for s in items {
                set_item(s, sc, cx)?;
            }
        }
        Clause::Remove { .. } | Clause::Use { .. } | Clause::Finish | Clause::Search(_) => {}
        Clause::Delete { detach, exprs } => {
            for e in exprs {
                let t = ty(e, sc, cx)?;
                if *detach {
                    form("write", "detach_delete", t, "DETACH DELETE")?;
                } else {
                    form("write", "delete", t, "DELETE")?;
                }
            }
        }
        Clause::Foreach { var, source, updates } => {
            let t = ty(source, sc, cx)?;
            let mut inner = sc.clone();
            inner.insert(var.clone(), t.element());
            for u in updates {
                clause(u, &mut inner, cx)?;
            }
        }
        Clause::CallSubquery { query: q, batches, .. } => {
            for e in batches.iter().flat_map(|b| b.exprs()) {
                ty(e, sc, cx)?;
            }
            let out = query(q, sc, cx)?;
            for (k, v) in out {
                sc.insert(k, v);
            }
            // A failed batch's rows hold null for each of them: no kind of it is refused for that.
            if let Some(status) = batches.as_ref().and_then(|b| b.status.as_ref()) {
                sc.insert(status.clone(), Ty::ANY);
            }
        }
        Clause::CallProcedure { args, yields, where_, .. } => {
            for a in args {
                ty(a, sc, cx)?;
            }
            for (col, alias) in yields {
                sc.insert(alias.clone().unwrap_or_else(|| col.clone()), Ty::ANY);
            }
            if let Some(w) = where_ {
                let t = ty(w, sc, cx)?;
                form("context", "where", t, "WHERE")?;
            }
        }
    }
    Ok(())
}

fn set_item(s: &SetItem, sc: &Scope, cx: &mut Cx<'_>) -> Result<(), Mismatch> {
    match s {
        // A value in a property's position is never refused: Neo4j checks a stored value's type when it runs.
        SetItem::Prop { base, value, .. } => {
            ty(base, sc, cx)?;
            ty(value, sc, cx)?;
        }
        SetItem::Replace { value, .. } => {
            let t = ty(value, sc, cx)?;
            form("write", "set_replace", t, "SET =")?;
        }
        SetItem::Merge { value, .. } => {
            let t = ty(value, sc, cx)?;
            form("write", "set_merge", t, "SET +=")?;
        }
        SetItem::Labels { .. } => {}
    }
    Ok(())
}

fn bind_pattern(p: &Pattern, sc: &mut Scope, cx: &mut Cx<'_>) -> Result<(), Mismatch> {
    for path in &p.paths {
        bind_path(path, sc, cx)?;
    }
    Ok(())
}

fn bind_path(p: &PathPattern, sc: &mut Scope, cx: &mut Cx<'_>) -> Result<(), Mismatch> {
    let mut nodes = vec![&p.start];
    for (rel, node) in &p.hops {
        if let Some(v) = &rel.var {
            sc.insert(v.clone(), if rel.length.is_some() { Ty::of(LISTS) } else { Ty::of(REL) });
        }
        if let Some(props) = &rel.props {
            ty(props, sc, cx)?;
        }
        nodes.push(node);
    }
    for n in nodes {
        if let Some(v) = &n.var {
            sc.insert(v.clone(), Ty::of(NODE));
        }
        if let Some(props) = &n.props {
            ty(props, sc, cx)?;
        }
    }
    if let Some(v) = &p.var {
        sc.insert(v.clone(), Ty::of(PATH));
    }
    Ok(())
}

/// A MATCH of repeated paths: a repeated part's names are single in it and lists
/// outside.
fn match_paths(m: &MatchPaths, sc: &mut Scope, cx: &mut Cx<'_>) -> Result<(), Mismatch> {
    fn condition(w: Option<&Expr>, sc: &Scope, cx: &mut Cx<'_>) -> Result<(), Mismatch> {
        let Some(w) = w else {
            return Ok(());
        };
        let t = ty(w, sc, cx)?;
        form("context", "where", t, "WHERE")
    }
    fn node(n: &NodePattern, sc: &mut Scope, cx: &mut Cx<'_>) -> Result<(), Mismatch> {
        if let Some(v) = &n.var {
            sc.insert(v.clone(), Ty::of(NODE));
        }
        n.props.as_ref().map_or(Ok(()), |p| ty(p, sc, cx).map(|_| ()))
    }
    fn rel(r: &RelPattern, sc: &mut Scope, cx: &mut Cx<'_>) -> Result<(), Mismatch> {
        if let Some(v) = &r.var {
            sc.insert(v.clone(), if r.length.is_some() { Ty::of(LISTS) } else { Ty::of(REL) });
        }
        r.props.as_ref().map_or(Ok(()), |p| ty(p, sc, cx).map(|_| ()))
    }
    for p in &m.paths {
        node(&p.start, sc, cx)?;
        for (step, end) in &p.steps {
            match step {
                PathStep::Hop(r) => rel(r, sc, cx)?,
                PathStep::Group(g) => {
                    let mut inside = sc.clone();
                    node(&g.start, &mut inside, cx)?;
                    for (r, n) in &g.hops {
                        rel(r, &mut inside, cx)?;
                        node(n, &mut inside, cx)?;
                    }
                    condition(g.where_.as_ref(), &inside, cx)?;
                    sc.extend(g.names().map(|v| (v.clone(), Ty::of(LISTS))));
                }
            }
            node(end, sc, cx)?;
        }
        if let Some(v) = &p.var {
            sc.insert(v.clone(), Ty::of(PATH));
        }
        if let Some(PathSelector::Paths(k) | PathSelector::Lengths(k)) = &p.selector {
            ty(k, sc, cx)?;
        }
        condition(p.where_.as_ref(), sc, cx)?;
    }
    condition(m.where_.as_ref(), sc, cx)
}

/// A projection's scope: what it projects, each by its alias, its written text, or its variable's name.
fn projection(p: &Projection, sc: &Scope, cx: &mut Cx<'_>) -> Result<Scope, Mismatch> {
    let mut out = if p.star { sc.clone() } else { Scope::new() };
    for item in &p.items {
        let t = ty(item.reads(), sc, cx)?;
        let name = item.alias.clone().or_else(|| item.text.clone()).or_else(|| match &item.expr {
            Expr::Var(v) => Some(v.clone()),
            _ => None,
        });
        if let Some(n) = name {
            out.insert(n, t);
        }
    }
    // ORDER BY may read both what was projected and what was in scope before.
    let mut both = sc.clone();
    for (k, v) in &out {
        both.insert(k.clone(), *v);
    }
    for o in &p.order {
        let t = ty(&o.expr, &both, cx)?;
        form("site", "order_by", t, "ORDER BY")?;
    }
    if let Some(s) = &p.skip {
        let t = ty(s, sc, cx)?;
        form("site", "skip", t, "SKIP")?;
    }
    if let Some(l) = &p.limit {
        let t = ty(l, sc, cx)?;
        form("site", "limit", t, "LIMIT")?;
    }
    Ok(out)
}

fn op_name(op: BinOp) -> &'static str {
    match op {
        BinOp::Add => "+",
        BinOp::Sub => "-",
        BinOp::Mul => "*",
        BinOp::Div => "/",
        BinOp::Mod => "%",
        BinOp::Pow => "^",
        BinOp::Eq => "=",
        BinOp::Neq => "<>",
        BinOp::Lt => "<",
        BinOp::Le => "<=",
        BinOp::Gt => ">",
        BinOp::Ge => ">=",
        BinOp::StartsWith => "STARTS WITH",
        BinOp::EndsWith => "ENDS WITH",
        BinOp::Contains => "CONTAINS",
        BinOp::Regex => "=~",
    }
}

/// A binary operator's operands: refused where, for every kind the left may have, its measured right operands hold
/// every kind the right may have and none of them compiled.
fn binary(op: &str, l: Ty, r: Ty) -> Result<(), Mismatch> {
    let (Some(lk), Some(rk)) = (l.kinds(), r.kinds()) else {
        return Ok(());
    };
    if lk == 0 || rk == 0 {
        return Ok(());
    }
    for (i, _) in measured::PROBES.iter().enumerate() {
        if lk & (1 << i) == 0 {
            continue;
        }
        let Some((_, _, m, c)) = measured::OPS.iter().find(|(o, left, _, _)| *o == op && usize::from(*left) == i) else {
            // A left kind with no table for this operator constrains nothing.
            return Ok(());
        };
        if rk & !m != 0 || rk & c != 0 {
            return Ok(());
        }
    }
    Err(Mismatch { site: format!("the operator {op}"), got: format!("{} {op} {}", l.named(), r.named()) })
}

/// The result of a binary operator, where the pass can say it.
fn binary_result(op: BinOp, l: Ty, r: Ty) -> Ty {
    let (Some(lk), Some(rk)) = (l.kinds(), r.kinds()) else {
        return match op {
            BinOp::Eq | BinOp::Neq | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge | BinOp::StartsWith
            | BinOp::EndsWith | BinOp::Contains | BinOp::Regex => Ty::of(BOOL),
            _ => Ty::ANY,
        };
    };
    match op {
        BinOp::Eq | BinOp::Neq | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge | BinOp::StartsWith | BinOp::EndsWith
        | BinOp::Contains | BinOp::Regex => Ty::of(BOOL),
        BinOp::Add if lk == STR || rk == STR => Ty::of(STR),
        BinOp::Add if lk & !LISTS == 0 || rk & !LISTS == 0 => Ty::of(LISTS),
        BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Mod if lk == INT && rk == INT => Ty::of(INT),
        BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Mod
            if lk & !NUMBERS == 0 && rk & !NUMBERS == 0 && (lk | rk) & FLOAT != 0 =>
        {
            Ty::of(FLOAT)
        }
        BinOp::Pow if lk & !NUMBERS == 0 && rk & !NUMBERS == 0 => Ty::of(FLOAT),
        BinOp::Add | BinOp::Sub if lk & !TEMPORALS == 0 && rk == DURATION => Ty::of(lk),
        BinOp::Add if lk == DURATION && rk & !TEMPORALS == 0 => Ty::of(rk),
        BinOp::Add | BinOp::Sub if lk == DURATION && rk == DURATION => Ty::of(DURATION),
        _ => Ty::ANY,
    }
}

/// An expression's type, refusing a mismatch inside it on the way.
fn ty(e: &Expr, sc: &Scope, cx: &mut Cx<'_>) -> Result<Ty, Mismatch> {
    if cx.depth > MAX_DEPTH {
        return Ok(Ty::ANY);
    }
    cx.depth += 1;
    let out = ty_of(e, sc, cx);
    cx.depth -= 1;
    out.map(|t| if matches!(e, Expr::List(_) | Expr::Map(_)) { t } else { t.worked_out() })
}

fn ty_of(e: &Expr, sc: &Scope, cx: &mut Cx<'_>) -> Result<Ty, Mismatch> {
    Ok(match e {
        Expr::Null => Ty::of(NULL),
        Expr::Bool(_) => Ty::of(BOOL),
        Expr::Int(_) => Ty::of(INT),
        Expr::Float(_) => Ty::of(FLOAT),
        Expr::Str(_) => Ty::of(STR),
        Expr::Param(p) => cx.params.get(p).copied().unwrap_or(Ty::ANY),
        Expr::Var(v) => widened(sc.get(v).copied().unwrap_or(Ty::ANY)),
        Expr::List(items) => {
            let mut all = Ty::of(0);
            for x in items {
                all = all.union(ty(x, sc, cx)?);
            }
            match all.kinds() {
                _ if items.is_empty() => Ty::of(L_NOTHING),
                Some(k) if k == INT => Ty::of(L_INT),
                Some(k) if k == FLOAT => Ty::of(L_FLOAT),
                Some(k) if k == STR => Ty::of(L_STR),
                _ => Ty::of(LISTS),
            }
        }
        Expr::Map(kv) => {
            for (_, x) in kv {
                ty(x, sc, cx)?;
            }
            Ty::of(MAP)
        }
        Expr::Prop(base, _) => {
            let t = ty(base, sc, cx)?;
            form("access", "prop", t, "a property access")?;
            Ty::ANY
        }
        Expr::Index(base, idx) => {
            let b = ty(base, sc, cx)?;
            let i = ty(idx, sc, cx)?;
            if b.within(LISTS) {
                form("access", "index", i, "a list index")?;
            }
            if i.within(INT) {
                form("access", "indexed_by_int", b, "what an integer indexes")?;
            } else if i.within(STR) {
                form("access", "indexed_by_str", b, "what a string indexes")?;
            }
            b.element()
        }
        Expr::Slice { of, from, to } => {
            let t = ty(of, sc, cx)?;
            if let Some(f) = from {
                let ft = ty(f, sc, cx)?;
                form("access", "slice_from", ft, "a slice bound")?;
            }
            if let Some(x) = to {
                let xt = ty(x, sc, cx)?;
                form("access", "slice_to", xt, "a slice bound")?;
            }
            if t.within(LISTS) { t } else { Ty::ANY }
        }
        Expr::Bin(op, l, r) => {
            let lt = ty(l, sc, cx)?;
            let rt = ty(r, sc, cx)?;
            binary(op_name(*op), lt, rt)?;
            binary_result(*op, lt, rt)
        }
        Expr::And(l, r) | Expr::Or(l, r) | Expr::Xor(l, r) => {
            let name = match e {
                Expr::And(..) => "and",
                Expr::Or(..) => "or",
                _ => "xor",
            };
            for x in [l, r] {
                let t = ty(x, sc, cx)?;
                form("context", name, t, "an operand of a boolean operator")?;
            }
            Ty::of(BOOL)
        }
        Expr::Not(x) => {
            let t = ty(x, sc, cx)?;
            form("op", "not", t, "NOT")?;
            Ty::of(BOOL)
        }
        Expr::Neg(x) => {
            let t = ty(x, sc, cx)?;
            form("op", "neg", t, "a negation")?;
            if t.within(NUMBERS) { t } else { Ty::ANY }
        }
        Expr::IsNull { of, .. } => {
            ty(of, sc, cx)?;
            Ty::of(BOOL)
        }
        Expr::In(l, r) => {
            let lt = ty(l, sc, cx)?;
            let rt = ty(r, sc, cx)?;
            binary("IN", lt, rt)?;
            Ty::of(BOOL)
        }
        Expr::Call { name, args, star, .. } => {
            if e.as_fold().is_some() {
                // A long arithmetic chain the parser wrote as a call: its operands are not walked here.
                return Ok(Ty::ANY);
            }
            if *star {
                return Ok(if name == "count" { Ty::of(INT) } else { Ty::ANY });
            }
            let arity = args.len();
            // A function with no row in the table is refused nothing, whatever its signature says: Neo4j compiles
            // `point.distance('here', n.at)` and answers null.
            for (pos, a) in args.iter().enumerate() {
                let t = ty(a, sc, cx)?;
                let site = measured::FN_ARGS
                    .iter()
                    .find(|(f, n, p, _, _)| *f == name.as_str() && usize::from(*n) == arity && usize::from(*p) == pos);
                if let Some((_, _, _, m, c)) = site {
                    at(|| format!("an argument of {name}()"), t, *m, *c)?;
                }
            }
            measured::FN_RESULTS
                .iter()
                .find(|(f, n, _)| *f == name.as_str() && usize::from(*n) == arity)
                .map_or(Ty::ANY, |(_, _, k)| Ty::of(*k))
        }
        Expr::Case { subject, arms, otherwise } => {
            if let Some(s) = subject {
                ty(s, sc, cx)?;
            }
            let mut out = Ty::of(0);
            for (when, then) in arms {
                let w = ty(when, sc, cx)?;
                if subject.is_none() {
                    form("context", "case_when", w, "CASE WHEN")?;
                }
                out = out.union(ty(then, sc, cx)?);
            }
            match otherwise {
                Some(o) => out.union(ty(o, sc, cx)?),
                None => out.union(Ty::of(NULL)),
            }
        }
        Expr::ListComp { var, source, filter, map } => {
            let s = ty(source, sc, cx)?;
            let mut inner = sc.clone();
            inner.insert(var.clone(), s.element());
            if let Some(f) = filter {
                ty(f, &inner, cx)?;
            }
            match map {
                Some(m) => {
                    let t = ty(m, &inner, cx)?;
                    match t.kinds() {
                        Some(k) if k == INT => Ty::of(L_INT),
                        Some(k) if k == FLOAT => Ty::of(L_FLOAT),
                        Some(k) if k == STR => Ty::of(L_STR),
                        _ => Ty::of(LISTS),
                    }
                }
                None => {
                    if s.within(LISTS) {
                        s
                    } else {
                        Ty::of(LISTS)
                    }
                }
            }
        }
        Expr::Reduce { acc, init, var, source, step } => {
            ty(init, sc, cx)?;
            let s = ty(source, sc, cx)?;
            let mut inner = sc.clone();
            inner.insert(acc.clone(), Ty::ANY);
            inner.insert(var.clone(), s.element());
            ty(step, &inner, cx)?;
            Ty::ANY
        }
        Expr::HasLabels { of, .. } => {
            let t = ty(of, sc, cx)?;
            form("access", "has_labels", t, "a label test")?;
            Ty::of(BOOL)
        }
        Expr::PatternPredicate(_) => Ty::of(BOOL),
        Expr::ListPredicate { var, source, filter, .. } => {
            let s = ty(source, sc, cx)?;
            let mut inner = sc.clone();
            inner.insert(var.clone(), s.element());
            ty(filter, &inner, cx)?;
            Ty::of(BOOL)
        }
        Expr::MapProjection { of, .. } => {
            ty(of, sc, cx)?;
            Ty::of(MAP)
        }
        Expr::ExistsSub(body) => {
            subquery(body, sc, cx)?;
            Ty::of(BOOL)
        }
        Expr::CountSub(body) => {
            subquery(body, sc, cx)?;
            Ty::of(INT)
        }
        Expr::RowsSub(body) => {
            query(&body.query, sc, cx)?;
            match body.gives {
                Gives::List => Ty::of(LISTS),
                Gives::Count => Ty::of(INT),
            }
        }
        Expr::PatternComp { path, filter, map } => {
            let mut inner = sc.clone();
            bind_path(path, &mut inner, cx)?;
            if let Some(f) = filter {
                ty(f, &inner, cx)?;
            }
            ty(map, &inner, cx)?;
            Ty::of(LISTS)
        }
    })
}

fn subquery(body: &SubqueryBody, sc: &Scope, cx: &mut Cx<'_>) -> Result<(), Mismatch> {
    match body {
        SubqueryBody::Pattern { pattern: p, where_, bare: _ } => {
            let mut inner = sc.clone();
            bind_pattern(p, &mut inner, cx)?;
            if let Some(w) = where_ {
                let t = ty(w, &inner, cx)?;
                form("context", "where", t, "WHERE")?;
            }
        }
        SubqueryBody::Query(q) => {
            single(q, sc, cx)?;
        }
    }
    Ok(())
}
