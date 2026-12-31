//! What a parsed statement holds on the heap, as the statement cache charges
//! it (L-1186).
//!
//! A charge per byte of text was measured on the statements applications
//! send, and a client chooses its text: `RETURN [0],[0],…` holds over a
//! hundred bytes for each of its own, two and a half times what that charge
//! counted, so a tenant filling its share with such texts held the cache to
//! more than its budget. What a statement holds is what parsing it built, so
//! that is what is counted, by walking it once as it is cached: every string,
//! vector and box it owns, at its capacity, and each allocation rounded up to
//! the allocator's granule with the allocator's own header besides — what the
//! process's memory holds for it, not only what was asked for.
//!
//! Every node of the statement is matched whole, with no wildcard and no
//! `..`: a variant or a field added to the syntax tree fails to build until
//! it is counted here. An administrative statement is the exception. It
//! holds names and lists of names copied from its text and no expression,
//! so it is charged by its text ([`ADMIN_BYTES_PER_TEXT_BYTE`]); its
//! commands are many and change often, and every name it holds is at least
//! as long in the text that named it.
//!
//! The walk recurses as the statement nests, as dropping the statement does:
//! the parser's stack budget, which bounds every walk of what it accepts,
//! bounds this one.

use crate::ast::{Expr, MapProjectionItem};
use crate::stmt::{
    Batches, Clause, MatchPaths, NamePlace, NamedClause, NodePattern, OrderItem, PathGroup, PathMatch, PathPattern, PathSelector, PathSight, PathStep,
    Pattern, ProjItem, Projection, Query, RelPattern, RemoveItem, RowsBody, SchemaCmd, Search, SearchFilter, SetItem,
    ShowTail, SingleQuery, Stmt, SubqueryBody,
};

/// The allocator's granule: every allocation is rounded up to it.
const GRANULE: usize = 16;

/// What the allocator keeps beside each allocation: its header.
const HEADER: usize = 16;

/// What an administrative statement is charged for each byte of its text:
/// each name it holds is a copy of text at least as long, at most a string
/// of three words with its allocation, and each entry of a list of names is
/// at least four bytes of text (`'a',`) for a string in a vector that may be
/// twice as long as it holds.
const ADMIN_BYTES_PER_TEXT_BYTE: usize = 40;

/// What an allocation of `bytes` holds: none for none, else rounded up to the
/// granule with the header besides.
pub(super) fn alloc(bytes: usize) -> usize {
    if bytes == 0 { 0 } else { bytes.div_ceil(GRANULE) * GRANULE + HEADER }
}

/// A string's buffer, at its capacity.
fn owned(s: &String) -> usize {
    alloc(s.capacity())
}

fn opt_string(s: &Option<String>) -> usize {
    s.as_ref().map_or(0, owned)
}

/// A vector's buffer at its capacity, and what each element owns.
fn vec<T>(v: &Vec<T>, each: impl Fn(&T) -> usize) -> usize {
    alloc(v.capacity() * size_of::<T>()) + v.iter().map(each).sum::<usize>()
}

fn strings(v: &Vec<String>) -> usize {
    vec(v, owned)
}

/// A box's allocation and what its value owns.
fn boxed<T>(b: &T, inner: impl Fn(&T) -> usize) -> usize {
    alloc(size_of::<T>()) + inner(b)
}

fn expr_box(e: &Expr) -> usize {
    boxed(e, expr)
}

fn opt_expr(e: &Option<Expr>) -> usize {
    e.as_ref().map_or(0, expr)
}

fn opt_expr_box(e: &Option<Box<Expr>>) -> usize {
    e.as_deref().map_or(0, expr_box)
}

/// What a statement's planner hints hold beside it (ledger L-2124): their
/// shared slice, with its counts, and every name each owns. None for none.
pub(super) fn hints(hints: &super::IndexHints) -> usize {
    hints.as_deref().map_or(0, |all| {
        alloc(2 * size_of::<usize>() + size_of_val(all))
            + all
                .iter()
                .map(|h| {
                    let crate::stmt::IndexHint {
                        kind: _,
                        var,
                        label,
                        props,
                        on_pattern: _,
                        on_relationships: _,
                        namespace: _,
                    } = h;
                    owned(var) + owned(label) + strings(props)
                })
                .sum::<usize>()
    })
}

/// What `stmt`, parsed from `text`, holds on the heap beyond its own size.
pub(super) fn stmt(text: &str, stmt: &Stmt) -> usize {
    match stmt {
        Stmt::Query(q) => query(q),
        Stmt::Schema(s) => schema(s),
        Stmt::Admin(_) => text.len().saturating_mul(ADMIN_BYTES_PER_TEXT_BYTE),
    }
}

fn query(q: &Query) -> usize {
    match q {
        Query::Single(s) => single(s),
        Query::Union { all: _, arms } => vec(arms, single),
    }
}

fn single(q: &SingleQuery) -> usize {
    let SingleQuery { clauses } = q;
    vec(clauses, clause)
}

fn clause(c: &Clause) -> usize {
    match c {
        Clause::Match {
            optional: _,
            pattern: p,
            where_,
        } => pattern(p) + opt_expr(where_),
        Clause::Unwind { expr: e, alias } => expr(e) + owned(alias),
        Clause::With { proj, where_ } => projection(proj) + opt_expr(where_),
        Clause::Return { proj } => projection(proj),
        Clause::Create { pattern: p } => pattern(p),
        Clause::Merge {
            path,
            on_create,
            on_match,
        } => path_pattern(path) + vec(on_create, set_item) + vec(on_match, set_item),
        Clause::Set { items } => vec(items, set_item),
        Clause::Remove { items } => vec(items, remove_item),
        Clause::Delete { detach: _, exprs } => vec(exprs, expr),
        Clause::Foreach { var, source, updates } => owned(var) + expr(source) + vec(updates, clause),
        Clause::Use { namespace: _ } | Clause::Finish => 0,
        Clause::CallSubquery {
            query: q,
            batches,
            imports,
            optional: _,
        } => {
            let batches = batches.as_ref().map_or(0, |b| {
                boxed(&**b, |b| {
                    let Batches { concurrent: _, at_once, rows, on_error: _, retries: _, retry_for, status } = b;
                    opt_expr(at_once) + opt_expr(rows) + opt_expr(retry_for) + opt_string(status)
                })
            });
            boxed(&**q, query) + strings(imports) + batches
        }
        Clause::Search(s) => boxed(&**s, search),
        Clause::MatchPaths(m) => boxed(&**m, match_paths),
        Clause::Named(n) => boxed(&**n, |NamedClause { clause: c, places, called: _ }| {
            clause(c) + vec(places, |NamePlace { at: _, which: _, name, nth: _ }| expr(name))
        }),
        Clause::CallProcedure {
            name,
            args,
            yields,
            where_,
        } => owned(name) + vec(args, expr) + vec(yields, yield_item) + opt_expr(where_),
    }
}

fn yield_item((name, alias): &(String, Option<String>)) -> usize {
    owned(name) + opt_string(alias)
}

fn pattern(p: &Pattern) -> usize {
    let Pattern { paths } = p;
    vec(paths, path_pattern)
}

fn path_pattern(p: &PathPattern) -> usize {
    let PathPattern {
        var,
        shortest: _,
        start,
        hops,
    } = p;
    opt_string(var) + node(start) + vec(hops, |(r, n)| rel(r) + node(n))
}

fn node(n: &NodePattern) -> usize {
    let NodePattern { var, labels, props } = n;
    opt_string(var) + strings(labels) + opt_expr(props)
}

fn rel(r: &RelPattern) -> usize {
    let RelPattern {
        var,
        types,
        dir: _,
        props,
        length: _,
        each,
    } = r;
    opt_string(var) + strings(types) + opt_expr(props) + each.as_ref().map_or(0, |(name, e)| owned(name) + expr(e))
}

fn match_paths(m: &MatchPaths) -> usize {
    let MatchPaths {
        optional: _,
        paths,
        where_,
        seen,
    } = m;
    let named = |s: &Option<(String, Expr)>| s.as_ref().map_or(0, |(name, e)| owned(name) + expr(e));
    let sight = seen.as_ref().map_or(0, |s| {
        let PathSight { node, rel } = s;
        named(node) + named(rel)
    });
    vec(paths, path_match) + opt_expr(where_) + sight
}

fn path_match(p: &PathMatch) -> usize {
    let PathMatch {
        var,
        selector,
        mode: _,
        start,
        steps,
        where_,
    } = p;
    let count = match selector {
        Some(PathSelector::Paths(k) | PathSelector::Lengths(k)) => expr(k),
        None => 0,
    };
    let step = |s: &PathStep| match s {
        PathStep::Hop(r) => rel(r),
        PathStep::Group(g) => boxed(&**g, path_group),
    };
    opt_string(var) + count + node(start) + vec(steps, |(s, n)| step(s) + node(n)) + opt_expr(where_)
}

fn path_group(g: &PathGroup) -> usize {
    let PathGroup {
        start,
        hops,
        min: _,
        max: _,
        where_,
    } = g;
    node(start) + vec(hops, |(r, n)| rel(r) + node(n)) + opt_expr(where_)
}

fn projection(p: &Projection) -> usize {
    let Projection {
        distinct: _,
        star: _,
        items,
        order,
        skip,
        limit,
    } = p;
    vec(items, proj_item) + vec(order, order_item) + opt_expr(skip) + opt_expr(limit)
}

fn proj_item(i: &ProjItem) -> usize {
    let ProjItem { expr: e, alias, text } = i;
    expr(e) + opt_string(alias) + opt_string(text)
}

fn order_item(o: &OrderItem) -> usize {
    let OrderItem { expr: e, desc: _ } = o;
    expr(e)
}

fn set_item(s: &SetItem) -> usize {
    match s {
        SetItem::Prop { base, key, value } => expr(base) + owned(key) + expr(value),
        SetItem::Replace { var, value } | SetItem::Merge { var, value } => owned(var) + expr(value),
        SetItem::Labels { var, labels } => owned(var) + strings(labels),
    }
}

fn remove_item(r: &RemoveItem) -> usize {
    match r {
        RemoveItem::Prop { base, key } => expr(base) + owned(key),
        RemoveItem::Labels { var, labels } => owned(var) + strings(labels),
    }
}

fn search(s: &Search) -> usize {
    let Search {
        optional: _,
        on_relationships: _,
        var,
        kind: _,
        index,
        query: q,
        filters,
        skip,
        limit,
        score,
        post,
    } = s;
    owned(var) + owned(index) + expr(q) + vec(filters, filter) + opt_expr(skip) + expr(limit) + opt_string(score) + opt_expr(post)
}

fn filter(f: &SearchFilter) -> usize {
    let SearchFilter { prop, op: _, operand } = f;
    owned(prop) + expr(operand)
}

fn subquery(b: &SubqueryBody) -> usize {
    match b {
        SubqueryBody::Pattern { pattern: p, where_, bare: _ } => pattern(p) + opt_expr(where_),
        SubqueryBody::Query(q) => single(q),
    }
}

fn schema(s: &SchemaCmd) -> usize {
    match s {
        SchemaCmd::CreateVectorIndex {
            name,
            if_not_exists: _,
            labels,
            prop,
            with,
            options,
            on_relationships: _,
        } => owned(name) + strings(labels) + owned(prop) + strings(with) + opt_expr(options),
        SchemaCmd::CreateFulltextIndex {
            name,
            if_not_exists: _,
            labels,
            props,
            options,
            on_relationships: _,
        } => owned(name) + strings(labels) + strings(props) + opt_expr(options),
        SchemaCmd::CreateTrigramIndex {
            name,
            if_not_exists: _,
            label,
            prop,
        } => owned(name) + owned(label) + owned(prop),
        SchemaCmd::CreateSparseIndex {
            name,
            if_not_exists: _,
            label,
            prop,
            with,
            options,
        } => owned(name) + owned(label) + owned(prop) + strings(with) + opt_expr(options),
        SchemaCmd::CreateRangeIndex {
            name,
            if_not_exists: _,
            label,
            props,
            on_relationships: _,
        } => opt_string(name) + owned(label) + strings(props),
        SchemaCmd::CreatePointIndex {
            name,
            if_not_exists: _,
            label,
            prop,
            options,
        } => opt_string(name) + owned(label) + owned(prop) + opt_expr(options),
        SchemaCmd::CreateUnsupportedIndex {
            kind,
            name,
            on_relationships: _,
        } => owned(kind) + opt_string(name),
        SchemaCmd::CreateConstraint {
            name,
            if_not_exists: _,
            label,
            props,
            kind: _,
            of_type,
            on_relationships: _,
        } => {
            opt_string(name) + owned(label) + strings(props) + of_type.as_ref().map_or(0, |t| t.owned(alloc))
        }
        SchemaCmd::Show {
            subject,
            kind,
            tail: _,
            then,
        } => owned(subject) + opt_string(kind) + then.as_deref().map_or(0, |t| boxed(t, show_tail)),
        SchemaCmd::Transactions(cmd) => boxed(&**cmd, on_transactions),
        SchemaCmd::DropIndex { name, if_exists: _ } | SchemaCmd::DropConstraint { name, if_exists: _ } => owned(name),
    }
}

fn on_transactions(cmd: &crate::clause::TransactionsCmd) -> usize {
    use crate::clause::{TransactionIds, TransactionsCmd};
    let TransactionsCmd { terminate: _, ids, yields: _, then } = cmd;
    let named = match ids {
        None => 0,
        Some(TransactionIds::Written(ids)) => strings(ids),
        Some(TransactionIds::Param(name)) => owned(name),
    };
    named + then.as_deref().map_or(0, |t| boxed(t, show_tail))
}

fn show_tail(t: &ShowTail) -> usize {
    let ShowTail {
        yields,
        order,
        skip,
        limit,
        where_,
        rest,
    } = t;
    yields.as_ref().map_or(0, |y| vec(y, yield_item))
        + vec(order, order_item)
        + opt_expr(skip)
        + opt_expr(limit)
        + opt_expr(where_)
        + vec(rest, clause)
}

/// What an expression owns beyond its own size.
pub(super) fn expr(e: &Expr) -> usize {
    match e {
        Expr::Null | Expr::Bool(_) | Expr::Int(_) | Expr::Float(_) => 0,
        Expr::Str(s) | Expr::Param(s) | Expr::Var(s) => owned(s),
        Expr::List(items) => vec(items, expr),
        Expr::Map(entries) => vec(entries, |(k, v)| owned(k) + expr(v)),
        Expr::Prop(of, key) => expr_box(of) + owned(key),
        Expr::Index(a, b) | Expr::In(a, b) | Expr::And(a, b) | Expr::Or(a, b) | Expr::Xor(a, b) => {
            expr_box(a) + expr_box(b)
        }
        Expr::Bin(_, a, b) => expr_box(a) + expr_box(b),
        Expr::Slice { of, from, to } => expr_box(of) + opt_expr_box(from) + opt_expr_box(to),
        Expr::Not(a) | Expr::Neg(a) => expr_box(a),
        Expr::IsNull { of, negated: _ } => expr_box(of),
        Expr::Call {
            name,
            distinct: _,
            args,
            star: _,
        } => owned(name) + vec(args, expr),
        Expr::Case {
            subject,
            arms,
            otherwise,
        } => opt_expr_box(subject) + vec(arms, |(w, t)| expr(w) + expr(t)) + opt_expr_box(otherwise),
        Expr::ListComp {
            var,
            source,
            filter,
            map,
        } => owned(var) + expr_box(source) + opt_expr_box(filter) + opt_expr_box(map),
        Expr::Reduce {
            acc,
            init,
            var,
            source,
            step,
        } => owned(acc) + expr_box(init) + owned(var) + expr_box(source) + expr_box(step),
        Expr::HasLabels { of, labels } => expr_box(of) + strings(labels),
        Expr::PatternPredicate(p) => boxed(&**p, path_pattern),
        Expr::ListPredicate {
            kind: _,
            var,
            source,
            filter,
        } => owned(var) + expr_box(source) + expr_box(filter),
        Expr::MapProjection { of, items } => expr_box(of) + vec(items, map_projection_item),
        Expr::ExistsSub(b) | Expr::CountSub(b) => boxed(&**b, subquery),
        Expr::RowsSub(b) => boxed(&**b, |RowsBody { gives: _, query: q }| query(q)),
        Expr::PatternComp { path, filter, map } => boxed(&**path, path_pattern) + opt_expr_box(filter) + expr_box(map),
    }
}

fn map_projection_item(i: &MapProjectionItem) -> usize {
    match i {
        MapProjectionItem::Property(s) | MapProjectionItem::Variable(s) => owned(s),
        MapProjectionItem::AllProperties => 0,
        MapProjectionItem::Entry(k, v) => owned(k) + expr(v),
    }
}

/// What `q` holds on the heap beyond its own size.
pub(super) fn of_query(q: &Query) -> usize {
    query(q)
}
