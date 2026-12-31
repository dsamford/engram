//! A NAME FROM AROUND STAYS THROUGH THE WHOLE BODY. What `CALL (x) { … }` lists, and every name around an `EXISTS`, a
//! `COUNT` or a `COLLECT`, can be read anywhere in it: no `WITH` of the body takes it away. What a body takes in by a
//! `WITH` that begins it is an ordinary name, and goes with the next one that doesn't hand it on.
//!
//! ONE PLACE KNOWS IT, this one, once a statement is read: a `WITH` that would let go of such a name, where a clause after
//! it reads it, gets it as an item. So whatever reads a statement (its scopes, its types, what it does with an encrypted
//! property, both ways of running it) finds the name handed on, and none has to be told. A statement in which nothing is
//! read that a `WITH` let go of is left as it was read.
//!
//! A NAME LASTS UNTIL THE BODY MAKES IT ANEW, by `WITH … AS x`, `UNWIND … AS x`, a `YIELD`, a path's name, a `CREATE` of
//! it: from there it is the body's own.
//!
//! BESIDE AN AGGREGATE it is no key to group by: `WITH count(n) AS c` has its one row over nothing too, and `x` is one
//! value for all the body's rows. The item is then written so that it aggregates ([`ProjItem::hands_on`]).

use std::collections::{BTreeMap, BTreeSet};

use super::gql::{Told, aggregate_in, declare, outside_subqueries};
use crate::ast::{BinOp, Expr};
use crate::parser::ParseError;
use crate::stmt::{
    Clause, PathPattern, PathSelector, PathStep, Pattern, ProjItem, Projection, Query, RemoveItem, SetItem,
    SingleQuery, SubqueryBody,
};

type Names = BTreeSet<String>;

/// How many names one statement's `WITH`s hand on at the most.
///
/// Each is an item that nobody wrote, made as the statement is read, where no memory is charged and no stop is heard. A
/// text of `n` names and `m` `WITH`s makes `n * m` of them: 200 KB could ask for millions. An item takes some hundreds of
/// bytes, so these take some tens of megabytes. Four hundred names
/// go through as many `WITH`s as the parser takes in one body, which are fewer than a hundred and fifty.
pub const NAMES_HANDED_ON_MOST: usize = 65_536;

/// A name as long as this counts for one more, and so on: an item holds its name.
const A_LONG_NAME: usize = 64;

/// How many names may still be handed on in a statement: `None` once one more was asked for.
struct Room(Option<usize>);

impl Room {
    /// Whether there is room for `names`, asked before an item is made of any.
    fn takes(&mut self, names: &[&String]) -> bool {
        let asked = names.iter().map(|x| 1 + x.len() / A_LONG_NAME).sum::<usize>();
        self.0 = self.0.and_then(|left| left.checked_sub(asked));
        self.0.is_some()
    }
}

/// Hands on, in every body of `q`, the names from around it that it reads after a `WITH`; refused past
/// [`NAMES_HANDED_ON_MOST`].
pub(super) fn carry(q: &mut Query) -> Result<(), ParseError> {
    let mut room = Room(Some(NAMES_HANDED_ON_MOST));
    arms_mut(q).iter_mut().filter(|arm| has_a_body(arm)).for_each(|arm| {
        body(arm, Names::new(), Names::new(), &mut room);
    });
    match room.0 {
        Some(_) => Ok(()),
        None => Err(ParseError::HandedOnTooOften { most: NAMES_HANDED_ON_MOST }),
    }
}

fn arms_mut(q: &mut Query) -> &mut [SingleQuery] {
    match q {
        Query::Single(q) => std::slice::from_mut(q),
        Query::Union { arms, .. } => arms,
    }
}

fn has_a_body(q: &SingleQuery) -> bool {
    q.clauses.iter().any(|c| {
        matches!(c, Clause::CallSubquery { .. } | Clause::Foreach { .. }) || exprs(c).iter().any(|e| e.has_subquery())
    })
}

/// The body `q`, which begins with the names `bound`, of which `lasting` stay. Answers the names its rows are given out
/// by where it ends in a `RETURN`.
fn body(q: &mut SingleQuery, mut bound: Names, mut lasting: Names, room: &mut Room) -> Names {
    // Those that are there only because they were handed on here.
    let mut carried = Names::new();
    let mut given = Names::new();
    let last = last_read(&q.clauses, &lasting);
    for (at, c) in q.clauses.iter_mut().enumerate() {
        let returned = bodies_of(c, &bound, &lasting, room);
        if let Clause::With { proj, where_ } = c {
            let behind = |x: &String| last.get(x).is_some_and(|clause| *clause > at);
            hand_on(proj, where_.as_ref(), &behind, &mut lasting, &mut carried, room);
        }
        // Refused: nothing more is looked at.
        if room.0.is_none() {
            break;
        }
        if let Clause::Return { proj } = c {
            as_without(proj, &bound, &carried);
            given = if proj.star { bound.clone() } else { Names::new() };
            given.extend(proj.items.iter().filter_map(name_of).map(str::to_string));
        }
        for anew in made_by(c).iter().chain(&returned) {
            lasting.remove(anew);
            carried.remove(anew);
        }
        declare(c, &mut bound);
        bound.extend(returned);
    }
    given
}

/// `proj`, a `WITH`'s, with every name of `lasting` it would let go of and something behind it reads: its own `WHERE`, its
/// order where that sees what it gives alone, or a clause behind it, which `behind` tells. Nothing where there is no room.
fn hand_on(
    proj: &mut Projection,
    where_: Option<&Expr>,
    behind: &dyn Fn(&String) -> bool,
    lasting: &mut Names,
    carried: &mut Names,
    room: &mut Room,
) {
    if proj.star {
        return;
    }
    let given: Names = proj.items.iter().filter_map(name_of).map(str::to_string).collect();
    let aggregates = proj.items.iter().any(|it| aggregate_in(&it.expr).is_some());
    let mut here = Names::new();
    where_.into_iter().for_each(|e| read_in(e, lasting, &mut here));
    if aggregates || proj.distinct {
        proj.order.iter().for_each(|o| read_in(&o.expr, lasting, &mut here));
    }
    lasting.retain(|x| given.contains(x) || here.contains(x) || behind(x));
    let names: Vec<&String> = lasting.iter().filter(|x| !given.contains(*x)).collect();
    if !room.takes(&names) {
        return;
    }
    proj.items.extend(names.iter().map(|x| ProjItem::handing_on(x, aggregates)));
    carried.retain(|x| !given.contains(x) && lasting.contains(x));
    carried.extend(names.into_iter().cloned());
}

/// `RETURN *` gives what it gave: the names of `bound` that are not there by being handed on here alone.
fn as_without(proj: &mut Projection, bound: &Names, carried: &Names) {
    if !proj.star || carried.is_empty() {
        return;
    }
    let own: Vec<ProjItem> = {
        let given: Vec<&str> = proj.items.iter().filter_map(name_of).collect();
        bound
            .iter()
            .filter(|x| !carried.contains(*x) && !given.contains(&x.as_str()))
            .map(|x| ProjItem::synthetic(Expr::Var(x.clone()), None))
            .collect()
    };
    if own.is_empty() && proj.items.is_empty() {
        return;
    }
    proj.star = false;
    drop(proj.items.splice(0..0, own));
}

/// The name a clause behind refers to a column by.
fn name_of(it: &ProjItem) -> Option<&str> {
    match (&it.alias, &it.expr) {
        (Some(alias), _) => Some(alias),
        (None, Expr::Var(x)) => Some(x),
        _ => None,
    }
}

impl ProjItem {
    /// The item that hands on `x`, a name from around a body, whose clause `aggregates` or not.
    fn handing_on(x: &str, aggregates: bool) -> ProjItem {
        let it = Expr::Var(x.to_string());
        let expr = if aggregates {
            // True whatever the rows are, and none. It is worked out over a group, as every item that aggregates is, and
            // is no key of one.
            let rows = Expr::Call { name: "count".into(), distinct: false, args: Vec::new(), star: true };
            let always = Expr::Bin(BinOp::Ge, Box::new(rows), Box::new(Expr::Int(0)));
            Expr::Case { subject: None, arms: vec![(always, it)], otherwise: None }
        } else {
            it
        };
        ProjItem { expr, alias: Some(x.to_string()), text: Some(String::new()) }
    }

    /// The name from around a body that this item hands on, where nobody wrote it and the parser did: its text is an
    /// empty one, which nothing that is written has.
    pub fn hands_on(&self) -> Option<&str> {
        self.alias.as_deref().filter(|_| self.text.as_deref() == Some(""))
    }

    /// What the item is of: its expression, and the name alone of one that hands a name on beside an aggregate.
    pub fn reads(&self) -> &Expr {
        match &self.expr {
            Expr::Case { subject: None, arms, otherwise: None } if self.hands_on().is_some() => match arms.as_slice() {
                [(_, it)] => it,
                _ => &self.expr,
            },
            e => e,
        }
    }

    /// [`ProjItem::reads`], to be rewritten.
    pub fn reads_mut(&mut self) -> &mut Expr {
        let inside = !std::ptr::eq(self.reads(), &self.expr);
        if !inside || !matches!(&self.expr, Expr::Case { arms, .. } if !arms.is_empty()) {
            return &mut self.expr;
        }
        match &mut self.expr {
            Expr::Case { arms, .. } => &mut arms[0].1,
            e => e,
        }
    }
}

// ── The bodies in a clause ──────────────────────────────────────────────

/// Every body that stands in `c`, where the names before it are `bound`, of which `lasting` stay. Answers the names a
/// `CALL` gives by `RETURN *`, which its text doesn't tell.
fn bodies_of(c: &mut Clause, bound: &Names, lasting: &Names, room: &mut Room) -> Names {
    let mut returned = Names::new();
    if exprs(c).iter().any(|e| e.has_subquery()) {
        // Behind the clause: what it leaves, and what stays whatever it leaves.
        let mut after = bound.clone();
        declare(c, &mut after);
        after.extend(lasting.iter().filter(|x| bound.contains(*x)).cloned());
        // A NAME IS AROUND A BODY ONLY WHERE IT IS THERE. A column's own name is not, in what the column is made of:
        // `RETURN COUNT { WITH 1 AS a MATCH (m) RETURN m } AS m`.
        match c {
            Clause::With { proj, where_ } => {
                in_projection(proj, bound, &after, room);
                where_.iter_mut().for_each(|e| bodies_in(e, &after, room));
            }
            Clause::Return { proj } => in_projection(proj, bound, &after, room),
            Clause::Unwind { .. } | Clause::Foreach { .. } | Clause::Delete { .. } => {
                exprs_mut(c, &mut |e| bodies_in(e, bound, room));
            }
            Clause::CallProcedure { args, where_, .. } => {
                args.iter_mut().for_each(|e| bodies_in(e, bound, room));
                where_.iter_mut().for_each(|e| bodies_in(e, &after, room));
            }
            _ => exprs_mut(c, &mut |e| bodies_in(e, &after, room)),
        }
    }
    match c {
        Clause::CallSubquery { query, imports, .. } => {
            for arm in arms_mut(query) {
                let all = imports.iter().any(|x| x == "*");
                let (names, lasting): (Names, Names) = if all {
                    (bound.clone(), bound.clone())
                } else if !imports.is_empty() {
                    (imports.iter().cloned().collect(), imports.iter().cloned().collect())
                } else if takes_in(arm).is_some() {
                    // What the WITH that begins it takes in goes as any name goes.
                    (bound.clone(), Names::new())
                } else {
                    (Names::new(), Names::new())
                };
                let star = matches!(arm.clauses.last(), Some(Clause::Return { proj }) if proj.star);
                let given = body(arm, names, lasting, room);
                if star {
                    // One that was there stays what it is.
                    returned.extend(given.into_iter().filter(|x| !bound.contains(x)));
                }
            }
        }
        Clause::Foreach { var, updates, .. } => {
            let mut within = bound.clone();
            within.insert(var.clone());
            let mut q = SingleQuery { clauses: std::mem::take(updates) };
            body(&mut q, within, Names::new(), room);
            *updates = q.clauses;
        }
        _ => {}
    }
    returned
}

/// The bodies in a projection's items, which stand among the names before it, and in its order, which sees those it gives
/// too.
fn in_projection(proj: &mut Projection, bound: &Names, after: &Names, room: &mut Room) {
    let both = bound | after;
    proj.items.iter_mut().for_each(|it| bodies_in(&mut it.expr, bound, room));
    proj.order.iter_mut().for_each(|o| bodies_in(&mut o.expr, &both, room));
    proj.skip.iter_mut().chain(&mut proj.limit).for_each(|e| bodies_in(e, bound, room));
}

/// The `WITH` that begins a `CALL`'s body, by which one that lists nothing takes names in.
fn takes_in(arm: &SingleQuery) -> Option<&Clause> {
    arm.clauses.iter().find(|c| !matches!(c, Clause::Use { .. })).filter(|c| matches!(c, Clause::With { .. }))
}

/// Every body in `e`, which stands among `names`.
fn bodies_in(e: &mut Expr, names: &Names, room: &mut Room) {
    if !e.has_subquery() {
        return;
    }
    let with = |more: &[&String]| {
        let mut n = names.clone();
        n.extend(more.iter().map(|x| (*x).clone()));
        n
    };
    let of_pattern = |p: &Pattern| {
        let mut n = names.clone();
        declare(&Clause::Create { pattern: p.clone() }, &mut n);
        n
    };
    match e {
        Expr::ExistsSub(of) | Expr::CountSub(of) => match of.as_mut() {
            SubqueryBody::Query(q) => {
                body(q, names.clone(), names.clone(), room);
            }
            SubqueryBody::Pattern { pattern, where_, bare: _ } => {
                let within = of_pattern(pattern);
                pattern.paths.iter_mut().for_each(|p| in_maps(p, &mut |x| bodies_in(x, &within, room)));
                where_.iter_mut().for_each(|x| bodies_in(x, &within, room));
            }
        },
        Expr::RowsSub(of) => arms_mut(&mut of.query).iter_mut().for_each(|arm| {
            body(arm, names.clone(), names.clone(), room);
        }),
        Expr::PatternPredicate(p) => in_maps(p, &mut |x| bodies_in(x, names, room)),
        Expr::PatternComp { path, filter, map } => {
            let within = of_pattern(&Pattern { paths: vec![(**path).clone()] });
            in_maps(path, &mut |x| bodies_in(x, &within, room));
            filter.iter_mut().for_each(|x| bodies_in(x, &within, room));
            bodies_in(map, &within, room);
        }
        Expr::ListComp { var, source, filter, map } => {
            bodies_in(source, names, room);
            let within = with(&[&*var]);
            filter.iter_mut().chain(map).for_each(|x| bodies_in(x, &within, room));
        }
        Expr::ListPredicate { var, source, filter, .. } => {
            bodies_in(source, names, room);
            bodies_in(filter, &with(&[&*var]), room);
        }
        Expr::Reduce { acc, init, var, source, step } => {
            bodies_in(init, names, room);
            bodies_in(source, names, room);
            bodies_in(step, &with(&[&*acc, &*var]), room);
        }
        e => each_child_mut(e, &mut |x| bodies_in(x, names, room)),
    }
}

/// The parts of an expression that are read among the names it stands among itself: none of a subquery, a pattern or a
/// form that binds a name.
macro_rules! children {
    ($name:ident $($mutable:tt)?) => {
        fn $name(e: &$($mutable)? Expr, f: &mut dyn FnMut(&$($mutable)? Expr)) {
            match e {
                Expr::Null
                | Expr::Bool(_)
                | Expr::Int(_)
                | Expr::Float(_)
                | Expr::Str(_)
                | Expr::Param(_)
                | Expr::Var(_)
                | Expr::ExistsSub(_)
                | Expr::CountSub(_)
                | Expr::RowsSub(_)
                | Expr::PatternPredicate(_)
                | Expr::PatternComp { .. }
                | Expr::ListComp { .. }
                | Expr::ListPredicate { .. }
                | Expr::Reduce { .. } => {}
                Expr::List(items) | Expr::Call { args: items, .. } => {
                    for x in items {
                        f(x);
                    }
                }
                Expr::Map(entries) => {
                    for (_, x) in entries {
                        f(x);
                    }
                }
                Expr::Prop(a, _) | Expr::Not(a) | Expr::Neg(a) => f(a),
                Expr::IsNull { of, .. } | Expr::HasLabels { of, .. } => f(of),
                Expr::Index(a, b)
                | Expr::Bin(_, a, b)
                | Expr::And(a, b)
                | Expr::Or(a, b)
                | Expr::Xor(a, b)
                | Expr::In(a, b) => {
                    f(a);
                    f(b);
                }
                Expr::Slice { of, from, to } => {
                    f(of);
                    if let Some(x) = from {
                        f(x);
                    }
                    if let Some(x) = to {
                        f(x);
                    }
                }
                Expr::Case { subject, arms, otherwise } => {
                    if let Some(x) = subject {
                        f(x);
                    }
                    for (when, then) in arms {
                        f(when);
                        f(then);
                    }
                    if let Some(x) = otherwise {
                        f(x);
                    }
                }
                Expr::MapProjection { of, items } => {
                    f(of);
                    for item in items {
                        if let crate::ast::MapProjectionItem::Entry(_, x) = item {
                            f(x);
                        }
                    }
                }
            }
        }
    };
}
children!(each_child);
children!(each_child_mut mut);

/// The expressions in a path's maps and conditions.
macro_rules! maps {
    ($name:ident $($mutable:tt)?) => {
        fn $name<'c>(p: &'c $($mutable)? PathPattern, f: &mut dyn FnMut(&'c $($mutable)? Expr)) {
            if let Some(x) = &$($mutable)? p.start.props {
                f(x);
            }
            for (rel, node) in &$($mutable)? p.hops {
                if let Some(x) = &$($mutable)? rel.props {
                    f(x);
                }
                if let Some((_, x)) = &$($mutable)? rel.each {
                    f(x);
                }
                if let Some(x) = &$($mutable)? node.props {
                    f(x);
                }
            }
        }
    };
}
maps!(maps_of);
maps!(in_maps mut);

/// Every expression that stands in a clause itself, and not in a `CALL`'s body or a `FOREACH`'s updates.
macro_rules! expressions {
    ($name:ident $maps:ident $($mutable:tt)?) => {
        fn $name<'c>(c: &'c $($mutable)? Clause, f: &mut dyn FnMut(&'c $($mutable)? Expr)) {
            macro_rules! each {
                ($of:expr) => {
                    for x in $of {
                        f(x);
                    }
                };
            }
            macro_rules! one {
                ($of:expr) => {
                    if let Some(x) = $of {
                        f(x);
                    }
                };
            }
            macro_rules! items {
                ($of:expr) => {
                    for it in $of {
                        match it {
                            SetItem::Prop { base, value, .. } => {
                                f(base);
                                f(value);
                            }
                            SetItem::Replace { value, .. } | SetItem::Merge { value, .. } => f(value),
                            SetItem::Labels { .. } => {}
                        }
                    }
                };
            }
            macro_rules! projection {
                ($p:expr) => {{
                    let Projection { items, order, skip, limit, distinct: _, star: _ } = $p;
                    for it in items {
                        f(&$($mutable)? it.expr);
                    }
                    for o in order {
                        f(&$($mutable)? o.expr);
                    }
                    one!(skip);
                    one!(limit);
                }};
            }
            match c {
                Clause::Match { pattern, where_, .. } => {
                    for p in &$($mutable)? pattern.paths {
                        $maps(p, f);
                    }
                    one!(where_);
                }
                Clause::MatchPaths(m) => {
                    let m = &$($mutable)? **m;
                    for p in &$($mutable)? m.paths {
                        one!(&$($mutable)? p.start.props);
                        for (step, node) in &$($mutable)? p.steps {
                            match step {
                                PathStep::Hop(r) => {
                                    one!(&$($mutable)? r.props);
                                    if let Some((_, x)) = &$($mutable)? r.each {
                                        f(x);
                                    }
                                }
                                PathStep::Group(g) => {
                                    let g = &$($mutable)? **g;
                                    one!(&$($mutable)? g.start.props);
                                    for (r, n) in &$($mutable)? g.hops {
                                        one!(&$($mutable)? r.props);
                                        if let Some((_, x)) = &$($mutable)? r.each {
                                            f(x);
                                        }
                                        one!(&$($mutable)? n.props);
                                    }
                                    one!(&$($mutable)? g.where_);
                                }
                            }
                            one!(&$($mutable)? node.props);
                        }
                        one!(&$($mutable)? p.where_);
                        if let Some(PathSelector::Paths(x) | PathSelector::Lengths(x)) = &$($mutable)? p.selector {
                            f(x);
                        }
                    }
                    one!(&$($mutable)? m.where_);
                }
                Clause::Unwind { expr, .. } => f(expr),
                Clause::With { proj, where_ } => {
                    projection!(proj);
                    one!(where_);
                }
                Clause::Return { proj } => projection!(proj),
                Clause::Create { pattern } => {
                    for p in &$($mutable)? pattern.paths {
                        $maps(p, f);
                    }
                }
                Clause::Merge { path, on_create, on_match } => {
                    $maps(path, f);
                    items!(on_create);
                    items!(on_match);
                }
                Clause::Set { items } => items!(items),
                Clause::Remove { items } => {
                    for it in items {
                        if let RemoveItem::Prop { base, .. } = it {
                            f(base);
                        }
                    }
                }
                Clause::Delete { exprs, .. } => each!(exprs),
                Clause::Foreach { source, .. } => f(source),
                Clause::CallProcedure { args, where_, .. } => {
                    each!(args);
                    one!(where_);
                }
                Clause::CallSubquery { batches, .. } => {
                    if let Some(b) = batches {
                        one!(&$($mutable)? b.at_once);
                        one!(&$($mutable)? b.rows);
                        one!(&$($mutable)? b.retry_for);
                    }
                }
                Clause::Search(s) => {
                    let s = &$($mutable)? **s;
                    f(&$($mutable)? s.query);
                    for filter in &$($mutable)? s.filters {
                        f(&$($mutable)? filter.operand);
                    }
                    one!(&$($mutable)? s.skip);
                    f(&$($mutable)? s.limit);
                    one!(&$($mutable)? s.post);
                }
                Clause::Named(n) => {
                    let n = &$($mutable)? **n;
                    for p in &$($mutable)? n.places {
                        f(&$($mutable)? p.name);
                    }
                    $name(&$($mutable)? n.clause, f);
                }
                Clause::Use { .. } | Clause::Finish => {}
            }
        }
    };
}
expressions!(each_expr maps_of);
expressions!(each_expr_mut in_maps mut);

fn exprs(c: &Clause) -> Vec<&Expr> {
    let mut out = Vec::new();
    each_expr(c, &mut |e| out.push(e));
    out
}

fn exprs_mut(c: &mut Clause, f: &mut dyn FnMut(&mut Expr)) {
    each_expr_mut(c, &mut |e| f(e));
}

// ── What is done with names ─────────────────────────────────────────────
//
// Each clause of a body is looked through ONCE for all the names, and what stands in a body in it once more for each body
// around it, which the parser's nesting limit bounds.

/// For each name of `among` that `clauses` read before one of them makes it anew, the last that does: one number a name.
/// Whatever stands before that clause has to leave the name there.
fn last_read(clauses: &[Clause], among: &Names) -> BTreeMap<String, usize> {
    let mut last = BTreeMap::new();
    let mut open = among.clone();
    for (at, c) in clauses.iter().enumerate() {
        if open.is_empty() {
            break;
        }
        let mut read = Names::new();
        read_by(c, &open, &mut read);
        last.extend(read.into_iter().map(|x| (x, at)));
        // A clause that reads a name and makes it reads it first: `UNWIND x AS x`.
        for made in made_by(c) {
            open.remove(&made);
        }
    }
    last
}

/// Adds to `out` the names of `among` that `clauses` read before they make them anew.
fn first_read(clauses: &[Clause], among: &Names, out: &mut Names) {
    let mut made = Names::new();
    for c in clauses {
        let mut read = Names::new();
        read_by(c, among, &mut read);
        out.extend(read.into_iter().filter(|x| !made.contains(x)));
        made.extend(made_by(c));
    }
}

/// The names `c` gives something of its own, whether they are there before it or not.
fn made_by(c: &Clause) -> Names {
    match c {
        Clause::Match { pattern, .. } => pattern.paths.iter().filter_map(|p| p.var.clone()).collect(),
        Clause::MatchPaths(m) => m.paths.iter().filter_map(|p| p.var.clone()).collect(),
        Clause::Create { pattern } => made_in(&pattern.paths),
        Clause::Merge { path, .. } => made_in(std::slice::from_ref(path)),
        Clause::Unwind { alias, .. } => Names::from([alias.clone()]),
        Clause::CallProcedure { yields, .. } => {
            yields.iter().map(|(column, alias)| alias.as_ref().unwrap_or(column).clone()).collect()
        }
        Clause::CallSubquery { query, batches, .. } => {
            let mut made: Names = batches.iter().filter_map(|b| b.status.clone()).collect();
            for arm in query.arms() {
                if let Some(Clause::Return { proj }) = arm.clauses.last() {
                    made.extend(proj.items.iter().filter_map(name_of).map(str::to_string));
                }
            }
            made
        }
        Clause::With { proj, .. } | Clause::Return { proj } => {
            // `x` and `x AS x` are the name that is there.
            let its_own = |it: &&ProjItem| !matches!(it.reads(), Expr::Var(v) if name_of(it) == Some(v.as_str()));
            proj.items.iter().filter(its_own).filter_map(name_of).map(str::to_string).collect()
        }
        Clause::Search(s) => s.binds().cloned().collect(),
        Clause::Named(n) => made_by(&n.clause),
        Clause::Set { .. }
        | Clause::Remove { .. }
        | Clause::Delete { .. }
        | Clause::Foreach { .. }
        | Clause::Use { .. }
        | Clause::Finish => Names::new(),
    }
}

/// The names a `CREATE` or a `MERGE` of `paths` makes: each it writes, but for a node that is there.
fn made_in(paths: &[PathPattern]) -> Names {
    let there: BTreeSet<&String> = paths.iter().flat_map(ends_of).collect();
    paths.iter().flat_map(|p| p.var.iter().chain(elements(p))).filter(|x| !there.contains(x)).cloned().collect()
}

/// Adds to `out` those of `names` that are among `among`.
fn add<'x>(names: impl IntoIterator<Item = &'x String>, among: &Names, out: &mut Names) {
    out.extend(names.into_iter().filter(|x| among.contains(*x)).cloned());
}

/// Adds to `out` the names of `among` that `c` reads, a body in it too, of what is there before it.
fn read_by(c: &Clause, among: &Names, out: &mut Names) {
    exprs(c).into_iter().for_each(|e| read_in(e, among, out));
    match c {
        Clause::Match { pattern, .. } => add(pattern.paths.iter().flat_map(elements), among, out),
        Clause::MatchPaths(m) => {
            let is_a_paths = |x: &String| m.paths.iter().any(|p| p.var.as_ref() == Some(x));
            add(m.binds().filter(|x| !is_a_paths(x)), among, out);
        }
        Clause::Create { pattern } => add(pattern.paths.iter().flat_map(ends_of), among, out),
        Clause::Merge { path, on_create, on_match } => {
            add(ends_of(path), among, out);
            add(on_create.iter().chain(on_match).filter_map(written), among, out);
        }
        Clause::Set { items } => add(items.iter().filter_map(written), among, out),
        Clause::Remove { items } => {
            for it in items {
                if let RemoveItem::Labels { var, .. } = it {
                    add([var], among, out);
                }
            }
        }
        Clause::Foreach { var, updates, .. } => {
            let mut read = Names::new();
            first_read(updates, among, &mut read);
            read.remove(var);
            out.extend(read);
        }
        Clause::CallSubquery { query, imports, .. } => {
            if imports.iter().any(|x| x == "*") {
                query.arms().iter().for_each(|arm| first_read(&arm.clauses, among, out));
            } else if imports.is_empty() {
                for with in query.arms().iter().filter_map(takes_in) {
                    if matches!(with, Clause::With { proj, .. } if proj.star) {
                        out.extend(among.iter().cloned());
                    }
                    read_by(with, among, out);
                }
            } else {
                add(imports, among, out);
            }
        }
        Clause::Named(n) => read_by(&n.clause, among, out),
        Clause::Unwind { .. }
        | Clause::With { .. }
        | Clause::Return { .. }
        | Clause::Delete { .. }
        | Clause::CallProcedure { .. }
        | Clause::Search(_)
        | Clause::Use { .. }
        | Clause::Finish => {}
    }
}

/// The names of a path's nodes and relationships.
fn elements(p: &PathPattern) -> impl Iterator<Item = &String> {
    p.start.var.iter().chain(p.hops.iter().flat_map(|(r, n)| r.var.iter().chain(&n.var)))
}

/// The nodes a path that is made begins or ends a relationship at and does not make: they are there. One with a label or a
/// map is made, and so is one that stands alone.
fn ends_of(p: &PathPattern) -> impl Iterator<Item = &String> {
    let nodes = std::iter::once(&p.start).chain(p.hops.iter().map(|(_, n)| n));
    nodes.filter(move |n| !p.hops.is_empty() && n.labels.is_empty() && n.props.is_none()).filter_map(|n| n.var.as_ref())
}

/// What a `SET` writes to by its name alone.
fn written(it: &SetItem) -> Option<&String> {
    match it {
        SetItem::Replace { var, .. } | SetItem::Merge { var, .. } | SetItem::Labels { var, .. } => Some(var),
        SetItem::Prop { .. } => None,
    }
}

/// Adds to `out` the names of `among` that `e` reads, in a body of it too.
fn read_in(e: &Expr, among: &Names, out: &mut Names) {
    outside_subqueries(e, &mut Vec::new(), &mut |told| {
        if let Told::Name(x) = told {
            if among.contains(x) {
                out.insert(x.to_string());
            }
        }
    });
    read_inside(e, among, out);
}

/// Adds to `out` the names of `among` that the subqueries and the patterns in `e` read.
fn read_inside(e: &Expr, among: &Names, out: &mut Names) {
    fn in_path(p: &PathPattern, among: &Names, out: &mut Names) {
        add(elements(p), among, out);
        maps_of(p, &mut |m| read_in(m, among, out));
    }
    if !e.has_subquery() {
        return;
    }
    match e {
        Expr::ExistsSub(of) | Expr::CountSub(of) => match of.as_ref() {
            SubqueryBody::Query(q) => first_read(&q.clauses, among, out),
            SubqueryBody::Pattern { pattern, where_, bare: _ } => {
                pattern.paths.iter().for_each(|p| in_path(p, among, out));
                where_.iter().for_each(|w| read_in(w, among, out));
            }
        },
        Expr::RowsSub(of) => of.query.arms().iter().for_each(|arm| first_read(&arm.clauses, among, out)),
        Expr::PatternPredicate(p) => in_path(p, among, out),
        Expr::PatternComp { path, filter, map } => {
            in_path(path, among, out);
            filter.iter().chain([map]).for_each(|x| read_in(x, among, out));
        }
        Expr::ListComp { source, filter, map, .. } => {
            [source].into_iter().chain(filter).chain(map).for_each(|x| read_inside(x, among, out));
        }
        Expr::ListPredicate { source, filter, .. } => {
            [source, filter].into_iter().for_each(|x| read_inside(x, among, out));
        }
        Expr::Reduce { init, source, step, .. } => {
            [init, source, step].into_iter().for_each(|x| read_inside(x, among, out));
        }
        e => each_child(e, &mut |x| read_inside(x, among, out)),
    }
}
