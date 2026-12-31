//! A NAME A SUBQUERY EXPRESSION MAKES IS NEW THERE. Inside `EXISTS { … }`, `COUNT { … }` and `COLLECT { … }` a name of
//! the statement around stands for what it stands for outside, and a MATCH, a WITH or a RETURN of it uses it. One that
//! the body makes anew under the same name is refused before anything runs, as Neo4j 5 refuses it:
//!
//! | made anew by | uses the outer one |
//! |---|---|
//! | `UNWIND … AS x`, `YIELD x`, `WITH … AS x`, `RETURN … AS x` | `WITH x`, `RETURN x` |
//! | `MATCH x = (…)` | `MATCH (x)`, `MATCH ()-[x]->()`, behind a WITH that doesn't name `x` too |
//! | `[x IN …]`, `any(x IN …)`, `reduce(x = …)`, in the body | the name in any expression |
//!
//! A `CALL { … }` inside a body has names of its own, and what it does with them is not looked at here.

use std::collections::BTreeSet;

use engram_cypher::Expr;
use engram_cypher::stmt::{Clause, PathPattern, Pattern, Projection, Query, RemoveItem, SetItem, SingleQuery, SubqueryBody};

use super::{bind_clause, for_each_child, path_vars, projected_name};
use crate::RunError;

type Names = BTreeSet<String>;

/// Hold every subquery expression of `q`, at any depth, to the rule. `held`: the names bound before `q`.
pub(super) fn are_new(q: &SingleQuery, held: &Names) -> Result<(), RunError> {
    // Most statements have none, and are not walked twice.
    // `has_subquery`: a question of names, which stand in bodies.
    if any_expr(q, &mut |e| e.has_subquery()) { in_query(q, held.clone()) } else { Ok(()) }
}

fn arms(q: &Query) -> &[SingleQuery] {
    match q {
        Query::Single(q) => std::slice::from_ref(q),
        Query::Union { arms, .. } => arms,
    }
}

/// What a body's query is asked, with the names it has from around.
type Asked<'a> = &'a mut dyn FnMut(&SingleQuery, &Names) -> Result<(), RunError>;

/// Hand `f` each query that stands inside `q`, at any depth and once, with the names it has from around: the bodies of
/// its CALLs and of its subquery expressions, an arm of a UNION each by itself. Not `q`. `held`: the names bound before
/// `q`.
pub(super) fn each_body(q: &SingleQuery, mut held: Names, f: Asked<'_>) -> Result<(), RunError> {
    for c in &q.clauses {
        let mut after = held.clone();
        bind_clause(c, &mut after);
        let mut said = Ok(());
        exprs(c, &mut |e, reads| {
            if said.is_ok() {
                said = each_body_of(e, if reads == Reads::Before { &held } else { &after }, f);
            }
        });
        said?;
        match c {
            Clause::CallSubquery { query, imports, .. } => {
                for arm in arms(query) {
                    // Without a list, what the leading WITH takes, and nothing where there is none.
                    let leads = arm.clauses.iter().find(|c| !matches!(c, Clause::Use { .. }));
                    let around: Names = if imports.iter().any(|i| i == "*") {
                        held.clone()
                    } else if !imports.is_empty() {
                        imports.iter().cloned().collect()
                    } else if matches!(leads, Some(Clause::With { .. })) {
                        held.clone()
                    } else {
                        Names::new()
                    };
                    f(arm, &around)?;
                    each_body(arm, around, f)?;
                }
            }
            Clause::Foreach { var, updates, .. } => {
                let mut within = held.clone();
                within.insert(var.clone());
                each_body(&SingleQuery { clauses: updates.clone() }, within, f)?;
            }
            _ => {}
        }
        held = after;
    }
    Ok(())
}

/// [`each_body`] of the subqueries in `e`, which stands among the names `outer`.
fn each_body_of(e: &Expr, outer: &Names, f: Asked<'_>) -> Result<(), RunError> {
    // `has_subquery`: a question of bodies, and most expressions have none.
    if !e.has_subquery() {
        return Ok(());
    }
    // A name an expression makes, as `x` in `[x IN …]`, is one value to a body in it.
    let mut among = outer.clone();
    match e {
        Expr::ExistsSub(body) | Expr::CountSub(body) => {
            return match body.as_ref() {
                SubqueryBody::Query(q) => {
                    f(q, outer)?;
                    each_body(q, outer.clone(), f)
                }
                // It returns nothing; what stands in it can.
                SubqueryBody::Pattern { pattern, where_, bare: _ } => {
                    let as_match = Clause::Match { optional: false, pattern: pattern.clone(), where_: where_.clone() };
                    each_body(&SingleQuery { clauses: vec![as_match] }, outer.clone(), f)
                }
            };
        }
        Expr::RowsSub(body) => {
            for arm in arms(&body.query) {
                f(arm, outer)?;
                each_body(arm, outer.clone(), f)?;
            }
            return Ok(());
        }
        Expr::ListComp { var, .. } | Expr::ListPredicate { var, .. } => {
            among.insert(var.clone());
        }
        Expr::Reduce { acc, var, .. } => among.extend([acc.clone(), var.clone()]),
        Expr::PatternComp { path, .. } => among.extend(path_vars(path)),
        _ => {}
    }
    let mut said = Ok(());
    for_each_child(e, &mut |x| {
        if said.is_ok() {
            said = each_body_of(x, &among, f);
        }
    });
    said
}

fn any_expr(q: &SingleQuery, asked: &mut dyn FnMut(&Expr) -> bool) -> bool {
    q.clauses.iter().any(|c| {
        let mut found = false;
        exprs(c, &mut |e, _| found |= asked(e));
        found
            || match c {
                Clause::CallSubquery { query, .. } => arms(query).iter().any(|a| any_expr(a, asked)),
                Clause::Foreach { updates, .. } => {
                    updates.iter().any(|u| any_expr(&SingleQuery { clauses: vec![u.clone()] }, asked))
                }
                _ => false,
            }
    })
}

/// Whether an expression of a clause is read before the names the clause makes, or among them.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reads {
    Before,
    After,
}

/// Each expression that stands in `c` itself: not in a CALL's body nor in a FOREACH's updates, which are clauses.
fn exprs(c: &Clause, f: &mut dyn FnMut(&Expr, Reads)) {
    use Reads::{After, Before};
    fn maps(p: &PathPattern, f: &mut dyn FnMut(&Expr, Reads)) {
        p.start.props.iter().for_each(|e| f(e, After));
        for (rel, node) in &p.hops {
            rel.props.iter().chain(rel.each.iter().map(|(_, e)| e)).chain(&node.props).for_each(|e| f(e, After));
        }
    }
    fn items(set: &[SetItem], f: &mut dyn FnMut(&Expr, Reads)) {
        for it in set {
            match it {
                SetItem::Prop { base, key: _, value } => {
                    f(base, After);
                    f(value, After);
                }
                SetItem::Replace { var: _, value } | SetItem::Merge { var: _, value } => f(value, After),
                SetItem::Labels { .. } => {}
            }
        }
    }
    fn projection(p: &Projection, f: &mut dyn FnMut(&Expr, Reads)) {
        p.items.iter().for_each(|it| f(&it.expr, Before));
        p.order.iter().for_each(|o| f(&o.expr, After));
        p.skip.iter().chain(&p.limit).for_each(|e| f(e, After));
    }
    match c {
        Clause::Match { pattern, where_, .. } => {
            pattern.paths.iter().for_each(|p| maps(p, f));
            where_.iter().for_each(|e| f(e, After));
        }
        Clause::MatchPaths(m) => m.exprs().into_iter().for_each(|(e, _)| f(e, After)),
        Clause::Unwind { expr, .. } => f(expr, Before),
        Clause::With { proj, where_ } => {
            projection(proj, f);
            where_.iter().for_each(|e| f(e, After));
        }
        Clause::Return { proj } => projection(proj, f),
        Clause::Create { pattern } => pattern.paths.iter().for_each(|p| maps(p, f)),
        Clause::Merge { path, on_create, on_match } => {
            maps(path, f);
            items(on_create, f);
            items(on_match, f);
        }
        Clause::Set { items: set } => items(set, f),
        Clause::Remove { items } => {
            for it in items {
                if let RemoveItem::Prop { base, .. } = it {
                    f(base, Before);
                }
            }
        }
        Clause::Delete { exprs, .. } => exprs.iter().for_each(|e| f(e, Before)),
        Clause::Foreach { source, .. } => f(source, Before),
        Clause::CallProcedure { args, where_, .. } => {
            args.iter().for_each(|e| f(e, Before));
            where_.iter().for_each(|e| f(e, After));
        }
        Clause::CallSubquery { batches, .. } => batches.iter().flat_map(|b| b.exprs()).for_each(|e| f(e, Before)),
        Clause::Search(s) => {
            s.input_exprs().for_each(|e| f(e, Before));
            s.post.iter().for_each(|e| f(e, After));
        }
        // Its names are given by expressions beside it, which hold no subquery (the parser refuses one).
        Clause::Named(n) => exprs(&n.clause, f),
        Clause::Use { .. } | Clause::Finish => {}
    }
}

fn in_query(q: &SingleQuery, mut held: Names) -> Result<(), RunError> {
    for c in &q.clauses {
        let mut after = held.clone();
        bind_clause(c, &mut after);
        if let Clause::Return { proj } = c {
            after.extend(proj.items.iter().filter_map(projected_name).map(str::to_string));
        }
        let mut said = Ok(());
        exprs(c, &mut |e, reads| {
            if said.is_ok() {
                said = in_expr(e, if reads == Reads::Before { &held } else { &after });
            }
        });
        said?;
        match c {
            Clause::CallSubquery { query, imports, .. } => {
                let within: Names =
                    if imports.iter().any(|i| i == "*") { held.clone() } else { imports.iter().cloned().collect() };
                for arm in arms(query) {
                    in_query(arm, within.clone())?;
                }
            }
            Clause::Foreach { var, updates, .. } => {
                let mut within = held.clone();
                within.insert(var.clone());
                in_query(&SingleQuery { clauses: updates.clone() }, within)?;
            }
            _ => {}
        }
        held = after;
    }
    Ok(())
}

/// Every subquery in `e`, where `outer` are the names it stands among.
fn in_expr(e: &Expr, outer: &Names) -> Result<(), RunError> {
    // `has_subquery`: a question of names, which stand in bodies.
    if !e.has_subquery() {
        return Ok(());
    }
    let with = |names: &[&String]| {
        let mut n = outer.clone();
        n.extend(names.iter().map(|s| (*s).clone()));
        n
    };
    match e {
        Expr::ExistsSub(body) | Expr::CountSub(body) => match body.as_ref() {
            SubqueryBody::Query(q) => in_body(q, outer),
            SubqueryBody::Pattern { pattern, where_, bare: _ } => {
                let as_match = Clause::Match { optional: false, pattern: pattern.clone(), where_: where_.clone() };
                in_body(&SingleQuery { clauses: vec![as_match] }, outer)
            }
        },
        Expr::RowsSub(body) => arms(&body.query).iter().try_for_each(|a| in_body(a, outer)),
        Expr::ListComp { var, source, filter, map } => {
            in_expr(source, outer)?;
            let within = with(&[var]);
            filter.iter().chain(map).try_for_each(|x| in_expr(x, &within))
        }
        Expr::ListPredicate { var, source, filter, .. } => {
            in_expr(source, outer)?;
            in_expr(filter, &with(&[var]))
        }
        Expr::Reduce { acc, init, var, source, step } => {
            in_expr(init, outer)?;
            in_expr(source, outer)?;
            in_expr(step, &with(&[acc, var]))
        }
        Expr::PatternComp { path, filter, map } => {
            let mut within = outer.clone();
            within.extend(path_vars(path));
            filter.iter().try_for_each(|x| in_expr(x, &within))?;
            in_expr(map, &within)
        }
        e => {
            let mut said = Ok(());
            for_each_child(e, &mut |x| {
                if said.is_ok() {
                    said = in_expr(x, outer);
                }
            });
            said
        }
    }
}

fn in_body(q: &SingleQuery, outer: &Names) -> Result<(), RunError> {
    let mut made = Names::new();
    makes(q, outer, &mut made);
    // A name of the engine's own, which a rewrite may write both outside and in, begins with NUL.
    if let Some(name) = made.iter().find(|n| !n.starts_with('\0') && outer.contains(*n)) {
        return Err(RunError::Semantic(format!(
            "The variable `{name}` is shadowing a variable with the same name from the outer scope and needs to be renamed"
        )));
    }
    in_query(q, outer.clone())
}

/// Adds to `made` each name `q` makes, and the subqueries in it; `bound`: the names that are there before it.
fn makes(q: &SingleQuery, bound: &Names, made: &mut Names) {
    let mut bound = bound.clone();
    for c in &q.clauses {
        match c {
            Clause::Match { pattern, .. } | Clause::Create { pattern } => made_by_a_pattern(pattern, &bound, made),
            Clause::Merge { path, .. } => made_by_a_path(path, &bound, made),
            Clause::MatchPaths(m) => made.extend(m.binds().filter(|v| !bound.contains(*v)).cloned()),
            Clause::Unwind { alias, .. } => {
                made.insert(alias.clone());
            }
            Clause::CallProcedure { yields, .. } => {
                made.extend(yields.iter().map(|(column, alias)| alias.as_ref().unwrap_or(column).clone()));
            }
            Clause::CallSubquery { query, .. } => {
                for arm in arms(query) {
                    if let Some(Clause::Return { proj }) = arm.clauses.last() {
                        made.extend(proj.items.iter().filter_map(projected_name).map(str::to_string));
                    }
                }
            }
            Clause::Search(s) => {
                made.extend(s.score.clone());
                if !bound.contains(&s.var) {
                    made.insert(s.var.clone());
                }
            }
            Clause::With { proj, .. } | Clause::Return { proj } => {
                for it in &proj.items {
                    // `x` and `x AS x` are the name that is there.
                    if let Some(alias) = it.alias.as_ref().filter(|a| !matches!(it.reads(), Expr::Var(v) if v == *a)) {
                        made.insert(alias.clone());
                    }
                }
            }
            _ => {}
        }
        let mut after = bound.clone();
        bind_clause(c, &mut after);
        exprs(c, &mut |e, reads| made_by_an_expr(e, if reads == Reads::Before { &bound } else { &after }, made));
        bound = after;
    }
}

fn made_by_a_pattern(p: &Pattern, bound: &Names, made: &mut Names) {
    p.paths.iter().for_each(|p| made_by_a_path(p, bound, made));
}

/// A path's own name is always new; a node's or a relationship's where it isn't there.
fn made_by_a_path(p: &PathPattern, bound: &Names, made: &mut Names) {
    made.extend(p.var.clone());
    let elements = p.start.var.iter().chain(p.hops.iter().flat_map(|(r, n)| r.var.iter().chain(&n.var)));
    made.extend(elements.filter(|v| !bound.contains(*v)).cloned());
}

fn made_by_an_expr(e: &Expr, bound: &Names, made: &mut Names) {
    match e {
        Expr::ListComp { var, .. } | Expr::ListPredicate { var, .. } => {
            made.insert(var.clone());
        }
        Expr::Reduce { acc, var, .. } => made.extend([acc.clone(), var.clone()]),
        Expr::PatternComp { path, .. } => made_by_a_path(path, bound, made),
        Expr::ExistsSub(body) | Expr::CountSub(body) => match body.as_ref() {
            SubqueryBody::Query(q) => makes(q, bound, made),
            SubqueryBody::Pattern { pattern, where_, bare: _ } => {
                made_by_a_pattern(pattern, bound, made);
                where_.iter().for_each(|w| made_by_an_expr(w, bound, made));
            }
        },
        Expr::RowsSub(body) => arms(&body.query).iter().for_each(|a| makes(a, bound, made)),
        _ => {}
    }
    for_each_child(e, &mut |x| made_by_an_expr(x, bound, made));
}
