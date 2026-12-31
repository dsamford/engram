//! A page written before the RETURN that is moved into it: `WITH t, count(h) AS c WHERE c > 1
//! ORDER BY c DESC LIMIT 5 RETURN t.name`, whose page the parser gives a `WITH *` of its own,
//! and the same with one that is written, `WITH t, count(h) AS c WITH t, c ORDER BY c DESC
//! LIMIT 5 RETURN t.name`. The two are one projection with one tail, which is the shape the
//! aggregates' tails are recognised in. A page with no WHERE before it is the aggregating
//! WITH's own tail, and is left there.
//!
//! WHAT THE MOVE CHANGES is when the RETURN's items are evaluated: for the page alone as it is
//! written, and for every row as a projection that is then ordered and cut. So it is made only
//! where no item can raise: `RETURN 10 / t.depth` of a page none of whose rows has a depth of 0
//! has an answer, though a row that was left out of it has one.

use super::*;

/// The name an item is known by after its WITH, where it is written or is the variable itself.
fn known_as(it: &ProjItem) -> Option<&str> {
    match (&it.alias, &it.expr) {
        (Some(alias), _) => Some(alias),
        (None, Expr::Var(v)) => Some(v),
        _ => None,
    }
}

/// Whether `page` does nothing but order, skip and limit what `with` made: a bare `*`; or,
/// after a WITH that aggregates, some of its names under their own names, where `returns` and
/// the sort read no other.
pub(super) fn is_a_page_of(with: &Projection, page: &Projection, returns: &Projection) -> bool {
    if page.distinct || (page.order.is_empty() && page.skip.is_none() && page.limit.is_none()) {
        return false;
    }
    if page.star || page.items.is_empty() {
        return page.star && page.items.is_empty();
    }
    if !with.items.iter().any(|it| expr_has_aggregate(&it.expr)) {
        return false;
    }
    let made: BTreeSet<&str> = with.items.iter().filter_map(known_as).collect();
    let mut carried: BTreeSet<&str> = BTreeSet::new();
    for it in &page.items {
        let Expr::Var(v) = &it.expr else {
            return false;
        };
        if known_as(it) != Some(v.as_str()) || !made.contains(v.as_str()) || !carried.insert(v.as_str()) {
            return false;
        }
    }
    let reads_only = |e: &Expr, of: &BTreeSet<&str>| {
        let mut read = Vec::new();
        expr_mentions(e, &mut read).is_some() && read.iter().all(|v| of.contains(v.as_str()))
    };
    returns.items.iter().all(|it| reads_only(&it.expr, &carried))
        && page.order.iter().all(|o| reads_only(&o.expr, &made))
}

/// Whether evaluating the RETURN's items for the rows `page` leaves out can raise nothing: it
/// leaves none out, or no item can raise. `before` are the clauses before `with`.
pub(super) fn the_rows_left_out_raise_nothing(
    before: &[Clause],
    with: &Projection,
    page: &Projection,
    returns: &Projection,
) -> bool {
    if page.skip.is_none() && page.limit.is_none() {
        return true;
    }
    // The names that are a node or a relationship of a pattern, whose every property may be
    // asked for.
    let entity = |name: &str| {
        with.items
            .iter()
            .any(|it| known_as(it) == Some(name) && matches!(&it.expr, Expr::Var(v) if bound_by_a_pattern(before, v)))
    };
    returns.items.iter().all(|it| cannot_raise(&it.expr, &entity))
}

fn cannot_raise(e: &Expr, entity: &dyn Fn(&str) -> bool) -> bool {
    match e {
        Expr::Null | Expr::Bool(_) | Expr::Int(_) | Expr::Float(_) | Expr::Str(_) | Expr::Param(_) | Expr::Var(_) => {
            true
        }
        // A number written with its sign.
        Expr::Neg(of) => matches!(&**of, Expr::Int(_) | Expr::Float(_)),
        Expr::Prop(of, _) => matches!(&**of, Expr::Var(v) if entity(v)),
        Expr::IsNull { of, .. } => cannot_raise(of, entity),
        Expr::Call { name, args, distinct: false, star: false } if name.eq_ignore_ascii_case("coalesce") => {
            args.iter().all(|a| cannot_raise(a, entity))
        }
        // Of any node or relationship these have an answer.
        Expr::Call { name, args, distinct: false, star: false }
            if ["properties", "keys", "id", "elementid"].iter().any(|f| name.eq_ignore_ascii_case(f)) =>
        {
            matches!(args.as_slice(), [Expr::Var(v)] if entity(v))
        }
        _ => false,
    }
}

/// Whether `name` is, after `clauses`, a node or one relationship that a MATCH bound, and no
/// WITH gave the name to anything else since.
fn bound_by_a_pattern(clauses: &[Clause], name: &str) -> bool {
    let mut bound = false;
    for c in clauses {
        match c {
            Clause::Match { pattern, .. } => {
                bound |= pattern.paths.iter().any(|p| {
                    p.start.var.as_deref() == Some(name)
                        || p.hops.iter().any(|(rel, node)| {
                            node.var.as_deref() == Some(name)
                                || (rel.length.is_none() && rel.var.as_deref() == Some(name))
                        })
                });
            }
            Clause::With { proj, .. } => {
                let kept = proj.items.iter().find(|it| known_as(it) == Some(name));
                bound &= match kept {
                    Some(it) => matches!(&it.expr, Expr::Var(v) if v == name),
                    None => proj.star,
                };
            }
            _ => {}
        }
    }
    bound
}
