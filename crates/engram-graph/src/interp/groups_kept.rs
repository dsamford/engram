//! The groups of an aggregating WITH that the clauses after it keep, chosen from the finished
//! aggregates before any property of a group is read.
//!
//! `WITH t, count(h) AS c WHERE c > 1 RETURN t.name, t.text ORDER BY c DESC LIMIT 5` answers
//! with five groups, and which five is said by the counts alone. Chosen after its RETURN's
//! properties were read, every group had its record read for them, long texts and all.
//!
//! What follows runs over the groups kept as it is written: its WHERE keeps each of them, and
//! its sort and its page find them in the order they had among all. So the choice is made by
//! the same comparison and, of equals, takes the first seen.
//!
//! A CHOICE MAY NOT SWALLOW AN ERROR. A group left out has nothing of it evaluated but the
//! WHERE. So the choice is made only where nothing else could have raised: the WITH's items
//! are whole aggregates, names and properties of the variables grouped by, and the RETURN's
//! are names and properties of those.

use engram_cypher::Value;
use engram_cypher::ast::Expr;
use engram_cypher::stmt::Projection;
use std::collections::BTreeMap;

use super::{
    AggItem, Row, cmp_order_keys, column_name, contains_opaque, eval_count, expr_mentions, order_index_bytes,
    where_keeps,
};
use crate::{Graph, RunError};

/// The clauses after an aggregating WITH: its WHERE, and the RETURN that ends the statement.
#[derive(Clone, Copy)]
pub(super) struct After<'a> {
    pub(super) where_: Option<&'a Expr>,
    pub(super) returns: &'a Projection,
}

/// Which of the groups `after` keeps, by their place in `finished`, whose second half is each
/// group's aggregates by their site. `items` are the WITH's, named, and `plans` what each is.
/// `None` where every group is kept, or where only the rows themselves can say.
pub(super) fn chosen(
    graph: &Graph,
    after: After<'_>,
    params: &BTreeMap<String, Value>,
    items: &[(String, Expr)],
    plans: &[AggItem],
    finished: &[(Vec<u64>, Vec<Value>)],
) -> Result<Option<Vec<bool>>, RunError> {
    let Some((counts, keys)) = said_by_the_aggregates(after, items, plans) else {
        return Ok(None);
    };
    let mut passing: Vec<usize> = Vec::with_capacity(finished.len());
    for (g, (_, computed)) in finished.iter().enumerate() {
        let passes = match after.where_ {
            None => true,
            Some(w) => {
                let mut row = Row::new();
                for (name, site) in &counts {
                    row.insert((*name).to_string(), computed[*site].clone());
                }
                where_keeps(graph, w, &row, params)?
            }
        };
        if passes {
            passing.push(g);
        }
    }
    let returns = after.returns;
    let skip = eval_count(graph, returns.skip.as_ref(), params, "SKIP")?.unwrap_or(0);
    let limit = eval_count(graph, returns.limit.as_ref(), params, "LIMIT")?;
    if let Some(page) = limit.map(|l| skip.saturating_add(l)).filter(|page| *page < passing.len()) {
        let mut held = crate::stmt_memory::Charge::new();
        held.set(order_index_bytes(passing.len()))?;
        // Stable, as the tail's own sort is: of equals the first seen.
        passing.sort_by(|&a, &b| {
            for (order, &site) in returns.order.iter().zip(&keys) {
                let of = |g: usize| std::slice::from_ref(&finished[g].1[site]);
                let by = cmp_order_keys(std::slice::from_ref(order), of(a), of(b));
                if by.is_ne() {
                    return by;
                }
            }
            std::cmp::Ordering::Equal
        });
        passing.truncate(page);
    }
    if passing.len() == finished.len() {
        return Ok(None);
    }
    let mut mask = vec![false; finished.len()];
    for g in passing {
        mask[g] = true;
    }
    Ok(Some(mask))
}

/// Names with their places, and the places of what is chosen.
type Named<'a> = (Vec<(&'a str, usize)>, Vec<usize>);

/// The aggregates `after` may read, by name with their site, and the site of each of its sort
/// keys; `None` where it reads anything else, or where something it evaluates could raise.
fn said_by_the_aggregates<'a>(
    after: After<'_>,
    items: &'a [(String, Expr)],
    plans: &[AggItem],
) -> Option<Named<'a>> {
    let mut counts: Vec<(&str, usize)> = Vec::new();
    // The WITH's names that are a variable it groups by, as it is.
    let mut entities: Vec<&str> = Vec::new();
    for (i, ((name, e), plan)) in items.iter().zip(plans).enumerate() {
        if items[..i].iter().any(|(n, _)| n == name) {
            return None;
        }
        match plan {
            AggItem::Agg { rewritten: Expr::Param(p), site_range }
                if site_range.len() == 1 && *p == format!("\u{0}agg{}", site_range.start) =>
            {
                counts.push((name.as_str(), site_range.start));
            }
            AggItem::Agg { .. } => return None,
            AggItem::Key => match e {
                Expr::Var(_) => entities.push(name),
                Expr::Prop(of, _) if matches!(**of, Expr::Var(_)) => {}
                _ => return None,
            },
        }
    }
    if counts.is_empty() {
        return None;
    }
    let site_of = |name: &str| counts.iter().find(|(n, _)| *n == name).map(|(_, site)| *site);
    if let Some(w) = after.where_ {
        let mut read = Vec::new();
        expr_mentions(w, &mut read)?;
        if contains_opaque(w) || w.draws() || !read.iter().all(|v| site_of(v).is_some()) {
            return None;
        }
    }
    let returns = after.returns;
    if returns.star || returns.distinct {
        return None;
    }
    let mut columns: Vec<(String, &Expr)> = Vec::with_capacity(returns.items.len());
    for (i, it) in returns.items.iter().enumerate() {
        match &it.expr {
            Expr::Var(v) if items.iter().any(|(n, _)| n == v) => {}
            Expr::Prop(of, _) if matches!(&**of, Expr::Var(v) if entities.contains(&v.as_str())) => {}
            _ => return None,
        }
        let name = it.alias.clone().or_else(|| it.text.clone()).unwrap_or_else(|| column_name(&it.expr, i));
        columns.push((name, &it.expr));
    }
    let mut keys = Vec::with_capacity(returns.order.len());
    for o in &returns.order {
        let Expr::Var(key) = &o.expr else {
            return None;
        };
        // A column of the RETURN is what its name is in the ORDER BY, whatever the WITH calls
        // by it.
        let named = columns.iter().find(|(n, _)| n == key);
        keys.push(match named {
            None => site_of(key)?,
            Some((_, Expr::Var(v))) if v == key => site_of(key)?,
            Some((_, Expr::Var(v))) if !items.iter().any(|(n, _)| n == key) => site_of(v)?,
            Some(_) => return None,
        });
    }
    Some((counts, keys))
}
