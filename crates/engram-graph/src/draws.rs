//! Which statements that call `rand()` or `randomUUID()` the join lanes may
//! still take (ledger L-2760).
//!
//! The pipeline and the hop lanes put an alias's expression in the place of
//! its name, move a conjunct between stages, turn a pattern round and rank
//! rows before they project them. Each can change how often a call is made.
//! [`lanes_draw_as_written`] names the places where none of them does, and
//! answers no for every other, so that a place nobody thought of costs a
//! statement its lane and never its answer.

use engram_cypher::ast::Expr;
use engram_cypher::stmt::{Clause, Projection, SetItem, SingleQuery};

use crate::interp::{column_name, expr_has_aggregate, free_vars_of};

/// Whether every draw `q` makes stands where the lanes make it once a row:
///
/// - a plain item of the last RETURN, with no DISTINCT and no aggregate in
///   that RETURN, whose column no sort key of it reads;
/// - a sort key;
/// - the value of a SET, or a map of a CREATE.
///
/// Never one inside a subquery, a pattern predicate or a pattern
/// comprehension. True of a statement that makes no draw.
pub(crate) fn lanes_draw_as_written(q: &SingleQuery) -> bool {
    // Not inside a subquery: `calls_nondeterministic` does not look there and
    // `draws` does.
    // `has_subquery`: a question of draws, which a body hides.
    let plain = |e: &Expr| !e.draws() || (e.calls_nondeterministic() && !e.has_subquery());
    let none = |e: Option<&Expr>| e.is_none_or(|e| !e.draws());
    let paged = |p: &Projection| none(p.skip.as_ref()) && none(p.limit.as_ref());
    let sorted = |p: &Projection| p.order.iter().all(|o| plain(&o.expr));
    q.clauses.iter().enumerate().all(|(at, c)| match c {
        Clause::Return { proj } if at + 1 == q.clauses.len() => {
            paged(proj) && sorted(proj) && proj.items.iter().all(|it| plain(&it.expr)) && last_items_draw_once(proj)
        }
        Clause::With { proj, where_ } => {
            none(where_.as_ref()) && paged(proj) && sorted(proj) && !proj.items.iter().any(|it| it.expr.draws())
        }
        Clause::Set { items } => items.iter().all(|i| match i {
            SetItem::Prop { base, value, .. } => !base.draws() && plain(value),
            SetItem::Replace { value, .. } | SetItem::Merge { value, .. } => plain(value),
            SetItem::Labels { .. } => true,
        }),
        Clause::Create { pattern } => pattern.paths.iter().all(|p| {
            std::iter::once(&p.start.props)
                .chain(p.hops.iter().flat_map(|(r, n)| [&r.props, &n.props]))
                .flatten()
                .all(plain)
        }),
        other => !other.draws(),
    })
}

/// Whether the items of the last RETURN that draw are each asked once a row:
/// none is a grouping key, a DISTINCT's value or, by its name or as written,
/// a sort key, which a lane would draw apart from the value it gives out.
fn last_items_draw_once(proj: &Projection) -> bool {
    let drawn: Vec<String> = proj
        .items
        .iter()
        .enumerate()
        .filter(|(_, it)| it.expr.draws())
        .map(|(i, it)| it.alias.clone().or_else(|| it.text.clone()).unwrap_or_else(|| column_name(&it.expr, i)))
        .collect();
    if drawn.is_empty() {
        return true;
    }
    if proj.distinct || proj.star || proj.items.iter().any(|it| expr_has_aggregate(&it.expr)) {
        return false;
    }
    proj.order.iter().all(|o| {
        let mut read = Vec::new();
        free_vars_of(&o.expr, &mut read);
        // `has_subquery`: a question of names, which a body hides.
        !o.expr.draws() && !o.expr.has_subquery() && !read.iter().any(|v| drawn.contains(v))
    })
}

#[cfg(test)]
mod tests {
    use super::lanes_draw_as_written;
    use engram_cypher::parse_statement;
    use engram_cypher::stmt::Query;

    fn asked(src: &str) -> bool {
        match parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}")) {
            Query::Single(q) => lanes_draw_as_written(&q),
            Query::Union { .. } => panic!("`{src}` is a union"),
        }
    }

    #[test]
    fn the_places_a_lane_draws_once_a_row_are_let_through() {
        for src in [
            "MATCH (a)-[:R]->(b) WHERE a.k = 1 RETURN b.x AS x",
            "MATCH (a)-[:R]->(b) RETURN b.x AS x, randomUUID() AS id",
            "MATCH (a)-[:R]->(b) RETURN b.x AS x, rand() + b.y AS r ORDER BY x LIMIT 3",
            "MATCH (a)-[:R]->(b) RETURN b.x AS x ORDER BY rand() LIMIT 3",
            "MATCH (a)-[:R]->(b) RETURN b.x AS x, count(*) AS n ORDER BY rand() LIMIT 3",
            "MATCH (a)-[:R]->(b) WITH b ORDER BY rand() LIMIT 3 RETURN b.x AS x",
            "MATCH (a)-[:R]->(b) SET b.id = randomUUID()",
            "MATCH (a)-[:R]->(b) SET b += {id: randomUUID()} RETURN b.x AS x",
            "MATCH (a)-[:R]->(b) CREATE (b)-[:S {id: randomUUID()}]->(:N {id: randomUUID()})",
        ] {
            assert!(asked(src), "refused: `{src}`");
        }
    }

    #[test]
    fn a_draw_anywhere_else_is_refused() {
        for src in [
            // a WHERE, of a MATCH and of a WITH
            "MATCH (a)-[:R]->(b) WHERE rand() < 0.5 RETURN b.x AS x",
            "MATCH (a)-[:R]->(b) WITH b WHERE rand() < 0.5 RETURN b.x AS x",
            // an inline map, of a node and of a relationship
            "MATCH (a)-[:R]->(b {k: toInteger(rand() * 5)}) RETURN b.x AS x",
            "MATCH (a)-[:R {k: toInteger(rand() * 5)}]->(b) RETURN b.x AS x",
            // a grouping key, and a DISTINCT's value
            "MATCH (a)-[:R]->(b) RETURN toInteger(rand() * 3) AS k, count(*) AS n",
            "MATCH (a)-[:R]->(b) RETURN DISTINCT toInteger(rand() * 3) AS k",
            // SKIP and LIMIT
            "MATCH (a)-[:R]->(b) RETURN b.x AS x SKIP toInteger(rand() * 3)",
            "MATCH (a)-[:R]->(b) RETURN b.x AS x LIMIT toInteger(rand() * 3)",
            // a WITH's item, read later or not
            "MATCH (a)-[:R]->(b) WITH b, rand() AS r RETURN b.x AS x, r",
            // a column a sort key reads, by its name and as written
            "MATCH (a)-[:R]->(b) RETURN b.x AS x, rand() AS r ORDER BY r LIMIT 3",
            "MATCH (a)-[:R]->(b) RETURN b.x AS x, rand() AS r ORDER BY rand() LIMIT 3",
            // inside a subquery, a pattern comprehension
            "MATCH (a)-[:R]->(b) RETURN b.x AS x, EXISTS { MATCH (b)-[:S]->(c) WHERE rand() < 0.5 } AS e",
            "MATCH (a)-[:R]->(b) RETURN b.x AS x, [(b)-[:S]->(c) WHERE rand() < 0.5 | c.y] AS l",
            // clauses no lane takes
            "UNWIND [rand()] AS r MATCH (a)-[:R]->(b) RETURN b.x AS x, r",
            "MERGE (b {k: rand()}) RETURN b.x AS x",
        ] {
            assert!(!asked(src), "let through: `{src}`");
        }
    }
}
