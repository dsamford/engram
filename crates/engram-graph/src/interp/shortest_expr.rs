//! `shortestPath(..)` and `allShortestPaths(..)` as an expression, as they run.
//!
//! The parser writes one as a pattern comprehension under a test of its two ends for null
//! (`engram_cypher`'s `Parser::shortest_path_expression`), and [`Hooks::pattern_comp`]
//! answers it by the search a `MATCH` of the pattern makes. What is asked here is what a
//! comprehension does not ask: that both ends are nodes the row holds, and two of them.
//!
//! [`Hooks::pattern_comp`]: engram_cypher::GraphHooks::pattern_comp

use engram_cypher::stmt::{NodePattern, PathPattern, Shortest};
use engram_cypher::{EvalError, Scope, Value};

use super::{Row, run_to_eval};

/// Refuses what the ends of `path` cannot be, where `path` is that of a shortest path
/// written as an expression: its name is the parser's, and so begins with a NUL. Any other
/// path may leave an end to be found.
///
/// - An end `scope` does not bind, by its name. The test for null before it names both ends
///   too, and answers nearly always. But a pass that puts one name for another (an ORDER BY
///   over what a DISTINCT gave) does so in the test and leaves a pattern as it is written: an
///   end that is gone would be a new name there, and the search one from every node.
/// - An end that is no node. The search would walk every way there is to meet none.
/// - One node at both ends, where the way between them must have a step, as Neo4j refuses it.
///   The search for a way round is one of every way from the node.
pub(super) fn check_the_ends(path: &PathPattern, scope: &Scope<'_>) -> Result<(), EvalError> {
    let an_expression = path.shortest.is_some() && path.var.as_deref().is_some_and(|v| v.starts_with('\u{0}'));
    if !an_expression {
        return Ok(());
    }
    let Some((rel, last)) = path.hops.last() else {
        return Ok(());
    };
    let (Some(from), Some(to)) = (path.start.var.as_deref(), last.var.as_deref()) else {
        return Ok(());
    };
    let (first, second) = (end_of(from, scope)?, end_of(to, scope)?);
    let may_have_no_step = matches!(&rel.length, Some(l) if l.min == Some(0));
    if first.is_some() && first == second && !may_have_no_step {
        let name = if path.shortest == Some(Shortest::All) { "allShortestPaths" } else { "shortestPath" };
        return Err(EvalError::Function {
            name: name.to_string(),
            detail: format!(
                "`{from}` and `{to}` are the same node here, and a shortest path needs two: leave such rows out, or \
                 write `*0..` for the path of no relationship"
            ),
        });
    }
    Ok(())
}

/// The id of the node `scope` holds as `name`, `None` for a null.
fn end_of(name: &str, scope: &Scope<'_>) -> Result<Option<u64>, EvalError> {
    match scope.var(name) {
        None => Err(EvalError::UnknownVar(name.to_string())),
        Some(Value::Node { id, .. }) => Ok(Some(*id)),
        Some(Value::Null) => Ok(None),
        // Its id names something else in this graph.
        Some(Value::Peer { .. }) => Err(run_to_eval(crate::federation::peer_refused(Some(name), "matching"))),
        Some(other) => Err(EvalError::Type {
            what: format!("an end of a shortest path, `{name}`, which must be a node"),
            got: other.type_name().to_string(),
        }),
    }
}

/// Whether `path` is a shortest path over one relationship from a node to that same node,
/// both ends bound by `seed`. Where its length may be 0 the path of no relationship is the
/// one shortest, and no walk need go on from it. Not where `seed` binds the relationships:
/// they are the walk then.
pub(super) fn begins_where_it_ends(path: &PathPattern, seed: &Row) -> bool {
    let id = |n: &NodePattern| match n.var.as_ref().and_then(|v| seed.get(v)) {
        Some(Value::Node { id, .. }) => Some(*id),
        _ => None,
    };
    let [(rel, last)] = path.hops.as_slice() else {
        return false;
    };
    let first = id(&path.start);
    path.shortest.is_some()
        && first.is_some()
        && first == id(last)
        && !rel.var.as_ref().is_some_and(|v| seed.contains_key(v))
}
