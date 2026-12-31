//! Where a chain begins whose start has a key and whose first hop is of a type few
//! relationships have: at the nodes with that key, unless the type has fewer
//! relationships still.
//!
//! The hop's table was asked first, and where it could serve the key was not looked
//! at: for the one node a key names, every source of the hop had its record read to
//! find it. BY COUNTS ALONE: a node by its key and a source of the hop each have
//! their record read once for the start's conditions, so the fewer begin the chain.
//! The index is asked for no more ids than there are relationships of the type, so it
//! costs no more than the table it is weighed against.
//!
//! THE SAME ROWS IN THE SAME ORDER: both are ascending, both are kept to the start's
//! labels, and the start's conditions are asked of either.
//!
//! ONLY AN INDEX DECLARED for one of the start's labels is asked. One that is not
//! would be built for the question, where the table is there.

use super::*;
use crate::interp::SeedWon;

/// The nodes of `labels` that `anchor`'s declared key names, ascending; `None` where
/// no index of it is declared, it cannot answer, or it names more than `most`.
pub(super) fn named_by_key(
    graph: &Graph,
    labels: &[String],
    anchor: Option<&PropAnchor>,
    params: &BTreeMap<String, Value>,
    most: u64,
) -> Result<Option<Vec<u64>>, RunError> {
    let Some(anchor) = anchor.filter(|_| graph.property_seek_enabled()) else { return Ok(None) };
    if !graph.property_seek_worth_probing(super::smallest_label_name(graph, labels).as_deref()) {
        return Ok(None);
    }
    let vars = VarMap::new();
    let scope = Scope::over(params, &vars, graph.statement_ms(), graph.zone_provider());
    // As the seek picks it: the first candidate that has a declared index.
    for (key, values) in &anchor.cands {
        let Some(label) = graph.declared_scope_for(labels, key).map_err(RunError::Graph)? else { continue };
        // A value that cannot be had, or a null list, is the start's condition to judge.
        let Ok(Some(values)) = values.evaluated(|e| eval_with(e, &scope, None)) else { return Ok(None) };
        let cap = usize::try_from(most).unwrap_or(usize::MAX).min(crate::PROPERTY_SEEK_MAX_PROBE);
        let probed = graph.index_probe_in_scoped(key, &values, Some(cap), Some(&label)).map_err(RunError::Graph)?;
        let Some(ids) = probed.filter(|ids| ids.len() <= cap) else { return Ok(None) };
        counted!("interp.pipeline seed sought by its key, not taken from its hop's table");
        SeedWon::Declared.count();
        let members = graph.members_all(labels).map_err(RunError::Graph)?;
        return Ok(Some(ids.into_iter().filter(|id| graph.members_contains(&members, *id)).collect()));
    }
    Ok(None)
}
