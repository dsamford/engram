//! A `CALL engram.algo.*`: its configuration for each input row, the run it
//! asks for, and the rows it leaves, on the statement's meter from the first
//! one the run makes to the last one handed to the next clause.
//!
//! What a run answers stands twice while it is handed over: the rows the
//! procedure made, and each of them bound beside the input row. Both are
//! charged as they grow, so an answer past the statement's share is refused by
//! name while most of it is still to be made.

use std::collections::BTreeMap;

use engram_cypher::Value;
use engram_cypher::ast::Expr;
use engram_cypher::value::Truth;
use engram_observe::counted;
use engram_proc::ProcedureSignature;

use super::pairs_write::makes_anew;
use super::proc::{CallError, Row as Made};
use crate::cancel::{cancel_requested, check, every};
use crate::interp::{Row, eval_expr};
use crate::procbind::Binding;
use crate::stmt_memory::{Charge, owned_heap_bytes, row_bytes};
use crate::{Graph, RunError};

impl From<RunError> for CallError {
    fn from(e: RunError) -> Self {
        match e {
            RunError::StatementMemory { held_mb } => CallError::StatementMemory { held_mb },
            RunError::Forbidden(why) => CallError::Forbidden(why),
            e => CallError::Semantic(e.to_string()),
        }
    }
}

/// A run's refusal as its statement's.
fn refusal(e: CallError) -> RunError {
    match e {
        // Stopped, not failed: the run's own refusal of it is the
        // cancellation's.
        _ if cancel_requested() => RunError::Cancelled,
        CallError::Semantic(m) => RunError::Semantic(m),
        CallError::Forbidden(m) => RunError::Forbidden(m),
        CallError::StatementMemory { held_mb } => RunError::StatementMemory { held_mb },
        // As a `CREATE` of the same is answered: a rule it breaks and a
        // conflict keep the code they have there.
        CallError::Write(e) => RunError::from(e),
    }
}

/// The bytes a row the procedure made holds.
pub(super) fn made_bytes(row: &Made) -> u64 {
    let fields = (row.capacity() * std::mem::size_of::<(&'static str, Value)>()) as u64;
    row.iter()
        .fold(std::mem::size_of::<Made>() as u64 + fields, |bytes, (_, v)| bytes.saturating_add(owned_heap_bytes(v)))
}

/// Run the algorithm procedure `sig` for each of `rows`, and bind what it
/// answers beside the row it was called for.
///
/// THE CONFIGURATION IS EVALUATED PER ROW, AND THE RUN SHARED PER DISTINCT
/// CONFIGURATION. `CALL engram.algo.sssp.stream({sourceNode: id(p)})` after a
/// `MATCH` binding several `p` runs once for each of them; a constant
/// configuration runs once, since an algorithm's cost is in seconds, unless the
/// procedure makes something each time ([`makes_anew`]). ONE run's
/// rows are held, not every one's: a configuration that depends on the row
/// would otherwise hold a whole graph's answer for each.
pub(crate) fn call(
    graph: &Graph,
    sig: &ProcedureSignature,
    args: &[Expr],
    bindings: &[Binding],
    where_: Option<&Expr>,
    rows: &[Row],
    params: &BTreeMap<String, Value>,
) -> Result<Vec<Row>, RunError> {
    // What the statement actually binds. A stream row carries the vertex's
    // whole node, which costs a store get and a full record decode per vertex,
    // and `YIELD depth RETURN count(*)` never reads one.
    let wants_node = bindings.iter().any(|b| b.field == "node");
    let mut out: Vec<Row> = Vec::new();
    let mut handed = Charge::new();
    let mut last: Option<(Option<Value>, Vec<Made>, Charge)> = None;
    // The properties it names are the ones it reads: held on the value
    // evaluated, the one the run is given.
    let held_to_its_rights = |config: Option<&Value>| -> Result<(), RunError> {
        if let Some(c) = config {
            crate::access::hold_call(graph, sig, &[c])?;
        }
        Ok(())
    };
    for row in rows {
        check()?;
        let config = match args.first() {
            Some(e) => Some(eval_expr(graph, e, row, params)?),
            None => None,
        };
        held_to_its_rights(config.as_ref())?;
        if !makes_anew(sig.name) && last.as_ref().is_some_and(|(c, _, _)| *c == config) {
            counted!("interp.algorithm run shared by rows with the same configuration");
        } else {
            drop(last.take());
            let mut held = Charge::new();
            let ran = graph.algo_procedure(sig.name, config.as_ref(), wants_node, &mut held);
            // Asked again of what it read by: one encrypted, or its key destroyed, while the
            // call waited or ran is refused as it would be now, in the same words.
            if !cancel_requested() {
                held_to_its_rights(config.as_ref())?;
            }
            let made = ran.map_err(refusal)?;
            last = Some((config, made, held));
        }
        let Some((_, made, _)) = &last else {
            continue;
        };
        for (i, produced) in made.iter().enumerate() {
            if every(i as u32) {
                check()?;
            }
            let mut bound = row.with_room_for(bindings.len());
            for b in bindings {
                let value = produced.iter().find(|(f, _)| *f == b.field).map_or(Value::Null, |(_, v)| v.clone());
                bound.insert(b.alias.clone(), value);
            }
            if let Some(w) = where_ {
                if eval_expr(graph, w, &bound, params)?.truth() != Some(Truth::True) {
                    continue;
                }
            }
            out.push(bound);
            handed.rows(out.len(), || out.last().map_or(0, row_bytes))?;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod room_tests;
