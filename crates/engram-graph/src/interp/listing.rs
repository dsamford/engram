//! A listing the engine did not make, reshaped by the `YIELD`, `WHERE` and
//! `RETURN` a statement put after it.
//!
//! A server lists what is its own to know, such as a namespace's databases,
//! and a statement may ask of that listing what it may ask of a schema's. The
//! tail is Cypher and can build what it likes from one row, so it runs as a
//! statement does: admitted, metered, held to its list allowance, and heard
//! to be stopped. It reads nothing of the graph (`ShowTail::refusal`).

use super::{QueryResult, RunError, answer_stopped_for_memory, list_limit, memory_admit, show_tail};
use crate::Graph;
use engram_cypher::Value;
use std::collections::BTreeMap;

/// `rows` under `columns`, reshaped by `tail`: run for a session of `graph`,
/// whose realm it is charged to, under the key view and the stop its caller
/// installed.
pub fn run_listing(
    graph: &Graph,
    tail: &engram_cypher::ShowTail,
    columns: Vec<String>,
    rows: Vec<Vec<Value>>,
    params: &BTreeMap<String, Value>,
) -> Result<QueryResult, RunError> {
    let _in_flight = memory_admit(graph)?;
    let meter = crate::stmt_memory::enter(graph, true, true)?;
    crate::cancel::check()?;
    let _lists = engram_cypher::ListAllowance::narrow(list_limit(graph));
    let answer = crate::statement_view::run_under(graph, || show_tail(graph, tail, columns, rows, params));
    if let Some((held, by)) = meter.finish() {
        return Err(answer_stopped_for_memory(held, by));
    }
    if crate::cancel::cancel_requested() {
        return Err(RunError::Cancelled);
    }
    meter.answered(answer)
}
