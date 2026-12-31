//! How many operators of a plan may stand one over another.
//!
//! A plan is as deep as its statement is long: each clause, each item of a
//! `SET` or a `REMOVE` and each arm of a `UNION` is an operator over what came
//! before it. Running them nests nothing, so the parser's stack budget charges
//! nothing for them (`engram_cypher::stack`); what walks a plan (its answer to
//! the client, its encoding, its drop) goes a level down for each. So the
//! height is kept as the plan is built, and a plan is refused, by name, before
//! it is made one operator deeper than [`PLAN_LEVELS_MAX`].

use super::{PlanOperator, RunError};

/// The most operators one over another in a plan that is described; the
/// handful one clause adds past its last check comes on top.
///
/// RECKONED, not measured. An operator is two containers of the answer, its
/// map and its list of children, and the dearest thing done to a container is
/// letting go of a nested map in an unoptimised build, 2.5 KiB a level as
/// `engram_cypher::eval::MAX_VALUE_DEPTH` measured it. 512 operators are
/// 2.5 MiB of the 4 MiB a statement's thread has
/// (`engram_cypher::MIN_PARSER_STACK_BYTES`), under the 3 MiB the parser lets
/// a statement reckon with.
pub const PLAN_LEVELS_MAX: u32 = 512;

/// The height of an operator over `children`: one more than the tallest.
pub(super) fn over(children: &[PlanOperator]) -> u32 {
    children.iter().map(|c| c.levels).max().unwrap_or(0).saturating_add(1)
}

/// Whether `plan` may have an operator put over it: asked before one is.
pub(super) fn borne(plan: Option<&PlanOperator>) -> Result<(), RunError> {
    if plan.is_some_and(|p| p.levels >= PLAN_LEVELS_MAX) {
        return Err(RunError::Unsupported(format!(
            "EXPLAIN or PROFILE of a statement whose plan is more than {PLAN_LEVELS_MAX} operators deep \
             (PLAN_LEVELS_MAX): each clause, SET or REMOVE item and UNION arm is one; without EXPLAIN or PROFILE \
             it is not held to this"
        )));
    }
    Ok(())
}
