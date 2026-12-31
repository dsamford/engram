//! The status code of an error an expression raised, or a graph: Neo4j's where
//! it is known, and an argument error or a failed execution for the rest. All
//! are client errors, which no driver runs again.

use engram_cypher::EvalError;
use engram_graph::GraphError;

/// Neo4j's code for whole numbers divided by zero or past what one holds.
const ARITHMETIC: &str = "Neo.ClientError.Statement.ArithmeticError";

/// Neo4j's code for a function of an extension that failed as it ran, whatever
/// it failed by.
const FUNCTION_FAILED: &str = "Neo.ClientError.Procedure.ProcedureCallFailed";

/// Neo4j's code for a value of a type that does not fit where it stands.
const TYPE: &str = "Neo.ClientError.Statement.TypeError";

/// Neo4j's code for a node or relationship that is not there, or no more.
const NO_ENTITY: &str = "Neo.ClientError.Statement.EntityNotFound";

/// The code of `e`. A refusal to run again (a provider that does not answer,
/// a want of memory) is not asked here: `statement_failure_code` answers it.
pub(super) fn of_eval(e: &EvalError) -> &'static str {
    match e {
        EvalError::DivisionByZero => ARITHMETIC,
        EvalError::Overflow(what) if is_arithmetic(what) => ARITHMETIC,
        EvalError::Type { .. } => TYPE,
        EvalError::DeletedEntity => NO_ENTITY,
        EvalError::UnknownFunction(_) => "Neo.ClientError.Statement.SyntaxError",
        EvalError::Regex { .. } => "Neo.ClientError.Statement.SemanticError",
        EvalError::Function { name, .. } if name.starts_with("apoc.") => FUNCTION_FAILED,
        _ => "Neo.ClientError.Statement.ArgumentError",
    }
}

/// The code of `e`, a graph's error `statement_failure_code` has no code for. A
/// lost race and every other error to run again has one there.
pub(super) fn of_graph(e: &GraphError) -> &'static str {
    match e {
        GraphError::NotStorable(_) => TYPE,
        GraphError::StillConnected(_) => "Neo.ClientError.Schema.ConstraintValidationFailed",
        GraphError::Missing("node" | "relationship", _) => NO_ENTITY,
        _ => "Neo.ClientError.Statement.ExecutionFailed",
    }
}

/// Whether `what` ran over is arithmetic on whole numbers. A duration, a
/// moment in time and an id out of their bounds are arguments that are no value.
fn is_arithmetic(what: &str) -> bool {
    matches!(what, "+" | "-" | "*" | "/" | "%" | "negation" | "abs" | "sum")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whole_numbers_past_their_bounds_are_arithmetic_and_a_time_past_its_is_an_argument() {
        for what in ["+", "-", "*", "/", "%", "negation", "abs", "sum"] {
            assert_eq!(of_eval(&EvalError::Overflow(what)), ARITHMETIC, "{what}");
        }
        for what in ["duration", "temporal arithmetic", "id", "node id"] {
            assert_eq!(of_eval(&EvalError::Overflow(what)), "Neo.ClientError.Statement.ArgumentError", "{what}");
        }
    }

    #[test]
    fn a_function_of_apocs_that_failed_is_told_from_one_of_cyphers() {
        let failed = |name: &str| of_eval(&EvalError::Function { name: name.into(), detail: "x".into() });
        assert_eq!(failed("apoc.date.format"), FUNCTION_FAILED);
        assert_eq!(failed("left"), "Neo.ClientError.Statement.ArgumentError");
    }
}
