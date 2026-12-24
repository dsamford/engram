//! The evaluator's own cancellation checkpoints (remediation plan H11).
//!
//! One row's expression can loop for as long as a statement may run — a
//! comprehension, a `reduce`, a list predicate, `range()` — with no clause
//! between its steps, and the evaluator is called with no graph hooks on
//! every columnar scan. So each of those loops reads the running statement's
//! flag itself ([`engram_cypher::cancel`]), on its first item and every
//! [`ITEMS_PER_CHECK`] after: under a set flag each refuses as
//! [`EvalError::Cancelled`], with no hooks at all, and under a clear flag or
//! none each answers.
//!
//! How soon a flag set while the loop runs stops it is measured on real
//! statements, in engram-graph's cancellation corpus.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use engram_cypher::cancel::{ITEMS_PER_CHECK, cancel_requested, with_cancel};
use engram_cypher::{EvalError, Scope, Value, VarMap, eval_with, parse_expression};

/// Evaluate `src` with `$xs` bound to a list longer than [`ITEMS_PER_CHECK`],
/// under a flag set (`Some(true)`), clear (`Some(false)`) or not installed.
fn eval_under(flag: Option<bool>, src: &str) -> Result<Value, EvalError> {
    let expr = parse_expression(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let xs: Vec<Value> = (0..3 * ITEMS_PER_CHECK as i64).map(Value::Int).collect();
    let mut params = BTreeMap::new();
    params.insert("xs".to_string(), Value::List(xs.into()));
    let vars = VarMap::new();
    let scope = Scope::over(&params, &vars, None, None);
    with_cancel(flag.map(|f| Arc::new(AtomicBool::new(f))), || eval_with(&expr, &scope, None))
}

/// Each loop the evaluator runs, over `$xs`.
const LOOPS: [&str; 9] = [
    "[x IN $xs | x + 1]",
    "[x IN $xs WHERE x > 1]",
    "reduce(s = 0, x IN $xs | s + x)",
    "any(x IN $xs WHERE x < 0)",
    "all(x IN $xs WHERE x >= 0)",
    "none(x IN $xs WHERE x < 0)",
    "single(x IN $xs WHERE x = 7)",
    "range(1, 5000)",
    // A short inner loop, run once per item of the outer: read on its first
    // item, every run reads the flag.
    "[x IN $xs | size([y IN [1, 2, 3] | y])]",
];

#[test]
fn every_expression_loop_refuses_under_a_set_flag() {
    for src in LOOPS {
        assert_eq!(eval_under(Some(true), src), Err(EvalError::Cancelled), "{src}");
    }
}

#[test]
fn every_expression_loop_answers_under_a_clear_flag_or_none() {
    for src in LOOPS {
        let none = eval_under(None, src).unwrap_or_else(|e| panic!("{src} with no flag: {e}"));
        let clear = eval_under(Some(false), src).unwrap_or_else(|e| panic!("{src} under a clear flag: {e}"));
        assert_eq!(clear, none, "{src}: a clear flag changes nothing");
    }
}

#[test]
fn an_expression_with_no_loop_answers_under_a_set_flag() {
    // Nothing loops, so nothing reads the flag: a scalar answers, and the
    // statement around it is what turns a set flag into its cancellation.
    assert_eq!(eval_under(Some(true), "1 + 2"), Ok(Value::Int(3)));
}

#[test]
fn the_flag_is_restored_however_the_statement_ends() {
    assert!(!cancel_requested());
    let _ = std::panic::catch_unwind(|| {
        with_cancel(Some(Arc::new(AtomicBool::new(true))), || {
            assert!(cancel_requested());
            panic!("the statement fails");
        })
    });
    assert!(!cancel_requested(), "a statement that panicked left its flag installed");
    with_cancel(Some(Arc::new(AtomicBool::new(true))), || {
        with_cancel(None, || assert!(cancel_requested(), "None installs nothing over the flag"));
        with_cancel(Some(Arc::new(AtomicBool::new(false))), || assert!(!cancel_requested()));
        assert!(cancel_requested(), "the outer flag is back once the inner one ends");
    });
    assert!(!cancel_requested());
}
