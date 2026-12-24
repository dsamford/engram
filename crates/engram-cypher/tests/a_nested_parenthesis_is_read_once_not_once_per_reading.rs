//! A `(` is read once, however many things it might have been.
//!
//! `(` opens a parenthesised expression or a pattern — `WHERE (a)-->(b)` —
//! and only what follows the closing `)` tells which. So the parser tries the
//! pattern, and when no relationship follows it rewinds and parses the
//! expression. `[(` and `exists((` do the same, a second time over.
//!
//! But a node pattern holds an expression: its property map. Trying
//! `({a: X})` as a pattern parses `X`; rewinding and parsing it as an
//! expression parses `X` again; and `X` may be `({a: Y})`, which does the
//! same to `Y`. Each level of nesting doubled the parser's work (tripled it
//! under `[(` and `exists((`). Measured unoptimised on 2026-10-01, on a
//! statement of about 150 bytes that is well inside the nesting limit and
//! the stack budget:
//!
//! | levels | `RETURN ({a: … })` | `RETURN [({a: … })]` | `RETURN exists(({a: … }))` |
//! |-------:|-------------------:|---------------------:|---------------------------:|
//! |     10 |              7 ms  |              171 ms  |                    168 ms  |
//! |     14 |            103 ms  |               14.8 s |                     15.3 s |
//! |     16 |            379 ms  |                145 s |                      137 s |
//! |     20 |              5.7 s |                    — |                          — |
//! |     22 |             20.3 s |                    — |                          — |
//!
//! Thirty levels, which the limits admit, is 2^30 readings: hours, on a
//! worker that cannot be interrupted while it parses.
//!
//! The parser now remembers what each trial found (`Parser::trial_path`), so
//! a place is tried once. The count of the work is held in the parser's own
//! tests, where it can be read; here every nested shape is run at depths the
//! limits admit and at depths they refuse, and each must answer in a time no
//! exponent can meet.

use engram_cypher::{Expr, MIN_PARSER_STACK_BYTES, parse_any, parse_expression};

/// Run `f` on a thread with exactly the declared stack.
#[allow(clippy::disallowed_methods)] // a test sizing its own stack, as `hostile.rs` does
fn on_a_sized_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::Builder::new()
        .stack_size(MIN_PARSER_STACK_BYTES)
        .spawn(f)
        .expect("spawn")
        .join()
        .expect("the parser must answer, not overflow the stack")
}

/// `open` repeated `levels` times, a `1`, then `close` as often.
fn nested(open: &str, close: &str, levels: usize) -> String {
    format!("{}1{}", open.repeat(levels), close.repeat(levels))
}

/// THE CANARY. Before a trial was remembered, the first shape at thirty
/// levels was a billion readings and this test did not finish.
///
/// The bound is on the whole test — every shape at every depth, 1,680 parses —
/// and is generous by four orders of magnitude over what the work takes
/// (under a second, unoptimised), so a slow machine does not fail it and a
/// doubling per level cannot pass it: one shape at twenty-two levels alone
/// took twenty seconds.
#[test]
#[allow(clippy::disallowed_methods)] // elapsed time is the assertion
fn a_nested_parenthesis_parses_or_is_refused_in_no_time_at_any_depth() {
    let shapes = [
        ("({a: ", "})"),
        ("[({a: ", "})]"),
        ("exists(({a: ", "}))"),
        ("[p = ({a: ", "})]"),
        ("[(a {x: ", "})-->()]"),
        ("exists((a {x: ", "})-->() AND true)"),
        ("[p = (a {x: ", "})-->()]"),
        ("(a {x: ", "})-->()"),
    ];
    let started = std::time::Instant::now();
    let outcomes = on_a_sized_stack(move || {
        let mut outcomes = Vec::new();
        for (open, close) in shapes {
            // As an expression, and in the two places a statement holds one.
            let mut accepted = [Vec::new(), Vec::new(), Vec::new()];
            for levels in 1..=70 {
                let chain = nested(open, close, levels);
                let parsed = [
                    parse_expression(&chain).is_ok(),
                    parse_any(&format!("RETURN {chain} AS v")).is_ok(),
                    parse_any(&format!("MATCH (n) WHERE {chain} = n.x RETURN n")).is_ok(),
                ];
                for (form, parsed) in parsed.into_iter().enumerate() {
                    if parsed {
                        accepted[form].push(levels);
                    }
                }
            }
            outcomes.extend(accepted.map(|accepted| (open, accepted)));
        }
        outcomes
    });
    let took = started.elapsed();
    assert!(
        took < std::time::Duration::from_secs(60),
        "1,680 parses of nested parentheses took {took:?}: a place is being read more than once per level"
    );
    for (open, accepted) in outcomes {
        // Acceptance is a prefix: every depth up to some limit, and none past it.
        let deepest = accepted.len();
        assert_eq!(accepted, (1..=deepest).collect::<Vec<_>>(), "`{open}`");
        assert!(deepest >= 5, "`{open}`: only {deepest} levels are accepted");
        assert!(deepest < 70, "`{open}`: nothing bounds its nesting");
    }
}

/// The statement the defect was reported with, at the depths it was reported
/// at: thirty levels parse; forty and sixty are past the nesting limit and
/// are refused — by name, and at once.
#[test]
fn the_reported_statement_parses_at_thirty_levels_and_is_refused_past_the_limit() {
    on_a_sized_stack(|| {
        let statement = |levels: usize| format!("RETURN {}", nested("({a: ", "})", levels));
        let parsed = parse_any(&statement(30)).unwrap_or_else(|e| panic!("thirty levels: {e}"));
        assert!(parsed.clone() == parsed);
        for levels in [40, 60] {
            let refused = parse_any(&statement(levels)).expect_err("past the nesting limit").to_string();
            assert!(refused.contains("nested no deeper than the limit"), "{levels} levels: {refused}");
        }
        // What thirty levels parse to is thirty maps, one inside another.
        let mut e = parse_expression(&nested("({a: ", "})", 30)).expect("parses");
        let mut maps = 0;
        while let Expr::Map(mut entries) = e {
            assert_eq!(entries.len(), 1);
            maps += 1;
            e = entries.pop().expect("one entry").1;
        }
        assert_eq!((maps, e), (30, Expr::Int(1)));
    });
}
