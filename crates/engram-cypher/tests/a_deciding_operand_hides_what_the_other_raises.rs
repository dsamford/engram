//! An operand that decides an AND or an OR decides it whatever the other
//! operand does, an error it raises included, on either side; and a list
//! predicate stops at the element that decides it (ledger L-2251).
//!
//! Each case is a constant asked of Neo4j 5.26.27 (the library session's
//! battery of 2026-11-11
//! and its answers), numbered as there. The evaluator raised at fifteen of
//! them where Neo4j answers. Held here: the answers; that a null and an XOR
//! hide nothing; that an error which is not of an operand's value is hidden
//! by nothing; that a literal which is no boolean refuses the expression
//! whatever the other side is and wherever it sits in the chain; and the two
//! places this evaluator keeps a refusal where Neo4j answers or refuses
//! differently.

use engram_cypher::{EvalError, Scope, Value, eval, parse_expression};

fn answer(src: &str) -> Result<Value, EvalError> {
    let e = parse_expression(src).unwrap_or_else(|e| panic!("`{src}` must parse: {e}"));
    eval(&e, &Scope::default())
}

const T: Result<Value, EvalError> = Ok(Value::Bool(true));
const F: Result<Value, EvalError> = Ok(Value::Bool(false));
const DIV: Result<Value, EvalError> = Err(EvalError::DivisionByZero);

/// The battery's 01 to 12 and 28: a deciding operand on either side, a null,
/// an XOR, a chain, a NOT over it and a CASE over it.
#[test]
fn a_deciding_operand_hides_an_error_on_either_side_and_a_null_hides_none() {
    for (n, src, want) in [
        (1, "false AND (1/0 > 0)", F),
        (2, "(1/0 > 0) AND false", F),
        (3, "true AND (1/0 > 0)", DIV),
        (4, "null AND (1/0 > 0)", DIV),
        (5, "(1/0 > 0) AND null", DIV),
        (6, "true OR (1/0 > 0)", T),
        (7, "(1/0 > 0) OR true", T),
        (8, "false OR (1/0 > 0)", DIV),
        (9, "null OR (1/0 > 0)", DIV),
        (10, "(1/0 > 0) AND true AND false", F),
        (11, "false XOR (1/0 > 0)", DIV),
        (12, "NOT (false AND (1/0 > 0))", T),
        (28, "CASE WHEN false AND (1/0 > 0) THEN 'a' ELSE 'b' END", Ok(Value::Str("b".to_string()))),
    ] {
        assert_eq!(answer(src), want, "{n}: `{src}`");
    }
    // Beside the battery: the same through every grouping of three, and an
    // error of a value on both sides.
    for src in [
        "(1/0 > 0) AND (true AND false)",
        "((1/0 > 0) AND true) AND false",
        "true AND ((1/0 > 0) AND false)",
        "(false AND (1/0 > 0)) AND (1/0 > 0)",
    ] {
        assert_eq!(answer(src), F, "`{src}`");
    }
    assert_eq!(answer("(1/0 > 0) OR (9223372036854775807 + 1 > 0)"), DIV, "of two errors, the left's");
    assert!(matches!(answer("(9223372036854775807 + 1 > 0) OR (1/0 > 0)"), Err(EvalError::Overflow(_))));
}

/// The battery's 13 to 15: a value of the wrong kind, where the operand's
/// kind is not fixed where it is written, is hidden as an arithmetic error
/// is.
#[test]
fn a_value_of_the_wrong_kind_is_hidden_as_an_arithmetic_error_is() {
    for (n, src, want) in [
        (13, "false AND [1, true][0]", F),
        (14, "[1, true][0] AND false", F),
        (15, "true OR [1, true][0]", T),
    ] {
        assert_eq!(answer(src), want, "{n}: `{src}`");
    }
    // Undecided, it is the type error it was.
    for src in ["null AND [1, true][0]", "false OR [1, true][0]", "[1, true][0] OR null"] {
        assert!(matches!(answer(src), Err(EvalError::Type { .. })), "`{src}`: {:?}", answer(src));
    }
}

/// The battery's 17: a literal that is no boolean refuses the expression
/// whatever the other side is, with the words it always had, and wherever
/// it sits under the chain's boolean operators.
#[test]
fn a_literal_that_is_no_boolean_is_refused_whatever_the_other_side_is() {
    for (src, what, got) in [
        ("false AND 1", "AND", "integer"),
        ("1 AND false", "AND", "integer"),
        ("true OR 'a'", "OR", "string"),
        ("true OR 2.5", "OR", "float"),
        ("false AND [true]", "AND", "list"),
        ("false AND {a: true}", "AND", "map"),
        ("true OR false OR true OR 1", "OR", "integer"),
        ("false AND (true OR 1)", "OR", "integer"),
        ("true OR (false AND (true XOR 1))", "XOR", "integer"),
        ("false AND NOT 1", "NOT", "integer"),
        ("(1/0 > 0) OR true OR 1", "OR", "integer"),
    ] {
        assert_eq!(
            answer(src),
            Err(EvalError::Type {
                what: what.to_string(),
                got: got.to_string()
            }),
            "`{src}`"
        );
    }
}

/// What is not an error of an operand's value is hidden by nothing: a name
/// nothing binds, a function nothing has, on either side of a deciding
/// operand.
#[test]
fn an_error_of_the_statement_is_hidden_by_nothing() {
    for src in ["false AND $missing", "$missing AND false", "true OR $missing", "$missing OR true"] {
        assert!(matches!(answer(src), Err(EvalError::UnknownParam(_))), "`{src}`: {:?}", answer(src));
    }
    for src in ["false AND nosuchfunction(1)", "nosuchfunction(1) OR true"] {
        assert!(matches!(answer(src), Err(EvalError::UnknownFunction(_))), "`{src}`: {:?}", answer(src));
    }
    // And it is raised over an error of a value beside it, whichever side.
    for src in ["(1/0 > 0) AND $missing", "$missing AND (1/0 > 0)"] {
        assert!(matches!(answer(src), Err(EvalError::UnknownParam(_))), "`{src}`: {:?}", answer(src));
    }
}

/// The battery's 22 to 27: a list predicate stops at the element that
/// decides it, in the list's order, and raises what it meets before it.
#[test]
fn a_list_predicate_stops_at_the_element_that_decides_it() {
    for (n, src, want) in [
        (22, "any(x IN [1, 0] WHERE 1/x > 0)", T),
        (23, "any(x IN [0, 1] WHERE 1/x > 0)", DIV),
        (24, "all(x IN [0, 2] WHERE 1/x > 1)", DIV),
        (25, "all(x IN [2, 0] WHERE 1/x > 1)", F),
        (26, "none(x IN [0, 1] WHERE 1/x > 0)", DIV),
        (27, "single(x IN [1, 0] WHERE 1/x > 0)", DIV),
    ] {
        assert_eq!(answer(src), want, "{n}: `{src}`");
    }
    // What decides one wins over an unknown met before it, as it did; a
    // third match of a single is not looked for.
    assert_eq!(answer("any(x IN [null, 1] WHERE x > 0)"), T);
    assert_eq!(answer("all(x IN [null, 0] WHERE x > 0)"), F);
    assert_eq!(answer("none(x IN [null, 1] WHERE x > 0)"), F);
    assert_eq!(answer("single(x IN [1, 1, 0] WHERE 1/x > 0)"), F);
    assert_eq!(answer("any(x IN [null, 0] WHERE x > 0)"), Ok(Value::Null));
    assert_eq!(answer("all(x IN [null, 1] WHERE x > 0)"), Ok(Value::Null));
}

/// Two places this evaluator keeps a refusal that Neo4j does not make, or
/// makes earlier, both stated in the book: `true AND` a non-boolean value
/// answers that value in Neo4j (the battery's 16) and is a type error here;
/// and an operand whose kind a function fixes (`false AND toInteger('1')`,
/// the battery's 18) is refused by Neo4j before the statement runs and is
/// false here, its value's error hidden as any other.
#[test]
fn where_this_evaluator_differs_from_neo4j_it_is_pinned() {
    assert!(matches!(answer("true AND [1, true][0]"), Err(EvalError::Type { .. })), "16");
    assert_eq!(answer("false AND toInteger('1')"), F, "18");
}
