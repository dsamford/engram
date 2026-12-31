//! A long arithmetic chain is still arithmetic to every check that asks what
//! an expression IS.
//!
//! The parser builds a chain of more than ten arithmetic operators flat — one
//! call of a function only it can name, whose arguments are the operands —
//! so that a 5,000-term sum is not a tree 5,000 levels deep. Every pass that
//! asks what an expression READS finds the operands in a call's arguments, as
//! it finds any call's, and needed nothing changed.
//!
//! But the compile-time checks ask what an expression is, and they asked for
//! `Expr::Bin`. A call is a wrapper over its arguments, which might yield
//! anything; arithmetic is statically a value. So the same statement was
//! refused with two operators and accepted with twelve:
//!
//! * `RETURN me.age + you.age + count(*)` — a compound key mixed with an
//!   aggregate, `AmbiguousAggregationExpression` — was ANSWERED once `+ 0`
//!   made the chain long enough;
//! * `DELETE 1 + 1` — `InvalidArgumentType`, at compile time — was accepted;
//! * `WITH 1 + 1 AS n MATCH (n)` — `VariableTypeConflict` — was accepted.
//!
//! and a column the statement did not name was named after the internal
//! function instead of the chain. Each is run here at every length across the
//! boundary and must give what the two-operator form gives.

use std::collections::BTreeMap;

use engram_cypher::{MIN_PARSER_STACK_BYTES, Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// How many operators each chain is run with: the shortest, the longest the
/// parser keeps as a tree (ten), the first it folds, and well past it.
const OPERATORS: [usize; 8] = [2, 3, 9, 10, 11, 12, 33, 200];

#[allow(clippy::disallowed_methods)] // a thread sized to the declared stack
fn on_the_declared_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::Builder::new()
        .stack_size(MIN_PARSER_STACK_BYTES)
        .spawn(f)
        .expect("spawn")
        .join()
        .expect("the statement must be answered")
}

/// Three people, two of whom know the third.
fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let src = "CREATE (a:P {name: 'a', age: 30}), (b:P {name: 'b', age: 40}), (c:P {name: 'c', age: 50}), \
               (a)-[:K]->(c), (b)-[:K]->(c)";
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(&g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}"));
    g
}

/// The statement's columns and rows — or how it was refused.
fn answer(src: String) -> Result<(Vec<String>, Vec<Vec<Value>>), String> {
    on_the_declared_stack(move || {
        let g = graph();
        let stmt = parse_any(&src).map_err(|e| e.to_string())?;
        let out = run_stmt(&g, &stmt, BTreeMap::new()).map_err(|e| e.to_string())?;
        Ok((out.columns, out.rows))
    })
}

/// `around`, with `<chain>` replaced by `head` and then `link` repeated until
/// the chain has `operators` operators (`head` already holds `in_head`).
fn with_chain(around: &str, head: &str, in_head: usize, link: &str, operators: usize) -> String {
    around.replace("<chain>", &format!("{head}{}", link.repeat(operators - in_head)))
}

/// THE CANARY: each of these is a compile-time refusal as two operators, and
/// before a fold was checked as arithmetic each was accepted as twelve.
#[test]
fn a_chain_is_refused_at_every_length_for_what_it_is_refused_for_when_short() {
    // (what, the statement, the chain's head and its operators, the link, the refusal)
    let cases = [
        (
            "a compound key mixed with an aggregate",
            "MATCH (me:P)-[:K]->(you:P) RETURN <chain> AS v",
            "me.age + you.age + count(*)",
            2,
            " + 0",
            "AmbiguousAggregationExpression",
        ),
        (
            "a compound key mixed with an aggregate at the end of the chain",
            "MATCH (me:P)-[:K]->(you:P) RETURN <chain> + count(*) AS v",
            "me.age + you.age",
            2,
            " + 0",
            "AmbiguousAggregationExpression",
        ),
        (
            "a compound key mixed with an aggregate, multiplied",
            "MATCH (me:P)-[:K]->(you:P) RETURN <chain> AS v",
            "me.age * you.age * count(*)",
            2,
            " * 1",
            "AmbiguousAggregationExpression",
        ),
        (
            "a compound operand after the aggregate",
            "MATCH (me:P)-[:K]->(you:P) RETURN <chain> AS v",
            "count(*) + (me.age + you.age)",
            1,
            " + 0",
            "AmbiguousAggregationExpression",
        ),
        ("a sum as a DELETE target", "MATCH (n:Nope) DELETE <chain>", "1 + 1", 1, " + 1", "InvalidArgumentType"),
        (
            "a product as a DELETE target",
            "MATCH (n:Nope) DELETE <chain>",
            "2 * 2",
            1,
            " * 2",
            "InvalidArgumentType",
        ),
        (
            "a sum reused as a node",
            "WITH <chain> AS n MATCH (n) RETURN n",
            "1 + 1",
            1,
            " + 1",
            "VariableTypeConflict",
        ),
        (
            "a key that is no column of its own, beside an aggregate",
            "MATCH (me:P)-[:K]->(you:P) RETURN <chain> AS v",
            "me.age + count(*)",
            1,
            " + 0",
            "AmbiguousAggregationExpression",
        ),
        (
            "a sum reused as a relationship",
            "WITH <chain> AS r MATCH ()-[r]->() RETURN r",
            "1 - 1",
            1,
            " - 1",
            "VariableTypeConflict",
        ),
    ];
    for (what, around, head, in_head, link, refusal) in cases {
        let short = answer(with_chain(around, head, in_head, link, 2)).expect_err("refused when short");
        assert!(short.contains(refusal), "{what}, with two operators: {short}");
        for operators in OPERATORS {
            let src = with_chain(around, head, in_head, link, operators);
            assert_eq!(answer(src), Err(short.clone()), "{what}, with {operators} operators");
        }
    }
}

/// And what is ACCEPTED when short is accepted at every length, with the same
/// answer: the check is not simply stricter.
#[test]
fn a_chain_is_answered_at_every_length_as_it_is_when_short() {
    // (what, the statement, the chain's head and its operators, a link that
    // leaves the value as it was)
    let cases = [
        (
            "one grouping key and an aggregate",
            "MATCH (me:P)-[:K]->(you:P) RETURN me.age AS mine, <chain> AS v ORDER BY v, mine",
            "me.age + count(*)",
            1,
            " + 0",
        ),
        (
            "an aggregate and then two grouping keys",
            "MATCH (me:P)-[:K]->(you:P) RETURN me.age AS mine, you.age AS yours, <chain> AS v ORDER BY v, mine, yours",
            "count(*) + me.age + you.age",
            2,
            " + 0",
        ),
        (
            "a sum as a grouping key",
            "MATCH (me:P)-[:K]->(you:P) RETURN <chain> AS k, count(*) AS c ORDER BY k",
            "me.age + you.age",
            1,
            " + 0",
        ),
        (
            "a sum of aggregates",
            "MATCH (me:P)-[:K]->(you:P) RETURN <chain> AS v",
            "count(*) + sum(me.age)",
            1,
            " + min(you.age) - 50",
        ),
        (
            "a sum carried through a WITH and compared",
            "MATCH (n:P) WITH n, <chain> AS s WHERE s > 35 RETURN n.name AS v ORDER BY v",
            "n.age + 0",
            1,
            " + 0",
        ),
        ("a sum ordered by", "MATCH (n:P) RETURN n.name AS v ORDER BY <chain> DESC", "n.age + 0", 1, " + 0"),
        (
            "a sum written to a property",
            "MATCH (n:P {name: 'a'}) SET n.age = <chain> RETURN n.age AS v",
            "n.age + 1",
            1,
            " + 0",
        ),
    ];
    for (what, around, head, in_head, link) in cases {
        let short = answer(with_chain(around, head, in_head, link, in_head.max(2)));
        assert!(short.is_ok(), "{what}, short: {short:?}");
        for operators in OPERATORS {
            if operators < in_head {
                continue;
            }
            let src = with_chain(around, head, in_head, link, operators);
            assert_eq!(answer(src), short, "{what}, with {operators} operators");
        }
    }
}

/// A column the statement does not name is named by its expression — the
/// chain as it was written, at every length, and never the function the
/// parser folds a long one with.
#[test]
fn an_unaliased_chain_names_its_column_by_the_chain() {
    for operators in OPERATORS {
        let chain = format!("n.age{}", " + 1 - 1".repeat(operators / 2));
        for src in [
            format!("MATCH (n:P {{name: 'a'}}) RETURN {chain}"),
            format!("MATCH (n:P {{name: 'a'}}) RETURN {chain}, count(*)"),
            format!("MATCH (n:P {{name: 'a'}}) WITH n RETURN {chain} ORDER BY {chain}"),
        ] {
            let (columns, rows) = answer(src.clone()).unwrap_or_else(|e| panic!("`{src}`: {e}"));
            assert_eq!(columns[0], chain, "{operators} operators");
            assert_eq!(rows[0][0], Value::Int(30), "{operators} operators");
        }
    }
}
