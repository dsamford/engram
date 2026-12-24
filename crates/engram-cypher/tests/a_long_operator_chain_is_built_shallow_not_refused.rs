//! A long chain of operators — `1 + 1 + 1 + …`, `a OR b OR c OR …` — parses,
//! and what it parses to can be EVALUATED, CLONED and DROPPED on the declared
//! stack.
//!
//! `hostile.rs` has always asserted that a 5,000-term chain parses, and it
//! did: the ladder reads a chain with a loop, so the nesting limit never saw
//! it. But the loop built a LEFT-DEEP tree — `Bin(Add, Bin(Add, Bin(Add, …`,
//! one level per operator — and everything that handles an expression
//! recurses once per level. Measured on the declared 4 MiB stack, for a chain
//! of N operators:
//!
//! | what recursed          | per operator, unoptimised | died at (unoptimised) | died at (optimised) |
//! |------------------------|--------------------------:|----------------------:|--------------------:|
//! | evaluating it          |                  ~37 KiB  |                   109 |               2,830 |
//! | cloning it             |                  ~1.8 KiB |                 2,360 |               6,400 |
//! | formatting it (Debug)  |                  ~1.0 KiB |                 4,090 |                   — |
//! | dropping it            |                 ~160 bytes |                26,200 |              28,900 |
//!
//! and the same for every chain-building rule — `+ -`, `* / %`, `^`, `OR`,
//! `XOR`, `AND`, comparison chains, string and list concatenation: each died
//! between 107 and 110 operators unoptimised. So the statement `hostile.rs`
//! promised would parse could not be run on any build, and a chain a few
//! times longer could not even be freed. The Bolt message cap is 64 MiB.
//!
//! The chain is not refused — that would take back what the suite, and the
//! engine's users, were told. It is built SHALLOW: `AND` / `OR` / `XOR` as a
//! balanced tree over the same operands in the same order, arithmetic as one
//! flat fold applied left to right (see `Parser::join` and `Parser::fold`).
//! This file pins that there is an answer at all, that it is the right one,
//! and that a long chain still refuses what its steps refuse.
//!
//! The longest chain in the vendored openCypher TCK, the benchmark catalogues
//! and this repository's own statements — 7,250 distinct ones, surveyed on
//! 2026-10-01 — is ten operators (`Boolean1.feature`, `true AND true AND …`),
//! and four for arithmetic. A chain is built as it always was up to ten: every
//! chain in that corpus, and nothing longer.

use engram_cypher::{
    EvalError, Expr, MIN_PARSER_STACK_BYTES, Scope, Value, eval, parse_any, parse_expression,
};

/// Run `f` on a thread with exactly the declared stack: the assertion is that
/// THIS stack is enough, and an overflow would take the test process with it.
#[allow(clippy::disallowed_methods)] // a test sizing its own stack, as `hostile.rs` does
fn on_a_sized_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::Builder::new()
        .stack_size(MIN_PARSER_STACK_BYTES)
        .spawn(f)
        .expect("spawn")
        .join()
        .expect("a long chain must be answered, not overflow the stack")
}

/// `first`, then `link` repeated `links` times.
fn chain(first: &str, link: &str, links: usize) -> String {
    format!("{first}{}", link.repeat(links))
}

/// Parse, evaluate, CLONE, compare and drop — every recursion a statement's
/// expression goes through between the wire and its answer.
fn answer(src: &str) -> Result<Value, EvalError> {
    let e = parse_expression(src).unwrap_or_else(|e| panic!("a long chain must parse: {e}"));
    let copy = e.clone();
    assert!(copy == e, "a clone of the chain equals it");
    let v = eval(&e, &Scope::default());
    drop(copy);
    drop(e);
    v
}

/// THE CANARY. Before the chain was built shallow, the first `answer` here
/// overflowed the declared stack and the test process died.
#[test]
fn a_five_thousand_term_chain_of_every_kind_is_evaluated() {
    on_a_sized_stack(|| {
        let n = 5_000;
        assert_eq!(answer(&chain("1", " + 1", n)), Ok(Value::Int(5_001)));
        assert_eq!(answer(&chain("0", " - 1", n)), Ok(Value::Int(-5_000)));
        assert_eq!(answer(&chain("1", " * 1", n)), Ok(Value::Int(1)));
        assert_eq!(answer(&chain("1", " / 1", n)), Ok(Value::Int(1)));
        assert_eq!(answer(&chain("7", " % 5", n)), Ok(Value::Int(2)));
        assert_eq!(answer(&chain("1", " ^ 1", n)), Ok(Value::Float(1.0)));
        assert_eq!(answer(&chain("false", " OR false", n)), Ok(Value::Bool(false)));
        assert_eq!(answer(&chain("true", " AND true", n)), Ok(Value::Bool(true)));
        // XOR of 5,001 trues: an odd count, so true.
        assert_eq!(answer(&chain("true", " XOR true", n)), Ok(Value::Bool(true)));
        // A comparison chain is the conjunction of its legs: 0 < 1 < 2 < …
        let ascending = (0..=n).map(|i| i.to_string()).collect::<Vec<_>>().join(" < ");
        assert_eq!(answer(&ascending), Ok(Value::Bool(true)));
        let stalls = format!("{ascending} < {n}");
        assert_eq!(answer(&stalls), Ok(Value::Bool(false)));
        // Concatenation, of strings and of lists.
        assert_eq!(answer(&format!("size({})", chain("'a'", " + 'b'", n))), Ok(Value::Int(5_001)));
        assert_eq!(answer(&format!("size({})", chain("[0]", " + [1]", n))), Ok(Value::Int(5_001)));
    });
}

/// Longer than anyone writes, and several times the length that used to take
/// the process down merely by being DROPPED.
#[test]
fn a_two_hundred_thousand_term_chain_is_evaluated() {
    on_a_sized_stack(|| {
        let n = 200_000;
        assert_eq!(answer(&chain("1", " + 1", n)), Ok(Value::Int(200_001)));
        assert_eq!(answer(&chain("false", " OR false", n)), Ok(Value::Bool(false)));
        assert_eq!(answer(&chain("true", " AND true", n)), Ok(Value::Bool(true)));
    });
}

/// The operators of one rung may be mixed, and the chain is still one chain.
#[test]
fn a_long_chain_mixing_the_operators_of_a_rung_is_evaluated() {
    on_a_sized_stack(|| {
        // +1 -1 +1 -1 … an even number of times.
        assert_eq!(answer(&chain("7", " + 1 - 1", 2_500)), Ok(Value::Int(7)));
        // *3 /3 *3 /3 …: exact in integers at every step.
        assert_eq!(answer(&chain("5", " * 3 / 3", 2_500)), Ok(Value::Int(5)));
        // And rungs inside rungs: a long sum of long products.
        let product = chain("1", " * 1", 100);
        let sum = vec![product; 400].join(" + ");
        assert_eq!(answer(&sum), Ok(Value::Int(400)));
    });
}

/// A long chain still REFUSES what a short one refuses: the fold raises the
/// same errors the tree did, it does not swallow them.
#[test]
fn a_long_chain_still_raises_what_its_steps_raise() {
    on_a_sized_stack(|| {
        let n = 5_000;
        // Integer overflow, at the last step.
        let overflow = format!("{} + {}", chain("0", " + 0", n), "9223372036854775807 + 1");
        assert_eq!(answer(&overflow), Err(EvalError::Overflow("+")));
        // Division by zero, in the middle.
        let by_zero = format!("{} / 0{}", chain("1", " * 1", n), " * 1".repeat(n));
        assert_eq!(answer(&by_zero), Err(EvalError::DivisionByZero));
        // A type the operator does not take.
        let mistyped = format!("{} + true", chain("1", " + 1", n));
        assert!(matches!(answer(&mistyped), Err(EvalError::Type { .. })), "{:?}", answer(&mistyped));
        // A non-boolean in a connective.
        let not_boolean = format!("{} AND 1", chain("true", " AND true", n));
        assert!(matches!(answer(&not_boolean), Err(EvalError::Type { .. })));
        // Null propagates through arithmetic, and is absorbed by a decided connective.
        assert_eq!(answer(&format!("{} + null", chain("1", " + 1", n))), Ok(Value::Null));
        assert_eq!(answer(&format!("{} OR null", chain("false", " OR false", n))), Ok(Value::Null));
        assert_eq!(answer(&format!("{} OR null", chain("true", " OR false", n))), Ok(Value::Bool(true)));
    });
}

/// A chain as statements write them is the tree it always was — the shape
/// the planner's recognisers were written against. Only a chain longer than
/// anything in the corpus is built differently.
#[test]
fn a_chain_as_statements_write_them_is_still_the_left_deep_tree() {
    use engram_cypher::BinOp;
    let int = |i| Box::new(Expr::Int(i));
    assert_eq!(
        parse_expression("1 + 2 - 3"),
        Ok(Expr::Bin(BinOp::Sub, Box::new(Expr::Bin(BinOp::Add, int(1), int(2))), int(3)))
    );
    let var = |v: &str| Box::new(Expr::Var(v.to_string()));
    assert_eq!(
        parse_expression("a AND b AND c"),
        Ok(Expr::And(Box::new(Expr::And(var("a"), var("b"))), var("c")))
    );
    assert_eq!(
        parse_expression("a OR b OR c"),
        Ok(Expr::Or(Box::new(Expr::Or(var("a"), var("b"))), var("c")))
    );
    // Ten operators — the longest chain in the corpus — are still left-deep,
    // all the way down the left spine.
    fn left_spine(e: &Expr) -> usize {
        match e {
            Expr::Bin(_, l, _) | Expr::And(l, _) | Expr::Or(l, _) | Expr::Xor(l, _) => 1 + left_spine(l),
            _ => 0,
        }
    }
    for (first, link) in [("1", " + 1"), ("true", " AND true"), ("true", " OR true"), ("true", " XOR true")] {
        for operators in 1..=10 {
            let e = parse_expression(&chain(first, link, operators)).expect("parses");
            assert_eq!(left_spine(&e), operators, "`{link}` × {operators} is no longer the left-deep tree");
        }
        // One more, and it is built shallow instead.
        let e = parse_expression(&chain(first, link, 11)).expect("parses");
        assert!(left_spine(&e) < 10, "`{link}` × 11 is still a tree as deep as it is long");
    }
}

/// The hazard is the whole statement's, not only the bare expression's: a
/// long chain in each position a statement holds an expression in parses.
#[test]
fn a_long_chain_parses_wherever_a_statement_holds_an_expression() {
    on_a_sized_stack(|| {
        let sum = chain("n.x", " + 1", 5_000);
        let any = chain("n.x = 0", " OR n.x = 1", 5_000);
        for src in [
            format!("MATCH (n) WHERE {any} RETURN n"),
            format!("MATCH (n) WHERE n.y = {sum} RETURN n"),
            format!("MATCH (n) RETURN {sum} AS v ORDER BY {sum} SKIP {} LIMIT {}", chain("1", " + 1", 5_000), chain("1", " + 1", 5_000)),
            format!("MATCH (n) WITH n, {sum} AS v WHERE {any} RETURN v"),
            format!("UNWIND [{sum}] AS v RETURN v"),
            format!("MATCH (n) SET n.y = {sum}"),
            format!("CREATE (n:P {{y: {}}})", chain("1", " + 1", 5_000)),
            format!("MATCH (n) RETURN count(n) + {} AS v", chain("1", " + 1", 5_000)),
        ] {
            let parsed = parse_any(&src);
            assert!(parsed.is_ok(), "{:?} for {}…", parsed.err(), &src[..60]);
            // Cloned and dropped here, on the declared stack.
            let stmt = parsed.expect("checked");
            assert!(stmt.clone() == stmt);
        }
    });
}

/// How many levels of `AND` / `OR` / `XOR` stand over the deepest operand.
fn connective_height(e: &Expr) -> usize {
    match e {
        Expr::And(l, r) | Expr::Or(l, r) | Expr::Xor(l, r) => {
            1 + connective_height(l).max(connective_height(r))
        }
        _ => 0,
    }
}

/// A pass that takes a chain apart and puts it back together must put it
/// back SHALLOW — `Expr::join` — or it undoes the parser's work: the
/// interpreter's rewrites re-joined with `reduce`, a level per operand, and a
/// 5,000-term `WHERE` that had parsed thirteen levels tall was evaluated
/// 5,000 deep and overflowed the stack.
///
/// The join is the balanced tree at EVERY length, `⌈log2 n⌉` levels for `n`
/// operands — which is the tree the parser builds for a chain past its spine
/// of ten operators, and for one of up to three operands, where the balanced
/// tree and the left-deep one are the same tree. Between those the parser
/// keeps the chain as it was written and charges it a level per operator; a
/// pass has no charge to make, so what it builds is never the taller shape.
#[test]
fn the_join_a_pass_rebuilds_a_chain_with_is_shallow_at_every_length() {
    on_a_sized_stack(|| {
        type Node = fn(Box<Expr>, Box<Expr>) -> Expr;
        let connectives: [(&str, Node); 3] = [("AND", Expr::And), ("OR", Expr::Or), ("XOR", Expr::Xor)];
        for (word, node) in connectives {
            for n in (1usize..=40).chain([63, 64, 65, 1_000, 4_097, 5_000]) {
                let names: Vec<String> = (0..n).map(|i| format!("v{i}")).collect();
                let operands: Vec<Expr> = names.iter().map(|v| Expr::Var(v.clone())).collect();
                let joined = Expr::join(operands.clone(), node).expect("one operand or more is an expression");
                // ⌈log2 n⌉ levels: 4 for 11, 13 for 5,000.
                assert_eq!(
                    connective_height(&joined),
                    n.next_power_of_two().trailing_zeros() as usize,
                    "{n} operands joined by {word}"
                );
                let parsed = parse_expression(&names.join(&format!(" {word} "))).expect("parses");
                if n <= 3 || n > 11 {
                    assert!(joined == parsed, "{n} operands joined by {word} are not the tree the parser builds");
                } else {
                    assert_eq!(connective_height(&parsed), n - 1, "{n} × {word} is parsed left-deep");
                }
                // Either way the operands are the same, in the same order.
                if word == "AND" {
                    assert!(joined.conjuncts().into_iter().eq(operands.iter()), "{n} operands out of order");
                    assert!(parsed.conjuncts().into_iter().eq(operands.iter()), "{n} operands out of order");
                }
                if word == "OR" {
                    assert!(joined.disjuncts().into_iter().eq(operands.iter()), "{n} operands out of order");
                }
            }
        }
        assert_eq!(Expr::join(Vec::new(), Expr::And), None, "no operands are no expression");
    });
}

/// The operands come back out in the order they went in — which is what
/// keeps evaluation order, and so which refusal is raised first, unchanged —
/// and taking a chain apart does not recurse: a flattener that did would
/// spend a frame per operand on a chain built left-deep.
#[test]
fn the_operands_of_a_chain_are_read_back_in_order_and_without_recursing() {
    on_a_sized_stack(|| {
        let n = 5_000;
        let operands = || (0..n).map(Expr::Int);
        let all = Expr::join(operands(), Expr::And).expect("joined");
        let any = Expr::join(operands(), Expr::Or).expect("joined");
        let in_order: Vec<Expr> = operands().collect();
        assert!(all.conjuncts().into_iter().eq(in_order.iter()), "AND operands out of order");
        assert!(any.disjuncts().into_iter().eq(in_order.iter()), "OR operands out of order");
        // An OR is ONE conjunct, and an AND one disjunct: only the chain's
        // own connective is taken apart.
        assert_eq!(any.conjuncts(), vec![&any]);
        assert_eq!(all.disjuncts(), vec![&all]);
        // A chain nested in an operand of the same connective is the same
        // chain, however it was grouped.
        let grouped = parse_expression("a AND (b AND (c AND d)) AND (e OR f)").expect("parses");
        let names: Vec<String> = grouped.conjuncts().into_iter().map(|e| format!("{e:?}")).collect();
        assert_eq!(names.len(), 5, "{names:?}");
        assert!(names[3].contains("\"d\"") && names[4].starts_with("Or("), "{names:?}");

        // A LEFT-DEEP chain of 200,000 — what a plain fold builds — and a
        // right-deep one: both are taken apart by a list of work.
        let n = 200_000i64;
        let mut left_deep = Expr::Int(0);
        let mut right_deep = Expr::Int(n);
        for i in 1..=n {
            left_deep = Expr::And(Box::new(left_deep), Box::new(Expr::Int(i)));
            right_deep = Expr::And(Box::new(Expr::Int(n - i)), Box::new(right_deep));
        }
        for deep in [&left_deep, &right_deep] {
            let operands = deep.conjuncts();
            assert_eq!(operands.len(), n as usize + 1);
            assert!(operands.iter().zip(0..).all(|(e, i)| **e == Expr::Int(i)), "out of order");
        }
        // Taken down by hand, a node at a time: a tree this deep cannot be
        // DROPPED on this stack, which is why nothing may build one.
        while let Expr::And(l, r) = left_deep {
            drop(r);
            left_deep = *l;
        }
        while let Expr::And(l, r) = right_deep {
            drop(l);
            right_deep = *r;
        }
    });
}

/// The parser builds one chain itself that no statement writes as a chain: a
/// SEARCH's post-filter is the pattern's label test, an equality per KEY of
/// its property map, and both WHEREs, conjoined. A map is one level of the
/// statement's tree however many keys it has, so the stack budget never
/// counted them — and they were joined with `reduce`, a level per key.
/// Measured on the declared stack, unoptimised, on 2026-10-01: with 5,000
/// keys the statement parsed and the process died CLONING it.
#[test]
fn a_search_over_a_wide_property_map_has_a_shallow_post_filter() {
    use engram_cypher::{Clause, Query, Stmt};
    on_a_sized_stack(|| {
        let n = 5_000;
        let keys = (0..n).map(|i| format!("k{i}: {i}")).collect::<Vec<_>>().join(", ");
        let src = format!(
            "MATCH (n:L {{{keys}}}) WHERE n.x = 1 SEARCH n IN (VECTOR INDEX idx FOR $q LIMIT 5) \
             WHERE n.y = 2 RETURN n"
        );
        let stmt = parse_any(&src).expect("a SEARCH over a wide map parses");
        assert!(stmt.clone() == stmt, "cloned, compared and dropped on the declared stack");
        let Stmt::Query(Query::Single(q)) = &stmt else {
            panic!("a single query");
        };
        let Some(Clause::Search(search)) = q.clauses.first() else {
            panic!("the MATCH … SEARCH is one clause");
        };
        let post = search.post.as_ref().expect("the pattern and the WHEREs are the post-filter");
        // The label test, the keys in order, then the two WHEREs.
        let conjuncts = post.conjuncts();
        assert_eq!(conjuncts.len(), n + 3);
        assert!(matches!(conjuncts[0], Expr::HasLabels { .. }));
        assert_eq!(*conjuncts[n + 1], parse_expression("n.x = 1").expect("parses"));
        assert_eq!(*conjuncts[n + 2], parse_expression("n.y = 2").expect("parses"));
        assert_eq!(connective_height(post), 13, "5,003 conjuncts are thirteen levels of a balanced tree");
    });
}
