//! How long a chain of operators is changes how the parser BUILDS it — the
//! tree it was written as up to ten operators, shallow past that (a balanced
//! tree for `AND` / `OR` / `XOR`, one flat fold for arithmetic). It must not
//! change what the chain ANSWERS: not its value, not which of two refusals it
//! raises, not what it is charged, not the words it is refused in.
//!
//! Each of those did change at the boundary, and each is pinned here against
//! the chain evaluated as the left-deep tree a short chain is:
//!
//! * a balanced `AND` / `OR` skipped a scalar operand that happened to be
//!   paired with a subquery once the connective was decided, so
//!   `true OR … OR EXISTS { … } OR (1/0 = 1)` raised a division by zero when
//!   short and returned `true` when long (it is `true` at every length now,
//!   as Neo4j answers it: an operand that decides a connective hides the
//!   error of another's value, ledger L-2251; a literal that is no boolean
//!   there is still a type error at every length);
//! * a folded arithmetic chain evaluated EVERY operand before applying any
//!   step, so `9223372036854775807 + 1 + … + (1/0)` raised an integer
//!   overflow when short and a division by zero when long;
//! * a folded chain was charged for its result twice — each step charges
//!   what it builds, and then the call the fold is written as charged the
//!   whole result again — so a concatenation of lists met the row budget at a
//!   smaller size once it was twelve lists long than at eleven;
//! * and that second charge was refused in the name of the fold's INTERNAL
//!   function, which no statement can write and no message should mention.

use engram_cypher::{
    BinOp, EvalError, Expr, ListAllowance, MIN_PARSER_STACK_BYTES, Scope, Value, eval,
    parse_expression,
};

/// The name of the function a long arithmetic chain is folded by. Nothing a
/// user reads may contain it.
const INTERNAL: &str = "engram.Fold";

/// Run `f` on a thread with exactly the declared stack.
#[allow(clippy::disallowed_methods)] // a test sizing its own stack, as `hostile.rs` does
fn on_a_sized_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::Builder::new()
        .stack_size(MIN_PARSER_STACK_BYTES)
        .spawn(f)
        .expect("spawn")
        .join()
        .expect("a chain must be answered, not overflow the stack")
}

fn answer(src: &str) -> Result<Value, EvalError> {
    let e = parse_expression(src).unwrap_or_else(|e| panic!("`{src}` must parse: {e}"));
    eval(&e, &Scope::default())
}

/// A deterministic stream of small numbers: the tests below draw operand
/// sequences from it, the same ones on every run.
struct Draw(u64);

impl Draw {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        ((self.0 >> 33) as usize) % n
    }
}

/// The operands of `chain` — written with `word` between them — joined by
/// hand into the LEFT-DEEP tree: what a chain of at most ten operators is
/// parsed as, at any length.
fn left_deep(operands: &[&str], node: impl Fn(Box<Expr>, Box<Expr>) -> Expr) -> Expr {
    operands
        .iter()
        .map(|o| parse_expression(o).expect("an operand parses"))
        .reduce(|l, r| node(Box::new(l), Box::new(r)))
        .expect("a chain has an operand")
}

/// A connective chain answers as its left-deep tree does, whatever its
/// length and whatever its operands — including the ones that decide it, the
/// ones that hold a subquery and are skipped once it is decided, and the ones
/// that RAISE.
///
/// No graph is attached, so a subquery operand that IS evaluated refuses by
/// name (`EXISTS {} requires a graph context`): the comparison also proves
/// that exactly the same subqueries are skipped.
#[test]
fn a_connective_chain_answers_as_its_left_deep_tree_does_at_every_length() {
    on_a_sized_stack(|| {
        let operands = [
            "true",
            "false",
            "null",
            "EXISTS { MATCH (n) }",
            "(1/0 = 1)",
            "1",
            "NOT EXISTS { MATCH (n) }",
            "(true AND EXISTS { MATCH (n) })",
            "(false OR EXISTS { MATCH (n) })",
        ];
        type Node = fn(Box<Expr>, Box<Expr>) -> Expr;
        let connectives: [(&str, Node); 3] = [("AND", Expr::And), ("OR", Expr::Or), ("XOR", Expr::Xor)];
        let mut draw = Draw(7);
        let mut refusals = std::collections::BTreeSet::new();
        for (word, node) in connectives {
            for length in 2..=40 {
                for _ in 0..60 {
                    let chain: Vec<&str> = (0..length).map(|_| operands[draw.below(operands.len())]).collect();
                    let src = chain.join(&format!(" {word} "));
                    let written = answer(&src);
                    let as_a_tree = eval(&left_deep(&chain, node), &Scope::default());
                    assert_eq!(written, as_a_tree, "`{src}`");
                    if let Err(e) = written {
                        refusals.insert(e.to_string());
                    }
                }
            }
        }
        // The draw reached every way a chain can end, or it proved nothing.
        for refusal in ["division by zero", "EXISTS {} requires a graph context", "type error in"] {
            assert!(
                refusals.iter().any(|r| r.contains(refusal)),
                "no chain drawn was refused with `{refusal}`: {refusals:?}"
            );
        }
    });
}

/// The statement the difference was reported with, at every length across
/// the boundary: decided by its first operand, a subquery that must be
/// skipped, and a scalar operand after it that is still evaluated. What it
/// raises of its value the deciding operand hides, at every length (ledger
/// L-2251); what it raises of the statement, an unknown parameter, it still
/// raises; and a literal that is no boolean is a type error.
#[test]
fn a_decided_chain_still_evaluates_the_scalar_operand_beside_a_skipped_subquery() {
    on_a_sized_stack(|| {
        for filler in 0..=40 {
            let or = format!("true{} OR EXISTS {{ MATCH (n) }} OR (1/0 = 1)", " OR false".repeat(filler));
            assert_eq!(answer(&or), Ok(Value::Bool(true)), "{} operands: `{or}`", filler + 3);
            let and = format!("false{} AND EXISTS {{ MATCH (n) }} AND (1/0 = 1)", " AND true".repeat(filler));
            assert_eq!(answer(&and), Ok(Value::Bool(false)), "{} operands: `{and}`", filler + 3);
            // Undecided, the same operand raises.
            let open = format!("false{} OR (1/0 = 1)", " OR false".repeat(filler));
            assert_eq!(answer(&open), Err(EvalError::DivisionByZero), "`{open}`");
            // Evaluated all the same: a name nothing binds is the statement's
            // error, which no operand hides.
            let unbound = format!("true{} OR EXISTS {{ MATCH (n) }} OR $missing", " OR false".repeat(filler));
            assert!(matches!(answer(&unbound), Err(EvalError::UnknownParam(_))), "`{unbound}`: {:?}", answer(&unbound));
            // …and a non-boolean there is still a type error.
            let mistyped = format!("true{} OR EXISTS {{ MATCH (n) }} OR 1", " OR false".repeat(filler));
            assert!(matches!(answer(&mistyped), Err(EvalError::Type { .. })), "`{mistyped}`");
            // The subquery itself is skipped — evaluated, it would refuse for
            // want of a graph — and with nothing else to raise the chain is
            // decided.
            let decided = format!("true{} OR EXISTS {{ MATCH (n) }} OR false", " OR false".repeat(filler));
            assert_eq!(answer(&decided), Ok(Value::Bool(true)), "`{decided}`");
            // Undecided, it is evaluated.
            let undecided = format!("false{} OR EXISTS {{ MATCH (n) }} OR true", " OR false".repeat(filler));
            assert_eq!(answer(&undecided), Err(EvalError::GraphDependent("EXISTS {}")), "`{undecided}`");
        }
    });
}

/// An arithmetic chain applies its steps in order, evaluating each operand
/// when its step is reached — so of two refusals it raises the one a reader
/// going left to right meets first, at every length.
#[test]
fn an_arithmetic_chain_raises_the_refusal_its_steps_reach_first_at_every_length() {
    on_a_sized_stack(|| {
        for filler in 0..=40 {
            let zeros = " + 0".repeat(filler);
            let n = filler + 3;
            // An overflow at the first step, a division by zero in the last operand.
            let overflow_first = format!("9223372036854775807 + 1{zeros} + (1/0)");
            assert_eq!(answer(&overflow_first), Err(EvalError::Overflow("+")), "{n} operands: `{overflow_first}`");
            // The other way about.
            let division_first = format!("(1/0){zeros} + 9223372036854775807 + 1");
            assert_eq!(answer(&division_first), Err(EvalError::DivisionByZero), "{n} operands");
            // A step that is a type error, before an operand that cannot be read.
            let mistyped_first = format!("1 + true{zeros} + $missing");
            assert!(matches!(answer(&mistyped_first), Err(EvalError::Type { .. })), "{n} operands");
            // An operand that cannot be read, before a step that is a type error.
            let missing_first = format!("1 + $missing{zeros} + true");
            assert_eq!(answer(&missing_first), Err(EvalError::UnknownParam("missing".to_string())), "{n} operands");
        }
        // And against the tree itself, for chains drawn at random from
        // operands that overflow, divide by zero, mistype and concatenate.
        let operands = ["1", "0", "9223372036854775807", "(1/0)", "true", "'a'", "[1]", "null", "2.5", "$missing"];
        let rungs: [(&[(&str, BinOp)], &str); 2] = [
            (&[("+", BinOp::Add), ("-", BinOp::Sub)], "additive"),
            (&[("*", BinOp::Mul), ("/", BinOp::Div), ("%", BinOp::Mod)], "multiplicative"),
        ];
        let mut draw = Draw(11);
        for (operators, rung) in rungs {
            for length in 2..=40 {
                for _ in 0..60 {
                    let first = operands[draw.below(operands.len())];
                    let mut src = first.to_string();
                    let mut tree = parse_expression(first).expect("an operand parses");
                    for _ in 1..length {
                        let (sign, op) = operators[draw.below(operators.len())];
                        let operand = operands[draw.below(operands.len())];
                        src.push_str(&format!(" {sign} {operand}"));
                        let operand = parse_expression(operand).expect("an operand parses");
                        tree = Expr::Bin(op, Box::new(tree), Box::new(operand));
                    }
                    // As text: a NaN answer is the same answer, and is not
                    // equal to itself.
                    assert_eq!(
                        format!("{:?}", answer(&src)),
                        format!("{:?}", eval(&tree, &Scope::default())),
                        "{rung}: `{src}`"
                    );
                }
            }
        }
    });
}

/// The least allowance `e` evaluates under, and how it is refused with one
/// value less.
fn least_allowance(e: &Expr) -> (usize, String) {
    let under = |limit: usize| {
        let _allowance = ListAllowance::install(Some(limit));
        eval(e, &Scope::default())
    };
    let (mut refused, mut accepted) = (0usize, 1usize);
    while under(accepted).is_err() {
        refused = accepted;
        accepted *= 2;
    }
    while accepted - refused > 1 {
        let mid = refused + (accepted - refused) / 2;
        if under(mid).is_ok() { accepted = mid } else { refused = mid }
    }
    (accepted, under(accepted - 1).expect_err("one value less is refused").to_string())
}

/// A concatenation is charged what it builds — each operand, and each step's
/// result — which is what its left-deep tree is charged: the same least
/// allowance, to the value, across the boundary as on either side of it. And
/// it is refused in the words a short chain is refused in.
#[test]
fn a_long_concatenation_is_charged_and_refused_as_its_left_deep_tree_is() {
    on_a_sized_stack(|| {
        let add = |l, r| Expr::Bin(BinOp::Add, l, r);
        let list = format!("[{}]", vec!["0"; 100].join(", "));
        let text = format!("'{}'", "a".repeat(6_400));
        for (what, operand) in [("lists of 100 values", list.as_str()), ("strings of 6,400 bytes", text.as_str())] {
            let mut charges = Vec::new();
            for operands in 2..=40 {
                let chain = vec![operand; operands];
                let written = parse_expression(&chain.join(" + ")).expect("parses");
                let (least, refused) = least_allowance(&written);
                let (as_a_tree, tree_refused) = least_allowance(&left_deep(&chain, add));
                assert_eq!(least, as_a_tree, "{operands} {what}: the least allowance it evaluates under");
                assert_eq!(refused, tree_refused, "{operands} {what}, one value short");
                assert!(!refused.contains(INTERNAL), "{operands} {what}: `{refused}`");
                charges.push(least);
            }
            // The charge grows with the chain, and never falls back at the
            // length where the chain starts to be folded.
            assert!(charges.windows(2).all(|w| w[0] < w[1]), "{what}: {charges:?}");
        }
        // For lists, by exactly a list a step: a literal, and its values appended.
        let of = |lists: usize| parse_expression(&vec![list.as_str(); lists].join(" + ")).expect("parses");
        let (two, _) = least_allowance(&of(2));
        let a_list_more = least_allowance(&of(3)).0 - two;
        for lists in 2..=40 {
            assert_eq!(least_allowance(&of(lists)).0, two + (lists - 2) * a_list_more, "{lists} lists");
        }
    });
}

/// Whatever a long chain is refused for, the refusal is the one the short
/// chain gets, in the words of the operator that refused — never the name of
/// the function the parser folds the chain with.
#[test]
fn no_refusal_of_a_long_chain_names_the_function_it_is_folded_by() {
    on_a_sized_stack(|| {
        let deep = format!("{}1{}", "[".repeat(20), "]".repeat(20));
        // (the chain, with `<n>` where its filler operands go; the filler)
        let cases = [
            ("9223372036854775807<n> + 1", " + 0"),
            ("1<n> + (1/0)", " + 0"),
            ("1<n> + true", " + 0"),
            ("1<n> + $missing", " + 0"),
            ("1<n> + nope", " + 0"),
            ("1<n> + nosuchfunction(1)", " + 0"),
            ("2<n> * 9223372036854775807", " * 1"),
            // A list nested as deep as a value may be, appended to a list at
            // the end of a long chain: one level too many.
            ("[]<n> + {k: reduce(a = <deep>, x IN range(1, 107) | [a])}", " + []"),
        ];
        for (chain, filler) in cases {
            let of = |fillers: usize| chain.replace("<n>", &filler.repeat(fillers)).replace("<deep>", &deep);
            let short = answer(&of(1)).expect_err("each of these chains is refused").to_string();
            for fillers in [9, 10, 11, 40, 400] {
                let long = answer(&of(fillers)).expect_err("each of these chains is refused").to_string();
                assert!(!long.contains(INTERNAL), "`{chain}` with {fillers} was refused as `{long}`");
                assert_eq!(long, short, "`{chain}` with {fillers} fillers");
            }
        }
        // Under an allowance, too — at every allowance from none to more
        // than the chain needs, so that whichever charge is the one to
        // refuse it, it is one that says what was being built.
        let list = format!("[{}]", vec!["0"; 100].join(", "));
        let lists = parse_expression(&[list.as_str(); 12].join(" + ")).expect("parses");
        let mut refusals = 0;
        for allowance in (0..=4_000).step_by(50) {
            let _allowance = ListAllowance::install(Some(allowance));
            if let Err(refused) = eval(&lists, &Scope::default()) {
                refusals += 1;
                let refused = refused.to_string();
                assert!(!refused.contains(INTERNAL), "under an allowance of {allowance}: `{refused}`");
            }
        }
        assert!(refusals > 0, "no allowance refused twelve lists of a hundred values");
    });
}

/// The fold's function cannot be written. Every function name a statement
/// spells is lower-cased as it is read — plain, in backticks, or segment by
/// segment — so what a statement calls is `engram.fold`, which does not
/// exist; only the parser builds the capitalised one.
#[test]
fn a_statement_cannot_call_the_function_a_chain_is_folded_by() {
    for src in [
        "engram.Fold('+', 1, 2)",
        "ENGRAM.FOLD('+', 1, 2)",
        "`engram.Fold`('+', 1, 2)",
        "engram.`Fold`('+', 1, 2)",
        "`engram`.`Fold`('+', 1, 2)",
        "1 + engram.Fold('+', 1, 2)",
    ] {
        match parse_expression(src) {
            // Refused at the parser: it cannot be written at all.
            Err(_) => {}
            Ok(e) => {
                let answered = eval(&e, &Scope::default());
                assert!(
                    matches!(&answered, Err(EvalError::UnknownFunction(name)) if name != INTERNAL),
                    "`{src}` reached the fold: {answered:?}"
                );
            }
        }
    }
}
