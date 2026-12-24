//! A statement whose clauses, pattern hops and expression levels add up to
//! more stack than an engine thread has is REFUSED, by the name of the limit —
//! not accepted and left to overflow when it runs.
//!
//! The nesting limit bounded how deep an expression NESTS. Nothing bounded how
//! many clauses a statement strings together, how many hops a path has, how
//! many comma-separated paths a `MATCH` has, or how long a chain of `.prop`
//! or `IS NULL` is — and the interpreter recurses on every one of them (the
//! measurements are in `src/stack.rs`): eighty-two `MATCH` clauses in a row,
//! or a path of 272 hops, or `x.a.a.a…` 110 long, parsed without complaint and
//! then overflowed the declared stack when run. The Bolt message cap is
//! 64 MiB, so "a row" was as long as the sender liked.
//!
//! These are parse-time refusals, so they are asserted here, on the parser:
//! each bomb is refused and the refusal names `MAX_STATEMENT_STACK_BYTES`.
//! That what the parser still ACCEPTS can be run is the other half, and lives
//! where there is an interpreter to run it:
//! `engram-graph/tests/the_deepest_statement_of_every_shape_is_answered_not_a_crash.rs`.

use engram_cypher::{MIN_PARSER_STACK_BYTES, parse_any};

/// On the declared stack, as `hostile.rs` runs its cases and for its reason:
/// several of these bombs, accepted, are trees too deep to DROP.
#[allow(clippy::disallowed_methods)] // a test sizing its own stack, as `hostile.rs` does
fn on_a_sized_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::Builder::new()
        .stack_size(MIN_PARSER_STACK_BYTES)
        .spawn(f)
        .expect("spawn")
        .join()
        .expect("the parser must REFUSE a bomb, not overflow the stack")
}

/// The refusal `src` gets, which must be the stack budget's and say so.
fn refused_by_the_budget(what: &str, src: &str) {
    let e = match parse_any(src) {
        Ok(_) => panic!("{what} was accepted"),
        Err(e) => e.to_string(),
    };
    assert!(e.contains("MAX_STATEMENT_STACK_BYTES"), "{what} was refused, but not by name: {e}");
}

/// THE CANARY: before the budget, every statement here parsed.
#[test]
fn a_statement_too_long_to_run_is_refused_by_the_name_of_the_limit() {
    on_a_sized_stack(|| {
        let n = 100_000;
        let cases = [
            ("MATCH after MATCH", format!("{}RETURN 1", "MATCH (n) ".repeat(n))),
            ("OPTIONAL MATCH after OPTIONAL MATCH", format!("MATCH (n) {}RETURN 1", "OPTIONAL MATCH (n)-->(m) ".repeat(n))),
            ("WITH after WITH", format!("WITH 1 AS v {}RETURN v", "WITH v ".repeat(n))),
            ("UNWIND after UNWIND", format!("{}RETURN 1", "UNWIND [1] AS x ".repeat(n))),
            ("a path of hops", format!("MATCH (a){} RETURN a", "-[:T]->()".repeat(n))),
            ("a bound path of hops", format!("MATCH p = (a){} RETURN p", "-[:T]->()".repeat(n))),
            ("comma-separated paths", format!("MATCH {} RETURN 1", vec!["(:P)"; n].join(", "))),
            ("the hops of a pattern predicate", format!("MATCH (a) WHERE (a){} RETURN a", "-[:T]->()".repeat(n))),
            ("the hops of an EXISTS pattern", format!("MATCH (a) WHERE EXISTS {{ (a){} }} RETURN a", "-[:T]->()".repeat(n))),
            ("the hops of a pattern comprehension", format!("MATCH (a) RETURN [(a){} | 1]", "-[:T]->()".repeat(n))),
            ("a property chain", format!("RETURN x{}", ".a".repeat(n))),
            ("an index chain", format!("RETURN x{}", "[0]".repeat(n))),
            ("a slice chain", format!("RETURN x{}", "[0..]".repeat(n))),
            ("a map projection chain", format!("RETURN x{}", " {.a}".repeat(n))),
            ("IS NULL of IS NULL", format!("RETURN x{}", " IS NULL".repeat(n))),
            ("IN of IN", format!("RETURN x{}", " IN [true]".repeat(n))),
            ("CONTAINS of CONTAINS", format!("RETURN x{}", " CONTAINS 'a'".repeat(n))),
            ("a property chain as a SET target", format!("MATCH (n) SET n{} = 1", ".a".repeat(n))),
            ("a property chain as a parenthesised SET target", format!("MATCH (n) SET (n){} = 1", ".a".repeat(n))),
            ("a property chain as a REMOVE target", format!("MATCH (n) REMOVE n{}", ".a".repeat(n))),
        ];
        for (what, src) in &cases {
            refused_by_the_budget(what, src);
        }
    });
}

/// Forty-nine one-hop paths in one `MATCH` are 1,176 PAIRS of relationships
/// the interpreter must keep apart, a predicate each — and overflowed the
/// declared stack, where forty-nine paths with no relationship did not.
///
/// So the pairs are charged, and this is what holds the charge: FORTY one-hop
/// paths, which are refused for their pairs and for nothing else. The same
/// forty paths, with the same forty hops, written as a `MATCH` clause each
/// have no pair to keep apart — a relationship is only held distinct from
/// those of its own clause — and parse: 40 × (a `MATCH` + a hop) is 2,680 KiB
/// of the 3,072, and the 780 pairs are what take it past. (Forty-nine, the
/// count measured to overflow, is over the budget before a pair is counted,
/// so it could not tell a charge for the pairs from none: with
/// `STACK_PER_REL_PAIR` set to zero this test was run once, on 2026-10-01,
/// and failed on its first assertion, as it must.)
#[test]
fn the_relationship_pairs_of_comma_separated_paths_are_counted() {
    on_a_sized_stack(|| {
        let hop = |i: usize| format!("(a{i})-[:T]->(b{i})");
        let in_one_match = |n: usize| -> String {
            let p: Vec<String> = (0..n).map(hop).collect();
            format!("MATCH {} RETURN count(*)", p.join(", "))
        };
        let in_a_match_each = |n: usize| -> String {
            let clauses: String = (0..n).map(|i| format!("MATCH {} ", hop(i))).collect();
            format!("{clauses}RETURN count(*)")
        };
        let nodes_in_one_match = |n: usize| -> String {
            let p: Vec<String> = (0..n).map(|i| format!("(a{i})")).collect();
            format!("MATCH {} RETURN count(*)", p.join(", "))
        };
        refused_by_the_budget("forty one-hop comma-separated paths", &in_one_match(40));
        assert!(
            parse_any(&in_a_match_each(40)).is_ok(),
            "the same forty paths and hops, a MATCH each, have no pairs and fit: so it is the pairs that were refused"
        );
        assert!(parse_any(&nodes_in_one_match(40)).is_ok(), "forty comma-separated nodes have no relationship to pair");
        assert!(parse_any(&in_one_match(8)).is_ok(), "eight comma-separated paths are an ordinary MATCH");
    });
}

/// A chain is charged for the tree it is built as, and how it is built
/// changes with its length — a level per operator while it is short, shallow
/// once it is long. Those two charges must MEET: when the short form was
/// charged thirty-two levels for thirty-two operators and the long form six
/// for thirty-three, a statement was refused for a `WHERE` of 33 groups of 33
/// terms and accepted with 34 of 34. Whatever the budget refuses, it must go
/// on refusing as the statement grows.
#[test]
fn a_longer_chain_is_never_accepted_where_a_shorter_one_was_refused() {
    on_a_sized_stack(|| {
        // `k` groups of `k` operands each, under `load` one-hop MATCH clauses
        // that take up the rest of the budget.
        let statement = |load: usize, k: usize, outer: &str, inner: &str| -> String {
            let group = format!("({})", vec!["n.x = 1"; k].join(&format!(" {inner} ")));
            format!(
                "{}MATCH (n) WHERE {} RETURN n",
                "MATCH (a)-[:T]->(b) ".repeat(load),
                vec![group; k].join(&format!(" {outer} "))
            )
        };
        // Arithmetic is charged by the same rule: `k` products of `k` factors, summed.
        let sum = |load: usize, k: usize, outer: &str, inner: &str| -> String {
            let product = format!("({})", vec!["n.x"; k].join(&format!(" {inner} ")));
            format!(
                "{}MATCH (n) WHERE 0 = {} RETURN n",
                "MATCH (a)-[:T]->(b) ".repeat(load),
                vec![product; k].join(&format!(" {outer} "))
            )
        };
        type Family = (&'static str, &'static str, bool);
        let families: [Family; 5] =
            [("OR", "AND", false), ("AND", "OR", false), ("XOR", "AND", false), ("+", "*", true), ("-", "/", true)];
        let mut refusals = 0;
        for (outer, inner, arithmetic) in families {
            for load in [0, 6, 12, 20, 28, 34, 38, 41, 43] {
                let mut refused_at = None;
                for k in 1..=48 {
                    let src = if arithmetic { sum(load, k, outer, inner) } else { statement(load, k, outer, inner) };
                    match (parse_any(&src).is_ok(), refused_at) {
                        (true, Some(shorter)) => panic!(
                            "{k} groups of {k} joined by {outer}/{inner} under {load} MATCH clauses are accepted, \
                             where {shorter} of {shorter} were refused"
                        ),
                        (false, None) => {
                            refused_at = Some(k);
                            refusals += 1;
                        }
                        _ => {}
                    }
                }
            }
        }
        // The loads were chosen so that the boundary is CROSSED: a test in
        // which nothing is ever refused would hold of any charge at all.
        assert!(refusals >= 10, "only {refusals} of the families ever reached the budget");
    });
}

/// The budget is on what STREAMS and what RECURSES. What the interpreter
/// walks in a loop is long, not deep, and stays unbounded: a statement that
/// creates two thousand nodes, a path created with two thousand hops, a
/// union of two thousand arms.
#[test]
fn what_runs_in_a_loop_is_not_charged() {
    on_a_sized_stack(|| {
        let cases = [
            ("CREATE after CREATE", format!("{}RETURN 1", "CREATE (:C) ".repeat(2_000))),
            ("MERGE after MERGE", format!("{}RETURN 1", "MERGE (:C {id: 1}) ".repeat(2_000))),
            ("SET after SET", format!("MATCH (n) {}RETURN 1", "SET n.x = 1 ".repeat(2_000))),
            ("a created path of hops", format!("CREATE (:C){}", "-[:T]->(:C)".repeat(2_000))),
            ("created comma-separated paths", format!("CREATE {}", vec!["(:C)-[:T]->(:C)"; 2_000].join(", "))),
            ("a merged path of hops", format!("MERGE (:C {{id: 1}}){}", "-[:T]->(:C)".repeat(2_000))),
            ("UNION arms", format!("RETURN 1 AS v{}", " UNION ALL RETURN 1 AS v".repeat(2_000))),
            ("UNION arms that each match", format!("MATCH (n) RETURN n{}", " UNION MATCH (n)-->(m) RETURN n".repeat(2_000))),
            ("list elements", format!("RETURN [{}]", vec!["x.a"; 20_000].join(", "))),
            ("projection items", format!("RETURN {}", vec!["x.a + 1"; 20_000].join(", "))),
            ("SET items", format!("MATCH (n) SET {}", vec!["n.a = n.b + 1"; 20_000].join(", "))),
        ];
        for (what, src) in &cases {
            assert!(parse_any(src).is_ok(), "{what}: {:?}", parse_any(src).err().map(|e| e.to_string()));
        }
    });
}

/// The heaviest statements this repository holds — the openCypher TCK's
/// forty-deep literals and the LDBC SNB BI queries — are estimated at a little
/// over half and a little over a third of the budget (surveyed 2026-10-01 over
/// 7,250 distinct statements: none refused, 99% under a sixth of it). A budget
/// real statements reach is a bug; these are the shapes that come closest.
#[test]
fn the_heaviest_statements_in_the_corpus_are_well_inside_the_budget() {
    on_a_sized_stack(|| {
        // Literals7.feature / Literals8.feature.
        let lists = format!("RETURN {}{} AS literal", "[".repeat(40), "]".repeat(40));
        assert!(parse_any(&lists).is_ok());
        // …and half as deep again, which the nesting limit has always allowed.
        let lists = format!("RETURN {}1{} AS literal", "[".repeat(60), "]".repeat(60));
        assert!(parse_any(&lists).is_ok(), "{:?}", parse_any(&lists).err().map(|e| e.to_string()));
        // SNB BI Q17's shape, the heaviest real query: six comma-separated
        // paths and eleven hops in one MATCH, then more clauses.
        let bi17 = "MATCH (tag:Tag {name: $tag}), \
              (person1:Person)<-[:HAS_CREATOR]-(message1:Message)-[:REPLY_OF*0..]->(post1:Post)<-[:CONTAINER_OF]-(forum1:Forum), \
              (message1)-[:HAS_TAG]->(tag), \
              (forum1)<-[:HAS_MEMBER]->(person2:Person)<-[:HAS_CREATOR]-(comment:Comment)-[:HAS_TAG]->(tag), \
              (forum1)<-[:HAS_MEMBER]->(person3:Person)<-[:HAS_CREATOR]-(message2:Message), \
              (comment)-[:REPLY_OF]->(message2)-[:REPLY_OF*0..]->(post2:Post)<-[:CONTAINER_OF]-(forum2:Forum) \
            MATCH (comment)-[:HAS_TAG]->(tag) MATCH (message2)-[:HAS_TAG]->(tag) \
            WHERE forum1 <> forum2 AND message2.creationDate > message1.creationDate + duration({hours: $delta}) \
              AND NOT (forum2)-[:HAS_MEMBER]->(person1) \
            RETURN person1.id, count(DISTINCT message2) AS messageCount ORDER BY messageCount DESC, person1.id ASC LIMIT 10";
        assert!(parse_any(bi17).is_ok(), "{:?}", parse_any(bi17).err().map(|e| e.to_string()));
        // Three times that many clauses and paths — more than any statement
        // in the corpus — still fits.
        let wide = format!(
            "{}RETURN count(*)",
            "MATCH (a:A {id: 1})-[:R]->(b:B)-[:S]->(c:C) OPTIONAL MATCH (c)-[:T]->(d) WITH a, b, c, d WHERE a.x > 1 ".repeat(6)
        );
        assert!(parse_any(&wide).is_ok(), "{:?}", parse_any(&wide).err().map(|e| e.to_string()));
    });
}

/// A refused statement leaves nothing behind, and an ordinary error is still
/// reported as what it is.
#[test]
fn a_refusal_by_the_budget_does_not_poison_the_next_parse() {
    on_a_sized_stack(|| {
        refused_by_the_budget("MATCH after MATCH", &format!("{}RETURN 1", "MATCH (n) ".repeat(100_000)));
        assert!(parse_any("MATCH (n:Person) WHERE n.age > 30 RETURN n.name").is_ok());
        let e = parse_any("MATCH (n) RETURN").unwrap_err().to_string();
        assert!(!e.contains("MAX_STATEMENT_STACK_BYTES"), "a truncated RETURN is not a stack problem: {e}");
    });
}
