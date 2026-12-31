//! `CYPHER`, a version and options stand before any statement and change nothing of it: what it is parsed to, what is told
//! of it by its first words, and where an error in it stands. One Neo4j 5 does not know is refused before anything runs.

use engram_cypher::use_database::databases_named;
use engram_cypher::{
    ClausesDo, ParseError, PlanMode, asks_of_transactions_alone, parse_any, parse_expression, parse_statement, plan_prefix,
    what_its_clauses_do,
};

const BEFORE: [&str; 12] = [
    "CYPHER ",
    "CYPHER 5 ",
    "cypher 25\n",
    "CYPHER 5 planner=cost runtime=parallel ",
    "CYPHER runtime = Pipelined ",
    "CYPHER replan=skip ",
    "CYPHER updateStrategy=eager planner=default ",
    "CYPHER planner=dp PLANNER=DP ",
    "CYPHER debug=ast debug=querygraph ",
    "  // which\n/* one */ CYPHER /* this */ 25 // and\n ",
    "CYPHER 5 connectComponentsPlanner=greedy expressionEngine=compiled inferSchemaParts=off ",
    "CYPHER interpretedPipesFallback=all operatorEngine=interpreted eagerAnalyzer=lp ",
];

#[test]
fn a_statement_is_what_it_is_without_them() {
    for before in BEFORE {
        for src in [
            "MATCH (n) RETURN n",
            "CREATE (n:Crate {k: 1})",
            "CREATE INDEX i FOR (n:Crate) ON (n.k)",
            "SHOW INDEXES",
            "SHOW DATABASES",
            "SHOW TRANSACTIONS",
            "CALL db.labels()",
            "UNWIND [1] AS cypher RETURN cypher",
            "RETURN 1 AS n UNION RETURN 2 AS n;",
        ] {
            let with = format!("{before}{src}");
            assert_eq!(parse_any(&with), parse_any(src), "`{with}`");
            assert!(parse_any(&with).is_ok(), "`{with}`: {:?}", parse_any(&with));
            assert_eq!(what_its_clauses_do(&with), what_its_clauses_do(src), "`{with}`");
            assert_eq!(asks_of_transactions_alone(&with), asks_of_transactions_alone(src), "`{with}`");
        }
        assert_eq!(what_its_clauses_do(&format!("{before}CREATE (n)")), ClausesDo::Write);
        assert!(parse_statement(&format!("{before}RETURN 1 AS n")).is_ok());
        let named = databases_named(&format!("{before}USE harbor MATCH (n) RETURN n")).expect("reads").expect("names one");
        assert_eq!(named, {
            let mut plain = databases_named("USE harbor MATCH (n) RETURN n").expect("reads").expect("names one");
            // Its text keeps the place of everything in what was sent.
            plain.text = format!("{before}{}", plain.text);
            plain
        });
    }
}

/// `EXPLAIN` and `PROFILE` stand before or after them.
#[test]
fn a_plan_is_asked_for_on_either_side_of_them() {
    for before in BEFORE {
        for (word, mode) in [("EXPLAIN", PlanMode::Explain), ("profile", PlanMode::Profile)] {
            for src in [format!("{before}{word} RETURN 1 AS n"), format!("{word} {before}RETURN 1 AS n")] {
                let (is, rest) = plan_prefix(&src).unwrap_or_else(|| panic!("`{src}`: no plan is asked for"));
                assert_eq!(is, mode, "`{src}`");
                assert_eq!(parse_any(rest), parse_any("RETURN 1 AS n"), "`{src}`");
            }
        }
        assert_eq!(plan_prefix(&format!("{before}RETURN 1 AS explain")), None);
    }
}

#[test]
fn what_neo4j_does_not_know_is_refused_in_its_words() {
    for (before, says, place) in [
        ("CYPHER 4 ", "4 is not a valid option for cypher version. Valid options are: 5, 25", 7),
        ("CYPHER 5.26 ", "5.26 is not a valid option for cypher version", 7),
        ("CYPHER speed=high ", "Unsupported options: speed", 7),
        ("CYPHER 5 runtime=quick ", "quick is not a valid option for runtime. Valid options are: interpreted, legacy", 17),
        ("CYPHER planner= ", "is not a valid option for planner", 16),
        ("CYPHER runtime=slotted runtime=parallel ", "Can't specify multiple conflicting values for runtime", 23),
    ] {
        match parse_any(&format!("{before}RETURN 1 AS n")) {
            Err(ParseError::Option { says: said, at }) => {
                assert!(said.contains(says), "`{before}`: {said}");
                assert_eq!(at, place, "`{before}`: {said}");
            }
            other => panic!("`{before}`: {other:?}"),
        }
    }
}

/// The word is no other thing's: a variable of that name is one, and what follows it is not read as options where no
/// statement begins. And an error stands where it stands in what was sent.
#[test]
fn the_word_is_read_at_the_start_alone() {
    assert!(parse_expression("cypher").is_ok() && parse_expression("cypher = 5").is_ok());
    assert!(parse_any("RETURN 1 AS n CYPHER 5").is_err());
    assert!(parse_any("CYPHERS 5 RETURN 1 AS n").is_err());
    match parse_any("CYPHER 5 RETURN )") {
        Err(ParseError::Unexpected { at, .. }) => assert_eq!(at, 16),
        other => panic!("{other:?}"),
    }
    for src in ["CYPHER", "CYPHER 5", "CYPHER 5 planner=cost", "CYPHER /* open", ""] {
        assert!(parse_any(src).is_err(), "`{src}`");
    }
}
