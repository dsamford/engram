//! The list `SHOW FUNCTIONS` answers from and the functions a statement can
//! call are the same: the evaluator's own names are read from its source, and
//! each has its entry; each entry is one the evaluator or the parser knows.

use std::collections::{BTreeMap, BTreeSet};

use engram_cypher::functions::{FUNCTIONS, listed};
use engram_cypher::{SchemaCmd, Stmt, parse_any, parse_statement};

/// What the evaluator is asked for by name, from the arms of the one match that
/// answers a call.
fn answered_by_the_evaluator() -> BTreeSet<String> {
    let source = include_str!("../src/eval.rs").replace("\r\n", "\n");
    let start = source.find("fn call_function_unheld(").expect("the evaluator answers a call by its name");
    let body = &source[start..];
    let body = &body[..body.find("\n}\n").expect("it ends")];
    let mut names = BTreeSet::new();
    let mut in_an_arm = false;
    for line in body.lines() {
        // An arm of the match itself: its names stand eight columns in, or
        // follow on lines of their own.
        let begins = line.starts_with("        \"");
        let follows = in_an_arm && line.trim_start().starts_with("| \"");
        in_an_arm = (begins || follows) && !line.contains("=>");
        if begins || follows {
            let pattern = line.split("=>").next().unwrap_or_default();
            names.extend(pattern.split('"').skip(1).step_by(2).map(str::to_string));
        }
    }
    names
}

/// APOC's functions, wherever their module names one.
fn apocs() -> BTreeSet<String> {
    let sources = [
        include_str!("../src/apoc.rs"),
        include_str!("../src/parser.rs"),
        include_str!("../src/apoc/text.rs"),
        include_str!("../src/apoc/graph.rs"),
        include_str!("../src/apoc/hash.rs"),
    ];
    let quoted = |s: &'static str| s.split('"').filter(|n| n.starts_with("apoc.") && !n.ends_with('.'));
    let name = |n: &&str| n.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.');
    sources.into_iter().flat_map(quoted).filter(name).map(str::to_string).collect()
}

#[test]
fn every_function_the_evaluator_has_is_listed() {
    let have: BTreeSet<String> = listed().iter().map(|f| f.name().to_ascii_lowercase()).collect();
    let evaluated = answered_by_the_evaluator();
    assert!(evaluated.len() > 100, "the evaluator's names were not found in its source: {evaluated:?}");
    let apocs = apocs();
    assert!(apocs.len() > 30, "APOC's names were not found in their source: {apocs:?}");
    let missing: Vec<&String> = evaluated.union(&apocs).filter(|n| !have.contains(*n)).collect();
    assert!(missing.is_empty(), "not listed, and a statement can call them: {missing:?}");
    for of in ["date", "datetime", "localdatetime", "time", "localtime"] {
        for clock in ["realtime", "statement", "transaction"] {
            assert!(have.contains(&format!("{of}.{clock}")), "{of}.{clock}() is not listed");
        }
    }
}

#[test]
fn every_entry_is_a_function_a_statement_can_call() {
    let unknown: Vec<&str> = FUNCTIONS.iter().filter(|f| !f.is_read()).map(|f| f.name()).collect();
    assert!(unknown.is_empty(), "listed, and no statement can call them: {unknown:?}");
    let mut seen = BTreeSet::new();
    for f in FUNCTIONS {
        assert!(seen.insert(f.name().to_ascii_lowercase()), "{} is listed twice", f.name());
        assert!(f.description.ends_with('.'), "{} is not described", f.name());
        assert!(!f.returns().is_empty(), "{} says nothing of what it gives", f.name());
    }
    // Those only the grammar has.
    for q in [
        "RETURN all(x IN [1] WHERE x > 0) AS v",
        "RETURN any(x IN [1] WHERE x > 0) AS v",
        "RETURN none(x IN [1] WHERE x > 0) AS v",
        "RETURN single(x IN [1] WHERE x > 0) AS v",
        "RETURN reduce(a = 0, x IN [1] | a + x) AS v",
    ] {
        parse_statement(q).unwrap_or_else(|e| panic!("`{q}`: {e}"));
    }
}

#[test]
fn a_signature_is_read_into_its_arguments() {
    let by_name: BTreeMap<&str, _> = FUNCTIONS.iter().map(|f| (f.name(), f)).collect();
    let told = |name: &str| -> Vec<String> {
        let mut out: Vec<String> = by_name[name]
            .arguments()
            .iter()
            .map(|a| format!("{}{}: {}", a.name, if a.optional { "?" } else { "" }, a.ty))
            .collect();
        out.push(by_name[name].returns().to_string());
        out
    };
    assert_eq!(told("pi"), ["FLOAT"]);
    assert_eq!(told("split"), ["original: STRING", "splitDelimiters: STRING | LIST<STRING>", "LIST<STRING>"]);
    assert_eq!(told("round"), ["value: FLOAT", "precision?: INTEGER", "mode?: STRING", "FLOAT"]);
    assert_eq!(told("any"), ["variable: VARIABLE", "list: LIST<ANY>", "predicate: ANY", "BOOLEAN"]);
    assert_eq!(
        told("reduce"),
        ["accumulator: VARIABLE", "initial: ANY", "variable: VARIABLE", "list: LIST<ANY>", "expression: ANY", "ANY"]
    );
    let gathers: Vec<&str> = listed().iter().filter(|f| f.aggregates()).map(|f| f.name()).collect();
    let said: Vec<&str> = listed().iter().filter(|f| f.category == "Aggregating").map(|f| f.name()).collect();
    assert_eq!(gathers, said, "the functions that gather over rows");
}

#[test]
fn a_show_of_them_is_read_in_every_form() {
    let kind = |src: &str| match parse_any(src).unwrap_or_else(|e| panic!("`{src}`: {e}")) {
        Stmt::Schema(SchemaCmd::Show { subject, kind, then, .. }) => {
            let few = then.unwrap_or_else(|| panic!("`{src}` has no tail")).yields.map(|y| y.len());
            (subject, kind, few)
        }
        other => panic!("`{src}`: {other:?}"),
    };
    let functions = |kind: Option<&str>, few| ("FUNCTIONS".to_string(), kind.map(str::to_string), few);
    assert_eq!(kind("SHOW FUNCTIONS"), functions(None, Some(3)));
    assert_eq!(kind("show function;"), functions(None, Some(3)));
    assert_eq!(kind("SHOW ALL FUNCTIONS"), functions(None, Some(3)));
    assert_eq!(kind("SHOW BUILT IN FUNCTIONS YIELD *"), functions(Some("BUILT IN"), None));
    assert_eq!(kind("SHOW USER DEFINED FUNCTION YIELD name"), functions(Some("USER DEFINED"), Some(1)));
    assert_eq!(kind("SHOW FUNCTIONS EXECUTABLE"), functions(None, Some(3)));
    assert_eq!(kind("SHOW FUNCTIONS EXECUTABLE BY CURRENT USER WHERE name = 'abs'"), functions(None, Some(3)));
    assert_eq!(kind("SHOW PROCEDURES YIELD *"), ("PROCEDURES".to_string(), None, None));
    assert_eq!(kind("SHOW PROCEDURE"), ("PROCEDURES".to_string(), None, Some(4)));
    assert_eq!(kind("SHOW PROCEDURES EXECUTABLE"), ("PROCEDURES".to_string(), None, Some(4)));
    assert_eq!(kind("SHOW PROCEDURES EXECUTABLE BY CURRENT USER YIELD name"), ("PROCEDURES".to_string(), None, Some(1)));
    // The rules of a graph have columns a YIELD alone gives too.
    assert_eq!(kind("SHOW ALL INDEXES"), ("INDEXES".to_string(), None, Some(12)));
    assert_eq!(kind("SHOW RANGE INDEXES WHERE name = 'i'"), ("INDEXES".to_string(), Some("RANGE".to_string()), Some(12)));
    assert_eq!(kind("SHOW INDEXES YIELD *"), ("INDEXES".to_string(), None, None));
    assert_eq!(kind("SHOW CONSTRAINTS"), ("CONSTRAINTS".to_string(), None, Some(8)));
    assert_eq!(kind("SHOW CONSTRAINTS YIELD name"), ("CONSTRAINTS".to_string(), None, Some(1)));
    // A listing there is none of keeps nothing but its name.
    assert!(matches!(
        parse_any("SHOW ALIASES"),
        Ok(Stmt::Schema(SchemaCmd::Show { subject, kind: None, tail: false, then: None })) if subject == "ALIASES"
    ));
    for (src, why) in [
        ("SHOW FUNCTIONS EXECUTABLE BY ann", "CURRENT USER after EXECUTABLE BY"),
        ("SHOW PROCEDURES EXECUTABLE BY ann YIELD *", "CURRENT USER after EXECUTABLE BY"),
        ("SHOW FUNCTIONS YIELD name WHERE EXISTS { (n) } RETURN name", "reads nothing of the graph"),
    ] {
        let said = parse_any(src).expect_err(src).to_string();
        assert!(said.contains(why), "`{src}`: {said}");
    }
}
