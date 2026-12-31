//! A statement has one digest, whatever `CYPHER` and options stand before it. A database's name is its tenant's text and
//! is masked by where it stands from the statement's first word, so two statements that differ in it alone share one too.

use engram_bolt::{statement_digest, statement_shape};

#[test]
fn a_statement_has_one_digest_with_and_without_them() {
    for src in ["MATCH (n:Crate {k: 1}) RETURN n", "CREATE DATABASE harbor", "USE harbor MATCH (n) RETURN n", "SHOW DATABASE harbor"] {
        for before in ["CYPHER ", "CYPHER 5 ", "cypher 25 runtime=slotted planner=cost "] {
            assert_eq!(statement_digest(&format!("{before}{src}")), statement_digest(src), "`{before}{src}`");
        }
    }
    let of = |name: &str| statement_digest(&format!("CYPHER 5 CREATE DATABASE {name}"));
    assert_eq!(of("harbor"), of("quarry"), "`CYPHER 5 CREATE DATABASE` tells one database's name from another's");
    assert_ne!(statement_digest("CYPHER 5 MATCH (n) RETURN n"), statement_digest("CYPHER 5 MATCH (m) RETURN m"));
}

/// A STATEMENT WHOSE OPTIONS ARE REFUSED is written down too, and is what somebody mistypes first. Where it begins is not
/// known, so every word of it is masked: a name is not told, one that is a word of the language neither.
#[test]
fn a_statement_with_refused_options_holds_no_word_of_its_own() {
    for before in ["CYPHER 9", "CYPHER 5 runtime=quick", "CYPHER speed=high", "CYPHER planner=", "cypher runtime=slotted runtime=legacy"] {
        for rest in ["CREATE DATABASE", "USE", "DROP DATABASE IF EXISTS", "CREATE (n:Crate {k: 'x'}) //"] {
            let of = |name: &str| format!("{before} {rest} {name}");
            for name in ["harbor", "`harbor-2`", "harbor.east", "order", "$harbor"] {
                let shape = statement_shape(&of(name)).to_lowercase();
                assert!(!shape.contains("harbor") && !shape.contains("order"), "`{}` is written down as {shape}", of(name));
                // Its first word is no name, and says to whoever reads the log what was mistyped.
                assert!(shape.starts_with("cypher"), "`{}`: the word it is refused for is not told: {shape}", of(name));
            }
            assert_eq!(statement_digest(&of("harbor")), statement_digest(&of("quarry")), "`{}`: a digest tells the name", of("harbor"));
        }
        // One that does not lex either.
        let open = statement_shape(&format!("{before} DROP DATABASE harbor 'open"));
        assert!(!open.contains("harbor"), "{open}");
    }
}
