//! An element id read in a second database of the namespace names that
//! database, in what a program linking the library is given too: at home it
//! finds nothing, where without the number it would find another node.

use engram::{Database, Error, Options};

#[test]
fn an_id_of_a_second_database_finds_nothing_at_home() -> Result<(), Error> {
    let db = Database::open(Options::in_memory())?;
    let mut s = db.session()?;
    s.run("CREATE DATABASE harbor", ())?;
    let home = s.run("CREATE (c:Crate) RETURN c", ())?.into_result_set();
    assert_eq!(home.ids_number(), None, "a result of the home names a database");
    let there = s.run("USE harbor CREATE (c:Crate) RETURN c", ())?.into_result_set();
    let number = there.ids_number().expect("a result of a second database does not say which");

    let id = s.run("USE harbor MATCH (c:Crate) RETURN elementId(c)", ())?.into_result_set();
    let id = id.get(0, 0).and_then(|v| v.as_str().map(str::to_string)).expect("an element id");
    assert!(id.starts_with(&format!("n:{number}:")), "an id and its result name two databases: {id}, {number}");
    let found = |s: &mut engram::Session, using: &str| -> Result<usize, Error> {
        let q = format!("{using}MATCH (c:Crate) WHERE elementId(c) = '{id}' RETURN c");
        Ok(s.run(&q, ())?.into_result_set().len())
    };
    assert_eq!(found(&mut s, "USE harbor ")?, 1);
    assert_eq!(found(&mut s, "")?, 0, "an id of a second database found a node of the home");
    Ok(())
}
