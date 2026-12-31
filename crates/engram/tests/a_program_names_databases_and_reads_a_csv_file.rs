#![allow(clippy::disallowed_methods)] // Files of the test's own.
//! Two more things a server does that a program has in process: databases by
//! name, once the build has every part of them, and `LOAD CSV` from the folder
//! its configuration names.

use engram::{Database, ErrorCode, Options, Row, Security, Session, Value};

#[path = "support/administered.rs"]
mod administered;

use administered::{Place, answer};

fn names(s: &mut Session) -> Vec<String> {
    let listed = s.run("SHOW DATABASES YIELD name", ()).expect("a listing").into_result_set();
    listed.into_rows().map(Row::into_values).map(|r| r[0].as_str().expect("a name").to_string()).collect()
}

/// While a part of them is missing every such statement is refused, and nothing
/// is made. No test here asks for them by name, so the build answers as one that
/// serves does.
#[test]
fn a_database_is_made_and_listed_in_process_or_refused_as_not_in_this_build() {
    let served = engram_bolt::server::databases_are_served();
    assert_eq!(
        served,
        engram_bolt::server::ALL_PORTIONS_ARE_IN,
        "a program's build serves databases though a part of them is missing, or none though every part is in"
    );
    let db = Database::open(Options::in_memory().workers(2)).expect("the database opens");
    let mut s = db.session().expect("a session");
    match s.run("CREATE DATABASE harbor", ()).map(drop) {
        Err(e) => {
            assert!(!served, "every part is in this build, and it was refused: {e}");
            assert_eq!(e.code(), ErrorCode::NotSupported, "{e}");
            let e = s.run("SHOW DATABASES", ()).map(drop).expect_err("a listing of what cannot be made");
            assert_eq!(e.code(), ErrorCode::NotSupported, "{e}");
        }
        Ok(()) => {
            assert!(served, "a database was made in a build that serves none");
            assert!(names(&mut s).iter().any(|n| n == "harbor"), "it was made and is not listed");
            answer(&mut s, "DROP DATABASE harbor DESTROY DATA");
            assert!(!names(&mut s).iter().any(|n| n == "harbor"), "it was dropped and is listed");
        }
    }
    assert_eq!(answer(&mut s, "RETURN 1").len(), 1, "the session goes on");
    drop(s);
    db.close().expect("the database closes");
}


#[test]
fn a_csv_file_of_the_graphs_own_folder_is_read_and_no_other() {
    let at = Place::new("csv");
    let own = at.p("csv/1/1");
    std::fs::create_dir_all(&own).expect("the graph's folder");
    std::fs::create_dir_all(at.p("csv/2/1")).expect("another's");
    std::fs::write(own.join("crates.csv"), "id,name\n1,Oak\n2,Elm\n").expect("a file");
    std::fs::write(at.p("csv/2/1/theirs.csv"), "id\n9\n").expect("another's file");
    // Nobody but their owner may write to the folders.
    #[cfg(unix)]
    for dir in ["csv", "csv/1", "csv/1/1", "csv/2", "csv/2/1"] {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(at.p(dir), std::fs::Permissions::from_mode(0o755)).expect("the folder's mode");
    }
    let security = Security::Toml(format!("[auth]\nmode = \"off\"\n\n[load_csv]\ndir = \"{}\"\n", at.text("csv")));
    let db = Database::open(Options::in_memory().workers(2).security(security)).expect("the database opens");
    let mut s = db.session().expect("a session");

    let read = "LOAD CSV WITH HEADERS FROM 'file:///crates.csv' AS row CREATE (c:Crate {id: toInteger(row.id), name: row.name})";
    answer(&mut s, read);
    let there = answer(&mut s, "MATCH (c:Crate) RETURN c.id, c.name ORDER BY c.id");
    let there: Vec<_> = there.iter().map(|r| (r[0].as_int(), r[1].as_str())).collect();
    assert_eq!(there, [(Some(1), Some("Oak")), (Some(2), Some("Elm"))]);

    let in_the_same_words = answer(&mut s, "LOAD CSV FROM 'file:///crates.csv' AS row RETURN row");
    assert_eq!(in_the_same_words.len(), 3, "the control: its own is read");
    for (not_ours, why) in [
        ("theirs.csv", "no readable file of that name"),
        ("../../2/1/theirs.csv", "by its name alone"),
        ("none.csv", "no readable file of that name"),
    ] {
        let text = format!("LOAD CSV FROM 'file:///{not_ours}' AS row RETURN row");
        let answered: Result<Vec<Vec<Value>>, _> =
            s.run(&text, ()).map(|r| r.into_result_set().into_rows().map(Row::into_values).collect());
        assert!(
            answered.as_ref().is_err_and(|e| e.message().contains(why)),
            "`{not_ours}` was read, or refused for another reason: {answered:?}"
        );
    }
    drop(s);
    db.close().expect("the database closes");
}
