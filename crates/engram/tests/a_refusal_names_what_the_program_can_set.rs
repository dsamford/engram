//! A PROGRAM THAT EMBEDS THE DATABASE IS NOT SENT TO A SERVER'S FLAG ALONE. It
//! has no command line to give one on, so what it is told, by a refusal or by
//! the open's report, names the setting or the configuration that is its own.

use engram::{Database, ErrorCode, Options};

#[test]
fn a_refusal_in_process_names_the_programs_own_way() {
    let db = Database::open(Options::in_memory().row_budget(None)).expect("a database opens");
    let weakened = db.open_report().weakened.join("\n");
    assert!(weakened.contains("`row_budget`"), "no word of the setting: {weakened}");

    let mut s = db.session().expect("a session");
    let e = s.run("LOAD CSV FROM 'file:///a.csv' AS row RETURN row", ()).map(drop).expect_err("no folder was named");
    assert_eq!(e.code(), ErrorCode::NotSupported, "{e}");
    assert!(
        e.message().contains("the security configuration this database was opened with") && e.message().contains("[load_csv]"),
        "it does not say where the folder is named: {e}"
    );

    let e = s.run("SHOW ROLES", ()).map(drop).expect_err("there is nobody to administer");
    assert!(
        e.message().contains("a database that authenticates its sessions") && !e.message().contains("server"),
        "a program without a server is told of one: {e}"
    );
    drop(s);
    db.close().expect("the database closes");
}
