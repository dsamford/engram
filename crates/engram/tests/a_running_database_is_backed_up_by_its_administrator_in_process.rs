#![allow(clippy::disallowed_methods)] // A wall clock: a backup runs beside its statement.
//! `BACKUP STORE` in process is the server's: a paged database is backed up
//! while it runs, by who may, into a directory of its own, and one that nobody
//! administers refuses it.

use engram::{Database, ErrorCode, Options};

#[path = "support/administered.rs"]
mod administered;

use administered::{Place, answer, back_up, logon, paged};

#[test]
fn a_running_database_is_backed_up_by_who_may_and_by_nobody_else() {
    let at = Place::new("backup-statement");
    let db = paged(&at.p("data"), at.security(""));
    Place::grant(&db);
    let mut ann = logon(&db, "ann");
    answer(&mut ann, "UNWIND range(1, 200) AS i CREATE (:Crate {n: i})");

    let to = at.text("first");
    let e = ann.run(&format!("BACKUP STORE TO '{to}'"), ()).map(drop).expect_err("she may not");
    assert_eq!(e.code(), ErrorCode::Forbidden, "{e}");
    assert!(!at.p("first").exists(), "a refused backup made its directory");

    assert_eq!(back_up(&db, &to), "finished");
    assert!(at.p("first").read_dir().expect("the backup").count() > 0);
    // The database went on, and a directory that holds one takes no second.
    answer(&mut ann, "CREATE (:Crate {n: 201})");
    assert_eq!(back_up(&db, &to), "failed", "a backup was written over another");
    drop(ann);
    db.close().expect("the database closes");
}

/// A reserve that was set holds for the statement; that none is asked for where
/// none was is the test above, on whatever volume it runs.
#[test]
fn a_reserve_that_was_set_is_kept_free() {
    let at = Place::new("backup-reserve");
    let options = Options::paged(at.p("data"), 16 << 20).workers(2).security(at.security(""));
    let options = options.set("backup_reserve_mb", "1000000000000").expect("a setting");
    let db = Database::open(options).expect("the database opens");
    let mut sam = logon(&db, "sam");
    let e = sam
        .run(&format!("BACKUP STORE TO '{}'", at.text("first")), ())
        .map(drop)
        .expect_err("a backup that leaves its volume nothing was begun");
    assert!(e.message().contains("backup_reserve_mb"), "it does not name the setting: {e}");
    assert!(!at.p("first").exists(), "a backup that was not begun made its directory");
    drop(sam);
    db.close().expect("the database closes");
}

#[test]
fn a_database_nobody_administers_refuses_the_statement() {
    let at = Place::new("backup-nobody");
    let db = Database::open(Options::paged(at.p("data"), 16 << 20).workers(2)).expect("the database opens");
    let mut s = db.session().expect("a session");
    let e = s.run(&format!("BACKUP STORE TO '{}'", at.text("first")), ()).map(drop).expect_err("nobody may");
    assert_eq!(e.code(), ErrorCode::Forbidden, "{e}");
    assert!(!at.p("first").exists());
    drop(s);
    db.close().expect("the database closes");
}
