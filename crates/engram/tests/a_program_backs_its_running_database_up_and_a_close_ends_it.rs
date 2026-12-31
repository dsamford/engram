#![allow(clippy::disallowed_methods)] // Files, a clock and threads: a backup runs beside its database.
//! `Database::backup`: a paged database nobody administers is backed up by its
//! program while it runs, into a new directory with room to spare, one at a
//! time; a close ends it, and what it had begun is never taken for whole. Where
//! sessions authenticate it is a right, and isn't there for the program.

use std::path::Path;
use std::time::{Duration, Instant};

use engram::{Database, ErrorCode, Options, Param, Params, Security, tools, tools::Unproved};

#[path = "support/administered.rs"]
mod administered;

use administered::{Place, answer, paged};

fn open(dir: &Path, more: &[(&str, &str)]) -> Database {
    // The test's volume is whatever it is.
    let mut options = Options::paged(dir, 16 << 20).workers(2).set("backup_reserve_mb", "0").expect("a setting");
    for (name, value) in more {
        options = options.set(name, value).expect("a setting");
    }
    Database::open(options).unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
}

fn count(db: &Database) -> i64 {
    let mut s = db.session().expect("a session");
    answer(&mut s, "MATCH (c:Crate) RETURN count(c)")[0][0].as_int().expect("a number")
}

#[test]
fn a_backup_is_taken_while_it_runs_and_is_what_a_restore_opens() {
    let at = Place::new("own-backup");
    let db = open(&at.p("data"), &[]);
    let mut s = db.session().expect("a session");
    answer(&mut s, "UNWIND range(1, 300) AS i CREATE (:Crate {n: i})");
    answer(&mut s, "CALL engram.checkpoint()");
    answer(&mut s, "CREATE (:Crate {n: 301})");

    let to = at.p("backups/monday");
    let taken = std::thread::scope(|scope| {
        let backup = scope.spawn(|| db.backup(&to));
        // Statements go on meanwhile.
        answer(&mut s, "CREATE (:Later)");
        backup.join().expect("the thread that asked")
    })
    .expect("it is backed up");
    assert_eq!(tools::verify_backup(&to).expect("it is whole"), taken);

    let refused = |to: &Path, why: &str, code: ErrorCode| {
        let e = db.backup(to).expect_err(why);
        assert_eq!(e.code(), code, "{why}: {e}");
        e.message().to_string()
    };
    refused(&to, "over another backup", ErrorCode::Io);
    let inside = at.p("data/backup");
    refused(&inside, "into its own directory", ErrorCode::Io);
    assert!(!inside.exists(), "a refused backup made its directory");
    refused(at.p("data").parent().expect("its parent"), "over the directory it lies in", ErrorCode::Io);
    assert!(at.p("data").exists());
    drop(s);
    db.close().expect("the database closes");

    let restored = at.p("restored");
    tools::restore_paged(&to, &restored, None, None, &Security::Off, Unproved::Refused).expect("it is restored");
    let db = open(&restored, &[]);
    assert_eq!(count(&db), 301);
    db.close().expect("the restored one closes");
}

#[test]
fn one_without_room_for_its_reserve_is_not_begun() {
    let at = Place::new("own-backup-room");
    let db = open(&at.p("data"), &[("backup_reserve_mb", "1000000000000")]);
    let to = at.p("not/there/yet");
    let e = db.backup(&to).expect_err("a backup that leaves its volume nothing was taken");
    assert!(e.message().contains("backup_reserve_mb"), "it does not name the setting: {e}");
    assert!(!at.p("not").exists(), "a backup that was not begun made a directory");
    db.close().expect("the database closes");
}

#[test]
fn it_is_not_there_where_a_backup_is_a_right_nor_where_nothing_is_paged() {
    let at = Place::new("own-backup-right");
    let to = at.p("backup");
    let db = paged(&at.p("data"), at.security(""));
    let e = db.backup(&to).expect_err("a program backed up what its sessions need a right for");
    assert_eq!(e.code(), ErrorCode::NotOffered, "{e}");
    assert!(e.message().contains("BACKUP STORE TO"), "it does not say how it is asked for: {e}");
    db.close().expect("the database closes");

    for options in [Options::in_memory(), Options::durable(at.p("durable"))] {
        let db = Database::open(options.workers(2)).expect("the database opens");
        let e = db.backup(&to).expect_err("there is no paged store");
        assert_eq!(e.code(), ErrorCode::NotOffered, "{e}");
        db.close().expect("the database closes");
    }
    assert!(!to.exists());
}

/// Text nothing packs: 4,096 characters, another for each `seed`.
fn noise(seed: u64) -> String {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..256)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            format!("{x:016x}")
        })
        .collect()
}

#[test]
fn a_second_one_is_refused_and_a_close_ends_the_first() {
    let at = Place::new("own-backup-close");
    // A mebibyte a second, and some sixteen to copy.
    let db = open(&at.p("data"), &[("background_write_mb_per_sec", "1")]);
    let mut s = db.session().expect("a session");
    for batch in 0..40u64 {
        let texts = (0..100).map(|i| Param::from(noise(batch * 100 + i))).collect();
        s.run("UNWIND $texts AS t CREATE (:Crate {t: t})", Params::new().with("texts", Param::List(texts)))
            .map(drop)
            .expect("crates");
    }
    answer(&mut s, "CALL engram.checkpoint()");
    drop(s);

    let to = at.p("backup");
    std::thread::scope(|scope| {
        let first = scope.spawn(|| db.backup(&to));
        let began = Instant::now();
        while !to.join("INCOMPLETE").exists() {
            assert!(!first.is_finished(), "the fixture: the backup was over before it was seen");
            assert!(began.elapsed() < Duration::from_secs(60), "the backup never began");
            std::thread::sleep(Duration::from_millis(1));
        }
        let e = db.backup(at.p("another")).expect_err("two backups at once");
        assert_eq!(e.code(), ErrorCode::Busy, "{e}");
        assert!(!at.p("another").exists());

        let began = Instant::now();
        db.close().expect("the close ends the backup");
        assert!(began.elapsed() < Duration::from_secs(10), "the close waited for the whole copy");
        let e = first.join().expect("the thread that asked").expect_err("a backup outlived its database");
        assert_eq!(e.code(), ErrorCode::Closed, "{e}");
    });
    assert!(to.join("INCOMPLETE").exists(), "a half backup is not marked as one");
    tools::verify_backup(&to).expect_err("a half backup is told as whole");
    let restored = at.p("restored");
    tools::restore_paged(&to, &restored, None, None, &Security::Off, Unproved::Accepted).expect_err("a half backup was restored");
    assert!(!restored.exists());
    assert_eq!(db.backup(at.p("late")).expect_err("it is closed").code(), ErrorCode::Closed);
}
