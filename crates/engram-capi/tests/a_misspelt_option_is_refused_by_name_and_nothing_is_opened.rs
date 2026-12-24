//! An option that does not exist is refused where it is SET, by name — and
//! nothing is opened: no database, no directory, no lock.
//!
//! # What this guards
//!
//! Options given as keys and values have a failure mode a typed builder
//! does not: a key that is misspelt is just another string. The two ways a
//! library handles that badly are both silent. It ignores the key, and the
//! database runs with a default while its program believes it set
//! `group_commit` to off. Or it notices at the open — after the data
//! directory has been created and locked — and leaves an empty directory
//! behind as the trace of a typo.
//!
//! So a key is checked when it is set, against the library's own table of
//! settings, and the refusal names the setting that was probably meant. The
//! test then looks at the filesystem: the directory the options named does
//! not exist.
//!
//! Keys that each exist but do not fit TOGETHER can only be refused when the
//! options are used, which is still before anything is opened — and the test
//! checks that too, on the same directory.

#![allow(unsafe_code)]

mod common;

use common::*;

fn set(options: u64, key: &str, value: &str) -> Result<(), Failure> {
    // SAFETY: the key and the value are live `&str`s.
    checked(|e| unsafe { engram_options_set(options, key.as_ptr(), key.len(), value.as_ptr(), value.len(), e) })
}

fn try_open(options: u64) -> Result<u64, Failure> {
    let mut db = 0u64;
    // SAFETY: `db` is a local.
    checked(|e| unsafe { engram_database_open(options, &mut db, e) }).map(|()| db)
}

#[test]
fn a_misspelt_option_is_refused_by_name_and_nothing_is_opened() {
    let root = scratch_dir("options");
    let data = root.join("never-made");
    let path = data.to_str().expect("a UTF-8 path");

    let o = options(&[("storage", "durable"), ("path", path)]).expect("options");

    // A setting, misspelt: refused, and the closest one is named.
    let refused = set(o, "grup_commit", "false").expect_err("no such setting");
    assert_eq!(refused.code, code(ErrorCode::UnknownOption));
    assert_eq!(refused.category, ENGRAM_CATEGORY_MISUSE);
    assert!(
        refused.message.contains("group_commit"),
        "the refusal names what was probably meant: {}",
        refused.message
    );
    // One of this interface's own keys, misspelt: they are listed.
    let refused = set(o, "storag", "memory").expect_err("no such key");
    assert_eq!(refused.code, code(ErrorCode::UnknownOption));
    assert!(refused.message.contains("storage"), "{}", refused.message);

    // A value the key cannot hold: refused, and it says what it takes.
    let refused = set(o, "workers", "several").expect_err("not a number");
    assert_eq!(refused.code, code(ErrorCode::BadOptionValue));
    let refused = set(o, "storage", "disk").expect_err("no such storage");
    assert_eq!(refused.code, code(ErrorCode::BadOptionValue));
    assert!(refused.message.contains("durable"), "{}", refused.message);
    let refused = set(o, "on_fatal", "explode").expect_err("no such policy");
    assert_eq!(refused.code, code(ErrorCode::BadOptionValue));

    // Nothing was opened by any of that: the directory was not made.
    assert!(!data.exists(), "a refused option created the data directory");
    assert_eq!(live_handles(), 1, "only the options are live");

    // Keys that do not fit together are refused by the open — before it
    // opens anything.
    set(o, "cache_bytes", "1048576").expect("a number");
    let refused = try_open(o).expect_err("a durable database has no block cache");
    assert_eq!(refused.code, code(ErrorCode::BadOptionValue));
    assert!(refused.message.contains("cache_bytes"), "{}", refused.message);
    assert!(!data.exists(), "a refused open created the data directory");

    let memory = options(&[("path", path)]).expect("options");
    let refused = try_open(memory).expect_err("a database in memory has no directory");
    assert_eq!(refused.code, code(ErrorCode::BadOptionValue));
    assert!(refused.message.contains("storage"), "{}", refused.message);
    // SAFETY: it takes no pointer.
    assert_eq!(unsafe { engram_options_free(memory) }, 0);
    assert!(!data.exists());

    // The refusals left the options usable: fit them together, and they
    // open — with the setting that WAS spelt right in force.
    set(o, "storage", "paged").expect("paged takes a block cache");
    set(o, "group_commit", "false").expect("spelt right");
    set(o, "workers", "2").expect("a number");
    let db = try_open(o).expect("coherent options open a database");
    assert!(data.is_dir(), "the open made the directory it was given");
    let mut report = 0u64;
    // SAFETY: the name is a live `&str`, and `report` is a local.
    checked(|e| unsafe { engram_database_report(db, "settings".as_ptr(), 8, &mut report, e) }).expect("the settings");
    let settings = rows(report);
    let value_of = |name: &str| {
        settings
            .iter()
            .find(|row| row[0] == engram_cypher::Value::Str(name.to_string()))
            .map(|row| (row[1].clone(), row[2].clone()))
            .unwrap_or_else(|| panic!("no setting `{name}`"))
    };
    let text = |s: &str| engram_cypher::Value::Str(s.to_string());
    assert_eq!(value_of("group_commit"), (text("false"), text("false")));
    assert_eq!(value_of("workers"), (text("2"), text("2")));

    // The options were read, not consumed: still live, still the caller's.
    close(db).expect("the database closes");
    // SAFETY: it takes no pointer.
    assert_eq!(unsafe { engram_options_free(o) }, 0);
    assert_eq!(live_handles(), 0);
    let _ = std::fs::remove_dir_all(&root);
}
