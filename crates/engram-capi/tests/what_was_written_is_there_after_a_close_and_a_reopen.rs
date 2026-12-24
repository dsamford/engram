//! A durable database opened, written, closed and opened again through the C
//! ABI holds what was acknowledged — and a second database on its directory
//! is refused while the first is open.
//!
//! # What this guards
//!
//! "Durable" is a promise about a process that is no longer running, so the
//! only test of it is to close and open again. Through C there are three
//! more things to get wrong than in Rust: the path is bytes that had to be
//! decoded; the options are keys that had to reach the right constructor;
//! and the close is a function a caller may not have called.
//!
//! * What a statement was answered for is there after a close and a reopen.
//! * The directory is locked while a database has it: a second open, by
//!   this process or another, is refused with `ENGRAM_ERR_LOCKED` — two
//!   writers on one log interleave it.
//! * A paged database is the same promise with a different store, and a
//!   directory written by one is REFUSED as the other, by name, rather than
//!   read as empty.
//! * The store's upkeep — sync, seal, compact — is callable, and after it
//!   the data is still the data.

#![allow(unsafe_code)]

mod common;

use common::*;
use engram_cypher::Value;

fn upkeep(db: u64, call: unsafe extern "C" fn(u64, *mut u64) -> i32) -> Result<(), Failure> {
    // SAFETY: the function is one of the three upkeep exports, which take a
    // database and an optional error pointer.
    checked(|e| unsafe { call(db, e) })
}

fn health(db: u64) -> i32 {
    let mut health = -1i32;
    // SAFETY: `health` is a local.
    checked(|e| unsafe { engram_database_health(db, &mut health, e) }).expect("a database");
    health
}

fn store(db: u64) -> Vec<Value> {
    let mut report = 0u64;
    // SAFETY: the name is a live `&str`, and `report` is a local.
    checked(|e| unsafe { engram_database_report(db, "store".as_ptr(), 5, &mut report, e) }).expect("the store");
    rows(report).remove(0)
}

#[test]
fn what_was_written_is_there_after_a_close_and_a_reopen() {
    let root = scratch_dir("durable");
    let dir = root.join("data with a space, and ünïcödé");
    let path = dir.to_str().expect("a UTF-8 path");
    let durable = [("storage", "durable"), ("path", path), ("workers", "2")];

    // Open, write, close.
    let db = open(&durable).expect("a durable database opens, and makes its directory");
    assert!(dir.join("engram.wal").is_file(), "the write-ahead log is in the directory that was named");
    assert_eq!(health(db), ENGRAM_HEALTH_READY);
    let s = session(db).expect("a session");
    exec(s, "UNWIND range(1, 500) AS i CREATE (:Row {i: i, s: 'row ' + toString(i)})").expect("five hundred rows");
    exec(s, "MATCH (a:Row {i: 1}), (b:Row {i: 2}) CREATE (a)-[:NEXT {w: 0.5}]->(b)").expect("a relationship");
    // SAFETY: the bookmark is empty.
    checked(|e| unsafe { engram_session_begin(s, 0, std::ptr::null(), 0, e) }).expect("a transaction");
    exec(s, "CREATE (:Committed)").expect("in the transaction");
    // SAFETY: both bookmark out-parameters may be null.
    checked(|e| unsafe { engram_session_commit(s, std::ptr::null_mut(), std::ptr::null_mut(), e) }).expect("committed");

    // While it is open, its directory is its own.
    let second = open(&durable).expect_err("a second database on an open directory");
    assert_eq!(second.code, code(ErrorCode::Locked), "{second:?}");
    assert_eq!(second.category, ENGRAM_CATEGORY_DATABASE);

    // Upkeep, on a database with data in it.
    upkeep(db, engram_database_sync).expect("a sync");
    upkeep(db, engram_database_seal).expect("a seal");
    assert!(matches!(store(db).as_slice(), [Value::Int(segments), _, _] if *segments >= 1), "{:?}", store(db));
    upkeep(db, engram_database_compact).expect("a compaction");
    assert_eq!(count(s, "MATCH (r:Row) RETURN count(r)"), 500, "upkeep changed what the database holds");

    assert_eq!(close_session(s), 0);
    close(db).expect("the database closes");

    // Open again: everything that was acknowledged is there.
    let db = open(&durable).expect("the directory opens again");
    let s = session(db).expect("a session");
    assert_eq!(count(s, "MATCH (r:Row) RETURN count(r)"), 500);
    assert_eq!(count(s, "MATCH (r:Row) RETURN sum(r.i)"), 500 * 501 / 2);
    assert_eq!(
        query(s, "MATCH (a:Row)-[n:NEXT]->(b:Row) RETURN a.i, n.w, b.s"),
        vec![vec![Value::Int(1), Value::Float(0.5), Value::Str("row 2".into())]]
    );
    assert_eq!(count(s, "MATCH (c:Committed) RETURN count(c)"), 1);
    // And it is still a database that takes writes.
    exec(s, "CREATE (:Row {i: 501})").expect("a write after the reopen");
    assert_eq!(close_session(s), 0);
    close(db).expect("the database closes again");

    // A third time, to see the write made after the first reopen.
    let db = open(&durable).expect("and again");
    let s = session(db).expect("a session");
    assert_eq!(count(s, "MATCH (r:Row) RETURN count(r)"), 501);
    assert_eq!(close_session(s), 0);
    close(db).expect("closed");

    // A paged database: the same promise, another store.
    let paged_dir = root.join("paged");
    let paged_path = paged_dir.to_str().expect("a UTF-8 path");
    let paged = [
        ("storage", "paged"),
        ("path", paged_path),
        ("cache_bytes", "8388608"),
        ("workers", "2"),
    ];
    let db = open(&paged).expect("a paged database opens");
    let s = session(db).expect("a session");
    exec(s, "UNWIND range(1, 200) AS i CREATE (:Page {i: i})").expect("rows");
    // A paged database compacts on its own, and says so when asked.
    let refused = upkeep(db, engram_database_compact).expect_err("not offered for a paged database");
    assert_eq!(refused.code, code(ErrorCode::NotOffered));
    assert_eq!(close_session(s), 0);
    close(db).expect("closed");
    let db = open(&paged).expect("and opens again");
    let s = session(db).expect("a session");
    assert_eq!(count(s, "MATCH (p:Page) RETURN count(p)"), 200);
    exec(s, "CALL engram.checkpoint()").expect("a checkpoint spills the tail to segments");
    assert_eq!(close_session(s), 0);
    close(db).expect("closed");

    // A directory holding segments, opened as a resident database, would be
    // read as its log alone. It is refused instead, and says what to do.
    let as_durable = [("storage", "durable"), ("path", paged_path), ("workers", "2")];
    let files: Vec<String> = std::fs::read_dir(&paged_dir)
        .expect("the paged directory")
        .flatten()
        .map(|f| f.file_name().to_string_lossy().into_owned())
        .collect();
    // The checkpoint above is what makes this a directory with a segment in
    // it. Without one the refusal below would be untested, and pass.
    assert!(files.iter().any(|f| f.ends_with(".seg")), "the checkpoint wrote no segment: {files:?}");
    let refused = open(&as_durable).expect_err("a paged directory is not a resident one");
    assert_eq!(refused.code, code(ErrorCode::OpenFailed), "{refused:?}");
    assert!(refused.message.contains("paged segment"), "{}", refused.message);
    // And it is still a paged database afterwards: the refused open changed
    // nothing in it.
    let db = open(&paged).expect("the paged directory still opens as what it is");
    let s = session(db).expect("a session");
    assert_eq!(count(s, "MATCH (p:Page) RETURN count(p)"), 200);
    assert_eq!(close_session(s), 0);
    close(db).expect("closed");

    assert_eq!(live_handles(), 0);
    let _ = std::fs::remove_dir_all(&root);
}
