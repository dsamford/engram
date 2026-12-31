//! A COMMIT WHOSE OWN SYNC FAILED IS THE LOG'S LAST, AND A GROUP'S FAILED GROWTH IS NOT.
//!
//! Where each commit syncs by itself, the one whose sync fails is told so and is not held
//! in memory, though its records may be in the file: nothing is written behind them, and
//! the next open says whether they stand. Under group commit nobody is told anything of a
//! sync that failed for want of room in some background pass: the next sync asks again,
//! and what it then acknowledges is on the disk.
//!
//! The failure is the disk's own: each case runs in this test's binary started again, in a
//! process whose files may grow only so far, where the log's growth is refused with `File
//! too large` as a full disk refuses it. `prlimit` (util-linux) then lifts the bound, as
//! room that comes back.
#![cfg(target_os = "linux")]
#![allow(clippy::disallowed_methods)]

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::process::Command;

use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_store::{Store, StoredValue};

const PREFIX: KeyPrefix = KeyPrefix {
    realm: Realm(1),
    namespace: Namespace(1),
    kind: Kind::KV,
    partition: Partition(1),
};

/// Names, to the process started again, the case and the log it is to fail.
const RUNS_HERE: &str = "ENGRAM_TEST_LOG_THAT_CANNOT_GROW";

/// The most bytes a file of that process may hold: past what the log is made with,
/// 256 KiB of room, and short of what its first growth asks for.
const FILE_BYTES: u64 = 700 << 10;

/// What the second write holds: over three quarters of the log's room, at which the sync
/// after it writes more.
const SECOND_BYTES: usize = 210 << 10;

/// Room comes back: this process's files may hold any number of bytes again.
fn room_comes_back() {
    let lifted = Command::new("prlimit")
        .args(["--pid", &std::process::id().to_string(), "--fsize=unlimited:unlimited"])
        .status()
        .expect("the premise: prlimit, of util-linux, is here");
    assert!(lifted.success(), "the premise: the bound on this process's files was not lifted");
}

/// What a write came to: taken, refused with an error, or refused by a panic.
fn came_to(write: impl FnOnce() -> Result<(), String>) -> String {
    match catch_unwind(AssertUnwindSafe(write)) {
        Ok(Ok(())) => "taken".to_string(),
        Ok(Err(e)) => format!("refused: {e}"),
        Err(why) => format!("refused: {}", why.downcast_ref::<String>().cloned().unwrap_or_default()),
    }
}

fn put(store: &Store, key: &[u8], bytes: usize) -> Result<(), String> {
    store.put(&PREFIX, key, StoredValue::Plain(vec![7; bytes])).map(drop).map_err(|e| e.to_string())
}

fn delete(store: &Store, key: &[u8]) -> Result<(), String> {
    store.delete(&PREFIX, key);
    Ok(())
}

fn commit(store: &Store, key: &[u8], bytes: usize) -> Result<(), String> {
    let mut txn = store.begin();
    txn.put(&PREFIX, key, StoredValue::Plain(vec![7; bytes])).expect("buffered");
    txn.commit().map(drop).map_err(|e| e.to_string())
}

/// Which of the keys `store` holds.
fn holds(store: &Store) -> Vec<&'static str> {
    let all = ["first", "second", "third"];
    all.into_iter().filter(|k| store.get(&PREFIX, k.as_bytes()).is_some()).collect()
}

/// Each write syncs by itself, by the road `case` names.
fn alone_here(case: &str, path: &Path) {
    let store = Store::open_wal(path).expect("a log");
    commit(&store, b"first", 5).expect("the first write");
    let second = match case {
        "a put" => came_to(|| put(&store, b"second", SECOND_BYTES)),
        _ => came_to(|| commit(&store, b"second", SECOND_BYTES)),
    };
    println!("[second] {second}");
    println!("[held then] {}", holds(&store).join(" "));
    room_comes_back();
    println!("[third] {}", came_to(|| commit(&store, b"third", 5)));
    println!("[a delete] {}", came_to(|| delete(&store, b"first")));
}

/// Under group commit: a background pass's sync meets the failure, and later ones do not.
fn grouped_here(path: &Path) {
    let store = Store::open_wal(path).expect("a log");
    store.set_group_commit(true);
    commit(&store, b"first", 5).expect("the first write");
    store.sync_pending().expect("the first sync");
    commit(&store, b"second", SECOND_BYTES).expect("published, and not acknowledged");
    println!("[background] {}", came_to(|| store.sync_pending().map(drop).map_err(|e| e.to_string())));
    room_comes_back();
    println!("[third] {}", came_to(|| commit(&store, b"third", 5)));
    println!("[acknowledged] {}", came_to(|| store.sync_pending().map(drop).map_err(|e| e.to_string())));
    println!("[lost] {:?}", store.durability_lost());
}

/// A log's file, gone with its test.
struct TmpLog(PathBuf);

impl TmpLog {
    fn new(case: &str) -> TmpLog {
        let case = case.replace(' ', "-");
        let path = std::env::temp_dir().join(format!("engram-own-sync-{case}-{}.log", std::process::id()));
        let _ = std::fs::remove_file(&path);
        TmpLog(path)
    }
}

impl Drop for TmpLog {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// `test` started again for `case` over `log`, its files bounded: what it printed.
fn bounded(test: &str, case: &str, log: &TmpLog) -> String {
    let ran = Command::new("/bin/sh")
        // A write past the bound is an error, where the signal it raises is ignored.
        // `ulimit -f` counts blocks of 512 bytes; the soft bound alone, to be lifted.
        .args(["-c", &format!("trap '' XFSZ; ulimit -S -f {}; exec \"$0\" \"$@\"", FILE_BYTES / 512)])
        .arg(std::env::current_exe().expect("this test's binary"))
        .args(["--exact", test, "--nocapture"])
        .env(RUNS_HERE, format!("{case}:{}", log.0.display()))
        .output()
        .expect("the test's own binary starts");
    format!("{}\n{}", String::from_utf8_lossy(&ran.stdout), String::from_utf8_lossy(&ran.stderr))
}

/// The line `what` of what a process printed.
fn line<'a>(all: &'a str, what: &str) -> &'a str {
    let after = all.split(&format!("[{what}] ")).nth(1);
    after.and_then(|t| t.lines().next()).unwrap_or_else(|| panic!("no line `{what}` in: {all}"))
}

fn found(log: &TmpLog) -> Vec<&'static str> {
    holds(&Store::open_wal(&log.0).expect("the log opens again"))
}

#[test]
fn nothing_is_written_behind_a_commit_that_was_told_it_failed() {
    if let Ok(at) = std::env::var(RUNS_HERE) {
        let (case, path) = at.split_once(':').expect("a case and a path");
        return alone_here(case, Path::new(path));
    }
    for case in ["a transaction", "a put"] {
        let log = TmpLog::new(case);
        let all = bounded("nothing_is_written_behind_a_commit_that_was_told_it_failed", case, &log);
        assert!(line(&all, "second").contains("File too large"), "the premise, {case}: its sync did not fail: {all}");
        assert_eq!(line(&all, "held then"), "first", "{case}: reads go on, without the write that was told it failed: {all}");
        assert!(
            line(&all, "third").starts_with("refused"),
            "{case}: a commit was taken behind one that was told it failed: {all}"
        );
        assert!(line(&all, "a delete").starts_with("refused"), "{case}: a delete was taken behind it: {all}");
        assert_eq!(found(&log), ["first", "second"], "{case}: the next open finds its record, and nothing behind it");
    }
}

#[test]
fn a_group_goes_on_once_the_room_a_background_sync_lacked_is_back() {
    if let Ok(at) = std::env::var(RUNS_HERE) {
        let (_, path) = at.split_once(':').expect("a case and a path");
        return grouped_here(Path::new(path));
    }
    let log = TmpLog::new("a group");
    let all = bounded("a_group_goes_on_once_the_room_a_background_sync_lacked_is_back", "a group", &log);
    assert!(line(&all, "background").contains("File too large"), "the premise: the background sync did not fail: {all}");
    assert_eq!(line(&all, "third"), "taken", "a database ended over a sync nobody was told of: {all}");
    assert_eq!(line(&all, "acknowledged"), "taken", "the group's next sync did not ask for the room again: {all}");
    assert_eq!(line(&all, "lost"), "None", "durability was declared lost: {all}");
    assert_eq!(found(&log), ["first", "second", "third"], "a write that was acknowledged is not there after a start");
}
