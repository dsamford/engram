#![allow(clippy::disallowed_methods)] // Files and directories of the test's own.
//! A DATABASE BACKED UP IN PROCESS IS RESTORED IN PROCESS, AND SERVED BESIDE ITS
//! ORIGINAL IT SEALS NOTHING UNDER A KEY AND NONCE THE ORIGINAL SEALED UNDER:
//! over the same keystore, one after the other, and over a copy of the keys
//! made before the original's last writes. What hangs on it is the mark a
//! restore leaves, which the first open honours as a server's start does.
//!
//! And a restore that is refused writes nothing, takes nothing away, and tells
//! nobody where a key is kept.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use engram::{Database, LogLevel, LogSink, Options, Security, tools, tools::Unproved};

#[path = "support/administered.rs"]
mod administered;

use administered::{Place, answer, back_up, logon};

/// The log sink is the process's: one test at a time.
static ALONE: Mutex<()> = Mutex::new(());

#[derive(Default)]
struct Kept(Mutex<Vec<String>>);

impl LogSink for Kept {
    fn log(&self, _: LogLevel, line: &str) {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).push(line.to_string());
    }
}

/// Paged, and nothing sealed into a segment while the test runs: what it
/// writes stays in the log, where the test reads it.
fn open(dir: &Path, security: Security, log: &Arc<Kept>) -> Database {
    let options = Options::paged(dir, 16 << 20)
        .workers(2)
        .set("maintenance_tick", "3600000")
        .expect("a setting")
        .security(security)
        .log_sink(Arc::clone(log) as Arc<dyn LogSink>);
    Database::open(options).unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
}

fn write(db: &Database, name: &str) {
    answer(&mut logon(db, "ann"), &format!("CREATE (:Crate {{name: '{name}'}})"));
}

fn crates(db: &Database) -> Vec<String> {
    answer(&mut logon(db, "ann"), "MATCH (c:Crate) RETURN c.name ORDER BY c.name")
        .iter()
        .map(|r| r[0].as_str().expect("a name").to_string())
        .collect()
}

/// Every value the log at `wal` holds sealed at rest: what it was sealed under
/// (its realm and namespace, the key's generation, the nonce) and its
/// ciphertext. The log's layout: a 64-byte head with the first record's
/// position at 12 to 20; then for each record its position, a 22-byte header,
/// its payload's length, the payload and a 32-byte hash. A sealed payload is its
/// body's length with the top bit set, the body, and the envelope (`version |
/// alg | generation:4 | nonce:12 | ciphertext`).
fn sealed_in(wal: &Path) -> Vec<(Vec<u8>, Vec<u8>)> {
    let b = std::fs::read(wal).expect("the log");
    let be32 = |at: usize| u32::from_be_bytes(b[at..at + 4].try_into().expect("four bytes"));
    let be64 = |at: usize| u64::from_be_bytes(b[at..at + 8].try_into().expect("eight bytes"));
    let mut out = Vec::new();
    let (mut at, mut seq) = (64usize, be64(12));
    while at + 34 <= b.len() && be64(at) == seq {
        let len = be32(at + 30) as usize;
        let Some(payload) = b.get(at + 34..at + 34 + len) else { break };
        if payload.len() >= 4 && !payload.starts_with(b"ENGRBCN1") {
            let body = u32::from_be_bytes(payload[..4].try_into().expect("four bytes"));
            let envelope = payload.get(4 + (body & 0x7fff_ffff) as usize..).unwrap_or_default();
            if body >> 31 == 1 && envelope.len() > 18 {
                let mut under = b[at + 8..at + 16].to_vec();
                under.extend_from_slice(&envelope[2..18]);
                out.push((under, envelope[18..].to_vec()));
            }
        }
        seq += 1;
        at += 34 + len + 32;
    }
    out
}

/// The generations of graph 1/1's keys that `sealed` was sealed under.
fn generations<'a>(sealed: impl Iterator<Item = &'a Vec<u8>>) -> Vec<u32> {
    let graph = [0, 0, 0, 1, 0, 0, 0, 1];
    sealed
        .filter(|under| under[..8] == graph)
        .map(|under| u32::from_be_bytes(under[8..12].try_into().expect("four bytes")))
        .collect()
}

/// Nothing the restored database sealed itself stands under a key and nonce of
/// the original's, and its own writes are under a newer key than any the
/// original had used by the time of its `before`.
fn apart(original: &Path, restored: &Path, before: u32) {
    let theirs: BTreeMap<Vec<u8>, Vec<u8>> = sealed_in(&original.join("engram.wal")).into_iter().collect();
    let own: Vec<(Vec<u8>, Vec<u8>)> = sealed_in(&restored.join("engram.wal"))
        .into_iter()
        .filter(|(under, sealed)| theirs.get(under) != Some(sealed))
        .collect();
    let ours = generations(own.iter().map(|(under, _)| under));
    assert!(!ours.is_empty(), "the fixture: the restored database's log holds nothing it sealed itself");
    let twice = own.iter().filter(|(under, _)| theirs.contains_key(under)).count();
    assert_eq!(twice, 0, "{twice} values are sealed under a key and nonce the original sealed another under");
    assert!(
        ours.iter().all(|g| *g > before),
        "the restored database went on under the key it was given: {ours:?} is not past {before}"
    );
}

fn newest(dir: &Path) -> u32 {
    let sealed = sealed_in(&dir.join("engram.wal"));
    generations(sealed.iter().map(|(under, _)| under)).into_iter().max().expect("the fixture: nothing of the graph is in its log")
}

fn taken_as_restored(log: &Kept) -> bool {
    let said = log.0.lock().unwrap_or_else(PoisonError::into_inner);
    said.iter().any(|l| l.contains("was restored from a backup") && l.contains("treated as a restored table"))
}

fn copy(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("a directory");
    for one in std::fs::read_dir(from).expect("the keys").map(|e| e.expect("an entry").path()) {
        if one.is_file() {
            std::fs::copy(&one, to.join(one.file_name().expect("a name"))).expect("a copy");
        }
    }
}

#[test]
fn over_the_same_keystore_one_after_the_other() {
    let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    let (at, log) = (Place::new("restore-same"), Arc::new(Kept::default()));
    std::fs::create_dir_all(at.p("keys")).expect("the keys' directory");
    let with = |trail: &str| {
        at.security(&format!(
            "[keys]\nkeystore = \"{}\"\nunlock_file = \"{}\"\nallow_colocated_unlock = true\n\n\
             [audit]\ndir = \"{}\"\nbeacons = \"{}\"\n",
            at.text("keys/keystore"),
            at.text("keys/unlock"),
            at.text(trail),
            at.text(&format!("{trail}.beacons")),
        ))
    };
    let (data, restored) = (at.p("data"), at.p("restored"));
    let db = open(&data, with("trail"), &log);
    Place::grant(&db);
    write(&db, "ash, before the backup");
    assert_eq!(back_up(&db, &at.text("backup")), "finished");
    write(&db, "beech, after it");
    db.close().expect("the original closes");
    for one in std::fs::read_dir(at.p("backup")).expect("the backup").map(|e| e.expect("an entry").file_name()) {
        assert!(!one.to_string_lossy().contains("key"), "a backup holds {one:?}");
    }
    let before = newest(&data);

    let report = tools::restore_paged(&at.p("backup"), &restored, None, None, &with("other"), Unproved::Refused).expect("it is restored");
    assert!(report.authenticated && report.entries > 0 && report.wal.exists(), "{report:?}");
    assert!(!taken_as_restored(&log), "the fixture: a restore was seen before there was one");
    let db = open(&restored, with("other"), &log);
    assert!(taken_as_restored(&log), "the first open did not take the keys as restored");
    write(&db, "cedar, in the restored one");
    assert_eq!(crates(&db), ["ash, before the backup", "cedar, in the restored one"]);
    db.close().expect("the restored one closes");

    let db = open(&data, with("trail"), &log);
    write(&db, "date, in the original");
    assert_eq!(crates(&db), ["ash, before the backup", "beech, after it", "date, in the original"]);
    db.close().expect("the original closes");
    apart(&data, &restored, before);

    // Settled once: the next open is as any other.
    log.0.lock().unwrap_or_else(PoisonError::into_inner).clear();
    open(&restored, with("other"), &log).close().expect("the restored one closes");
    assert!(!taken_as_restored(&log), "the mark was kept, and every open moves the keys on");
}

#[test]
fn over_a_copy_of_the_keys_older_than_the_originals_last_writes() {
    let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    let (at, log) = (Place::new("restore-copy"), Arc::new(Kept::default()));
    let (data, restored) = (at.p("data"), at.p("restored"));
    let db = open(&data, at.security(""), &log);
    Place::grant(&db);
    write(&db, "ash, before the copy");
    db.close().expect("the original closes");
    copy(&at.p("data.keys"), &at.p("restored.keys"));

    let db = open(&data, at.security(""), &log);
    assert_eq!(back_up(&db, &at.text("backup")), "finished");
    write(&db, "beech, after the copy");
    db.close().expect("the original closes");
    let before = newest(&data);

    tools::restore_paged(&at.p("backup"), &restored, None, None, &at.security(""), Unproved::Refused).expect("it is restored");
    let db = open(&restored, at.security(""), &log);
    write(&db, "cedar, in the restored one");
    db.close().expect("the restored one closes");
    apart(&data, &restored, before);
}

#[test]
fn a_refused_restore_writes_nothing_and_tells_of_no_key() {
    let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    let (at, log) = (Place::new("restore-refused"), Arc::new(Kept::default()));
    let db = open(&at.p("data"), at.security(""), &log);
    assert_eq!(back_up(&db, &at.text("backup")), "finished");
    db.close().expect("the original closes");
    // Another database's keys, beside where the restore is asked to go.
    open(&at.p("other"), at.security(""), &log).close().expect("the other closes");
    copy(&at.p("other.keys"), &at.p("restored.keys"));

    let restored = at.p("restored");
    let refused = |security: &Security, why: &str, says: &str| {
        let wal = at.p("logs");
        let e = tools::restore_paged(&at.p("backup"), &restored, Some(&wal), None, security, Unproved::Accepted)
            .expect_err(&format!("{why}: it was restored"));
        assert!(e.message().contains("backup"), "{why}: it does not name the backup: {e}");
        assert!(e.message().contains(says), "{why}: refused for something else: {e}");
        for place in ["restored.keys", "keystore", "nowhere"] {
            assert!(!e.message().contains(place), "{why}: the refusal says where a key is kept: {e}");
        }
        for made in [&restored, &restored.with_extension("restoring"), &wal] {
            assert!(!made.exists(), "{why}: a refused restore made {}", made.display());
        }
    };
    refused(&at.security(""), "another database's keys", "keys given");
    refused(&Security::Off, "no keys at all", "no keys were given for it");
    let named = format!(
        "[keys]\nkeystore = \"{0}\"\nunlock_file = \"{0}.unlock\"\nallow_colocated_unlock = true\n",
        at.text("nowhere")
    );
    refused(&at.security(&named), "keys that are not there", "could not be had");
    assert!(!at.p("nowhere").exists(), "a restore made a keystore");

    // With the right keys, but where it would write first lies something of
    // somebody else's, or the target holds something, or is in the backup.
    std::fs::remove_dir_all(at.p("restored.keys")).expect("the other's keys");
    copy(&at.p("data.keys"), &at.p("restored.keys"));
    let stage = restored.with_extension("restoring");
    std::fs::create_dir_all(&stage).expect("a directory");
    std::fs::write(stage.join("letters.txt"), "dear").expect("a file");
    let restore = |to: &Path| tools::restore_paged(&at.p("backup"), to, None, None, &at.security(""), Unproved::Refused);
    let e = restore(&restored).expect_err("a directory of somebody's was taken for a stage");
    assert!(e.message().contains("without a restore's mark"), "refused for something else: {e}");
    assert!(stage.join("letters.txt").exists(), "a restore took away what it did not write");
    std::fs::remove_dir_all(&stage).expect("the stage");
    let inside = at.p("backup/restored");
    let e = restore(&inside).expect_err("a restore into its own backup");
    assert!(e.message().contains("the backup itself, or lies in it"), "refused for something else: {e}");
    assert!(!inside.exists());

    restore(&restored).expect("nothing is in its way any more");
    let e = restore(&restored).expect_err("a restore over a database");
    assert!(e.message().contains("restored"), "it does not name the directory: {e}");
    let db = open(&restored, at.security(""), &log);
    db.close().expect("the restored one closes");
}
