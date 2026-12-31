//! Backup, verification and point-in-time restore (the remediation plan's
//! A4) over a WAL-durable store.
//!
//! * a backup taken while the store is open changes nothing the store holds,
//!   and restores to a store that answers every query as the source does;
//! * `--as-of` restores the graph as it stood at a commit timestamp — every
//!   write at or before it, none after, never half a transaction;
//! * a backup that lost records, or had one altered, is refused by
//!   `verify-backup` and by `restore` — the manifest's head catches what the
//!   chain alone cannot (a truncation);
//! * a missing manifest, a non-empty target and a rotated (paged) log are
//!   refused by name.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_log::{Wal, WalAnchor};
use engram_server::backup::{BackupError, backup, manifest_path, restore, verify_backup};
use engram_store::Store;

fn fresh_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "engram-backup-test-{tag}-{}-{}",
        std::process::id(),
        std::thread::current().name().unwrap_or("t").replace("::", "-")
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("temp dir");
    d
}

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new())
        .unwrap_or_else(|e| panic!("run `{src}`: {e}"))
        .rows
}

const BATTERY: &[&str] = &[
    "MATCH (n:Item) RETURN n.i AS i, n.tag AS tag ORDER BY i",
    "MATCH (a:Item)-[r:NEXT]->(b:Item) RETURN a.i AS a, b.i AS b ORDER BY a",
    "MATCH (n) RETURN count(n) AS n",
];

fn answers(g: &Graph) -> Vec<Vec<Vec<Value>>> {
    BATTERY.iter().map(|q| run(g, q)).collect()
}

fn open(dir: &Path) -> (Store, Graph) {
    let store = Store::open_wal(&dir.join("engram.wal")).expect("open the log");
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    (store, g)
}

#[test]
fn a_backup_restores_every_write_and_a_cut_restores_the_past() {
    let (src, bak_dir, full, past) = (
        fresh_dir("src"),
        fresh_dir("bak"),
        fresh_dir("full"),
        fresh_dir("past"),
    );
    let (store, g) = open(&src);
    for i in 0..10 {
        run(&g, &format!("CREATE (:Item {{i: {i}, tag: 'v1'}})"));
    }
    run(&g, "MATCH (a:Item), (b:Item) WHERE b.i = a.i + 1 CREATE (a)-[:NEXT]->(b)");
    let mid_ts = store.now_ts();
    let mid = answers(&g);
    // A transaction's writes share one timestamp: a cut keeps all or none.
    let txn = g.open_txn();
    let (txn, ()) = g.with_txn(txn, || {
        run(&g, "MATCH (n:Item) WHERE n.i < 5 SET n.tag = 'v2'");
        run(&g, "CREATE (:Item {i: 100, tag: 'v2'})");
    });
    g.commit_owned(txn).expect("commit");
    run(&g, "MATCH (n:Item {i: 9}) DETACH DELETE n");
    let end = answers(&g);
    assert_ne!(mid, end);

    // A backup while the store is open changes nothing it holds.
    let wal = src.join("engram.wal");
    let before = std::fs::read(&wal).expect("read the log");
    let bak = bak_dir.join("b.wal");
    let m = backup(&src, &bak).expect("backup");
    assert_eq!(std::fs::read(&wal).expect("read the log"), before, "the live log is untouched");
    assert_eq!(m.entries, store.log_len());
    assert_eq!(m.last_ts, Some(store.now_ts()));
    assert!(manifest_path(&bak).exists());
    assert_eq!(verify_backup(&bak).expect("verifies"), m);
    // The store keeps working after the backup.
    run(&g, "CREATE (:Late)");

    let r = restore(&bak, &full, None).expect("restore");
    assert_eq!(r.entries, m.entries);
    let (_, restored) = open(&full);
    assert_eq!(answers(&restored), end, "a full restore answers as the source did at the backup");

    let r = restore(&bak, &past, Some(mid_ts)).expect("restore as of");
    assert_eq!(r.last_ts.map(|t| t <= mid_ts), Some(true));
    let (_, then) = open(&past);
    assert_eq!(answers(&then), mid, "an as-of restore answers as the graph stood then");
    for d in [src, bak_dir, full, past] {
        let _ = std::fs::remove_dir_all(d);
    }
}

#[test]
fn a_truncated_or_altered_backup_is_refused() {
    let (src, bak_dir, out) = (fresh_dir("src2"), fresh_dir("bak2"), fresh_dir("out2"));
    let (_store, g) = open(&src);
    for i in 0..6 {
        run(&g, &format!("CREATE (:Item {{i: {i}}})"));
    }
    let bak = bak_dir.join("b.wal");
    backup(&src, &bak).expect("backup");
    verify_backup(&bak).expect("THE CONTROL: as it was written");

    // Truncated: the same records less the last, rewritten as a valid WAL —
    // its chain verifies on its own; only the manifest's head refuses it.
    let (anchor, entries) = Wal::read(&bak).expect("read");
    let short = bak_dir.join("short.wal");
    let (_, mut w) = Wal::open(&short).expect("open");
    w.rotate(anchor, &entries[..entries.len() - 1]).expect("write");
    std::fs::copy(manifest_path(&bak), manifest_path(&short)).expect("copy the manifest");
    match verify_backup(&short) {
        Err(BackupError::ManifestMismatch(why)) => assert!(why.contains("head"), "{why}"),
        other => panic!("a truncated backup must be refused: {other:?}"),
    }
    assert!(matches!(restore(&short, &out, None), Err(BackupError::ManifestMismatch(_))));

    // Altered: one byte of the last record's payload flipped.
    let altered = bak_dir.join("altered.wal");
    let mut bytes = std::fs::read(&bak).expect("read");
    let (_, entries) = Wal::read(&bak).expect("read");
    let last = entries.last().expect("records");
    let at = bytes
        .windows(last.payload.len())
        .rposition(|w| w == last.payload.as_slice())
        .expect("the payload is in the file");
    bytes[at] ^= 0xFF;
    std::fs::write(&altered, &bytes).expect("write");
    std::fs::copy(manifest_path(&bak), manifest_path(&altered)).expect("copy the manifest");
    let said = verify_backup(&altered).expect_err("an altered backup must be refused");
    assert!(!matches!(said, BackupError::Manifest(_) | BackupError::Io(_)), "refused for something else: {said}");

    // No manifest: a backup cannot prove it is whole.
    let bare = bak_dir.join("bare.wal");
    std::fs::copy(&bak, &bare).expect("copy");
    assert!(matches!(verify_backup(&bare), Err(BackupError::Manifest(_))));
    for d in [src, bak_dir, out] {
        let _ = std::fs::remove_dir_all(d);
    }
}

#[test]
fn a_non_empty_target_and_a_rotated_log_are_refused() {
    let (src, bak_dir, target) = (fresh_dir("src3"), fresh_dir("bak3"), fresh_dir("target3"));
    let (_store, g) = open(&src);
    run(&g, "CREATE (:Item {i: 1})");
    let bak = bak_dir.join("b.wal");
    backup(&src, &bak).expect("backup");
    assert!(matches!(backup(&src, &bak), Err(BackupError::TargetNotEmpty(_))), "no overwrite");
    restore(&bak, &target, None).expect("first restore");
    assert!(matches!(restore(&bak, &target, None), Err(BackupError::TargetNotEmpty(_))));

    // A log rotated at a checkpoint starts after record 0: the history
    // before it is in a paged store's segments, not in the log.
    let rotated = fresh_dir("rotated3");
    let (_, mut w) = Wal::open(&rotated.join("engram.wal")).expect("open");
    w.rotate(
        WalAnchor {
            first_seq: 5,
            prev_hash: [7; 32],
        },
        &[],
    )
    .expect("write");
    match backup(&rotated, &bak_dir.join("r.wal")) {
        Err(e @ BackupError::Rotated { first_seq: 5 }) => {
            let said = e.to_string();
            assert!(said.contains("starts at record 5") && said.contains("copy the whole paged directory instead"), "{said}");
        }
        other => panic!("a rotated log must be refused: {other:?}"),
    }
    for d in [src, bak_dir, target, rotated] {
        let _ = std::fs::remove_dir_all(d);
    }
}

#[test]
fn a_log_damaged_in_its_middle_is_refused_not_backed_up_as_its_prefix() {
    // A reader that stops at the first record that fails its check reads a
    // flipped byte in the middle of the log as the END of the log. A backup
    // taken that way holds the records before the damage, verifies against
    // the manifest it wrote for itself, and reports success: every backup
    // from then on is of a prefix, and nobody is told.
    let (src, bak_dir) = (fresh_dir("src4"), fresh_dir("bak4"));
    {
        let (_store, g) = open(&src);
        for i in 0..6 {
            run(&g, &format!("CREATE (:Item {{i: {i}}})"));
        }
    }
    let wal = src.join("engram.wal");
    let (_, entries) = Wal::read(&wal).expect("read");
    assert!(entries.len() >= 6, "{} record(s)", entries.len());
    // One byte of the SECOND record's payload: four or more good records
    // follow it.
    let target = &entries[1].payload;
    let mut bytes = std::fs::read(&wal).expect("read");
    let at = bytes
        .windows(target.len())
        .position(|w| w == target.as_slice())
        .expect("the payload is in the file");
    bytes[at] ^= 0xFF;
    std::fs::write(&wal, &bytes).expect("write");

    let out = bak_dir.join("b.wal");
    match backup(&src, &out) {
        Err(e @ BackupError::Damaged { seq: 1, .. }) => {
            assert!(e.to_string().contains("damaged"), "{e}");
        }
        other => panic!("a log damaged in its middle was backed up: {other:?}"),
    }
    assert!(!out.exists(), "and nothing was written for it");
    for d in [src, bak_dir] {
        let _ = std::fs::remove_dir_all(d);
    }
}

#[test]
fn a_paged_directory_is_not_backed_up_from_its_log_and_a_restore_target_is_empty_of_everything() {
    let (src, bak_dir) = (fresh_dir("src5"), fresh_dir("bak5"));
    {
        let (_store, g) = open(&src);
        run(&g, "CREATE (:Item {i: 1})");
    }
    let bak = bak_dir.join("b.wal");
    backup(&src, &bak).expect("backup");

    // A directory holding a paged store's segments: its log is not the
    // database, whatever the log's own header says.
    let paged = fresh_dir("paged5");
    std::fs::copy(src.join("engram.wal"), paged.join("engram.wal")).expect("copy");
    std::fs::write(paged.join("seg-00000001.seg"), b"segment").expect("a segment file");
    match backup(&paged, &bak_dir.join("p.wal")) {
        Err(e @ BackupError::Paged(_)) => assert!(e.to_string().contains("segment"), "{e}"),
        other => panic!("a paged directory was backed up from its log alone: {other:?}"),
    }
    std::fs::remove_file(paged.join("seg-00000001.seg")).expect("the segment");
    backup(&paged, &bak_dir.join("p.wal")).expect("THE CONTROL: the same log with no segment beside it");

    // A restore target that holds no log is still not empty when it holds
    // segments, or the marker of a directory encrypted at rest.
    for (tag, file) in [("segs5", "seg-00000001.seg"), ("marked5", "encrypted-at-rest")] {
        let target = fresh_dir(tag);
        std::fs::write(target.join(file), b"x").expect("a file");
        match restore(&bak, &target, None) {
            Err(BackupError::TargetHolds { .. }) => {}
            other => panic!("a restore into a directory holding {file} was not refused: {other:?}"),
        }
        assert!(!target.join("engram.wal").exists(), "and it wrote no log there");
        std::fs::remove_file(target.join(file)).expect("the file");
        restore(&bak, &target, None).expect("THE CONTROL: the same directory, empty");
        let _ = std::fs::remove_dir_all(target);
    }
    for d in [src, bak_dir, paged] {
        let _ = std::fs::remove_dir_all(d);
    }
}

/// A log a history purge rewrote (remediation plan L10) keeps, below its
/// floor, only the versions a compaction left: an update's superseded value
/// is gone from it. Its backup carries the floor, in the manifest and the
/// file, and a restore as of a moment beneath it is refused by name, with
/// nothing written — the directory it would make is no moment the source
/// ever saw. A restore at the floor or later is faithful, and the restored
/// log says the floor too.
#[test]
fn a_backup_of_a_purged_log_refuses_a_restore_beneath_its_history_floor() {
    let (src, bak_dir, below, at) =
        (fresh_dir("floor-src"), fresh_dir("floor-bak"), fresh_dir("floor-below"), fresh_dir("floor-at"));
    let (store, g) = open(&src);
    run(&g, "CREATE (:Item {i: 1, tag: 'v1'})");
    let before_update = store.now_ts();
    run(&g, "MATCH (n:Item) SET n.tag = 'v2'");
    store.seal();
    store.compact_all();
    store.purge_log_history().expect("the rewrite").expect("the superseded version to drop");
    let floor = store.log_history_floor();
    assert!(floor > before_update, "the premise: the purge's floor is past the update");
    let now = answers(&g);
    drop((g, store));

    let bak = bak_dir.join("b.wal");
    let manifest = backup(&src, &bak).expect("backup");
    assert_eq!(manifest.history_floor, floor, "the manifest says the floor");
    assert_eq!(Wal::read_history_floor(&bak), Some(floor), "and so does the backup's own header");
    assert_eq!(verify_backup(&bak).expect("verifies").history_floor, floor);

    match restore(&bak, &below, Some(before_update)) {
        Err(e @ BackupError::BelowHistoryFloor { .. }) => assert!(e.to_string().contains("history floor"), "{e}"),
        other => panic!("a restore beneath the floor was not refused: {other:?}"),
    }
    assert!(!below.join("engram.wal").exists(), "a refused restore wrote a log");

    restore(&bak, &at, Some(floor)).expect("a restore at the floor");
    assert_eq!(Wal::read_history_floor(&at.join("engram.wal")), Some(floor), "the restored log says the floor");
    let (store, g) = open(&at);
    assert_eq!(answers(&g), now, "a restore at the floor answers as the source did");
    let beneath = store.as_of(before_update).err().map(|e| format!("{e:?}"));
    assert!(beneath.is_some_and(|e| e.contains("SnapshotUnavailable")), "the restored store took a view beneath the floor");
    assert!(store.as_of(floor).is_ok(), "THE CONTROL: a view at the floor");
    drop((g, store));
    for d in [src, bak_dir, below, at] {
        let _ = std::fs::remove_dir_all(d);
    }
}
