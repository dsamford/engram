//! A backup of a data directory encrypted at rest — the default for a new
//! one — restores with its keys, and never half way (the library session's
//! v0.3 review, #11); and its manifest is authenticated when the keys are at
//! hand, and says so plainly when they are not (#18).
//!
//! # What was wrong
//!
//! `restore` wrote the backup's log into the target, then opened it with no
//! keys to check it: a sealed log refuses that open (its values are
//! envelopes, its beacons keyed), so every restore of a sealed backup failed —
//! after writing, leaving the target holding a ciphertext log and no marker,
//! which a later boot took for a directory never encrypted. Sealed is the
//! default, so the default backup could not be restored at all.
//!
//! And a backup's manifest is a file beside it whose chain head is what
//! catches a backup cut short. Unkeyed, whoever cut the backup could rewrite
//! the manifest to match, and `verify-backup` said it was whole.
//!
//! # What holds now
//!
//! * A sealed backup is refused by name, BEFORE anything is written, when no
//!   keys are given; with its keys it is restored, every acknowledged record
//!   of it, checked by opening it as the server would — under the keys — and
//!   the target is marked encrypted at rest, so it is served only with them.
//! * A restore that fails leaves its target as it found it: the log is
//!   written to a file of its own and put in place only once it verified.
//! * A point-in-time cut between two of the log's keyed beacons keeps every
//!   record before it that a later beacon covered, closed off with a beacon
//!   of its own; it never adopts a record no beacon of the backup covered.
//! * A backup of a sealed directory is taken with its keys — those given, or
//!   the keystore generated beside it — and refused without them: it always
//!   carries a keyed MAC over its manifest. Verified with them, a cut-short
//!   backup with a rewritten manifest is refused; verified without them, the
//!   report says the manifest was not authenticated. A sealed backup's
//!   manifest whose MAC was removed is refused, keys or none.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_server::at_rest::{MARKER, prepare};
use engram_server::backup::{
    BackupError, ManifestMac, backup_with, manifest_path, restore, restore_with, verify_backup_with,
};
use engram_server::config::{KeySettings, SecurityConfig};
use engram_store::Store;

struct Root(PathBuf);

impl Root {
    fn new(tag: &str) -> Root {
        let r = std::env::temp_dir().join(format!("engram-sealed-backup-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&r);
        std::fs::create_dir_all(r.join("keys")).expect("dir");
        Root(r)
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn lit(p: &Path) -> String {
    format!("'{}'", p.display())
}

/// The configuration of a server whose keys are in `keys/` under `r` (`tag`
/// names a second, unrelated set).
fn config(r: &Root, tag: &str) -> SecurityConfig {
    SecurityConfig::parse(&format!(
        "[auth]\nmode = \"off\"\n\n[keys]\nkeystore = {}\nunlock_file = {}\nallow_colocated_unlock = true\n",
        lit(&r.p(&format!("keys/{tag}.keystore"))),
        lit(&r.p(&format!("keys/{tag}.unlock"))),
    ))
    .expect("parses")
}

fn keys(sec: &SecurityConfig) -> KeySettings {
    sec.keys.clone().expect("[keys]")
}

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new())
        .unwrap_or_else(|e| panic!("run `{src}`: {e}"))
        .rows
}

/// A sealed directory `dir` under `sec`'s keys, holding `n` `:Item`s whose
/// secrets are `secret-<i>`; returns the commit timestamp after the first
/// `cut_after` of them. Each commit is made durable on its own, and so ends in
/// a beacon of its own.
fn sealed_directory(sec: &SecurityConfig, dir: &Path, n: usize, cut_after: usize) -> u64 {
    sealed_directory_synced(sec, dir, n, cut_after, false)
}

/// [`sealed_directory`]; with `grouped`, the commits are made durable
/// together, by one sync after the last — so one beacon covers them all, and
/// a cut after commit `cut_after` falls between two beacons.
fn sealed_directory_synced(sec: &SecurityConfig, dir: &Path, n: usize, cut_after: usize, grouped: bool) -> u64 {
    let d = prepare(sec, dir).expect("the first boot encrypts");
    let ar = d.at_rest.expect("encrypted at rest");
    let store = Store::open_wal_with(&dir.join("engram.wal"), Some(Arc::clone(&ar))).expect("open");
    store.set_group_commit(grouped);
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    let mut cut = 0;
    for i in 0..n {
        run(&g, &format!("CREATE (:Item {{i: {i}, secret: 'secret-{i}'}})"));
        if i + 1 == cut_after {
            cut = store.now_ts();
        }
    }
    if grouped {
        store.sync_pending().expect("one sync over every commit");
    }
    drop(g);
    drop(store);
    cut
}

/// Whether every record of the log at `wal` is covered by a beacon that
/// authenticates under `sec`'s keys, the last record a beacon.
fn every_record_beaconed(sec: &SecurityConfig, dir: &Path) -> bool {
    let ar = prepare(sec, dir).expect("boots").at_rest.expect("encrypted at rest");
    let (anchor, entries) = engram_log::Wal::read(&dir.join("engram.wal")).expect("read the log");
    let mac = ar.beacon_mac().expect("the beacon key");
    let walk = engram_log::walk_beacons(&engram_log::VerifiedRun::verify(anchor, &entries).expect("it chains"), &*mac).expect("every beacon authenticates");
    walk.covered == entries.len() && entries.last().is_some_and(|e| engram_log::is_beacon(&e.header))
}

/// Every `:Item` the directory `dir` serves under `sec`, opened as a boot
/// would: its `i` and its secret, in order.
fn served(sec: &SecurityConfig, dir: &Path) -> Vec<(i64, String)> {
    let d = prepare(sec, dir).expect("the restored directory boots");
    let ar = d.at_rest.expect("the restored directory is served encrypted");
    let store = Store::open_wal_with(&dir.join("engram.wal"), Some(ar)).expect("the restored log opens under its keys");
    let g = Graph::new(store, Realm(1), Namespace(1));
    run(&g, "MATCH (n:Item) RETURN n.i AS i, n.secret AS s ORDER BY i")
        .into_iter()
        .map(|row| match (&row[0], &row[1]) {
            (Value::Int(i), Value::Str(s)) => (*i, s.clone()),
            other => panic!("unexpected row {other:?}"),
        })
        .collect()
}

/// What `dir` holds, by name, the lock's own files aside.
fn holds(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| !n.starts_with("LOCK"))
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

#[test]
fn a_sealed_backup_restored_without_its_keys_leaves_its_target_as_it_found_it() {
    let r = Root::new("nokeys");
    let sec = config(&r, "live");
    sealed_directory(&sec, &r.p("data"), 5, 5);
    backup_with(&r.p("data"), &r.p("backup.wal"), Some(&keys(&sec))).expect("a backup with its keys");
    let target = r.p("target");
    match restore(&r.p("backup.wal"), &target, None) {
        Err(e) => assert!(
            e.to_string().contains("encrypted at rest") && e.to_string().contains("keys"),
            "the refusal does not name what is missing: {e}"
        ),
        Ok(_) => panic!("a sealed backup was restored without the keys it was sealed under"),
    }
    assert!(
        holds(&target).is_empty(),
        "the refused restore left {:?} in its target: a ciphertext log with no marker is a directory a boot \
         takes for one never encrypted",
        holds(&target)
    );
}

#[test]
fn a_sealed_backup_restores_with_its_keys_and_is_served_only_with_them() {
    let r = Root::new("withkeys");
    let sec = config(&r, "live");
    sealed_directory(&sec, &r.p("data"), 6, 6);
    backup_with(&r.p("data"), &r.p("backup.wal"), Some(&keys(&sec))).expect("backup");
    let target = r.p("target");
    let report = restore_with(&r.p("backup.wal"), &target, None, Some(&keys(&sec))).expect("restored with its keys");
    assert!(report.entries > 0);
    assert!(target.join(MARKER).exists(), "the restored directory is not marked encrypted at rest");
    let wal = std::fs::read(target.join("engram.wal")).expect("the restored log");
    assert!(!wal.windows(8).any(|w| w == b"secret-3"), "the restored log holds a value in the clear");
    assert_eq!(
        served(&sec, &target),
        (0..6).map(|i| (i, format!("secret-{i}"))).collect::<Vec<_>>(),
        "the restored directory does not serve what the backup held"
    );
    // One-way, as the directory it came from: served in plaintext, refused.
    let off = SecurityConfig::parse(&format!(
        "[auth]\nmode = \"off\"\n[encryption]\nat_rest = false\n\n[keys]\nkeystore = {}\nunlock_file = {}\nallow_colocated_unlock = true\n",
        lit(&r.p("keys/live.keystore")),
        lit(&r.p("keys/live.unlock")),
    ))
    .expect("parses");
    let said = prepare(&off, &target).err().expect("a restored sealed directory was served in plaintext");
    assert!(said.contains("with encryption at rest off"), "refused for something else: {said}");
}

#[test]
fn a_restore_under_the_wrong_keys_is_refused_and_writes_nothing() {
    let r = Root::new("wrongkeys");
    let sec = config(&r, "live");
    sealed_directory(&sec, &r.p("data"), 4, 4);
    backup_with(&r.p("data"), &r.p("backup.wal"), Some(&keys(&sec))).expect("backup");
    // Another server's keys, which never sealed a byte of it: its manifest's
    // MAC does not verify under them, before a record is opened.
    let other = config(&r, "other");
    drop(prepare(&other, &r.p("elsewhere")).expect("another directory, other keys"));
    let target = r.p("target");
    let e = restore_with(&r.p("backup.wal"), &target, None, Some(&keys(&other)))
        .expect_err("a sealed backup was restored under keys that did not seal it");
    let for_its_keys = match &e {
        BackupError::Keys(_) => true,
        BackupError::ManifestMismatch(why) => why.contains("not the keys it was taken under"),
        _ => false,
    };
    assert!(for_its_keys, "refused, but not for its keys: {e}");
    assert!(holds(&target).is_empty(), "the refused restore left {:?} in its target", holds(&target));
}

#[test]
fn a_point_in_time_cut_of_a_sealed_backup_keeps_what_a_later_beacon_covered() {
    let r = Root::new("pitr");
    let sec = config(&r, "live");
    // Eight commits made durable together: one beacon, after the eighth,
    // covers them all.
    let cut = sealed_directory_synced(&sec, &r.p("data"), 8, 3, true);
    let bk = r.p("backup.wal");
    backup_with(&r.p("data"), &bk, Some(&keys(&sec))).expect("backup");
    // The cut falls between two beacons: the last record it keeps is no
    // beacon, and a beacon after it covers it.
    let (_, entries) = engram_log::Wal::read(&bk).expect("read the backup");
    let at = entries.partition_point(|e| e.header.commit_ts <= cut);
    assert!(at > 0 && at < entries.len(), "the cut keeps some records and not all: {at} of {}", entries.len());
    assert!(
        !engram_log::is_beacon(&entries[at - 1].header) && entries[at..].iter().any(|e| engram_log::is_beacon(&e.header)),
        "the cut does not fall between two beacons, so it tests nothing of what a later beacon covered"
    );
    let target = r.p("target");
    restore_with(&bk, &target, Some(cut), Some(&keys(&sec))).expect("a cut restores");
    assert_eq!(
        served(&sec, &target),
        (0..3).map(|i| (i, format!("secret-{i}"))).collect::<Vec<_>>(),
        "a cut of a sealed backup is not the graph as it stood at the cut"
    );
    // Closed off with a beacon of its own, under the keys, as a sync would
    // have: the restored log's every record is covered.
    assert!(every_record_beaconed(&sec, &target), "the restored cut is not closed off with an authentic beacon");
}

/// A record no beacon of the backup covers was never acknowledged — or was
/// appended by someone without the keys — and is never restored: a restore
/// that kept it, and closed it off with a beacon of its own, would launder
/// it under the store's keys.
#[test]
fn a_record_no_beacon_covers_is_never_restored() {
    let r = Root::new("uncovered");
    let sec = config(&r, "live");
    let data = r.p("data");
    sealed_directory(&sec, &data, 4, 4);
    // Appended to the live log with no beacon over it: the last commit's
    // record again, at a later timestamp.
    let wal = data.join("engram.wal");
    let (anchor, entries) = engram_log::Wal::read(&wal).expect("read the log");
    let covered = entries.len();
    let last = entries.iter().rev().find(|e| !engram_log::is_beacon(&e.header)).expect("a record").clone();
    let planted_ts = entries.iter().map(|e| e.header.commit_ts).max().unwrap_or(0) + 1_000;
    let mut log = engram_log::CommitLog::new();
    for e in &entries {
        log.append(e.header, e.payload.clone());
    }
    let mut header = last.header;
    header.commit_ts = planted_ts;
    header.continues = false;
    log.append(header, last.payload.clone());
    std::fs::remove_file(&wal).expect("make way for the rewritten log");
    let (_, mut w) = engram_log::Wal::open(&wal).expect("open");
    w.rotate(anchor, log.tail(0)).expect("write the log with the planted record");
    drop(w);
    let bk = r.p("backup.wal");
    let m = backup_with(&data, &bk, Some(&keys(&sec))).expect("backup");
    assert_eq!(m.entries as usize, covered + 1, "the backup holds the planted record");
    let target = r.p("target");
    let report = restore_with(&bk, &target, None, Some(&keys(&sec))).expect("restored");
    assert_eq!(report.entries as usize, covered, "a record no beacon covered was restored");
    let (_, restored) = engram_log::Wal::read(&target.join("engram.wal")).expect("the restored log");
    assert!(
        restored.iter().all(|e| e.header.commit_ts != planted_ts),
        "the restored log holds the record no beacon of the backup covered"
    );
    assert!(every_record_beaconed(&sec, &target));
}

/// A sealed directory is backed up with its keys or not at all: its keys
/// given, or the keystore generated beside it found. With neither, refused by
/// name, and nothing written — a backup without a MAC over its manifest is
/// one whose manifest anyone could rewrite.
#[test]
fn a_sealed_directory_is_backed_up_only_with_its_keys() {
    let r = Root::new("backupkeys");
    let sec = config(&r, "live");
    sealed_directory(&sec, &r.p("data"), 3, 3);
    let bk = r.p("backup.wal");
    match backup_with(&r.p("data"), &bk, None) {
        Err(e @ BackupError::SealedNeedsKeys) => assert!(e.to_string().contains("[keys]"), "{e}"),
        other => panic!("a sealed directory was backed up with no keys to authenticate it: {other:?}"),
    }
    assert!(!bk.exists() && !manifest_path(&bk).exists(), "the refused backup left a file");
    // Keys generated beside the directory, as a server with no [keys] keeps
    // them, are found there.
    let plain = SecurityConfig::parse("[auth]\nmode = \"off\"\n").expect("parses");
    let beside = r.p("beside");
    sealed_directory(&plain, &beside, 3, 3);
    let bk = r.p("beside.wal");
    let m = backup_with(&beside, &bk, None).expect("a backup under the keys generated beside the directory");
    assert!(m.mac.is_some(), "a sealed backup carries no MAC");
    let v = verify_backup_with(&bk, Some(&engram_server::at_rest::default_keys(&beside))).expect("verifies");
    assert_eq!(v.mac, ManifestMac::Verified);
}

#[test]
fn a_backup_manifest_is_authenticated_when_its_keys_are_at_hand() {
    let r = Root::new("mac");
    let sec = config(&r, "live");
    sealed_directory(&sec, &r.p("data"), 6, 6);
    let bk = r.p("backup.wal");
    backup_with(&r.p("data"), &bk, Some(&keys(&sec))).expect("backup");
    let manifest = std::fs::read_to_string(manifest_path(&bk)).expect("manifest");
    assert!(manifest.contains("\"mac\""), "a backup taken with its keys carries no MAC: {manifest}");
    let v = verify_backup_with(&bk, Some(&keys(&sec))).expect("whole, and authenticated");
    assert_eq!(v.mac, ManifestMac::Verified);
    // Without the keys it still verifies — its chain and its head — and says
    // plainly that its manifest was not authenticated.
    let v = verify_backup_with(&bk, None).expect("whole");
    assert_eq!(v.mac, ManifestMac::NotChecked, "a manifest checked without keys claimed to be authenticated");

    // Cut short at a beacon, the manifest rewritten to match — what a writer
    // without the keys can do to a file and the one beside it.
    let (anchor, entries) = engram_log::Wal::read(&bk).expect("read the backup");
    let beacon = entries
        .iter()
        .rposition(|e| engram_log::is_beacon(&e.header) && (e.seq as usize) + 1 < entries.len())
        .expect("a beacon before the last record");
    let kept = &entries[..=beacon];
    let cut = r.p("cut.wal");
    let (_, mut wal) = engram_log::Wal::open(&cut).expect("open");
    wal.rotate(anchor, kept).expect("write the cut backup");
    drop(wal);
    let head: String = kept.last().expect("kept").hash.iter().map(|b| format!("{b:02x}")).collect();
    let mut forged = std::collections::BTreeMap::new();
    let Value::Map(m) = engram_cypher::json::from_json(&manifest).expect("json") else {
        panic!("not a map")
    };
    for (k, v) in m {
        forged.insert(k, v);
    }
    forged.insert("entries".into(), Value::Int(kept.len() as i64));
    forged.insert("last_seq".into(), Value::Int(kept.last().expect("kept").seq as i64));
    forged.insert("last_commit_ts".into(), Value::Int(kept.last().expect("kept").header.commit_ts as i64));
    forged.insert("head".into(), Value::Str(head));
    std::fs::write(manifest_path(&cut), engram_cypher::json::to_json(&Value::Map(forged.clone()))).expect("forge");
    // Unkeyed, the forgery is indistinguishable from a whole backup — and is
    // reported as unauthenticated.
    assert_eq!(verify_backup_with(&cut, None).expect("its own chain and head agree").mac, ManifestMac::NotChecked);
    // Keyed, it is refused.
    match verify_backup_with(&cut, Some(&keys(&sec))) {
        Err(BackupError::ManifestMismatch(why)) => assert!(why.contains("MAC"), "{why}"),
        other => panic!("a cut-short backup with a rewritten manifest verified under its keys: {other:?}"),
    }
    // The same forgery with its MAC removed: a sealed backup is always taken
    // with one, so a manifest without one is refused — under the keys, and
    // without them — and no restore takes it.
    forged.remove("mac");
    std::fs::write(manifest_path(&cut), engram_cypher::json::to_json(&Value::Map(forged))).expect("forge");
    for given in [Some(keys(&sec)), None] {
        match verify_backup_with(&cut, given.as_ref()) {
            Err(BackupError::ManifestMismatch(why)) => assert!(why.contains("no MAC"), "{why}"),
            other => panic!(
                "a cut-short sealed backup whose MAC was removed verified ({}): {other:?}",
                if given.is_some() { "with its keys" } else { "without keys" }
            ),
        }
    }
    let target = r.p("target");
    match restore_with(&cut, &target, None, Some(&keys(&sec))) {
        Err(BackupError::ManifestMismatch(_)) => {}
        other => panic!("a cut-short sealed backup whose MAC was removed was restored: {other:?}"),
    }
    assert!(holds(&target).is_empty(), "the refused restore left {:?}", holds(&target));
}

/// The commands, as an operator runs them: `backup`, `verify-backup` and
/// `restore` take the keys from `--config`, and say what they did with them.
#[test]
fn the_commands_take_the_keys_from_the_configuration() {
    let r = Root::new("cli");
    let sec = config(&r, "live");
    sealed_directory(&sec, &r.p("data"), 3, 3);
    let conf = r.p("keys/engram.toml");
    std::fs::write(
        &conf,
        format!(
            "[auth]\nmode = \"off\"\n\n[keys]\nkeystore = {}\nunlock_file = {}\nallow_colocated_unlock = true\n",
            lit(&r.p("keys/live.keystore")),
            lit(&r.p("keys/live.unlock")),
        ),
    )
    .expect("write");
    let run = |args: &[&std::ffi::OsStr]| {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_engram-server"))
            .args(args)
            .stdin(std::process::Stdio::null())
            .output()
            .expect("run");
        (
            out.status.code(),
            format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)),
        )
    };
    let os = |s: &str| std::ffi::OsString::from(s);
    let (data, bk, target) = (r.p("data"), r.p("backup.wal"), r.p("target"));
    let (code, said) = run(&[
        &os("backup"),
        &os("--data-dir"),
        data.as_os_str(),
        &os("--out"),
        bk.as_os_str(),
        &os("--config"),
        conf.as_os_str(),
    ]);
    assert_eq!(code, Some(0), "{said}");
    assert!(said.contains("authenticated"), "{said}");
    let (code, said) = run(&[&os("verify-backup"), bk.as_os_str()]);
    assert_eq!(code, Some(0), "{said}");
    assert!(said.contains("NOT authenticated"), "a verification without keys did not say so: {said}");
    let (code, said) = run(&[&os("verify-backup"), bk.as_os_str(), &os("--config"), conf.as_os_str()]);
    assert_eq!(code, Some(0), "{said}");
    assert!(said.contains("its manifest is authenticated"), "{said}");
    // Without the keys: refused, nothing written.
    let (code, said) = run(&[&os("restore"), &os("--from"), bk.as_os_str(), &os("--data-dir"), target.as_os_str()]);
    assert_eq!(code, Some(1), "{said}");
    assert!(said.contains("no keys were given"), "{said}");
    assert!(holds(&target).is_empty(), "{:?}", holds(&target));
    // With them: restored, and marked.
    let (code, said) = run(&[
        &os("restore"),
        &os("--from"),
        bk.as_os_str(),
        &os("--data-dir"),
        target.as_os_str(),
        &os("--config"),
        conf.as_os_str(),
    ]);
    assert_eq!(code, Some(0), "{said}");
    assert!(said.contains("marked encrypted at rest"), "{said}");
    assert!(target.join(MARKER).exists());
}

#[test]
fn a_plaintext_directory_backup_says_its_manifest_is_unauthenticated() {
    let r = Root::new("plain");
    let data = r.p("data");
    std::fs::create_dir_all(&data).expect("dir");
    let store = Store::open_wal(&data.join("engram.wal")).expect("a plaintext directory");
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    run(&g, "CREATE (:Item {i: 1})");
    drop(g);
    drop(store);
    backup_with(&data, &r.p("backup.wal"), None).expect("backup");
    let v = verify_backup_with(&r.p("backup.wal"), None).expect("whole");
    assert!(!v.manifest.sealed);
    assert_eq!(v.mac, ManifestMac::Absent, "a manifest written without keys claimed a MAC");
    // Restored, and the command says so first and last.
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_engram-server"))
        .arg("restore")
        .arg("--from")
        .arg(r.p("backup.wal"))
        .arg("--data-dir")
        .arg(r.p("restored"))
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run");
    let said = String::from_utf8_lossy(&out.stdout).into_owned();
    assert_eq!(out.status.code(), Some(0), "{said}{}", String::from_utf8_lossy(&out.stderr));
    let line = said.lines().find(|l| l.contains("restored ")).expect("what it did");
    assert!(line.starts_with("[engram-server] NOTHING AUTHENTICATED THIS BACKUP"), "not said first: {line}");
    assert!(line.contains("can have written it"), "not said last: {line}");
}
