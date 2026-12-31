#![allow(clippy::disallowed_methods)] // Files and processes of the test's own.
//! WHAT A PAGED BACKUP'S MANIFEST SAYS OF IT IS TOLD WITHOUT A KEY, A SEGMENT OR ITS LOG, for
//! as many backups as are named, a line each. An exit code of its own says that one of them
//! lacks records below the head it was cut at, and every line that it verified nothing.
//!
//! `verify-backup` of such a directory verifies it: every block of its segments, its log and,
//! with its keys, its manifest and what is sealed under them; a key that could not be asked for
//! is counted. Neither changes a byte of the backup.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;

use engram_crypto::{Custodian, KeyError, KeyId, KeyMaterial, LocalCustodian, SystemKeyRng, WrappedKey};
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_log::Wal;
use engram_server::at_rest::prepare;
use engram_server::config::SecurityConfig;
use engram_server::paged_backup::{
    INCOMPLETE, MANIFEST, PagedBackupOptions, PagedManifest, SEGMENTS, WAL, backup_paged,
};
use engram_store::{AtRest, Store, StoredValue};

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let d = std::env::temp_dir().join(format!("engram-figures-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("a directory");
        Dir(d)
    }

    fn at(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The exit code, and what was printed.
fn run(args: &[&OsStr]) -> (Option<i32>, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_engram-server"))
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("it runs");
    (out.status.code(), format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)))
}

fn figures(dirs: &[&Path]) -> (Option<i32>, String) {
    let mut args = vec![OsStr::new("verify-backup")];
    args.extend(dirs.iter().map(|d| d.as_os_str()));
    args.push(OsStr::new("--figures"));
    run(&args)
}

fn verified(dir: &Path, more: &[&OsStr]) -> (Option<i32>, String) {
    let mut args = vec![OsStr::new("verify-backup"), dir.as_os_str()];
    args.extend(more);
    run(&args)
}

/// A backup at `to` of a store at `dir`: rows of each of `realms` in a segment, and ten more
/// in the log alone.
fn backed_up(dir: &Path, to: &Path, keys: Option<&Arc<AtRest>>, realms: &[u32]) -> PagedManifest {
    std::fs::create_dir_all(dir).expect("the store's directory");
    let wal = dir.join(WAL);
    let (store, cache) = Store::open_paged_dir_with_wal_with(dir, 8 << 20, &wal, keys.cloned()).expect("open");
    let write = |from: u64| {
        for realm in realms {
            let graph =
                KeyPrefix { realm: Realm(*realm), namespace: Namespace(1), kind: Kind::NODE, partition: Partition(1) };
            for i in from..from + 10 {
                store.put(&graph, &i.to_be_bytes(), StoredValue::Plain(format!("crate {i}").into_bytes())).expect("put");
            }
        }
    };
    write(0);
    store.seal();
    let (_, below) = store.spill_sealed_into_reporting(dir, &cache).expect("spill");
    store.checkpoint_wal(below.expect("a boundary")).expect("checkpoint");
    write(10);
    let options = PagedBackupOptions {
        paged_dir: dir,
        wal_path: &wal,
        at_rest: keys.cloned(),
        read_bytes_per_sec: 0,
        after_cut: None,
        stop: None,
    };
    backup_paged(&store, to, &options).expect("backed up")
}

/// Every file under `dir`, and what it holds.
fn all_of(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut held = BTreeMap::new();
    for entry in std::fs::read_dir(dir).expect("the directory").flatten() {
        let path = entry.path();
        if path.is_dir() {
            held.extend(all_of(&path));
        } else {
            held.insert(path.clone(), std::fs::read(&path).expect("read"));
        }
    }
    held
}

fn copied(from: &Path, to: &Path) {
    for (path, bytes) in all_of(from) {
        let to = to.join(path.strip_prefix(from).expect("under it"));
        std::fs::create_dir_all(to.parent().expect("a parent")).expect("the directory");
        std::fs::write(to, bytes).expect("write");
    }
}

fn written(dir: &Path, m: &PagedManifest) {
    std::fs::write(dir.join(MANIFEST), serde_json::to_vec(m).expect("json")).expect("the manifest");
}

/// `sound`'s backup without the last three records of its log: its manifest and its log agree.
fn cut_short(sound: &Path, to: &Path, m: &PagedManifest) -> PagedManifest {
    copied(sound, to);
    let (anchor, mut entries) = Wal::read(&sound.join(WAL)).expect("read the log");
    entries.truncate(entries.len() - 3);
    std::fs::remove_file(to.join(WAL)).expect("remove");
    let (_, mut log) = Wal::open(&to.join(WAL)).expect("a log");
    log.rotate(anchor, &entries).expect("written");
    let last = entries.last().expect("some are left");
    let short = PagedManifest {
        wal_entries: entries.len() as u64,
        wal_last_seq: Some(last.seq),
        wal_last_commit_ts: Some(last.header.commit_ts),
        wal_head: last.hash.iter().map(|b| format!("{b:02x}")).collect(),
        ..m.clone()
    };
    written(to, &short);
    short
}

/// A manifest as 0.3.1 writes one, of a sealed store, with nothing beside it: neither a segment
/// nor a log is there to be read, and there are no keys.
fn of_0_3_1(dir: &Path, entries: u64, last: u64) {
    std::fs::create_dir_all(dir).expect("the directory");
    let hash = "00".repeat(32);
    let text = format!(
        r#"{{
  "format": "engram-backup-paged-1",
  "engram": "0.3.1",
  "segments": [
    {{"name": "seg-0000000001.seg", "seq": 1, "newest_commit": 90, "bytes": 4096, "blake3": "{hash}"}},
    {{"name": "seg-0000000002.seg", "seq": 2, "newest_commit": 95, "bytes": 1000, "blake3": "{hash}"}}
  ],
  "wal_first_seq": 100,
  "wal_prev_hash": "{hash}",
  "wal_entries": {entries},
  "wal_last_seq": {last},
  "wal_last_commit_ts": {last},
  "wal_head": "{hash}",
  "head_seq": 150,
  "sealed": true,
  "history_floor": 0,
  "base_backup": null,
  "mac": "{hash}"
}}"#
    );
    std::fs::write(dir.join(MANIFEST), text).expect("the manifest");
}

#[test]
fn each_backup_says_what_it_holds_and_one_that_lacks_records_has_an_exit_code_of_its_own() {
    let root = Dir::new("told");
    let sound = root.at("sound");
    let m = backed_up(&root.at("store"), &sound, None, &[1]);
    assert!(m.wal_entries > 3 && m.wal_first_seq + m.wal_entries == m.head_seq, "the premise: {m:?}");
    let (short, stopped, empty, file) = (root.at("short"), root.at("stopped"), root.at("empty"), root.at("file"));
    let of_short = cut_short(&sound, &short, &m);
    copied(&sound, &stopped);
    std::fs::write(stopped.join(INCOMPLETE), "a backup is being written here\n").expect("the mark");
    std::fs::create_dir_all(&empty).expect("the directory");
    std::fs::write(&file, "no directory").expect("the file");
    let (old, old_short, odd) = (root.at("old"), root.at("old-short"), root.at("odd"));
    of_0_3_1(&old, 50, 149);
    of_0_3_1(&old_short, 38, 137);
    of_0_3_1(&odd, 60, 159);
    let before = all_of(&root.0);

    let bytes: u64 = m.segments.iter().map(|s| s.bytes).sum();
    let line = |m: &PagedManifest| {
        format!(
            "{} segment(s) of {bytes} bytes, wal_first_seq {}, wal_entries {}, head_seq {}, last whole commit {}: ",
            m.segments.len(),
            m.wal_first_seq,
            m.wal_entries,
            m.head_seq,
            m.wal_last_commit_ts.expect("it holds records"),
        )
    };
    let whole = "the log is whole up to the head. NOT VERIFIED";
    let missing = |n: u64| format!("{n} record(s) are missing below the head. NOT VERIFIED");
    let cases: Vec<(&Path, i32, Vec<String>)> = vec![
        (sound.as_path(), 0, vec!["manifest dated 2".into(), line(&m) + whole]),
        (short.as_path(), 3, vec![line(&of_short) + &missing(3)]),
        (stopped.as_path(), 1, vec!["NO FIGURES".into(), "stopped before its end".into()]),
        (empty.as_path(), 1, vec!["NO FIGURES".into(), "no paged backup".into()]),
        (file.as_path(), 1, vec!["NO FIGURES".into(), "no directory is there".into()]),
        (
            old.as_path(),
            0,
            vec![format!(
                "2 segment(s) of 5096 bytes, wal_first_seq 100, wal_entries 50, head_seq 150, last whole commit 149: {whole}"
            )],
        ),
        (old_short.as_path(), 3, vec![missing(12)]),
        (odd.as_path(), 1, vec!["NO FIGURES".into(), "do not agree".into()]),
    ];
    for (dir, code, says) in &cases {
        let (exited, said) = figures(&[*dir]);
        for s in says {
            assert!(said.contains(s.as_str()), "{}: `{s}` is not said: {said}", dir.display());
        }
        assert_eq!(exited, Some(*code), "the exit code of {}: {said}", dir.display());
        assert!(said.contains("no MAC was checked"), "what was not looked at goes unsaid: {said}");
    }

    assert_eq!(figures(&[&short, &sound]).0, Some(3), "a sound backup after a short one hides it");
    assert_eq!(figures(&[&sound, &old]).0, Some(0));
    assert_eq!(figures(&[&empty, &sound]).0, Some(1));

    // All in one call: a line each, in their order, and one that lacks records is told by the
    // code wherever it stands.
    let dirs: Vec<&Path> = cases.iter().map(|(dir, ..)| *dir).collect();
    let (exited, said) = figures(&dirs);
    let lines: Vec<&str> = said.lines().collect();
    assert_eq!(lines.len(), dirs.len() + 1, "{said}");
    for (dir, line) in dirs.iter().zip(&lines) {
        let given = dir.display().to_string();
        assert!(line.starts_with(&format!("{given}: ")), "{line}");
        let root = root.0.display().to_string();
        assert_eq!(line.matches(root.as_str()).count(), 1, "a path is said that nobody gave: {line}");
    }
    assert_eq!(exited, Some(3), "{said}");

    // What verifies takes one, and what verifies nothing takes no keys.
    for args in [
        vec![OsStr::new("verify-backup"), sound.as_os_str(), short.as_os_str()],
        vec![OsStr::new("verify-backup"), sound.as_os_str(), OsStr::new("--figures"), OsStr::new("--data-dir"), old.as_os_str()],
    ] {
        let (exited, said) = run(&args);
        assert_eq!(exited, Some(2), "{args:?}: {said}");
    }
    assert!(all_of(&root.0) == before, "a file was changed, made or taken away");
}

#[test]
fn a_backup_of_a_paged_store_is_verified_by_the_command_and_its_figures_are_not_that() {
    let root = Dir::new("verified");
    let sound = root.at("sound");
    let m = backed_up(&root.at("store"), &sound, None, &[1]);
    let (short, stopped, empty, damaged) = (root.at("short"), root.at("stopped"), root.at("empty"), root.at("damaged"));
    let of_short = cut_short(&sound, &short, &m);
    copied(&sound, &stopped);
    std::fs::write(stopped.join(INCOMPLETE), "a backup is being written here\n").expect("the mark");
    std::fs::create_dir_all(&empty).expect("the directory");
    copied(&sound, &damaged);
    let segment = damaged.join(SEGMENTS).join(&m.segments[0].name);
    let mut bytes = std::fs::read(&segment).expect("read");
    let middle = bytes.len() / 2;
    bytes[middle] ^= 0x5a;
    std::fs::write(&segment, bytes).expect("damaged");
    let before = all_of(&root.0);

    let (code, said) = verified(&sound, &[]);
    assert_eq!(code, Some(0), "{said}");
    let upto = format!("{} log record(s) from sequence {} up to the head at {}", m.wal_entries, m.wal_first_seq, m.head_seq);
    assert!(said.contains("is whole") && said.contains(&upto), "{said}");
    assert!(said.contains("NOT authenticated"), "a backup in the clear is said to be proved: {said}");
    let whole_to = format!("whole as of commit {}", of_short.wal_last_commit_ts.expect("it holds records"));
    for (dir, says) in [
        (&short, whole_to.as_str()),
        (&stopped, "stopped before it finished"),
        (&empty, "no paged backup"),
        (&damaged, "refused"),
    ] {
        let (code, said) = verified(dir, &[]);
        assert_eq!(code, Some(1), "{}: {said}", dir.display());
        assert!(said.contains(says), "{}: {said}", dir.display());
    }
    // The damage is in a segment, which the figures say nothing of, and say so.
    let (code, said) = figures(&[&damaged]);
    assert_eq!(code, Some(0), "{said}");
    assert!(said.lines().next().is_some_and(|line| line.ends_with("NOT VERIFIED")), "the figures pass for a verification: {said}");
    assert!(all_of(&root.0) == before, "a file was changed, made or taken away");
}

/// A key manager the configuration doesn't name.
struct Elsewhere(LocalCustodian);

impl Custodian for Elsewhere {
    fn name(&self) -> &str {
        "elsewhere"
    }
    fn root_epoch(&self) -> u32 {
        self.0.root_epoch()
    }
    fn wrap(&self, id: KeyId, material: &KeyMaterial) -> Result<WrappedKey, KeyError> {
        self.0.wrap(id, material).map(|w| WrappedKey { custodian: "elsewhere".into(), ..w })
    }
    fn unwrap(&self, id: KeyId, wrapped: &WrappedKey) -> Result<KeyMaterial, KeyError> {
        self.0.unwrap(id, wrapped)
    }
}

#[test]
fn a_sealed_one_is_verified_with_its_keys_and_a_key_that_is_away_is_counted() {
    let root = Dir::new("sealed");
    std::fs::create_dir_all(root.at("keys")).expect("the keys' directory");
    let configured = |name: &str| {
        let lit = |what: &str| format!("'{}'", root.at("keys").join(format!("{name}.{what}")).display());
        let text = format!(
            "[auth]\nmode = \"off\"\n\n[keys]\nkeystore = {}\nunlock_file = {}\nallow_colocated_unlock = true\n",
            lit("keystore"),
            lit("unlock"),
        );
        let conf = root.at("keys").join(format!("{name}.toml"));
        std::fs::write(&conf, text).expect("the configuration");
        (SecurityConfig::load(&conf).expect("it loads"), conf)
    };
    let (near, away) = (root.at("near"), root.at("away"));
    let ((near_sec, near_conf), (away_sec, away_conf)) = (configured("near"), configured("away"));
    {
        let store = root.at("store");
        std::fs::create_dir_all(&store).expect("the store's directory");
        let keys = prepare(&near_sec, &store).expect("its keys").at_rest.expect("on");
        backed_up(&store, &near, Some(&keys), &[1]);
    }
    {
        let store = root.at("another");
        std::fs::create_dir_all(&store).expect("the store's directory");
        let keys = prepare(&away_sec, &store).expect("its keys").at_rest.expect("on");
        let far: Arc<dyn Custodian> =
            Arc::new(Elsewhere(LocalCustodian::new(vec![(1, [7; 32])], Arc::new(SystemKeyRng::new()))));
        keys.ring().register(Arc::clone(&far));
        keys.ring().bind_realm(Realm(7), far);
        backed_up(&store, &away, Some(&keys), &[1, 7]);
    }

    let (code, said) = verified(&near, &[OsStr::new("--config"), near_conf.as_os_str()]);
    assert_eq!(code, Some(0), "{said}");
    assert!(said.contains("its manifest is authenticated") && !said.contains("NOT CHECKED"), "{said}");
    let (code, said) = verified(&away, &[OsStr::new("--config"), away_conf.as_os_str()]);
    assert_eq!(code, Some(5), "{said}");
    assert!(said.contains("NOT CHECKED: 1 of the key generations"), "a key nobody could ask for goes unsaid: {said}");

    for dir in [&near, &away] {
        let (code, said) = verified(dir, &[]);
        assert_eq!(code, Some(1), "{said}");
        assert!(said.contains("no keys were given"), "{said}");
        let (code, said) = figures(&[dir]);
        assert_eq!(code, Some(0), "the figures ask for no key: {said}");
    }
}
