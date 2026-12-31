#![allow(clippy::disallowed_methods)]
//! Root rotation and unlock changes are reachable (remediation plan M25; the
//! posture review's "library-only" finding): the keystore's root is rotated
//! by `engram-server keystore rotate-root`, and on a schedule by the server
//! with `[keys] root_rotation_days`; its unlock material is changed by
//! `engram-server keystore change-unlock`, so a departed custodian's share
//! or a leaked unlock file can be retired. Each is on the audit record.
//!
//! Each test runs the shipped binary.

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use engram_audit::{AuditEvent, KeyRingCipher, open_entry};
use engram_crypto::{Custodian, KeyEpoch, KeyId, KeyRow, KeyTable, SystemKeyRng};
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_keystore::{FileKeyTable, Keystore, KeystoreError, SecretRef, UnlockSource};
use engram_server::config::SecurityConfig;
use engram_store::{Store, StoredValue};

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let d = std::env::temp_dir().join(format!("engram-m25-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        for s in ["conf", "data"] {
            std::fs::create_dir_all(d.join(s)).expect("dir");
        }
        Dir(d)
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn lit(p: &Path) -> String {
    format!("'{}'", p.display())
}

/// A configuration with `[keys]` unlocked by a file, and `more` after it.
fn config(d: &Dir, keys: &str, more: &str) -> PathBuf {
    let path = d.p("conf/engram.toml");
    std::fs::write(
        &path,
        format!(
            // One disk on a test machine: the colocation refusal is tested
            // where it is the subject.
            "[auth]\nmode = \"off\"\n\n[keys]\nkeystore = {}\n{keys}\nallow_colocated_unlock = true\n{more}",
            lit(&d.p("conf/keystore")),
        ),
    )
    .expect("write config");
    path
}

fn unlock_file(d: &Dir) -> String {
    format!("unlock_file = {}", lit(&d.p("conf/unlock")))
}

fn px(realm: u32) -> KeyPrefix {
    KeyPrefix {
        realm: Realm(realm),
        namespace: Namespace(1),
        kind: Kind::NODE,
        partition: Partition(1),
    }
}

/// Values in realms 1 and 2 sealed at rest, realm 1 rotated once: key rows
/// for the instance's own realm and both tenants, every one wrapped under the
/// keystore's first root.
fn seed(config: &Path, data: &Path) {
    let sec = SecurityConfig::load(config).expect("loads");
    let ar = engram_server::at_rest::prepare(&sec, data)
        .expect("prepare")
        .at_rest
        .expect("on for a fresh directory");
    let store = Store::open_wal_with(&data.join("engram.wal"), Some(Arc::clone(&ar))).expect("open");
    for realm in [1, 2] {
        store
            .put(&px(realm), b"k", StoredValue::Plain(format!("realm {realm}").into_bytes()))
            .expect("put");
    }
    ar.rotate(Realm(1)).expect("rotate");
    store.put(&px(1), b"after", StoredValue::Plain(b"rotated".to_vec())).expect("put");
}

/// Every value `seed` wrote, read back through the keys `config` names.
fn reads_back(config: &Path, data: &Path) {
    let sec = SecurityConfig::load(config).expect("loads");
    let ar = engram_server::at_rest::prepare(&sec, data).expect("prepare").at_rest.expect("on");
    let store = Store::open_wal_with(&data.join("engram.wal"), Some(ar)).expect("reopen");
    assert_eq!(store.get(&px(1), b"k"), Some(b"realm 1".to_vec()));
    assert_eq!(store.get(&px(1), b"after"), Some(b"rotated".to_vec()));
    assert_eq!(store.get(&px(2), b"k"), Some(b"realm 2".to_vec()));
}

/// Every live key row: its id, its custodian and the root that wrapped it.
fn rows(keystore: &Path) -> Vec<(String, String, u32)> {
    let table = FileKeyTable::open_read_only(&keystore.with_extension("table")).expect("the key table");
    let mut out = Vec::new();
    for realm in table.realms().expect("realms") {
        for id in table.keys(realm).expect("keys") {
            if let Some(KeyRow::Live { wrapped, .. }) = table.get(id).expect("row") {
                out.push((id.to_string(), wrapped.custodian, wrapped.root_epoch));
            }
        }
    }
    out
}

/// The rows of the tenants' realms — not the audit trail's, whose key the
/// first record of a new trail makes.
fn tenants(rows: Vec<(String, String, u32)>) -> Vec<(String, String, u32)> {
    rows.into_iter()
        .filter(|(id, ..)| id.starts_with("realm 1 ") || id.starts_with("realm 2 "))
        .collect()
}

/// The key events on the audit chain beside `data`, opened under the keys
/// `config` names: `(op, epoch)`.
fn key_events(config: &Path, data: &Path) -> Vec<(String, u32)> {
    let sec = SecurityConfig::load(config).expect("loads");
    let ring = engram_server::audit::open_ring(sec.keys.as_ref().expect("keys"), None).expect("the keystore opens");
    let cipher = KeyRingCipher::existing(ring).expect("the audit key is in it");
    let chain = data.with_file_name("data.audit").join("audit.wal");
    let (_, entries, _) = engram_log::Wal::open_anchored(&chain).expect("read the chain");
    entries
        .iter()
        .filter_map(|e| match open_entry(&cipher, e).expect("a record opens under the audit key").event {
            AuditEvent::Key { op, epoch, .. } => Some((op, epoch)),
            _ => None,
        })
        .collect()
}

fn engram(args: &[&std::ffi::OsStr]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_engram-server"))
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("run the binary")
}

fn os(s: &str) -> &std::ffi::OsStr {
    s.as_ref()
}

/// `keystore change-unlock --to TO`, run from `cwd`, over the keystore
/// `config` names.
fn change_unlock(cwd: &Path, config: &Path, data: &Path, to: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_engram-server"))
        .current_dir(cwd)
        .args([os("keystore"), os("change-unlock"), os("--config"), config.as_os_str()])
        .args([os("--data-dir"), data.as_os_str(), os("--to"), os(to)])
        .stdin(Stdio::null())
        .output()
        .expect("run the binary")
}

/// A copy of `from` at `to`, readable by its owner only, as unlock material
/// must be.
fn owner_only_copy(from: &Path, to: &Path) {
    use std::io::Write;
    let bytes = std::fs::read(from).expect("the material");
    let mut f = engram_keystore::create_owner_only(to).expect("a copy");
    f.write_all(&bytes).expect("write the copy");
}

fn said(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr)
}

#[test]
fn a_root_rotation_from_the_cli_rewraps_every_row() {
    let d = Dir::new("rotate-root");
    let config = config(&d, &unlock_file(&d), "");
    let data = d.p("data");
    seed(&config, &data);
    let before = rows(&d.p("conf/keystore"));
    assert!(before.len() >= 3, "{before:?}");
    assert!(before.iter().all(|(_, c, root)| c == "keystore" && *root == 1), "{before:?}");

    let out = engram(&[
        os("keystore"),
        os("rotate-root"),
        os("--config"),
        config.as_os_str(),
        os("--data-dir"),
        data.as_os_str(),
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", said(&out));
    assert!(said(&out).contains("root generation 2"), "{}", said(&out));

    // One root now, the new one, and every row the keystore wraps under it.
    let src = UnlockSource::File(d.p("conf/unlock"));
    let ks = Keystore::open(&d.p("conf/keystore"), &src, None).expect("the keystore opens");
    assert_eq!(ks.root_epochs(), vec![2], "the old root was kept");
    drop(ks);
    let after = rows(&d.p("conf/keystore"));
    let ids = |rows: Vec<(String, String, u32)>| tenants(rows).into_iter().map(|(id, ..)| id).collect::<Vec<_>>();
    assert_eq!(ids(after.clone()), ids(before.clone()), "a root rotation made or lost a tenant key");
    assert!(after.iter().all(|(_, c, root)| c == "keystore" && *root == 2), "a row was left under the old root: {after:?}");
    // What was sealed before opens after: the keys are the same keys.
    reads_back(&config, &data);
    assert!(
        key_events(&config, &data).contains(&("rotate root".to_string(), 2)),
        "the rotation is not on the audit record: {:?}",
        key_events(&config, &data)
    );

    // Refused, and nothing changed, while a server holds the key table.
    {
        let sec = SecurityConfig::load(&config).expect("loads");
        let _held = engram_server::at_rest::prepare(&sec, &data).expect("prepare").at_rest.expect("on");
        let out = engram(&[
            os("keystore"),
            os("rotate-root"),
            os("--config"),
            config.as_os_str(),
            os("--data-dir"),
            data.as_os_str(),
        ]);
        assert_eq!(out.status.code(), Some(1), "{}", said(&out));
        assert!(said(&out).contains("key table"), "the refusal names what is held: {}", said(&out));
    }
    let ks = Keystore::open(&d.p("conf/keystore"), &src, None).expect("the keystore opens");
    assert_eq!(ks.root_epochs(), vec![2], "a refused rotation changed the keystore");
}

/// A key table put back from an older copy has every key's fence closed
/// until a start moves its realms to fresh keys — the audit key's with them.
/// A ceremony before that start is refused before it acts: it would rotate
/// the root, and then find its record could not be sealed, leaving the act
/// done and out of the trail.
#[test]
fn a_ceremony_over_a_restored_key_table_is_refused_before_it_acts() {
    let d = Dir::new("restored");
    let config = config(&d, &unlock_file(&d), "");
    let data = d.p("data");
    seed(&config, &data);
    let rotate = || {
        engram(&[
            os("keystore"),
            os("rotate-root"),
            os("--config"),
            config.as_os_str(),
            os("--data-dir"),
            data.as_os_str(),
        ])
    };
    // The first ceremony puts the audit key in the table, and records itself.
    let out = rotate();
    assert_eq!(out.status.code(), Some(0), "{}", said(&out));
    let table = d.p("conf/keystore.table");
    let copy = std::fs::read(&table).expect("a copy of the key table");
    {
        // The live table moves on after the copy was taken.
        let t = FileKeyTable::open(&table).expect("the key table");
        t.reserve_streams(KeyId::new(Realm(1), KeyEpoch(1)), 1).expect("a fence moved on");
    }
    std::fs::write(&table, &copy).expect("put the older table back");

    let out = rotate();
    let src = UnlockSource::File(d.p("conf/unlock"));
    let ks = Keystore::open(&d.p("conf/keystore"), &src, None).expect("the keystore opens");
    assert_eq!(
        ks.root_epochs(),
        vec![2],
        "a ceremony over a restored key table rotated the root before its record was refused: {}",
        said(&out)
    );
    drop(ks);
    assert_eq!(out.status.code(), Some(1), "{}", said(&out));
    assert!(
        said(&out).contains("restored") && said(&out).to_lowercase().contains("boot the server"),
        "the refusal says why, and what to do: {}",
        said(&out)
    );

    // A start moves the realms to fresh keys; the ceremony then runs, and is
    // on the record.
    let sec = SecurityConfig::load(&config).expect("loads");
    drop(engram_server::audit::open_ring(sec.keys.as_ref().expect("keys"), None).expect("a start"));
    let out = rotate();
    assert_eq!(out.status.code(), Some(0), "{}", said(&out));
    assert!(
        key_events(&config, &data).contains(&("rotate root".to_string(), 3)),
        "the rotation after the start is not on the audit record: {:?}",
        key_events(&config, &data)
    );
}

/// A keystore a build before the refusal made with an empty passphrase:
/// format 1, the passphrase source at the argon2id floor's costs, and one
/// root sealed under the stretch of nothing — what this build refuses to
/// make (engram-keystore's tests build the same file from its format).
const EMPTY_PASSPHRASE_KEYSTORE: &str = "454e4752414d4b530103001c0707070707070707070707070707070700004c00000000020000000100010000000109090909090909090909090927b91da0a9ff4f64139bf725311aeeb3e4a5fae5ac57e447748111919d53ec544f8e669169a30f2101998dcfe4869e23";

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect()
}

/// A keystore made with an empty passphrase, by a build that let one
/// through, is refused at boot by name — and `keystore change-unlock` still
/// opens it, to move it to real unlock material. Its holder is moved off the
/// weak setting, not shut out of every realm under it.
#[test]
fn a_keystore_made_with_an_empty_passphrase_is_moved_off_it_by_a_change_of_unlock() {
    let d = Dir::new("empty-passphrase");
    let keystore = d.p("conf/keystore");
    std::fs::write(&keystore, unhex(EMPTY_PASSPHRASE_KEYSTORE)).expect("the keystore");
    let pass = d.p("conf/passphrase");
    {
        use std::io::Write;
        let mut f = engram_keystore::create_owner_only(&pass).expect("the passphrase file");
        f.write_all(b"\n").expect("an empty passphrase");
    }
    let config = config(&d, &format!("unlock_passphrase = {}", lit(&PathBuf::from(format!("file:{}", pass.display())))), "");

    let sec = SecurityConfig::load(&config).expect("loads");
    let refused = engram_server::audit::open_ring(sec.keys.as_ref().expect("keys"), None)
        .err()
        .expect("a boot opened a keystore with an empty passphrase");
    assert!(
        refused.contains("empty") && refused.contains("change-unlock"),
        "the boot's refusal says why, and how to move off it: {refused}"
    );

    let new = d.p("conf/new-unlock");
    let to = format!("file:{}", new.display());
    let data = d.p("data");
    let out = engram(&[
        os("keystore"),
        os("change-unlock"),
        os("--config"),
        config.as_os_str(),
        os("--data-dir"),
        data.as_os_str(),
        os("--to"),
        os(&to),
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", said(&out));
    let ks = Keystore::open(&keystore, &UnlockSource::File(new), None)
        .expect("the keystore opens with the unlock material it was moved to");
    // The change rotates the root as well: one root, a new one.
    assert_eq!(ks.root_epochs(), vec![2], "the change of unlock did not rotate the root");
}

#[test]
fn changing_to_a_split_unlock_retires_the_old_file() {
    let d = Dir::new("change-unlock");
    let config = config(&d, &unlock_file(&d), "");
    let data = d.p("data");
    seed(&config, &data);
    let old = std::fs::read_to_string(d.p("conf/unlock")).expect("the unlock file");
    std::fs::write(d.p("old-unlock"), &old).expect("a copy of the old material");
    // A second name of the old file: what its blocks hold once the change
    // has retired it (ledger L-2089).
    std::fs::hard_link(d.p("conf/unlock"), d.p("old-unlock-link")).expect("a second name of the unlock file");
    let old_len = std::fs::metadata(d.p("conf/unlock")).expect("the unlock file").len();
    let stamp = engram_server::at_rest::backup_stamp(&d.p("conf/keystore"));
    std::fs::write(&stamp, "1").expect("a verified backup, recorded");
    let rows_before = rows(&d.p("conf/keystore"));

    let share_dir = d.p("ceremony");
    let out = engram(&[
        os("keystore"),
        os("change-unlock"),
        os("--config"),
        config.as_os_str(),
        os("--data-dir"),
        data.as_os_str(),
        os("--to"),
        os("split"),
        os("2/3"),
        os("--share-dir"),
        share_dir.as_os_str(),
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", said(&out));
    let printed = said(&out);
    let shares: Vec<PathBuf> = (1..=3).map(|i| share_dir.join(format!("share-{i}"))).collect();
    for (i, f) in shares.iter().enumerate() {
        let share = std::fs::read_to_string(f).expect("a share file");
        assert!(share.trim().len() >= 60, "share {} holds a share", i + 1);
        assert!(!printed.contains(share.trim()), "share {} reached the ceremony's output", i + 1);
        assert!(printed.contains(&f.display().to_string()), "the ceremony names where each share went: {printed}");
    }
    assert!(!printed.contains(old.trim()), "the old unlock key reached the output");

    // The old file is retired: overwritten with zeros, then gone, and its
    // material opens nothing.
    assert!(!d.p("conf/unlock").exists(), "the old unlock file was left in place");
    let held = std::fs::read(d.p("old-unlock-link")).expect("the second name still reads");
    assert_eq!(held.len() as u64, old_len, "the old unlock file was truncated rather than overwritten");
    assert!(held.iter().all(|b| *b == 0), "the old unlock file was removed without being overwritten with zeros");
    assert!(printed.contains("overwritten with zeros"), "the change does not say it overwrote the old file: {printed}");
    assert!(matches!(
        Keystore::open(&d.p("conf/keystore"), &UnlockSource::File(d.p("old-unlock")), None),
        Err(KeystoreError::WrongSource { .. })
    ));
    let two = UnlockSource::Split(vec![SecretRef::File(shares[0].clone()), SecretRef::File(shares[2].clone())]);
    let ks = Keystore::open(&d.p("conf/keystore"), &two, None).expect("two of the three shares open it");
    // The change rotates the root as well: every row is rewrapped under the
    // new one, and every tenant key is the key it was.
    assert_eq!(ks.root_epochs(), vec![2], "the change of unlock did not rotate the root");
    drop(ks);
    let ids = |rows: Vec<(String, String, u32)>| tenants(rows).into_iter().map(|(id, ..)| id).collect::<Vec<_>>();
    let after = rows(&d.p("conf/keystore"));
    assert_eq!(ids(after.clone()), ids(rows_before), "an unlock change made or lost a tenant key");
    assert!(after.iter().all(|(_, c, root)| c == "keystore" && *root == 2), "a row was left under the old root: {after:?}");
    // A backup taken under the old material no longer opens with the new.
    assert!(!stamp.exists(), "the verified backup's stamp outlived the material it was verified with");

    // Served with the shares, everything opens, and the change is on the
    // audit record.
    let split = config_with_shares(&d, &[&shares[0], &shares[2]]);
    reads_back(&split, &data);
    assert!(
        key_events(&split, &data).iter().any(|(op, _)| op == "change unlock"),
        "the unlock change is not on the audit record: {:?}",
        key_events(&split, &data)
    );
}

/// The configuration `config` writes, unlocked by `shares` instead.
fn config_with_shares(d: &Dir, shares: &[&PathBuf]) -> PathBuf {
    let list = shares.iter().map(|p| format!("'file:{}'", p.display())).collect::<Vec<_>>().join(", ");
    let path = d.p("conf/engram.toml");
    std::fs::write(
        &path,
        format!(
            "[auth]\nmode = \"off\"\n\n[keys]\nkeystore = {}\nunlock_shares = [{list}]\nallow_colocated_unlock = true\n",
            lit(&d.p("conf/keystore")),
        ),
    )
    .expect("write config");
    path
}

#[test]
fn a_scheduled_root_rotation_is_audited() {
    let d = Dir::new("scheduled");
    // The server this boots serves TLS, as a deployment does.
    let config = config(
        &d,
        &format!("{}\nroot_rotation_days = 1", unlock_file(&d)),
        &format!("\n{}", engram_test_tls::pki().tls_section()),
    );
    let data = d.p("data");
    seed(&config, &data);
    // The root was last rotated two days ago, past its one-day period.
    let two_days_ago = engram_server::unix_ms() - 2 * 86_400_000;
    std::fs::write(engram_server::at_rest::root_stamp(&d.p("conf/keystore")), two_days_ago.to_string())
        .expect("the stamp");

    let mut child = Command::new(env!("CARGO_BIN_EXE_engram-server"))
        .arg("127.0.0.1:0")
        .arg("--data-dir")
        .arg(&data)
        .arg("--config")
        .arg(&config)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn the server");
    let (tx, lines) = std::sync::mpsc::channel();
    let err = child.stderr.take().expect("stderr");
    std::thread::spawn(move || {
        for l in BufReader::new(err).lines().map_while(Result::ok) {
            if tx.send(l).is_err() {
                break;
            }
        }
    });
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut seen = Vec::new();
    let rotated = loop {
        match lines.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(l) if l.contains("rotated the keystore's root") => break true,
            Ok(l) => seen.push(l),
            Err(_) => break false,
        }
    };
    let _ = child.kill();
    let _ = child.wait();
    assert!(rotated, "the server never rotated its overdue root:\n{}", seen.join("\n"));

    let src = UnlockSource::File(d.p("conf/unlock"));
    let ks = Keystore::open(&d.p("conf/keystore"), &src, None).expect("the keystore opens");
    assert_eq!(ks.root_epochs(), vec![2]);
    drop(ks);
    assert!(rows(&d.p("conf/keystore")).iter().all(|(_, c, root)| c == "keystore" && *root == 2));
    let stamp = std::fs::read_to_string(engram_server::at_rest::root_stamp(&d.p("conf/keystore"))).expect("the stamp");
    assert!(stamp.trim().parse::<u64>().expect("a time") > two_days_ago, "the schedule's clock did not restart");
    let _ = std::fs::remove_file(data.join(engram_store::dirlock::LOCK_FILE));
    assert!(
        key_events(&config, &data).contains(&("rotate root".to_string(), 2)),
        "the scheduled rotation is not on the audit record: {:?}",
        key_events(&config, &data)
    );
    reads_back(&config, &data);
}

/// `change-unlock` to the old unlock file under another name — relative to
/// where the operator stands, with `./`, through `..`, or read as a
/// passphrase — or to a copy of it, retires nothing: the keystore would be
/// rewritten under the key it has, every copy of the old file would go on
/// opening it, and the old file, removed as retired, could be the one the
/// new setting reads — every realm lost. Each is refused by name before the
/// keystore is touched, and the old file is kept.
#[test]
fn a_change_of_unlock_to_the_old_file_named_another_way_or_copied_is_refused() {
    let d = Dir::new("same-unlock");
    let config = config(&d, &unlock_file(&d), "");
    let data = d.p("data");
    seed(&config, &data);
    let keystore = std::fs::read(d.p("conf/keystore")).expect("the keystore");
    let old = std::fs::read(d.p("conf/unlock")).expect("the unlock file");
    let copy = d.p("copy-of-unlock");
    owner_only_copy(&d.p("conf/unlock"), &copy);
    for (what, cwd, to) in [
        ("a path relative to where it is run", d.p("conf"), "file:unlock".to_string()),
        ("a ./ path", d.p("conf"), "file:./unlock".to_string()),
        ("a path through ..", d.0.clone(), format!("file:{}", d.p("conf/../conf/unlock").display())),
        ("a passphrase read from it", d.p("conf"), "passphrase:file:./unlock".to_string()),
        ("a copy of it", d.0.clone(), format!("file:{}", copy.display())),
    ] {
        let out = change_unlock(&cwd, &config, &data, &to);
        assert_eq!(out.status.code(), Some(1), "{what} was taken for new unlock material: {}", said(&out));
        assert!(said(&out).contains("nothing would be retired"), "{what}: the refusal does not say why: {}", said(&out));
        assert_eq!(std::fs::read(d.p("conf/unlock")).ok().as_ref(), Some(&old), "{what}: the old unlock file was not kept");
        assert_eq!(std::fs::read(d.p("conf/keystore")).expect("the keystore"), keystore, "{what}: the keystore was rewritten");
    }
    assert!(copy.exists(), "a refused change removed the copy");
    reads_back(&config, &data);
}

/// `change-unlock --to file:NEW`, a file that does not exist yet: a new key
/// is written to it, the old unlock file is removed, and the keystore opens
/// with the new file and not with the old key. The change, and the root
/// rotation it makes, are on the audit record.
#[test]
fn changing_to_a_new_unlock_file_retires_the_old_one() {
    let d = Dir::new("new-file");
    let config = config(&d, &unlock_file(&d), "");
    let data = d.p("data");
    seed(&config, &data);
    owner_only_copy(&d.p("conf/unlock"), &d.p("old-unlock"));
    let new = d.p("conf/new-unlock");
    let out = change_unlock(&d.0, &config, &data, &format!("file:{}", new.display()));
    assert_eq!(out.status.code(), Some(0), "{}", said(&out));
    assert!(!d.p("conf/unlock").exists(), "the old unlock file was left in place");
    let ks = Keystore::open(&d.p("conf/keystore"), &UnlockSource::File(new.clone()), None)
        .expect("the keystore opens with the new unlock file");
    drop(ks);
    assert!(
        matches!(
            Keystore::open(&d.p("conf/keystore"), &UnlockSource::File(d.p("old-unlock")), None),
            Err(KeystoreError::WrongUnlockKey)
        ),
        "the old key still opens the keystore"
    );
    let moved = config_with(&d, &format!("unlock_file = {}", lit(&new)));
    reads_back(&moved, &data);
    let events = key_events(&moved, &data);
    assert!(events.iter().any(|(op, _)| op == "change unlock"), "the change is not on the audit record: {events:?}");
    assert!(events.contains(&("rotate root".to_string(), 2)), "the root rotation is not on the audit record: {events:?}");
}

/// The configuration `config` writes, with `unlock` in place of its unlock
/// setting.
fn config_with(d: &Dir, unlock: &str) -> PathBuf {
    config(d, unlock, "")
}

/// A change of unlock retires the old material — and the keystore's copies
/// outlive the live file: the backups an operator is told to keep, or the
/// copy a thief took with a leaked unlock file or a departed custodian's
/// share. Opened with the old material, such a copy must open no row of the
/// live key table, so the ceremony rotates the root too: the live table is
/// rewrapped under a root no copy from before the change holds.
#[test]
fn a_keystore_copied_before_a_change_of_unlock_opens_no_row_of_the_live_table() {
    let d = Dir::new("copied-before");
    let config = config(&d, &unlock_file(&d), "");
    let data = d.p("data");
    seed(&config, &data);
    std::fs::copy(d.p("conf/keystore"), d.p("keystore-backup")).expect("a backup of the keystore");
    owner_only_copy(&d.p("conf/unlock"), &d.p("old-unlock"));
    // Every row's wrapping as it was before the change: none of it may be
    // left anywhere in the live table's file, which is what a copy of the
    // keystore is tried against — not only in what a reader of the table,
    // which applies its appended changes, is shown (L-1777's review).
    let before: Vec<(KeyId, engram_crypto::WrappedKey)> = {
        let table = FileKeyTable::open_read_only(&d.p("conf/keystore.table")).expect("the live key table");
        let mut rows = Vec::new();
        for realm in table.realms().expect("realms") {
            for id in table.keys(realm).expect("keys") {
                if let Some(KeyRow::Live { wrapped, .. }) = table.get(id).expect("row") {
                    rows.push((id, wrapped));
                }
            }
        }
        rows
    };

    let share_dir = d.p("ceremony");
    let out = engram(&[
        os("keystore"),
        os("change-unlock"),
        os("--config"),
        config.as_os_str(),
        os("--data-dir"),
        data.as_os_str(),
        os("--to"),
        os("split"),
        os("2/3"),
        os("--share-dir"),
        share_dir.as_os_str(),
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", said(&out));

    let copy = Keystore::open(&d.p("keystore-backup"), &UnlockSource::File(d.p("old-unlock")), None)
        .expect("the copy opens with the material it was taken under");
    let custodian = copy.custodian(Arc::new(SystemKeyRng::new()));
    let table = FileKeyTable::open_read_only(&d.p("conf/keystore.table")).expect("the live key table");
    for (id, wrapped) in &before {
        assert!(custodian.unwrap(*id, wrapped).is_ok(), "THE CONTROL: the copy does not open {id} as it was before the change");
    }
    let mut live = 0;
    for realm in table.realms().expect("realms") {
        for id in table.keys(realm).expect("keys") {
            if let Some(KeyRow::Live { wrapped, .. }) = table.get(id).expect("row") {
                live += 1;
                assert!(
                    custodian.unwrap(id, &wrapped).is_err(),
                    "{id} of the live key table unwraps under a keystore copied before the change of unlock, opened with the old material"
                );
            }
        }
    }
    assert!(live >= 3, "the live table holds no rows to try");
    let file = std::fs::read(d.p("conf/keystore.table")).expect("the live key table's file");
    let left = before.iter().filter(|(_, row)| file.windows(row.bytes.len()).any(|w| w == row.bytes.as_slice())).count();
    assert_eq!(
        left,
        0,
        "the live key table's file still holds {left} of {} rows as they were wrapped before the change of unlock, \
         which a keystore copied before it opens with the old material",
        before.len()
    );
}

/// Changing the unlock is how unlock material on the data's filesystem is
/// moved off it (remediation plan L-1405): `change-unlock --data-dir DATA`
/// opens a keystore whose unlock file is on the data's filesystem — which
/// every other command, and a boot, refuses — once the new material it moves
/// to passes the check the old one fails, and the keystore then opens with
/// the new material beside no data. New material that is itself on the
/// data's filesystem is refused by name, before anything is written, as
/// before. Run only where the test machine has a second filesystem.
#[test]
fn a_change_of_unlock_moves_colocated_material_off_the_datas_filesystem() {
    let away = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("engram-m25-away-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&away);
    std::fs::create_dir_all(&away).expect("dir");
    let d = Dir::new("colocated");
    if engram_keystore::same_filesystem(&d.0, &away).unwrap_or(true) {
        eprintln!("skipped: {} and {} are on one filesystem", d.0.display(), away.display());
        let _ = std::fs::remove_dir_all(&away);
        return;
    }
    let data = d.p("data");
    // Made while the weakened default allowed the unlock file beside the data.
    seed(&config(&d, &unlock_file(&d), ""), &data);
    // The configuration as the operator has it now: the weakened default gone.
    let strict = d.p("conf/strict.toml");
    std::fs::write(
        &strict,
        format!("[auth]\nmode = \"off\"\n\n[keys]\nkeystore = {}\n{}\n", lit(&d.p("conf/keystore")), unlock_file(&d)),
    )
    .expect("write config");
    let keystore = d.p("conf/keystore");
    let before = std::fs::read(&keystore).expect("the keystore");

    // The control: every other command refuses the keystore, its unlock file
    // on the data's filesystem.
    let out = engram(&[os("keystore"), os("rotate-root"), os("--config"), strict.as_os_str(), os("--data-dir"), data.as_os_str()]);
    assert_eq!(out.status.code(), Some(1), "rotate-root opened unlock material beside the data: {}", said(&out));
    assert!(said(&out).contains("same filesystem as the data"), "{}", said(&out));

    // New material on the data's filesystem: refused by name, nothing written.
    let beside = d.p("conf/new-unlock");
    let out = change_unlock(&d.0, &strict, &data, &format!("file:{}", beside.display()));
    assert_eq!(out.status.code(), Some(1), "a change of unlock to material beside the data was made: {}", said(&out));
    let refused = said(&out);
    assert!(
        refused.contains(&beside.display().to_string()) && refused.contains("same filesystem as the data"),
        "the refusal does not name the new material beside the data: {refused}"
    );
    assert!(!beside.exists(), "a refused change wrote new unlock material beside the data");
    assert_eq!(std::fs::read(&keystore).expect("the keystore"), before, "a refused change rewrote the keystore");

    // New material on another filesystem: the change is made, and the
    // keystore opens with it, beside no data.
    let moved_to = away.join("unlock");
    let out = change_unlock(&d.0, &strict, &data, &format!("file:{}", moved_to.display()));
    assert_eq!(
        out.status.code(),
        Some(0),
        "change-unlock refused to move unlock material off the data's filesystem: {}",
        said(&out)
    );
    Keystore::open(&keystore, &UnlockSource::File(moved_to.clone()), Some(&data))
        .expect("the keystore opens with the new material, which is beside no data");
    assert!(!d.p("conf/unlock").exists(), "the old unlock file, beside the data, was left in place");
    drop(d);
    let _ = std::fs::remove_dir_all(&away);
}

/// `change-unlock --to split` skips the old material's place as a change to
/// a source does (remediation plan L-1405), so the shares it writes are
/// judged where they are written: a `--share-dir` on the data's filesystem
/// is refused by name, before the keystore is opened, and nothing is written
/// — the owner's rule is that the old check is skipped only when the new
/// material passes it, and before this check a split change wrote its shares
/// beside the data unchecked.
#[test]
fn a_change_of_unlock_to_shares_written_beside_the_data_is_refused() {
    let d = Dir::new("split-beside");
    let data = d.p("data");
    seed(&config(&d, &unlock_file(&d), ""), &data);
    let strict = d.p("conf/strict.toml");
    std::fs::write(
        &strict,
        format!("[auth]\nmode = \"off\"\n\n[keys]\nkeystore = {}\n{}\n", lit(&d.p("conf/keystore")), unlock_file(&d)),
    )
    .expect("write config");
    let keystore = d.p("conf/keystore");
    let before = std::fs::read(&keystore).expect("the keystore");
    let share_dir = d.p("ceremony");
    let out = engram(&[
        os("keystore"),
        os("change-unlock"),
        os("--config"),
        strict.as_os_str(),
        os("--data-dir"),
        data.as_os_str(),
        os("--to"),
        os("split"),
        os("2/3"),
        os("--share-dir"),
        share_dir.as_os_str(),
    ]);
    assert_eq!(out.status.code(), Some(1), "a change of unlock wrote its shares beside the data: {}", said(&out));
    let refused = said(&out);
    assert!(
        refused.contains("same filesystem as the data") && refused.contains("share-1"),
        "the refusal does not name the shares beside the data: {refused}"
    );
    assert!(!share_dir.join("share-1").exists(), "a refused change wrote a share");
    assert_eq!(std::fs::read(&keystore).expect("the keystore"), before, "a refused change rewrote the keystore");
}
