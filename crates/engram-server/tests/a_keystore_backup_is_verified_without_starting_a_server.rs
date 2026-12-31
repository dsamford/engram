#![allow(clippy::disallowed_methods)]
//! A keystore backup is verified, not assumed (security milestone §6.1): the
//! backed-up keystore and its key table are opened with the unlock material
//! and every live key is unwrapped — without a server, without the data. A
//! backup that fails any part of that says so and exits non-zero.

use std::path::{Path, PathBuf};
use std::process::Command;

use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_server::at_rest::{backup_stamp, prepare, verify_backup};
use engram_server::config::{KeySettings, SecurityConfig, UnlockSetting};
use engram_store::{Store, StoredValue};

fn root(tag: &str) -> PathBuf {
    let r = std::env::temp_dir().join(format!("engram-backup-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&r);
    for d in ["conf", "data", "backup"] {
        std::fs::create_dir_all(r.join(d)).expect("dir");
    }
    r
}

fn lit(p: &Path) -> String {
    format!("'{}'", p.display())
}

fn config(r: &Path) -> (SecurityConfig, PathBuf) {
    let path = r.join("conf/engram.toml");
    std::fs::write(
        &path,
        format!(
            // One disk on a test machine: the colocation refusal is tested
            // where it is the subject.
            "[auth]\nmode = \"off\"\n\n[keys]\nkeystore = {}\nunlock_file = {}\nallow_colocated_unlock = true\n",
            lit(&r.join("conf/keystore")),
            lit(&r.join("conf/unlock"))
        ),
    )
    .expect("write config");
    (SecurityConfig::load(&path).expect("loads"), path)
}

fn px(realm: u32) -> KeyPrefix {
    KeyPrefix {
        realm: Realm(realm),
        namespace: Namespace(1),
        kind: Kind::NODE,
        partition: Partition(1),
    }
}

/// A data directory encrypted at rest under the configured keystore, with
/// keys for three realms and the third shredded; the keystore and its table
/// then copied to `backup/`.
fn with_backup(r: &Path) -> (SecurityConfig, PathBuf) {
    let (sec, path) = config(r);
    let d = prepare(&sec, &r.join("data")).expect("prepare");
    let at_rest = d.at_rest.expect("on for a fresh directory");
    let store = Store::with_at_rest(std::sync::Arc::clone(&at_rest));
    for realm in [1, 2, 3] {
        store
            .put(&px(realm), b"k", StoredValue::Plain(b"v".to_vec()))
            .expect("put");
    }
    at_rest.rotate(Realm(1)).expect("rotate");
    at_rest.shred(Realm(3)).expect("shred");
    for f in ["keystore", "keystore.table"] {
        std::fs::copy(r.join("conf").join(f), r.join("backup").join(f)).expect("copy");
    }
    (sec, path)
}

fn server_bin() -> PathBuf {
    let mut p = std::env::current_exe().expect("current exe");
    p.pop();
    if p.ends_with("deps") {
        p.pop();
    }
    p.join(format!("engram-server{}", std::env::consts::EXE_SUFFIX))
}

#[test]
fn a_keystore_backup_is_verified_without_starting_a_server() {
    let r = root("ok");
    let (sec, _) = with_backup(&r);
    let keys = sec.keys.as_ref().expect("keys");
    let report = verify_backup(&r.join("backup/keystore"), keys).expect("verifies");
    // Realms 1 (two generations), 2, and the server's own; realm 3 shredded.
    assert!(report.live >= 3, "{report:?}");
    assert!(report.destroyed >= 1, "the shred left no tombstone: {report:?}");
}

#[test]
fn a_backup_that_does_not_open_says_so() {
    let r = root("bad");
    let (sec, _) = with_backup(&r);
    let keys = sec.keys.as_ref().expect("keys");
    verify_backup(&r.join("backup/keystore"), keys).expect("THE CONTROL: as it was copied");
    // The wrong unlock material.
    std::fs::write(r.join("wrong-unlock"), "00".repeat(32)).expect("write");
    let wrong = KeySettings {
        unlock: UnlockSetting::File(r.join("wrong-unlock")),
        ..keys.clone()
    };
    let e = verify_backup(&r.join("backup/keystore"), &wrong).expect_err("the wrong unlock key verified a backup");
    assert!(e.contains("does not open"), "{e}");
    // The keystore without its table unwraps nothing.
    std::fs::remove_file(r.join("backup/keystore.table")).expect("remove");
    let e = verify_backup(&r.join("backup/keystore"), keys).expect_err("a keystore alone verified");
    assert!(e.contains("key table"), "{e}");
    // A table that is not one this build wrote.
    std::fs::write(r.join("backup/keystore.table"), b"not a key table").expect("write");
    let e = verify_backup(&r.join("backup/keystore"), keys).expect_err("a table that is none verified");
    assert!(e.contains("the key table: "), "refused for something else: {e}");
}

#[test]
fn the_cli_verifies_a_backup_records_it_and_refuses_a_bad_one() {
    let r = root("cli");
    let (sec, path) = with_backup(&r);
    let out = Command::new(server_bin())
        .args(["--config", path.to_str().unwrap(), "--verify-keystore-backup"])
        .arg(r.join("backup/keystore"))
        .output()
        .expect("run");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).starts_with("verified: "));
    let stamp = backup_stamp(&sec.keys.as_ref().expect("keys").keystore);
    assert!(stamp.exists(), "the verification was not recorded beside the live keystore");
    std::fs::remove_file(r.join("backup/keystore.table")).expect("remove");
    let out = Command::new(server_bin())
        .args(["--config", path.to_str().unwrap(), "--verify-keystore-backup"])
        .arg(r.join("backup/keystore"))
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("did NOT verify"));
    let _ = std::fs::remove_dir_all(&r);
}

/// The backup is proven against the LIVE keys (remediation plan M21): a copy
/// taken before a realm was made or a generation rotated recovers less than a
/// restore needs, and does not verify — nor is the verification recorded,
/// so the boot keeps saying no backup has been verified.
#[test]
fn a_backup_missing_a_live_realm_or_epoch_does_not_verify() {
    let r = root("missing");
    let (sec, path) = with_backup(&r);
    let keys = sec.keys.as_ref().expect("keys");
    // Since the backup: realm 2 rotated, realm 4 made.
    {
        let at_rest = prepare(&sec, &r.join("data")).expect("prepare").at_rest.expect("on");
        let store = Store::with_at_rest(std::sync::Arc::clone(&at_rest));
        at_rest.rotate(Realm(2)).expect("rotate");
        store
            .put(&px(4), b"k", StoredValue::Plain(b"v".to_vec()))
            .expect("put");
    }
    let e = verify_backup(&r.join("backup/keystore"), keys).expect_err("a backup missing live keys verified");
    assert!(e.contains("realm 2 epoch 2"), "the refusal names the first key the backup lacks: {e}");
    let stamp = backup_stamp(&keys.keystore);
    let out = Command::new(server_bin())
        .args(["--config", path.to_str().unwrap(), "--verify-keystore-backup"])
        .arg(r.join("backup/keystore"))
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(1), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stderr).contains("did NOT verify"));
    assert!(!stamp.exists(), "a backup that does not cover the live keys was recorded as verified");
    // A backup taken now covers them.
    for f in ["keystore", "keystore.table"] {
        std::fs::copy(r.join("conf").join(f), r.join("backup").join(f)).expect("copy");
    }
    let report = verify_backup(&r.join("backup/keystore"), keys).expect("a backup taken now verifies");
    assert!(report.live >= 5, "{report:?}");
    let _ = std::fs::remove_dir_all(&r);
}

/// The live keystore is not a backup of itself, through the library or the
/// command line, and verifying it records nothing.
#[test]
fn the_live_keystore_is_not_accepted_as_its_own_backup() {
    let r = root("self");
    let (sec, path) = with_backup(&r);
    let keys = sec.keys.as_ref().expect("keys");
    let e = verify_backup(&keys.keystore, keys).expect_err("the live keystore verified as its own backup");
    assert!(e.contains("live keystore"), "{e}");
    let out = Command::new(server_bin())
        .args(["--config", path.to_str().unwrap(), "--verify-keystore-backup"])
        .arg(&keys.keystore)
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(1), "{}", String::from_utf8_lossy(&out.stdout));
    assert!(String::from_utf8_lossy(&out.stderr).contains("live keystore"));
    assert!(!backup_stamp(&keys.keystore).exists(), "the live keystore was recorded as its own backup");
    let _ = std::fs::remove_dir_all(&r);
}

/// Nor is the live key table its own backup. A copy of the keystore kept
/// beside the live one as `keystore.bak` is read with the table beside it —
/// `keystore.table`, the live table — and every live key would be found in
/// it and unwrap to itself. Refused by name, through the library and the
/// command line, and nothing is recorded.
#[test]
fn a_backup_read_with_the_live_key_table_is_not_accepted() {
    let r = root("live-table");
    let (sec, path) = with_backup(&r);
    let keys = sec.keys.as_ref().expect("keys");
    let copy = r.join("conf/keystore.bak");
    std::fs::copy(&keys.keystore, &copy).expect("a copy of the keystore beside it");
    let e = verify_backup(&copy, keys).expect_err("a backup read with the live key table verified");
    assert!(e.contains("live key table"), "{e}");
    let out = Command::new(server_bin())
        .args(["--config", path.to_str().unwrap(), "--verify-keystore-backup"])
        .arg(&copy)
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(1), "{}", String::from_utf8_lossy(&out.stdout));
    assert!(String::from_utf8_lossy(&out.stderr).contains("live key table"));
    assert!(!backup_stamp(&keys.keystore).exists(), "a backup read with the live key table was recorded as verified");
    let _ = std::fs::remove_dir_all(&r);
}

#[path = "../../engram-bao/tests/support/mock.rs"]
mod mock;

/// A realm under a customer-held key: its rows are OpenBao's to unwrap, so
/// the backup is proven by asking OpenBao for each of them, through the key
/// the configuration names — and a key OpenBao refuses is a backup not
/// proven (remediation plan M21).
#[test]
fn verify_backup_proves_customer_held_rows() {
    let bao = mock::MockBao::start(std::time::Duration::from_secs(3600));
    bao.create_key("acme-key");
    let r = root("customer");
    std::fs::write(r.join("conf/bao-token"), "root").expect("token");
    let path = r.join("conf/engram.toml");
    std::fs::write(
        &path,
        format!(
            "[auth]\nmode = \"off\"\n\n[bao]\naddress = \"{}\"\n[bao.auth]\nmethod = \"token\"\ntoken = 'file:{}'\n\n\
             [keys]\nkeystore = {}\nunlock_file = {}\nallow_colocated_unlock = true\n\
             [[keys.tenant]]\nname = \"acme\"\nkey = \"acme-key\"\nrealm = 7\n",
            bao.address(),
            r.join("conf/bao-token").display(),
            lit(&r.join("conf/keystore")),
            lit(&r.join("conf/unlock"))
        ),
    )
    .expect("write config");
    let sec = SecurityConfig::load(&path).expect("loads");
    let keys = sec.keys.as_ref().expect("keys");
    {
        let at_rest = prepare(&sec, &r.join("data")).expect("prepare").at_rest.expect("on");
        let store = Store::with_at_rest(std::sync::Arc::clone(&at_rest));
        let ring = at_rest.ring();
        let acme = ring.custodian_by_name("bao:acme").expect("the customer's key is registered");
        ring.bind_realm(Realm(7), acme);
        for realm in [1, 7] {
            store
                .put(&px(realm), b"k", StoredValue::Plain(b"v".to_vec()))
                .expect("put");
        }
        for f in ["keystore", "keystore.table"] {
            std::fs::copy(r.join("conf").join(f), r.join("backup").join(f)).expect("copy");
        }
    }
    let asked = bao.log().len();
    let report = verify_backup(&r.join("backup/keystore"), keys).expect("a backup of a customer-held realm verifies");
    assert!(report.remote >= 1, "no row was proven through OpenBao: {report:?}");
    assert!(
        bao.log()[asked..].iter().any(|l| l == "POST transit/decrypt/acme-key"),
        "the customer-held rows were not unwrapped through OpenBao: {:?}",
        bao.log()
    );
    bao.deny_key("acme-key", true);
    let e = verify_backup(&r.join("backup/keystore"), keys).expect_err("a row OpenBao refused was proven");
    assert!(e.contains("realm 7"), "the refusal names the realm whose key did not unwrap: {e}");
    let _ = std::fs::remove_dir_all(&r);
}
