#![allow(clippy::disallowed_methods)] // Files and directories of the test's own.
//! KEYS GIVEN TO A RESTORE ARE FOR AN ENCRYPTED BACKUP: one in the clear is refused,
//! nothing written, and taken only where `--accept-unproved` says so. Without keys it
//! is restored with its notice, as an encrypted one is with its keys. `verify-backup`
//! given keys says of one in the clear that it is not proved, with an exit status of
//! its own. The commands as an operator runs them, for a log's backup and for a paged
//! store's.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_server::at_rest::{MARKER, prepare};
use engram_server::backup::backup_with;
use engram_server::config::SecurityConfig;
use engram_server::paged_backup::{PagedBackupOptions, backup_paged};
use engram_store::{AtRest, Store, StoredValue};

#[path = "../../engram-bao/tests/support/mock.rs"]
mod mock;

struct Root(PathBuf);

impl Root {
    fn new(tag: &str) -> Root {
        let r = std::env::temp_dir().join(format!("engram-unproved-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&r);
        std::fs::create_dir_all(r.join("keys")).expect("dir");
        let lit = |name: &str| format!("'{}'", r.join("keys").join(name).display());
        let text = format!(
            "[auth]\nmode = \"off\"\n\n[keys]\nkeystore = {}\nunlock_file = {}\nallow_colocated_unlock = true\n",
            lit("live.keystore"),
            lit("live.unlock"),
        );
        std::fs::write(r.join("keys/engram.toml"), text).expect("the configuration");
        Root(r)
    }

    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }

    fn config(&self) -> PathBuf {
        self.p("keys/engram.toml")
    }

    /// Tenant 7's keys under one of its own, `their-key`, in the key manager `bao`.
    fn a_tenant_holds_its_key(&self, bao: &mock::MockBao) {
        std::fs::write(self.p("keys/token"), "root").expect("the token");
        let mut text = std::fs::read_to_string(self.config()).expect("the configuration");
        text.push_str(&format!(
            "[[keys.tenant]]\nname = \"seventh\"\nkey = \"their-key\"\nrealm = 7\n\n\
             [bao]\naddress = \"{}\"\n[bao.auth]\nmethod = \"token\"\ntoken = 'file:{}'\n",
            bao.address(),
            self.p("keys/token").display(),
        ));
        std::fs::write(self.config(), text).expect("the configuration");
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Five rows of each of `tenants`.
fn write(store: &Store, tenants: &[u32]) {
    for tenant in tenants {
        let graph = KeyPrefix { realm: Realm(*tenant), namespace: Namespace(1), kind: Kind::NODE, partition: Partition(1) };
        for i in 0..5u64 {
            store.put(&graph, &i.to_be_bytes(), StoredValue::Plain(format!("crate {i}").into_bytes())).expect("put");
        }
    }
}

/// A log's backup and a paged store's, both of an encrypted store or both of one in the
/// clear: each with the flag that names where it is restored to.
fn backups(r: &Root, sealed: bool) -> [(PathBuf, &'static str); 2] {
    let sec = SecurityConfig::load(&r.config()).expect("it loads");
    // The boot that makes the keys marks its directory encrypted: another than the
    // store's, where that is in the clear.
    let boot = prepare(&sec, &r.p(if sealed { "data" } else { "other" })).expect("the first boot");
    let at_rest: Option<Arc<AtRest>> = boot.at_rest.filter(|_| sealed);
    // A tenant that holds its own key, where the configuration names one, writes too.
    let theirs = at_rest.as_ref().and_then(|a| a.ring().custodian_by_name("bao:seventh"));
    let tenants: &[u32] = if theirs.is_some() { &[1, 7] } else { &[1] };
    if let (Some(a), Some(theirs)) = (&at_rest, theirs) {
        a.ring().bind_realm(Realm(7), theirs);
    }
    let (log, paged) = (r.p("log.wal"), r.p("paged-backup"));
    {
        let dir = r.p("data");
        std::fs::create_dir_all(&dir).expect("dir");
        let store = Store::open_wal_with(&dir.join("engram.wal"), at_rest.clone()).expect("open");
        write(&store, tenants);
        drop(store);
        backup_with(&dir, &log, sec.keys.as_ref().filter(|_| sealed)).expect("a log's backup");
    }
    let (dir, wal) = (r.p("store"), r.p("store/engram.wal"));
    std::fs::create_dir_all(&dir).expect("dir");
    let (store, _cache) = Store::open_paged_dir_with_wal_with(&dir, 8 << 20, &wal, at_rest.clone()).expect("open");
    write(&store, tenants);
    let options =
        PagedBackupOptions { paged_dir: &dir, wal_path: &wal, at_rest, read_bytes_per_sec: 0, after_cut: None, stop: None };
    assert_eq!(backup_paged(&store, &paged, &options).expect("a paged store's backup").sealed, sealed);
    [(log, "--data-dir"), (paged, "--paged-dir")]
}

/// The server's binary with `args`: its exit status, and what it said.
fn engram(args: &[&Path]) -> (Option<i32>, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_engram-server"))
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run");
    (out.status.code(), format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)))
}

/// `restore` of `from` into `to`, with `more` after it.
fn restore(from: &Path, into: &str, to: &Path, more: &[&Path]) -> (Option<i32>, String) {
    let args = [Path::new("restore"), Path::new("--from"), from, Path::new(into), to];
    engram(&[&args[..], more].concat())
}

const ACCEPT: &str = "--accept-unproved";
const NOTICE: &str = "[engram-server] NOTHING AUTHENTICATED THIS BACKUP: restored";

#[test]
fn a_backup_in_the_clear_is_refused_where_keys_are_given_and_nothing_is_written() {
    let r = Root::new("refused");
    let config = r.config();
    for (from, into) in backups(&r, false) {
        // Absent, and there and empty.
        for made in [false, true] {
            let to = r.p(&format!("target{into}-{made}"));
            if made {
                std::fs::create_dir_all(&to).expect("dir");
            }
            let (code, said) = restore(&from, into, &to, &[Path::new("--config"), config.as_path()]);
            assert_eq!(code, Some(1), "{into}: restored under keys that prove nothing of it: {said}");
            assert!(said.contains("is in the clear, and keys were given"), "{into}: what it met: {said}");
            assert!(said.contains("not be the backup that was taken"), "{into}: what it may mean: {said}");
            assert!(said.contains(ACCEPT), "{into}: the way out: {said}");
            assert_eq!(to.exists(), made, "{into}: the target was touched");
            assert!(!made || std::fs::read_dir(&to).expect("read").next().is_none(), "{into}: something was written");
            assert!(!r.p(&format!("target{into}-{made}.restoring")).exists(), "{into}: a stage was left");
        }
    }
}

#[test]
fn keys_found_beside_the_new_directory_are_given_too() {
    let r = Root::new("beside");
    let [(from, into), _] = backups(&r, false);
    let to = r.p("target");
    // As a server without `[keys]` keeps them beside its directory.
    let keys = engram_server::at_rest::default_keys(&to);
    std::fs::create_dir_all(keys.keystore.parent().expect("a directory")).expect("dir");
    std::fs::copy(r.p("keys/live.keystore"), &keys.keystore).expect("a keystore");
    let (code, said) = restore(&from, into, &to, &[]);
    assert_eq!(code, Some(1), "restored beside keys that prove nothing of it: {said}");
    assert!(said.contains(ACCEPT) && !to.exists(), "{said}");
}

#[test]
fn a_backup_in_the_clear_is_taken_where_the_flag_says_so_and_is_said_to_be_unproved() {
    let r = Root::new("accepted");
    let config = r.config();
    for (from, into) in backups(&r, false) {
        let to = r.p(&format!("target{into}"));
        let (code, said) = restore(&from, into, &to, &[Path::new("--config"), config.as_path(), Path::new(ACCEPT)]);
        assert_eq!(code, Some(0), "{into}: {said}");
        assert!(said.lines().any(|l| l.starts_with(NOTICE) && l.contains("can have written it")), "{into}: {said}");
        assert!(to.join("engram.wal").exists() && !to.join(MARKER).exists(), "{into}: {said}");
    }
}

#[test]
fn a_backup_in_the_clear_is_restored_without_keys_as_ever() {
    let r = Root::new("without");
    for (from, into) in backups(&r, false) {
        // The flag changes nothing where no keys are given.
        for (name, more) in [("plain", &[][..]), ("accepted", &[Path::new(ACCEPT)][..])] {
            let to = r.p(&format!("target{into}-{name}"));
            let (code, said) = restore(&from, into, &to, more);
            assert_eq!(code, Some(0), "{into}, {name}: {said}");
            assert!(said.lines().any(|l| l.starts_with(NOTICE) && l.contains("can have written it")), "{into}, {name}: {said}");
            assert!(to.join("engram.wal").exists(), "{into}, {name}: {said}");
        }
    }
}

#[test]
fn an_encrypted_backup_is_restored_with_its_keys_as_ever() {
    let r = Root::new("sealed");
    let config = r.config();
    for (from, into) in backups(&r, true) {
        for (name, more) in [("plain", &[][..]), ("accepted", &[Path::new(ACCEPT)][..])] {
            let to = r.p(&format!("target{into}-{name}"));
            let (code, said) = restore(&from, into, &to, &[&[Path::new("--config"), config.as_path()][..], more].concat());
            assert_eq!(code, Some(0), "{into}, {name}: {said}");
            assert!(said.contains("its manifest is authenticated") && !said.contains("NOTHING AUTHENTICATED"), "{into}, {name}: {said}");
            assert!(to.join(MARKER).exists(), "{into}, {name}: not marked encrypted: {said}");
        }
        // The flag is for one in the clear: an encrypted one is asked for its keys all the same.
        let to = r.p(&format!("target{into}-keyless"));
        let (code, said) = restore(&from, into, &to, &[Path::new(ACCEPT)]);
        assert_eq!(code, Some(1), "{into}: an encrypted backup was taken without its keys: {said}");
        assert!(!to.exists(), "{into}: {said}");
    }
}

#[test]
fn a_verification_given_keys_says_that_one_in_the_clear_is_not_proved() {
    for sealed in [false, true] {
        let r = Root::new(&format!("verified-{sealed}"));
        let config = r.config();
        for (from, into) in backups(&r, sealed) {
            let verify = Path::new("verify-backup");
            let (code, said) = engram(&[verify, from.as_path(), Path::new("--config"), config.as_path()]);
            let unproved =
                |said: &str| said.contains("[engram-server] NOT PROVED: ") && said.contains("the keys given prove nothing of it");
            assert_eq!(unproved(&said), !sealed, "{into}, sealed {sealed}: {said}");
            let due = if sealed { 0 } else { 4 };
            assert_eq!(code, Some(due), "{into}: another status than its own: {said}");
            // Accepted: the same words, and the status of a backup that is whole.
            let (code, said) =
                engram(&[verify, from.as_path(), Path::new("--config"), config.as_path(), Path::new(ACCEPT)]);
            assert_eq!(code, Some(0), "{into}, accepted: {said}");
            assert_eq!(unproved(&said), !sealed, "{into}, accepted: {said}");
            if !sealed {
                // No keys, nothing expected of them.
                let (code, said) = engram(&[verify, from.as_path()]);
                assert_eq!(code, Some(0), "{into}: {said}");
                assert!(!said.contains("NOT PROVED") && said.contains("NOT authenticated"), "{into}: {said}");
            }
        }
    }
}

#[test]
fn each_end_of_a_verification_has_its_status() {
    let r = Root::new("statuses");
    let config = r.config();
    let verify = Path::new("verify-backup");
    let given = [Path::new("--config"), config.as_path()];
    for (from, into) in backups(&r, false) {
        let ends = |more: &[&Path]| engram(&[&[verify, from.as_path()][..], more].concat());
        assert_eq!(ends(&[]).0, Some(0), "{into}: whole");
        assert_eq!(ends(&given).0, Some(4), "{into}: whole and not proved");
        // One byte of it changed: refused, whatever is accepted.
        let of = if from.is_dir() { from.join("engram.wal") } else { from.clone() };
        let mut bytes = std::fs::read(&of).expect("read");
        let at = bytes.windows(7).position(|w| w == b"crate 1").expect("a value of it");
        bytes[at] ^= 0x01;
        std::fs::write(&of, &bytes).expect("write");
        for more in [&[][..], &given[..], &[given[0], given[1], Path::new(ACCEPT)][..]] {
            let (code, said) = ends(more);
            assert_eq!(code, Some(1), "{into}: a damaged backup, {more:?}: {said}");
        }
    }
    // The figures verify nothing, so there is nothing to accept.
    let paged = r.p("paged-backup");
    for flag in [ACCEPT, "--accept-unprooved"] {
        let (code, said) = engram(&[verify, paged.as_path(), Path::new("--figures"), Path::new(flag)]);
        assert_eq!(code, Some(2), "{flag}: {said}");
    }
}

/// The tenant's key manager refuses its key for a while: what is under the key is not
/// checked, which has a status of its own, and nothing is wrong with the backup.
#[test]
fn a_verification_that_could_not_have_a_key_says_so_by_its_status_and_passes_once_it_can() {
    let bao = mock::MockBao::start(std::time::Duration::from_secs(3600));
    bao.create_key("their-key");
    let r = Root::new("away");
    r.a_tenant_holds_its_key(&bao);
    let config = r.config();
    for (from, into) in backups(&r, true) {
        let verified = |more: &[&Path]| {
            let given = [Path::new("verify-backup"), from.as_path(), Path::new("--config"), config.as_path()];
            engram(&[&given[..], more].concat())
        };
        let (code, said) = verified(&[]);
        assert_eq!(code, Some(0), "{into}, the control: {said}");
        assert!(!said.contains("NOT CHECKED"), "{into}, the control: {said}");

        bao.deny_key("their-key", true);
        for more in [&[][..], &[Path::new(ACCEPT)][..]] {
            let (code, said) = verified(more);
            assert!(said.contains("NOT CHECKED: "), "{into}, {more:?}: {said}");
            assert_eq!(code, Some(5), "{into}, {more:?}: a key that was away has another status: {said}");
        }

        bao.deny_key("their-key", false);
        let (code, said) = verified(&[]);
        assert_eq!(code, Some(0), "{into}, the key there again: {said}");
        assert!(!said.contains("NOT CHECKED"), "{into}, the key there again: {said}");
    }
}
