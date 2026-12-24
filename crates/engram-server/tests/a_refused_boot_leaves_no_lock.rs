#![allow(clippy::disallowed_methods)]
//! A boot the binary refuses leaves its data directory as it found it: no
//! `LOCK` behind.
//!
//! The lock is taken before the port is bound, and several refusals come
//! after it — the bind itself, and encryption at rest, which opens the keys.
//! `std::process::exit` runs no destructors, so each of those used to exit
//! holding the lock, and the next start was refused with "the data directory
//! is locked by another process (pid N)" naming a process that never served.
//! On a platform where liveness cannot be proven that needs a human to delete
//! the file; on one where it can, it trains operators to.
//!
//! Each refusal is driven through the shipped binary, in both directory
//! modes where the refusal can meet both, and every one must leave no lock.
//! Each boot is configured as a deployment is, with the harness's `[tls]`,
//! but the one refused for plaintext off loopback, whose missing `[tls]` is
//! the refusal it drives.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use engram_store::dirlock::{HELD_FILE, LOCK_FILE};
use engram_test_tls::pki;

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Root(PathBuf);

impl Root {
    fn new(tag: &str) -> Root {
        let r = std::env::temp_dir().join(format!(
            "engram-refused-boot-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&r);
        std::fs::create_dir_all(r.join("conf")).expect("dir");
        Root(r)
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
        let _ = std::fs::remove_dir_all(self.0.with_extension("keys"));
    }
}

fn lit(p: &Path) -> String {
    format!("'{}'", p.display())
}

/// Run the binary on `addr` with the configuration `text` over `--mode dir`:
/// its exit status and what it said.
fn boot(r: &Root, addr: &str, text: &str, mode: &str, dir: &Path) -> (Option<i32>, String) {
    boot_with(r, addr, text, &[mode.as_ref(), dir.as_os_str()])
}

/// [`boot`], with `args` after the configuration.
fn boot_with(r: &Root, addr: &str, text: &str, args: &[&std::ffi::OsStr]) -> (Option<i32>, String) {
    let conf = r.p("conf/engram.toml");
    std::fs::write(&conf, text).expect("write the configuration");
    let out = Command::new(env!("CARGO_BIN_EXE_engram-server"))
        .arg(addr)
        .arg("--config")
        .arg(&conf)
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run the server");
    (out.status.code(), String::from_utf8_lossy(&out.stderr).into_owned())
}

/// The refusal happened, said `said_part`, and left no lock.
fn refused_without_a_lock(what: &str, (status, said): (Option<i32>, String), said_part: &str, dir: &Path) {
    assert!(
        status.is_some_and(|c| c != 0),
        "{what}: the boot was not refused (status {status:?}):\n{said}"
    );
    assert!(
        said.contains(said_part),
        "{what}: the refusal does not say `{said_part}`:\n{said}"
    );
    assert!(
        !dir.join(LOCK_FILE).exists(),
        "{what}: the refused boot left its data directory's LOCK record behind ({}), naming a process \
         that never served:\n{said}",
        dir.join(LOCK_FILE).display()
    );
}

/// The refusal was made before the directory was locked at all: a lock
/// taken and let go leaves no `LOCK` either, but it leaves `LOCK.held`, which
/// every lock creates and none removes.
fn refused_before_the_lock(what: &str, said: &str, dir: &Path) {
    assert!(
        !dir.join(HELD_FILE).exists(),
        "{what}: the boot was refused after it locked its data directory ({} is there), not before:\n{said}",
        dir.join(HELD_FILE).display()
    );
}

const MODES: [&str; 2] = ["--data-dir", "--paged-dir"];

/// The unlock file on the data's own filesystem: refused when encryption at
/// rest opens the keys, after the lock.
#[test]
fn unlock_material_beside_the_data_is_refused_without_leaving_a_lock() {
    for mode in MODES {
        let r = Root::new("colocated");
        let text = format!(
            "[auth]\nmode = \"off\"\n\n[keys]\nkeystore = {}\nunlock_file = {}\n\n{}",
            lit(&r.p("conf/keystore")),
            lit(&r.p("conf/unlock")),
            pki().tls_section(),
        );
        let dir = r.p("data");
        let out = boot(&r, "127.0.0.1:0", &text, mode, &dir);
        refused_without_a_lock(&format!("colocated unlock under {mode}"), out, "filesystem", &dir);
    }
}

/// A keystore that is not one: refused when the keys are opened, after the
/// lock.
#[test]
fn a_keystore_that_does_not_open_is_refused_without_leaving_a_lock() {
    for mode in MODES {
        let r = Root::new("badkeystore");
        std::fs::write(r.p("conf/keystore"), b"this is not a keystore, and never was one").expect("plant");
        std::fs::write(r.p("conf/unlock"), [7u8; 32]).expect("plant");
        let text = format!(
            "[auth]\nmode = \"off\"\n\n[keys]\nkeystore = {}\nunlock_file = {}\nallow_colocated_unlock = true\n\n{}",
            lit(&r.p("conf/keystore")),
            lit(&r.p("conf/unlock")),
            pki().tls_section(),
        );
        let dir = r.p("data");
        let out = boot(&r, "127.0.0.1:0", &text, mode, &dir);
        refused_without_a_lock(&format!("a bad keystore under {mode}"), out, "keystore", &dir);
    }
}

/// A directory encrypted at rest, asked to serve with encryption off.
#[test]
fn an_encrypted_directory_asked_to_serve_in_plaintext_is_refused_without_leaving_a_lock() {
    for mode in MODES {
        let r = Root::new("plaintext");
        let dir = r.p("data");
        std::fs::create_dir_all(&dir).expect("dir");
        // Encrypted at its first boot, with keys generated beside it; the
        // ring is dropped at once, so its key table is free again.
        let sec = engram_server::config::SecurityConfig::parse("[auth]\nmode = \"off\"\n").expect("parses");
        drop(engram_server::at_rest::prepare(&sec, &dir).expect("the first boot encrypts"));
        let out = boot(
            &r,
            "127.0.0.1:0",
            &format!("[auth]\nmode = \"off\"\n[encryption]\nat_rest = false\n\n{}", pki().tls_section()),
            mode,
            &dir,
        );
        refused_without_a_lock(&format!("plaintext over a sealed directory under {mode}"), out, "encryption at rest off", &dir);
    }
}

/// Plaintext off loopback, which the file does not allow: refused once the
/// listener is bound, after the lock.
#[test]
fn plaintext_off_loopback_is_refused_without_leaving_a_lock() {
    let r = Root::new("bind");
    let dir = r.p("data");
    let out = boot(&r, "0.0.0.0:0", "[auth]\nmode = \"off\"\n", "--data-dir", &dir);
    refused_without_a_lock("plaintext off loopback", out, "refusing to serve plaintext", &dir);
}

/// A paged store's log kept apart (`--wal-dir`) is locked as its data
/// directory is, after it and before the port is bound, so a refusal from
/// there on must let go of both: the log directory's `LOCK` left behind named
/// a process that never served, and the next start took it over as left by a
/// holder that died. Driven by a keystore that does not open, which the boot
/// refuses once both directories are locked and the port is bound, through
/// the same release as every later refusal.
#[test]
fn a_refusal_after_the_locks_leaves_no_lock_on_the_log_directory() {
    let r = Root::new("waldir");
    let (dir, wal) = (r.p("paged"), r.p("wal"));
    std::fs::write(r.p("conf/keystore"), b"this is not a keystore, and never was one").expect("plant");
    std::fs::write(r.p("conf/unlock"), [7u8; 32]).expect("plant");
    let text = format!(
        "[auth]\nmode = \"off\"\n\n[keys]\nkeystore = {}\nunlock_file = {}\nallow_colocated_unlock = true\n\n{}",
        lit(&r.p("conf/keystore")),
        lit(&r.p("conf/unlock")),
        pki().tls_section(),
    );
    let out = boot_with(
        &r,
        "127.0.0.1:0",
        &text,
        &["--paged-dir".as_ref(), dir.as_os_str(), "--wal-dir".as_ref(), wal.as_os_str()],
    );
    let said = out.1.clone();
    assert_eq!(out.0, Some(2), "a keystore that does not open is refused with status 2:\n{said}");
    assert!(wal.join(HELD_FILE).exists(), "the premise: the log directory was locked before the refusal:\n{said}");
    refused_without_a_lock("a bad keystore, its log apart", out, "keystore", &dir);
    assert!(
        !wal.join(LOCK_FILE).exists(),
        "the refused boot left its log directory's LOCK record behind ({}), naming a process that never \
         served:\n{said}",
        wal.join(LOCK_FILE).display()
    );
}

/// The production profile's refusals are made as the file is read, before
/// the directory is locked — and stay there: a refused production boot
/// never takes the lock, so it can never leave one.
#[test]
fn a_production_profile_refusal_is_made_before_the_lock() {
    let r = Root::new("production");
    let dir = r.p("data");
    let out = boot(
        &r,
        "127.0.0.1:0",
        &format!("profile = \"production\"\n\n{}", pki().tls_section()),
        "--data-dir",
        &dir,
    );
    let said = out.1.clone();
    refused_without_a_lock("the production profile without [keys]", out, "profile = \"production\" refuses", &dir);
    refused_before_the_lock("the production profile without [keys]", &said, &dir);
}
