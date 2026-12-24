#![allow(clippy::disallowed_methods)]
//! `profile = "production"` holds a database a program opens as it holds the
//! server (remediation plan M22): what a production server must not run with
//! is refused by the setting's name, before the directory is opened — its
//! sessions unauthenticated, its audit beacons on the chain's filesystem (the
//! R4 review's F185), audit aggregation off, the realm share of the engine
//! workers off and no authentication threads, set by name, no row budget,
//! asked for in code, and a durable directory
//! switched to encryption at rest whose log would keep its plaintext, among
//! the rest — and a production configuration with split unlock and its
//! beacons on another filesystem opens.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use engram::{Database, Options, Security};

struct TmpDir(PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "engram-lib-production-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("keys")).expect("create the test directory");
        TmpDir(dir)
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn lit(p: &Path) -> String {
    format!("'{}'", p.display()).replace('\\', "/")
}

/// A fresh directory on another filesystem from `from`, for the beacons a
/// production database keeps off its audit chain's: under the directory
/// `ENGRAM_TEST_OTHER_FILESYSTEM` names, when it is set, else under this
/// build's scratch directory or, on Unix, `/dev/shm` — the first of them on
/// another filesystem. A filesystem is told by its device on Unix and by its
/// drive elsewhere, apart from the server's own comparison. `None` on a
/// machine where none of them is on another filesystem. A variable that
/// names no directory on another filesystem fails the test: it would turn
/// the positive control it was set for into a skip.
fn another_filesystem(from: &Path, tag: &str) -> Option<PathBuf> {
    fn device(p: &Path) -> Option<String> {
        #[cfg(unix)]
        let d = {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(p).ok().map(|m| m.dev().to_string())
        };
        #[cfg(not(unix))]
        let d = std::fs::canonicalize(p)
            .ok()
            .and_then(|c| c.components().next().map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase()));
        d
    }
    let here = device(from)?;
    let named: Option<PathBuf> = std::env::var_os("ENGRAM_TEST_OTHER_FILESYSTEM").map(Into::into);
    if let Some(n) = &named {
        assert!(
            n.is_dir() && device(n).is_some_and(|d| d != here),
            "ENGRAM_TEST_OTHER_FILESYSTEM {} is not a directory on another filesystem from {}",
            n.display(),
            from.display()
        );
    }
    let mut candidates: Vec<PathBuf> = named.into_iter().collect();
    candidates.push(env!("CARGO_TARGET_TMPDIR").into());
    if cfg!(unix) {
        candidates.push("/dev/shm".into());
    }
    let other = candidates
        .into_iter()
        .find(|c| c.is_dir() && device(c).is_some_and(|d| d != here))?;
    let dir = other.join(format!("engram-lib-production-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).ok()?;
    Some(dir)
}

#[test]
fn a_production_database_refuses_each_weakening_and_opens_with_split_unlock() {
    let d = TmpDir::new("open");
    // The split ceremony, as `engram::tools::keystore` runs it: no share
    // reaches a log.
    let code = engram::tools::keystore(&[
        "init".into(),
        "--keystore".into(),
        d.0.join("keys/keystore").display().to_string(),
        "--split".into(),
        "2/3".into(),
        "--share-dir".into(),
        d.0.join("shares").display().to_string(),
    ]);
    assert_eq!(code, 0, "the split ceremony");
    // A production database keeps its beacons on another filesystem from its
    // chain; on a machine with one, no production configuration opens.
    let elsewhere = another_filesystem(&d.0, "beacons");
    let beacons = lit(&elsewhere.as_ref().map_or_else(|| d.0.join("beacons"), |o| o.join("beacons")));
    // Its sessions authenticate, as a server's do: the bootstrap token is
    // not minted, since this test opens no session.
    let production = |keys_extra: &str, more: &str| {
        format!(
            "profile = \"production\"\n[auth]\nbootstrap_minutes = 0\n\n[keys]\nkeystore = {}\nunlock_shares = ['file:{}', 'file:{}']\n{keys_extra}\n\
             [audit]\ndir = {}\nbeacons = {beacons}\n{more}",
            lit(&d.0.join("keys/keystore")),
            d.0.join("shares/share-1").display().to_string().replace('\\', "/"),
            d.0.join("shares/share-2").display().to_string().replace('\\', "/"),
            lit(&d.0.join("audit")),
        )
    };
    for (setting, text) in [
        ("keys.allow_colocated_unlock", production("allow_colocated_unlock = true\n", "")),
        ("audit.full_policy", production("", "full_policy = \"fail_open\"\n")),
        ("transport.allow_plaintext", production("", "[transport]\nallow_plaintext = true\n")),
        // A program's own sessions are a production server's clients too.
        ("auth.mode = \"off\"", production("", "").replace("[auth]\n", "[auth]\nmode = \"off\"\n")),
        // Found, not set: compared before the directory is locked.
        ("audit.beacons", production("", "").replace(&beacons, &lit(&d.0.join("audit.beacons")))),
    ] {
        let e = Database::open(Options::durable(d.0.join("data")).security(Security::Toml(text)))
            .expect_err("a production database opened with a weakening");
        assert!(e.to_string().contains(setting), "the refusal names {setting}: {e}");
        assert!(!d.0.join("data").join("engram.wal").exists(), "{setting} was refused after the directory was opened");
    }
    // A measurement arm set by name rather than in the file: audit
    // aggregation off, with which a flood of refusals fills the audit trail
    // and refuses every tenant's records.
    let e = Database::open(
        Options::durable(d.0.join("data"))
            .security(Security::Toml(production("", "")))
            .set("audit_aggregation", "false")
            .expect("audit_aggregation is set by name"),
    )
    .expect_err("a production database opened with audit aggregation off");
    assert!(
        e.to_string().contains("audit_aggregation = false"),
        "the refusal names audit_aggregation = false: {e}"
    );
    assert!(
        !d.0.join("data").join("engram.wal").exists(),
        "audit_aggregation = false was refused after the directory was opened"
    );
    // The realm share of the engine workers off, set by name: the workers
    // would take sessions by arrival alone, so one tenant's sessions could
    // hold every worker while another tenant's statement waits.
    let e = Database::open(
        Options::durable(d.0.join("data"))
            .security(Security::Toml(production("", "")))
            .set("realm_worker_share", "false")
            .expect("realm_worker_share is set by name"),
    )
    .expect_err("a production database opened with the realm share of the workers off");
    assert!(
        e.to_string().contains("realm_worker_share = false"),
        "the refusal names realm_worker_share = false: {e}"
    );
    assert!(
        !d.0.join("data").join("engram.wal").exists(),
        "realm_worker_share = false was refused after the directory was opened"
    );
    // No row budget, asked for in code: one tenant's statement could take
    // the process's memory, and every tenant's statements end with it.
    let e = Database::open(
        Options::durable(d.0.join("data"))
            .security(Security::Toml(production("", "")))
            .row_budget(None),
    )
    .expect_err("a production database opened with no row budget");
    assert!(e.to_string().contains("an unlimited row budget"), "the refusal names the row budget: {e}");
    assert!(
        !d.0.join("data").join("engram.wal").exists(),
        "an unlimited row budget was refused after the directory was opened"
    );
    // No authentication threads, set by name: a login is then verified, and
    // its graph opened, on an engine worker in a turn counted to no tenant,
    // so one tenant's burst of logins can hold every worker (ledger L-1373).
    let e = Database::open(
        Options::durable(d.0.join("data"))
            .security(Security::Toml(production("", "")))
            .set("auth_threads", "0")
            .expect("auth_threads is set by name"),
    )
    .expect_err("a production database opened with no authentication threads");
    assert!(e.to_string().contains("auth_threads = 0"), "the refusal names auth_threads = 0: {e}");
    assert!(
        !d.0.join("data").join("engram.wal").exists(),
        "auth_threads = 0 was refused after the directory was opened"
    );
    // In memory too: the beacons are compared before the trail is opened.
    let e = Database::open(
        Options::in_memory().security(Security::Toml(
            production("", "").replace(&beacons, &lit(&d.0.join("audit.beacons"))),
        )),
    )
    .expect_err("a production database in memory opened with its beacons beside its chain");
    assert!(e.to_string().contains("audit.beacons"), "the refusal names audit.beacons: {e}");
    assert!(!d.0.join("audit/audit.wal").exists(), "the chain was opened before its beacons were refused");
    // An in-memory database keeps its audit trail where [audit] dir says, so
    // with split unlock and its beacons on another filesystem it opens,
    // serves and keeps the trail. In CI it does, or the test fails: a runner
    // whose disks changed would otherwise pass it unopened.
    let Some(elsewhere) = elsewhere else {
        assert!(
            std::env::var_os("CI").is_none(),
            "no filesystem but the temporary directory's was found in CI, so the production database's \
             positive control cannot run. Set ENGRAM_TEST_OTHER_FILESYSTEM to a directory on another filesystem"
        );
        eprintln!(
            "SKIP: no filesystem but the temporary directory's was found, so a production database with \
             its beacons on another was not opened. Set ENGRAM_TEST_OTHER_FILESYSTEM to a directory on \
             another filesystem to open one"
        );
        return;
    };
    let db = Database::open(Options::in_memory().security(Security::Toml(production("", ""))))
        .expect("a production database with split unlock opens");
    db.close().expect("it closes");
    assert!(d.0.join("audit/audit.wal").is_file(), "the production database kept an audit trail");
    assert!(elsewhere.join("beacons").is_file(), "the production database kept its beacons on another filesystem");
    // A durable database's write-ahead log is its whole history and is never
    // checkpointed, so a directory that holds plaintext, switched to
    // encryption at rest, would keep its values from before the switch in
    // the clear for good: the production profile refuses the switch, before
    // the directory is marked (ledger L-798). Its data is kept on the other
    // filesystem from its unlock material, as a production database's is.
    let plain = elsewhere.join("plain");
    {
        let db = Database::open(Options::durable(&plain)).expect("a database with no security opens");
        db.session()
            .expect("a session")
            .run("CREATE (:Before {value: 'in the clear'})", ())
            .expect("a write in the clear");
        db.close().expect("it closes");
    }
    let e = Database::open(
        Options::durable(&plain).security(Security::Toml(production("", "[encryption]\nat_rest = true\n"))),
    )
    .expect_err("a production database switched a durable directory that holds plaintext to encryption at rest");
    assert!(
        e.to_string().contains("a --data-dir write-ahead log that keeps plaintext from before encryption at rest"),
        "the refusal names the log that would keep plaintext: {e}"
    );
    assert!(!plain.join("encrypted-at-rest").exists(), "the directory was marked before the switch was refused");
    let _ = std::fs::remove_dir_all(&elsewhere);
}
