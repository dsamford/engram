#![allow(clippy::disallowed_methods)]
//! A session bound to no graph — an administrator's — is handed no bookmark
//! when it commits: the graph it holds is a tenant's, and a point of that
//! graph would move with the tenant's commits. The wire-level test
//! (`logoff_then_an_admin_only_logon_holds_no_graph`, in `engram-bolt`) holds
//! the server to sending no `bookmark` at all. This one holds a real driver to
//! what that relies on: a COMMIT that carries no bookmark leaves the driver's
//! own as they were. The official JavaScript driver's session, started from
//! a writer's bookmark, commits a transaction bound to no graph, and its last
//! bookmarks are still the writer's — where a writer's session started from
//! the same bookmark is handed a new one by its commit.
//!
//! Live: it runs `tests/live/absent-bookmark.mjs` under `node` with the
//! official JavaScript driver, version 6 or later, over TLS, the server's
//! certificate verified against the test authority by the driver's own
//! custom-authority trust. It runs when `ENGRAM_TEST_NEO4J_DRIVER` names a
//! directory whose `node_modules` holds `neo4j-driver`, with `node` on the
//! `PATH`: copy `tests/live/package.json` and `tests/live/package-lock.json`
//! into one and run `npm ci --ignore-scripts` there, which installs the
//! version the lock file pins with every package it pulls in, as CI does.
//! Otherwise it says SKIP,
//! loudly: a live test that passes silently by not running is the failure
//! this project is organised against.

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use engram_key::{Namespace, Realm};
use engram_server::config::SecurityConfig;
use engram_server::{ServerConfig, run_server_with_config};
use engram_store::Store;
use engram_test_tls::pki;

/// The test's own directory, removed when it ends.
struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn lit(p: &Path) -> String {
    // A TOML literal string: no escaping, so a Windows path survives.
    format!("'file:{}'", p.display())
}

/// A field of the script's report, as the list of strings it is.
fn bookmarks(report: &serde_json::Value, field: &str) -> Vec<String> {
    report[field]
        .as_array()
        .unwrap_or_else(|| panic!("the driver's report has no {field}: {report}"))
        .iter()
        .map(|b| b.as_str().expect("a bookmark is a string").to_string())
        .collect()
}

#[test]
fn a_live_driver_keeps_its_bookmarks_through_a_transaction_bound_to_no_graph() {
    let Ok(driver) = std::env::var("ENGRAM_TEST_NEO4J_DRIVER") else {
        eprintln!("SKIP: ENGRAM_TEST_NEO4J_DRIVER is not set, so no live driver was exercised");
        return;
    };
    let dir = Dir(std::env::temp_dir().join(format!("engram-srv-live-driver-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&dir.0);
    std::fs::create_dir_all(&dir.0).expect("dir");
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
    std::fs::write(dir.0.join("pw.phc"), phc).expect("write");
    // Rita reads and writes realm 1, the graph the server serves; sec is the
    // security administrator, bound to no tenant's graph.
    let verifier = lit(&dir.0.join("pw.phc"));
    let sec = SecurityConfig::parse(&format!(
        "[auth]\nadmin_step_up = false\n\
         [[auth.role]]\nname = \"writer\"\n\
         [[auth.grant]]\nrole = \"writer\"\naction = \"read\"\nresource = \"realm:1\"\n\
         [[auth.grant]]\nrole = \"writer\"\naction = \"write\"\nresource = \"realm:1\"\n\
         [[auth.local]]\nsubject = \"rita\"\nverifier = {verifier}\nrealms = [1]\nroles = [\"writer\"]\n\
         [[auth.local]]\nsubject = \"sec\"\nverifier = {verifier}\nrealms = []\nroles = [\"security_admin\"]\n\n{}",
        pki().tls_section(),
    ))
    .expect("parses");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        read_timeout: Some(Duration::from_secs(30)),
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, || (Store::new(), Realm(1), Namespace(1)), cfg);
    });
    // Serving: a handshake through the harness completes.
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while engram_test_tls::stream(addr).is_err() {
        assert!(std::time::Instant::now() < deadline, "the server never served");
        std::thread::sleep(Duration::from_millis(20));
    }
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/live/absent-bookmark.mjs");
    let out = Command::new("node")
        .arg(&script)
        .env("ENGRAM_BOLT_ADDRESS", format!("localhost:{}", addr.port()))
        .env("ENGRAM_TEST_CA", pki().ca_file())
        .env("ENGRAM_WRITER", "rita:pw")
        .env("ENGRAM_ADMINISTRATOR", "sec:pw")
        .env("ENGRAM_TEST_NEO4J_DRIVER", &driver)
        .output()
        .expect("node runs: it must be on the PATH");
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "the driver's script failed ({}): {said}\n{}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = said
        .lines()
        .rev()
        .find_map(|l| serde_json::from_str(l).ok())
        .unwrap_or_else(|| panic!("the driver's script reported nothing: {said}"));
    let version = report["version"].as_str().unwrap_or_default().to_string();
    let major: u32 = version.split('.').next().and_then(|m| m.parse().ok()).unwrap_or(0);
    assert!(major >= 6, "Engram's own work uses the official driver 6.0 or later, and this is {version}");
    let written = bookmarks(&report, "written");
    assert!(!written.is_empty(), "the writer's commit left its session no bookmark: {report}");
    // The control: a bookmark the server hands a commit replaces the one the
    // driver's session started from, so one left as it was was handed none.
    let moved = bookmarks(&report, "moved");
    assert!(
        !moved.is_empty() && moved != written,
        "a writer's commit did not replace the bookmark its session started from: {report}"
    );
    assert_eq!(bookmarks(&report, "before"), written, "the session did not start from the writer's bookmark");
    assert_eq!(
        bookmarks(&report, "after"),
        written,
        "a transaction bound to no graph changed the driver {version}'s last bookmarks"
    );
    eprintln!("the official JavaScript driver {version} kept its bookmarks through a transaction bound to no graph");
}
