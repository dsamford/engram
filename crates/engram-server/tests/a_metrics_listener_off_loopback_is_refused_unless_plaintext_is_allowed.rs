#![allow(clippy::disallowed_methods)]
//! The metrics listener (`metrics_addr`, `--metrics-addr`) is plaintext HTTP
//! that asks nobody who they are. It was bound wherever it was told, before
//! the security configuration was consulted — off loopback too, on a server
//! whose configuration refuses plaintext there for Bolt. What it serves is
//! the server's counters: how busy every tenant's work keeps it, its log and
//! segment sizes, refusals by kind.
//!
//! It is now held to the rule Bolt is: off loopback it is refused unless the
//! configuration allows plaintext there (`allow_plaintext` under
//! `[transport]`), and where it is allowed it is a weakened default, said at
//! boot and put on the boot's audit record. The binary refuses it before it
//! takes its data directory's lock; a database booted in-process is refused
//! by the boot itself.

use std::time::Duration;

use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::host::{Host, HostOptions};
use engram_store::Store;
use engram_test_tls::pki;

/// Authentication off, `text`, and the harness's `[tls]`, as a deployment's
/// server is configured: the metrics listener's rule reads only
/// `allow_plaintext`, so serving Bolt over TLS changes nothing it decides.
fn sec(text: &str) -> SecurityConfig {
    SecurityConfig::parse(&format!("[auth]\nmode = \"off\"\n{text}\n{}", pki().tls_section())).expect("parses")
}

#[test]
fn the_rule_refuses_off_loopback_and_reports_what_it_allows() {
    let strict = sec("");
    let allowed = sec("[transport]\nallow_plaintext = true\n");
    assert_eq!(engram_server::metrics_weakened("127.0.0.1:0", Some(&strict)), Ok(None));
    assert_eq!(engram_server::metrics_weakened("[::1]:9464", Some(&strict)), Ok(None));
    let refused = engram_server::metrics_weakened("0.0.0.0:9464", Some(&strict))
        .expect_err("a plaintext, unauthenticated listener was allowed off loopback");
    assert!(
        refused.contains("metrics_addr") && refused.contains("0.0.0.0:9464") && refused.contains("allow_plaintext"),
        "the refusal names the setting, the address and what allows it: {refused}"
    );
    let weak = engram_server::metrics_weakened("0.0.0.0:9464", Some(&allowed))
        .expect("allowed")
        .expect("and reported");
    assert!(weak.starts_with("metrics_addr"), "{weak}");
    // With no security configuration — an embedding that set none — nothing
    // is refused, and it is still said.
    assert!(engram_server::metrics_weakened("0.0.0.0:9464", None).expect("no rule to break").is_some());
}

#[test]
fn a_database_booted_with_metrics_off_loopback_is_refused() {
    let cfg = ServerConfig {
        metrics_addr: Some("0.0.0.0:0".to_string()),
        security: Some(std::sync::Arc::new(sec(""))),
        ..ServerConfig::default()
    };
    match Host::start(
        || (Store::new(), Realm(1), Namespace(1)),
        cfg,
        HostOptions {
            stop_poll: Duration::from_millis(25),
            ..HostOptions::default()
        },
    ) {
        Err(e) => assert!(e.to_string().contains("metrics_addr"), "refused, but not for the listener: {e}"),
        Ok(h) => {
            h.shutdown(Duration::from_secs(5));
            panic!("a database served unauthenticated plaintext metrics off loopback");
        }
    }
}

#[test]
fn the_binary_refuses_metrics_off_loopback_before_it_locks_its_directory() {
    let root = std::env::temp_dir().join(format!("engram-metrics-bind-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("dir");
    let conf = root.join("engram.toml");
    // Bolt over TLS, as a deployment serves it: were the refusal to regress,
    // the minute this waits would serve nothing in the clear.
    std::fs::write(&conf, format!("[auth]\nmode = \"off\"\n\n{}", pki().tls_section())).expect("write");
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_engram-server"))
        .args(["127.0.0.1:0", "--metrics-addr", "0.0.0.0:0", "--config"])
        .arg(&conf)
        .arg("--data-dir")
        .arg(root.join("data"))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("run the server");
    // A server that is not refused serves until it is stopped: bounded here.
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    let status = loop {
        if let Some(s) = child.try_wait().expect("try_wait") {
            break Some(s);
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let mut said = String::new();
    if let Some(mut e) = child.stderr.take() {
        let _ = std::io::Read::read_to_string(&mut e, &mut said);
    }
    let Some(status) = status else {
        panic!("the server served unauthenticated plaintext metrics off loopback:\n{said}");
    };
    assert_eq!(status.code(), Some(2), "{said}");
    assert!(said.contains("metrics_addr"), "{said}");
    assert!(
        !root.join("data").join(engram_store::dirlock::LOCK_FILE).exists(),
        "the refusal left a lock: {said}"
    );
    // Before the lock, not after it: a lock taken and let go leaves no LOCK
    // record either, but it leaves LOCK.held, which no lock removes.
    assert!(
        !root.join("data").join(engram_store::dirlock::HELD_FILE).exists(),
        "the refusal was made after the data directory was locked, not before it: {said}"
    );
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(root.join("data.keys"));
}
