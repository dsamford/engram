#![allow(clippy::disallowed_methods)]
//! The flags of `engram-server` that do their work and exit instead of
//! serving — the CLI reference's rows that say so — each run here as an
//! operator runs it. The docs gate's register (G7) holds every such flag to
//! a test that runs the binary with it (ledger L-1071); `--verify-keystore-backup`
//! has its own, beside the backup it verifies.
//!
//! None of them starts a server, so nothing here reaches one.

use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use engram_authz::{Authenticator, Credentials, LocalAccount, LocalAuthenticator, Lockout};
use engram_crypto::SystemKeyRng;
use engram_key::Realm;

/// The server binary cargo built beside this test.
fn server_bin() -> PathBuf {
    let mut p = std::env::current_exe().expect("current exe");
    p.pop();
    if p.ends_with("deps") {
        p.pop();
    }
    p.join(format!("engram-server{}", std::env::consts::EXE_SUFFIX))
}

/// `--hash-password` reads a password from standard input and prints the
/// argon2id verifier an `[[auth.local]]` account references: a local
/// authenticator holding that verifier lets the password in and no other,
/// and neither the command line nor what is printed holds the password.
/// Given no password, it refuses with status 2 and prints nothing.
#[test]
fn the_hash_password_flag_prints_a_verifier_the_password_logs_on_with() {
    let password = "correct horse battery";
    let mut child = Command::new(server_bin())
        .arg("--hash-password")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the server binary runs");
    child
        .stdin
        .take()
        .expect("its standard input")
        .write_all(format!("{password}\n").as_bytes())
        .expect("the password written");
    let out = child.wait_with_output().expect("it exits");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let verifier = String::from_utf8(out.stdout).expect("text").trim().to_string();
    assert!(verifier.starts_with("$argon2id$"), "not an argon2id verifier: {verifier}");
    assert!(!verifier.contains(password), "the password is in what was printed");

    let local = LocalAuthenticator::new(
        vec![LocalAccount {
            subject: "alice".into(),
            verifier,
            realms: [Realm(1)].into_iter().collect(),
            roles: Default::default(),
            disabled: false,
        }],
        Lockout {
            after_failures: 5,
            for_ms: 60_000,
        },
        &SystemKeyRng::new(),
    );
    let logon = |password| local.authenticate(&Credentials::Basic { principal: "alice", password }, 1_000);
    assert!(logon(password).is_ok(), "the password does not log on with the verifier printed for it");
    assert!(logon("correct horse batter").is_err(), "another password logged on");

    let none = Command::new(server_bin())
        .arg("--hash-password")
        .stdin(Stdio::null())
        .output()
        .expect("the server binary runs");
    assert_eq!(none.status.code(), Some(2), "{}", String::from_utf8_lossy(&none.stderr));
    assert!(none.stdout.is_empty(), "a verifier was printed for no password");
}

/// `--help` prints the usage text, which names every flag the CLI reference
/// does (`cargo xtask docs` holds the two to each other), and exits 0
/// without starting a server.
#[test]
fn the_help_flag_prints_the_usage_and_exits() {
    let out = Command::new(server_bin()).arg("--help").output().expect("the server binary runs");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let usage = String::from_utf8_lossy(&out.stdout);
    for flag in ["--config", "--hash-password", "--verify-keystore-backup", "--data-dir", "--workers"] {
        assert!(usage.contains(flag), "the usage text does not name {flag}: {usage}");
    }
}

/// The `--help` entry of `command` (`keystore change-unlock`): its first
/// line and every line continuing its description, whose column starts 28
/// characters in, with the wrapping undone.
fn help_entry(usage: &str, command: &str) -> String {
    let head = format!("    {command} ");
    let mut lines = usage.lines().skip_while(|l| !l.starts_with(&head));
    let first = lines.next().unwrap_or_else(|| panic!("the usage text has no entry for {command}: {usage}"));
    let rest = lines.take_while(|l| l.len() > 28 && l.get(..28).is_some_and(|i| i.trim().is_empty()));
    std::iter::once(first).chain(rest).flat_map(str::split_whitespace).collect::<Vec<_>>().join(" ")
}

/// `--help` says what `keystore change-unlock` refuses as the command
/// refuses it (ledger L-1669): given the data directory or the log's
/// (--data-dir DATA, --wal-dir LOG), new unlock material on the data's or
/// the log's filesystem, a SOURCE file or the directory the shares are
/// written to, is refused before the keystore is opened, and the current
/// material there is not, since the change is how it is moved off (L-1405).
/// The entry once said the current material was refused as `rotate-root`
/// refuses it, and then that new material was refused with no flag named,
/// where the command judges it only against the directories it is given.
#[test]
fn the_help_says_change_unlock_refuses_new_material_beside_the_data_and_not_the_current() {
    let out = Command::new(server_bin()).arg("--help").output().expect("the server binary runs");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let entry = help_entry(&String::from_utf8_lossy(&out.stdout), "keystore change-unlock");
    for says in [
        "Given DATA or LOG, new material on the data's or the log's filesystem (a SOURCE file, or the shares' DIR) is refused before the keystore is opened",
        "the current material there is not, since the change is how it is moved off",
    ] {
        assert!(entry.contains(says), "the change-unlock entry does not say {says:?}: {entry}");
    }
    assert!(
        !entry.contains("refused, and recorded, as rotate-root is"),
        "the change-unlock entry says the current material is refused as rotate-root refuses it: {entry}"
    );
}

/// `--version` prints the binary's version and exits 0 without starting a
/// server.
#[test]
fn the_version_flag_prints_the_version_and_exits() {
    let out = Command::new(server_bin()).arg("--version").output().expect("the server binary runs");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        format!("engram-server {}", env!("CARGO_PKG_VERSION"))
    );
}
