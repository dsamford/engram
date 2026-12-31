#![allow(clippy::disallowed_methods)]
//! The configuration file (security milestone §4.1): unknown keys refused,
//! secrets only by reference, secure defaults, plaintext refused off loopback,
//! and an effective configuration that has a digest.
//!
//! Every server these tests boot, refused or serving, is given the TLS test
//! harness's `[tls]`, as a deployment's server is configured, and the one
//! that serves is reached through the harness.

use std::net::SocketAddr;

use engram_server::config::{ClientAuth, ConfigError, Reference, SecurityConfig, TlsVersion};
use engram_test_tls::pki;

const TLS: &str = r#"
[tls]
certificate = "file:/etc/engram/tls/server.pem"
private_key = "file:/etc/engram/tls/server.key"
"#;

fn addr(s: &str) -> SocketAddr {
    s.parse().expect("an address")
}

#[test]
fn a_local_verifier_weaker_than_the_servers_own_is_accepted_and_reported_at_boot() {
    let dir = std::env::temp_dir().join(format!("engram-srv-weakphc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let rng = engram_crypto::SystemKeyRng::new();
    let weak = engram_authz::hash_password("pw", &rng, (64, 1, 1)).expect("hash");
    let strong = engram_authz::hash_password("pw", &rng, engram_authz::authn::LOCAL_KDF).expect("hash");
    std::fs::write(dir.join("weak.phc"), &weak).expect("write");
    std::fs::write(dir.join("strong.phc"), &strong).expect("write");
    let path = |n: &str| format!("file:{}", dir.join(n).display()).replace('\\', "/");
    let sec = SecurityConfig::parse(&format!(
        "[[auth.local]]\nsubject = \"weak\"\nverifier = \"{}\"\n\
         [[auth.local]]\nsubject = \"strong\"\nverifier = \"{}\"\n",
        path("weak.phc"),
        path("strong.phc"),
    ))
    .expect("parses");
    let weak_lines: Vec<String> = sec
        .weakened(addr("127.0.0.1:7687"))
        .into_iter()
        .filter(|w| w.starts_with("auth.local"))
        .collect();
    assert_eq!(weak_lines.len(), 1, "{weak_lines:?}");
    assert!(weak_lines[0].contains("\"weak\"") && weak_lines[0].contains("m=64, t=1"), "{weak_lines:?}");
    assert_eq!(engram_server::config::weak_verifier(&strong), None);
    assert!(engram_server::config::weak_verifier("$pbkdf2-sha256$i=1000$x$y").is_some());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_unknown_key_in_the_configuration_file_refuses_the_boot() {
    for (text, key) in [
        ("allow_plaintxt = true\n", "allow_plaintxt"),
        ("[transport]\nallow_plaintxt = true\n", "allow_plaintxt"),
        (
            "[tls]\ncertificate = \"a\"\nprivate_key = \"file:b\"\nrequre_client_cert = true\n",
            "requre_client_cert",
        ),
        ("[tracing]\nmarker = true\n", "tracing"),
    ] {
        match SecurityConfig::parse(text) {
            Err(ConfigError::Parse { detail, .. }) => {
                assert!(detail.contains(key), "the refusal names `{key}`: {detail}")
            }
            other => panic!("{key:?} was not refused: {other:?}"),
        }
    }
}

/// `--accept-lost-log` (ledger L-2188) is a recovery act for one start, never
/// a standing setting: the file refuses it by name wherever it is written.
#[test]
fn accept_lost_log_is_a_start_flag_and_never_a_setting_of_the_file() {
    for text in [
        "accept_lost_log = true\n",
        "[transport]\naccept_lost_log = true\n",
        "[limits]\naccept_lost_log = true\n",
    ] {
        match SecurityConfig::parse(text) {
            Err(ConfigError::Parse { detail, .. }) => {
                assert!(detail.contains("accept_lost_log"), "the refusal names it: {detail}")
            }
            other => panic!("{text:?} was not refused: {other:?}"),
        }
    }
}

#[test]
fn a_literal_secret_in_the_configuration_file_refuses_the_boot() {
    for key in [
        "/etc/engram/tls/server.key",
        "-----BEGIN PRIVATE KEY-----\\nMIIE...\\n-----END PRIVATE KEY-----",
        "server.key",
    ] {
        let text = format!("[tls]\ncertificate = \"server.pem\"\nprivate_key = \"{key}\"\n");
        assert_eq!(
            SecurityConfig::parse(&text).err(),
            Some(ConfigError::LiteralSecret {
                field: "tls.private_key"
            }),
            "{key:?}"
        );
    }
    // The three reference forms are accepted.
    for (key, want) in [
        ("file:/run/secrets/tls.key", Reference::File("/run/secrets/tls.key".into())),
        ("env:ENGRAM_TLS_KEY", Reference::Env("ENGRAM_TLS_KEY".into())),
        (
            "bao:secret/data/engram/tls#key",
            Reference::Bao {
                path: "secret/data/engram/tls".into(),
                field: "key".into(),
                slot: Default::default(),
            },
        ),
    ] {
        let text = format!("[tls]\ncertificate = \"server.pem\"\nprivate_key = \"{key}\"\n");
        let cfg = SecurityConfig::parse(&text).expect("a reference is accepted");
        assert_eq!(cfg.tls.expect("tls").private_key, want);
    }
}

#[test]
fn a_reference_is_read_from_its_source_and_bao_is_refused_until_connected() {
    let path = std::env::temp_dir().join(format!("engram-cfg-ref-{}", std::process::id()));
    std::fs::write(&path, b"the value").expect("write");
    assert_eq!(Reference::File(path.clone()).read().expect("file"), b"the value");
    let _ = std::fs::remove_file(&path);
    assert!(
        matches!(
            Reference::File(path).read(),
            Err(ConfigError::Unreadable { .. })
        ),
        "a missing file is refused, never read as empty"
    );
    // A variable every platform's test runner has.
    let var = if cfg!(windows) { "SystemRoot" } else { "PATH" };
    assert!(!Reference::Env(var.into()).read().expect("env").is_empty());
    assert!(matches!(
        Reference::Env("ENGRAM_SURELY_UNSET_7F3A".into()).read(),
        Err(ConfigError::Unreadable { .. })
    ));
    // A bao: reference names its field, and reads nothing until the server
    // has connected the OpenBao its configuration names.
    assert!(matches!(
        SecurityConfig::parse("[tls]
certificate = \"c.pem\"
private_key = \"bao:secret/data/x\"
"),
        Err(ConfigError::Invalid { .. })
    ));
    assert!(matches!(
        Reference::Bao {
            path: "secret/data/x".into(),
            field: "k".into(),
            slot: Default::default(),
        }
        .read(),
        Err(ConfigError::Unreadable { .. })
    ));
}

#[test]
fn settings_that_contradict_each_other_are_refused() {
    let client_auth = format!("{TLS}client_auth = \"required\"\n");
    assert!(
        matches!(
            SecurityConfig::parse(&client_auth),
            Err(ConfigError::Invalid { .. })
        ),
        "client certificates without an authority to verify them"
    );
    let crls = format!("{TLS}crls = [\"revoked.pem\"]\n");
    assert!(matches!(
        SecurityConfig::parse(&crls),
        Err(ConfigError::Invalid { .. })
    ));
    let sys = "[[namespace]]\nrealm = 4\nnamespace = 9\nrole = \"system\"\n";
    assert!(
        matches!(SecurityConfig::parse(sys), Err(ConfigError::Invalid { .. })),
        "a system corpus lives in the system realm"
    );
}

#[test]
fn a_full_file_parses_to_what_it_says() {
    let text = format!(
        "{TLS}client_auth = \"optional\"\nclient_ca = \"file:/etc/engram/tls/clients.pem\"\n\
         crls = [\"/etc/engram/tls/revoked.pem\"]\nmin_version = \"1.3\"\n\
         reload_interval_secs = 30\n\n[transport]\nallow_plaintext = false\n\n\
         [[namespace]]\nrealm = 2\nnamespace = 1\n\n[[namespace]]\nrealm = 0\nnamespace = 5\n\
         role = \"system\"\n\n[trace]\nmarker = true\n"
    );
    let cfg = SecurityConfig::parse(&text).expect("parses");
    let tls = cfg.tls.as_ref().expect("tls");
    assert_eq!(tls.client_auth, ClientAuth::Optional);
    assert_eq!(tls.min_version, TlsVersion::Tls13);
    assert_eq!(tls.reload_interval_secs, 30);
    assert_eq!(tls.crls.len(), 1);
    assert_eq!(cfg.namespaces.len(), 2);
    assert!(cfg.trace_marker);
}

/// With no file at all, the server is secure: nothing is weakened, plaintext
/// is refused off loopback, no client may turn tracing on.
#[test]
fn the_built_in_defaults_are_the_secure_ones() {
    let d = SecurityConfig::default();
    assert!(d.tls.is_none() && !d.allow_plaintext && !d.trace_marker && d.namespaces.is_empty());
    // The audit trail is on. With no data directory — in memory — there is
    // nowhere beside it to keep one, and that is said out loud; with one, the
    // trail is kept beside it and nothing about audit is weakened.
    let weak = d.weakened(addr("127.0.0.1:7687"));
    assert_eq!(weak.len(), 2, "{weak:?}");
    assert!(weak.iter().any(|w| w.starts_with("audit: no audit trail is kept")), "{weak:?}");
    let durable = SecurityConfig {
        data_dir: Some("/var/lib/engram/data".into()),
        ..SecurityConfig::default()
    };
    let weak = durable.weakened(addr("127.0.0.1:7687"));
    assert_eq!(weak.len(), 1, "{weak:?}");
    assert!(!weak.iter().any(|w| w.starts_with("audit")), "{weak:?}");
    // Authentication is ON by default; with nothing configured to
    // authenticate against, every LOGON is refused — and the boot says so.
    assert_eq!(d.auth.mode, engram_server::config::AuthMode::Required);
    assert!(weak.iter().any(|w| w.contains("no way to authenticate is configured")), "{weak:?}");
    assert!(d.check_bind(addr("127.0.0.1:7687")).is_ok());
    assert!(d.check_bind(addr("[::1]:7687")).is_ok());
}

#[test]
fn a_non_loopback_bind_refuses_plaintext_unless_the_file_allows_it_and_then_says_so() {
    let public = addr("0.0.0.0:7687");
    let d = SecurityConfig::default();
    assert_eq!(
        d.check_bind(public),
        Err(ConfigError::PlaintextOffLoopback { addr: public })
    );
    // Served over a data directory, as the binary sets it, so the audit trail
    // has a place and a refusal can only be the transport's.
    let durable = |mut cfg: SecurityConfig| {
        cfg.data_dir = Some("/var/lib/engram/data".into());
        cfg
    };
    let allowed = durable(SecurityConfig::parse("[transport]\nallow_plaintext = true\n").expect("parses"));
    assert!(allowed.check_bind(public).is_ok());
    let weak = allowed.weakened(public);
    assert!(
        weak.iter().any(|w| w.contains("allow_plaintext") && w.contains("0.0.0.0:7687")),
        "the weakening is reported by name: {weak:?}"
    );
    let tls = durable(SecurityConfig::parse(TLS).expect("parses"));
    assert!(tls.check_bind(public).is_ok(), "TLS off loopback is the normal case");
    assert!(
        tls.weakened(public).iter().all(|w| !w.contains("plaintext")),
        "{:?}",
        tls.weakened(public)
    );
}

#[test]
fn the_effective_configuration_has_a_digest_that_formatting_does_not_move_and_every_setting_does()
{
    let a = SecurityConfig::parse(TLS).expect("parses");
    let reformatted = SecurityConfig::parse(&format!(
        "# a comment\n\n{}",
        TLS.replace(" = ", "=")
    ))
    .expect("parses");
    assert_eq!(a.digest(), reformatted.digest(), "formatting is not configuration");
    let variants = [
        format!("{TLS}min_version = \"1.3\"\n"),
        format!("{TLS}reload_interval_secs = 5\n"),
        format!("{TLS}client_auth = \"optional\"\nclient_ca = \"ca.pem\"\n"),
        format!("{TLS}\n[transport]\nallow_plaintext = true\n"),
        format!("{TLS}\n[trace]\nmarker = true\n"),
        format!("{TLS}\n[[namespace]]\nrealm = 3\nnamespace = 3\n"),
        TLS.replace("server.key", "other.key"),
    ];
    let mut seen = std::collections::BTreeSet::new();
    seen.insert(a.digest());
    for v in &variants {
        let d = SecurityConfig::parse(v).expect("parses").digest();
        assert!(seen.insert(d), "a setting did not move the digest: {v}");
    }
    // The rendering the digest covers holds references, never a secret.
    assert!(a.render().contains("file:/etc/engram/tls/server.key"));
}

/// How long a result keeps streaming after its session's credential expires
/// (`[limits] expired_stream_drain_secs`, the owner's decision of 2026-10-17,
/// item 65) is ten minutes unless the file lowers it, to `0` to stop a
/// result at the expiry. Raised past ten minutes it refuses the boot, by
/// name: how long a stream outlives its credential is how long the
/// credential's expiry takes to stop it. Lowered, it is on the effective
/// configuration's record; left at its default, the record — and its digest
/// — are what they were before the setting existed.
#[test]
fn the_expired_stream_drain_may_be_lowered_and_not_raised() {
    let default = SecurityConfig::parse(TLS).expect("parses");
    assert_eq!(default.limits.expired_stream_drain_secs, 600);
    assert!(!default.render().contains("expired_stream_drain_secs"), "{}", default.render());
    for secs in [0, 60, 600] {
        let lowered = SecurityConfig::parse(&format!("{TLS}\n[limits]\nexpired_stream_drain_secs = {secs}\n"))
            .unwrap_or_else(|e| panic!("a drain of {secs} s was refused: {e:?}"));
        assert_eq!(lowered.limits.expired_stream_drain_secs, secs);
        assert_eq!(lowered.render().contains(&format!("limits.expired_stream_drain_secs={secs}")), secs != 600);
    }
    match SecurityConfig::parse(&format!("{TLS}\n[limits]\nexpired_stream_drain_secs = 601\n")) {
        Err(ConfigError::Invalid { detail }) => {
            assert!(detail.contains("expired_stream_drain_secs") && detail.contains("600"), "{detail}")
        }
        other => panic!("a drain past ten minutes was taken: {other:?}"),
    }
}

/// The binary, end to end: a refused configuration stops the boot BEFORE the
/// listener is bound, with the refusal on stderr and a non-zero exit.
#[test]
fn the_server_refuses_to_boot_on_a_configuration_it_refuses() {
    let dir = std::env::temp_dir().join(format!("engram-cfg-boot-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    // The typo is in a file that serves the harness's [tls]; the other's
    // [tls] is what is refused.
    let typo = format!("{}\n[transport]\nallow_plaintxt = true\n", pki().tls_section());
    for (name, text, says) in [
        ("typo.toml", typo.as_str(), "allow_plaintxt"),
        (
            "literal.toml",
            "[tls]\ncertificate = \"a.pem\"\nprivate_key = \"a.key\"\n",
            "must be a reference",
        ),
    ] {
        let path = dir.join(name);
        std::fs::write(&path, text).expect("write");
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_engram-server"))
            .args(["127.0.0.1:0", "--config"])
            .arg(&path)
            .output()
            .expect("run the server");
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{name}: {err}");
        assert!(err.contains(says), "{name}: {err}");
        // The binary says its configuration's source once the port is bound,
        // and `listening on` only once its boot is done (ledger L-1631).
        assert!(!err.contains("[engram-server] configuration: "), "{name} bound before refusing: {err}");
        assert!(!err.contains("listening on"), "{name} served before refusing: {err}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

const KEYS: &str = "[keys]
keystore = \"/etc/engram/keystore\"
unlock_file = \"/etc/engram/unlock\"
";

#[test]
fn the_keys_and_audit_sections_parse_and_refuse_what_they_must() {
    use engram_server::config::{ExportTarget, FullPolicy, UnlockSetting};
    let full = format!(
        "{KEYS}
[audit]
dir = \"/var/lib/engram/audit\"
beacons = \"/mnt/elsewhere/beacons\"
         retention_days = 30
retention = {{ session = 7, auth = 400 }}
         [[audit.export]]
kind = \"jsonl\"
path = \"stdout\"
         [[audit.export]]
kind = \"syslog\"
address = \"siem:6514\"
tls = true
ca = \"/etc/ca.pem\"
"
    );
    let cfg = SecurityConfig::parse(&format!(
        "{full}\n[[auth.local]]\nsubject = \"root\"\nverifier = \"file:/etc/engram/root.phc\"\n"
    ))
    .expect("parses");
    let a = &cfg.audit;
    assert!(a.enabled, "on unless the file turns it off");
    assert_eq!(a.dir.as_deref(), Some(std::path::Path::new("/var/lib/engram/audit")));
    assert_eq!(a.retention.get("session"), Some(&7));
    assert_eq!(a.full_policy, FullPolicy::FailClosed, "fail closed by default");
    assert_eq!(a.export.len(), 2);
    assert!(matches!(a.export[0], ExportTarget::Jsonl { path: None }));
    assert!(matches!(cfg.keys.as_ref().expect("keys").unlock, UnlockSetting::File(_)));
    assert!(cfg.weakened(addr("127.0.0.1:1")).is_empty(), "audited and keyed: nothing weakened");

    // [audit] needs a keystore: its records are sealed under a key. Without
    // [keys] that is the one generated beside the data directory, so the
    // file parses; a server with neither is refused at boot, by name, before
    // it serves anything.
    let bare = format!(
        "[audit]
dir = \"a\"
beacons = \"b\"
{}",
        pki().tls_section()
    );
    let bare = SecurityConfig::parse(&bare).expect("[audit] without [keys] parses");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let refused = engram_server::run_server_with_config(
        listener,
        || (engram_store::Store::new(), engram_key::Realm(1), engram_key::Namespace(1)),
        engram_server::ServerConfig {
            security: Some(std::sync::Arc::new(bare)),
            ..engram_server::ServerConfig::default()
        },
    )
    .expect_err("an audit trail with no keystore to seal under was served")
    .to_string();
    assert!(refused.contains("no keystore") && refused.contains("[keys]"), "{refused}");
    // Exactly one unlock source.
    let two = "[keys]
keystore = \"k\"
unlock_file = \"u\"
unlock_env = \"E\"
";
    assert!(matches!(SecurityConfig::parse(two), Err(ConfigError::Invalid { .. })));
    let none = "[keys]
keystore = \"k\"
";
    assert!(matches!(SecurityConfig::parse(none), Err(ConfigError::Invalid { .. })));
    // A passphrase is a secret: a reference only.
    let literal = "[keys]
keystore = \"k\"
unlock_passphrase = \"hunter2\"
";
    assert_eq!(
        SecurityConfig::parse(literal).err(),
        Some(ConfigError::LiteralSecret { field: "keys.unlock_passphrase" })
    );
    // An unknown event class, an unknown export kind.
    let class = format!("{KEYS}[audit]
dir = \"a\"
beacons = \"b\"
retention = {{ sesion = 7 }}
");
    assert!(matches!(SecurityConfig::parse(&class), Err(ConfigError::Invalid { .. })));
    let kind = format!("{KEYS}[audit]
dir = \"a\"
beacons = \"b\"
[[audit.export]]
kind = \"kafka\"
");
    assert!(matches!(SecurityConfig::parse(&kind), Err(ConfigError::Parse { .. })));
    // Weakened: failing open, an environment unlock.
    let open = format!("{KEYS}[audit]
dir = \"a\"
beacons = \"b\"
full_policy = \"fail_open\"
");
    let w = SecurityConfig::parse(&open).expect("parses").weakened(addr("127.0.0.1:1"));
    assert!(w.iter().any(|x| x.contains("fail_open")), "{w:?}");
    let env = "[keys]
keystore = \"k\"
unlock_env = \"ENGRAM_UNLOCK\"
";
    let w = SecurityConfig::parse(env).expect("parses").weakened(addr("127.0.0.1:1"));
    assert!(w.iter().any(|x| x.contains("unlock_env")), "{w:?}");
}

/// A fresh directory on another filesystem from `from`, for the beacons a
/// production server keeps off its audit chain's: under the directory
/// `ENGRAM_TEST_OTHER_FILESYSTEM` names, when it is set, else under this
/// build's scratch directory or, on Unix, `/dev/shm` — the first of them on
/// another filesystem. A filesystem is told by its device on Unix and by its
/// drive elsewhere, apart from the server's own comparison. `None` on a
/// machine where none of them is on another filesystem. A variable that
/// names no directory on another filesystem fails the test: it would turn
/// the positive control it was set for into a skip.
fn another_filesystem(from: &std::path::Path, tag: &str) -> Option<std::path::PathBuf> {
    fn device(p: &std::path::Path) -> Option<String> {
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
    let named: Option<std::path::PathBuf> = std::env::var_os("ENGRAM_TEST_OTHER_FILESYSTEM").map(Into::into);
    if let Some(n) = &named {
        assert!(
            n.is_dir() && device(n).is_some_and(|d| d != here),
            "ENGRAM_TEST_OTHER_FILESYSTEM {} is not a directory on another filesystem from {}",
            n.display(),
            from.display()
        );
    }
    let mut candidates: Vec<std::path::PathBuf> = named.into_iter().collect();
    candidates.push(env!("CARGO_TARGET_TMPDIR").into());
    if cfg!(unix) {
        candidates.push("/dev/shm".into());
    }
    let other = candidates
        .into_iter()
        .find(|c| c.is_dir() && device(c).is_some_and(|d| d != here))?;
    let dir = other.join(format!("engram-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).ok()?;
    Some(dir)
}

/// Boot `sec` over the store `open` opens, on a thread of its own — a server
/// that boots serves until the process ends, and the test is then failed, not
/// hung — and say why it was refused, or `None` when it booted.
fn refused_at_boot(
    sec: SecurityConfig,
    open: impl FnOnce() -> engram_store::Store + Send + 'static,
) -> Option<String> {
    refused_at_boot_with(sec, open, |_| {})
}

/// [`refused_at_boot`], with the server's own settings — its command line's —
/// as `server` leaves them.
fn refused_at_boot_with(
    sec: SecurityConfig,
    open: impl FnOnce() -> engram_store::Store + Send + 'static,
    server: impl FnOnce(&mut engram_server::ServerConfig),
) -> Option<String> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let mut cfg = engram_server::ServerConfig {
        security: Some(std::sync::Arc::new(sec)),
        ..engram_server::ServerConfig::default()
    };
    server(&mut cfg);
    let (tx, answered) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let r = engram_server::run_server_with_config(
            listener,
            move || (open(), engram_key::Realm(1), engram_key::Namespace(1)),
            cfg,
        );
        let _ = tx.send(r.map_err(|e| e.to_string()));
    });
    match answered.recv_timeout(std::time::Duration::from_secs(30)) {
        Ok(Err(e)) => Some(e),
        _ => None,
    }
}

/// `profile = "production"` (remediation plan M22) refuses, each by the
/// setting's name, what a production server must not run with: unlock
/// material beside the data — `allow_colocated_unlock`, or no `[keys]` at
/// all, whose generated keystore keeps its unlock file on the data's disk —
/// unlock material in the environment, the unlock file source on a platform
/// where this build cannot check who reads the file, plaintext allowed off
/// loopback, authentication off, dual control off, the client-chosen trace
/// marker, encryption at rest off, a static OpenBao token — for `[bao]`, or
/// for the keys' own connection a configuration made in code can set apart
/// from it — an AppRole secret id in the environment, and so a TLS private
/// key, an introspection client's secret and a local account's verifier
/// there, the audit trail off, an audit trail that drops records under load,
/// one that drops every record at its next rotation, and one that exports its
/// records without TLS to a collector off loopback. Without the profile each
/// is accepted. What is found rather than set is refused where it is found:
/// beacons on the audit chain's filesystem before the data directory is
/// locked and at the boot, a data directory that already holds plaintext as
/// encryption at rest is decided for it (the R4 review's F185), and at the
/// boot a durable store a program opened without encryption at rest. So is
/// what the server's command line sets: no row budget and no memory ceiling,
/// with either of which one tenant's statement can take the process's memory,
/// and no authentication threads, with which logins count to no tenant.
/// A production configuration with split unlock and its beacons on another
/// filesystem boots, and so does one exporting to a collector on loopback;
/// in CI that positive control runs, or the test fails.
#[test]
fn the_production_profile_refuses_each_weakening() {
    use std::io::{Read, Write};
    let dir = std::env::temp_dir().join(format!("engram-cfg-production-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    for d in ["audit", "keys"] {
        std::fs::create_dir_all(dir.join(d)).expect("dir");
    }
    let p = |rel: &str| dir.join(rel).display().to_string().replace('\\', "/");
    // A production server keeps its beacons on another filesystem from its
    // chain; on a machine with one, no production configuration boots.
    let elsewhere = another_filesystem(&dir, "cfg-production-beacons");
    let beacons = elsewhere
        .as_ref()
        .map_or_else(|| p("beacons"), |o| o.join("beacons").display().to_string().replace('\\', "/"));
    // A split keystore, made by its ceremony: two of its three shares open it.
    let opts = engram_keystore::CreateOptions {
        split: (2, 3),
        ..engram_keystore::CreateOptions::default()
    };
    engram_keystore::Keystore::create_split(
        &dir.join("keys/keystore"),
        &dir.join("shares"),
        &engram_crypto::SystemKeyRng::new(),
        opts,
    )
    .expect("the split ceremony");
    let split = format!(
        "keystore = '{}'\nunlock_shares = ['file:{}', 'file:{}']\n",
        p("keys/keystore"),
        p("shares/share-1"),
        p("shares/share-3")
    );
    // Each production configuration serves TLS, as a production server does:
    // the harness's [tls] follows what the case sets.
    let tls = pki().tls_section();
    let production = |keys: &str, audit: &str, more: &str| {
        format!(
            "profile = \"production\"\n[auth]\nbootstrap_minutes = 0\n{keys}\n[audit]\ndir = '{}'\nbeacons = '{beacons}'\n{audit}\n{more}{tls}",
            p("audit"),
        )
    };
    let keys = |extra: &str| format!("[keys]\n{split}{extra}");
    let auth = |line: &str| production(&keys(""), "", "").replace("[auth]\n", &format!("[auth]\n{line}\n"));
    let unlocked = |unlock: &str| format!("[keys]\nkeystore = '{}'\n{unlock}\n", p("keys/keystore"));
    // The harness's [tls], its private key read from a variable instead.
    let key_from_env: String = tls
        .lines()
        .map(|l| if l.starts_with("private_key = ") { "private_key = 'env:ENGRAM_TLS_KEY'" } else { l })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    let mut cases = vec![
        ("transport.allow_plaintext", production(&keys(""), "", "[transport]\nallow_plaintext = true\n")),
        ("audit.enabled = false", production(&keys(""), "enabled = false\n", "")),
        ("audit.full_policy", production(&keys(""), "full_policy = \"fail_open\"\n", "")),
        ("keys.allow_colocated_unlock", production(&keys("allow_colocated_unlock = true\n"), "", "")),
        ("[keys]", production("", "", "")),
        (
            "audit.export syslog without tls",
            production(&keys(""), "", "[[audit.export]]\nkind = \"syslog\"\naddress = \"siem.example:514\"\n"),
        ),
        ("auth.mode = \"off\"", auth("mode = \"off\"")),
        ("auth.dual_control = false", auth("dual_control = false")),
        ("trace.marker", production(&keys(""), "", "[trace]\nmarker = true\n")),
        ("encryption.at_rest = false", production(&keys(""), "", "[encryption]\nat_rest = false\n")),
        ("keys.unlock_env", production(&unlocked("unlock_env = 'ENGRAM_UNLOCK'"), "", "")),
        (
            "keys.unlock_passphrase as an env: reference",
            production(&unlocked("unlock_passphrase = 'env:ENGRAM_PASSPHRASE'"), "", ""),
        ),
        (
            "keys.unlock_shares as an env: reference",
            production(
                &unlocked(&format!("unlock_shares = ['file:{}', 'env:ENGRAM_SHARE']", p("shares/share-1"))),
                "",
                "",
            ),
        ),
        (
            "bao.auth.method = \"token\"",
            production(
                &keys(""),
                "",
                "[bao]\naddress = \"http://127.0.0.1:8200\"\n[bao.auth]\nmethod = \"token\"\ntoken = 'file:/run/bao-token'\n",
            ),
        ),
        (
            "bao.auth.secret_id as an env: reference",
            production(
                &keys(""),
                "",
                "[bao]\naddress = \"http://127.0.0.1:8200\"\n[bao.auth]\nmethod = \"approle\"\nrole_id = \"engram-server\"\n\
                 secret_id = 'env:ENGRAM_BAO_SECRET_ID'\n",
            ),
        ),
        (
            "tls.private_key as an env: reference",
            production(&keys(""), "", "").replace(&tls, &key_from_env),
        ),
        (
            "oidc.issuer.introspection.client_secret as an env: reference",
            production(
                &keys(""),
                "",
                "[[oidc.issuer]]\nissuer = \"https://idp.example\"\naudiences = [\"engram\"]\n\
                 jwks_uri = \"https://idp.example/jwks\"\nintrospection = { endpoint = \"https://idp.example/introspect\", \
                 client_id = \"engram\", client_secret = \"env:ENGRAM_OIDC_SECRET\" }\n",
            ),
        ),
        (
            "auth.local.verifier as an env: reference",
            production(
                &keys(""),
                "",
                "[[auth.local]]\nsubject = \"alice\"\nverifier = 'env:ENGRAM_ALICE_PHC'\nrealms = [1]\n",
            ),
        ),
        ("audit.retention_days = 0", production(&keys(""), "retention_days = 0\n", "")),
        ("audit.retention of 0 days", production(&keys(""), "retention = { session = 0 }\n", "")),
        // An approval after a restart learns an erasure ran from a privileged
        // record, which must outlive the request it settles (L-1794).
        (
            "audit.retention.privileged shorter than auth.request_window_hours",
            production(&keys(""), "retention = { privileged = 1 }\n", "")
                .replace("[auth]\n", "[auth]\nrequest_window_hours = 48\n"),
        ),
    ];
    // A collector on loopback is reached without crossing a network.
    SecurityConfig::parse(&production(
        &keys(""),
        "",
        "[[audit.export]]\nkind = \"syslog\"\naddress = \"127.0.0.1:514\"\n",
    ))
    .expect("the production profile refused a plaintext export to a collector on loopback");
    let unlock_file = production(
        &format!("[keys]\nkeystore = '{}'\nunlock_file = '{}'\n", p("keys/keystore"), p("unlock")),
        "",
        "",
    );
    if engram_keystore::UNLOCK_FILE_ACCESS_CHECKED {
        SecurityConfig::parse(&unlock_file).expect("an unlock file whose access is checked is a production source");
    } else {
        cases.push(("keys.unlock_file", unlock_file));
    }
    for (setting, text) in &cases {
        let told = match SecurityConfig::parse(text) {
            Ok(_) => panic!("the production profile accepted {setting}:\n{text}"),
            Err(e) => e.to_string(),
        };
        assert!(
            told.contains(setting) && told.contains("production"),
            "the refusal names neither the profile nor {setting}: {told}"
        );
    }
    // Without the profile, each is the weakened default it always was.
    for (setting, text) in &cases {
        let text = text.replace("profile = \"production\"\n", "");
        assert!(SecurityConfig::parse(&text).is_ok(), "{setting} is refused without the profile:\n{text}");
    }
    // Unlock material in the environment is reported there, as unlock_env
    // always was, whichever setting reads it, and so is OpenBao's own
    // credential and every other secret read from a variable. Not the unlock
    // file, whose line on a build that cannot check it says so instead.
    for (setting, text) in cases
        .iter()
        .filter(|(s, _)| *s == "keys.unlock_env" || s.ends_with("as an env: reference"))
    {
        let key = setting.split(' ').next().expect("a key");
        let w = SecurityConfig::parse(&text.replace("profile = \"production\"\n", ""))
            .expect("parses")
            .weakened(addr("127.0.0.1:1"));
        assert!(
            w.iter().any(|x| x.starts_with(key) && x.contains("environment")),
            "{setting} is not reported as a weakened default without the profile: {w:?}"
        );
    }

    // Found, not set: beacons on the audit chain's own filesystem. A file is
    // read before anything is compared, so it parses; the comparison refuses
    // it before the data directory is locked, and at the boot for a
    // configuration made in code.
    let beside = SecurityConfig::parse(&production(&keys(""), "", "").replace(&beacons, &p("audit.beacons")))
        .expect("a production configuration with its beacons beside the chain parses");
    let told = beside
        .check_data_dir()
        .expect_err("beacons beside the chain were let through before the data directory is locked")
        .to_string();
    assert!(
        told.contains("audit.beacons") && told.contains("production") && told.contains(&p("audit.beacons")),
        "the refusal names neither the profile, audit.beacons nor the file: {told}"
    );
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let refused = engram_server::run_server_with_config(
        listener,
        || (engram_store::Store::new(), engram_key::Realm(1), engram_key::Namespace(1)),
        engram_server::ServerConfig {
            security: Some(std::sync::Arc::new(beside)),
            ..engram_server::ServerConfig::default()
        },
    )
    .expect_err("a production server booted with its beacons beside its chain")
    .to_string();
    assert!(refused.contains("audit.beacons") && refused.contains("production"), "{refused}");
    assert!(!dir.join("audit/audit.wal").exists(), "the chain was opened before its beacons were refused");
    let text = production(&keys(""), "", "")
        .replace(&beacons, &p("audit.beacons"))
        .replace("profile = \"production\"\n", "");
    SecurityConfig::parse(&text)
        .expect("parses")
        .check_data_dir()
        .expect("beacons beside the chain are refused without the profile");

    // Found, not set: a data directory that already holds plaintext, with
    // at_rest left unset, is refused as encryption at rest is decided for
    // it, before its store is opened. Without the profile it is served in
    // plaintext, as it always was.
    let data = dir.join("data");
    std::fs::create_dir_all(&data).expect("dir");
    {
        let s = engram_store::Store::open_wal(&data.join("engram.wal")).expect("open");
        let px = engram_key::KeyPrefix {
            realm: engram_key::Realm(1),
            namespace: engram_key::Namespace(1),
            kind: engram_key::Kind::NODE,
            partition: engram_key::Partition(1),
        };
        s.put(&px, b"old", engram_store::StoredValue::Plain(b"from before".to_vec())).expect("put");
    }
    let sec = SecurityConfig::parse(&production(&keys(""), "", "")).expect("parses");
    let told = match engram_server::at_rest::prepare(&sec, &data) {
        Ok(_) => panic!("a production server served a data directory that holds plaintext"),
        Err(e) => e,
    };
    assert!(
        told.contains("encryption.at_rest") && told.contains("production") && told.contains("plaintext"),
        "the refusal names neither the profile nor encryption.at_rest: {told}"
    );
    let text = production(&keys(""), "", "").replace("profile = \"production\"\n", "");
    let plain = engram_server::at_rest::prepare(&SecurityConfig::parse(&text).expect("parses"), &data)
        .expect("a directory that holds plaintext is refused without the profile");
    assert!(plain.at_rest.is_none(), "a directory that holds plaintext was sealed without opting in");

    // A configuration made in code is held to its profile at the boot, as a
    // file is when it is read: the library's path is the binary's.
    let mut made = SecurityConfig::parse(&production(&keys(""), "", "")).expect("parses");
    made.allow_plaintext = true;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let refused = engram_server::run_server_with_config(
        listener,
        || (engram_store::Store::new(), engram_key::Realm(1), engram_key::Namespace(1)),
        engram_server::ServerConfig {
            security: Some(std::sync::Arc::new(made)),
            ..engram_server::ServerConfig::default()
        },
    )
    .expect_err("a production configuration made in code booted with plaintext allowed");
    assert!(refused.to_string().contains("transport.allow_plaintext"), "{refused}");

    // A production server keeps an audit trail: one with no data directory
    // and no [audit] dir would have nowhere to keep it, and is refused.
    let nowhere = SecurityConfig::parse(&format!(
        "profile = \"production\"
[auth]
bootstrap_minutes = 0
{}
{tls}",
        keys("")
    ))
    .expect("a production configuration with no [audit] dir parses");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    // On a thread of its own: a server that boots serves until the process
    // ends, and the test is then failed, not hung.
    let (tx, answered) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let r = engram_server::run_server_with_config(
            listener,
            || (engram_store::Store::new(), engram_key::Realm(1), engram_key::Namespace(1)),
            engram_server::ServerConfig {
                security: Some(std::sync::Arc::new(nowhere)),
                ..engram_server::ServerConfig::default()
            },
        );
        let _ = tx.send(r.map_err(|e| e.to_string()));
    });
    let refused = match answered.recv_timeout(std::time::Duration::from_secs(30)) {
        Ok(Err(e)) => e,
        _ => panic!("a production server with nowhere to keep its audit trail booted"),
    };
    assert!(refused.contains("a server with no audit trail") && refused.contains("production"), "{refused}");

    // The keys' custodians log in through the keys' own OpenBao connection,
    // which a file sets to its [bao] and a configuration made in code can
    // set apart from it: a static token there is refused as one in [bao] is.
    let mut made = SecurityConfig::parse(&production(&keys(""), "", "")).expect("parses");
    made.keys.as_mut().expect("[keys]").bao = Some(engram_server::config::BaoConnection {
        address: "http://127.0.0.1:8200".into(),
        namespace: None,
        ca: None,
        timeout_secs: 1,
        verify_every_secs: 300,
        auth: engram_server::config::BaoAuthSetting::Token(Reference::File("/run/bao-token".into())),
    });
    assert!(made.bao.is_none(), "the configuration names no [bao] of its own");
    let refused = refused_at_boot(made, engram_store::Store::new)
        .expect("a production configuration made in code booted with its keys behind a static OpenBao token");
    assert!(refused.contains("bao.auth.method = \"token\"") && refused.contains("production"), "{refused}");

    // Found, not set: a durable store a program opened itself, without
    // encryption at rest, is refused at the boot — the binary and the library
    // decide encryption at rest before they open one, and a store handed to
    // the boot is held to the same rule.
    let plain = dir.join("plain");
    std::fs::create_dir_all(&plain).expect("dir");
    let wal = plain.join("engram.wal");
    let sec = SecurityConfig::parse(&production(&keys(""), "", "")).expect("parses");
    let refused = refused_at_boot(sec, move || engram_store::Store::open_wal(&wal).expect("open"))
        .expect("a production server booted over a durable store that does not seal at rest");
    assert!(refused.contains("encryption.at_rest") && refused.contains("production"), "{refused}");
    assert!(!dir.join("audit/audit.wal").exists(), "the chain was opened before the plaintext store was refused");

    // Set on the server's command line, not in the file, and refused at the
    // boot: no bound on what one statement may materialise (--row-budget 0),
    // and no memory ceiling (--memory-max-mb 0, or one this process cannot
    // read its memory to enforce). With either, one tenant's statement can
    // take the process's memory, and the OOM killer then ends every tenant's
    // statements at once. The unenforced ceiling is set as the binary sets
    // it, by the call that starts the governor, here given a reader that
    // reads nothing, so it is refused on every platform, those with a reader
    // included.
    // And no authentication threads (`--auth-threads 0`): a LOGON is then
    // verified, and its graph opened, on an engine worker in a turn counted
    // to no tenant, so one tenant's burst of logins can hold every worker
    // (ledger L-1373, the owner's decision of 2026-10-17).
    type Unbound = fn(&mut engram_server::ServerConfig);
    let unbounded: [(&str, Unbound); 4] = [
        ("an unlimited row budget", |cfg| cfg.row_budget = None),
        ("no memory ceiling", |cfg| cfg.memory_ceiling_off = true),
        ("a memory ceiling this process cannot enforce", |cfg| {
            engram_server::govern_memory_reading(cfg, Some(1 << 30), || None);
        }),
        ("auth_threads = 0", |cfg| cfg.auth_threads = 0),
    ];
    for (setting, server) in unbounded {
        let sec = SecurityConfig::parse(&production(&keys(""), "", "")).expect("parses");
        let refused = refused_at_boot_with(sec, engram_store::Store::new, server)
            .unwrap_or_else(|| panic!("a production server booted with {setting}"));
        assert!(refused.contains(setting) && refused.contains("production"), "{refused}");
        assert!(!dir.join("audit/audit.wal").exists(), "the chain was opened before {setting} was refused");
    }

    // The positive control: production, with split unlock and its beacons on
    // another filesystem, boots and serves. In CI it runs, or the test
    // fails: a runner whose disks changed would otherwise pass it unrun.
    let Some(elsewhere) = elsewhere else {
        assert!(
            std::env::var_os("CI").is_none(),
            "no filesystem but the temporary directory's was found in CI, so the production profile's \
             positive control cannot run. Set ENGRAM_TEST_OTHER_FILESYSTEM to a directory on another filesystem"
        );
        eprintln!(
            "SKIP: no filesystem but the temporary directory's was found, so a production server with \
             its beacons on another was not booted. Set ENGRAM_TEST_OTHER_FILESYSTEM to a directory on \
             another filesystem to boot one"
        );
        return;
    };
    let sec = SecurityConfig::parse(&production(&keys(""), "", "")).expect("a production configuration parses");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let at = listener.local_addr().expect("addr");
    let (tx, booted) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let r = engram_server::run_server_with_config(
            listener,
            || (engram_store::Store::new(), engram_key::Realm(1), engram_key::Namespace(1)),
            engram_server::ServerConfig {
                security: Some(std::sync::Arc::new(sec)),
                ..engram_server::ServerConfig::default()
            },
        );
        let _ = tx.send(r.map_err(|e| e.to_string()));
    });
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let version = loop {
        if let Ok(Err(e)) = booted.try_recv() {
            panic!("a production configuration with split unlock did not boot: {e}");
        }
        // Over TLS, through the harness, whose client verifies the
        // certificate the server presents.
        if let Ok(mut s) = engram_test_tls::stream(at) {
            s.set_read_timeout(Some(std::time::Duration::from_secs(10))).expect("timeout");
            s.write_all(&[
                0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x04, 0x05, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ])
            .expect("handshake");
            let mut v = [0u8; 4];
            if s.read_exact(&mut v).is_ok() {
                break v;
            }
        }
        assert!(std::time::Instant::now() < deadline, "the production server never answered");
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    assert_eq!(version[3], 5, "a Bolt 5 version was agreed: {version:?}");
    assert!(dir.join("audit/audit.wal").is_file(), "the production server keeps an audit trail");
    assert!(elsewhere.join("beacons").is_file(), "the production server keeps its beacons on another filesystem");
    // Best effort: the server serves until the process ends.
    let _ = std::fs::remove_dir_all(&elsewhere);
}

/// What the production profile's refusal of a `--data-dir` log that keeps
/// plaintext names, and what the boot's weakened default says of one
/// elsewhere, with the count.
const PLAINTEXT_LOG: &str = "a --data-dir write-ahead log that keeps plaintext from before encryption at rest";

/// `data`, made a directory that holds plaintext: `values` written to its
/// write-ahead log, in the clear, by a store with no encryption at rest.
fn holding_plaintext(data: &std::path::Path, values: usize) {
    std::fs::create_dir_all(data).expect("dir");
    let s = engram_store::Store::open_wal(&data.join("engram.wal")).expect("open");
    for i in 0..values {
        s.put(&node_prefix(), format!("old-{i}").as_bytes(), engram_store::StoredValue::Plain(b"from before".to_vec()))
            .expect("put");
    }
}

/// The prefix of realm 1's nodes, whose values a store sealing at rest seals.
fn node_prefix() -> engram_key::KeyPrefix {
    engram_key::KeyPrefix {
        realm: engram_key::Realm(1),
        namespace: engram_key::Namespace(1),
        kind: engram_key::Kind::NODE,
        partition: engram_key::Partition(1),
    }
}

/// A `--data-dir` directory's write-ahead log is the store's whole history
/// and is never checkpointed, so a directory switched to encryption at rest
/// keeps the records from before the switch in the clear in it for good,
/// where a copied disk, a backup or a replica reads them (ledger L-798, the
/// owner's decision of 2026-10-17). Outside the production profile every
/// boot says so among the weakened defaults, with the count: the boot that
/// switches the directory and every one after it. A `--paged-dir`
/// directory's log keeps them too, until its next checkpoint drops them, and
/// the boot that switches it says that, by a line of its own, with the
/// count; that boot spills what its log fronts before it serves, and the
/// checkpoint behind the spill drops them, so the next boot says nothing.
#[test]
fn a_data_dir_log_that_keeps_plaintext_from_before_encryption_is_said_with_its_count_at_every_boot() {
    // The binary under the default profile, its keys generated beside the
    // data. Both boots say it, with the two values' count.
    let dir = std::env::temp_dir().join(format!("engram-cfg-plaintext-log-said-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let data = dir.join("data");
    holding_plaintext(&data, 2);
    let config = dir.join("engram.toml");
    std::fs::write(
        &config,
        format!("[auth]\nbootstrap_minutes = 0\n\n[encryption]\nat_rest = true\n\n{}", pki().tls_section()),
    )
    .expect("write the configuration");
    for boot in ["the boot that switches it", "the next boot"] {
        let (status, said) = exited_or_served(&[
            "127.0.0.1:0".as_ref(),
            "--data-dir".as_ref(),
            data.as_os_str(),
            "--config".as_ref(),
            config.as_os_str(),
        ]);
        assert_eq!(status, None, "{boot} did not serve:\n{said}");
        assert!(
            said.lines().any(|l| l.contains("WEAKENED DEFAULT: ")
                && l.contains(PLAINTEXT_LOG)
                && l.contains("2 record(s)")
                && l.contains("never checkpointed")),
            "{boot} does not say, with the count, that the log keeps plaintext from before the switch:\n{said}"
        );
    }
    assert!(
        data.join(engram_server::at_rest::MARKER).exists(),
        "the directory was not switched to encryption at rest"
    );
    // A paged directory whose log fronts three values written in the clear.
    let paged = dir.join("paged");
    std::fs::create_dir_all(&paged).expect("dir");
    {
        let (s, _cache) = engram_store::Store::open_paged_dir_with_wal(&paged, 1 << 20, &paged.join("engram.wal"))
            .expect("open the paged directory");
        for i in 0..3 {
            s.put(&node_prefix(), format!("old-{i}").as_bytes(), engram_store::StoredValue::Plain(b"from before".to_vec()))
                .expect("put");
        }
    }
    let in_the_clear = |log: &[u8]| log.windows(b"from before".len()).any(|w| w == b"from before");
    assert!(
        in_the_clear(&std::fs::read(paged.join("engram.wal")).expect("the paged directory's log")),
        "the paged directory's log does not hold its values in the clear before the switch"
    );
    let (status, said) = exited_or_served(&[
        "127.0.0.1:0".as_ref(),
        "--paged-dir".as_ref(),
        paged.as_os_str(),
        "--config".as_ref(),
        config.as_os_str(),
    ]);
    assert_eq!(status, None, "the boot that switches a paged directory did not serve:\n{said}");
    assert!(
        said.lines().any(|l| l.contains("WEAKENED DEFAULT: ")
            && l.contains("a paged write-ahead log that keeps plaintext from before encryption at rest")
            && l.contains("3 record(s)")
            && l.contains("until its next checkpoint drops them")),
        "the boot that switches a paged directory does not say, with the count, that its log keeps plaintext from \
         before the switch:\n{said}"
    );
    assert!(
        !said.contains(PLAINTEXT_LOG),
        "a paged directory's log was said to be a --data-dir one, which is never checkpointed:\n{said}"
    );
    assert!(
        paged.join(engram_server::at_rest::MARKER).exists(),
        "the paged directory was not switched to encryption at rest"
    );
    // That boot spilled what its log fronted before it served, and the
    // checkpoint behind the spill dropped the records: the log holds none of
    // their values now, and the next boot says nothing of them.
    assert!(
        !in_the_clear(&std::fs::read(paged.join("engram.wal")).expect("the paged directory's log")),
        "the paged directory's log still holds a value from before the switch in the clear after its checkpoint"
    );
    let (status, said) = exited_or_served(&[
        "127.0.0.1:0".as_ref(),
        "--paged-dir".as_ref(),
        paged.as_os_str(),
        "--config".as_ref(),
        config.as_os_str(),
    ]);
    assert_eq!(status, None, "the paged directory's next boot did not serve:\n{said}");
    assert!(
        !said.contains("a paged write-ahead log that keeps plaintext from before encryption at rest"),
        "the paged directory's next boot says its log keeps plaintext from before the switch, which the \
         checkpoint behind the switching boot's spill dropped:\n{said}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// `a_data_dir_log_that_keeps_plaintext_from_before_encryption_is_said_with_its_count_at_every_boot`
/// under the production profile, which refuses it by name (ledger L-798):
/// the switch itself, as encryption at rest is decided for the directory,
/// before its marker is written or its keys opened; and at the boot a store
/// whose log keeps such records — a directory switched before, opened as the
/// binary and the library open one — before the audit trail is opened. The
/// binary refuses both as it refuses every setting the profile does, with
/// exit status 2: the switch before anything in the directory or beside it
/// changes — no opt-in in the key table, no beacon on the log, no marker —
/// and the directory switched before as it boots. A paged directory's
/// checkpoints drop what its log adopted, and its switch is decided as
/// before.
///
/// The production server's data is kept on another filesystem from its
/// unlock material and its beacons, as a production server keeps them; on a
/// machine with one filesystem the test is skipped, and in CI it runs or
/// fails.
#[test]
fn a_data_dir_log_that_keeps_plaintext_from_before_encryption_is_refused_under_the_production_profile() {
    let dir = std::env::temp_dir().join(format!("engram-cfg-plaintext-log-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    // Split unlock, its shares on this filesystem, and the data and the audit
    // chain on another, its beacons here.
    let Some(other) = another_filesystem(&dir, "cfg-plaintext-log-data") else {
        assert!(
            std::env::var_os("CI").is_none(),
            "no filesystem but the temporary directory's was found in CI, so no production server can be \
             given a data directory. Set ENGRAM_TEST_OTHER_FILESYSTEM to a directory on another filesystem"
        );
        eprintln!(
            "SKIP: no filesystem but the temporary directory's was found, so the production profile's refusal \
             was not tried. Set ENGRAM_TEST_OTHER_FILESYSTEM to a directory on another filesystem"
        );
        let _ = std::fs::remove_dir_all(&dir);
        return;
    };
    let p = |rel: &str| dir.join(rel).display().to_string().replace('\\', "/");
    std::fs::create_dir_all(dir.join("keys")).expect("dir");
    let opts = engram_keystore::CreateOptions {
        split: (2, 3),
        ..engram_keystore::CreateOptions::default()
    };
    engram_keystore::Keystore::create_split(
        &dir.join("keys/keystore"),
        &dir.join("shares"),
        &engram_crypto::SystemKeyRng::new(),
        opts,
    )
    .expect("the split ceremony");
    let production = format!(
        "profile = \"production\"\n[auth]\nbootstrap_minutes = 0\n\n\
         [keys]\nkeystore = '{}'\nunlock_shares = ['file:{}', 'file:{}']\n\n\
         [audit]\ndir = '{}'\nbeacons = '{}'\n\n[encryption]\nat_rest = true\n\n{}",
        p("keys/keystore"),
        p("shares/share-1"),
        p("shares/share-3"),
        other.join("audit").display().to_string().replace('\\', "/"),
        p("beacons"),
        pki().tls_section(),
    );
    let sec = SecurityConfig::parse(&production).expect("a production configuration parses");
    let config = dir.join("engram.toml");
    std::fs::write(&config, &production).expect("write the configuration");
    // The binary serves the production profile where its memory ceiling is
    // enforced, and refuses it, before the data directory is locked,
    // elsewhere (`the_server_binary_refuses_an_unbounded_production_server_before_its_lock_and_its_port`).
    let enforceable = engram_server::memory_ceiling_enforceable();
    let table = dir.join("keys/keystore.table");
    let recorded = |d: &std::path::Path| {
        let name = std::fs::canonicalize(d).expect("canonical").to_string_lossy().into_owned();
        let opted_in = engram_keystore::recorded_opt_ins(&table).expect("the key table's opt-ins").contains(&name);
        let sealed = engram_keystore::recorded_sealed_directories(&table).expect("the key table's directories").contains(&name);
        opted_in || sealed
    };

    // The switch is refused before anything changes.
    let switched = other.join("switched");
    holding_plaintext(&switched, 2);
    match engram_server::at_rest::prepare_resident(&sec, &switched) {
        Ok(_) => panic!("a production server switched a --data-dir directory that holds plaintext to encryption at rest"),
        Err(told) => assert!(
            told.contains(PLAINTEXT_LOG) && told.contains("production") && told.contains("never checkpointed"),
            "the refusal names neither the profile nor {PLAINTEXT_LOG}: {told}"
        ),
    }
    assert!(
        !switched.join(engram_server::at_rest::MARKER).exists(),
        "the directory was marked before the switch was refused"
    );
    // And by the binary, as it refuses every setting the profile does —
    // exit status 2, the profile and the setting named — before anything in
    // the directory or beside it changes: no opt-in recorded in the key
    // table, no adoption beacon on the log, no marker, no audit trail.
    if enforceable {
        let before = std::fs::read(switched.join("engram.wal")).expect("the log");
        let (status, said) = exited_or_served(&[
            "127.0.0.1:0".as_ref(),
            "--data-dir".as_ref(),
            switched.as_os_str(),
            "--config".as_ref(),
            config.as_os_str(),
        ]);
        assert_eq!(status, Some(2), "the binary's switch was not refused with status 2:\n{said}");
        assert!(
            !switched.join(engram_server::at_rest::MARKER).exists(),
            "the binary marked the directory before it refused the switch:\n{said}"
        );
        assert!(
            !recorded(&switched),
            "the binary recorded the switch in the key table before it refused it:\n{said}"
        );
        assert!(
            std::fs::read(switched.join("engram.wal")).expect("the log") == before,
            "the binary wrote to the directory's log before it refused the switch:\n{said}"
        );
        assert!(!other.join("audit/audit.wal").exists(), "the audit chain was opened before the refusal");
        assert!(
            said.lines().any(|l| l.starts_with("[engram-server] ")
                && l.contains(&format!("profile = \"production\" refuses {PLAINTEXT_LOG}: "))),
            "the binary's refusal of the switch does not name the profile and {PLAINTEXT_LOG}:\n{said}"
        );
    }
    // A paged directory's checkpoints drop what its log adopted, so the
    // same switch is decided for it as before.
    let paged = engram_server::at_rest::prepare(&sec, &switched)
        .expect("the production profile refused a paged directory's switch to encryption at rest");
    assert!(paged.held_plaintext, "the paged directory's switch adopts what it holds");
    drop(paged);
    let _ = std::fs::remove_dir_all(&switched);

    // A directory switched before, under the default profile, whose log
    // still keeps its two values in the clear: a production boot over its
    // store is refused, before the audit trail is opened.
    let opted = other.join("opted");
    holding_plaintext(&opted, 2);
    let default = SecurityConfig::parse(&production.replace("profile = \"production\"\n", "")).expect("parses");
    let decided = engram_server::at_rest::prepare_resident(&default, &opted)
        .expect("the default profile switches a --data-dir directory that holds plaintext");
    let wal = opted.join("engram.wal");
    {
        let store = engram_store::Store::open_wal_with(&wal, decided.at_rest).expect("the switch's open");
        let ar = store.at_rest().expect("sealed");
        engram_server::at_rest::complete_opt_in(&opted, ar).expect("the switch completes");
        assert_eq!(store.log_records_in_the_clear(), 2, "the store's log keeps two values in the clear");
    }
    // The binary refuses it as the server boots, as it refuses every
    // setting the profile does: exit status 2, the profile, the setting and
    // the count named.
    if enforceable {
        let (status, said) = exited_or_served(&[
            "127.0.0.1:0".as_ref(),
            "--data-dir".as_ref(),
            opted.as_os_str(),
            "--config".as_ref(),
            config.as_os_str(),
        ]);
        assert_eq!(status, Some(2), "the binary's boot was not refused with status 2:\n{said}");
        assert!(
            said.lines().any(|l| l.starts_with(&format!("[engram-server] profile = \"production\" refuses {PLAINTEXT_LOG} "))
                && l.contains("2 record(s)")),
            "the binary's refusal does not name the profile, {PLAINTEXT_LOG} and its count:\n{said}"
        );
        assert!(!other.join("audit/audit.wal").exists(), "the audit chain was opened before the refusal");
    }
    let decided = engram_server::at_rest::prepare_resident(&sec, &opted)
        .expect("a directory already switched is decided for under the production profile");
    let refused = refused_at_boot(sec, move || {
        engram_store::Store::open_wal_with(&wal, decided.at_rest).expect("open")
    })
    .expect("a production server booted over a --data-dir log that keeps plaintext from before encryption at rest");
    assert!(
        refused.contains(PLAINTEXT_LOG) && refused.contains("production") && refused.contains("2 record(s)"),
        "the refusal names neither the profile, {PLAINTEXT_LOG} nor its count: {refused}"
    );
    assert!(!other.join("audit/audit.wal").exists(), "the audit chain was opened before the refusal");
    let _ = std::fs::remove_dir_all(&other);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Run the shipped binary with `args` until it exits or serves, whichever is
/// first, under a minute: its exit status, `None` when it served — a Bolt
/// version was agreed over TLS, through the harness, on the address it said
/// it listens on; it is then stopped — and everything it said. A server that
/// listens and then refuses in its boot has exited, not served.
fn exited_or_served(args: &[&std::ffi::OsStr]) -> (Option<i32>, String) {
    use std::io::{BufRead, Read, Write};
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_engram-server"))
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("run the server");
    let (tx, lines) = std::sync::mpsc::channel();
    let err = child.stderr.take().expect("stderr");
    std::thread::spawn(move || {
        for line in std::io::BufReader::new(err).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let mut said: Vec<String> = Vec::new();
    let mut at: Option<SocketAddr> = None;
    loop {
        if let Some(status) = child.try_wait().expect("the server's status") {
            // Everything it said before it exited.
            while let Ok(l) = lines.recv_timeout(std::time::Duration::from_millis(500)) {
                said.push(l);
            }
            return (status.code(), said.join("\n"));
        }
        while let Ok(l) = lines.try_recv() {
            if at.is_none() && l.contains("listening on") {
                at = l.rsplit("://").next().and_then(|a| a.trim().parse().ok());
            }
            said.push(l);
        }
        if let Some(addr) = at {
            if let Ok(mut s) = engram_test_tls::stream(addr) {
                let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                let mut v = [0u8; 4];
                let preamble = [0x60, 0x60, 0xB0, 0x17, 0, 0, 4, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
                if s.write_all(&preamble).is_ok() && s.read_exact(&mut v).is_ok() {
                    let _ = child.kill();
                    let _ = child.wait();
                    // Everything it said before it served, read to the
                    // pipe's end: a boot's lines can still be on their way.
                    while let Ok(l) = lines.recv_timeout(std::time::Duration::from_millis(500)) {
                        said.push(l);
                    }
                    return (None, said.join("\n"));
                }
            }
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("the server neither exited nor served within a minute:\n{}", said.join("\n"));
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// The production profile's bounds on what one statement may take of the
/// process are set on the server's command line, not in the file, so the
/// binary holds them to the profile itself once its configuration is read,
/// before the data directory is locked or the port bound, and refuses as it
/// refuses every setting the profile does: exit status 2, the profile and
/// the setting named (ledger L-759). No row budget (`--row-budget 0`) and no
/// memory ceiling (`--memory-max-mb 0`) are refused so, and so is a ceiling
/// this process cannot enforce: the governor reads the memory the platform
/// holds against the process (Linux, Windows and macOS each have a reader),
/// and where that cannot be read nothing refuses a statement as the process
/// grows. So are no authentication threads (`--auth-threads 0`), with which
/// logins count to no tenant (ledger L-1373), and the realm share of the
/// engine workers off (`--no-realm-worker-share`, ledger L-1473), with which
/// one tenant's sessions can hold every worker; and audit aggregation off
/// (`--no-audit-aggregation`) and the reserve-based share of the workers
/// (`--realm-worker-reserve N`), two more measurement arms (ledger L-1686).
/// So is a server with nowhere to keep its audit trail, which is
/// found from the command line's data directory as well as the file. Where
/// the ceiling is enforced, the same file and command line serve: the
/// production profile's positive control, on every platform with a reader.
#[test]
fn the_server_binary_refuses_an_unbounded_production_server_before_its_lock_and_its_port() {
    let dir = std::env::temp_dir().join(format!("engram-cfg-production-binary-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    for d in ["audit", "keys"] {
        std::fs::create_dir_all(dir.join(d)).expect("dir");
    }
    let p = |rel: &str| dir.join(rel).display().to_string().replace('\\', "/");
    // A production server keeps its beacons on another filesystem from its
    // chain, and refuses before the bounds are asked about without one.
    let Some(elsewhere) = another_filesystem(&dir, "cfg-production-binary-beacons") else {
        assert!(
            std::env::var_os("CI").is_none(),
            "no filesystem but the temporary directory's was found in CI, so no production server can be \
             booted. Set ENGRAM_TEST_OTHER_FILESYSTEM to a directory on another filesystem"
        );
        eprintln!(
            "SKIP: no filesystem but the temporary directory's was found, so no production server can be \
             booted. Set ENGRAM_TEST_OTHER_FILESYSTEM to a directory on another filesystem"
        );
        let _ = std::fs::remove_dir_all(&dir);
        return;
    };
    let opts = engram_keystore::CreateOptions {
        split: (2, 3),
        ..engram_keystore::CreateOptions::default()
    };
    engram_keystore::Keystore::create_split(
        &dir.join("keys/keystore"),
        &dir.join("shares"),
        &engram_crypto::SystemKeyRng::new(),
        opts,
    )
    .expect("the split ceremony");
    let config = dir.join("engram.toml");
    std::fs::write(
        &config,
        format!(
            "profile = \"production\"\n[auth]\nbootstrap_minutes = 0\n\n\
             [keys]\nkeystore = '{}'\nunlock_shares = ['file:{}', 'file:{}']\n\n\
             [audit]\ndir = '{}'\nbeacons = '{}'\n\n{}",
            p("keys/keystore"),
            p("shares/share-1"),
            p("shares/share-3"),
            p("audit"),
            elsewhere.join("beacons").display().to_string().replace('\\', "/"),
            pki().tls_section(),
        ),
    )
    .expect("write the configuration");
    let enforceable = engram_server::memory_ceiling_enforceable();
    let mut cases: Vec<(&[&str], &str)> = vec![
        (&["--row-budget", "0"], "an unlimited row budget (--row-budget 0)"),
        (&["--memory-max-mb", "0"], "no memory ceiling (--memory-max-mb 0)"),
        (&["--auth-threads", "0"], "auth_threads = 0"),
        // The realm share of the engine workers off, the lever's switch on
        // the command line (ledger L-1473).
        (&["--no-realm-worker-share"], "realm_worker_share = false"),
        // Audit aggregation off and the reserve-based share of the workers,
        // the two levers' switches (ledger L-1686).
        (&["--no-audit-aggregation"], "audit_aggregation = false"),
        (&["--realm-worker-reserve", "2"], "realm_worker_reserve"),
    ];
    if !enforceable {
        cases.push((&[], "a memory ceiling this process cannot enforce"));
    }
    for (flags, setting) in cases {
        let mut args: Vec<&std::ffi::OsStr> = vec!["127.0.0.1:0".as_ref(), "--config".as_ref(), config.as_os_str()];
        args.extend(flags.iter().map(std::ffi::OsStr::new));
        let (status, said) = exited_or_served(&args);
        assert_eq!(status, Some(2), "{flags:?}: a production server was not refused with status 2:\n{said}");
        assert!(
            said.contains(&format!("[engram-server] profile = \"production\" refuses {setting}: ")),
            "{flags:?}: the refusal does not name the profile and {setting}:\n{said}"
        );
        assert!(!dir.join("audit/audit.wal").exists(), "{flags:?}: the audit chain was opened before the refusal");
    }
    // A production server with nowhere to keep its audit trail — no data
    // directory, and no `[audit] dir` — is found from the command line as
    // well as the file, and refused the same way.
    let nowhere = dir.join("nowhere.toml");
    std::fs::write(
        &nowhere,
        format!(
            "profile = \"production\"\n[auth]\nbootstrap_minutes = 0\n\n\
             [keys]\nkeystore = '{}'\nunlock_shares = ['file:{}', 'file:{}']\n\n{}",
            p("keys/keystore"),
            p("shares/share-1"),
            p("shares/share-3"),
            pki().tls_section(),
        ),
    )
    .expect("write the configuration");
    let (status, said) = exited_or_served(&["127.0.0.1:0".as_ref(), "--config".as_ref(), nowhere.as_os_str()]);
    assert_eq!(status, Some(2), "a production server with no audit trail was not refused with status 2:\n{said}");
    assert!(
        said.contains("[engram-server] profile = \"production\" refuses a server with no audit trail: "),
        "the refusal does not name the profile and the missing audit trail:\n{said}"
    );
    // Where the ceiling is enforced, the same file and command line serve.
    if enforceable {
        let (status, said) = exited_or_served(&["127.0.0.1:0".as_ref(), "--config".as_ref(), config.as_os_str()]);
        assert_eq!(status, None, "a production server whose ceiling is enforced did not serve:\n{said}");
    }
    let _ = std::fs::remove_dir_all(&elsewhere);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A server-side file export under `profile = "production"` is not refused —
/// a key holder keeps a cleartext export (owner direction, 2026-09-30) — but
/// there it is a weakened default: each cleartext export is said in the log
/// and on its own audit record, and the `[export] dir` that makes one possible
/// is reported at boot among the weakened defaults, which the configuration's
/// audit record carries (remediation plan M22). Under the default profile the
/// directory is a key holder's ordinary way out, and is not reported.
#[test]
fn the_production_profile_reports_an_export_directory_as_a_weakened_default() {
    let config = |profile: &str| {
        format!(
            "{profile}[auth]\nbootstrap_minutes = 0\n[keys]\nkeystore = '/srv/engram/keys/keystore'\n\
             unlock_shares = ['file:/run/engram/share-1', 'file:/run/engram/share-2']\n\
             [export]\ndir = '/srv/engram-exports'\n"
        )
    };
    let loopback = addr("127.0.0.1:7687");
    let production = SecurityConfig::parse(&config("profile = \"production\"\n"))
        .expect("the production profile refused an export directory");
    let w = production.weakened(loopback);
    assert!(
        w.iter()
            .any(|x| x.starts_with("export.dir") && x.contains("/srv/engram-exports") && x.contains("in the clear")),
        "the export directory is not reported as a weakened default under the production profile: {w:?}"
    );
    let w = SecurityConfig::parse(&config("")).expect("parses").weakened(loopback);
    assert!(
        !w.iter().any(|x| x.starts_with("export.dir")),
        "the default profile reports the export directory: {w:?}"
    );
}

/// A syslog export target without `tls` sends every record it exports
/// across the network readable, and a collector cannot tell one altered on
/// the way: a weakened default, one line for each such target, naming its
/// address. A target on loopback crosses no network, and one over TLS is not
/// one. The line reaches the configuration's audit record with every other
/// (`every_weakened_default_printed_at_boot_is_in_the_configuration_record`
/// boots with one).
#[test]
fn a_plaintext_syslog_export_is_a_reported_weakening() {
    let with = |targets: &str| {
        SecurityConfig::parse(&format!("{KEYS}[audit]\ndir = \"a\"\nbeacons = \"b\"\n{targets}"))
            .expect("parses")
            .weakened(addr("127.0.0.1:1"))
    };
    let syslog = |address: &str, tls: &str| {
        format!("[[audit.export]]\nkind = \"syslog\"\naddress = \"{address}\"\n{tls}")
    };
    let exports = |w: &[String]| -> Vec<String> { w.iter().filter(|x| x.starts_with("audit.export")).cloned().collect() };

    let plain = exports(&with(&syslog("siem.example:514", "")));
    assert_eq!(plain.len(), 1, "a plaintext syslog target is not reported as weakened: {plain:?}");
    assert!(
        plain[0].contains("siem.example:514") && plain[0].contains("tls") && plain[0].contains("readable"),
        "the line names the target and what crosses the network: {}",
        plain[0]
    );
    let two = exports(&with(&format!(
        "{}{}",
        syslog("siem-a.example:514", "tls = false\n"),
        syslog("10.0.0.7:514", "")
    )));
    assert!(
        two.len() == 2 && two[0].contains("siem-a.example:514") && two[1].contains("10.0.0.7:514"),
        "each plaintext target has its own line: {two:?}"
    );
    let tls = exports(&with(&syslog("siem.example:6514", "tls = true\nca = \"/etc/ca.pem\"\n")));
    assert!(tls.is_empty(), "a syslog target over TLS is reported as weakened: {tls:?}");
    for local in ["127.0.0.1:514", "[::1]:514", "localhost:514"] {
        let w = exports(&with(&syslog(local, "")));
        assert!(w.is_empty(), "a syslog target on loopback, {local}, is reported as weakened: {w:?}");
    }
    let jsonl = exports(&with("[[audit.export]]\nkind = \"jsonl\"\npath = \"stdout\"\n"));
    assert!(jsonl.is_empty(), "a JSON Lines export is reported as weakened: {jsonl:?}");
}

/// A trail may go `beacon_interval_secs` without a beacon, and a kill, a
/// crash or a power loss publishes none, so that much of the chain's end can
/// be cut unseen. Past five minutes that is a weakened default, one line
/// naming the setting and its value, which reaches the configuration's audit
/// record with every other. The default minute, and anything up to five, is
/// not one, and neither is any interval of a trail that is not kept.
#[test]
fn a_long_beacon_interval_is_a_reported_weakening() {
    let with = |audit: &str, secs: u64| {
        SecurityConfig::parse(&format!("{KEYS}[audit]\n{audit}beacon_interval_secs = {secs}\n"))
            .expect("parses")
            .weakened(addr("127.0.0.1:1"))
    };
    let kept = "dir = \"a\"\nbeacons = \"b\"\n";
    let interval = |w: &[String]| -> Vec<String> {
        w.iter().filter(|x| x.starts_with("audit.beacon_interval_secs")).cloned().collect()
    };
    let long = interval(&with(kept, 3600));
    assert_eq!(long.len(), 1, "an hour between beacons is not reported as weakened: {long:?}");
    assert!(
        long[0].starts_with("audit.beacon_interval_secs = 3600:") && long[0].contains("unseen"),
        "the line names the setting, its value and what it weakens: {}",
        long[0]
    );
    for short in [1, 60, 300] {
        let w = interval(&with(kept, short));
        assert!(w.is_empty(), "a beacon every {short} s is reported as weakened: {w:?}");
    }
    let off = interval(&with("enabled = false\n", 3600));
    assert!(off.is_empty(), "the interval of a trail that is not kept is reported: {off:?}");
}

/// The beacon interval is how much of the end of the audit chain a kill, a
/// crash or a power loss can cut without anyone seeing it, so the production
/// profile refuses one past five minutes, by the setting's name, as the file
/// is read (ledger L-810, the owner's decision of 2026-10-17). Five minutes
/// and less is accepted, and without the profile a longer interval is the
/// weakened default `a_long_beacon_interval_is_a_reported_weakening` shows.
#[test]
fn a_beacon_interval_past_five_minutes_is_refused_under_the_production_profile() {
    let with = |profile: &str, secs: u64| {
        SecurityConfig::parse(&format!(
            "{profile}[auth]\nbootstrap_minutes = 0\n[keys]\nkeystore = '/srv/engram/keys/keystore'\n\
             unlock_shares = ['file:/run/engram/share-1', 'file:/run/engram/share-2']\n\
             [audit]\ndir = '/srv/engram/audit'\nbeacons = '/var/lib/engram-beacons/beacons'\n\
             beacon_interval_secs = {secs}\n{}",
            pki().tls_section()
        ))
    };
    let production = "profile = \"production\"\n";
    for secs in [301, 3600] {
        let told = match with(production, secs) {
            Ok(_) => panic!("the production profile accepted a beacon every {secs} s"),
            Err(e) => e.to_string(),
        };
        assert!(
            told.contains("audit.beacon_interval_secs") && told.contains("production") && told.contains("300"),
            "the refusal names neither the profile, audit.beacon_interval_secs nor the five minutes allowed: {told}"
        );
    }
    for secs in [1, 60, 300] {
        if let Err(e) = with(production, secs) {
            panic!("the production profile refused a beacon every {secs} s: {e}");
        }
    }
    let w = with("", 301).expect("a long interval is accepted without the profile").weakened(addr("127.0.0.1:1"));
    assert!(
        w.iter().any(|x| x.starts_with("audit.beacon_interval_secs = 301:")),
        "a long interval is not the weakened default it was without the profile: {w:?}"
    );
}

/// A record is kept at least its retention, so a retention of zero days
/// keeps it only until the trail's next rotation drops it: the trail then
/// holds no evidence older than its rotation interval. That is a weakened
/// default, one line for the default retention and one for each class set to
/// zero, naming the setting, which reaches the configuration's audit record
/// with every other; the production profile refuses it. A retention of a day
/// or more is not one, and neither is any retention of a trail that is not
/// kept.
#[test]
fn a_retention_of_zero_days_is_a_reported_weakening() {
    let with = |audit: &str| {
        SecurityConfig::parse(&format!("{KEYS}[audit]\n{audit}"))
            .expect("parses")
            .weakened(addr("127.0.0.1:1"))
    };
    let kept = "dir = \"a\"\nbeacons = \"b\"\n";
    let retention =
        |w: &[String]| -> Vec<String> { w.iter().filter(|x| x.starts_with("audit.retention")).cloned().collect() };
    let none = retention(&with(&format!("{kept}retention_days = 0\n")));
    assert_eq!(none.len(), 1, "a retention of zero days is not reported as weakened: {none:?}");
    assert!(
        none[0].starts_with("audit.retention_days = 0:") && none[0].contains("next rotation"),
        "the line names the setting and what it drops: {}",
        none[0]
    );
    let class = retention(&with(&format!("{kept}retention = {{ session = 0, key = 730 }}\n")));
    assert!(
        class.len() == 1 && class[0].starts_with("audit.retention.session = 0:") && class[0].contains("next rotation"),
        "a class kept for zero days is not reported, by its name, as weakened: {class:?}"
    );
    for days in [1, 365] {
        let w = retention(&with(&format!("{kept}retention_days = {days}\nretention = {{ session = {days} }}\n")));
        assert!(w.is_empty(), "a retention of {days} day(s) is reported as weakened: {w:?}");
    }
    let off = retention(&with("enabled = false\nretention_days = 0\n"));
    assert!(off.is_empty(), "the retention of a trail that is not kept is reported: {off:?}");
}

/// An approval of an `ERASE SUBJECT` request after a restart learns that the
/// erasure was made already from the trail's privileged record of it
/// (L-1706). `privileged` records kept for less time than a request stays
/// approvable can rotate away while the request still waits, and approved
/// again it erases again (L-1794): so a privileged retention shorter than
/// `request_window_hours` is a weakened default, named with both settings,
/// whether the class's own retention or `retention_days` sets it; the
/// production profile refuses it (`the_production_profile_refuses_each_weakening`).
/// One at least as long is not, nor one where no request is made — dual
/// control off — or no trail is kept.
#[test]
fn a_privileged_retention_shorter_than_the_request_window_is_a_reported_weakening() {
    let with = |auth: &str, audit: &str| {
        SecurityConfig::parse(&format!("{KEYS}[auth]\n{auth}[audit]\n{audit}"))
            .expect("parses")
            .weakened(addr("127.0.0.1:1"))
    };
    let kept = "dir = \"a\"\nbeacons = \"b\"\n";
    let named = |w: &[String]| -> Vec<String> {
        w.iter()
            .filter(|x| x.starts_with("audit.retention.privileged shorter than auth.request_window_hours"))
            .cloned()
            .collect()
    };
    for (what, audit) in [
        ("the class's own retention", format!("{kept}retention = {{ privileged = 1 }}\n")),
        ("retention_days", format!("{kept}retention_days = 1\n")),
    ] {
        let short = named(&with("request_window_hours = 48\n", &audit));
        assert!(
            short.len() == 1 && short[0].contains("48 hours") && short[0].contains("1 day") && short[0].contains("erases again"),
            "a privileged retention ({what}) shorter than the request window is not named, with both settings, as \
             weakened: {short:?}"
        );
    }
    for (what, auth, audit) in [
        ("as long as the window", "request_window_hours = 24\n", format!("{kept}retention = {{ privileged = 1 }}\n")),
        ("longer than the window", "request_window_hours = 48\n", format!("{kept}retention = {{ privileged = 3 }}\n")),
        ("the default retention", "request_window_hours = 48\n", kept.to_string()),
        ("dual control off", "dual_control = false\nrequest_window_hours = 48\n", format!("{kept}retention_days = 1\n")),
        ("no trail kept", "request_window_hours = 48\n", "enabled = false\nretention_days = 1\n".to_string()),
    ] {
        let w = named(&with(auth, &audit));
        assert!(w.is_empty(), "a privileged retention {what} is reported as weakened: {w:?}");
    }
}

/// Keys the book names whose effect no test drives from a configuration
/// file, each set in one to a value that is not its default and read back
/// from the setting the server takes it from: the single sign-on claims,
/// algorithms, authority, key set, step-up lists, leeway and introspection
/// cache, the token lifetime, the request window, a role confined to a
/// realm, a configured grant's expiry, the interval between refusal records,
/// OpenBao's authority, namespace and timeout, the Transit mount and prefix,
/// tenant-key rotation, the backup reminder, a tenant key's mount and
/// namespace, the PKI mount and the Kubernetes login's mount, role and token
/// file. A key the parser drops between the file and its setting fails here.
/// The KV version 2 mount a server whose every key OpenBao wraps records its
/// key table's generation in (L-1563): `secret` unless `[keys] anchor_mount`
/// names another, as a deployment whose KV mount has another name needs; the
/// record is `<anchor_mount>/data/<transit_prefix>key-table`. One that is
/// not a mount's name — empty, a slash at either end, an empty, `.` or `..`
/// segment, or a character outside letters, digits, `-`, `_`, `.` and the
/// `/` between segments — is refused by name.
#[test]
fn the_key_tables_anchor_is_recorded_at_the_kv_mount_the_file_names() {
    use engram_server::config::KeyCustodian;
    let base = "[bao]\naddress = \"https://bao.internal:8200\"\nca = \"/etc/engram/bao-ca.pem\"\n\n\
                [bao.auth]\nmethod = \"kubernetes\"\nrole = \"engram-server\"\n\
                jwt_file = \"/var/run/secrets/engram/token\"\n\n\
                [keys]\nkeystore = \"/var/lib/engram-keys/keys\"\ncustodian = \"bao\"\n";
    let anchor = |more: &str| -> Result<String, String> {
        let cfg = SecurityConfig::parse(&format!("{base}{more}")).map_err(|e| e.to_string())?;
        match cfg.keys.expect("[keys]").custodian {
            KeyCustodian::Bao { anchor_mount, prefix, .. } => Ok(engram_server::at_rest::key_table_anchor_path(&anchor_mount, &prefix)),
            other => panic!("custodian = \"bao\" parsed as {other:?}"),
        }
    };
    assert_eq!(anchor(""), Ok("secret/data/engram-realm-key-table".to_string()), "the default");
    assert_eq!(
        anchor("anchor_mount = \"kv-eu\"\ntransit_prefix = \"tenant-\"\n"),
        Ok("kv-eu/data/tenant-key-table".to_string())
    );
    assert_eq!(anchor("anchor_mount = \"team/kv\"\n"), Ok("team/kv/data/engram-realm-key-table".to_string()));
    assert_eq!(anchor("anchor_mount = \"team/data\"\n"), Ok("team/data/data/engram-realm-key-table".to_string()));
    assert_eq!(anchor("anchor_mount = \"kv_v2.eu-1\"\n"), Ok("kv_v2.eu-1/data/engram-realm-key-table".to_string()));
    // A name the request's URL would carry unencoded — a query, a fragment,
    // an escape, a space — names no mount, and is refused by name too
    // (the review of L-1563).
    for bad in [
        "\"\"", "\"/kv\"", "\"kv/\"", "\"team//kv\"", "\"../kv\"", "\"kv?x=1\"", "\"kv#frag\"", "\"kv%2fdata\"",
        "\"team kv\"", "\"kv\\t\"", "\"kv\\\\data\"", "\"ké\"",
    ] {
        let refused = anchor(&format!("anchor_mount = {bad}\n")).expect_err("a mount that is not one was taken");
        assert!(refused.contains("anchor_mount") && refused.contains("is not a mount"), "{bad}: {refused}");
    }
}

#[test]
fn keys_set_in_the_file_reach_the_settings_the_server_reads() {
    use engram_server::config::{BaoAuthSetting, KeyCustodian};

    let bao = "[bao]\naddress = \"https://bao.internal:8200\"\nca = \"/etc/engram/bao-ca.pem\"\n\
               namespace = \"engram\"\ntimeout_secs = 4\n\n\
               [bao.auth]\nmethod = \"kubernetes\"\nmount = \"k8s-eu\"\nrole = \"engram-server\"\n\
               jwt_file = \"/var/run/secrets/engram/token\"\n";
    let cfg = SecurityConfig::parse(&format!(
        "[auth]\nmax_token_lifetime_secs = 900\nrequest_window_hours = 6\n\n\
         [[auth.role]]\nname = \"reader\"\n\n\
         [[auth.role]]\nname = \"analysts\"\nrealm = 7\n\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:7\"\n\
         valid_until_ms = 1900000000000\n\n\
         [limits]\naudit_every_seconds = 30\n\n\
         [[oidc.issuer]]\nissuer = \"https://auth.example.com\"\naudiences = [\"engram\"]\n\
         jwks_uri = \"https://auth.example.com/keys\"\nca = \"/etc/engram/idp-ca.pem\"\n\
         algorithms = [\"ES256\"]\n\
         org_claim = \"org\"\nroles_claim = \"roles\"\nmetadata_claim = \"attributes\"\n\
         strong_amr = [\"hwk\"]\nstrong_acr = [\"phr\"]\nleeway_secs = 5\n\n\
         [oidc.issuer.introspection]\nendpoint = \"https://auth.example.com/introspect\"\n\
         client_id = \"engram\"\nclient_secret = \"file:/run/secrets/introspection\"\ncache_secs = 15\n\n\
         {bao}\n\
         [keys]\nkeystore = \"/var/lib/engram-keys/keys\"\ncustodian = \"bao\"\n\
         transit_mount = \"transit-eu\"\ntransit_prefix = \"tenant-\"\nrotate_every_days = 30\n\
         verify_backup_within_days = 7\n\n\
         [[keys.tenant]]\nname = \"acme\"\nkey = \"acme-root\"\nrealm = 7\nmount = \"acme-transit\"\n\
         namespace = \"acme-ns\"\n"
    ))
    .expect("parses");

    assert_eq!(cfg.auth.max_token_lifetime_secs, 900);
    assert_eq!(cfg.auth.request_window_hours, 6);
    assert!(cfg.auth.roles.contains(&("analysts".to_string(), Some(7))), "{:?}", cfg.auth.roles);
    assert_eq!(cfg.auth.grants[0].grant.valid_until_ms(), Some(1_900_000_000_000));
    assert_eq!(cfg.limits.limits.audit_every_ms, 30_000);

    let issuer = &cfg.oidc[0];
    assert_eq!(issuer.jwks_uri.as_deref(), Some("https://auth.example.com/keys"));
    assert_eq!(issuer.ca.as_deref(), Some(std::path::Path::new("/etc/engram/idp-ca.pem")));
    assert_eq!(issuer.algorithms, ["ES256"]);
    assert_eq!(issuer.org_claim.as_deref(), Some("org"));
    assert_eq!(issuer.roles_claim.as_deref(), Some("roles"));
    assert_eq!(issuer.metadata_claim.as_deref(), Some("attributes"));
    assert_eq!(issuer.strong_amr.as_deref(), Some(&["hwk".to_string()][..]));
    assert_eq!(issuer.strong_acr, ["phr"]);
    assert_eq!(issuer.leeway_secs, 5);
    assert_eq!(issuer.introspection.as_ref().map(|i| i.cache_secs), Some(15));

    let keys = cfg.keys.as_ref().expect("keys");
    assert_eq!(
        keys.custodian,
        KeyCustodian::Bao {
            mount: "transit-eu".into(),
            prefix: "tenant-".into(),
            anchor_mount: "secret".into()
        }
    );
    assert_eq!(keys.rotate_every_days, 30);
    assert_eq!(keys.verify_backup_within_days, 7);
    assert_eq!(keys.tenants[0].mount, "acme-transit");
    assert_eq!(keys.tenants[0].namespace.as_deref(), Some("acme-ns"));
    let connection = cfg.bao.as_ref().expect("bao");
    assert_eq!(connection.ca.as_deref(), Some(std::path::Path::new("/etc/engram/bao-ca.pem")));
    assert_eq!(connection.namespace.as_deref(), Some("engram"));
    assert_eq!(connection.timeout_secs, 4);
    let auth = &connection.auth;
    assert!(
        matches!(auth, BaoAuthSetting::Kubernetes { mount, role, jwt_file }
            if mount == "k8s-eu" && role == "engram-server"
                && jwt_file == std::path::Path::new("/var/run/secrets/engram/token")),
        "{auth:?}"
    );

    let pki = SecurityConfig::parse(&format!(
        "{bao}\n[tls]\n[tls.bao_pki]\nmount = \"pki-eu\"\nrole = \"engram\"\ncommon_name = \"engram.internal\"\n"
    ))
    .expect("parses");
    let mount = pki.tls.as_ref().and_then(|t| t.pki.as_ref()).map(|p| p.mount.clone());
    assert_eq!(mount.as_deref(), Some("pki-eu"));
}

/// A realm's own statement timeout (decision D8): a `[[limits.realm]]` table
/// names a realm and the bound its statements run under, shorter or longer
/// than the server's, and every realm no table names runs under `[limits]
/// statement_timeout_seconds`. A realm's `0` is no bound, reported by realm
/// as a weakened default. Each bound is on the configuration's record, and a
/// realm named twice, a table without its bound and a key it does not know
/// are refused by name.
#[test]
fn a_realms_own_statement_timeout_bounds_only_its_statements() {
    use engram_key::Realm;
    let loopback = addr("127.0.0.1:7687");
    let text = "[limits]\nstatement_timeout_seconds = 600\n\n\
                [[limits.realm]]\nrealm = 2\nstatement_timeout_seconds = 60\n\n\
                [[limits.realm]]\nrealm = 3\nstatement_timeout_seconds = 7200\n";
    let cfg = SecurityConfig::parse(text).expect("parses");
    let l = &cfg.limits;
    assert_eq!(l.statement_timeout_secs_in(Realm(2)), 60, "realm 2's own, shorter than the server's");
    assert_eq!(l.statement_timeout_secs_in(Realm(3)), 7200, "realm 3's own, longer than the server's");
    for other in [Realm(0), Realm(1), Realm(4)] {
        assert_eq!(l.statement_timeout_secs_in(other), 600, "{other:?} names no bound and runs under the server's");
    }
    assert_eq!(l.statement_timeout_secs, 600, "the server's own bound is its own");
    let weak = cfg.weakened(loopback);
    assert!(!weak.iter().any(|w| w.contains("statement_timeout")), "a bound weakens nothing: {weak:?}");

    // A realm's 0 is none, and said by realm; the others keep theirs.
    let none = format!("{text}\n[[limits.realm]]\nrealm = 5\nstatement_timeout_seconds = 0\n");
    let none = SecurityConfig::parse(&none).expect("parses");
    assert_eq!(none.limits.statement_timeout_secs_in(Realm(5)), 0);
    assert_eq!(none.limits.statement_timeout_secs_in(Realm(2)), 60);
    let weak: Vec<String> =
        none.weakened(loopback).into_iter().filter(|w| w.contains("statement_timeout")).collect();
    assert_eq!(weak.len(), 1, "{weak:?}");
    assert!(weak[0].starts_with("limits.realm 5: statement_timeout_seconds = 0"), "{weak:?}");

    // On the record: each realm's bound moves the digest.
    let plain = SecurityConfig::parse("[limits]\nstatement_timeout_seconds = 600\n").expect("parses");
    let moved = SecurityConfig::parse(&text.replace("= 60\n", "= 61\n")).expect("parses");
    let mut seen = std::collections::BTreeSet::new();
    for c in [&plain, &cfg, &none, &moved] {
        assert!(seen.insert(c.digest()), "a realm's bound did not move the digest:\n{}", c.render());
    }

    // Refused, by name.
    for (text, says) in [
        (
            "[[limits.realm]]\nrealm = 2\nstatement_timeout_seconds = 60\n\
             [[limits.realm]]\nrealm = 2\nstatement_timeout_seconds = 30\n",
            "limits.realm 2 is declared twice",
        ),
        ("[[limits.realm]]\nrealm = 2\n", "missing field `statement_timeout_seconds`"),
        ("[[limits.realm]]\nstatement_timeout_seconds = 60\n", "missing field `realm`"),
        (
            "[[limits.realm]]\nrealm = 2\nstatement_timeout_seconds = 60\nstatement_timout_seconds = 30\n",
            "unknown field `statement_timout_seconds`",
        ),
    ] {
        match SecurityConfig::parse(text) {
            Ok(_) => panic!("accepted:\n{text}"),
            Err(e) => assert!(e.to_string().contains(says), "the refusal does not say {says:?}: {e}"),
        }
    }
}

/// `profile = "development"` (decision D11) is a profile of its own: parsed,
/// on the configuration's record — its digest moves — reported at boot as
/// the weakened default it is, and named on the binary's configuration line
/// beside the digest, as every profile is.
#[test]
fn the_development_profile_is_parsed_and_named_at_boot() {
    use engram_server::config::Profile;
    use std::io::BufRead;
    let loopback = addr("127.0.0.1:7687");
    let dev = SecurityConfig::parse("profile = \"development\"\n").expect("the development profile is a profile");
    assert_eq!(dev.profile, Profile::Development);
    assert!(dev.render().contains("profile=Development"), "{}", dev.render());
    let default = SecurityConfig::parse("").expect("parses");
    assert_ne!(dev.digest(), default.digest(), "the profile did not move the digest");
    let said = dev.weakened(loopback);
    assert!(
        said.iter().any(|w| w.starts_with("profile = \"development\"") && w.contains("TLS")),
        "the development profile is not reported as a weakened default: {said:?}"
    );
    assert!(
        !default.weakened(loopback).iter().any(|w| w.starts_with("profile")),
        "the default profile is reported as a weakening"
    );

    // The binary names it at boot, on the configuration's line.
    let dir = std::env::temp_dir().join(format!("engram-cfg-development-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let conf = dir.join("engram.toml");
    // The profile is what is tested: the boot serves the harness's [tls].
    std::fs::write(
        &conf,
        format!("profile = \"development\"\n[auth]\nbootstrap_minutes = 0\n{}", pki().tls_section()),
    )
    .expect("write");
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_engram-server"))
        .arg("127.0.0.1:0")
        .arg("--config")
        .arg(&conf)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("run the server");
    let (tx, lines) = std::sync::mpsc::channel();
    let err = child.stderr.take().expect("stderr");
    std::thread::spawn(move || {
        for line in std::io::BufReader::new(err).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let mut seen = Vec::new();
    let line = loop {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        match lines.recv_timeout(left) {
            Ok(l) if l.contains("configuration:") => break l,
            Ok(l) => seen.push(l),
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("the server never reported its configuration:\n{}", seen.join("\n"));
            }
        }
    };
    // The weakened defaults are the boot's one list (remediation plan M33),
    // said together after the configuration's line once the boot has found
    // what it weakens: the lines up to the list are skipped, and the list is
    // read to its end.
    let reported = std::iter::from_fn(|| lines.recv_timeout(std::time::Duration::from_secs(30)).ok())
        .skip_while(|l| !l.contains("WEAKENED DEFAULT"))
        .take_while(|l| l.contains("WEAKENED DEFAULT"))
        .filter(|l| l.contains("WEAKENED DEFAULT: profile = \"development\""))
        .count();
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        line.contains("profile development") && line.contains("digest"),
        "the configuration line does not name the profile: {line}"
    );
    assert_eq!(reported, 1, "the boot does not report the development profile as a weakened default");
}

/// `[tls] admin_client_ca` (remediation plan M2) is a bundle of its own: it
/// alone satisfies a request for client certificates, it is on the record
/// only when it is set, and it is refused where no client is asked for a
/// certificate. A strong `[[auth.certificate]]` binding needs it — without
/// one nothing could step up — and is refused by name.
#[test]
fn the_administrative_authority_is_a_bundle_of_its_own_and_a_strong_binding_needs_one() {
    let alone = SecurityConfig::parse(&format!(
        "{TLS}client_auth = \"optional\"\nadmin_client_ca = \"file:/etc/engram/tls/admins.pem\"\n"
    ))
    .expect("the administrative authority alone verifies client certificates");
    let t = alone.tls.as_ref().expect("[tls]");
    assert!(t.client_ca.is_none() && t.admin_client_ca.is_some());
    assert!(alone.render().contains("tls.admin_client_ca=file:/etc/engram/tls/admins.pem"), "{}", alone.render());
    let workloads = SecurityConfig::parse(&format!(
        "{TLS}client_auth = \"optional\"\nclient_ca = \"file:/etc/engram/tls/workloads.pem\"\n"
    ))
    .expect("parses");
    assert!(!workloads.render().contains("admin_client_ca"), "an unset bundle is on the record: {}", workloads.render());

    match SecurityConfig::parse(&format!("{TLS}admin_client_ca = \"file:/etc/engram/tls/admins.pem\"\n")) {
        Err(ConfigError::Invalid { detail }) => {
            assert!(detail.contains("admin_client_ca") && detail.contains("client_auth"), "{detail}")
        }
        other => panic!("an administrative authority no client is asked a certificate for was accepted: {other:?}"),
    }
    let strong = "[[auth.certificate]]\nspiffe = \"spiffe://prod/admin\"\nsubject = \"sam\"\n\
                  roles = [\"security_admin\"]\nstrong = true\n";
    let without = format!("{TLS}client_auth = \"optional\"\nclient_ca = \"file:/etc/engram/tls/workloads.pem\"\n{strong}");
    match SecurityConfig::parse(&without) {
        Err(ConfigError::Invalid { detail }) => {
            assert!(detail.contains("\"sam\"") && detail.contains("admin_client_ca"), "{detail}")
        }
        other => panic!("a strong binding with no administrative authority was accepted: {other:?}"),
    }
    SecurityConfig::parse(&format!(
        "{TLS}client_auth = \"optional\"\nadmin_client_ca = \"file:/etc/engram/tls/admins.pem\"\n{strong}"
    ))
    .expect("a strong binding with an administrative authority");
}

/// Either authority verifies a client's certificate, `tls.client_ca` or
/// `tls.admin_client_ca`, so a request for client certificates, or a
/// revocation list, with neither is refused naming both: an operator told
/// only of `client_ca` is not told that the administrative bundle alone
/// would do.
#[test]
fn client_certificates_or_revocation_lists_with_no_authority_name_both_authorities() {
    for (what, text) in [
        ("a request for client certificates", format!("{TLS}client_auth = \"required\"\n")),
        ("a revocation list", format!("{TLS}crls = [\"file:/etc/engram/tls/revoked.pem\"]\n")),
    ] {
        match SecurityConfig::parse(&text) {
            Err(ConfigError::Invalid { detail }) => assert!(
                detail.contains("tls.client_ca") && detail.contains("tls.admin_client_ca"),
                "{what} with no authority was refused naming one of the two: {detail}"
            ),
            other => panic!("{what} with no authority to verify a certificate was accepted: {other:?}"),
        }
    }
    SecurityConfig::parse(&format!(
        "{TLS}client_auth = \"optional\"\nadmin_client_ca = \"file:/etc/engram/tls/admins.pem\"\n\
         crls = [\"file:/etc/engram/tls/revoked.pem\"]\n"
    ))
    .expect("revocation lists beside the administrative authority alone");
}

/// `[audit] subjects_per_tenant` holds each tenant's realm to that many
/// identities in the audit subject table (L-962). It is bounded, from one to
/// a million, and a value outside that is refused naming the setting and its
/// bounds. It is part of the recorded configuration once set, and a file
/// that does not set it keeps its digest.
#[test]
fn the_subject_limit_is_configurable_and_bounded() {
    let with = |n: &str| format!("{KEYS}\n[audit]\ndir = \"/var/lib/engram/audit\"\nsubjects_per_tenant = {n}\n");
    for bad in ["0", "1000001"] {
        let refused = match SecurityConfig::parse(&with(bad)) {
            Ok(_) => panic!("a subjects_per_tenant of {bad} was taken"),
            Err(e) => e.to_string(),
        };
        assert!(
            refused.contains(&format!("audit.subjects_per_tenant = {bad}")) && refused.contains("between 1 and 1000000"),
            "the refusal names the setting and its bounds: {refused}"
        );
    }
    let unset = SecurityConfig::parse(&format!("{KEYS}\n[audit]\ndir = \"/var/lib/engram/audit\"\n")).expect("parses");
    assert_eq!(unset.audit.subjects_per_tenant, engram_audit::DEFAULT_SUBJECTS_PER_TENANT);
    let default = SecurityConfig::parse(&with(&engram_audit::DEFAULT_SUBJECTS_PER_TENANT.to_string())).expect("parses");
    let set = SecurityConfig::parse(&with("500")).expect("parses");
    assert_eq!(set.audit.subjects_per_tenant, 500);
    assert_eq!(unset.digest(), default.digest(), "setting the default changes nothing recorded");
    assert_ne!(unset.digest(), set.digest(), "the limit is part of the recorded configuration");
}

/// `[audit] export_unsent_max_mb` bounds what of the chain may wait past its
/// retention for an export (ledger L-2766). It is bounded itself, and a value
/// outside that is refused naming the setting and its bounds. It is part of
/// the recorded configuration once set, and a file that does not set it keeps
/// its digest.
#[test]
fn the_bound_on_unsent_audit_records_is_configurable_and_bounded() {
    let with = |set: &str| format!("{KEYS}\n[audit]\ndir = \"/var/lib/engram/audit\"\n{set}");
    for bad in ["0", "1048577"] {
        let refused = match SecurityConfig::parse(&with(&format!("export_unsent_max_mb = {bad}\n"))) {
            Ok(_) => panic!("an export_unsent_max_mb of {bad} was taken"),
            Err(e) => e.to_string(),
        };
        assert!(
            refused.contains(&format!("audit.export_unsent_max_mb = {bad}")) && refused.contains("between 1 and 1048576"),
            "the refusal names the setting and its bounds: {refused}"
        );
    }
    let unset = SecurityConfig::parse(&with("")).expect("parses");
    assert_eq!(unset.audit.export_unsent_max_mb, None, "sized from memory unless set");
    let set = SecurityConfig::parse(&with("export_unsent_max_mb = 512\n")).expect("parses");
    assert_eq!(set.audit.export_unsent_max_mb, Some(512));
    assert_ne!(unset.digest(), set.digest(), "the bound is part of the recorded configuration");
}
