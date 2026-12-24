//! The seeds the `config_parse` fuzz target starts from: configuration files
//! as the book writes them — a server with TLS, client certificates, its
//! namespaces, certificate bindings, roles and grants, an identity provider,
//! limits per realm and audit exports; one whose keys are held in OpenBao and
//! whose certificate OpenBao issues; and local accounts with the built-in
//! keystore — committed as `fuzz/corpus/config_parse/*.seed` (ledger
//! L-839), and each parsed here as the target parses it.
//!
//! The fuzzer mutates from a file the parser takes, so it spends its time in
//! the tables and their checks rather than in TOML's syntax. The seeds are
//! text, so the committed files are pinned byte for byte.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use engram_server::config::SecurityConfig;

/// Every seed: its file name without `.seed`, and the file.
const SEEDS: &[(&str, &str)] = &[
    (
        "a-server-with-tls-tenants-grants-and-an-identity-provider",
        r#"[tls]
certificate     = "/etc/engram/tls/server.pem"
private_key     = "file:/run/secrets/engram-tls-key"
client_auth     = "required"
client_ca       = "/etc/engram/tls/workloads-ca.pem"
admin_client_ca = "/etc/engram/tls/admins-ca.pem"
crls            = ["/etc/engram/tls/workloads.crl.pem"]
min_version     = "1.3"

[[namespace]]
realm = 1
namespace = 2

[[namespace]]
realm = 7
namespace = 1

[[auth.certificate]]
spiffe  = "spiffe://prod.example/ns/billing/sa/ingest"
subject = "billing-ingest"
realms  = [7]
roles   = ["writer"]

[[auth.role]]
name = "reader"

[[auth.grant]]
role     = "reader"
action   = "read"
resource = "realm:7"

[[oidc.issuer]]
issuer     = "https://auth.example.com"
audiences  = ["312345678901234567"]
admin_orgs = ["298765432109876543"]

[limits]
statements_per_second = 200
statement_burst = 400
concurrent_statements = 8
statement_timeout_seconds = 1800

[[limits.realm]]
realm = 2
statement_timeout_seconds = 60

[[audit.export]]
kind = "jsonl"
path = "/var/log/engram/audit.jsonl"

[[audit.export]]
kind = "syslog"
address = "siem.example:6514"
tls = true
ca = "/etc/engram/siem-ca.pem"
"#,
    ),
    (
        "keys-and-a-certificate-from-openbao",
        r#"[tls]
client_auth = "required"
client_ca   = "/etc/engram/tls/workloads-ca.pem"

[tls.bao_pki]
role        = "engram-server"
common_name = "engram.internal"
alt_names   = ["engram.internal", "10.0.4.12"]
ttl         = "72h"

[bao]
address = "https://bao.internal:8200"
ca      = "/etc/engram/bao-ca.pem"

[bao.auth]
method = "kubernetes"
role   = "engram-server"

[keys]
keystore  = "/var/lib/engram-keys/keys"
custodian = "bao"
"#,
    ),
    (
        "local-accounts-and-a-keystore",
        r#"[tls]
certificate = "/etc/engram/tls/server.pem"
private_key = "file:/run/secrets/engram-tls-key"

[[auth.local]]
subject  = "alice"
verifier = "file:/etc/engram/secrets/alice.phc"
realms   = [1]
roles    = ["reader"]

[keys]
keystore             = "/var/lib/engram-keys/keys"
unlock_file          = "/etc/engram/keys/unlock.key"
rotate_every_days    = 30
column_rotation_days = 90

[audit]
dir = "/var/lib/engram-audit"
"#,
    ),
];

/// Where the target's seeds are committed.
fn corpus() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/config_parse")
}

/// The `.seed` files committed, by name.
fn committed() -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    let Ok(entries) = std::fs::read_dir(corpus()) else {
        return out;
    };
    for path in entries.flatten().map(|e| e.path()) {
        if path.extension().is_some_and(|e| e == "seed") {
            let name = path.file_stem().and_then(|s| s.to_str()).unwrap_or_default().to_string();
            out.insert(name, std::fs::read(&path).expect("read a seed"));
        }
    }
    out
}

/// The seeds the fuzzer starts from are the ones written here, name for name
/// and byte for byte, and the target parses them as this suite does.
#[test]
fn the_committed_configuration_seeds_are_the_ones_written_here() {
    let written: BTreeMap<String, Vec<u8>> =
        SEEDS.iter().map(|(name, text)| (name.to_string(), text.as_bytes().to_vec())).collect();
    let committed = committed();
    let names: BTreeSet<&String> = written.keys().chain(committed.keys()).collect();
    let differ: Vec<&String> = names.into_iter().filter(|n| written.get(*n) != committed.get(*n)).collect();
    assert!(
        differ.is_empty(),
        "fuzz/corpus/config_parse and the seeds written here disagree on {differ:?}; rewrite them with \
         `cargo test -p engram-server --test configuration_fuzz_seeds -- --ignored write_the_configuration_fuzz_seeds`"
    );
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/fuzz_targets/config_parse.rs");
    let text = std::fs::read_to_string(&source).expect("the target's source");
    assert!(
        text.contains("SecurityConfig::parse(text)") && text.contains("cfg.weakened("),
        "{} no longer parses its input as this suite does",
        source.display()
    );
}

/// Every seed parses, and has a digest and a boot report, as the target
/// asks of it. A seed the parser refuses would leave the fuzzer starting
/// from the refusal.
#[test]
fn every_configuration_seed_parses() {
    for (name, text) in SEEDS {
        let cfg = SecurityConfig::parse(text).unwrap_or_else(|e| panic!("{name}: {e}"));
        let _ = cfg.digest();
        let _ = cfg.weakened("0.0.0.0:7687".parse().expect("an address"));
    }
}

/// Writes `fuzz/corpus/config_parse/*.seed` from the seeds above, and removes
/// any `.seed` there it no longer writes. Run it when they change:
/// `cargo test -p engram-server --test configuration_fuzz_seeds -- --ignored write_the_configuration_fuzz_seeds`.
#[test]
#[ignore = "writes the fuzz corpus's seeds into the source tree"]
fn write_the_configuration_fuzz_seeds() {
    std::fs::create_dir_all(corpus()).expect("the corpus directory");
    for stale in committed().into_keys().filter(|n| !SEEDS.iter().any(|(s, _)| s == n)) {
        std::fs::remove_file(corpus().join(format!("{stale}.seed"))).expect("remove a seed no longer written");
    }
    for (name, text) in SEEDS {
        std::fs::write(corpus().join(format!("{name}.seed")), text).expect("write a seed");
    }
}
