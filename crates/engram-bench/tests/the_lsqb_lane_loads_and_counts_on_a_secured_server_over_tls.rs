//! The LSQB lane's loader and runner reach a secured server: over TLS,
//! verifying its certificate, logged on as a tenant's account.
//!
//! The pod's SF1 runs of the security budgets (NEW-1, NEW-3, M26 and the
//! encrypted columns, ledger L-360) load the same corpus into a tenant of one
//! secured server with keys and time LSQB there. `snbload` and `lsqb` reached
//! a server with `Client::connect` alone: plaintext, scheme `none`, which a
//! secured server refuses. They now take the Bolt floor's flags
//! (`engram_bench::floor::TARGET_FLAGS`): `--auth basic:<user>:<password-file>`
//! and `--tls <ca.pem>`, read as `boltfloor` reads them.
//!
//! The server here is the floor's secured arm, in this process: TLS with the
//! test authority's certificate, which the binaries verify against the CA
//! they are given, and two tenants' accounts. `snbload` loads a small corpus
//! as `alice`, which lands in her realm and nowhere else, and `lsqb` counts
//! over it as her, its census reading her graph.
//!
//! The flags fail closed: a password login to a server off this host without
//! `--tls` would send the password in the clear, and a `--tls-name` without
//! `--tls` names a certificate nothing checks, so both are refused by name
//! before anything is sent.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use engram_bench::floor::{Arm, ArmSpec, Login, Tenants};
use engram_cypher::Value;
use engram_test_tls::pki;

/// A scratch directory, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        let d = std::env::temp_dir().join(format!("engram-lsqb-secured-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("the scratch directory");
        Scratch(d)
    }

    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Three people who know one another in turn, in `snbgen`'s export shape.
fn corpus(dir: &Path) {
    std::fs::create_dir_all(dir).expect("the corpus directory");
    let mut n = std::fs::File::create(dir.join("nodes.jsonl")).expect("nodes");
    for id in 1..=3 {
        writeln!(n, r#"{{"i":"p:{id}","l":["Person"],"p":{{"id":{id},"firstName":"P{id}"}}}}"#).expect("a node");
    }
    let mut r = std::fs::File::create(dir.join("rels.jsonl")).expect("rels");
    for (s, d) in [(1, 2), (2, 3)] {
        writeln!(r, r#"{{"s":"p:{s}","d":"p:{d}","t":"KNOWS"}}"#).expect("a relationship");
    }
}

/// `--auth basic:<who>:<file>`, the password in a file of the scratch
/// directory, and `--tls <the test authority>`.
fn secured_flags(scratch: &Scratch, who: &str, password: &str) -> Vec<String> {
    let file = scratch.p(&format!("{who}.password"));
    std::fs::write(&file, format!("{password}\n")).expect("the password file");
    vec![
        "--auth".to_string(),
        format!("basic:{who}:{}", file.display()),
        "--tls".to_string(),
        pki().ca_file().display().to_string(),
    ]
}

fn said(out: &Output) -> String {
    format!(
        "status {}\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

#[test]
fn the_lsqb_lane_loads_and_counts_on_a_secured_server_over_tls() {
    let arm = Arm::boot(ArmSpec::SECURED, 50).expect("the secured arm boots");
    let target = arm.target(Tenants::First);
    let Some(Login::Basic { principal, password }) = target.logins.first().cloned() else {
        panic!("the secured arm's first tenant logs on with a password");
    };
    assert!(target.tls.is_some(), "the secured arm serves TLS");
    let scratch = Scratch::new("load");
    let dir = scratch.p("corpus");
    corpus(&dir);
    let flags = secured_flags(&scratch, &principal, &password);

    let load = Command::new(env!("CARGO_BIN_EXE_snbload"))
        .arg(&dir)
        .arg(&target.addr)
        .args(&flags)
        .output()
        .expect("snbload runs");
    assert!(load.status.success(), "snbload did not load the corpus over TLS as {principal}: {}", said(&load));
    // In the tenant's realm, as its account: the corpus's three people.
    let mut alice = target.connect(0).expect("alice connects");
    let loaded = alice.query("MATCH (p:Person) WHERE p.gid STARTS WITH 'p:' RETURN count(p)").expect("alice reads");
    assert_eq!(loaded, vec![Value::List(vec![Value::Int(3)].into())], "the corpus did not land in alice's realm");
    // And not in the other tenant's.
    let mut bob = arm.target(Tenants::Both).connect(1).expect("bob connects");
    let elsewhere = bob.query("MATCH (p:Person) WHERE p.gid STARTS WITH 'p:' RETURN count(p)").expect("bob reads");
    assert_eq!(elsewhere, vec![Value::List(vec![Value::Int(0)].into())], "the corpus landed in bob's realm");

    let json = scratch.p("lsqb.json");
    let run = Command::new(env!("CARGO_BIN_EXE_lsqb"))
        .arg(&target.addr)
        .args(["--queries", "q1", "--json"])
        .arg(&json)
        .args(&flags)
        .output()
        .expect("lsqb runs");
    let report = std::fs::read_to_string(&json).unwrap_or_else(|e| panic!("lsqb wrote no report ({e}): {}", said(&run)));
    let Ok(Value::Map(m)) = engram_cypher::json::from_json(&report) else {
        panic!("lsqb's report is not a JSON object: {report}");
    };
    assert_eq!(m.get("census_error"), Some(&Value::Null), "lsqb's census failed: {}", said(&run));
    match m.get("census_persons") {
        Some(Value::Int(n)) if *n >= 3 => {}
        other => panic!("lsqb's census read {other:?} people in alice's graph: {}", said(&run)),
    }

    // The SNB harness's Bolt lanes (`harness`, through its `BoltBackend`)
    // take the same flags: its LSQB lane's census reads alice's graph, over
    // TLS, as her. The rig and fairness stamps are this host's, not a
    // bench's, so the run is let through them and then fails; what it shows
    // is that it reached her graph.
    let doc = scratch.p("harness-lsqb.json");
    let run = Command::new(env!("CARGO_BIN_EXE_harness"))
        .args(["lsqb", &target.addr, "--rig", "main-pod-6cpu", "--thread-cap", "1", "--cache-mb", "1"])
        .args(["--allow-rig-mismatch", "--allow-fairness-mismatch", "--queries", "q1", "--json"])
        .arg(&doc)
        .args(&flags)
        .output()
        .expect("harness runs");
    let report = std::fs::read_to_string(&doc).unwrap_or_else(|e| panic!("harness wrote no report ({e}): {}", said(&run)));
    let Ok(Value::Map(m)) = engram_cypher::json::from_json(&report) else {
        panic!("harness's report is not a JSON object: {report}");
    };
    assert_eq!(m.get("engine"), Some(&Value::Str("engram".into())), "harness reached no engram: {}", said(&run));
    let failures = format!("{:?}", m.get("failures"));
    assert!(
        !failures.contains("cannot reach") && !failures.contains("census"),
        "harness did not reach alice's graph as her: {failures}\n{}",
        said(&run)
    );
    assert!(String::from_utf8_lossy(&run.stderr).contains("person(s)"), "no census: {}", said(&run));
    assert!(!said(&run).contains(&password), "harness repeated the password: {}", said(&run));

    // And `cq`, the one-statement client a run administers its server with,
    // reads alice's realm as her, over TLS.
    let run = Command::new(env!("CARGO_BIN_EXE_cq"))
        .arg(&target.addr)
        .args(&flags)
        .arg("MATCH (t:FloorTenant) RETURN t.name")
        .output()
        .expect("cq runs");
    assert!(run.status.success(), "cq did not read alice's realm over TLS: {}", said(&run));
    let out = String::from_utf8_lossy(&run.stdout);
    assert!(out.contains("alice") && !out.contains("bob"), "cq read another realm than alice's: {}", said(&run));

    // The flags are refused by name when they are malformed, before anything
    // is sent: a password is never taken from the command line.
    for exe in [env!("CARGO_BIN_EXE_snbload"), env!("CARGO_BIN_EXE_lsqb")] {
        let mut cmd = Command::new(exe);
        if exe.contains("snbload") {
            cmd.arg(&dir);
        }
        let bad = cmd.arg(&target.addr).args(["--auth", &format!("{principal}:{password}")]).output().expect("runs");
        assert!(!bad.status.success(), "{exe} took a malformed --auth: {}", said(&bad));
        let text = said(&bad);
        assert!(text.contains("--auth takes basic:<user>:<password-file>"), "{exe}: {text}");
        assert!(!text.contains(&password), "{exe} repeated the password: {text}");
    }
    // And a password is never sent in the clear: a login with one, to a
    // server off this host, without --tls, is refused by name before
    // anything is sent; so is a --tls-name without the --tls it would name.
    let mut tls_flags = flags.clone();
    let tls_at = tls_flags.iter().position(|a| a == "--tls").expect("--tls");
    tls_flags.drain(tls_at..tls_at + 2);
    let harness_lane = ["lsqb", OFF_HOST, "--rig", "main-pod-6cpu", "--thread-cap", "1", "--cache-mb", "1"];
    for exe in [env!("CARGO_BIN_EXE_snbload"), env!("CARGO_BIN_EXE_lsqb"), env!("CARGO_BIN_EXE_harness")] {
        for (args, refused) in [
            (tls_flags.clone(), "without --tls"),
            (vec!["--tls-name".to_string(), "localhost".to_string()], "--tls-name without --tls"),
            (vec!["--auth".to_string(), format!("{principal}:{password}")], "--auth takes basic:<user>:<password-file>"),
        ] {
            let mut cmd = Command::new(exe);
            if exe.contains("snbload") {
                cmd.arg(&dir).arg(OFF_HOST);
            } else if exe.contains("harness") {
                cmd.args(harness_lane);
            } else {
                cmd.arg(OFF_HOST);
            }
            let bad = cmd.args(&args).output().expect("runs");
            assert!(!bad.status.success(), "{exe} took {args:?} to {OFF_HOST}: {}", said(&bad));
            let text = said(&bad);
            assert!(text.contains(refused), "{exe} {args:?} was not refused as {refused:?}: {text}");
            assert!(!text.contains(&password), "{exe} repeated the password: {text}");
        }
    }
}

/// `boltfloor --mint-tls` makes a run's own authority: a server configured
/// with what it writes serves TLS that a client trusting its CA alone
/// verifies, and a directory that already holds one is refused, so no run
/// serves an authority another left.
#[test]
fn a_runs_own_authority_is_minted_once_and_served() {
    let scratch = Scratch::new("mint");
    let dir = scratch.p("tls");
    let mint = || Command::new(env!("CARGO_BIN_EXE_boltfloor")).arg("--mint-tls").arg(&dir).output().expect("runs");
    let made = mint();
    assert!(made.status.success(), "the authority was not minted: {}", said(&made));
    for f in ["ca.pem", "server.pem", "server.key"] {
        assert!(dir.join(f).exists(), "{f} was not written: {}", said(&made));
    }
    let again = mint();
    assert!(!again.status.success(), "a second authority was minted over the first: {}", said(&again));
    assert!(said(&again).contains("exists"), "{}", said(&again));
    // A server presenting the minted certificate, reached over loopback by a
    // client that trusts the minted CA alone.
    let lit = |f: &str| format!("'file:{}'", dir.join(f).display());
    let text = format!(
        "[auth]\nmode = \"off\"\n\n[tls]\ncertificate = {}\nprivate_key = {}\n",
        lit("server.pem"),
        lit("server.key")
    );
    let cfg = engram_server::ServerConfig {
        security: Some(std::sync::Arc::new(
            engram_server::config::SecurityConfig::parse(&text).expect("the minted [tls] parses"),
        )),
        ..engram_server::ServerConfig::default()
    };
    let host = engram_server::host::Host::start(
        || (engram_store::Store::new(), engram_key::Realm(1), engram_key::Namespace(1)),
        cfg,
        engram_server::host::HostOptions::default(),
    )
    .expect("a server with the minted certificate boots");
    let served = host.serve(std::net::TcpListener::bind("127.0.0.1:0").expect("bind")).expect("served");
    assert!(served.tls(), "the server does not serve TLS");
    let ca = std::fs::read_to_string(dir.join("ca.pem")).expect("the minted CA");
    let target = engram_bench::floor::Target {
        addr: served.local_addr().to_string(),
        tls: Some((engram_bench::floor::tls_trusting(&ca).expect("the minted CA is trusted"), "localhost".into())),
        logins: Vec::new(),
    };
    let mut c = target.connect(0).expect("a client trusting the minted CA alone verifies the server");
    assert_eq!(c.query("RETURN 1").expect("a statement"), vec![Value::List(vec![Value::Int(1)].into())]);
    // The tests' own authority did not issue it: a client trusting that one
    // alone refuses the server.
    let other = engram_bench::floor::Target {
        tls: Some((engram_bench::floor::tls_trusting(pki().ca_pem()).expect("the tests' CA"), "localhost".into())),
        ..target.clone()
    };
    assert!(other.connect(0).is_err(), "a client that trusts another authority verified the minted certificate");
    drop(served);
    host.shutdown(std::time::Duration::from_secs(10));
}

/// The run's authority issues the client certificate a mutual-TLS server asks
/// for too (`client.pem`, `client.key`): a server whose `[tls]` takes the
/// minted CA as `client_ca` and requires a certificate admits a client given
/// them (`--tls-client-cert`, `--tls-client-key`, read as every harness reads
/// its flags), and refuses one that presents none. The benchmark machine's battery
/// times its mutual-TLS step so (ledger L-1745).
#[test]
fn a_runs_own_authority_issues_the_client_certificate_a_mutual_tls_server_asks_for() {
    let scratch = Scratch::new("mint-client");
    let dir = scratch.p("tls");
    let made = Command::new(env!("CARGO_BIN_EXE_boltfloor")).arg("--mint-tls").arg(&dir).output().expect("runs");
    assert!(made.status.success(), "the authority was not minted: {}", said(&made));
    for f in ["client.pem", "client.key"] {
        assert!(dir.join(f).exists(), "{f}, the client certificate a mutual-TLS server asks for, was not written: {}", said(&made));
    }
    let lit = |f: &str| format!("'file:{}'", dir.join(f).display());
    let text = format!(
        "[auth]\nmode = \"off\"\n\n[tls]\ncertificate = {}\nprivate_key = {}\nclient_auth = \"required\"\nclient_ca = {}\n",
        lit("server.pem"),
        lit("server.key"),
        lit("ca.pem")
    );
    let cfg = engram_server::ServerConfig {
        security: Some(std::sync::Arc::new(
            engram_server::config::SecurityConfig::parse(&text).expect("the mutual-TLS [tls] parses"),
        )),
        ..engram_server::ServerConfig::default()
    };
    let host = engram_server::host::Host::start(
        || (engram_store::Store::new(), engram_key::Realm(1), engram_key::Namespace(1)),
        cfg,
        engram_server::host::HostOptions::default(),
    )
    .expect("a server asking for the minted authority's client certificates boots");
    let served = host.serve(std::net::TcpListener::bind("127.0.0.1:0").expect("bind")).expect("served");
    let addr = served.local_addr().to_string();
    let path = |f: &str| dir.join(f).display().to_string();
    let presenting = vec![
        "--tls".to_string(),
        path("ca.pem"),
        "--tls-client-cert".to_string(),
        path("client.pem"),
        "--tls-client-key".to_string(),
        path("client.key"),
    ];
    let target = engram_bench::floor::target_from_args(&addr, &presenting).expect("the flags of a client certificate");
    let mut c = target.connect(0).expect("a client presenting the minted certificate is admitted");
    assert_eq!(c.query("RETURN 1").expect("a statement"), vec![Value::List(vec![Value::Int(1)].into())]);
    drop(c);
    let bare = engram_bench::floor::target_from_args(&addr, &presenting[..2]).expect("--tls alone");
    let refused = bare.connect(0).and_then(|mut c| c.query("RETURN 1"));
    assert!(refused.is_err(), "a client that presented no certificate was answered: {refused:?}");
    drop(served);
    host.shutdown(std::time::Duration::from_secs(10));
}

/// A client certificate goes with its key and over TLS, or is refused by
/// name before anything is sent: a certificate without its key cannot be
/// presented, and one without `--tls` would be offered on no handshake.
#[test]
fn a_client_certificate_is_taken_only_with_its_key_and_over_tls() {
    let scratch = Scratch::new("client-flags");
    let id = pki().client_identity("engram bench flags", None, 11);
    let cert = scratch.p("client.pem");
    let key = scratch.p("client.key");
    std::fs::write(&cert, &id.cert_pem).expect("the certificate");
    std::fs::write(&key, &id.key_pem).expect("the key");
    let (cert, key) = (cert.display().to_string(), key.display().to_string());
    let ca = pki().ca_file().display().to_string();
    let refused = |argv: Vec<String>, what: &str, says: &str| {
        let why = match engram_bench::floor::target_from_args("127.0.0.1:7687", &argv) {
            Ok(_) => panic!("{what} was taken: {argv:?}"),
            Err(e) => e,
        };
        assert!(why.contains(says), "{what}: the refusal does not say {says:?}: {why}");
    };
    let s = |v: &[&str]| v.iter().map(|a| a.to_string()).collect::<Vec<_>>();
    refused(s(&["--tls", &ca, "--tls-client-cert", &cert]), "a certificate without its key", "go together");
    refused(s(&["--tls", &ca, "--tls-client-key", &key]), "a key without its certificate", "go together");
    refused(
        s(&["--tls-client-cert", &cert, "--tls-client-key", &key]),
        "a client certificate without --tls",
        "without --tls",
    );
    refused(
        s(&["--tls", &ca, "--tls-client-cert", &key, "--tls-client-key", &key]),
        "a certificate file holding no certificate",
        "no certificate",
    );
    assert!(
        engram_bench::floor::target_from_args("127.0.0.1:7687", &s(&["--tls", &ca, "--tls-client-cert", &cert, "--tls-client-key", &key]))
            .is_ok(),
        "a certificate, its key and --tls were refused"
    );
}

/// An address off this host, in the range kept for documentation (RFC 5737),
/// which nothing answers: a refusal must come before any connection to it.
const OFF_HOST: &str = "192.0.2.1:7687";

/// The flags refuse a password login without TLS to anywhere but this host,
/// and a certificate name with no TLS to check it against, by name and
/// before anything is sent; to loopback a login over plaintext is taken, as
/// a server on this host may serve one.
#[test]
fn a_password_goes_off_this_host_only_over_tls_and_a_tls_name_needs_tls() {
    let scratch = Scratch::new("flags");
    let file = scratch.p("someone.password");
    std::fs::write(&file, "a secret\n").expect("the password file");
    let file = file.display().to_string();
    let auth = vec!["--auth".to_string(), format!("basic:someone:{file}")];
    let user = vec!["--user".to_string(), "someone".to_string(), "--password-file".to_string(), file.clone()];
    for login in [&auth, &user] {
        for here in ["127.0.0.1:7687", "localhost:7687", "[::1]:7687", "127.0.0.2:7687"] {
            assert!(
                engram_bench::floor::target_from_args(here, login).is_ok(),
                "a login to {here}, on this host, was refused"
            );
        }
        for away in [OFF_HOST, "bench.example:7687", "10.0.0.7:7687"] {
            let why = match engram_bench::floor::target_from_args(away, login) {
                Ok(_) => panic!("a password login to {away} without --tls was taken"),
                Err(e) => e,
            };
            assert!(why.contains("without --tls") && why.contains(away), "{away}: {why}");
            assert!(!why.contains("a secret"), "the refusal repeated the password: {why}");
            let mut over_tls = login.clone();
            over_tls.extend(["--tls".to_string(), pki().ca_file().display().to_string()]);
            assert!(engram_bench::floor::target_from_args(away, &over_tls).is_ok(), "{away} over TLS was refused");
        }
    }
    let named = vec!["--tls-name".to_string(), "localhost".to_string()];
    let why = match engram_bench::floor::target_from_args("127.0.0.1:7687", &named) {
        Ok(_) => panic!("a --tls-name without --tls was taken"),
        Err(e) => e,
    };
    assert!(why.contains("--tls-name without --tls"), "{why}");
    // With no login, plaintext is still plaintext: nothing secret is sent.
    assert!(engram_bench::floor::target_from_args(OFF_HOST, &[]).is_ok(), "scheme none to another host");
}
