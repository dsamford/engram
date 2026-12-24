#![allow(clippy::disallowed_methods)]
//! Every `sometimes!` event the OpenBao integration fires is declared by its
//! subsystem, `BaoSeam`, and every one it declares fires.
//!
//! The simulation never links this crate — its states are a live service's,
//! and it owns a clock, a thread and the network — so the sweep's coverage
//! floor never asks that its events fire, and `cargo xtask d3` asks only that
//! each is declared. This test is its floor, in both directions: a `bao.`
//! event the source fires that the subsystem does not declare, a declared
//! event no source fires, and a declared event that never fired under the
//! trace. A counter counted under a name the subsystem does not know fails
//! too, and so does a crash point never reached.
//!
//! Each event is driven on this thread, inside one trace, against the
//! in-process stand-in, by what it says happened, and each step asserts its
//! outcome, so an event fired for the wrong reason fails here as well. The
//! renewal a thread of the crate's own makes in a server is made here by
//! calling it, so what it fires is in the trace.

#[path = "support/mock.rs"]
mod mock;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use engram_bao::{BaoAuth, BaoClient, BaoSeam, BaoSettings, CertRequest, SecretId, TransitCustodian, TransitKey};
use engram_crypto::{
    Custodian, KeyEpoch, KeyError, KeyId, KeyMaterial, KeyRing, KeyRingConfig, KeyTable, MemoryKeyTable,
    OpenOutcome, Secret, SystemKeyRng,
};
use engram_key::{Namespace, Realm};
use engram_observe::{EventTag, register, with_trace};
use mock::MockBao;
use zeroize::Zeroizing;

fn settings(bao: &MockBao, auth: BaoAuth) -> BaoSettings {
    BaoSettings {
        address: bao.address(),
        namespace: None,
        ca_pem: None,
        auth,
        timeout: Duration::from_secs(5),
    }
}

fn root(bao: &MockBao) -> Arc<BaoClient> {
    BaoClient::connect(settings(bao, BaoAuth::Token(Zeroizing::new("root".into())))).expect("connect")
}

fn per_realm(client: &Arc<BaoClient>) -> Arc<TransitCustodian> {
    Arc::new(TransitCustodian::new(
        Arc::clone(client),
        "bao",
        "transit",
        TransitKey::PerRealm {
            prefix: "engram-realm-".into(),
        },
    ))
}

fn ring(table: &Arc<MemoryKeyTable>, c: Arc<dyn Custodian>) -> KeyRing {
    KeyRing::new(
        c,
        Arc::clone(table) as Arc<dyn KeyTable>,
        Arc::new(SystemKeyRng::new()),
        KeyRingConfig::default(),
    )
}

/// An AppRole session's token renewed, a login repeated when renewal was
/// not possible, and a request refused for a token gone logged in again and
/// retried. The stand-in answers a lease in whole seconds and keeps a token
/// for the whole of its lifetime, so tokens living 1,999 ms carry a lease of
/// one second, due for renewal at once, at two thirds of it — nothing waits
/// for it to come due — and live long enough that none expires between two
/// calls unasked.
fn logins() {
    let bao = MockBao::start(Duration::from_millis(1_999));
    bao.add_approle("engram-role", "engram-secret");
    let client = BaoClient::connect(settings(
        &bao,
        BaoAuth::AppRole {
            mount: "approle".into(),
            role_id: "engram-role".into(),
            secret_id: SecretId::fixed(Zeroizing::new("engram-secret".into())),
        },
    ))
    .expect("the first login");
    let count = |line: &str| bao.log().iter().filter(|l| *l == line).count();
    let logins = || count("POST auth/approle/login");
    assert_eq!(logins(), 1);

    client.renew_if_due();
    assert_eq!(count("POST auth/token/renew-self"), 1, "a token due for renewal was not renewed");
    assert_eq!(logins(), 1, "a renewal that succeeded logged in again");

    // The renewal is made and its answer lost: renewal was not possible, so
    // the session logs in again.
    bao.drop_next_answer("auth/token/renew-self");
    client.renew_if_due();
    assert_eq!(count("POST auth/token/renew-self"), 2);
    assert_eq!(logins(), 2, "a renewal that failed did not log in again");

    // Every token gone: the next request is refused, logs in once, and is
    // retried.
    bao.expire_tokens();
    per_realm(&client)
        .wrap(KeyId::new(Realm(1), KeyEpoch(1)), &KeyMaterial::new([1u8; 32]))
        .expect("a wrap refused for the token gone logged in again and was retried");
    assert_eq!(logins(), 3, "one login, and the request retried");
}

/// A request the policy refuses under an AppRole secret id minted for one
/// login: the retry's login fails, and the refusal is named by its method
/// and path (ledger L-2090).
fn a_refusal_whose_login_again_fails() {
    let bao = MockBao::start(Duration::from_secs(3600));
    bao.add_approle_single_use("bench", "minted-once");
    bao.grant_only(mock::policy(r#"path "transit/encrypt/engram-realm-7" { capabilities = ["update"] }"#));
    let client = BaoClient::connect(settings(
        &bao,
        BaoAuth::AppRole {
            mount: "approle".into(),
            role_id: "bench".into(),
            secret_id: SecretId::fixed(Zeroizing::new("minted-once".into())),
        },
    ))
    .expect("the one login");
    let refused = client
        .request("POST", "transit/keys/engram-realm-8", None)
        .expect_err("a request outside the policy");
    assert!(refused.to_string().contains("POST transit/keys/engram-realm-8"), "{refused}");
}

/// Transit as a custodian: a call OpenBao cannot answer is unavailable,
/// never a destroyed key; a namespace's drop deletes the namespace's Transit
/// key, and a realm's shred the realm's.
fn transit() {
    let bao = MockBao::start(Duration::from_secs(3600));
    let client = root(&bao);
    let custodian = per_realm(&client);
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table, Arc::clone(&custodian) as Arc<dyn Custodian>);
    r.provision(Realm(7), 0).expect("provision");

    bao.set_down(true);
    let refused = custodian.wrap(KeyId::new(Realm(8), KeyEpoch(1)), &KeyMaterial::new([8u8; 32]));
    assert!(matches!(refused, Err(KeyError::Unavailable { .. })), "a sealed OpenBao was not unavailable: {refused:?}");
    bao.set_down(false);

    let one = Namespace(1);
    r.sealer_in(Realm(7), one, 0).expect("the namespace's first write keys it");
    assert!(bao.has_key("engram-realm-7-ns-1"), "the namespace's Transit key was not made by its first wrap");
    r.drop_namespace(Realm(7), one, &[], 1).expect("the drop");
    assert!(r.is_namespace_dropped(Realm(7), one).expect("asks"), "the namespace is not dropped");
    assert!(!bao.has_key("engram-realm-7-ns-1"), "the drop left the namespace's Transit key");
    assert!(bao.has_key("engram-realm-7"), "the drop deleted the realm's Transit key");

    let sealed = r.sealer(Realm(7)).expect("a sealer").seal(&Secret::new(b"seven".to_vec()));
    r.destroy_realm(Realm(7), 2).expect("the shred");
    assert!(!bao.has_key("engram-realm-7"), "the shred left the realm's Transit key");
    assert!(matches!(r.open(Realm(7), &sealed, &[]), Ok(OpenOutcome::Shredded(_))), "the shredded realm opened");
}

/// A certificate signed by OpenBao PKI for a key that never left the
/// process.
fn a_certificate() {
    let bao = MockBao::start(Duration::from_secs(3600));
    let client = root(&bao);
    let issued = engram_bao::issue(
        &client,
        &CertRequest {
            mount: "pki".into(),
            role: "engram".into(),
            common_name: "engram.internal".into(),
            alt_names: vec!["engram.internal".into()],
            ttl: Some("120s".into()),
        },
    )
    .expect("signed");
    assert!(bao.log().iter().any(|l| l == "POST pki/sign/engram"), "the certificate was not signed from a CSR");
    assert_eq!(bao.private_keys_returned(), 0, "an answer carried a private key");
    assert!(issued.not_after_secs > 0);
}

#[test]
fn every_openbao_event_is_declared_and_fires() {
    // Panics, naming every missing category, if any of the four is empty.
    let registration = register::<BaoSeam>();
    let declared: BTreeSet<&str> = registration.sometimes_events().iter().map(|e| e.0).collect();
    let declared_counters: BTreeSet<&str> = registration.counters().iter().map(|c| c.0).collect();

    // Every event the source fires is declared, and nothing is declared that
    // the source no longer fires.
    let in_source = fired_in_source();
    assert!(in_source.len() >= 7, "only {} events read from the source: the scan is broken", in_source.len());
    let undeclared: Vec<&String> = in_source.iter().filter(|e| !declared.contains(e.as_str())).collect();
    assert!(
        undeclared.is_empty(),
        "the OpenBao integration fires `sometimes!` events its subsystem does not declare, which no coverage \
         floor sees: {undeclared:?}"
    );
    let stale: Vec<&&str> = declared.iter().filter(|d| !in_source.contains(**d)).collect();
    assert!(stale.is_empty(), "the subsystem declares events no OpenBao source fires: {stale:?}");

    // Every declared event fires.
    let ((), trace) = with_trace(|| {
        logins();
        a_refusal_whose_login_again_fails();
        transit();
        a_certificate();
    });
    let coverage = engram_observe::coverage(registration.sometimes_events(), [&trace]);
    assert!(
        coverage.never_fired.is_empty(),
        "declared OpenBao events that never fired: {:?}. A state never reached is a claim never tested.",
        coverage.never_fired
    );
    let unseen: Vec<&String> = coverage.undeclared.iter().filter(|e| e.starts_with("bao.")).collect();
    assert!(unseen.is_empty(), "OpenBao events fired and declared nowhere: {unseen:?}");
    for counter in trace.counters().keys() {
        if counter.starts_with("bao.") {
            assert!(declared_counters.contains(counter.as_str()), "`{counter}` is counted and not registered");
        }
    }
    let passed: BTreeSet<&str> = trace
        .events()
        .iter()
        .filter(|e| e.tag == EventTag::CrashPointPassed)
        .map(|e| e.name.as_str())
        .collect();
    for point in registration.crash_points() {
        assert!(passed.contains(point.0), "the crash point `{}` was never reached", point.0);
    }
    let broken: Vec<&str> = trace.violations().iter().map(|e| e.name.as_str()).collect();
    assert!(broken.is_empty(), "invariants broken while using OpenBao: {broken:?}");
}

/// Every `sometimes!("bao.…")` literal in this crate's source, outside a
/// `//` comment; the literal may start on a later line, as a long one does.
fn fired_in_source() -> BTreeSet<String> {
    let mut files = Vec::new();
    let mut dirs = vec![std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src")];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).expect("the source directory").flatten() {
            let path = entry.path();
            if path.is_dir() {
                dirs.push(path);
            } else if path.extension().is_some_and(|x| x == "rs") {
                files.push(path);
            }
        }
    }
    let mut out = BTreeSet::new();
    for file in files {
        let text = std::fs::read_to_string(&file).expect("a source file");
        for (at, needle) in text.match_indices("sometimes!(") {
            let line_start = text[..at].rfind('\n').map_or(0, |i| i + 1);
            if text[line_start..at].contains("//") {
                continue;
            }
            let rest = text[at + needle.len()..].trim_start();
            if let Some(name) = rest.strip_prefix('"').and_then(|r| r.split('"').next()) {
                if name.starts_with("bao.") {
                    out.insert(name.to_string());
                }
            }
        }
    }
    out
}
