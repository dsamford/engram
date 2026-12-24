#![allow(clippy::disallowed_methods)]
//! Authenticators (security milestone §4.3): local argon2id accounts that
//! lock after repeated failures without saying so, certificate identities
//! bound by the server, and a chain that refuses what nothing accepts.

use std::collections::BTreeSet;
use std::sync::Arc;

use engram_authz::authn::SourcesChange;
use engram_authz::{
    AuthError, AuthMethod, Authenticator, CertBinding, CertMatch, CertificateAuthenticator,
    ChainAuthenticator, Credentials, LocalAccount, LocalAuthenticator, Lockout, PeerCert,
    hash_password,
};
use engram_crypto::DeterministicKeyRng;
use engram_key::Realm;

/// Cheap argon2id costs, for tests only.
const CHEAP: (u32, u32, u32) = (64, 1, 1);

fn account(subject: &str, password: &str) -> LocalAccount {
    LocalAccount {
        subject: subject.into(),
        verifier: hash_password(password, &DeterministicKeyRng::from_seed(1), CHEAP).expect("hash"),
        realms: [Realm(1)].into_iter().collect(),
        roles: ["server_admin".to_string()].into_iter().collect(),
        disabled: false,
    }
}

fn local(accounts: Vec<LocalAccount>) -> LocalAuthenticator {
    LocalAuthenticator::with_kdf(
        accounts,
        Lockout {
            after_failures: 3,
            for_ms: 60_000,
        },
        &DeterministicKeyRng::from_seed(2),
        CHEAP,
    )
}

fn basic<'a>(principal: &'a str, password: &'a str) -> Credentials<'a> {
    Credentials::Basic {
        principal,
        password,
    }
}

#[test]
fn a_local_password_is_verified_with_argon2id_and_never_stored() {
    let acct = account("root", "correct horse");
    assert!(acct.verifier.starts_with("$argon2id$v=19$"), "{}", acct.verifier);
    assert!(!acct.verifier.contains("correct horse"));
    let a = local(vec![acct]);
    let p = a.authenticate(&basic("root", "correct horse"), 1_000).expect("verifies");
    assert_eq!(p.subject(), "root");
    assert_eq!(p.issuer(), "local");
    assert_eq!(p.method(), AuthMethod::Local);
    assert!(!p.is_strong(), "a password is not a step-up");
    assert_eq!(p.authenticated_at_ms(), 1_000);
    // Two hashes of one password differ: each is salted.
    let rng = DeterministicKeyRng::from_seed(9);
    assert_ne!(
        hash_password("x", &rng, CHEAP).expect("h"),
        hash_password("x", &rng, CHEAP).expect("h")
    );
}

#[test]
fn a_missing_account_a_wrong_password_and_a_locked_account_look_the_same_to_the_client() {
    let a = local(vec![account("root", "pw")]);
    let unknown = a.authenticate(&basic("nobody", "pw"), 0).expect_err("refused");
    let wrong = a.authenticate(&basic("root", "nope"), 0).expect_err("refused");
    for _ in 0..3 {
        let _ = a.authenticate(&basic("root", "nope"), 1);
    }
    let locked = a.authenticate(&basic("root", "pw"), 2).expect_err("locked");
    assert!(matches!(locked, AuthError::LockedOut { .. }), "{locked:?}");
    for e in [&unknown, &wrong, &locked] {
        assert_eq!(e.client_message(), "authentication failed");
        assert_eq!(e.neo4j_code(), "Neo.ClientError.Security.Unauthorized");
    }
    // The audit record keeps the distinction.
    assert_ne!(unknown.to_string(), locked.to_string());
}

#[test]
fn repeated_failures_lock_a_local_account_until_the_lock_lifts() {
    let a = local(vec![account("root", "pw")]);
    for t in 0..3 {
        assert_eq!(
            a.authenticate(&basic("root", "bad"), t).err(),
            Some(AuthError::Unauthenticated)
        );
    }
    assert!(a.is_locked("root", 3));
    assert!(matches!(
        a.authenticate(&basic("root", "pw"), 30_000),
        Err(AuthError::LockedOut { until_ms: 60_002 })
    ));
    // The lock lifts at its time, and a success resets the count.
    assert!(a.authenticate(&basic("root", "pw"), 60_002).is_ok());
    assert!(!a.is_locked("root", 60_003));
    // A disabled account refuses as if it did not exist.
    let mut off = account("gone", "pw");
    off.disabled = true;
    let b = local(vec![off]);
    assert_eq!(
        b.authenticate(&basic("gone", "pw"), 0).err(),
        Some(AuthError::Unauthenticated)
    );
}

/// A panic between deciding a failure and publishing it leaves the account
/// exactly as it was — never a count whose time says a lock already lifted.
#[test]
fn a_crash_while_counting_a_failure_never_tears_the_lockout() {
    let a = local(vec![account("root", "pw")]);
    let _ = a.authenticate(&basic("root", "bad"), 10);
    let _ = a.authenticate(&basic("root", "bad"), 11);
    let crashed = engram_observe::with_crash_at(
        "authz.between_deciding_a_failure_and_publishing_it",
        || a.authenticate(&basic("root", "bad"), 12),
    );
    assert!(crashed.is_err(), "the crash point fired");
    assert!(!a.is_locked("root", 13), "the third failure was never published");
    let _ = a.authenticate(&basic("root", "bad"), 14);
    assert!(a.is_locked("root", 15), "the next failure locks it, consistently");
    assert!(matches!(
        a.authenticate(&basic("root", "pw"), 16),
        Err(AuthError::LockedOut { until_ms: 60_014 })
    ));
}

/// The same at an address the account has logged on from, whose count and
/// its time are published with the account's in the one assignment: the
/// failure that would lock the address, crashed between being decided and
/// being published, leaves it open — published, it would lock it — and the
/// failures before it stand, so one more locks it, from that failure.
#[test]
fn a_crash_while_counting_a_failure_at_a_known_source_never_tears_its_lockout() {
    let a = local(vec![account("root", "pw")]);
    a.authenticate_from(&basic("root", "pw"), "10.0.0.1", 0).expect("root logs on from her own address");
    let _ = a.authenticate_from(&basic("root", "typo"), "10.0.0.1", 10);
    let _ = a.authenticate_from(&basic("root", "typo"), "10.0.0.1", 11);
    let crashed = engram_observe::with_crash_at(
        "authz.between_deciding_a_failure_and_publishing_it",
        || a.authenticate_from(&basic("root", "typo"), "10.0.0.1", 12),
    );
    assert!(crashed.is_err(), "the crash point fired");
    a.authenticate_from(&basic("root", "pw"), "10.0.0.1", 13)
        .expect("the third failure at her address was never published, so it does not lock her out there");
    // The success forgave her address's count: two failures, a crash, and
    // a third failure lock it.
    let _ = a.authenticate_from(&basic("root", "typo"), "10.0.0.1", 20);
    let _ = a.authenticate_from(&basic("root", "typo"), "10.0.0.1", 21);
    let crashed = engram_observe::with_crash_at(
        "authz.between_deciding_a_failure_and_publishing_it",
        || a.authenticate_from(&basic("root", "typo"), "10.0.0.1", 22),
    );
    assert!(crashed.is_err(), "the crash point fired");
    let _ = a.authenticate_from(&basic("root", "typo"), "10.0.0.1", 23);
    assert!(matches!(
        a.authenticate_from(&basic("root", "pw"), "10.0.0.1", 24),
        Err(AuthError::LockedOut { until_ms: 60_023 })
    ));
}

/// A local account's failures once counted wherever they came from, so
/// anyone who knew its name could lock it out of every address, its owner's
/// included. An address the account has logged on from now answers to its
/// own failures there and to nothing else; every other address, to the
/// account's failures from anywhere, so guesses spread over many addresses
/// still lock it there.
#[test]
fn a_stranger_cannot_lock_out_a_local_account() {
    let a = local(vec![account("root", "pw")]);
    a.authenticate_from(&basic("root", "pw"), "10.0.0.1", 0).expect("root logs on from her own address");
    // A stranger who knows the name fails from another address, past the
    // lockout's three, and no time passes.
    for t in 1..=5 {
        assert!(a.authenticate_from(&basic("root", "guess"), "10.6.6.6", t).is_err());
    }
    a.authenticate_from(&basic("root", "pw"), "10.0.0.1", 6)
        .expect("a stranger's failures locked root out of the address she logs on from");
    // The stranger's address stays locked, the right password with it, and
    // so does an address root has never logged on from.
    for from in ["10.6.6.6", "10.7.7.7"] {
        assert!(
            matches!(a.authenticate_from(&basic("root", "pw"), from, 7), Err(AuthError::LockedOut { .. })),
            "{from} was let through a lock that failures from elsewhere hold"
        );
    }
    assert!(a.is_locked("root", 7), "a success from her own address lifted the lock the stranger's failures hold");
    // root's own failures at her address lock her there.
    for t in 8..11 {
        assert_eq!(a.authenticate_from(&basic("root", "typo"), "10.0.0.1", t).err(), Some(AuthError::Unauthenticated));
    }
    assert!(matches!(
        a.authenticate_from(&basic("root", "pw"), "10.0.0.1", 11),
        Err(AuthError::LockedOut { until_ms: 60_010 })
    ));
}

/// The sources an account knows are what a server keeps across a restart
/// (the owner's decision of 2026-10-17, item 64): an authenticator built
/// afresh and handed them knows them as if the account had logged on there,
/// so a stranger's failures elsewhere do not lock it out of them. The
/// server is told each time a success changes them, and what changed — a
/// source the account had not logged on from is learned, or one it knew
/// moved to its most recent, which the server need not write at once — and
/// not when the account logs on again from its most recent, and reads them
/// back as it was handed them, least recent first. A subject no account
/// has, and sources past the most recent sixteen, are passed over.
#[test]
fn an_accounts_known_sources_are_handed_over_and_kept_across_a_restart() {
    let told = Arc::new(std::sync::Mutex::new(Vec::new()));
    let heard = Arc::clone(&told);
    let before = local(vec![account("root", "pw")])
        .on_sources_learned(move |_, change| {
            heard.lock().expect("the changes told").push(change);
        });
    let mut t = 0;
    let mut log_on = |a: &LocalAuthenticator, from: &str| {
        t += 1;
        a.authenticate_from(&basic("root", "pw"), from, t).expect("root logs on");
    };
    for from in ["10.0.0.1", "10.0.0.2", "10.0.0.2", "10.0.0.1"] {
        log_on(&before, from);
    }
    assert_eq!(
        *told.lock().expect("the changes told"),
        vec![SourcesChange::Learned, SourcesChange::Learned, SourcesChange::Reordered],
        "told of a logon that changed nothing, not of one that did, or not what it changed"
    );
    let kept = before.known_sources();
    assert_eq!(kept.get("root").map(Vec::as_slice), Some(&["10.0.0.2".to_string(), "10.0.0.1".to_string()][..]));

    // The restart: the same account, built afresh, handed what was kept.
    let mut handed = kept.clone();
    handed.insert("nobody".to_string(), vec!["10.9.9.9".to_string()]);
    let after = local(vec![account("root", "pw")]).with_known_sources(&handed);
    assert_eq!(after.known_sources(), kept, "the sources were not read back as they were kept");
    for t in 1..=5 {
        assert!(after.authenticate_from(&basic("root", "guess"), "10.6.6.6", t).is_err());
    }
    for from in ["10.0.0.1", "10.0.0.2"] {
        after
            .authenticate_from(&basic("root", "pw"), from, 6)
            .unwrap_or_else(|e| panic!("after a restart, a stranger's failures locked root out of {from}: {e:?}"));
    }
    assert!(matches!(
        after.authenticate_from(&basic("root", "pw"), "10.6.6.6", 7),
        Err(AuthError::LockedOut { .. })
    ));

    // Of more than sixteen, the most recent sixteen.
    let many: Vec<String> = (0..20).map(|i| format!("10.1.0.{i}")).collect();
    let capped = local(vec![account("root", "pw")])
        .with_known_sources(&[("root".to_string(), many.clone())].into_iter().collect());
    assert_eq!(
        capped.known_sources().get("root").map(Vec::as_slice),
        Some(&many[many.len() - engram_authz::authn::KNOWN_SOURCES..])
    );
}

/// An address an account has logged on from is known by its /64 when it is
/// an IPv6 one, as the login throttle knows it: a host using privacy
/// addresses takes a new address within its /64 every day. Known by the whole
/// address, each rotation lost the account its protection there, and a
/// stranger who knew its name could lock it out of its own host's next
/// address before it had logged on from it. The next /64 is another address,
/// as before, and so is an IPv4 neighbour.
#[test]
fn a_local_account_known_at_one_address_of_its_64_is_not_locked_out_at_the_next() {
    let a = local(vec![account("root", "pw")]);
    a.authenticate_from(&basic("root", "pw"), "2001:db8:7:8::1", 0).expect("root logs on from her host");
    for t in 1..=5 {
        assert!(a.authenticate_from(&basic("root", "guess"), "203.0.113.9", t).is_err());
    }
    a.authenticate_from(&basic("root", "pw"), "2001:db8:7:8:a1b2:c3d4:e5f6:1", 6)
        .expect("a stranger's failures locked root out of her host's next address in the same /64");
    for from in ["2001:db8:7:9::1", "10.0.0.1"] {
        assert!(
            matches!(a.authenticate_from(&basic("root", "pw"), from, 7), Err(AuthError::LockedOut { .. })),
            "{from}, an address root never logged on from, was let through the lock"
        );
    }
    // Her own failures anywhere in the /64 count there together.
    for t in 8..11 {
        let from = format!("2001:db8:7:8::{t}");
        assert_eq!(a.authenticate_from(&basic("root", "typo"), &from, t).err(), Some(AuthError::Unauthenticated));
    }
    assert!(
        matches!(a.authenticate_from(&basic("root", "pw"), "2001:db8:7:8::1", 11), Err(AuthError::LockedOut { .. })),
        "her failures at three addresses of her /64 were three addresses' apart"
    );
}

/// Refused as a server refuses a LOGON: by verifying, whatever the account.
fn refuse(a: &LocalAuthenticator, who: &str, now: u64) -> (std::time::Duration, Option<AuthError>) {
    let creds = basic(who, "guess");
    let start = std::time::Instant::now();
    let e = a.authenticate(&creds, now).err();
    (start.elapsed(), e)
}

/// A locked account was refused before any key stretching, an unknown one
/// after the decoy's: about six attempts at a name told the two apart, and
/// locked the account as they did. Both now cost the decoy's key stretching.
/// Medians of 50 trials each, interleaved so both see the same load, within
/// 10%; a round that misses is measured again, up to three times, since a
/// shared host's noise can move one median and no noise makes a refusal
/// without key stretching cost one with it.
#[test]
fn a_locked_account_and_an_unknown_one_take_the_same_time_to_refuse() {
    // Costly enough that key stretching, not bookkeeping, is what is timed.
    const KDF: (u32, u32, u32) = (512, 1, 1);
    let rng = DeterministicKeyRng::from_seed(5);
    let root = LocalAccount {
        verifier: hash_password("pw", &rng, KDF).expect("hash"),
        ..account("root", "pw")
    };
    let a = LocalAuthenticator::with_kdf(
        vec![root],
        Lockout {
            after_failures: 3,
            for_ms: 3_600_000,
        },
        &rng,
        KDF,
    );
    for t in 0..3 {
        let _ = a.authenticate(&basic("root", "bad"), t);
    }
    assert!(a.is_locked("root", 3));
    let median = |mut v: Vec<std::time::Duration>| {
        v.sort();
        v[v.len() / 2].as_secs_f64()
    };
    let mut seen = Vec::new();
    for _ in 0..3 {
        let (mut locked, mut unknown) = (Vec::new(), Vec::new());
        for _ in 0..50 {
            let (d, e) = refuse(&a, "root", 10);
            assert!(matches!(e, Some(AuthError::LockedOut { .. })), "{e:?}");
            locked.push(d);
            let (d, e) = refuse(&a, "nobody", 10);
            assert_eq!(e, Some(AuthError::Unauthenticated));
            unknown.push(d);
        }
        let (l, u) = (median(locked), median(unknown));
        if (l - u).abs() <= 0.1 * l.max(u) {
            return;
        }
        seen.push((l, u));
    }
    panic!("a locked account's refusal and an unknown one's took different times (median seconds, locked vs unknown): {seen:?}");
}

/// The decoy an unknown account is verified against was hashed at fixed
/// costs whatever the accounts' verifiers named, so an account made at
/// stronger ones took longer to refuse than a name that does not exist. It
/// now takes the costs of the most costly verifier configured.
#[test]
fn the_decoy_costs_what_the_strongest_configured_verifier_costs() {
    use engram_authz::authn::LOCAL_KDF;
    let rng = DeterministicKeyRng::from_seed(6);
    let at = |subject: &str, kdf: (u32, u32, u32)| LocalAccount {
        verifier: hash_password("pw", &rng, kdf).expect("hash"),
        ..account(subject, "pw")
    };
    let weaker = (96, 1, 1);
    let stronger = (128, 2, 1);
    let a = LocalAuthenticator::with_kdf(
        vec![at("weak", weaker), at("strong", stronger)],
        Lockout::default(),
        &rng,
        CHEAP,
    );
    assert_eq!(a.decoy_kdf(), Some(stronger), "the decoy did not take the strongest verifier's costs");
    // Stronger than this server's own: the decoy takes its costs too.
    let beyond = (LOCAL_KDF.0 + 1024, LOCAL_KDF.1 + 1, LOCAL_KDF.2);
    let a = LocalAuthenticator::new(vec![at("root", CHEAP), at("vault", beyond)], Lockout::default(), &rng);
    assert_eq!(a.decoy_kdf(), Some(beyond));
    // With no account, the costs it was given.
    let none = LocalAuthenticator::with_kdf(Vec::new(), Lockout::default(), &rng, CHEAP);
    assert_eq!(none.decoy_kdf(), Some(CHEAP));
}

fn cert(spiffe: Option<&str>, dn: &str, key: u8) -> PeerCert {
    PeerCert {
        subject_dn: dn.into(),
        san_uris: spiffe.map(|s| vec![s.to_string()]).unwrap_or_default(),
        spki_sha256: [key; 32],
        root_spki_sha256: None,
        administrative: false,
        not_after_ms: None,
        chain_serials: Vec::new(),
    }
}

/// A certificate's principal expires when its chain does (remediation plan
/// L1): valid at the last instant the transport says the chain is valid at,
/// expired the millisecond after, so its session ends at its next
/// statement. One the transport gave no end to does not expire by itself.
#[test]
fn a_certificate_principal_expires_after_its_chains_not_after() {
    let a = CertificateAuthenticator::new(vec![CertBinding {
        matches: CertMatch::Spki([4; 32]),
        subject: "short-lived".into(),
        realms: BTreeSet::new(),
        roles: BTreeSet::new(),
        strong: false,
    }]);
    let ending = PeerCert {
        not_after_ms: Some(10_999),
        ..cert(None, "CN=short-lived", 4)
    };
    let p = a.authenticate(&Credentials::Certificate(&ending), 1_000).expect("bound");
    assert_eq!(p.expires_at_ms(), Some(11_000));
    assert!(!p.expired(10_999), "expired at the last instant its chain is valid at");
    assert!(p.expired(11_000), "valid past its chain's notAfter");
    let open = a.authenticate(&Credentials::Certificate(&cert(None, "CN=x", 4)), 1_000).expect("bound");
    assert_eq!(open.expires_at_ms(), None);
}

#[test]
fn a_spiffe_id_maps_to_its_bound_principal_and_an_unbound_certificate_is_refused() {
    let binding = |m: CertMatch, subject: &str, strong: bool| CertBinding {
        matches: m,
        subject: subject.into(),
        realms: [Realm(5)].into_iter().collect(),
        roles: BTreeSet::new(),
        strong,
    };
    let a = CertificateAuthenticator::new(vec![
        binding(CertMatch::Spiffe("spiffe://prod/ns/etl/sa/loader".into()), "etl-loader", false),
        binding(CertMatch::SubjectDn("CN=ops-admin,O=Engram".into()), "ops-admin", true),
        binding(CertMatch::Spki([7; 32]), "pinned-key", false),
    ]);
    let workload = cert(Some("spiffe://prod/ns/etl/sa/loader"), "CN=anything", 1);
    let p = a.authenticate(&Credentials::Certificate(&workload), 0).expect("bound");
    assert_eq!((p.subject(), p.issuer()), ("etl-loader", "cert"));
    assert_eq!(p.realms(), &[Realm(5)].into_iter().collect::<BTreeSet<_>>());
    assert!(!p.is_strong());

    // From an administrative authority: a strong binding is a step-up only
    // then (see a_strong_binding_requires_the_administrative_authority).
    let admin = PeerCert {
        root_spki_sha256: Some([0xBB; 32]),
        administrative: true,
        ..cert(None, "CN=ops-admin,O=Engram", 2)
    };
    let p = a.authenticate(&Credentials::Certificate(&admin), 0).expect("bound");
    assert!(p.is_strong(), "an administrative binding is a step-up");

    let pinned = cert(None, "CN=whoever", 7);
    assert_eq!(
        a.authenticate(&Credentials::Certificate(&pinned), 0)
            .expect("bound")
            .subject(),
        "pinned-key"
    );

    let stranger = cert(Some("spiffe://prod/ns/etl/sa/intruder"), "CN=x", 3);
    assert_eq!(
        a.authenticate(&Credentials::Certificate(&stranger), 0).err(),
        Some(AuthError::Unauthenticated),
        "verified by the authority, bound to no one here"
    );
}

/// A strong binding accepts only a certificate whose chain verified to an
/// administrative authority, and steps its principal up (remediation plan
/// M2; the owner's decision of 2026-10-17, item 61). Any authority the server
/// trusts can mint a certificate carrying any SPIFFE ID, so a workload
/// authority's certificate naming the administrator is refused by name: it
/// does not log on as that administrator at all, so no `admin_step_up =
/// false` lets it administer. The administrative authority's certificate for
/// the same ID is a step-up. A binding that is not strong steps up no
/// certificate, whoever issued it.
#[test]
fn a_strong_binding_requires_the_administrative_authority() {
    let admin_id = "spiffe://prod/ns/ops/sa/admin";
    let binding = |m: CertMatch, subject: &str, strong: bool| CertBinding {
        matches: m,
        subject: subject.into(),
        realms: BTreeSet::new(),
        roles: ["security_admin".to_string()].into_iter().collect(),
        strong,
    };
    let a = CertificateAuthenticator::new(vec![
        binding(CertMatch::Spiffe(admin_id.into()), "ops-admin", true),
        binding(CertMatch::Spiffe("spiffe://prod/ns/etl/sa/loader".into()), "etl-loader", false),
    ]);
    let from = |spiffe: &str, root: u8, administrative: bool| PeerCert {
        root_spki_sha256: Some([root; 32]),
        administrative,
        ..cert(Some(spiffe), "CN=x", 1)
    };
    let refused_by_name = |c: &PeerCert, case: &str| match a.authenticate(&Credentials::Certificate(c), 0) {
        Err(e @ AuthError::ClaimsRefused(_)) => {
            let told = e.client_message();
            assert!(
                told.contains("administrative") && told.contains("admin_client_ca"),
                "{case}: the refusal does not name the administrative authority: {told}"
            );
            assert_eq!(e.neo4j_code(), "Neo.ClientError.Security.Unauthorized", "{case}");
        }
        other => panic!("{case}: logged on, or was refused without saying why: {other:?}"),
    };
    let workload_minted = from(admin_id, 0xAA, false);
    refused_by_name(
        &workload_minted,
        "a workload authority's certificate carrying the administrator's ID",
    );

    let administrative = from(admin_id, 0xBB, true);
    let p = a.authenticate(&Credentials::Certificate(&administrative), 0).expect("bound");
    assert!(p.is_strong(), "the administrative authority's certificate is a step-up");

    let loader = from("spiffe://prod/ns/etl/sa/loader", 0xBB, true);
    let p = a.authenticate(&Credentials::Certificate(&loader), 0).expect("bound");
    assert!(!p.is_strong(), "an administrative authority's certificate under a binding that is not strong stepped up");

    // A transport that could not name the root vouches for no administrative
    // authority, even one that says the certificate is an administrative
    // authority's: which authority vouched for it is what makes it one.
    let unnamed = PeerCert {
        root_spki_sha256: None,
        ..from(admin_id, 0, true)
    };
    refused_by_name(&unnamed, "a certificate whose root no transport named, under a strong binding");
}

/// A certificate claims the identity its transport verified, for the login
/// throttle — its SPIFFE ID, else its subject, else its key, in the order a
/// binding is looked for — whether or not a binding matches, and in a form
/// no token's issuer and subject produce: a token is read before anything
/// verifies it, so one naming any issuer must not claim a certificate's
/// identity.
#[test]
fn a_certificate_claims_the_identity_its_transport_verified() {
    let a = CertificateAuthenticator::new(vec![]);
    let claim = |c: &PeerCert| a.claimed(&Credentials::Certificate(c)).expect("a certificate claims its identity");
    let workload = claim(&cert(Some("spiffe://prod/ns/etl/sa/loader"), "CN=anything", 1));
    assert_eq!(workload, claim(&cert(Some("spiffe://prod/ns/etl/sa/loader"), "CN=else", 2)), "by its SPIFFE ID first");
    assert_ne!(workload, claim(&cert(Some("spiffe://prod/ns/etl/sa/other"), "CN=anything", 1)));
    let subject = claim(&cert(None, "CN=ops-admin,O=Engram", 2));
    assert_eq!(subject, claim(&cert(None, "CN=ops-admin,O=Engram", 3)), "then by its subject");
    let key = claim(&cert(None, "", 7));
    assert_eq!(key, claim(&cert(None, "", 7)), "then by its key");
    assert_ne!(key, claim(&cert(None, "", 8)));
    for c in [&workload, &subject, &key] {
        assert!(engram_authz::is_certificate_claim(c), "{c:?}");
        for (iss, sub) in [("cert", "spiffe://prod/ns/etl/sa/loader"), ("", "")] {
            assert_ne!(*c, engram_authz::issued_claim(iss, sub), "a token's claim spelled a certificate's");
        }
    }
    assert!(!engram_authz::is_certificate_claim(&engram_authz::issued_claim("cert", "x")));
    assert!(!engram_authz::is_certificate_claim("alice"));
    // A password presented under a certificate's claim, as its name, claims
    // nobody: a name is the client's to choose, and must not be a way to
    // fail under a certificate's identity.
    let l = local(vec![account("root", "pw")]);
    assert_eq!(l.claimed(&basic(&workload, "guess")), None, "a password's name spelled a certificate's claim");
    assert_eq!(l.claimed(&basic("root", "pw")).as_deref(), Some("root"));
    // Through a chain, a certificate is asked of the authenticator that takes it.
    let chain = ChainAuthenticator::new()
        .with(Arc::new(local(vec![account("root", "pw")])))
        .with(Arc::new(CertificateAuthenticator::new(vec![])));
    let c = cert(None, "CN=ops-admin,O=Engram", 2);
    assert_eq!(chain.claimed(&Credentials::Certificate(&c)), Some(subject));
    assert_eq!(chain.claimed(&basic("root", "pw")).as_deref(), Some("root"));
}

/// What a claim names, as the audit record of a refused LOGON names the
/// principal it claimed (remediation plan M31): a token's issuer and subject
/// as the principal would carry them — whatever bytes the issuer holds — a
/// password's name under `local`, and a certificate's identity under
/// `certificate`, by which of its three it is.
#[test]
fn a_claim_names_the_issuer_and_subject_it_claims() {
    let named = |claim: &str| engram_authz::claimed_identity(claim);
    let pair = |i: &str, s: &str| (i.to_string(), s.to_string());
    assert_eq!(named(&engram_authz::issued_claim("https://idp.example", "alice")), pair("https://idp.example", "alice"));
    assert_eq!(named(&engram_authz::issued_claim("a\u{0}b", "c")), pair("a\u{0}b", "c"), "an issuer holding a NUL");
    assert_eq!(named(&engram_authz::issued_claim("", "")), pair("", ""));
    assert_eq!(named("alice"), pair("local", "alice"));
    assert_eq!(named(engram_authz::BOOTSTRAP_PRINCIPAL), pair("local", "bootstrap"));
    let workload = engram_authz::certificate_claim(&cert(Some("spiffe://prod/ns/etl/sa/loader"), "CN=x", 1));
    assert_eq!(named(&workload), pair("certificate", "spiffe:spiffe://prod/ns/etl/sa/loader"));
    let subject = engram_authz::certificate_claim(&cert(None, "CN=ops-admin,O=Engram", 2));
    assert_eq!(named(&subject), pair("certificate", "subject:CN=ops-admin,O=Engram"));
    assert!(named(&engram_authz::certificate_claim(&cert(None, "", 7))).1.starts_with("key:"));
}

#[test]
fn the_chain_dispatches_by_scheme_and_refuses_what_nothing_accepts() {
    let chain = ChainAuthenticator::new()
        .with(Arc::new(local(vec![account("root", "pw")])))
        .with(Arc::new(CertificateAuthenticator::new(vec![])));
    assert!(chain.authenticate(&basic("root", "pw"), 0).is_ok());
    assert_eq!(
        chain.authenticate(&Credentials::Bearer { token: "eyJ..." }, 0).err(),
        Some(AuthError::UnsupportedScheme("bearer"))
    );
    assert_eq!(
        chain.authenticate(&Credentials::None, 0).err(),
        Some(AuthError::UnsupportedScheme("none"))
    );
    // Credentials never print their secret.
    let shown = format!("{:?} {:?}", basic("root", "hunter2"), Credentials::Bearer { token: "tok" });
    assert!(!shown.contains("hunter2") && !shown.contains("tok\""), "{shown}");
}
