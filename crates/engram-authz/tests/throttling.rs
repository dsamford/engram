//! Throttling (security milestone §4.2, §5.2): failed logins back off per
//! source and per claimed principal, unauthenticated connections cannot take
//! every slot, a bucket refuses rather than waits — and none of it trusts a
//! clock that runs backwards or grows without bound.

use engram_authz::throttle::Bounded;
use engram_authz::{GateRefusal, LoginThrottle, SourceGate, ThrottleConfig, TokenBucket};

fn throttle() -> LoginThrottle {
    LoginThrottle::new(ThrottleConfig {
        free_failures: 2,
        base_ms: 100,
        max_ms: 10_000,
        capacity: 64,
    })
}

#[test]
fn failed_logins_back_off_exponentially_and_are_charged_to_source_and_principal() {
    let mut t = throttle();
    // Two free failures: a typo is not an attack.
    for now in [0, 1] {
        assert!(t.check("10.0.0.1", Some("root"), now).is_ok());
        t.record_failure("10.0.0.1", Some("root"), now);
    }
    assert!(t.check("10.0.0.1", Some("root"), 2).is_ok());
    t.record_failure("10.0.0.1", Some("root"), 2);
    assert_eq!(t.check("10.0.0.1", Some("root"), 2), Err(100), "third failure: 100 ms");
    t.record_failure("10.0.0.1", Some("root"), 102);
    assert_eq!(t.check("10.0.0.1", Some("root"), 102), Err(200), "then doubling");
    for i in 0..20 {
        t.record_failure("10.0.0.1", Some("root"), 1_000 + i);
    }
    assert_eq!(
        t.check("10.0.0.1", Some("root"), 1_019),
        Err(10_000),
        "capped at the maximum"
    );
    // Spraying: another source claiming the same principal is blocked too.
    assert!(t.check("10.9.9.9", Some("root"), 1_019).is_err());
    // One account's failures do not block its source for every other
    // account: everyone behind one address — a NAT, a load balancer — shares
    // it, and that block let one tenant's failed logins delay another's.
    assert!(t.check("10.0.0.1", Some("alice"), 1_019).is_ok());
    // An unrelated source and principal are not blocked either.
    assert!(t.check("10.9.9.9", Some("alice"), 1_019).is_ok());
}

/// Credential stuffing — many accounts, a few guesses each, from one
/// address — is what a source's own backoff is for, so it counts the
/// accounts a source has failed against, not its failures: past the free
/// allowance of them, an account never logged on from that source is refused
/// before its credential is looked at.
#[test]
fn a_source_failing_against_many_accounts_backs_off_for_accounts_it_has_not_logged_on() {
    let mut t = throttle();
    t.record_success("10.0.0.1", "alice");
    for (now, who) in ["u1", "u2"].into_iter().enumerate() {
        t.record_failure("10.0.0.1", Some(who), now as u64);
    }
    assert!(t.check("10.0.0.1", Some("u3"), 2).is_ok(), "two accounts are free");
    t.record_failure("10.0.0.1", Some("u3"), 2);
    assert_eq!(t.check("10.0.0.1", Some("u4"), 2), Err(100), "the third account blocks the source");
    assert_eq!(t.check("10.0.0.1", None, 2), Err(100), "and a credential that claims no account");
    assert!(
        t.check("10.0.0.1", Some("alice"), 2).is_ok(),
        "an account known good from the source is not held to the source's block"
    );
    assert!(t.check("10.0.0.2", Some("u4"), 2).is_ok(), "another source is not blocked");
    // A known-good account that fails is known good no longer.
    t.record_failure("10.0.0.1", Some("alice"), 3);
    assert!(t.check("10.0.0.1", Some("alice"), 3).is_err(), "a failed account is held to the block again");
}

/// Guesses at an account from elsewhere back it off everywhere it has not
/// logged on from — and not from where it has: a neighbour that knows an
/// account's name cannot lock its owner out of the address the owner logs
/// on from. Guesses from that address still back off there, and its owner
/// with them: before the credential is read, the two cannot be told apart.
#[test]
fn failures_claiming_a_principal_elsewhere_do_not_delay_it_where_it_logs_on() {
    let mut t = throttle();
    t.record_success("10.0.0.1", "alice");
    for now in 0..6 {
        t.record_failure("10.6.6.6", Some("alice"), now);
    }
    assert!(t.check("10.6.6.6", Some("alice"), 6).is_err(), "the guessing source backs off");
    assert!(t.check("10.7.7.7", Some("alice"), 6).is_err(), "so does every source alice never logged on from");
    assert!(t.check("10.0.0.1", Some("alice"), 6).is_ok(), "alice's own address was held to guesses made elsewhere");
    // A success elsewhere clears the account, not the guessing source's
    // record of it.
    t.record_success("10.0.0.1", "alice");
    assert!(t.check("10.6.6.6", Some("alice"), 6).is_err(), "a success elsewhere reset the guesser's backoff");
    for now in 6..9 {
        t.record_failure("10.0.0.1", Some("alice"), now);
    }
    assert_eq!(t.check("10.0.0.1", Some("alice"), 8), Err(100), "guesses from alice's own address back off there");
}

/// A stranger guessing at a password's name from his own address backs the
/// name off everywhere it has not logged on from. Its owner, at an address
/// she has logged on from, was spared that backoff only until she mistyped
/// there once: the typo cleared her known-good mark, she was held to the
/// name's backoff with everyone else, and only a success clears it — which
/// that backoff refused her, for as long as the stranger kept failing. An
/// address a principal has logged on from never holds it to failures
/// claiming it elsewhere; its own failures there still back it off there,
/// and every address it has not logged on from stays held back.
#[test]
fn one_typo_where_an_account_logs_on_does_not_hold_it_to_a_strangers_guesses_at_its_name() {
    let mut t = throttle();
    t.record_success("10.0.0.7", "wendy");
    for now in 0..12 {
        t.record_failure("10.6.6.6", Some("wendy"), now);
    }
    assert!(t.check("10.7.7.7", Some("wendy"), 12).is_err(), "the name is held back where it has not logged on");
    t.record_failure("10.0.0.7", Some("wendy"), 12);
    assert!(
        t.check("10.0.0.7", Some("wendy"), 12).is_ok(),
        "one typo at her own address held her to a stranger's guesses at her name"
    );
    for _ in 0..2 {
        t.record_failure("10.0.0.7", Some("wendy"), 12);
    }
    assert_eq!(t.check("10.0.0.7", Some("wendy"), 12), Err(100), "her own failures there do not back her off there");
    assert!(t.check("10.6.6.6", Some("wendy"), 12).is_err(), "the stranger's address was let through");
    assert!(t.check("10.7.7.7", Some("wendy"), 12).is_err(), "an address she never logged on from was let through");
}

/// A throttle made after a restart is told where each local account logged
/// on from before it (the owner's decision of 2026-10-17, item 64): there,
/// a stranger's guesses at the name from elsewhere do not hold the account
/// back, as they would not have before the restart. Its own failures there
/// still back it off there; every address it has not logged on from stays
/// held back.
#[test]
fn a_principal_remembered_at_a_source_is_not_held_back_there_by_guesses_elsewhere() {
    let mut t = throttle();
    t.remember_logged_on("10.0.0.7", "wendy");
    for now in 0..12 {
        t.record_failure("10.6.6.6", Some("wendy"), now);
    }
    assert!(t.check("10.7.7.7", Some("wendy"), 12).is_err(), "the name is held back where it has not logged on");
    assert!(
        t.check("10.0.0.7", Some("wendy"), 12).is_ok(),
        "after a restart, a stranger's guesses at her name held her back at an address she had logged on from"
    );
    for _ in 0..3 {
        t.record_failure("10.0.0.7", Some("wendy"), 12);
    }
    assert_eq!(t.check("10.0.0.7", Some("wendy"), 12), Err(100), "her own failures there do not back her off there");
}

/// After a restart, an address a local account logged on from before it
/// has shown it holds the account's credential, as it had before the
/// restart (the owner's decision of 2026-10-17, item 64). Other accounts'
/// failures from it — everyone behind one NAT or one /64, several tenants'
/// clients among them — raise the address's own backoff, which holds back
/// every account but those known good there. Remembered as having logged on
/// there and no more, the account answered to that backoff at its own
/// address until it logged on there again, which the backoff, renewed by
/// each neighbour's failure, refused it. Once it fails there itself, the
/// address's backoff holds it too, as it would have before the restart.
#[test]
fn after_a_restart_other_accounts_failures_at_a_shared_address_do_not_hold_back_one_remembered_there() {
    let mut t = throttle();
    t.remember_logged_on("10.0.0.7", "wendy");
    for (now, who) in ["u1", "u2", "u3"].into_iter().enumerate() {
        t.record_failure("10.0.0.7", Some(who), now as u64);
    }
    assert_eq!(t.check("10.0.0.7", Some("walter"), 12), Err(90), "the fixture: the shared address's own backoff");
    assert!(
        t.check("10.0.0.7", Some("wendy"), 12).is_ok(),
        "after a restart, other accounts' failures at a shared address held an account back at the address it had \
         logged on from"
    );
    t.record_failure("10.0.0.7", Some("wendy"), 12);
    assert_eq!(
        t.check("10.0.0.7", Some("wendy"), 12),
        Err(200),
        "once she has failed there herself, the address's backoff holds her too"
    );
}

/// A source is charged once per account it fails against, however often that
/// account fails and then logs on from it: what the source's backoff counts
/// is credential stuffing — many accounts — and one user's typo, corrected,
/// then repeated next week, is one account. A success once forgot that the
/// account had been counted, so every typo-then-success cycle of any user
/// behind a shared address charged the address again, until it sat at its
/// longest backoff for every account not known good there.
#[test]
fn a_typo_then_a_success_charges_the_source_once() {
    let mut t = throttle();
    for cycle in 0..6u64 {
        let now = cycle * 1_000;
        assert!(t.check("10.0.0.1", Some("alice"), now).is_ok(), "alice's cycle {cycle}");
        t.record_failure("10.0.0.1", Some("alice"), now);
        t.record_success("10.0.0.1", "alice");
    }
    // One account counted against the source: two free, so a second account
    // failing leaves a third, never seen there, free to try.
    t.record_failure("10.0.0.1", Some("bob"), 6_000);
    assert!(
        t.check("10.0.0.1", Some("carol"), 6_000).is_ok(),
        "one account's corrected typos were counted as many accounts against its source"
    );
}

/// A source's count of failed accounts is forgotten once the source has been
/// quiet — no failure from it — for the longest backoff after its last block
/// lapsed. Without it the count only grew, and a shared address that ever
/// saw enough accounts fail stayed blocked, at each next failure, for every
/// account not known good there, for the life of the process. A source that
/// keeps failing is not forgiven.
#[test]
fn a_quiet_source_is_forgiven_its_failed_accounts() {
    let mut t = throttle();
    for (now, who) in ["u1", "u2", "u3"].into_iter().enumerate() {
        t.record_failure("10.0.0.1", Some(who), now as u64);
    }
    assert_eq!(t.check("10.0.0.1", Some("u9"), 2), Err(100), "three accounts block the source");
    // Failing again inside the quiet interval: still counted, and blocked longer.
    t.record_failure("10.0.0.1", Some("u4"), 5_000);
    assert_eq!(t.check("10.0.0.1", Some("u9"), 5_000), Err(200), "a source that keeps failing is not forgiven");
    // Quiet for the longest backoff (10 s here) after its block lapsed: a
    // new failure starts its count afresh, and is free.
    let quiet = 5_200 + 10_000;
    t.record_failure("10.0.0.1", Some("u5"), quiet);
    assert!(
        t.check("10.0.0.1", Some("u9"), quiet).is_ok(),
        "a source quiet since its last block was held to the accounts it failed against before"
    );
}

/// A certificate's identity was verified by the transport, so a failure under
/// it elsewhere cannot be made by guessing, and its failures back it off
/// only at the source they came from — never everywhere, as a password's
/// name is, for spraying. Held back everywhere, failures under its text
/// would be a lockout of the certificate anyone could aim.
#[test]
fn a_certificates_failures_back_it_off_only_where_they_were_made() {
    let mut t = throttle();
    let workload = engram_authz::certificate_claim(&engram_authz::PeerCert {
        subject_dn: "CN=svc".into(),
        san_uris: vec!["spiffe://prod/svc".into()],
        spki_sha256: [1; 32],
        root_spki_sha256: None,
        administrative: false,
        not_after_ms: None,
        chain_serials: Vec::new(),
    });
    for now in 0..10 {
        t.record_failure("10.6.6.6", Some(&workload), now);
    }
    assert!(t.check("10.6.6.6", Some(&workload), 10).is_err(), "where the failures were made, it backs off");
    assert!(
        t.check("10.7.7.7", Some(&workload), 10).is_ok(),
        "a certificate's failures at one address held it back at another"
    );
    // A password's name is held back everywhere, as before.
    for now in 0..10 {
        t.record_failure("10.6.6.6", Some("root"), now);
    }
    assert!(t.check("10.7.7.7", Some("root"), 10).is_err());
}

/// A token's claim — its issuer and subject — is read before anything
/// verifies the token, so anyone can make one that claims any subject: a
/// payload naming them under a signature that does not verify. A token's
/// signature cannot be guessed, so holding its subject back everywhere
/// protects nothing, and failures under the claim would be a lockout of the
/// subject anyone could aim from anywhere: at an address its owner has never
/// logged on from — a new client, a pod after a rollout, every address after
/// a restart — the owner was refused. The claim backs off at the sources
/// that failed under it, and never everywhere.
#[test]
fn a_forged_token_claiming_a_subject_does_not_hold_it_back_at_another_address() {
    let mut t = throttle();
    let bea = engram_authz::issued_claim("https://idp.two.test", "bea");
    for now in 0..10 {
        t.record_failure("10.6.6.6", Some(&bea), now);
    }
    assert!(t.check("10.6.6.6", Some(&bea), 10).is_err(), "where the forgeries were made, the claim backs off");
    assert!(
        t.check("10.7.7.7", Some(&bea), 10).is_ok(),
        "forged tokens claiming a subject at one address held it back at another it had never logged on from"
    );
    // A password's name is still held back everywhere: spraying guesses at
    // one account from many addresses.
    for now in 0..10 {
        t.record_failure("10.6.6.6", Some("root"), now);
    }
    assert!(t.check("10.7.7.7", Some("root"), 10).is_err(), "a password's name was not held back everywhere");
}

/// At an address a token user shares with a neighbour — a NAT, one host
/// serving both tenants' clients — the neighbour's tokens that claim her
/// issuer and subject and do not verify once cleared her known-good mark
/// there and backed her off, as guessing a password there does. A signature
/// cannot be guessed, so a failure that verified nothing is not hers: where
/// she is known good it leaves her so, and unthrottled. The flood is still
/// bounded for everything the address has not shown it holds — her claim
/// where she is not known good, and the address itself for subject after
/// subject — and a token of hers refused there once its signature verified
/// (for another audience, expired, or reported inactive by its provider) is
/// hers, and clears the mark.
#[test]
fn a_neighbours_forged_tokens_at_a_shared_address_leave_a_subject_known_good_there_unthrottled() {
    let mut t = throttle();
    let issuer = "https://idp.two.test";
    let bea = engram_authz::issued_claim(issuer, "bea");
    t.record_success("10.0.0.1", &bea);
    for now in 0..10 {
        t.record_unverified_failure("10.0.0.1", Some(&bea), now);
    }
    assert!(
        t.check("10.0.0.1", Some(&bea), 10).is_ok(),
        "tokens forged under her claim backed off a subject known good at the address they share"
    );
    // Where she is not known good, the forgeries back her claim off.
    for now in 0..10 {
        t.record_unverified_failure("10.6.6.6", Some(&bea), now);
    }
    assert!(t.check("10.6.6.6", Some(&bea), 10).is_err(), "a flood of forgeries under a claim went unbounded");
    // Forged under subject after subject, they back the shared address off
    // for a subject never logged on from it, and for a credential claiming
    // nobody — and still not for her.
    for (now, who) in ["g1", "g2", "g3"].into_iter().enumerate() {
        t.record_unverified_failure("10.0.0.1", Some(&engram_authz::issued_claim(issuer, who)), 10 + now as u64);
    }
    assert!(t.check("10.0.0.1", Some(&engram_authz::issued_claim(issuer, "carol")), 13).is_err());
    assert!(t.check("10.0.0.1", None, 13).is_err());
    assert!(t.check("10.0.0.1", Some(&bea), 13).is_ok());
    // A password's name is verified whenever it fails, so its known-good
    // mark goes as it always did.
    t.record_success("10.0.0.1", "alice");
    t.record_unverified_failure("10.0.0.1", Some("alice"), 13);
    assert!(t.check("10.0.0.1", Some("alice"), 13).is_err(), "a password's failure left its name known good");
    // A token of hers that verified and was then refused clears the mark.
    t.record_failure("10.0.0.1", Some(&bea), 13);
    assert!(t.check("10.0.0.1", Some(&bea), 13).is_err(), "a verified refusal under her claim left her known good");
}

/// A password presented under a name that spells a token's claim claims
/// nobody: a name is a password's account, held back everywhere for
/// spraying, and must not take the kind of claim that is held back only
/// where it failed.
#[test]
fn a_name_that_spells_a_tokens_claim_claims_no_subject() {
    use engram_authz::{Authenticator, Credentials, Lockout, LocalAuthenticator};
    let rng = engram_crypto::DeterministicKeyRng::from_seed(9);
    let local = LocalAuthenticator::with_kdf(Vec::new(), Lockout::default(), &rng, (64, 1, 1));
    let bea = engram_authz::issued_claim("https://idp.two.test", "bea");
    let spelled = Credentials::Basic {
        principal: &bea,
        password: "x",
    };
    assert_eq!(local.claimed(&spelled), None, "a password's name took a token's claim");
    let named = Credentials::Basic {
        principal: "alice",
        password: "x",
    };
    assert_eq!(local.claimed(&named).as_deref(), Some("alice"));
}

/// The program's own in-process connections come from no address: every one
/// of them is the program, so a source's count of the accounts it failed
/// against — what makes credential stuffing from one address cost it
/// anything — would make one caller's mistyped names hold back every other
/// caller's first logon. Such a source is never counted. Each account's own
/// backoff still holds there, and a password's name everywhere.
#[test]
fn an_uncounted_source_is_held_to_its_accounts_failures_and_to_nothing_else() {
    let mut t = throttle();
    let program = engram_authz::uncounted_source("in-process");
    for (now, who) in ["u1", "u2", "u3", "u4", "u5"].into_iter().enumerate() {
        t.record_failure(&program, Some(who), now as u64);
        t.record_failure(&program, None, now as u64);
    }
    assert!(
        t.check(&program, Some("bob"), 5).is_ok(),
        "one caller's failures against many accounts held back another caller's first logon"
    );
    assert!(t.check(&program, None, 5).is_ok(), "a credential claiming nobody was held back with the program");
    for now in 5..9 {
        t.record_failure(&program, Some("alice"), now);
    }
    assert!(t.check(&program, Some("alice"), 9).is_err(), "an account's own failures in-process back it off there");
    assert!(t.check("10.7.7.7", Some("alice"), 9).is_err(), "and its name everywhere, for spraying");
    // A counted source with the same failures is held back as before.
    for (now, who) in ["u1", "u2", "u3"].into_iter().enumerate() {
        t.record_failure("10.0.0.1", Some(who), now as u64);
    }
    assert!(t.check("10.0.0.1", Some("bob"), 3).is_err());
    assert!(
        engram_authz::uncounted_source("127.0.0.1").parse::<std::net::IpAddr>().is_err(),
        "an uncounted source spelled an address a socket's peer could have"
    );
}

#[test]
fn a_success_clears_the_principal_but_never_the_source() {
    let mut t = throttle();
    for now in 0..6 {
        t.record_failure("10.0.0.1", Some("victim"), now);
    }
    t.record_success("10.0.0.2", "victim");
    assert!(t.check("10.0.0.3", Some("victim"), 6).is_ok(), "the principal is cleared");
    // A spraying source — failing against more accounts than it is allowed —
    // is not reset by one account that logs on from it, an account its
    // attacker owns.
    for (now, who) in ["v1", "v2", "v3"].into_iter().enumerate() {
        t.record_failure("10.0.0.9", Some(who), 10 + now as u64);
    }
    t.record_failure("10.0.0.9", Some("attacker-owned-account"), 13);
    t.record_success("10.0.0.9", "attacker-owned-account");
    assert!(
        t.check("10.0.0.9", Some("v4"), 13).is_err(),
        "one valid account does not reset a spraying source"
    );
}

#[test]
fn a_backoff_does_not_lift_early_when_the_wall_clock_jumps_back() {
    let mut t = throttle();
    for now in 0..3 {
        t.record_failure("s", None, 10_000_000 + now);
    }
    // The clock jumps back an hour: the block is measured from the latest
    // time seen, so it stands.
    assert_eq!(t.check("s", None, 10_000_002 - 3_600_000), Err(100));
}

#[test]
fn a_token_bucket_refills_only_forward_when_the_wall_clock_jumps_back() {
    let mut b = TokenBucket::new(10, 10, 5_000);
    for _ in 0..10 {
        assert!(b.try_take(1, 5_000).is_ok());
    }
    assert_eq!(b.try_take(1, 5_000), Err(100), "one token in 100 ms at 10/s");
    assert!(b.try_take(1, 4_000).is_err(), "a backwards clock mints nothing");
    assert!(b.try_take(1, 5_100).is_ok(), "forward time refills");
    assert_eq!(b.try_take(11, 1_000_000), Err(u64::MAX), "more than the bucket holds: never");
    // Refill stops at capacity.
    let mut full = TokenBucket::new(3, 1_000, 0);
    assert!(full.try_take(0, 10_000_000).is_ok());
    assert_eq!(full.available(), 3);
}

#[test]
fn an_unauthenticated_flood_leaves_slots_for_everyone_else() {
    let mut g = SourceGate::new(2, 5);
    assert!(g.try_admit("flooder").is_ok());
    assert!(g.try_admit("flooder").is_ok());
    assert_eq!(g.try_admit("flooder"), Err(GateRefusal::PerSource), "its share is two");
    for s in ["a", "b", "c"] {
        assert!(g.try_admit(s).is_ok());
    }
    assert_eq!(g.try_admit("d"), Err(GateRefusal::Total));
    g.release("flooder");
    assert_eq!(g.open(), 4);
    assert!(g.try_admit("d").is_ok(), "a released slot is reusable");
    // Releasing what was never admitted changes nothing.
    g.release("never-seen");
    assert_eq!(g.open(), 5);
}

#[test]
fn the_throttle_map_is_bounded() {
    let mut t = throttle();
    for i in 0..10_000u32 {
        t.record_failure(&format!("10.{}.{}.{}", i >> 16, (i >> 8) & 255, i & 255), Some(&i.to_string()), u64::from(i));
    }
    for i in 0..10_000u32 {
        t.record_success("10.0.0.1", &format!("ok-{i}"));
    }
    let sizes = t.sizes();
    assert!(sizes.iter().all(|n| *n <= 64), "{sizes:?}");
    // The recent entries survive eviction; the oldest went first.
    let mut m: Bounded<u32, u32> = Bounded::new(3);
    for k in 0..3 {
        *m.touch(&k, || 0) += 1;
    }
    m.touch(&0, || 0); // refresh 0
    m.touch(&9, || 0); // evicts 1, the least recently touched
    assert!(m.get(&1).is_none() && m.get(&0).is_some() && m.get(&2).is_some());
}

/// What a source has shown about an account — that the account logged on
/// from it — is kept through a flood. Failures under fresh pairs of address
/// and name, from address after address, once filled the map of pairs and
/// evicted the least recently touched, an owner's own among them: at her own
/// address she was then held to the backoff a stranger's guesses at her name
/// earned, as if she had never logged on there. A pair a success marked is
/// not evicted by failures, however many; the map of pairs, marked or not,
/// stays within its capacity.
#[test]
fn a_flood_of_failures_does_not_evict_where_an_account_logs_on() {
    let mut t = throttle();
    t.record_success("10.0.0.1", "alice");
    // Ten times the map's capacity of fresh pairs, each from its own address.
    for i in 0..640u32 {
        t.record_failure(&format!("10.9.{}.{}", i >> 8, i & 255), Some(&format!("u{i}")), u64::from(i));
    }
    // A stranger then guesses at her name, past the free failures.
    for now in 640..646 {
        t.record_failure("10.6.6.6", Some("alice"), now);
    }
    assert!(t.check("10.7.7.7", Some("alice"), 646).is_err(), "the name is held back where it has not logged on");
    assert!(
        t.check("10.0.0.1", Some("alice"), 646).is_ok(),
        "a flood of failures evicted the mark of the address alice logs on from"
    );
    let sizes = t.sizes();
    assert!(sizes.iter().all(|n| *n <= 64), "the throttle outgrew its capacity: {sizes:?}");
}

/// The marks successes make are bounded too: per account, the most recent
/// few addresses it logged on from keep theirs through a flood, so one
/// account logging on from address after address — a /48 holds 65,536 /64s —
/// cannot push every other account's marks out of the room they share.
#[test]
fn one_account_logging_on_from_many_addresses_keeps_no_other_accounts_mark_from_a_flood() {
    let mut t = throttle();
    t.record_success("10.0.0.1", "alice");
    for i in 0..640u32 {
        t.record_success(&format!("2001:db8:{i:x}::1"), "mallory");
    }
    for i in 0..640u32 {
        t.record_failure(&format!("10.9.{}.{}", i >> 8, i & 255), Some(&format!("u{i}")), u64::from(i));
    }
    for now in 640..646 {
        t.record_failure("10.6.6.6", Some("alice"), now);
    }
    assert!(
        t.check("10.0.0.1", Some("alice"), 646).is_ok(),
        "one account's logons from many addresses left alice's mark to a flood"
    );
    let sizes = t.sizes();
    assert!(sizes.iter().all(|n| *n <= 64), "the throttle outgrew its capacity: {sizes:?}");
}

/// An IPv6 host may send from any of the 2^64 addresses of its network's /64
/// — a privacy extension picks a new one every day. Keyed by the whole
/// address, each was a source of its own: its own free failures, its own
/// backoff for a claim, and its own record of who had logged on from it, so a
/// peer that moved address between guesses was never held back, and an
/// account was a stranger at its own host's next address. Every address of a
/// /64 is one source, as are an IPv4 peer's three spellings — bare, mapped
/// into IPv6 by a dual-stack listener, and embedded in the well-known prefix
/// 64:ff9b::/96 by a translator in front of an IPv6-only one — and two /64s,
/// however close, stay apart, as do the IPv4 peers one translator carries.
#[test]
fn an_ipv6_peer_is_one_throttle_source_across_its_64_block() {
    let mut t = throttle();
    // A token's claim backs off only at the source that failed under it.
    let bea = engram_authz::issued_claim("https://idp.two.test", "bea");
    t.record_failure("2001:db8:1:2::a", Some(&bea), 0);
    t.record_failure("2001:db8:1:2::a", Some(&bea), 1);
    t.record_failure("2001:db8:1:2:ffff::b", Some(&bea), 2);
    assert_eq!(
        t.check("2001:db8:1:2:dead:beef:0:c", Some(&bea), 2),
        Err(100),
        "failures from two addresses of one /64 did not hold the claim back at a third"
    );
    assert!(t.check("2001:db8:1:3::a", Some(&bea), 2).is_ok(), "the next /64 was held back with it");
    // A credential that claims no one is held back by the source alone.
    for now in 0..3 {
        t.record_failure(&format!("2001:db8:4:4::{}", now + 1), None, now);
    }
    assert_eq!(
        t.check("2001:db8:4:4::99", None, 2),
        Err(100),
        "failures from three addresses of one /64 were three sources' free failures"
    );
    // Known good where it logged on is known good at its host's next address.
    t.record_success("2001:db8:7:8::1", "alice");
    for now in 0..6 {
        t.record_failure("2001:db8:66:66::1", Some("alice"), now);
    }
    assert!(t.check("2001:db8:9:9::1", Some("alice"), 6).is_err(), "the name is held back where it has not logged on");
    assert!(
        t.check("2001:db8:7:8::2", Some("alice"), 6).is_ok(),
        "her host's next address was held to a stranger's guesses at her name"
    );
    // An IPv4 peer is one source however a listener spells its address.
    for now in 0..3 {
        t.record_failure("::ffff:10.0.0.1", None, now);
    }
    assert_eq!(
        t.check("10.0.0.1", None, 2),
        Err(100),
        "an IPv4 peer reported as an IPv4-mapped address was a source apart from itself"
    );
    assert!(t.check("10.0.0.2", None, 2).is_ok(), "IPv4 addresses are each a source");
    // A translator in front of an IPv6-only listener puts every IPv4 peer it
    // carries in one /64, the well-known prefix's: each is its IPv4 address.
    assert_eq!(
        t.check("64:ff9b::a00:1", None, 2),
        Err(100),
        "an IPv4 peer heard through the translation prefix was a source apart from itself"
    );
    for now in 0..3 {
        t.record_failure("64:ff9b::c000:201", None, now);
    }
    assert_eq!(t.check("192.0.2.1", None, 2), Err(100), "a translated peer's failures were not its own");
    assert!(
        t.check("64:ff9b::cb00:7101", None, 2).is_ok(),
        "two IPv4 peers heard through the translation prefix were one source"
    );
}

/// A client a program relays is counted under `forwarded:` and the label the
/// program gave it, and a label that is an address is keyed as a socket
/// peer's address is: every address of an IPv6 /64 one source, an IPv4
/// client one source however it is spelt. The source keeps the label whole
/// for the records that name it, and it is keyed by its prefix wherever
/// sources are counted — the throttle and the gate here. A label that is
/// not an address is itself, and a relayed client is never the socket peer
/// its label names.
#[test]
fn a_relayed_clients_address_label_is_keyed_by_its_prefix() {
    let relayed = |label: &str| format!("forwarded:{label}");
    let key = |source: &str| engram_authz::source_prefix(source).into_owned();
    assert_eq!(key(&relayed("2001:db8:1:2::a")), "forwarded:2001:db8:1:2::/64");
    assert_eq!(
        key(&relayed("2001:db8:1:2::a")),
        key(&relayed("2001:db8:1:2:ffff::b")),
        "two addresses of one /64, relayed, were two sources"
    );
    assert_ne!(key(&relayed("2001:db8:1:2::a")), key(&relayed("2001:db8:1:3::a")), "two /64s were one source");
    assert_eq!(key(&relayed("::ffff:10.0.0.1")), relayed("10.0.0.1"), "an IPv4 client spelt as IPv6 was a source apart");
    assert_eq!(key(&relayed("10.0.0.1")), relayed("10.0.0.1"));
    assert_eq!(key(&relayed("gateway-user-17")), relayed("gateway-user-17"), "a label that is no address");
    assert_eq!(key(&relayed("forwarded:10.0.0.1")), relayed("forwarded:10.0.0.1"), "a label that names a label");
    assert_ne!(key(&relayed("10.0.0.1")), key("10.0.0.1"), "a relayed client was the socket peer its label names");
    // The throttle keys them so: failures from three addresses of one /64
    // are one source's, and hold back neither another /64 nor the socket
    // peers the labels name.
    let mut t = throttle();
    for now in 0..3 {
        t.record_failure(&relayed(&format!("2001:db8:4:4::{}", now + 1)), None, now);
    }
    assert_eq!(
        t.check(&relayed("2001:db8:4:4::99"), None, 2),
        Err(100),
        "failures relayed from three addresses of one /64 were three sources' free failures"
    );
    assert!(t.check(&relayed("2001:db8:4:5::99"), None, 2).is_ok(), "the next /64 was held back with it");
    assert!(t.check("2001:db8:4:4::99", None, 2).is_ok(), "the socket peers of the /64 were held back");
    // And so does the gate.
    let mut g = SourceGate::new(1, 5);
    assert!(g.try_admit(&relayed("2001:db8:1:2::1")).is_ok());
    assert_eq!(
        g.try_admit(&relayed("2001:db8:1:2::2")),
        Err(GateRefusal::PerSource),
        "a second address of one relayed /64 took a second share"
    );
    g.release(&relayed("2001:db8:1:2::3"));
    assert_eq!(g.open(), 0, "a slot one address of the /64 took was not given back by another");
}

/// A peer holding one IPv6 /64 is one source to the gate on unauthenticated
/// connections as well: its share of them is one source's, however many of
/// its addresses it connects from, so it cannot take the slots every other
/// peer's first connection needs. Nor can it escape the throttle by
/// stuffing credentials from a fresh address for each account: the accounts
/// it has failed against are counted across its block.
#[test]
fn one_ipv6_prefix_cannot_fill_the_unauthenticated_share_or_escape_the_throttle() {
    let mut g = SourceGate::new(2, 5);
    assert!(g.try_admit("2001:db8:1:2::1").is_ok());
    assert!(g.try_admit("2001:db8:1:2::2").is_ok());
    assert_eq!(
        g.try_admit("2001:db8:1:2::3"),
        Err(GateRefusal::PerSource),
        "a third address of one /64 took a third unauthenticated slot"
    );
    for s in ["2001:db8:1:3::1", "10.0.0.1", "10.0.0.2"] {
        assert!(g.try_admit(s).is_ok(), "{s} was refused a slot one /64 had taken");
    }
    // A slot given back by one of the block's addresses is the block's.
    g.release("2001:db8:1:2::1");
    assert!(g.try_admit("2001:db8:1:2:abcd::9").is_ok(), "a slot the block gave back was not the block's");
    assert_eq!(g.try_admit("2001:db8:1:2::4"), Err(GateRefusal::Total));
    g.release("2001:db8:1:2::2");
    g.release("2001:db8:1:2:abcd::9");
    assert_eq!(g.open(), 3, "a /64's slots were not given back by its addresses");
    // Credential stuffing, one fresh address of the block per account.
    let mut t = throttle();
    for (now, who) in ["u1", "u2", "u3"].into_iter().enumerate() {
        t.record_failure(&format!("2001:db8:5:6::{}", now + 1), Some(who), now as u64);
    }
    assert_eq!(
        t.check("2001:db8:5:6::99", Some("u4"), 2),
        Err(100),
        "a /64 that moved address between accounts escaped its count of them"
    );
    assert!(t.check("2001:db8:5:7::99", Some("u4"), 2).is_ok(), "another /64 is not held back");
}
