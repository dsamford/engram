#![allow(clippy::disallowed_methods)]
//! Gate G5 (remediation plan M28): the audit trail fails closed per source,
//! not globally. Every failed login is a durable record, and every record
//! once went into one bounded queue whose full state refused every tenant —
//! so a flood of failed logins, which anyone who can reach the port may
//! send, switched the server off for everybody. Now each share of the queue
//! is bounded on its own: the flood fills the unauthenticated share and is
//! refused there, and a tenant's records, in its realm's share, are taken.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use engram_audit::{AuditEvent, SchemaName, StatementDigest};
use engram_bolt::{AuditShare, Charge, Repeats, SourceGroup};
use engram_key::Realm;
use engram_server::audit::{self, BootReport};
use engram_server::config::SecurityConfig;

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Dir(std::path::PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let root = std::env::temp_dir().join(format!(
            "engram-srv-g5-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        for d in ["conf", "audit", "beacons"] {
            std::fs::create_dir_all(root.join(d)).expect("dir");
        }
        Dir(root)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn trail(d: &Dir, queue: usize) -> audit::AuditHandle {
    let lit = |rel: &str| format!("'{}'", d.0.join(rel).display());
    let sec = SecurityConfig::parse(&format!(
        "[auth]\nmode = \"off\"\n\n[keys]\nkeystore = {}\nunlock_file = {}\n\n\
         [audit]\ndir = {}\nbeacons = {}\nqueue = {queue}\n",
        lit("conf/keystore"),
        lit("conf/unlock"),
        lit("audit"),
        lit("beacons/beacons"),
    ))
    .expect("the test configuration parses");
    let ring = audit::open_ring(sec.keys.as_ref().expect("keys"), None).expect("the keystore");
    let boot = BootReport {
        source: "test".into(),
        digest: sec.digest(),
        weakened: Vec::new(),
    };
    audit::start(&sec.audit, &sec.audit_place().expect("a place"), ring, boot).expect("the trail")
}

fn failed_login(source: &str) -> Charge<'_> {
    Charge {
        share: AuditShare::unauthenticated(source),
        repeats: Repeats::BySource(source),
    }
}

#[test]
fn a_flood_of_failed_logins_cannot_make_the_trail_refuse_another_tenant() {
    let d = Dir::new("flood");
    let a = trail(&d, 16);
    let tenant = Charge {
        share: AuditShare::Realm(Realm(7)),
        repeats: Repeats::ByActor,
    };
    let taken = {
        // The trail stalled — a slow disk — so nothing it takes drains.
        let _stalled = a.pause();
        // A failed login from each of 64 addresses: none repeats another,
        // so each is a record of its own, and a flood from many addresses
        // reaches the queue however repetitions are counted.
        let mut refused = 0;
        for i in 0..64u64 {
            let source = format!("198.51.100.{i}");
            let started = Instant::now();
            let r = a.ticketed_charged(
                failed_login(&source),
                Realm(0),
                None,
                Some(i),
                AuditEvent::auth_failed("basic", "the credentials did not verify"),
            );
            assert!(started.elapsed() < Duration::from_secs(1), "a full share parked its caller");
            if r.is_err() {
                refused += 1;
            }
        }
        assert!(refused > 0, "sixty-four failed logins on a stalled trail of sixteen were all taken");
        assert!(
            !a.available_to(AuditShare::unauthenticated("198.51.100.63")),
            "the flood's own share says it has room after refusing it"
        );
        // A tenant's session is untouched: the trail is available to it,
        // and its denial is taken.
        assert!(
            a.available(),
            "a flood of failed logins made the trail refuse every tenant: one queue, full, refuses everyone"
        );
        assert!(a.available_to(AuditShare::Realm(Realm(7))), "the flood used realm 7's share");
        a.ticketed_charged(
            tenant,
            Realm(7),
            Some((Realm(7), "local", "tad")),
            Some(1_000),
            AuditEvent::denied("WRITE", SchemaName("7/1".into()), StatementDigest([7; 32])),
        )
        .expect("realm 7's denial was refused: a flood of failed logins filled its share of the trail")
        .expect("realm 7's first denial is a record of its own, durable before its reply")
    };
    // Unstalled, what was taken is made durable, and the unauthenticated
    // share has room again.
    assert!(
        matches!(taken.recv_timeout(Duration::from_secs(10)), Ok(Ok(_))),
        "realm 7's taken denial never became durable"
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    while !a.available_to(AuditShare::unauthenticated("203.0.113.9")) {
        assert!(Instant::now() < deadline, "the drained trail never took a failed login again");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        a.ticketed_charged(failed_login("203.0.113.9"), Realm(0), None, Some(99), AuditEvent::tls_refused()).is_ok(),
        "the drained unauthenticated share refuses a record"
    );
    a.close();
}

fn failed() -> AuditEvent {
    AuditEvent::auth_failed("basic", "the credentials did not verify")
}

/// The counting of repeated refusals is bounded — a flood from more sources
/// than it can track is recorded per event — and it once had one bound for
/// every share together: a flood of failed logins from enough addresses
/// used it up, and from then on no tenant's repeated denial was counted.
/// Each was a record of its own again, filling that tenant's own share as
/// fast as it was refused. Each share now has its own allowance.
#[test]
fn a_flood_of_sources_does_not_stop_a_tenants_repetitions_being_counted() {
    let d = Dir::new("tracking");
    // Room for every failed login below: the counting is what is at stake
    // here, not the queue.
    let a = trail(&d, 1 << 16);
    const SOURCES: u32 = 8_192;
    for i in 0..SOURCES {
        let source = format!("10.0.{}.{}", i / 256, i % 256);
        a.ticketed_charged(failed_login(&source), Realm(0), None, Some(u64::from(i)), failed())
            .expect("a failed login was refused with the queue all but empty");
    }
    let deny = || {
        a.ticketed_charged(
            Charge {
                share: AuditShare::Realm(Realm(7)),
                repeats: Repeats::ByActor,
            },
            Realm(7),
            Some((Realm(7), "local", "tad")),
            Some(1_000),
            AuditEvent::denied("WRITE", SchemaName("7/1".into()), StatementDigest([7; 32])),
        )
        .expect("realm 7's denial was refused")
    };
    assert!(deny().is_some(), "realm 7's first denial is a record of its own");
    for i in 1..10 {
        assert!(
            deny().is_none(),
            "after {SOURCES} sources each failed a login, realm 7's repeated denial {i} was a record of its own: \
             the unauthenticated peers used up the counting every share depends on"
        );
    }
    a.close();
}

/// A refusal counted into its interval's record is answered at once, with no
/// record of its own to wait for — so it may be counted only while the trail
/// is taking records. One counted while the trail refused every record (a
/// failed fsync or beacon, or a channel the server's own records filled) was
/// answered off the record, its count held in memory.
#[test]
fn a_repetition_is_not_answered_while_the_trail_refuses_records() {
    let d = Dir::new("refusing");
    let a = trail(&d, 16);
    let source = "203.0.113.5";
    let first = a
        .ticketed_charged(failed_login(source), Realm(0), None, Some(1), failed())
        .expect("the first failed login was refused")
        .expect("the first failed login is a record of its own");
    assert!(matches!(first.recv_timeout(Duration::from_secs(10)), Ok(Ok(_))), "the first never became durable");
    assert!(
        a.ticketed_charged(failed_login(source), Realm(0), None, Some(2), failed()).expect("counted").is_none(),
        "the second failed login from the same source in the interval is counted"
    );
    {
        let _stalled = a.pause();
        // The server's own records, charged to no share, fill the channel —
        // offered until one is refused, since the stalled thread may still
        // take one before it waits — and the trail then refuses every record
        // until it has drained.
        let mut filled = false;
        for _ in 0..64 {
            if a.ticketed(Realm(0), None, None, AuditEvent::SessionClosed).is_err() {
                filled = true;
                break;
            }
        }
        assert!(filled, "sixty-four records on a stalled trail of sixteen were all taken");
        assert!(!a.available(), "the trail refused a record and says it takes them");
        let third = a.ticketed_charged(failed_login(source), Realm(0), None, Some(3), failed());
        assert!(
            third.is_err(),
            "a repeated failed login was counted while the trail refused every record, and answered off the \
             record: {third:?}"
        );
    }
    a.close();
}

/// A peer with an address in most of the source groups (remediation plan
/// M31): the unauthenticated share was divided among the groups alone, so
/// each of its addresses filled its group's part, and a fresh source in any
/// of those groups found no room for its failed LOGON. Here an address in
/// each of sixty groups is charged records until its trail, stalled, takes no
/// more of them — each a record of its own, as a refusal past its group's
/// tracking allowance is — and a fresh source in one of those groups still
/// has its failed LOGON taken: one source holds at most part of what its
/// group may, and a group no more than its part when every group holds
/// records.
#[test]
fn a_peer_across_many_source_groups_cannot_fill_the_unauthenticated_audit_share() {
    let d = Dir::new("spanning");
    // The default queue.
    let a = trail(&d, 4_096);
    let mut peer: BTreeMap<SourceGroup, String> = BTreeMap::new();
    for i in 0u32.. {
        let source = format!("2001:db8:{:x}:{:x}::1", i >> 16, i & 0xffff);
        peer.entry(SourceGroup::of(&source)).or_insert(source);
        if peer.len() == 60 {
            break;
        }
    }
    let fresh = (0..=255u32)
        .map(|i| format!("198.51.100.{i}"))
        .find(|s| peer.contains_key(&SourceGroup::of(s)))
        .expect("a fresh source in a group the peer has an address in");
    {
        // A slow disk: nothing the trail takes drains.
        let _stalled = a.pause();
        let mut held = 0usize;
        for (n, source) in peer.values().enumerate() {
            loop {
                let r = a.ticketed_charged(
                    Charge::once(AuditShare::unauthenticated(source)),
                    Realm(0),
                    None,
                    Some(n as u64),
                    failed(),
                );
                match r {
                    Ok(Some(_)) => held += 1,
                    Ok(None) => panic!("a record charged once was counted"),
                    Err(_) => break,
                }
                assert!(held <= 4_096, "the trail took more records than its queue holds");
            }
        }
        assert!(
            a.available_to(AuditShare::unauthenticated(&fresh)),
            "with a peer's addresses in sixty source groups holding {held} records, a fresh source in one of \
             those groups ({fresh}) finds no room: the peer filled the unauthenticated share"
        );
        let taken = a.ticketed_charged(failed_login(&fresh), Realm(0), None, Some(1_000), failed());
        assert!(
            matches!(taken, Ok(Some(_))),
            "{fresh}'s failed LOGON was refused after a peer's addresses in sixty source groups held {held} records: \
             {taken:?}"
        );
    }
    a.close();
}

/// One IPv6 site — a /48, which holds 65,536 /64s — with a dozen of its /64s
/// in each of sixty source groups (remediation plan M31). Each /64 was a
/// peer of its own, and a peer arriving in a group may take a record while
/// the group holds less than its whole part, so ten /64s in a group filled
/// that part whatever each held, and a fresh source in any of those groups
/// found no room for its failed LOGON. A site is now one peer in each group
/// its /64s fall in, held to its part there.
#[test]
fn a_site_across_many_source_groups_cannot_fill_the_unauthenticated_audit_share() {
    const GROUPS: usize = 60;
    const PER_GROUP: usize = 12;
    let d = Dir::new("site");
    // The default queue.
    let a = trail(&d, 4_096);
    let mut site: BTreeMap<SourceGroup, Vec<String>> = BTreeMap::new();
    for subnet in 0..=0xffffu32 {
        let source = format!("2001:db8:5:{subnet:x}::1");
        let here = site.entry(SourceGroup::of(&source)).or_default();
        if here.len() < PER_GROUP {
            here.push(source);
        }
        if site.values().filter(|s| s.len() == PER_GROUP).count() == GROUPS {
            break;
        }
    }
    site.retain(|_, s| s.len() == PER_GROUP);
    assert_eq!(site.len(), GROUPS, "a /48 has a dozen /64s in sixty source groups");
    let fresh = (0..=255u32)
        .map(|i| format!("198.51.100.{i}"))
        .find(|s| site.contains_key(&SourceGroup::of(s)))
        .expect("a fresh source in a group the site has /64s in");
    {
        // A slow disk: nothing the trail takes drains.
        let _stalled = a.pause();
        let mut held = 0usize;
        for (n, source) in site.values().flatten().enumerate() {
            loop {
                let r = a.ticketed_charged(
                    Charge::once(AuditShare::unauthenticated(source)),
                    Realm(0),
                    None,
                    Some(n as u64),
                    failed(),
                );
                match r {
                    Ok(Some(_)) => held += 1,
                    Ok(None) => panic!("a record charged once was counted"),
                    Err(_) => break,
                }
                assert!(held <= 4_096, "the trail took more records than its queue holds");
            }
        }
        assert!(
            a.available_to(AuditShare::unauthenticated(&fresh)),
            "with {PER_GROUP} /64s of one /48 in each of {GROUPS} source groups holding {held} records, a fresh \
             source in one of those groups ({fresh}) finds no room: each /64 arrived as a peer of its own"
        );
        let taken = a.ticketed_charged(failed_login(&fresh), Realm(0), None, Some(1_000), failed());
        assert!(
            matches!(taken, Ok(Some(_))),
            "{fresh}'s failed LOGON was refused after one /48's /64s in {GROUPS} source groups held {held} records: \
             {taken:?}"
        );
    }
    a.close();
}

/// A queue too small to give each of the 64 source groups four records is
/// divided among fewer groups (remediation plan M31), so that a group's
/// peers share four records at least, with the unauthenticated share at a
/// third of the queue — beside one realm's share holding records. The
/// groups were counted as the queue's third divided by four, but a group's
/// part is that third divided by one more than the groups, so every queue
/// from 24 to 779 gave a group three records or two, and a fourth peer of
/// a group had its failed LOGON refused.
#[test]
fn a_small_queue_still_gives_four_peers_of_one_source_group_a_record_each() {
    let tenant = Charge {
        share: AuditShare::Realm(Realm(7)),
        repeats: Repeats::ByActor,
    };
    let group = SourceGroup::of("10.0.0.1");
    let peers: Vec<String> = (0..=0xffffu32)
        .map(|i| format!("10.0.{}.{}", i >> 8, i & 0xff))
        .filter(|s| SourceGroup::of(s) == group)
        .take(4)
        .collect();
    assert_eq!(peers.len(), 4, "four addresses in one source group");
    for queue in [24, 48, 120, 768, 779] {
        let d = Dir::new("floor");
        let a = trail(&d, queue);
        {
            // A slow disk: nothing the trail takes drains.
            let _stalled = a.pause();
            // A tenant's denial, held: the unauthenticated share is a third
            // of the queue beside it.
            a.ticketed_charged(
                tenant,
                Realm(7),
                Some((Realm(7), "local", "tad")),
                Some(1),
                AuditEvent::denied("WRITE", SchemaName("7/1".into()), StatementDigest([7; 32])),
            )
            .expect("realm 7's denial was refused on an empty trail")
            .expect("realm 7's first denial is a record of its own");
            for (n, source) in peers.iter().enumerate() {
                let taken = a.ticketed_charged(failed_login(source), Realm(0), None, Some(10 + n as u64), failed());
                assert!(
                    matches!(taken, Ok(Some(_))),
                    "at queue {queue}, the failed LOGON of {source}, peer {} of its source group, was refused: the \
                     group's peers share fewer than four records: {taken:?}",
                    n + 1
                );
            }
        }
        a.close();
    }
}
