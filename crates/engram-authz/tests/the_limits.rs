//! Rate limits on authenticated work (security milestone §5.2, step 14):
//! statements per second, rows per second charged when a statement ends, and
//! concurrent statements — each per principal and realm, and each for the
//! realm's principals together, each refused with a retry time and never
//! waited on, in state that stays bounded.

use engram_authz::{LimitConfig, Limited, Limiter};
use engram_key::Realm;

fn limiter(f: impl FnOnce(&mut LimitConfig)) -> Limiter {
    let mut cfg = LimitConfig {
        statements_per_sec: 0,
        statement_burst: 0,
        rows_per_sec: 0,
        rows_burst: 0,
        concurrent_statements: 0,
        tracked: 1_000,
        audit_every_ms: 60_000,
        realm_statements_per_sec: 0,
        realm_statement_burst: 0,
        realm_rows_per_sec: 0,
        realm_rows_burst: 0,
        realm_concurrent_statements: 0,
    };
    f(&mut cfg);
    Limiter::new(cfg)
}

const R: Realm = Realm(7);

#[test]
fn a_statement_past_its_principals_rate_is_refused_with_a_retry_time_and_never_waited_on() {
    let l = limiter(|c| {
        c.statements_per_sec = 2;
        c.statement_burst = 2;
    });
    for _ in 0..2 {
        let t = l.admit("local", "alice", R, 1_000).expect("the burst");
        l.finish(t, 0, 1_000);
    }
    let r = l.admit("local", "alice", R, 1_000).expect_err("a third, at once");
    assert_eq!(r.why, Limited::Statements);
    assert_eq!(r.retry_after_ms, 500, "one token at two a second");
    assert_eq!(r.audit, Some(1), "the interval's first refusal is on the record");
    let r = l.admit("local", "alice", R, 1_100).expect_err("still early");
    assert_eq!(r.audit, None, "the rest of the interval is counted, not recorded");
    let t = l.admit("local", "alice", R, 1_500).expect("refilled");
    l.finish(t, 0, 1_500);
    // Limits are per principal and per realm: nobody else is refused.
    let t = l.admit("local", "bob", R, 1_500).expect("another principal");
    l.finish(t, 0, 1_500);
    let t = l.admit("local", "alice", Realm(8), 1_500).expect("the same principal in another realm");
    l.finish(t, 0, 1_500);
    // Two more refused in the same interval: counted, not recorded.
    for at in [1_600, 1_700] {
        assert_eq!(l.admit("local", "alice", R, at).expect_err("empty").audit, None);
    }
    // A minute after the last record, the burst again; the first refusal
    // records every refusal since that record — 1,100, 1,600, 1,700 and itself.
    for _ in 0..2 {
        let t = l.admit("local", "alice", R, 61_000).expect("refilled");
        l.finish(t, 0, 61_000);
    }
    let r = l.admit("local", "alice", R, 61_000).expect_err("the burst spent");
    assert_eq!(r.audit, Some(4), "{r:?}");
}

/// The limits are per identity, so a tenant that mints identities would
/// multiply its allowance by as many as it mints (remediation plan M37). Each
/// is held to the tenant's, too: statements, rows and concurrency are also
/// counted for the realm, across every identity in it — four identities'
/// worth by default — and another realm's allowance is its own.
#[test]
fn a_tenant_with_many_identities_is_held_to_its_realms_rate() {
    let d = LimitConfig::default();
    let fresh = || Limiter::new(LimitConfig::default());
    let refused_at_its_realm = |r: engram_authz::Refusal, what: &str| {
        assert!(r.why.bucket().starts_with("realm "), "{what}: refused at {:?}, not its realm's", r.why);
        assert!(r.retry_after_ms > 0 || r.why.bucket().contains("concurrent"), "{what}: {r:?}");
    };

    // Statements: each identity spends its own burst, and the realm's runs
    // out on the fifth.
    let l = fresh();
    let per = d.statement_burst;
    for who in 0..4 {
        for _ in 0..per {
            let t = l.admit("idp", &format!("minted-{who}"), R, 0).expect("within its own burst and its realm's");
            l.finish(t, 0, 0);
        }
    }
    let r = l
        .admit("idp", "minted-4", R, 0)
        .expect_err("a fifth identity's first statement ran past its realm's rate");
    refused_at_its_realm(r, "statements");
    let t = l.admit("idp", "minted-4", Realm(8), 0).expect("another realm's rate is its own");
    l.finish(t, 0, 0);

    // Concurrency: four identities at their own limit hold the realm's.
    let l = fresh();
    let mut running = Vec::new();
    for who in 0..4 {
        for _ in 0..d.concurrent_statements {
            running.push(l.admit("idp", &format!("minted-{who}"), R, 0).expect("within its own concurrency"));
        }
    }
    let r = l
        .admit("idp", "minted-4", R, 0)
        .expect_err("a fifth identity ran a statement past its realm's concurrency");
    refused_at_its_realm(r, "concurrency");
    let other = l.admit("idp", "minted-4", Realm(8), 0).expect("another realm's concurrency is its own");
    l.finish(running.pop().expect("one ran"), 0, 0);
    let t = l.admit("idp", "minted-4", R, 0).expect("one of the realm's ended, one more may run");
    for t in running.into_iter().chain([other, t]) {
        l.finish(t, 0, 0);
    }

    // Rows: five identities each return their whole allowance, and the
    // realm's is in debt for all of them.
    let l = fresh();
    for who in 0..5 {
        let t = l.admit("idp", &format!("minted-{who}"), R, 0).expect("nothing charged yet");
        l.finish(t, d.rows_burst, 0);
    }
    let r = l
        .admit("idp", "minted-5", R, 0)
        .expect_err("a sixth identity ran while its realm's rows were in debt");
    refused_at_its_realm(r, "rows");
    let t = l.admit("idp", "minted-5", Realm(8), 0).expect("another realm's rows are its own");
    l.finish(t, 0, 0);
}

/// A realm's tallies are counted without a lock (remediation plan M37: the
/// plan's atomics, sharded by realm), so their limits must hold under
/// threads admitting at once as they do one at a time: no more statements
/// running than the realm's concurrency, exactly the realm's burst admitted
/// at an instant however many identities race for it, and nothing left
/// counted once every statement has ended — finished or dropped.
#[test]
fn a_realms_limits_hold_when_its_identities_are_admitted_at_once() {
    use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
    const THREADS: usize = 8;
    // Concurrency: never more running than the realm may.
    let l = limiter(|c| c.realm_concurrent_statements = 3);
    let (running, most) = (AtomicU32::new(0), AtomicU32::new(0));
    std::thread::scope(|s| {
        for who in 0..THREADS {
            let (l, running, most) = (&l, &running, &most);
            s.spawn(move || {
                for i in 0..2_000u64 {
                    if let Ok(t) = l.admit("local", &format!("p{who}"), R, i) {
                        let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                        most.fetch_max(now, Ordering::SeqCst);
                        running.fetch_sub(1, Ordering::SeqCst);
                        // Half end finished, half dropped, as an unwound
                        // statement's ticket is.
                        if i % 2 == 0 {
                            l.finish(t, 0, i);
                        } else {
                            drop(t);
                        }
                    }
                }
            });
        }
    });
    // Both checks of the cap say "the realm's three". On two CPUs the eight
    // threads seldom overlap past three whatever the limiter does, and the
    // check after the race is the one a limiter that applies no realm cap
    // fails there (xtask/canaries/g4-tenant-shares.toml, ledger L-1662).
    assert!(
        most.load(Ordering::SeqCst) <= 3,
        "past the realm's three: {} statements of one realm ran at once",
        most.load(Ordering::SeqCst)
    );
    let held: Vec<_> = (0..3).map(|i| l.admit("local", &format!("q{i}"), R, 0).expect("nothing left counted")).collect();
    assert_eq!(l.admit("local", "q3", R, 0).expect_err("the realm's three").why, Limited::RealmConcurrency);
    drop(held);

    // Rate: at one instant, exactly the realm's burst, whoever wins it.
    let l = limiter(|c| {
        c.realm_statements_per_sec = 1;
        c.realm_statement_burst = 500;
    });
    let admitted = AtomicU64::new(0);
    std::thread::scope(|s| {
        for who in 0..THREADS {
            let (l, admitted) = (&l, &admitted);
            s.spawn(move || {
                for _ in 0..200 {
                    if let Ok(t) = l.admit("local", &format!("p{who}"), R, 7_000) {
                        admitted.fetch_add(1, Ordering::SeqCst);
                        l.finish(t, 0, 7_000);
                    }
                }
            });
        }
    });
    assert_eq!(admitted.load(Ordering::SeqCst), 500, "the realm's burst, raced for by eight identities");

    // Clocks apart: half the threads' time runs a second an admission, half a
    // millisecond. Whatever the interleaving, a refusal at the realm's rate
    // is never told to wait more than one token's time — a millisecond at a
    // thousand a second. A bucket read at a thread's own time, a moment
    // behind the time another thread had just charged it at, looked short by
    // the moment between and refused with a retry of about that moment.
    let l = limiter(|c| {
        c.realm_statements_per_sec = 1_000;
        c.realm_statement_burst = 1_000;
    });
    let worst = AtomicU64::new(0);
    std::thread::scope(|s| {
        for who in 0..THREADS {
            let (l, worst) = (&l, &worst);
            s.spawn(move || {
                let pace = if who % 2 == 0 { 1_000 } else { 1 };
                for i in 0..20_000u64 {
                    match l.admit("local", &format!("p{who}"), R, i * pace) {
                        Ok(t) => l.finish(t, 0, i * pace),
                        Err(r) => {
                            worst.fetch_max(r.retry_after_ms, Ordering::SeqCst);
                        }
                    }
                }
            });
        }
    });
    assert!(
        worst.load(Ordering::SeqCst) <= 1,
        "a realm refused a statement with a retry of {} ms at a thousand tokens a second",
        worst.load(Ordering::SeqCst)
    );

    // Rows: debited from many threads, owed in full.
    let l = limiter(|c| {
        c.realm_rows_per_sec = 1_000;
        c.realm_rows_burst = 1_000;
    });
    let mut tickets: Vec<Vec<_>> = (0..THREADS)
        .map(|who| (0..100).map(|_| l.admit("local", &format!("p{who}"), R, 0).expect("nothing owed yet")).collect())
        .collect();
    std::thread::scope(|s| {
        for mine in tickets.drain(..) {
            let l = &l;
            s.spawn(move || {
                for t in mine {
                    l.finish(t, 10, 0);
                }
            });
        }
    });
    // 8,000 rows against a bucket of 1,000 at 1,000 a second: 7 s of debt.
    let r = l.admit("local", "late", R, 0).expect_err("the realm owes 7,000 rows");
    assert_eq!((r.why, r.retry_after_ms), (Limited::RealmRows, 7_000));
    assert!(l.admit("local", "late", R, 7_000).is_ok(), "the debt repaid");
}

/// A statement its realm refuses takes nothing from its principal's
/// allowance: the principal has its burst when the realm has room again.
#[test]
fn a_statement_its_realm_refuses_costs_its_principal_nothing() {
    let l = limiter(|c| {
        c.statements_per_sec = 1;
        c.statement_burst = 2;
        c.realm_statements_per_sec = 1;
        c.realm_statement_burst = 2;
    });
    for who in ["alice", "bob"] {
        let t = l.admit("local", who, R, 0).expect("the realm's burst");
        l.finish(t, 0, 0);
    }
    for _ in 0..5 {
        let r = l.admit("local", "carol", R, 0).expect_err("the realm's burst is spent");
        assert_eq!(r.why, Limited::RealmStatements);
        assert_eq!(r.retry_after_ms, 1_000, "one token at one a second");
    }
    // Two seconds on, the realm has two again, and carol both of hers.
    for _ in 0..2 {
        let t = l.admit("local", "carol", R, 2_000).expect("her burst is whole");
        l.finish(t, 0, 2_000);
    }
}

/// A principal whose rows are in debt is never the one the cap forgets,
/// however many other principals come and go: forgetting it would forgive
/// the debt (remediation plan M37).
#[test]
fn a_principal_in_debt_is_never_evicted_so_its_debt_holds() {
    let l = limiter(|c| {
        c.rows_per_sec = 100;
        c.rows_burst = 100;
        c.tracked = 16;
    });
    let t = l.admit("local", "alice", R, 0).expect("admitted");
    l.finish(t, 1_000, 0);
    for i in 0..10_000 {
        let c = l.admit("local", &format!("crowd-{i}"), R, 0).expect("each is new");
        l.finish(c, 0, 0);
    }
    assert!(l.tracked() <= 16 + 16 + 1, "the cap, per shard, plus the one in debt: {}", l.tracked());
    let r = l.admit("local", "alice", R, 0).expect_err("still in debt");
    assert_eq!((r.why, r.retry_after_ms), (Limited::Rows, 9_000));
    // Repaid, she is an ordinary principal, and evictable again.
    let t = l.admit("local", "alice", R, 9_000).expect("the debt repaid");
    l.finish(t, 0, 9_000);
}

#[test]
fn a_backwards_clock_refills_nothing() {
    let l = limiter(|c| {
        c.statements_per_sec = 1;
        c.statement_burst = 1;
    });
    let t = l.admit("local", "alice", R, 10_000).expect("first");
    l.finish(t, 0, 10_000);
    assert!(l.admit("local", "alice", R, 5_000).is_err(), "time running backwards mints no token");
    assert!(l.admit("local", "alice", R, 10_999).is_err());
    assert!(l.admit("local", "alice", R, 11_000).is_ok());
}

/// A realm's buckets read the latest time any of its statements brought:
/// one asked at an earlier time — a clock that ran backwards, or a thread
/// whose clock was read a moment before another's — finds the bucket as the
/// latest charge left it. Neither refilled, nor short of full by the time
/// between: read at its own time, a realm's bucket charged a moment later
/// looked empty, and refused a statement it had room for.
#[test]
fn a_realms_buckets_neither_refill_nor_drain_for_an_earlier_time() {
    let l = limiter(|c| {
        c.realm_statements_per_sec = 1;
        c.realm_statement_burst = 2;
    });
    let t = l.admit("local", "alice", R, 10_000).expect("the realm's first");
    l.finish(t, 0, 10_000);
    let t = l.admit("local", "bob", R, 5_000).expect("five seconds behind: the token the first left");
    l.finish(t, 0, 5_000);
    let r = l.admit("local", "carol", R, 5_000).expect_err("the realm's burst of two is spent");
    assert_eq!((r.why, r.retry_after_ms), (Limited::RealmStatements, 1_000), "one token's time, from the latest");

    let l = limiter(|c| {
        c.realm_rows_per_sec = 100;
        c.realm_rows_burst = 100;
    });
    let t = l.admit("local", "alice", R, 10_000).expect("nothing owed");
    l.finish(t, 100, 10_000);
    let t = l.admit("local", "bob", R, 5_000).expect("five seconds behind: the whole allowance spent, nothing owed");
    l.finish(t, 1, 5_000);
    let r = l.admit("local", "carol", R, 5_000).expect_err("a row past the realm's allowance");
    assert_eq!((r.why, r.retry_after_ms), (Limited::RealmRows, 10), "one row at a hundred a second, from the latest");
}

#[test]
fn rows_are_charged_when_a_statement_ends_and_a_principal_in_debt_is_refused_its_next() {
    let l = limiter(|c| {
        c.rows_per_sec = 100;
        c.rows_burst = 100;
    });
    // One statement returns ten times the bucket: it is not stopped — the row
    // budget bounds a statement — but its principal pays for it after.
    let t = l.admit("local", "alice", R, 0).expect("admitted");
    l.finish(t, 1_000, 0);
    let r = l.admit("local", "alice", R, 0).expect_err("in debt");
    assert_eq!(r.why, Limited::Rows);
    assert_eq!(r.retry_after_ms, 9_000, "900 rows of debt at 100 a second");
    assert!(l.admit("local", "alice", R, 8_999).is_err());
    assert!(l.admit("local", "alice", R, 9_000).is_ok(), "the debt repaid");
    assert!(l.admit("local", "bob", R, 0).is_ok(), "and nobody else paid it");
}

#[test]
fn a_principal_at_its_concurrency_is_refused_until_one_of_its_statements_ends() {
    let l = limiter(|c| c.concurrent_statements = 2);
    let a = l.admit("local", "alice", R, 0).expect("one");
    let b = l.admit("local", "alice", R, 0).expect("two");
    let r = l.admit("local", "alice", R, 0).expect_err("a third, while two run");
    assert_eq!((r.why, r.retry_after_ms), (Limited::Concurrency, 0));
    assert!(l.admit("local", "bob", R, 0).is_ok(), "concurrency is per principal");
    l.finish(a, 0, 1);
    let c = l.admit("local", "alice", R, 1).expect("one ended, one more may run");
    l.finish(b, 0, 2);
    l.finish(c, 0, 2);
}

#[test]
fn the_limiters_state_is_bounded_however_many_principals_it_sees() {
    let l = limiter(|c| {
        c.statements_per_sec = 1;
        c.statement_burst = 1;
        c.tracked = 64;
    });
    for i in 0..10_000 {
        let t = l.admit("local", &format!("user-{i}"), R, 0).expect("each is new");
        l.finish(t, 0, 0);
    }
    assert!(l.tracked() <= 64 + 16, "at most the cap, rounded up per shard: {}", l.tracked());
}

#[test]
fn a_principal_with_a_statement_running_is_never_evicted_so_its_concurrency_holds() {
    let l = limiter(|c| {
        c.concurrent_statements = 1;
        c.tracked = 16;
    });
    let t = l.admit("local", "alice", R, 0).expect("admitted");
    // Ten thousand other principals churn the cap. Evicting alice would reset
    // her concurrency, and a second statement of hers would then run.
    for i in 0..10_000 {
        let c = l.admit("local", &format!("crowd-{i}"), R, 0).expect("each is new");
        l.finish(c, 0, 0);
    }
    assert!(l.tracked() <= 16 + 16 + 1, "the cap, per shard, plus the one running: {}", l.tracked());
    let r = l.admit("local", "alice", R, 0).expect_err("still running one");
    assert_eq!(r.why, Limited::Concurrency);
    l.finish(t, 0, 0);
    let t = l.admit("local", "alice", R, 0).expect("free again");
    l.finish(t, 0, 0);
}

#[test]
fn a_statement_that_unwinds_still_frees_its_principal() {
    let l = limiter(|c| c.concurrent_statements = 1);
    let t = l.admit("local", "alice", R, 0).expect("admitted");
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let _held = t;
        panic!("the statement unwound");
    }));
    assert!(unwound.is_err());
    let t = l.admit("local", "alice", R, 0).expect("the unwound statement freed its slot");
    l.finish(t, 0, 0);
}

/// A crash between admitting a statement and counting it leaves its
/// principal with nothing running — never a slot no ticket will free.
#[test]
fn a_crash_while_admitting_leaves_nothing_running() {
    let l = limiter(|c| c.concurrent_statements = 1);
    let crashed = engram_observe::with_crash_at(
        "limit.between_admitting_a_statement_and_counting_it",
        || l.admit("local", "alice", R, 0),
    );
    assert!(crashed.is_err(), "the crash point fired");
    let t = l.admit("local", "alice", R, 1).expect("the crashed admission holds no slot");
    l.finish(t, 0, 1);
}

#[test]
fn a_limit_of_zero_is_off() {
    let l = limiter(|_| {});
    for _ in 0..10_000 {
        let t = l.admit("local", "alice", R, 0).expect("unlimited");
        l.finish(t, 1_000_000, 0);
    }
}

/// The connections one principal, and one realm's sessions together, may
/// hold (remediation plan M41): past either a hold is refused, by name, and a
/// hold given back is a place another may take. Nothing is kept of a
/// principal or realm that holds none.
#[test]
fn a_connection_past_its_principals_or_its_realms_cap_is_refused() {
    use engram_authz::{ConnectionCaps, ConnectionRefusal};
    let caps = ConnectionCaps::new(2, 3);
    let a1 = caps.hold("local", "alice", R).expect("one");
    let a2 = caps.hold("local", "alice", R).expect("two");
    assert_eq!(
        caps.hold("local", "alice", R).map(|_| ()),
        Err(ConnectionRefusal::Principal { cap: 2 }),
        "a principal's third"
    );
    let b1 = caps.hold("local", "bob", R).expect("the realm's third");
    assert_eq!(
        caps.hold("local", "carol", R).map(|_| ()),
        Err(ConnectionRefusal::Realm { cap: 3 }),
        "the realm's fourth"
    );
    let other = caps.hold("local", "carol", Realm(8)).expect("another realm's share is its own");
    drop(a1);
    let c1 = caps.hold("local", "carol", R).expect("a place given back is taken");
    assert_eq!(caps.held_by_realm(R), 3);
    for h in [a2, b1, c1, other] {
        drop(h);
    }
    assert_eq!(caps.held_by_realm(R), 0, "nothing is kept of a realm holding none");
    let none = ConnectionCaps::new(0, 0);
    let held: Vec<_> = (0..100).map(|_| none.hold("local", "alice", R).expect("no caps")).collect();
    assert_eq!(none.held_by_realm(R), 100);
    drop(held);
}

/// A realm's shares — its realm-wide limits (remediation plan M37) and its
/// share of the connections (M41) — divide the server only while two or more
/// realms are served, and the count is read as each statement and each LOGON
/// is admitted: a second realm served from now on, as one declared by
/// statement is, divides the server from then on, and nothing admitted before
/// is taken back.
#[test]
fn a_realms_shares_follow_the_realms_served_as_they_are_admitted() {
    use engram_authz::{ConnectionCaps, ConnectionRefusal, RealmsServed};
    let served = RealmsServed::new(1);
    assert!(!served.divided());
    let l = Limiter::with_realms(
        LimitConfig {
            realm_concurrent_statements: 1,
            ..LimitConfig::default()
        },
        std::sync::Arc::clone(&served),
    );
    let caps = ConnectionCaps::with_realms(0, 1, std::sync::Arc::clone(&served));
    let alone = [l.admit("local", "alice", R, 0).expect("one realm"), l.admit("local", "bob", R, 0).expect("one realm")];
    let held = [caps.hold("local", "alice", R).expect("one realm"), caps.hold("local", "bob", R).expect("one realm")];
    served.set(2);
    assert!(served.divided());
    let carol = l.admit("local", "carol", R, 0).expect("the realm's first statement counted");
    assert_eq!(l.admit("local", "dana", R, 0).expect_err("past the realm's").why, Limited::RealmConcurrency);
    assert_eq!(caps.hold("local", "carol", R).map(|_| ()), Err(ConnectionRefusal::Realm { cap: 1 }));
    let other = caps.hold("local", "erin", Realm(8)).expect("another realm's share is its own");
    drop((alone, held, carol, other));
}

/// The system realm — where the server's own administrators act, bound to no
/// tenant's graph — is held to no realm-wide limit and no share of the
/// connections, however many realms are served (remediation plan
/// G4-fair-share, F132): its identities are the operator's, so the operator's
/// automation spending one allowance there refused its security
/// administrator. Each of its identities keeps its own limits.
#[test]
fn the_system_realm_is_held_to_no_realm_wide_limit_and_no_connection_share() {
    use engram_authz::{ConnectionCaps, ConnectionRefusal, RealmsServed, SYSTEM_REALM};
    let served = RealmsServed::new(2);
    let l = Limiter::with_realms(
        LimitConfig {
            statement_burst: 2,
            statements_per_sec: 1,
            realm_statement_burst: 1,
            realm_statements_per_sec: 1,
            realm_concurrent_statements: 1,
            ..LimitConfig::default()
        },
        std::sync::Arc::clone(&served),
    );
    let caps = ConnectionCaps::with_realms(0, 1, std::sync::Arc::clone(&served));
    let running = [
        l.admit("local", "bot", SYSTEM_REALM, 0).expect("the automation's first"),
        l.admit("local", "sec", SYSTEM_REALM, 0).expect("past a realm's rate and concurrency"),
        l.admit("local", "bot", SYSTEM_REALM, 0).expect("the automation's second, within its own burst"),
    ];
    assert_eq!(
        l.admit("local", "bot", SYSTEM_REALM, 0).expect_err("past its own burst").why,
        Limited::Statements,
        "an administrator is held to its own limits"
    );
    let held = [
        caps.hold("local", "bot", SYSTEM_REALM).expect("the automation's connection"),
        caps.hold("local", "sec", SYSTEM_REALM).expect("past a realm's share of the connections"),
    ];
    // A tenant is held to both as before.
    let t = l.admit("local", "alice", R, 0).expect("the tenant's first");
    assert_eq!(l.admit("local", "bob", R, 0).expect_err("past the realm's").why, Limited::RealmConcurrency);
    let c = caps.hold("local", "alice", R).expect("the tenant's connection");
    assert_eq!(caps.hold("local", "bob", R).map(|_| ()), Err(ConnectionRefusal::Realm { cap: 1 }));
    drop((running, held, t, c));
}

/// The realms' tallies are reported, and bounded however many realms the
/// limiter sees (ledger L-1067). A realm's tally is kept in a slot of a
/// lock-free table, claimed once and never given back, or past the table's
/// 32,768 slots in an overflow map bounded by `tracked`, which turns over.
/// A sweep at a thousand tenants under a tight `tracked` had nothing to read
/// it by; the owner's rule for per-tenant structures is to test at ten
/// thousand, and the table holds ten thousand in its slots (ledger L-388).
#[test]
fn the_limiters_realm_table_is_reported_and_bounded_however_many_realms_it_sees() {
    let l = limiter(|c| {
        c.realm_concurrent_statements = 1_000;
        c.tracked = 32;
    });
    assert_eq!(l.realms_cap(), 32_768 + 32, "every slot of the table and the overflow's cap");
    assert_eq!(l.realms_tracked(), 0, "no realm seen yet");
    for r in 1..=3 {
        let t = l.admit("local", "alice", Realm(r), 0).expect("each realm is new");
        l.finish(t, 0, 0);
    }
    assert_eq!(l.realms_tracked(), 3, "three realms seen, each in a slot of its own");
    for r in 4..=10_000 {
        let t = l.admit("local", "alice", Realm(r), 0).expect("each realm is new");
        l.finish(t, 0, 0);
    }
    assert_eq!(l.realms_tracked(), 10_000, "ten thousand realms, each in a slot of its own");
    // Past the table, the overflow map turns over at its cap.
    for r in 10_001..=50_000 {
        let t = l.admit("local", "alice", Realm(r), 0).expect("each realm is new");
        l.finish(t, 0, 0);
    }
    let tracked = l.realms_tracked();
    assert!(tracked <= l.realms_cap(), "{tracked} realms tracked, past the cap of {}", l.realms_cap());
    // The table's slots alone hold more than ten thousand; that the overflow
    // map's realms are counted beside them is the limiter's own test
    // (`the_realms_past_the_table_are_counted_beside_its_slots`), which reads
    // the slots claimed.
    assert!(tracked > 10_000, "the realms past ten thousand are counted too: {tracked}");
}
