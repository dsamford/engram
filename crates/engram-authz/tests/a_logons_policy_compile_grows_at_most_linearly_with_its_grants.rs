#![allow(clippy::disallowed_methods)]
//! A LOGON's policy compile grows at most linearly with the grants in the
//! catalogue (security milestone §8.3: grants are rows and a policy is
//! compiled per LOGON, so LOGON is measured at 10, 1,000 and 100,000 grants;
//! a compile that grows faster than its grants means the policy is held in
//! the wrong shape. Remediation plan V12).
//!
//! The catalogue at each size is what a boot replays: catalogue rows, applied
//! in order. Half its grants are the logging-on principal's own role's, label
//! reads in its realm; the other half are other tenants', ten to a role, each
//! role in a realm of its own. So the compile reads every grant and keeps
//! half of them, and either a scan of the catalogue per grant or a check of
//! each grant against those already kept makes it quadratic. What is timed is
//! a LOGON's policy work: the compile, and the checks that bind its session to
//! its graph.
//!
//! The catalogue's own build is held to the same bound. A boot replays every
//! row of it, so a build that grows faster than its rows makes a large
//! catalogue slow to boot, whatever LOGON costs.
//!
//! Each figure is the median of seven samples, each the mean of as many calls
//! as fill about 20 ms. At most linear is `t(100k) <= 100 × t(1k) × (1 +
//! TOLERANCE)`, and each tenfold step past 1,000 within `10 × (1 +
//! TOLERANCE)`, so a quadratic one fails at the first step, in a fraction of a
//! second, rather than after the minutes it would take at 100,000. The
//! tolerance is wide: the run shares the host, and a catalogue of 100,000
//! grants no longer fits in the processor's caches where one of 1,000 does. A
//! sample that has not finished in the time the bound gives it fails by name.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use engram_authz::{
    Action, AuthMethod, CatalogueRow, Effect, Grant, PolicySnapshot, Principal, PrincipalParts, Resource,
    SessionPolicy,
};
use engram_key::{Namespace, Realm};

/// How far past linear a tenfold step, or the hundredfold one, may go.
const TOLERANCE: f64 = 3.0;
/// Samples per size.
const SAMPLES: usize = 7;
/// About how long one sample runs.
const SAMPLE: Duration = Duration::from_millis(20);
/// The sizes, in grants.
const SIZES: [usize; 4] = [10, 1_000, 10_000, 100_000];
/// The logging-on principal's realm, and its namespace.
const REALM: Realm = Realm(1);
const NS: Namespace = Namespace(1);

/// The rows of a catalogue of `n` grants, as a boot replays them: every role,
/// then every grant.
fn catalogue(n: usize) -> Vec<CatalogueRow> {
    let own = n / 2;
    let others = n - own;
    let mut rows = vec![CatalogueRow::Role {
        name: "tenant1".into(),
        realm: Some(REALM),
    }];
    let roles = others.div_ceil(10);
    for r in 0..roles {
        rows.push(CatalogueRow::Role {
            name: format!("tenant{}", r + 2),
            realm: Some(Realm(r as u32 + 2)),
        });
    }
    let read = |role: String, realm: Realm, label: String| {
        let resource = Resource::Label { realm, ns: NS, label };
        CatalogueRow::Grant(Grant::new(role, Effect::Allow, Action::Read, resource).expect("a label read"))
    };
    for i in 0..own {
        rows.push(read("tenant1".into(), REALM, format!("Own{i}")));
    }
    for i in 0..others {
        let r = i / 10;
        rows.push(read(format!("tenant{}", r + 2), Realm(r as u32 + 2), format!("L{}", i % 10)));
    }
    rows
}

/// Replay `rows` into a snapshot, as a boot does.
fn build(rows: &[CatalogueRow]) -> PolicySnapshot {
    let mut s = PolicySnapshot::new();
    for row in rows {
        s.apply(row).expect("the row applies");
    }
    s
}

/// Realm 1's tenant, logged on with a password.
fn tenant() -> Principal {
    Principal::new(tenant_parts())
}

fn tenant_parts() -> PrincipalParts {
    PrincipalParts {
        subject: "t1".into(),
        issuer: "local".into(),
        realms: BTreeSet::from([REALM]),
        org: None,
        roles: BTreeSet::from(["tenant1".to_string()]),
        attrs: BTreeMap::new(),
        authenticated_at_ms: 1_000,
        issued_at_unknown: false,
        expires_at_ms: None,
        method: Some(AuthMethod::Local),
        strong: false,
        metadata_not_taken: 0,
    }
}

/// A LOGON's policy work: compile, then the checks that bind the session to
/// its graph (`finish_logon` in `engram-bolt`). Returns what it found, so
/// nothing of it is optimised away.
fn logon(p: &Principal, s: &PolicySnapshot) -> usize {
    let policy = SessionPolicy::compile(p, s, 2_000).expect("compiles");
    let bound = policy.may_read_ns(REALM, NS)
        || policy.may(Action::Write, &Resource::Namespace(REALM, NS))
        || policy.write_scope(REALM, NS).writes_anything()
        || policy.may(Action::Delete, &Resource::Namespace(REALM, NS));
    assert!(bound, "the tenant may read its graph");
    policy.roles().len()
}

/// `f`'s time per call at one size: the median, fastest and slowest of
/// `SAMPLES` samples, run on a thread of their own and refused by name, as
/// superlinear, if they have not finished within `within`. `per_call` is the
/// time one call is expected to take at most, which sets how many calls a
/// sample makes.
fn timed(what: &str, n: usize, per_call: Duration, within: Duration, f: Arc<dyn Fn() + Send + Sync>) -> (f64, f64, f64) {
    let reps = ((SAMPLE.as_secs_f64() / per_call.as_secs_f64().max(1e-9)) as usize).clamp(1, 100_000);
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut samples: Vec<f64> = (0..SAMPLES)
            .map(|_| {
                let t = Instant::now();
                for _ in 0..reps {
                    f();
                }
                t.elapsed().as_secs_f64() / reps as f64
            })
            .collect();
        samples.sort_by(f64::total_cmp);
        let _ = tx.send((samples[SAMPLES / 2], samples[0], samples[SAMPLES - 1]));
    });
    match rx.recv_timeout(within) {
        Ok(m) => m,
        Err(_) => panic!(
            "{what} at {n} grants did not finish {SAMPLES} samples of {reps} call(s) in {within:?}, the time growing \
             at most linearly allows it: it grows faster than its grants"
        ),
    }
}

/// Time `per_size(n)`'s call at each size, and assert that it grows at most
/// linearly from 1,000 grants on.
fn grows_at_most_linearly(what: &str, per_size: impl Fn(usize) -> Arc<dyn Fn() + Send + Sync>) {
    let mut got: Vec<(usize, f64)> = Vec::new();
    for n in SIZES {
        let f = per_size(n);
        // The time a call may take at this size, from the last size timed;
        // the first sizes are timed with an untimed call to go by.
        let (per_call, within) = match got.last() {
            Some(&(m, t)) if m >= 1_000 => {
                let most = t * (n / m) as f64 * (1.0 + TOLERANCE);
                let per_call = Duration::from_secs_f64(most);
                (per_call, per_call * (SAMPLES as u32 + 1) * 4 + Duration::from_secs(2))
            }
            _ => {
                let t = Instant::now();
                f();
                (t.elapsed(), Duration::from_secs(120))
            }
        };
        let (median, lo, hi) = timed(what, n, per_call, within, f);
        eprintln!("[{what}] {n} grants: {:.2} µs ({:.2}–{:.2})", median * 1e6, lo * 1e6, hi * 1e6);
        if let Some(&(m, t)) = got.last().filter(|(m, _)| *m >= 1_000) {
            let ratio = median / t;
            let most = (n / m) as f64 * (1.0 + TOLERANCE);
            assert!(
                ratio <= most,
                "{what} took {ratio:.1} times as long at {n} grants as at {m}, past the {most:.0} that growing at most \
                 linearly allows: it grows faster than its grants"
            );
        }
        got.push((n, median));
    }
    let at = |n: usize| got.iter().find(|(m, _)| *m == n).map(|(_, t)| *t).expect("timed");
    let ratio = at(100_000) / at(1_000);
    let most = 100.0 * (1.0 + TOLERANCE);
    eprintln!("[{what}] 100,000 grants against 1,000: {ratio:.1} times (at most {most:.0})");
    assert!(
        ratio <= most,
        "{what} took {ratio:.1} times as long at 100,000 grants as at 1,000, past the {most:.0} that growing at most \
         linearly allows: it grows faster than its grants"
    );
}

#[test]
fn a_logons_policy_compile_grows_at_most_linearly_with_its_grants() {
    let p = Arc::new(tenant());
    grows_at_most_linearly("a LOGON's policy compile", |n| {
        let s = Arc::new(build(&catalogue(n)));
        assert_eq!(s.grants().len(), n, "the catalogue holds {n} grants");
        // The compile keeps the principal's own half, and nothing of the rest.
        let policy = SessionPolicy::compile(&p, &s, 2_000).expect("compiles");
        assert!(policy.may(Action::Read, &Resource::Label { realm: REALM, ns: NS, label: "Own0".into() }));
        assert!(!policy.may(Action::Read, &Resource::Label { realm: Realm(2), ns: NS, label: "L0".into() }));
        let p = Arc::clone(&p);
        Arc::new(move || {
            std::hint::black_box(logon(&p, &s));
        })
    });
}

/// What a compiled policy decides is what reading its grants in turn decides:
/// a deny that covers the resource forbids it, naming the first such deny's
/// role, else an allow that covers it permits it, else nothing does. The
/// policy looks up the scopes that cover a resource instead of reading every
/// grant, which is what keeps a LOGON linear, and this holds it to the
/// reading it replaced, over random catalogues and random questions.
#[test]
fn a_compiled_policy_decides_as_reading_its_grants_in_turn_would() {
    use engram_authz::{Decision, Denial};
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = move |n: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed % n as u64) as usize
    };
    const ROLES: [&str; 3] = ["s0", "s1", "s2"];
    let actions = [
        Action::Read,
        Action::Traverse,
        Action::Write,
        Action::Delete,
        Action::Decrypt,
        Action::Search,
        Action::SchemaWrite,
        Action::Export,
        Action::Execute,
        Action::Admin,
        Action::Trace,
    ];
    let resource = |pick: &mut dyn FnMut(usize) -> usize| -> Resource {
        let realm = Realm(1 + pick(2) as u32);
        let ns = Namespace(1 + pick(2) as u32);
        match pick(7) {
            0 => Resource::Server,
            1 => Resource::Realm(realm),
            2 => Resource::Namespace(realm, ns),
            3 => Resource::Label { realm, ns, label: ["A", "B", "C"][pick(3)].into() },
            4 => Resource::RelType { realm, ns, rel_type: ["T", "U"][pick(2)].into() },
            5 => Resource::Property { realm, ns, property: ["p", "q"][pick(2)].into() },
            _ => Resource::Procedure(["db.x", "db.y"][pick(2)].into()),
        }
    };
    for round in 0..200 {
        let mut s = PolicySnapshot::new();
        for r in ROLES {
            s.declare_role(r, None).expect("a role of the server");
        }
        let mut grants: Vec<Grant> = Vec::new();
        while grants.len() < 1 + next(24) {
            let effect = if next(10) < 7 { Effect::Allow } else { Effect::Deny };
            let action = actions[next(actions.len())];
            let Ok(g) = Grant::new(ROLES[next(3)], effect, action, resource(&mut next)) else { continue };
            if s.grant(g.clone()).is_ok() && !grants.contains(&g) {
                grants.push(g);
            }
        }
        let realms: BTreeSet<Realm> = if next(2) == 0 { BTreeSet::from([Realm(1)]) } else { BTreeSet::from([Realm(1), Realm(2)]) };
        let p = Principal::new(PrincipalParts {
            realms: realms.clone(),
            roles: ROLES.iter().map(|r| r.to_string()).collect(),
            ..tenant_parts()
        });
        let policy = SessionPolicy::compile(&p, &s, 2_000).expect("compiles");
        for _ in 0..64 {
            let (action, r) = (actions[next(actions.len())], resource(&mut next));
            // The reading the policy replaced, over the grants in turn.
            let implied = |a: Action| match action {
                Action::Traverse => a == Action::Read || a == Action::Traverse,
                Action::Search => a == Action::Decrypt || a == Action::Search,
                Action::Delete => a == Action::Write || a == Action::Delete,
                other => a == other,
            };
            let forbids = |a: Action| a == action || (action == Action::Delete && a == Action::Write);
            let shared = r.realm().is_some_and(|realm| engram_authz::shared_read(action, realm));
            let want = if r.realm().is_some_and(|realm| !realms.contains(&realm)) && !shared {
                Decision::Deny(Denial::OutsideRealms)
            } else if let Some(d) = grants
                .iter()
                .find(|g| g.effect() == Effect::Deny && forbids(g.action()) && g.resource().covers(&r))
            {
                Decision::Deny(Denial::ExplicitDeny { role: d.role().to_string() })
            } else if grants.iter().any(|g| g.effect() == Effect::Allow && implied(g.action()) && g.resource().covers(&r)) {
                Decision::Allow
            } else {
                Decision::Deny(Denial::NoGrant)
            };
            assert_eq!(policy.decide(action, &r), want, "round {round}: {action:?} on {r:?} under {grants:#?}");
        }
    }
}

#[test]
fn a_catalogue_of_many_grants_is_replayed_in_time_linear_in_them() {
    grows_at_most_linearly("a boot's replay of the catalogue", |n| {
        let rows = Arc::new(catalogue(n));
        Arc::new(move || {
            assert_eq!(std::hint::black_box(build(&rows)).grants().len(), n, "the replay holds {n} grants");
        })
    });
}
