#![allow(clippy::disallowed_methods)]
//! The tenancy sweep's arms are told apart by what fired, and a figure is
//! quoted for an arm only when its round shows that arm's mechanism at work.
//!
//! `tenancy` reports a quiet tenant's tail latency beside a neighbour, with a
//! mechanism on and with it off, and the memory one server holds for 1 to
//! 1,000 realms. Every one of those numbers is plausible whatever ran: a
//! share that never capped anything, or a limit that never refused, reads as
//! a mechanism that costs nothing and protects nothing, and a sweep that
//! never checked its caches reads as caches that hold. So:
//!
//! - the analytical neighbour's statements are capped at their realm's share
//!   of the parallel workers where the share is on, and never where it is
//!   off, and a round is quoted for an arm only when it shows so;
//! - the write storm is refused at its realm's statements limit where the
//!   limit is on, and never where it is off;
//! - a neighbour of two connections, whose statements overlap, is told apart
//!   by its arm as one of one is: the server with no share counts the slots
//!   its realm's own statements hold apart from the share's cap (L-1066), and
//!   a neighbour of none is refused by name;
//! - a sweep point whose tenants asked for more than each cache keeps holds
//!   each at its cap — the key ring, the graphs a realm keeps open, the
//!   statement limiter's principals — and every tenant still reads its own
//!   answers after the turnover; a point past any cap, or whose graph cap
//!   never bound, is refused;
//! - sessions held over TLS cost the server one handshake each and over
//!   plaintext none, the server holds a connection and two threads for each,
//!   and one connection more is served below its cap and closed before any
//!   handshake at it; and a realm's first session leaves no thread counted
//!   behind, its graph's pool threads in the maintenance sweeps among them;
//! - a lone busy tenant beside idle ones holds the workers its share gives it
//!   at once, found by what the dispatch runs: under the uniform share its
//!   share, under the reserve all but one for each idle tenant; a reserve
//!   round hands no turn past the dispatch's queue, and a uniform one holds
//!   turns at the share;
//! - the tenants' reads of a paged server open what they read from segment
//!   files under its namespace's key, and a key ring that holds every
//!   namespace's key misses and evicts none of them once each is held, where
//!   one below the live keys misses and evicts in the reads themselves; a
//!   point of either arm taken for the other, or whose reads fetched no key,
//!   is refuted by what fired.
//!
//! Every server here serves Bolt over TLS, as a deployment does, presenting
//! the certificate of this binary's test authority (`engram_test_tls::pki`),
//! and every session to it goes through the harness, which verifies it: the
//! handshakes the servers count are the harness's. The one server in the
//! clear is the plaintext point of the connection scale, which measures TLS
//! against plaintext, and whose identity is tested here. What the servers are
//! seeded with is written in process.
//!
//! The counters and the log sink are the process's, so the tests take turns.

use std::sync::Mutex;

use engram_bench::tenancy::{
    self, BusyOptions, BusyRound, Caps, ConnectionOptions, KeyArm, KeysPoint, NeighbourArm, NeighbourOptions, OneMore,
    Point, Server, ServerSpec, ShareArm, StormArm, StormOptions,
};

/// One test at a time: the counters a round reads, and the sink its traces
/// are read from, are process-wide.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

/// The TLS handshakes this process's servers completed, and of them those
/// the harness's clients made, verifying the certificate.
fn handshakes() -> (u64, u64) {
    (
        engram_server::counters::TLS_HANDSHAKES.load(std::sync::atomic::Ordering::Relaxed),
        engram_test_tls::handshakes(),
    )
}

/// Every handshake the servers completed since `before` was one the
/// harness's clients made, and there was at least one.
fn every_session_was_verified_tls(before: (u64, u64), what: &str) {
    let (servers, clients) = handshakes();
    let (servers, clients) = (servers - before.0, clients - before.1);
    assert!(servers > 0, "{what}: no session was TLS");
    assert_eq!(servers, clients, "{what}: the servers completed {servers} handshake(s), the harness {clients}");
}

#[test]
fn the_neighbours_statements_are_capped_at_their_realms_share_only_where_the_share_is_on() {
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    if engram_server::available_cpus() < 2 {
        eprintln!("this host runs a statement on one thread: there is no parallel budget for a share to divide");
        return;
    }
    let opts = NeighbourOptions {
        clients: 2,
        rate: 200.0,
        secs: 0.5,
        rounds: 1,
        people: 600,
        quiet_people: 50,
        neighbours: 1,
        shapes: vec!["point-read".to_string()],
        workers: None,
    };
    assert!(ServerSpec::pair(50).tls && ServerSpec::unshared().tls, "the share's servers serve TLS");
    // The arm without the share has none at all (L-1042): neither of the
    // parallel workers nor of the engine workers.
    assert!(ServerSpec::pair(50).realm_worker_share, "the share-on server shares its engine workers");
    assert_eq!(ServerSpec::unshared().realm_parallel_percent, 100);
    assert!(!ServerSpec::unshared().realm_worker_share, "the share-off server shares its engine workers");
    let before = handshakes();
    let on = Server::boot(ServerSpec::pair(50)).expect("the share-on server boots");
    let off = Server::boot(ServerSpec::unshared()).expect("the share-off server boots");
    for s in [&on, &off] {
        s.seed(1, opts.people).expect("the neighbour's corpus");
        s.seed(2, opts.quiet_people).expect("the quiet tenant's");
    }
    assert_eq!(handshakes(), before, "the seeding crossed a socket");

    // Before anything is timed: one traced statement of the neighbour's, on
    // each server.
    let p_on = tenancy::share_probe(&on).expect("the probe on the share-on server");
    let p_off = tenancy::share_probe(&off).expect("the probe on the share-off server");
    assert!(p_on.capped > 0, "the share-on server capped nothing of the neighbour's statement: {p_on:?}");
    assert_eq!(p_off.capped, 0, "the share-off server capped the neighbour's statement: {p_off:?}");
    assert_eq!(p_on.answer, p_off.answer, "the two servers answered the neighbour's statement differently");
    assert_eq!(tenancy::refuted_probe(&p_on, &p_off), None);
    assert!(tenancy::refuted_probe(&p_off, &p_on).is_some(), "probes the wrong way round were taken");

    // A round of each arm proves its arm, and is not taken for the other.
    let shape = engram_bench::floor::shape("point-read").expect("the floor's point read");
    let r_on = tenancy::neighbour_round(&on, NeighbourArm::ShareOn, shape, &opts, 0).expect("a share-on round");
    let r_off = tenancy::neighbour_round(&off, NeighbourArm::ShareOff, shape, &opts, 1).expect("a share-off round");
    let r_alone = tenancy::neighbour_round(&on, NeighbourArm::Alone, shape, &opts, 2).expect("a round alone");
    assert!(r_on.quiet.ops() > 0 && r_off.quiet.ops() > 0 && r_alone.quiet.ops() > 0, "the quiet tenant ran nothing");
    assert!(r_on.neighbour_done > 0 && r_off.neighbour_done > 0, "the neighbour ran nothing: {r_on:?} {r_off:?}");
    assert_eq!(r_alone.neighbour_done, 0, "the neighbour ran in the round it is idle: {r_alone:?}");
    assert!(r_on.capped > 0, "the share-on round capped nothing: {r_on:?}");
    assert_eq!(r_off.capped, 0, "the share-off round capped the neighbour: {r_off:?}");
    assert_eq!(r_off.turns_held, 0, "the share-off round held a turn at a realm's share of the workers: {r_off:?}");
    // A share-off round that held a turn at a realm's share of the engine
    // workers is refused as that arm.
    let held = tenancy::NeighbourRound { turns_held: 1, ..r_off.clone() };
    let why = tenancy::refuted_neighbour(NeighbourArm::ShareOff, &held).expect("a held turn on the share-off arm");
    assert!(why.contains("engine workers"), "{why}");
    assert_eq!(tenancy::refuted_neighbour(NeighbourArm::ShareOn, &r_on), None, "{r_on:?}");
    assert_eq!(tenancy::refuted_neighbour(NeighbourArm::ShareOff, &r_off), None, "{r_off:?}");
    assert_eq!(tenancy::refuted_neighbour(NeighbourArm::Alone, &r_alone), None, "{r_alone:?}");
    let why = tenancy::refuted_neighbour(NeighbourArm::ShareOn, &r_off).expect("a share-off round is not the share-on arm");
    assert!(why.contains("capped"), "{why}");
    let why = tenancy::refuted_neighbour(NeighbourArm::ShareOff, &r_on).expect("a share-on round is not the share-off arm");
    assert!(why.contains("capped"), "{why}");
    let why = tenancy::refuted_neighbour(NeighbourArm::Alone, &r_on).expect("a round beside the neighbour is not alone");
    assert!(why.contains("neighbour"), "{why}");
    every_session_was_verified_tls(before, "the probes and the rounds");
}

/// Two neighbour connections, whose statements overlap: on the server with
/// no share their realm's own statements hold the slots a later run asks
/// for, which the server counted as the share's cap, and every share-off
/// round was refused as the share-on arm — so a neighbour ran on one
/// connection. Counted apart now (L-1066), a heavier neighbour's rounds are
/// told apart by their arm too. A neighbour of no connections is refused.
#[test]
fn a_neighbour_of_two_connections_is_told_apart_by_its_arm_and_one_of_none_is_refused() {
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let none = NeighbourOptions {
        clients: 1,
        rate: 50.0,
        secs: 0.2,
        rounds: 1,
        people: 50,
        quiet_people: 10,
        neighbours: 0,
        shapes: vec!["point-read".to_string()],
        workers: None,
    };
    let why = tenancy::run_neighbour(&none).expect_err("a run of no neighbour connections was not refused");
    assert!(why.contains("a neighbour of no connections is refused"), "{why}");
    assert!(why.contains("nothing was timed"), "{why}");
    if engram_server::available_cpus() < 2 {
        eprintln!("this host runs a statement on one thread: there is no parallel budget for a share to divide");
        return;
    }
    let opts = NeighbourOptions {
        clients: 2,
        rate: 200.0,
        secs: 0.5,
        rounds: 1,
        people: 600,
        quiet_people: 50,
        neighbours: 2,
        shapes: vec!["point-read".to_string()],
        workers: None,
    };
    let before = handshakes();
    let on = Server::boot(ServerSpec::pair(50)).expect("the share-on server boots");
    let off = Server::boot(ServerSpec::unshared()).expect("the share-off server boots");
    for s in [&on, &off] {
        s.seed(1, opts.people).expect("the neighbour's corpus");
        s.seed(2, opts.quiet_people).expect("the quiet tenant's");
    }
    let shape = engram_bench::floor::shape("point-read").expect("the floor's point read");
    let short = || engram_server::counters::PARALLEL_GRANTS_SHORT_OF_THEIR_REALMS_OWN_SLOTS.load(std::sync::atomic::Ordering::Relaxed);
    let short_before = short();
    let r_on = tenancy::neighbour_round(&on, NeighbourArm::ShareOn, shape, &opts, 0).expect("a share-on round");
    let r_off = tenancy::neighbour_round(&off, NeighbourArm::ShareOff, shape, &opts, 1).expect("a share-off round");
    assert!(r_on.neighbour_done > 1 && r_off.neighbour_done > 1, "the neighbour ran too little: {r_on:?} {r_off:?}");
    assert!(r_on.capped > 0, "the share-on round capped nothing: {r_on:?}");
    assert_eq!(r_off.capped, 0, "the share-off round of two neighbour connections capped the neighbour: {r_off:?}");
    assert!(
        short() > short_before,
        "no run of the two neighbour connections was left short by the other's, so this proves nothing"
    );
    assert_eq!(tenancy::refuted_neighbour(NeighbourArm::ShareOn, &r_on), None, "{r_on:?}");
    assert_eq!(tenancy::refuted_neighbour(NeighbourArm::ShareOff, &r_off), None, "{r_off:?}");
    every_session_was_verified_tls(before, "the two-connection neighbour's rounds");
}

/// The realm share of the engine workers (L-1042): a realm's share is all of
/// them but one with two realms served, so a neighbour of more connections
/// than that has a turn held at it where the share is on, and none where it
/// is off. Booted on three workers, a realm's share is two, and the
/// neighbour runs on three connections. A share-on round whose neighbour is
/// past its share and held no turn is refused as that arm: the worker share
/// did not bind; a neighbour within its share is not asked to.
#[test]
fn a_neighbour_past_its_share_of_the_workers_is_held_only_where_the_share_is_on() {
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    if engram_server::available_cpus() < 2 {
        eprintln!("this host runs a statement on one thread: there is no parallel budget for a share to divide");
        return;
    }
    const WORKERS: usize = 3;
    let opts = NeighbourOptions {
        clients: 2,
        rate: 200.0,
        secs: 0.5,
        rounds: 1,
        people: 600,
        quiet_people: 50,
        neighbours: WORKERS,
        shapes: vec!["point-read".to_string()],
        workers: Some(WORKERS),
    };
    let before = handshakes();
    let on = Server::boot(ServerSpec { workers: Some(WORKERS), ..ServerSpec::pair(50) }).expect("the share-on server");
    let off = Server::boot(ServerSpec { workers: Some(WORKERS), ..ServerSpec::unshared() }).expect("the share-off one");
    assert_eq!(on.worker_share(), Some(WORKERS - 1), "two realms on three workers share two each");
    assert_eq!(off.worker_share(), None, "the share-off server shares no workers");
    for s in [&on, &off] {
        s.seed(1, opts.people).expect("the neighbour's corpus");
        s.seed(2, opts.quiet_people).expect("the quiet tenant's");
    }
    let shape = engram_bench::floor::shape("point-read").expect("the floor's point read");
    let r_on = tenancy::neighbour_round(&on, NeighbourArm::ShareOn, shape, &opts, 0).expect("a share-on round");
    let r_off = tenancy::neighbour_round(&off, NeighbourArm::ShareOff, shape, &opts, 1).expect("a share-off round");
    assert_eq!((r_on.neighbours, r_on.worker_share), (WORKERS, Some(WORKERS - 1)), "{r_on:?}");
    assert_eq!((r_off.neighbours, r_off.worker_share), (WORKERS, None), "{r_off:?}");
    assert!(r_on.turns_held > 0, "no turn of the neighbour's three connections was held at its share of two: {r_on:?}");
    assert_eq!(r_off.turns_held, 0, "the share-off server held a turn at a realm's share: {r_off:?}");
    assert_eq!(tenancy::refuted_neighbour(NeighbourArm::ShareOn, &r_on), None, "{r_on:?}");
    assert_eq!(tenancy::refuted_neighbour(NeighbourArm::ShareOff, &r_off), None, "{r_off:?}");
    // Past its share and held nowhere: the worker share did not bind.
    let unheld = tenancy::NeighbourRound { turns_held: 0, ..r_on.clone() };
    let why = tenancy::refuted_neighbour(NeighbourArm::ShareOn, &unheld)
        .expect("a share-on round past the realm's share of the workers that held no turn was taken");
    assert!(why.contains("engine workers"), "{why}");
    // Within its share, a neighbour is never held, and is not asked to be.
    let within = tenancy::NeighbourRound { neighbours: WORKERS - 1, turns_held: 0, ..r_on.clone() };
    assert_eq!(tenancy::refuted_neighbour(NeighbourArm::ShareOn, &within), None, "{within:?}");
    // A server of no workers is refused by name, and nothing is timed.
    let none = NeighbourOptions { workers: Some(0), ..opts.clone() };
    let why = tenancy::run_neighbour(&none).expect_err("a run on no engine workers was not refused");
    assert!(why.contains("no engine workers") && why.contains("nothing was timed"), "{why}");
    every_session_was_verified_tls(before, "the worker share's rounds");
}

#[test]
fn the_write_storm_is_refused_at_its_realms_limit_only_where_the_limit_is_on() {
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    // The arms' identity, not the disk's speed: the store in memory, and a
    // limit and burst (50/s, 100) that four clients pass within the round
    // on any host. What the write-ahead log lets the storm reach is the
    // measurement's, which calibrates its limit to it.
    let opts = StormOptions {
        clients: 2,
        rate: 20.0,
        secs: 0.6,
        rounds: 1,
        rates: vec![2_000],
        limit: 50,
        storm_clients: 4,
        quiet_people: 50,
    };
    let in_memory = |limit| ServerSpec {
        wal: false,
        ..ServerSpec::storm(limit)
    };
    let before = handshakes();
    let off = Server::boot(in_memory(None)).expect("the limits-off server boots");
    let on = Server::boot(in_memory(Some(opts.limit))).expect("the limits-on server boots");
    assert!(off.spec.tls && on.spec.tls, "the storm's servers serve TLS");
    for s in [&off, &on] {
        s.seed(2, opts.quiet_people).expect("the quiet tenant's graph");
    }
    let r_off = tenancy::storm_round(&off, 2_000, &opts, 0).expect("a limits-off round");
    let r_on = tenancy::storm_round(&on, 2_000, &opts, 1).expect("a limits-on round");
    assert!(r_off.commits > 0 && r_on.commits > 0, "the storm committed nothing: {r_off:?} {r_on:?}");
    assert_eq!(r_off.refused, 0, "the storm was refused where no limit binds: {r_off:?}");
    assert!(r_on.refused > 0, "the storm was never refused at its realm's limit: {r_on:?}");
    assert_eq!(r_on.quiet.errors, 0, "the quiet tenant was refused beside the storm: {:?}", r_on.quiet.first_error);
    assert_eq!(tenancy::refuted_storm(StormArm::LimitsOff, &r_off, 2_000, opts.limit), None, "{r_off:?}");
    assert_eq!(tenancy::refuted_storm(StormArm::LimitsOn, &r_on, 2_000, opts.limit), None, "{r_on:?}");
    let why = tenancy::refuted_storm(StormArm::LimitsOn, &r_off, 2_000, opts.limit)
        .expect("a round no limit refused is not the limits-on arm");
    assert!(why.contains("refused"), "{why}");
    let why = tenancy::refuted_storm(StormArm::LimitsOff, &r_on, 2_000, opts.limit)
        .expect("a round the limit refused is not the limits-off arm");
    assert!(why.contains("refused"), "{why}");
    // Below the limit the arms are the same server behaviour, and a refusal
    // there would be some other limit's.
    assert!(tenancy::refuted_storm(StormArm::LimitsOn, &r_on, 20, opts.limit).is_some(), "a refusal below the limit was taken");
    every_session_was_verified_tls(before, "the storm's rounds");
}

#[test]
fn a_storm_run_whose_rates_cannot_pass_the_limit_and_its_burst_is_refused_before_anything_is_timed() {
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    // Twice the limit, over a 1.2 s round, takes 120 statements where the
    // bucket admits its burst of 100 and 60 more: never refused.
    let opts = StormOptions {
        clients: 1,
        rate: 10.0,
        secs: 1.0,
        rounds: 1,
        rates: vec![100],
        limit: 50,
        storm_clients: 1,
        quiet_people: 10,
    };
    let why = tenancy::run_storm(&opts, None).expect_err("a storm that could never be refused was run");
    assert!(why.contains("could never be refused"), "{why}");
    // And a calibrated run whose storm cannot commit past the limit here.
    let slow = tenancy::Calibration {
        commit_rate: 60.0,
        fsync_rate: 30.0,
    };
    let opts = StormOptions {
        rates: vec![0],
        secs: 5.0,
        ..opts
    };
    let why = tenancy::run_storm(&opts, Some(&slow)).expect_err("a storm slower than the limit and its burst was run");
    assert!(why.contains("full speed"), "{why}");
    // What a calibration sets is what passes.
    let fast = tenancy::Calibration {
        commit_rate: 4_000.0,
        fsync_rate: 250.0,
    };
    assert_eq!(fast.limit(), 1_000);
    assert_eq!(tenancy::rates_around(fast.limit()), vec![500, 1_000, 2_000, 0]);
    assert!(tenancy::quiet_rate_under(fast.limit()) < fast.limit() as f64);
}

#[test]
fn a_sweep_point_holds_every_cache_at_its_cap() {
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    // More than the tight caps keep, of each: each realm holds more than
    // one key unwrapped once it has written, so 40 realms pass the 64 the
    // ring may hold; 40 realms of four namespaces open 160 graphs where 16
    // are kept, one a realm; and 40 principals pass the limiter's 32.
    let before = handshakes();
    let p = tenancy::point(40, Caps::Tight, 10, 4).expect("a sweep point of 40 realms");
    // Its realms were seeded in process, and read back over TLS.
    every_session_was_verified_tls(before, "the sweep point's second pass");
    assert_eq!((p.realms, p.namespaces), (40, 4));
    assert!(p.caps_broken().is_empty(), "{:?}", p.caps_broken());

    // Each cap was pressed, and held: the ring sits at its cap, having
    // turned over.
    assert_eq!(p.keys_cap, 64, "the tight caps hold the key ring at its smallest");
    assert_eq!(p.keys_resident, p.keys_cap, "the key ring was never pressed to its cap: {p:?}");
    assert_eq!(p.keys_resident_touched, p.keys_cap, "nor after the second pass: {p:?}");
    // A realm's share of 16 graphs among 40 realms is one; each realm keeps
    // that and the namespace it opened last, and dropped the rest — and one
    // found past it, a graph a maintenance pass held when it opened another,
    // comes back to it at its next opens.
    assert_eq!(p.graphs_share, 1);
    assert!(p.must_drop(), "{p:?}");
    assert!(p.graphs_dropped > 0, "the resolver dropped no graph: its cap never bound: {p:?}");
    assert!(p.realm_graphs_max_touched > p.graphs_share, "no realm's graphs reached its share: {p:?}");
    assert_eq!(p.realms_kept_past_share, 0, "a realm kept graphs past its share: {p:?}");
    assert!(p.graphs_opened > 160, "the second pass opened no graph the first had dropped: {p:?}");
    assert!(p.realm_shares_held <= p.realms_with_graphs as u64, "{p:?}");
    // The limiter keeps at most 32 of the 40 principals, so it forgot some.
    assert_eq!(p.principals_cap, 32);
    assert!(p.principals_tracked <= p.principals_cap && p.principals_tracked_touched <= p.principals_cap, "{p:?}");
    assert!(p.principals_tracked_touched < 40, "the limiter forgot no principal past its cap: {p:?}");
    // Its realm table keeps a tally for each of the 40 realms, each in a
    // slot of its own, and reports it within its cap: the table's slots and
    // the overflow's 32 past them (32,768 slots, made 256 at a time as realms
    // arrive: ledger L-388).
    assert_eq!(p.realms_cap, 32_768 + 32, "{p:?}");
    assert_eq!((p.realms_tracked, p.realms_tracked_touched), (40, 40), "{p:?}");
    // The throttle keeps its known-good pairs, far under its cap.
    assert!(p.throttle_pairs > 0 && p.throttle_pairs <= p.throttle_cap, "{p:?}");

    // A point past a cap, or whose graph cap never bound, is refused, by
    // name.
    let refused = |broken: Point, words: &str| {
        let why = broken.caps_broken();
        assert!(why.iter().any(|w| w.contains(words)), "{words}: {why:?}");
    };
    refused(
        Point {
            keys_resident: p.keys_cap + 1,
            ..p.clone()
        },
        "key ring",
    );
    refused(
        Point {
            realms_past_share: 1,
            realms_kept_past_share: 1,
            ..p.clone()
        },
        "kept them through three more opens",
    );
    refused(
        Point {
            graphs_dropped: 0,
            ..p.clone()
        },
        "its cap never bound",
    );
    refused(
        Point {
            realm_shares_held: p.realms_with_graphs as u64 + 1,
            ..p.clone()
        },
        "share of the parallel workers",
    );
    refused(
        Point {
            principals_tracked_touched: p.principals_cap + 1,
            ..p.clone()
        },
        "statement limiter",
    );
    refused(
        Point {
            realms_tracked_touched: p.realms_cap + 1,
            ..p.clone()
        },
        "tallies for",
    );
    refused(
        Point {
            throttle_pairs: p.throttle_cap + 1,
            ..p.clone()
        },
        "LOGON throttle",
    );
    // And one whose realms never opened past their share need not drop.
    let unpressed = Point {
        namespaces: 2,
        graphs_dropped: 0,
        ..p.clone()
    };
    assert!(!unpressed.must_drop() && unpressed.caps_broken().is_empty(), "{:?}", unpressed.caps_broken());

    // A point survives the line the sweep hands it across processes in.
    assert_eq!(Point::from_line(&p.to_line()).as_ref(), Some(&p));
}

#[test]
fn a_connection_point_is_told_apart_by_its_handshakes_and_held_to_its_cap() {
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let exe = std::path::Path::new(env!("CARGO_BIN_EXE_tenancy"));
    let opts = ConnectionOptions {
        counts: vec![2, 4],
        rounds: 1,
        secs: 0.3,
        probe_rate: 50.0,
        rate_per_session: 20.0,
    };
    // A cap of four sessions, so the scale reaches it here. The scale
    // measures TLS against plaintext: the one server here in the clear.
    let spec = ServerSpec {
        connections_per_principal: Some(64),
        max_connections: Some(4),
        ..ServerSpec::tenants(1)
    };
    assert!(spec.tls, "a tenancy server serves TLS unless it is told otherwise");
    assert!(tenancy::connection_spec(true).tls && !tenancy::connection_spec(false).tls);
    let tls = Server::boot(spec).expect("the TLS server boots");
    let plain = Server::boot(ServerSpec { tls: false, ..spec }).expect("the plaintext server boots");
    assert_eq!(tls.ca_pem(), Some(engram_test_tls::pki().ca_pem()), "the holding process trusts the test authority");
    assert_eq!(plain.ca_pem(), None);
    for (server, handshakes) in [(&tls, true), (&plain, false)] {
        let (threads_idle, conns_idle) = server.threads();
        assert_eq!(conns_idle, 0, "a connection thread before any session opened");
        for n in [2usize, 4] {
            let p = tenancy::connection_point(server, exe, n, &opts, 0).expect("a connection point");
            assert_eq!(tenancy::refuted_connections(&p), None, "{p:?}");
            assert_eq!(p.held, n, "{p:?}");
            assert_eq!(p.handshakes, if handshakes { n as u64 } else { 0 }, "{p:?}");
            // A reader and a writer a connection, on either transport.
            assert_eq!(p.conn_threads_held, 2 * n, "{p:?}");
            // Neither more, a thread the point before left behind, nor fewer,
            // one of the start's own that the idle count took in.
            assert_eq!(p.threads_before, threads_idle, "threads before a point, and idle: {p:?}");
            assert!(p.idle.ops > 0 && p.active.ops > p.idle.ops / 2, "{p:?}");
            // One connection more is served below the cap — logged on and
            // answered — and at it refused by the server by name.
            let want = if n == 4 { OneMore::Refused } else { OneMore::Served };
            assert_eq!(p.one_more, want, "{p:?}");
            // Taken for the other transport, it is refuted by its handshakes.
            let other = tenancy::ConnectionPoint { tls: !p.tls, ..p.clone() };
            let why = tenancy::refuted_connections(&other).expect("a point of one transport taken for the other");
            assert!(why.contains("TLS handshake"), "{why}");
            // A cap that let one more in, a refusal below the cap, a
            // connection that ended any other way, and a session the server
            // did not hold, are refused by name.
            let flipped = if n == 4 { OneMore::Served } else { OneMore::Refused };
            let why = tenancy::refuted_connections(&tenancy::ConnectionPoint { one_more: flipped, ..p.clone() })
                .expect("one connection more, the other way round");
            assert!(why.contains(if n == 4 { "was served" } else { "was refused, below" }), "{why}");
            let timed_out = OneMore::Neither("not logged on: timed out".into());
            let why = tenancy::refuted_connections(&tenancy::ConnectionPoint { one_more: timed_out, ..p.clone() })
                .expect("a connection neither served nor refused");
            assert!(why.contains("neither served nor refused by name at the cap"), "{why}");
            let short = tenancy::ConnectionPoint { held: n - 1, ..p.clone() };
            assert!(tenancy::refuted_connections(&short).is_some_and(|w| w.contains("held")));
            // A point survives the lines a run hands it across processes in.
            let back = tenancy::ConnectionPoint::from_lines(&format!("noise\n{}\nmore noise", p.to_lines()))
                .expect("the point's lines");
            assert_eq!(format!("{back:?}"), format!("{p:?}"));
        }
        // Every session let go, and its threads with it.
        assert_eq!(server.threads().1, 0);
        assert_eq!(server.sessions(), 0);
    }
    // A phase survives the line the holding process hands it across in.
    let phase = tenancy::Phase {
        ops: 7,
        errors: 1,
        late: 2,
        p50: 10,
        p99: 20,
        p999: 30,
        max: 40,
        elapsed: 0.5,
        error: "a failure, with words".into(),
    };
    assert_eq!(tenancy::Phase::from_line(&phase.to_line("active"), "active"), Some(phase.clone()));
    assert_eq!(tenancy::Phase::from_line(&phase.to_line("active"), "idle"), None);
}

#[test]
fn one_connection_more_is_a_session_the_harness_handshook_and_verified() {
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    // One connection more is handshaken through the harness, as every other
    // session of the sweep is, so the handshake the server completed is one
    // whose certificate the harness verified.
    let server = Server::boot(ServerSpec::tenants(1)).expect("the TLS server boots");
    let before = handshakes();
    assert_eq!(tenancy::one_more(&server), OneMore::Served, "one connection more below the cap");
    every_session_was_verified_tls(before, "one connection more");
}

#[test]
fn a_keys_point_is_told_apart_by_its_misses_and_evictions() {
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    // Ten realms of four namespaces: 90 live keys, past the 64 the pressed
    // ring holds and within the roomy one.
    assert!(tenancy::pressable(10, 4) && !tenancy::pressable(1, 16));
    assert_eq!(tenancy::live_keys(10, 4), 90);
    let before = handshakes();
    let roomy = tenancy::keys_point(10, 4, KeyArm::Roomy, 4, 200.0, 0.3, 0).expect("a roomy point");
    let pressed = tenancy::keys_point(10, 4, KeyArm::Pressed, 4, 200.0, 0.3, 1).expect("a pressed point");
    every_session_was_verified_tls(before, "the keys points' reads");
    assert_eq!(tenancy::refuted_keys(&roomy), None, "{roomy:?}");
    assert_eq!(tenancy::refuted_keys(&pressed), None, "{pressed:?}");
    // Roomy: every namespace's key held, and nothing missed or evicted once
    // they were.
    assert_eq!(roomy.derived_resident, 40, "{roomy:?}");
    assert_eq!((roomy.derived, roomy.evicted), (0, 0), "{roomy:?}");
    assert_eq!(roomy.realms_without_keys, 0, "{roomy:?}");
    // Pressed: misses and evictions, and the ring at its cap.
    assert!(pressed.derived > 0 && pressed.evicted > 0, "{pressed:?}");
    assert!(pressed.resident <= pressed.cap && pressed.cap == 64, "{pressed:?}");
    assert!(pressed.derived_resident < 40, "{pressed:?}");
    // Every graph was read from a segment file, and read, marked, on both,
    // each read opening a value sealed at rest.
    assert!(roomy.segments > 0 && pressed.segments > 0, "{roomy:?} {pressed:?}");
    assert_eq!((roomy.rotation, pressed.rotation), (40, 40));
    assert_eq!((roomy.traced, pressed.traced), (40, 40));
    assert!(roomy.traced_opened >= 40 && pressed.traced_opened >= 40, "{roomy:?} {pressed:?}");
    // And those reads fetched their namespace's key, as a deployed store's
    // read of a sealed value does: under the pressed ring they missed keys
    // and evicted others for them; under the roomy one, never.
    assert!(
        pressed.traced_derived > 0 && pressed.traced_evicted > 0,
        "the pressed arm's marked reads fetched no key from the ring: {pressed:?}"
    );
    assert_eq!((roomy.traced_derived, roomy.traced_evicted), (0, 0), "{roomy:?}");
    // Each taken for the other arm is refuted, by what fired.
    let swapped = |p: &KeysPoint, arm| KeysPoint { arm, ..p.clone() };
    let why = tenancy::refuted_keys(&swapped(&pressed, KeyArm::Roomy)).expect("a pressed point taken for roomy");
    assert!(why.contains("namespace keys") || why.contains("second pass") || why.contains("marked reads"), "{why}");
    let why = tenancy::refuted_keys(&swapped(&roomy, KeyArm::Pressed)).expect("a roomy point taken for pressed");
    assert!(why.contains("did not press the reads"), "{why}");
    // A pressed point whose reads fetched no key, as an in-memory store's do,
    // is not the pressed arm whatever its probe found; and a point whose
    // reads opened nothing sealed, or read no segment file, is neither arm.
    let unfetched = KeysPoint {
        traced_derived: 0,
        traced_evicted: 0,
        ..pressed.clone()
    };
    let why = tenancy::refuted_keys(&unfetched).expect("a pressed point whose reads fetched no key");
    assert!(why.contains("did not press the reads"), "{why}");
    for p in [&roomy, &pressed] {
        let why = tenancy::refuted_keys(&KeysPoint { traced_opened: 0, ..p.clone() }).expect("reads that opened nothing");
        assert!(why.contains("opened 0 value(s) sealed at rest"), "{why}");
        let why = tenancy::refuted_keys(&KeysPoint { segments: 0, ..p.clone() }).expect("graphs read from no file");
        assert!(why.contains("no segment file"), "{why}");
    }
    // Past the most it holds sessions on, the rotation is spread over every
    // realm, each graph read once.
    let wide = tenancy::rotation(100, 16);
    assert_eq!(wide.len(), tenancy::ROTATION_MAX);
    assert_eq!(wide.iter().collect::<std::collections::BTreeSet<_>>().len(), wide.len(), "a graph read twice");
    assert_eq!(wide.iter().map(|(r, _)| r).collect::<std::collections::BTreeSet<_>>().len(), 100, "a realm left out");
    assert_eq!(tenancy::rotation(10, 4).len(), 40);
    // A point where nothing can be pressed is refused before it boots.
    let why = tenancy::keys_point(1, 1, KeyArm::Pressed, 1, 10.0, 0.1, 0).expect_err("an arm that presses nothing");
    assert!(why.contains("nothing would be pressed"), "{why}");
    // A point survives the line a run hands it across processes in.
    assert_eq!(KeysPoint::from_line(&pressed.to_line()).as_ref(), Some(&pressed));
}

/// The lone-busy-tenant arms (ledger L-1645) are told apart by what the
/// dispatch admits. The reserve-based share's other half, beside the
/// admission `boltfloor --ab reserve` prices at two tenants, is what a lone
/// busy tenant gains while its neighbours are idle, which takes three
/// tenants or more. Before anything is timed, three tenants on four workers:
/// the lone busy one holds max(1, ⌊3/2⌋) = 1 worker at once under the
/// uniform share and 4 − (3 − 1) = 2 under the reserve, each found by what
/// the dispatch runs ([`tenancy::busy_allowance`]). A round of each is quoted
/// as its arm, every idle tenant's arrival answered; a reserve round that
/// handed a turn past the dispatch's queue, or a uniform one that held none
/// at the share, is not.
#[test]
fn a_lone_busy_tenant_holds_the_workers_its_share_gives_and_more_under_the_reserve() {
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    const WORKERS: usize = 4;
    let opts = BusyOptions {
        tenants: 3,
        workers: WORKERS,
        busy: 0,
        secs: 0.5,
        rounds: 1,
        people: 200,
    };
    let spec = ServerSpec {
        workers: Some(WORKERS),
        ..ServerSpec::tenants(3)
    };
    let uniform = Server::boot(spec).expect("the uniform share's server");
    let reserve = Server::boot(ServerSpec {
        worker_reserve: Some(3),
        ..spec
    })
    .expect("the reserve's server");
    for s in [&uniform, &reserve] {
        s.seed(1, opts.people).expect("the busy tenant's corpus");
        s.seed(2, 2).expect("an idle tenant's graph");
        s.seed(3, 2).expect("an idle tenant's graph");
    }
    assert_eq!(ShareArm::Uniform.lone_allowance(WORKERS, 3), 1);
    assert_eq!(ShareArm::Reserve.lone_allowance(WORKERS, 3), 2);
    assert_eq!(
        tenancy::busy_allowance(&uniform, 1, WORKERS),
        Ok(1),
        "under the uniform share a lone busy tenant of three holds its share of the four workers"
    );
    assert_eq!(
        tenancy::busy_allowance(&reserve, 1, WORKERS),
        Ok(2),
        "under the reserve a lone busy tenant of three holds the workers its two idle neighbours leave"
    );
    // The probe's statements end with their sessions: a second probe at once
    // finds the same, where one still running would hold a worker of it.
    for (s, want) in [(&uniform, 1), (&reserve, 2)] {
        assert_eq!(tenancy::busy_allowance(s, 1, WORKERS), Ok(want), "a second probe at once");
    }
    let u = tenancy::busy_round(&uniform, ShareArm::Uniform, &opts).expect("a uniform round");
    assert_eq!(tenancy::refuted_busy(ShareArm::Uniform, &u), None, "{u:?}");
    let r = tenancy::busy_round(&reserve, ShareArm::Reserve, &opts).expect("a reserve round");
    assert_eq!(tenancy::refuted_busy(ShareArm::Reserve, &r), None, "{r:?}");
    assert_eq!(r.arrivals_ms.len(), 2, "each idle tenant arrived once: {r:?}");
    // Neither is quoted as the other.
    let handed = BusyRound {
        handed_past_the_queue: 3,
        ..r.clone()
    };
    let why = tenancy::refuted_busy(ShareArm::Reserve, &handed).expect("a round that handed turns past the queue");
    assert!(why.contains("handed past the dispatch's queue"), "{why}");
    let unheld = BusyRound {
        held_at_share: 0,
        ..u.clone()
    };
    let why = tenancy::refuted_busy(ShareArm::Uniform, &unheld).expect("a uniform round that held no turn");
    assert!(why.contains("no turn was held"), "{why}");
    // A run of two tenants is refused by name: no gain is there to price.
    let two = tenancy::run_busy(&BusyOptions { tenants: 2, ..opts.clone() }).expect_err("two tenants");
    assert!(two.contains("three tenants at least"), "{two}");
}

/// `tenancy --busy` reads its options past the mode's own flag: the
/// connections its busy tenant opens are `--busy-connections`, not a value
/// of `--busy`, which was whatever option followed it. So the invocation the
/// pod run owes, `tenancy --busy --tenants 3 --workers 40 --rounds 7`, reads
/// three tenants and forty workers, where it stopped at "--busy takes a
/// number, not `--tenants`" before any server booted. The binary is run here with
/// one option after the others that does not parse, so it stops at that
/// one, by name, and boots nothing.
#[test]
fn tenancy_busy_reads_its_options_past_the_modes_own_flag() {
    let run = |args: &[&str]| {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_tenancy"))
            .args(args)
            .output()
            .expect("tenancy runs");
        (out.status.code(), String::from_utf8_lossy(&out.stderr).into_owned())
    };
    let (code, said) = run(&["--busy", "--tenants", "3", "--workers", "40", "--rounds", "7", "--secs", "soon"]);
    assert_eq!(code, Some(2), "{said}");
    assert!(
        said.contains("--secs takes a number, not `soon`"),
        "the owed invocation's options were not read past --busy: {said}"
    );
    let (code, said) = run(&["--busy", "--tenants", "3", "--busy-connections", "many"]);
    assert_eq!(code, Some(2), "{said}");
    assert!(said.contains("--busy-connections takes a number, not `many`"), "{said}");
}

/// The threads a server is counted as running ([`Server::threads`]) are
/// those a point could leave behind (ledger L-1667). Each maintenance sweep
/// of the graphs held, the range folds' and the adjacency builds', runs a
/// realm's part of it on a pool that starts a thread when the sweep finds a
/// realm's graph waiting and no thread of the pool idle, and keeps it until
/// the database closes. Whether a sweep has found a graph by the time the
/// idle count is read is a matter of when it last looked (every 50 ms): on
/// Linux a connection point read its server idle before the sweeps had
/// found the default graph, and its next point read their two threads as
/// two a point left behind. A realm's first session opens its graph, so at
/// two realms the sweeps' next look starts each pool's second thread.
#[test]
fn a_realms_first_session_leaves_no_thread_the_server_counts_behind() {
    use std::time::{Duration, Instant};
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let server = Server::boot(ServerSpec::tenants(2)).expect("a server of two tenants boots");
    // Realm 1's graph is the server's default coordinate's, held from its
    // boot: ten of the sweeps' looks find it.
    std::thread::sleep(Duration::from_millis(500));
    let (idle, conns) = server.threads();
    assert_eq!(conns, 0, "a connection thread before any session opened");
    {
        let mut c = server.target(2).connect(0).expect("realm 2's tenant logs on over TLS");
        let rows = c.query("RETURN 1").expect("realm 2's tenant is answered");
        assert_eq!(rows.len(), 1, "{rows:?}");
    }
    // Its connection's threads end, and the sweeps look again, ten times.
    let deadline = Instant::now() + Duration::from_secs(20);
    while server.sessions() > 0 || server.threads().1 > 0 {
        assert!(Instant::now() < deadline, "the server still held realm 2's connection 20 s after it closed");
        std::thread::sleep(Duration::from_millis(5));
    }
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(
        server.threads(),
        (idle, 0),
        "realm 2's first session left threads the server counts: a maintenance sweep's pool thread, kept until \
         the database closes, read as one a point left behind"
    );
}
