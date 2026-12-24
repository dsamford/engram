//! The SERVER's gate for persisting the derived bases — the part §5.4 got
//! wrong, and the part that had no test.
//!
//! # Why this file exists
//!
//! `Graph::persist_derived_now` was covered six ways in `engram-graph`'s
//! tests: the fold, the vintage, the clock, the skip, the re-arm. Every one of
//! them called it DIRECTLY. Nothing tested whether the server ever calls it,
//! and that is where the defect was.
//!
//! It was first placed behind `quiescent` — the maintenance loop's
//! `tail > 0 && tail == last_tail`, borrowed from the index serialise beside it
//! on the reasoning that both are O(corpus) and neither should run under load.
//! Correct about the load, and `tail > 0` means an **IDLE server is never
//! quiescent**: a store nobody is writing never persists at all, and that is
//! the store most likely to be restarted. The gate is now that **the sealed set
//! has not moved for a whole tick**, which is what the file's vintage names and
//! is satisfiable by an idle store.
//!
//! # What this file does NOT establish
//!
//! It does not reproduce the pod's `adopted=0`. Reverting the gate to
//! `quiescent` leaves all three tests here green, so the tail gate is not shown
//! to be that refusal's cause and the settled gate is not shown to fix it. The
//! reason the canary cannot bite: the COMPACTION path writes a sidecar of its
//! own, so a cadence-driven compaction keeps the file current under either
//! gate. What the tick's persist uniquely covers is a SEAL with no writes after
//! it, and this fixture cannot hold the store there long enough to separate
//! them.
//!
//! Recorded rather than glossed, because a gate change presented as a fix for
//! an unreproduced failure is exactly the kind of claim that gets believed and
//! then quietly disproved.

#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use engram_key::{Namespace, Realm};
use engram_server::config::SecurityConfig;
use engram_store::Store;
use engram_test_tls::pki;

fn scratch(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("engram-dsgate-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("scratch dir");
    p
}

fn serve(dir: &std::path::Path) -> u16 {
    serve_with(dir, None)
}

/// A paged server, with authentication off and the harness's TLS.
fn serve_with(dir: &std::path::Path, compact_every: Option<Duration>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let paged = dir.join("paged");
    std::fs::create_dir_all(&paged).expect("paged dir");
    let cache = engram_store::paged::BlockCache::new(8 << 20);
    let sec = SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses");
    let cfg = engram_server::ServerConfig {
        security: Some(Arc::new(sec)),
        workers: 1,
        seal_after_versions: 64,
        maintenance_tick: Duration::from_millis(25),
        paged_dir: Some(paged),
        paged_spill_cache: Some(cache),
        compact_max_interval: compact_every,
        // Every compaction a fold: these tests move the sealed set by a
        // compaction of whatever stands, and under the tiered policy one
        // young segment above the base is left as it is, the set with it.
        compact_fold_percent: 0,
        ..engram_server::ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = engram_server::run_server_with_config(
            listener,
            || (Store::new(), Realm(1), Namespace(1)),
            cfg,
        );
    });
    for _ in 0..200 {
        std::thread::sleep(Duration::from_millis(20));
        if engram_test_tls::connect(format!("127.0.0.1:{port}")).is_ok() {
            return port;
        }
    }
    panic!("server never came up");
}

fn sidecars(dir: &std::path::Path) -> usize {
    let paged = dir.join("paged");
    std::fs::read_dir(&paged)
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .filter(|e| e.path().extension().is_some_and(|x| x == "dsc"))
                .count()
        })
        .unwrap_or(0)
}

/// Wait until `f` holds or the deadline passes; returns whether it held.
///
/// A bounded wait rather than a fixed sleep: the maintenance thread's cadence
/// is a tick, and a test that sleeps for "long enough" is a test that is either
/// slow or flaky depending on the machine.
fn within(secs: u64, mut f: impl FnMut() -> bool) -> bool {
    let deadline = std::time::Instant::now() + Duration::from_secs(secs);
    while std::time::Instant::now() < deadline {
        if f() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    f()
}

/// A server that writes and then STOPS writing must end up with a sidecar.
///
/// This is the whole item: the saving is for a restart, and a restart happens
/// to a server that has gone idle. Under the tail-based gate this never
/// happened — the tail drains to zero, `tail > 0` goes false, and the store
/// settles into exactly the state where a sidecar is both most valuable and
/// never written.
#[test]
fn a_server_that_settles_persists_its_derived_bases() {
    let dir = scratch("settle");
    let port = serve(&dir);
    {
        let mut c = engram_test_tls::connect(format!("127.0.0.1:{port}")).expect("connect");
        for i in 0..400 {
            c.run(&format!("CREATE (:P {{k: {i}}})")).expect("create");
        }
        // A read, so there are derived structures to persist at all: nothing
        // publishes an adjacency table or a membership snapshot until somebody
        // asks for one.
        c.run("MATCH (n:P {k: 1}) RETURN n").expect("read");
    }
    // NOT asserted: that nothing was written during the fixture. A first cut
    // did assert that and failed — with a 25 ms tick and Cypher statements at
    // millisecond scale, the sealed set genuinely settles BETWEEN statements
    // and a sidecar appears mid-build. That is correct behaviour, and the
    // assertion was describing the test's expectations rather than the item's
    // contract.
    //
    // Now STOP writing. The tail drains and the sealed set settles.
    let wrote = within(30, || sidecars(&dir) > 0);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        wrote,
        "a server that has stopped writing must persist its derived bases — \
         under the tail-based gate this never fired, because an idle store has \
         `tail == 0` and the condition requires `tail > 0`"
    );
}

/// And it must not rewrite the file once the store has not moved.
///
/// The sidecar is 1.69 GB at SF1 and the tick recurs, so a gate that keeps
/// firing writes gigabytes to produce a file identical in the only way that
/// matters. Asserted by mtime rather than by content: a rewrite of identical
/// bytes is exactly what this must not do, so equal content proves nothing.
#[test]
fn a_settled_store_is_not_rewritten_every_tick() {
    let dir = scratch("norewrite");
    let port = serve(&dir);
    {
        let mut c = engram_test_tls::connect(format!("127.0.0.1:{port}")).expect("connect");
        for i in 0..400 {
            c.run(&format!("CREATE (:Q {{k: {i}}})")).expect("create");
        }
        c.run("MATCH (n:Q {k: 1}) RETURN n").expect("read");
    }
    assert!(
        within(30, || sidecars(&dir) > 0),
        "the fixture needs a sidecar before it can check it is not rewritten"
    );
    let paged = dir.join("paged");
    let first = std::fs::read_dir(&paged)
        .expect("read_dir")
        .filter_map(|e| e.ok())
        .find(|e| e.path().extension().is_some_and(|x| x == "dsc"))
        .expect("a sidecar")
        .path();
    let mtime = || {
        std::fs::metadata(&first)
            .ok()
            .and_then(|m| m.modified().ok())
    };

    // THE PROPERTY IS THAT REWRITING STOPS, not that it never happens.
    //
    // A first cut sampled twice, two seconds apart, and failed — because the
    // store was still settling: the client had disconnected but seals and
    // spills were still landing, each moving the sealed set and each
    // legitimately earning a rewrite. "It never rewrites" is false and SHOULD
    // be; the file has to track the sealed set.
    //
    // What must be true is that once the store stops moving, so does the file.
    // So wait for the mtime to hold still across a window. If the skip is not
    // working it never will, because the tick recurs for ever — which makes the
    // bounded wait a real assertion rather than a sleep.
    let stable = within(30, || {
        let a = mtime();
        std::thread::sleep(Duration::from_millis(400));
        a.is_some() && a == mtime()
    });
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        stable,
        "once the sealed set stops moving the sidecar must stop being rewritten \
         — at SF1 that is 1.69 GB per tick to produce a file identical in the \
         only way that matters"
    );
}

/// The sealed set moves while the TAIL IS EMPTY, and the sidecar keeps up.
///
/// **This does NOT reproduce the pod's refusal, and saying so matters.** The
/// canary — reverting the gate to the old tail-based `quiescent` — leaves all
/// three tests in this file GREEN. So the tail gate is not what produced
/// `adopted=0` there, and the settled gate is not demonstrated to fix it.
///
/// The reason the canary cannot bite here: the COMPACTION path writes a sidecar
/// of its own (`adopt_merged_derived`), so a cadence-driven compaction keeps the
/// file current whichever gate the tick uses. What the tick's persist uniquely
/// covers is a sealed-set move that is NOT a compaction — a seal — with no
/// writes following it, and this fixture cannot hold the store in that state
/// long enough to tell the gates apart.
///
/// The gate change is kept on its own merits: `tail > 0` is false for an IDLE
/// store, so under it a server that has never been written to since boot can
/// never persist, and that is a real hole regardless of the pod. The pod's
/// refusal has a diagnosed SYMPTOM (the vintage check, with both ids printed)
/// and no established cause, and it is recorded that way rather than as fixed.
///
/// This is the one the other two tests do not cover, and the reason the
/// tail-based gate survived them: in an ordinary write fixture the tail is
/// non-empty and stable for a tick, so `quiescent` fires and everything looks
/// fine. On the pod the shape was different — writes stopped, the tail drained,
/// and THEN a compaction (the cadence floor) moved the sealed set. With
/// `tail == 0` the old gate could never fire again, so the file kept naming a
/// sealed set that no longer existed and the next boot refused it:
///
/// ```text
/// derived sidecar REFUSED: it describes sealed set 0x0ad5…, the store has 0x6945…
/// ```
///
/// A cadence floor is what makes this reproducible in a test: it moves the
/// sealed set on a timer rather than on write volume, which is exactly the
/// decoupling the pod run stumbled into.
#[test]
fn a_sealed_set_that_moves_with_an_empty_tail_is_re_stamped() {
    let dir = scratch("emptytail");
    // A compaction every second, so the sealed set keeps moving after the
    // writes stop and the tail has drained.
    let port = serve_with(&dir, Some(Duration::from_secs(1)));
    {
        let mut c = engram_test_tls::connect(format!("127.0.0.1:{port}")).expect("connect");
        for i in 0..400 {
            c.run(&format!("CREATE (:R {{k: {i}}})")).expect("create");
        }
        c.run("MATCH (n:R {k: 1}) RETURN n").expect("read");
    }
    assert!(
        within(30, || sidecars(&dir) > 0),
        "a sidecar must exist before this can test that it KEEPS UP"
    );
    let paged = dir.join("paged");
    let f = std::fs::read_dir(&paged)
        .expect("read_dir")
        .filter_map(|e| e.ok())
        .find(|e| e.path().extension().is_some_and(|x| x == "dsc"))
        .expect("a sidecar")
        .path();
    let stamp_of = || std::fs::metadata(&f).ok().and_then(|m| m.modified().ok());
    let before = stamp_of();

    // NOTHING writes from here. The tail is empty; only the cadence floor moves
    // the sealed set. The sidecar must follow it.
    let followed = within(40, || stamp_of() != before);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        followed,
        "the sealed set moved with an empty tail and the sidecar did not follow \
         — it now names a set the store does not have, and the next boot will \
         refuse it and rebuild"
    );
}

/// Run `src` on `g` and commit it.
fn stmt(g: &engram_graph::Graph, src: &str) {
    let q = engram_cypher::parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let txn = g.open_txn();
    let (txn, r) = g.with_txn(txn, || engram_graph::run_query(g, &q, std::collections::BTreeMap::new()));
    match r {
        Ok(_) => g.commit_owned(txn).unwrap_or_else(|e| panic!("commit {src}: {e:?}")),
        Err(e) => {
            g.rollback_owned(txn);
            panic!("run {src}: {e:?}");
        }
    }
}

/// Every file of `from`, copied into `to`: a directory as a backup took it.
fn copy_dir(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir_all(to).expect("mkdir");
    for e in std::fs::read_dir(from).expect("read_dir") {
        let e = e.expect("entry");
        let target = to.join(e.file_name());
        if e.file_type().expect("file type").is_dir() {
            copy_dir(&e.path(), &target);
        } else {
            std::fs::copy(e.path(), &target).expect("copy");
        }
    }
}

/// A START THAT CANNOT TAKE A REFUSED SIDECAR OUT OF THE WAY DOES NOT SERVE.
///
/// A derived sidecar stamped above the clock its store opens at — here one
/// put back beside an older copy of its directory — is refused, and removed:
/// the start hands out the timestamps up to its stamp again, and a later
/// start whose clock reached the stamp, through those commits replayed or
/// another tenant's, adopted the file, holding what the store does not have.
/// When the disk refuses both the removal and the rename aside, the file
/// stays where every start looks. A start that only logged that served on,
/// so the start is refused, naming the file for the operator to remove,
/// before it takes a connection.
#[test]
fn a_start_that_cannot_set_aside_a_sidecar_refused_as_ahead_of_its_store_does_not_serve() {
    use engram_server::host::{Host, HostOptions};
    let dir = scratch("kept-ahead");
    let (live, older) = (dir.join("live"), dir.join("older"));
    std::fs::create_dir_all(&live).expect("the live directory");
    let wal = live.join("engram.wal");
    {
        let (store, cache) = Store::open_paged_dir_with_wal(&live, 8 << 20, &wal).expect("open");
        let g = engram_graph::Graph::new(store.clone(), Realm(1), Namespace(1));
        for i in 0..8i64 {
            stmt(&g, &format!("CREATE (:P {{id: {i}}})"));
        }
        store.seal();
        let (_, upto) = store.spill_sealed_into_reporting(&live, &cache).expect("spill");
        if let Some(upto) = upto {
            store.checkpoint_wal(upto).expect("checkpoint the log");
        }
        store.sync_pending().expect("the history is durable");
    }
    // The older copy: the directory before its later history.
    copy_dir(&live, &older);
    {
        let (store, _cache) = Store::open_paged_dir_with_wal(&live, 8 << 20, &wal).expect("reopen");
        let g = engram_graph::Graph::new(store.clone(), Realm(1), Namespace(1));
        // Several commits, so the stamp is well above the copy's clock.
        for i in 8..16i64 {
            stmt(&g, &format!("CREATE (:P {{id: {i}}})"));
        }
        let _ = g.members(Some("P")).expect("the membership of P");
        assert!(g.persist_derived_now(&live, 0), "the fixture: the bases of the later history are persisted");
    }
    let sidecar = std::fs::read_dir(&live)
        .expect("read_dir")
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .find(|p| p.extension().is_some_and(|x| x == "dsc"))
        .expect("the later history's sidecar");
    let put_back = older.join(sidecar.file_name().expect("a file name"));
    std::fs::copy(&sidecar, &put_back).expect("put the sidecar back beside the copy");
    let (store, cache) =
        Store::open_paged_dir_with_wal(&older, 8 << 20, &older.join("engram.wal")).expect("open the copy");
    let sec = SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses");
    let cfg = engram_server::ServerConfig {
        security: Some(Arc::new(sec)),
        workers: 1,
        paged_dir: Some(older.clone()),
        paged_spill_cache: Some(cache),
        ..engram_server::ServerConfig::default()
    };
    // The disk refuses the removal and the rename aside, on the thread the
    // start runs on.
    engram_graph::derived_sidecar::set_refused_sidecar_set_aside_hook_for_test(Some(Box::new(|step: &str| {
        Some(std::io::Error::new(std::io::ErrorKind::PermissionDenied, format!("the test refuses the {step}")))
    })));
    let started = Host::start(move || (store, Realm(1), Namespace(1)), cfg, HostOptions::default());
    engram_graph::derived_sidecar::set_refused_sidecar_set_aside_hook_for_test(None);
    let still_there = put_back.exists();
    let refusal = match started {
        Err(e) => e.to_string(),
        Ok(host) => {
            let _ = host.shutdown(Duration::from_secs(5));
            let _ = std::fs::remove_dir_all(&dir);
            panic!(
                "a start that could not take a sidecar refused as ahead of its store out of the way served, with \
                 the file where a later start whose clock reaches its stamp adopts it"
            );
        }
    };
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        refusal.contains(&put_back.display().to_string()),
        "the start was refused without naming the file to remove: {refusal}"
    );
    assert!(still_there, "the premise: the disk refused both steps, so the file is in its place");
}

/// How many constraints of an earlier format the copy of the boot-commits
/// test holds ([`a_sidecar_ahead_of_a_copy`]): a start upgrades each to
/// marker families before it adopts the default graph's sidecar, one commit
/// each.
const LEGACY: u64 = 4;

/// A directory and an older copy of it under `dir`, with the sidecar the
/// directory's later history wrote put back beside the copy: a file the
/// copy's start refuses as ahead of its store. The copy holds `legacy`
/// constraints of an earlier format, which a start upgrades before it adopts,
/// one commit each, and the file is stamped where those commits carry the
/// copy's clock, or where its one write does, with none. The label `P` has
/// eight members in the copy and nine in the file. The copy, the file put
/// back beside it, and its stamp.
fn a_sidecar_ahead_of_a_copy(dir: &std::path::Path, legacy: u64) -> (PathBuf, PathBuf, u64) {
    a_sidecar_ahead_of_a_copy_of(dir, legacy, (Realm(1), Namespace(1)))
}

/// [`a_sidecar_ahead_of_a_copy`], for the graph of the coordinate `graph`.
fn a_sidecar_ahead_of_a_copy_of(
    dir: &std::path::Path,
    legacy: u64,
    graph: (Realm, Namespace),
) -> (PathBuf, PathBuf, u64) {
    use engram_key::{KeyPrefix, Kind, Partition};
    let kv = KeyPrefix {
        realm: graph.0,
        namespace: graph.1,
        kind: Kind::KV,
        partition: Partition(0),
    };
    let (live, older) = (dir.join("live"), dir.join("older"));
    std::fs::create_dir_all(&live).expect("the live directory");
    let wal = live.join("engram.wal");
    {
        let (store, cache) = Store::open_paged_dir_with_wal(&live, 8 << 20, &wal).expect("open");
        let g = engram_graph::Graph::new(store.clone(), graph.0, graph.1);
        for i in 0..8i64 {
            stmt(&g, &format!("CREATE (:P {{id: {i}}})"));
        }
        // Constraints as a build before marker families wrote them.
        for i in 0..legacy {
            store
                .put(
                    &kv,
                    format!("con:legacy{i}").as_bytes(),
                    engram_store::StoredValue::Plain(
                        format!(r#"{{"kind":"unique","label":"U{i}","props":["u"]}}"#).into_bytes(),
                    ),
                )
                .expect("a constraint of the earlier format");
        }
        store.seal();
        let (_, upto) = store.spill_sealed_into_reporting(&live, &cache).expect("spill");
        if let Some(upto) = upto {
            store.checkpoint_wal(upto).expect("checkpoint the log");
        }
        store.sync_pending().expect("the history is durable");
    }
    // The older copy: the directory before its later history.
    copy_dir(&live, &older);
    let stamp = {
        let (store, _cache) = Store::open_paged_dir_with_wal(&live, 8 << 20, &wal).expect("reopen");
        let g = engram_graph::Graph::new(store.clone(), graph.0, graph.1);
        // The later history's commits end where the upgrades of a start of
        // the copy will: a member of the label, then rows of the graph's that
        // no base describes, one timestamp each.
        let target = store.now_ts() + legacy;
        stmt(&g, "CREATE (:P {id: 8})");
        let mut i = 0u64;
        while store.now_ts() < target {
            store
                .put(&kv, format!("later-{i}").as_bytes(), engram_store::StoredValue::Plain(vec![1]))
                .expect("a row of the graph's");
            i += 1;
        }
        assert!(
            legacy == 0 || store.now_ts() == target,
            "the fixture: the later history ends where a start's upgrades will"
        );
        assert_eq!(g.members(Some("P")).expect("the membership of P").len(), 9, "the fixture: the later history");
        assert!(g.persist_derived_now(&live, 0), "the fixture: the bases of the later history are persisted");
        store.now_ts()
    };
    let sidecar = std::fs::read_dir(&live)
        .expect("read_dir")
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .find(|p| p.extension().is_some_and(|x| x == "dsc"))
        .expect("the later history's sidecar");
    let put_back = older.join(sidecar.file_name().expect("a file name"));
    std::fs::copy(&sidecar, &put_back).expect("put the sidecar back beside the copy");
    (older, put_back, stamp)
}

/// A server over the paged directory `dir`, with authentication off and the
/// harness's TLS, its store opened by the caller. `group_commit` as given.
fn paged_config(
    dir: &std::path::Path,
    cache: std::sync::Arc<engram_store::paged::BlockCache>,
    group_commit: bool,
) -> engram_server::ServerConfig {
    let sec = SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses");
    engram_server::ServerConfig {
        security: Some(Arc::new(sec)),
        workers: 1,
        paged_dir: Some(dir.to_path_buf()),
        paged_spill_cache: Some(cache),
        group_commit,
        ..engram_server::ServerConfig::default()
    }
}

/// How many members of `P` the default graph of `host` serves.
fn served_members(host: &engram_server::host::Host) -> Option<usize> {
    served_members_of(host, (Realm(1), Namespace(1)))
}

/// How many members of `P` the graph of the coordinate `graph` that `host`
/// holds serves.
fn served_members_of(host: &engram_server::host::Host, graph: (Realm, Namespace)) -> Option<usize> {
    host.graphs().into_iter().find(|g| g.coordinate() == graph).map(|g| {
        g.under_maintenance_view(|| g.members(Some("P")).map(|m| m.len()))
            .and_then(|r| r)
            .expect("the served membership of P")
    })
}

/// How many members of `P` the rows of `store` hold, read by a graph that
/// adopted nothing.
fn held_members(store: &Store) -> usize {
    held_members_of(store, (Realm(1), Namespace(1)))
}

/// [`held_members`], of the graph of the coordinate `graph`.
fn held_members_of(store: &Store, graph: (Realm, Namespace)) -> usize {
    let rows = engram_graph::Graph::new(store.clone(), graph.0, graph.1);
    rows.under_maintenance_view(|| rows.members(Some("P")).map(|m| m.len()))
        .and_then(|r| r)
        .expect("the membership of P the store's rows hold")
}

/// A START WHOSE BOOT COMMITS UP TO A SIDECAR'S STAMP BEFORE IT ADOPTS still
/// refuses the file as ahead of its store, and takes it out of the way.
///
/// The boot commits before it adopts the default graph's sidecar: here it
/// upgrades constraints of an earlier format to marker families, one commit
/// each, and elsewhere it keys markers and mints column tokens as each graph
/// opens. Those commits take the very timestamps between the clock the store
/// opened at and a stamp above it. Judged by the clock when the adoption runs,
/// the file would be refused only while they fall short of its stamp: once
/// they reach it, the start would adopt the file, with a node only its later
/// history holds among the label's members, and serve it. So the boot judges
/// the file by the clock it read when the store opened.
///
/// The test holds only while the boot's commits before its adoption reach the
/// stamp and none come after it: the clock after the boot is asserted to be
/// the stamp itself, and the commits that carried it there to be the
/// upgrades, which come before the adoption.
///
/// In two arms (ledger L-1962). A file in place when the start begins is
/// taken out of the way by the boot's first step, before any commit, so the
/// adoption never meets it. A file put in place after that step — here as the
/// default graph is configured, which is after the step and before the
/// upgrades — is met by the adoption alone, and is refused only because the
/// adoption judges it by the clock the store opened at, not the clock its
/// upgrades carried to the stamp.
#[test]
fn a_start_whose_boot_commits_reach_a_sidecars_stamp_still_refuses_it_as_ahead_of_its_store() {
    use engram_server::host::{Host, HostOptions};
    use std::sync::atomic::{AtomicBool, Ordering};
    for after_the_first_step in [false, true] {
        let arm = if after_the_first_step {
            "the file put in place after the start's first step"
        } else {
            "the file in place when the start begins"
        };
        let dir = scratch(if after_the_first_step { "boot-commits-ahead-placed" } else { "boot-commits-ahead" });
        let (older, put_back, stamp) = a_sidecar_ahead_of_a_copy(&dir, LEGACY);
        let (store, cache) =
            Store::open_paged_dir_with_wal(&older, 8 << 20, &older.join("engram.wal")).expect("open the copy");
        let opened = store.now_ts();
        let probe = store.clone();
        let mut cfg = paged_config(&older, cache, true);
        let placed = Arc::new(AtomicBool::new(!after_the_first_step));
        if after_the_first_step {
            // Held outside the directory until the default graph is
            // configured.
            let held_aside = dir.join("held-aside.dsc");
            std::fs::rename(&put_back, &held_aside).expect("hold the file outside the directory");
            let (to, once) = (put_back.clone(), Arc::clone(&placed));
            cfg.configure_graph = Some(Arc::new(move |g: &engram_graph::Graph| {
                if g.coordinate() == (Realm(1), Namespace(1)) && !once.swap(true, Ordering::SeqCst) {
                    std::fs::rename(&held_aside, &to).expect("put the file in place");
                }
            }));
        }
        // The boot runs on this thread, so what it counts is counted here.
        let (started, boot) = engram_observe::with_trace(|| {
            Host::start(move || (store, Realm(1), Namespace(1)), cfg, HostOptions::default())
        });
        let host = match started {
            Ok(host) => host,
            Err(e) => {
                let _ = std::fs::remove_dir_all(&dir);
                panic!("{arm}: a start that could remove a sidecar refused as ahead of its store refused to serve: {e}");
            }
        };
        let reached = probe.now_ts();
        // What the start serves of the label, and what the copy's rows hold.
        let (served, held) = (served_members(&host), held_members(&probe));
        // The copy's constraints, upgraded already: a second upgrade finds
        // none to make, and commits nothing.
        let rows = engram_graph::Graph::new(probe.clone(), Realm(1), Namespace(1));
        let upgraded_again = rows
            .under_maintenance_view(|| rows.upgrade_constraint_markers())
            .and_then(|r| r)
            .map(|(n, skipped)| (n, skipped.len()))
            .expect("the copy's constraints are read");
        let still_there = put_back.exists();
        let _ = host.shutdown(Duration::from_secs(5));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(opened < stamp, "{arm}: the premise: the copy opens below the stamp");
        assert!(placed.load(Ordering::SeqCst), "{arm}: the premise: the file was put in place before the adoption");
        assert_eq!(upgraded_again, (0, 0), "{arm}: the premise: the boot upgraded the copy's {LEGACY} constraints");
        assert_eq!(
            reached, stamp,
            "{arm}: the premise: the boot's commits are its {LEGACY} upgrades, made before it adopts, and no others: \
             they carry the clock the copy opened at, {opened}, to {reached}, where the stamp is {stamp}"
        );
        assert_eq!(held, 8, "{arm}: the premise: the copy's rows hold the label's first eight members");
        assert_eq!(
            boot.counters().get("graph.derived sidecar refused: the store is behind its stamp").copied(),
            Some(1),
            "{arm}: the start did not refuse the file as ahead of its store: {:?}",
            boot.counters()
        );
        assert_eq!(
            served,
            Some(held),
            "{arm}: a start whose boot committed up to the stamp of a file ahead of its store served what the file \
             holds"
        );
        assert!(!still_there, "{arm}: the file refused as ahead of its store is still where every start looks for it");
    }
}

/// A START WHOSE DEFAULT IS ANOTHER GRAPH takes a graph's sidecar ahead of its
/// store out of the way before it commits anything (ledger L-1961).
///
/// A library may change its default graph between opens of one paged
/// directory, and a start adopts only its default graph's sidecar. A start
/// whose first step judged that graph's file alone left another graph's file
/// ahead of its store in place: that start's commits carried the store's
/// clock past the file's stamp, and the first start to make that graph its
/// default found the file not ahead of its store, nothing of the graph's above
/// the stamp and the sealed set it names, and adopted it, a node only the
/// file's history holds served among the label's members. So the first step
/// judges every graph's file in the directory.
#[test]
fn a_start_whose_default_is_another_graph_takes_a_sidecar_ahead_of_its_store_out_of_the_way() {
    use engram_server::host::{Host, HostOptions};
    let other = (Realm(2), Namespace(1));
    let dir = scratch("another-default-ahead");
    let (older, put_back, stamp) = a_sidecar_ahead_of_a_copy_of(&dir, 0, other);
    let wal = older.join("engram.wal");
    // The first start, over the default graph: its commits carry the clock
    // past the stamp, made durable, and it stops cleanly.
    {
        let (store, cache) = Store::open_paged_dir_with_wal(&older, 8 << 20, &wal).expect("open the copy");
        assert!(store.now_ts() < stamp, "the premise: the copy opens below the stamp");
        let probe = store.clone();
        let cfg = paged_config(&older, cache, false);
        let host = match Host::start(move || (store, Realm(1), Namespace(1)), cfg, HostOptions::default()) {
            Ok(host) => host,
            Err(e) => {
                let _ = std::fs::remove_dir_all(&dir);
                panic!("the first start refused to serve: {e}");
            }
        };
        let g = host
            .graphs()
            .into_iter()
            .find(|g| g.coordinate() == (Realm(1), Namespace(1)))
            .expect("the default graph");
        g.under_maintenance_view(|| {
            let mut i = 0i64;
            while probe.now_ts() <= stamp {
                stmt(&g, &format!("CREATE (:Q {{id: {i}}})"));
                i += 1;
            }
        })
        .expect("the default graph's view");
        probe.sync_pending().expect("the commits are durable");
        drop(g);
        let _ = host.shutdown(Duration::from_secs(5));
    }
    // The next start, the other graph its default.
    let (store, cache) = Store::open_paged_dir_with_wal(&older, 8 << 20, &wal).expect("reopen the copy");
    let reopened = store.now_ts();
    let probe = store.clone();
    let cfg = paged_config(&older, cache, false);
    let host = match Host::start(move || (store, other.0, other.1), cfg, HostOptions::default()) {
        Ok(host) => host,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&dir);
            panic!("the next start refused to serve: {e}");
        }
    };
    let (served, held) = (served_members_of(&host, other), held_members_of(&probe, other));
    let still_there = put_back.exists();
    let _ = host.shutdown(Duration::from_secs(5));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(reopened > stamp, "the premise: the first start's commits carry the clock past the stamp");
    assert_eq!(held, 8, "the premise: the copy's rows hold the label's first eight members");
    assert_eq!(
        served,
        Some(held),
        "a start that made another graph its default served what that graph's file ahead of its store holds"
    );
    assert!(!still_there, "the file ahead of its store is still where every start looks for it");
}

/// A START AFTER A CLEAN STOP adopts the sidecar its last host persisted,
/// stamped at the very clock its store reopens at, and refuses none of it
/// (ledger L-1963).
///
/// A start's first step sets aside a sidecar stamped above the clock its store
/// opened at, and a persist stamps its file at the newest commit of its
/// graph's, which the clock a restart reopens at reaches: after a clean stop
/// with nothing committed since the persist, exactly. A step that set aside a
/// file stamped at that clock, or read its stamp from another place in the
/// footer, removed a good file at every clean restart, rebuilt every structure
/// and said commits were lost when none were.
#[test]
fn a_start_after_a_clean_stop_adopts_the_sidecar_its_last_host_persisted() {
    use engram_server::host::{Host, HostOptions};
    let dir = scratch("clean-stop");
    let paged = dir.join("paged");
    std::fs::create_dir_all(&paged).expect("the paged directory");
    let wal = paged.join("engram.wal");
    // The first host: the label's members written and read, so that their
    // bases are published, then the checkpoint a stop takes and the stop.
    let persisted_at = {
        let (store, cache) = Store::open_paged_dir_with_wal(&paged, 8 << 20, &wal).expect("open");
        let (probe, spill) = (store.clone(), Arc::clone(&cache));
        let host = match Host::start(
            move || (store, Realm(1), Namespace(1)),
            paged_config(&paged, cache, false),
            HostOptions::default(),
        ) {
            Ok(host) => host,
            Err(e) => {
                let _ = std::fs::remove_dir_all(&dir);
                panic!("the first start refused to serve: {e}");
            }
        };
        let g = host
            .graphs()
            .into_iter()
            .find(|g| g.coordinate() == (Realm(1), Namespace(1)))
            .expect("the default graph");
        g.under_maintenance_view(|| {
            for i in 0..8i64 {
                stmt(&g, &format!("CREATE (:P {{id: {i}}})"));
            }
            let _ = g.members(Some("P")).expect("the membership of P");
        })
        .expect("the default graph's view");
        // The checkpoint, as `CALL engram.checkpoint()` takes it: the tail
        // sealed and spilled, the log checkpointed behind the spill, every
        // published base brought current, and persisted.
        probe.seal();
        let (_, below) = probe.spill_sealed_into_reporting(&paged, &spill).expect("spill");
        if let Some(below) = below {
            match probe.checkpoint_wal(below) {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => {}
                Err(e) => panic!("checkpoint the log: {e}"),
            }
        }
        g.under_maintenance_view(|| {
            let _ = g.refresh_stale_derived();
            let _ = g.warm();
        })
        .expect("the default graph's view");
        let _ = g.persist_derived_at_stop(&paged, 0);
        let at = probe.now_ts();
        drop(g);
        let _ = host.shutdown(Duration::from_secs(5));
        at
    };
    let file = std::fs::read_dir(&paged)
        .expect("the paged directory")
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .find(|p| p.extension().is_some_and(|x| x == "dsc"))
        .expect("the fixture: the derived sidecar the first host persisted");
    let (store, cache) = Store::open_paged_dir_with_wal(&paged, 8 << 20, &wal).expect("reopen");
    let reopened = store.now_ts();
    // The premise: the file is stamped at that very clock, so judged by the
    // timestamp below it, it is ahead of its store.
    let below = dir.join("below");
    std::fs::create_dir_all(&below).expect("the copy's directory");
    std::fs::copy(&file, below.join(file.file_name().expect("a file name"))).expect("copy the file");
    let judged_below =
        engram_graph::set_aside_derived_sidecar_ahead_of_its_store(&below, Realm(1), Namespace(1), reopened - 1);
    let cfg = paged_config(&paged, cache, false);
    let (counters, served, held, host) = started(store, cfg, &dir);
    let still_there = file.exists();
    let _ = host.shutdown(Duration::from_secs(5));
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(reopened, persisted_at, "the premise: nothing was committed after the persist");
    assert!(
        judged_below.unwrap_or_else(|e| panic!("the premise: a copy judged below its stamp could be set aside: {e}")),
        "the premise: the file is stamped at the clock the store reopens at, {reopened}"
    );
    assert_eq!(held, 8, "the premise: the store's rows hold the label's eight members");
    adopted_whole(&counters, served, held, "the start after a clean stop");
    assert!(still_there, "the start after a clean stop took its graph's own sidecar out of the way");
}

/// A START THAT STOPS AFTER ITS BOOT'S COMMITS CARRY THE CLOCK PAST A REFUSED
/// SIDECAR'S STAMP leaves no file the next start adopts.
///
/// The boot commits before it adopts the default graph's sidecar, other
/// tenants' graphs among it: the marker-keying pass moves their constraint
/// markers beside the boot, and a graph's opening keys its markers and mints
/// its column tokens. Here such commits are made as the default graph is
/// configured, before its adoption. A start that stops after them and before
/// the adoption — killed by a liveness probe during a long constraint build,
/// or refused, as here, because the disk would not let it take the file out
/// of the way — leaves them in its log, and the next start replays them. Its
/// store opens past the stamp, and the replayed rows, another tenant's, leave
/// the default graph's sealed set as the file names it and nothing of the
/// graph's above the stamp: judged by the clock that store opened at, the
/// file is not ahead of it, and it was adopted, a node only its later history
/// holds served among the label's members. So the boot judges, and sets
/// aside, the file before it commits anything.
#[test]
fn a_start_that_stops_after_its_boot_commits_pass_a_refused_sidecars_stamp_leaves_no_file_the_next_start_adopts() {
    use engram_key::{KeyPrefix, Kind, Partition};
    use engram_server::host::{Host, HostOptions};
    use std::sync::atomic::{AtomicBool, Ordering};
    let dir = scratch("boot-stopped-ahead");
    let (older, put_back, stamp) = a_sidecar_ahead_of_a_copy(&dir, 0);
    let wal = older.join("engram.wal");
    // The first start: the disk refuses the removal and the rename aside, on
    // the thread the start runs on, and the start is refused. Every commit
    // made durable as it is made, as one before a kill is once synced.
    let committed = Arc::new(AtomicBool::new(false));
    {
        let (store, cache) = Store::open_paged_dir_with_wal(&older, 8 << 20, &wal).expect("open the copy");
        assert!(store.now_ts() < stamp, "the premise: the copy opens below the stamp");
        let mut cfg = paged_config(&older, cache, false);
        let (boot_store, once) = (store.clone(), Arc::clone(&committed));
        cfg.configure_graph = Some(Arc::new(move |g: &engram_graph::Graph| {
            if g.coordinate() != (Realm(1), Namespace(1)) || once.swap(true, Ordering::SeqCst) {
                return;
            }
            // Another tenant's rows, past the stamp.
            let other = KeyPrefix {
                realm: Realm(2),
                namespace: Namespace(1),
                kind: Kind::KV,
                partition: Partition(0),
            };
            let mut i = 0u64;
            while boot_store.now_ts() <= stamp {
                boot_store
                    .put(&other, format!("boot-step-{i}").as_bytes(), engram_store::StoredValue::Plain(vec![1]))
                    .expect("another tenant's row");
                i += 1;
            }
        }));
        engram_graph::derived_sidecar::set_refused_sidecar_set_aside_hook_for_test(Some(Box::new(|step: &str| {
            Some(std::io::Error::new(std::io::ErrorKind::PermissionDenied, format!("the test refuses the {step}")))
        })));
        let started = Host::start(move || (store, Realm(1), Namespace(1)), cfg, HostOptions::default());
        engram_graph::derived_sidecar::set_refused_sidecar_set_aside_hook_for_test(None);
        match started {
            Err(e) => assert!(
                e.to_string().contains(&put_back.display().to_string()),
                "the first start was refused without naming the file: {e}"
            ),
            Ok(host) => {
                let _ = host.shutdown(Duration::from_secs(5));
                let _ = std::fs::remove_dir_all(&dir);
                panic!("a start that could not take a sidecar refused as ahead of its store out of the way served");
            }
        }
    }
    // The next start, the disk as it should be.
    let (store, cache) = Store::open_paged_dir_with_wal(&older, 8 << 20, &wal).expect("reopen the copy");
    let reopened = store.now_ts();
    let probe = store.clone();
    let cfg = paged_config(&older, cache, false);
    let host = match Host::start(move || (store, Realm(1), Namespace(1)), cfg, HostOptions::default()) {
        Ok(host) => host,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&dir);
            panic!("the next start refused to serve: {e}");
        }
    };
    let (served, held) = (served_members(&host), held_members(&probe));
    let still_there = put_back.exists();
    let _ = host.shutdown(Duration::from_secs(5));
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(held, 8, "the premise: the copy's rows hold the label's first eight members");
    assert_eq!(
        served,
        Some(held),
        "the start after one that stopped past its boot's commits served what a file ahead of its store holds"
    );
    assert!(!still_there, "the file refused as ahead of its store is still where every start looks for it");
    // Each start's boot makes its commits after the step that sets the file
    // aside, so a first start that ran that step committed nothing to replay.
    if committed.load(Ordering::SeqCst) {
        assert!(reopened > stamp, "the premise: the first start's commits are replayed ({reopened} <= {stamp})");
    }
}

/// Rewrite the full compaction output in `dir` as an earlier build of this
/// release wrote one (ledger L-1948): its footer not saying that its newest
/// commit is the newest its merge was given, hashed as a store that does not
/// seal hashes a footer, its newest commit left as it is. The v5 footer is
/// 136 bytes: seven 8-byte fields, the index hash (32), the flags (4), the
/// format version (4), the magic (8) and the hash (32) of the 104 before it.
fn rewrite_as_an_earlier_builds_full_output(dir: &std::path::Path) {
    let full: Vec<PathBuf> = std::fs::read_dir(dir)
        .expect("read_dir")
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.ends_with("-full.seg")))
        .collect();
    assert_eq!(full.len(), 1, "the premise: one full compaction's output: {full:?}");
    let mut bytes = std::fs::read(&full[0]).expect("read");
    let n = bytes.len();
    let footer = n - 136;
    bytes[footer + 88..footer + 92].copy_from_slice(&0u32.to_le_bytes());
    let mut h = blake3::Hasher::new();
    h.update(b"engram-segment-footer-v5\0");
    h.update(&bytes[footer..footer + 104]);
    let hash = *h.finalize().as_bytes();
    bytes[n - 32..].copy_from_slice(&hash);
    std::fs::write(&full[0], &bytes).expect("write");
}

/// A START AFTER AN UNCLEAN STOP BESIDE AN EARLIER BUILD'S FULL COMPACTION
/// OUTPUT adopts the default graph's derived sidecar, and serves what the
/// stop left in the log (ledger L-1973).
///
/// The production upgrade test's A3 and B1: the build before this one wrote
/// a commit and was killed before anything sealed it, and this build's first
/// start replayed it. The start's open moves the clock past the earlier
/// build's file and seals what it replayed below that clock (ledger L-1948),
/// and the boot spills it, so the default graph's sealed set was no longer
/// the one its sidecar named, and every derived structure was rebuilt.
#[test]
fn a_start_after_an_unclean_stop_beside_an_earlier_builds_full_output_adopts_its_derived_sidecar() {
    use engram_server::host::{Host, HostOptions};
    let dir = scratch("unclean-earlier-full");
    let paged = dir.join("paged");
    std::fs::create_dir_all(&paged).expect("the paged directory");
    let wal = paged.join("engram.wal");
    {
        let (store, cache) = Store::open_paged_dir_with_wal(&paged, 8 << 20, &wal).expect("open");
        let g = Arc::new(engram_graph::Graph::new(store.clone(), Realm(1), Namespace(1)));
        for i in 0..8i64 {
            stmt(&g, &format!("CREATE (:P {{id: {i}}})"));
            if i % 4 == 3 {
                store.seal();
                let (_, upto) = store.spill_sealed_into_reporting(&paged, &cache).expect("spill");
                if let Some(upto) = upto {
                    store.checkpoint_wal(upto).expect("checkpoint the log");
                }
            }
        }
        let _ = g.members(Some("P")).expect("the membership of P");
        engram_graph::compact_paged_emitting(&[Arc::clone(&g)], &store, &paged, &cache).expect("compaction");
        assert_eq!(sidecars(&dir), 1, "the fixture: the compaction persisted the derived bases");
        // A commit the stop leaves in the log alone.
        stmt(&g, "CREATE (:P {id: 8})");
        store.sync_pending().expect("the commit is durable in the log");
        // Killed: nothing sealed, spilled or checkpointed since.
    }
    rewrite_as_an_earlier_builds_full_output(&paged);
    let (store, cache) = Store::open_paged_dir_with_wal(&paged, 8 << 20, &wal).expect("reopen");
    let replayed = store.records_replayed_at_open();
    let probe = store.clone();
    let cfg = paged_config(&paged, cache, false);
    // The boot runs on this thread, so what it counts is counted here.
    let (started, boot) =
        engram_observe::with_trace(|| Host::start(move || (store, Realm(1), Namespace(1)), cfg, HostOptions::default()));
    let host = match started {
        Ok(host) => host,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&dir);
            panic!("the start after an unclean stop refused to serve: {e}");
        }
    };
    let (served, held) = (served_members(&host), held_members(&probe));
    let _ = host.shutdown(Duration::from_secs(5));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(replayed > 0, "the premise: the start replays the commit the log alone holds");
    assert!(probe.now_ts() > 1 << 40, "the premise: the open moved the clock past the earlier build's file");
    let counters = boot.counters();
    for refusal in [
        "graph.derived sidecar refused: vintage",
        "graph.derived sidecar refused: store is newer",
        "graph.derived sidecar refused: the store is behind its stamp",
        "graph.derived sidecar refused: unreadable",
    ] {
        assert_eq!(
            counters.get(refusal).copied().unwrap_or(0),
            0,
            "the start refused the default graph's sidecar ({refusal}): {counters:?}"
        );
    }
    assert!(
        counters.get("graph.membership snapshots adopted from disk").copied().unwrap_or(0) > 0,
        "the start adopted no membership from the sidecar: {counters:?}"
    );
    assert_eq!(held, 9, "the premise: the store's rows hold the label's nine members");
    assert_eq!(served, Some(held), "the start serves otherwise than the store's rows");
}

/// THE MEMORY RECLAIM LETS GO OF BASES; THE FILE KEEPS THEM (ledger L-1976).
/// Under memory pressure the server's reclaim lets go of label memberships
/// and adjacency tables, which the next reader builds again. A persist on
/// the same sealed set would then have written a file holding fewer bases
/// than the one on disk, and the next start would rebuild what the reclaim
/// let go of as well as what nobody asked for again. On an unchanged sealed
/// set no file holding fewer adjacency tables or memberships replaces the
/// last: the one on disk is kept, byte for byte, and said kept.
#[test]
fn the_derived_sidecar_is_not_rewritten_with_fewer_bases_on_an_unchanged_sealed_set() {
    use engram_graph::ReclaimRung;
    let dir = scratch("fewer-bases");
    let wal = dir.join("engram.wal");
    let (store, cache) = Store::open_paged_dir_with_wal(&dir, 8 << 20, &wal).expect("open");
    let g = engram_graph::Graph::new(store.clone(), Realm(1), Namespace(1));
    for i in 0..8i64 {
        stmt(&g, &format!("CREATE (:P {{id: {i}}})-[:R]->(:Q {{id: {i}}})"));
    }
    store.seal();
    let (_, upto) = store.spill_sealed_into_reporting(&dir, &cache).expect("spill");
    if let Some(upto) = upto {
        store.checkpoint_wal(upto).expect("checkpoint the log");
    }
    store.sync_pending().expect("the history is durable");
    let _ = g.warm();
    let held = g.memory_report();
    assert!(held.memberships >= 3 && held.adjacency_tables >= 2, "the fixture: the bases are published: {held:?}");
    assert!(g.persist_derived_now(&dir, 1_000_000), "the fixture: the bases are persisted");
    let path = std::fs::read_dir(&dir)
        .expect("the directory")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| p.extension().is_some_and(|x| x == "dsc"))
        .expect("the derived sidecar");
    let written = std::fs::read(&path).expect("the sidecar's bytes");
    // The memory reclaim lets go of every label membership and table. Each
    // is under the reclaim's small floor, which keeps it (ledger L-2055),
    // and the warm just sought it, which keeps it as hot: neither rule is
    // in force for the let-go this test needs.
    let floor = engram_graph::RECLAIM_SMALL_FLOOR.swap(0, std::sync::atomic::Ordering::Relaxed);
    let hot = engram_graph::RECLAIM_HOT_EPOCHS.swap(0, std::sync::atomic::Ordering::Relaxed);
    let memberships = g.reclaim(ReclaimRung::Memberships, u64::MAX);
    let tables = g.reclaim(ReclaimRung::Adjacency, u64::MAX);
    engram_graph::RECLAIM_SMALL_FLOOR.store(floor, std::sync::atomic::Ordering::Relaxed);
    engram_graph::RECLAIM_HOT_EPOCHS.store(hot, std::sync::atomic::Ordering::Relaxed);
    assert!(memberships.structures > 0 && tables.structures > 0, "the fixture: the reclaim let bases go");
    // The all-nodes view, kept, is still a base to persist; a long while after
    // the last write, past the growth interval.
    let (wrote, trace) = engram_observe::with_trace(|| g.persist_derived_now(&dir, 3_000_000));
    let kept = trace
        .counters()
        .get("graph.derived sidecar kept: fewer bases are published than it holds")
        .copied()
        .unwrap_or(0);
    let now = std::fs::read(&path).expect("the sidecar's bytes");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        !wrote && now == written,
        "the derived sidecar was rewritten with fewer bases on an unchanged sealed set: {} bytes, then {}",
        written.len(),
        now.len()
    );
    assert_eq!(kept, 1, "the file kept is said kept");
}

/// A paged directory at `paged`, its log `wal`, as an unclean stop leaves
/// it: the default graph's rows in segment files, a full compaction's output
/// among them, a derived sidecar the compaction persisted, and a commit the
/// log alone holds, made durable and never sealed. With `legacy` constraints
/// of an earlier format, which a start upgrades before it adopts.
fn an_unclean_stop_after_a_sidecar(paged: &std::path::Path, wal: &std::path::Path, legacy: u64) {
    use engram_key::{KeyPrefix, Kind, Partition};
    let (store, cache) = Store::open_paged_dir_with_wal(paged, 8 << 20, wal).expect("open");
    let g = Arc::new(engram_graph::Graph::new(store.clone(), Realm(1), Namespace(1)));
    let kv = KeyPrefix { realm: Realm(1), namespace: Namespace(1), kind: Kind::KV, partition: Partition(0) };
    for i in 0..legacy {
        store
            .put(
                &kv,
                format!("con:legacy{i}").as_bytes(),
                engram_store::StoredValue::Plain(format!(r#"{{"kind":"unique","label":"U{i}","props":["u"]}}"#).into_bytes()),
            )
            .expect("a constraint of the earlier format");
    }
    for i in 0..8i64 {
        stmt(&g, &format!("CREATE (:P {{id: {i}}})"));
        if i % 4 == 3 {
            store.seal();
            let (_, upto) = store.spill_sealed_into_reporting(paged, &cache).expect("spill");
            if let Some(upto) = upto {
                store.checkpoint_wal(upto).expect("checkpoint the log");
            }
        }
    }
    let _ = g.members(Some("P")).expect("the membership of P");
    engram_graph::compact_paged_emitting(&[Arc::clone(&g)], &store, paged, &cache).expect("compaction");
    let sidecars = std::fs::read_dir(paged)
        .expect("the paged directory")
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().is_some_and(|x| x == "dsc"))
        .count();
    assert_eq!(sidecars, 1, "the fixture: the compaction persisted the derived bases");
    stmt(&g, "CREATE (:P {id: 8})");
    store.sync_pending().expect("the commit is durable in the log");
    // Killed: nothing sealed, spilled or checkpointed since.
}

/// The refusals a start's adoption of the default graph's sidecar counts.
const REFUSALS: [&str; 4] = [
    "graph.derived sidecar refused: vintage",
    "graph.derived sidecar refused: store is newer",
    "graph.derived sidecar refused: the store is behind its stamp",
    "graph.derived sidecar refused: unreadable",
];

/// What a start reports: the boot's counters, how many members of `P` its
/// default graph serves and how many the store's rows hold, and the host.
type Started = (std::collections::BTreeMap<String, u64>, Option<usize>, usize, engram_server::host::Host);

/// A start of `store` with `cfg`; `dir` is removed when it refuses to serve.
fn started(store: Store, cfg: engram_server::ServerConfig, dir: &std::path::Path) -> Started {
    use engram_server::host::{Host, HostOptions};
    let probe = store.clone();
    // The boot runs on this thread, so what it counts is counted here.
    let (started, boot) =
        engram_observe::with_trace(|| Host::start(move || (store, Realm(1), Namespace(1)), cfg, HostOptions::default()));
    let host = match started {
        Ok(host) => host,
        Err(e) => {
            let _ = std::fs::remove_dir_all(dir);
            panic!("the start refused to serve: {e}");
        }
    };
    let (served, held) = (served_members(&host), held_members(&probe));
    (boot.counters().clone(), served, held, host)
}

/// That a start adopted the default graph's sidecar, refusing nothing of it,
/// and serves as the store's rows do.
fn adopted_whole(counters: &std::collections::BTreeMap<String, u64>, served: Option<usize>, held: usize, start: &str) {
    for refusal in REFUSALS {
        assert_eq!(
            counters.get(refusal).copied().unwrap_or(0),
            0,
            "{start} refused the default graph's sidecar ({refusal}): {counters:?}"
        );
    }
    assert!(
        counters.get("graph.membership snapshots adopted from disk").copied().unwrap_or(0) > 0,
        "{start} adopted no membership from the sidecar: {counters:?}"
    );
    assert_eq!(served, Some(held), "{start} serves otherwise than the store's rows");
}

/// TWO UNCLEAN STOPS IN A ROW, the second before the first start's first
/// settled tick, leave a sidecar the third start adopts (ledger L-2006).
///
/// The first start adopts the sidecar by the files its open found (ledger
/// L-1973), and its boot seals and spills what it replayed into a file of its
/// own. The file on disk still names the set without that one, and only the
/// first settled tick wrote one for the set as it stands: a process killed
/// before that tick left a directory whose next start found the boot's file
/// among those its open found, which the sidecar names neither as the set
/// standing nor as the set the open found, and rebuilt every structure. The
/// boot persists the sidecar once its warm has brought the bases current.
#[test]
fn two_unclean_stops_in_a_row_leave_a_sidecar_the_third_start_adopts() {
    let dir = scratch("two-unclean-stops");
    let paged = dir.join("paged");
    std::fs::create_dir_all(&paged).expect("the paged directory");
    an_unclean_stop_after_a_sidecar(&paged, &paged.join("engram.wal"), 0);

    // The first start, killed before its first settled tick: the directory
    // as its boot left it, copied while it serves.
    let killed = dir.join("killed");
    {
        let (store, cache) =
            Store::open_paged_dir_with_wal(&paged, 8 << 20, &paged.join("engram.wal")).expect("reopen");
        assert!(store.records_replayed_at_open() > 0, "the premise: the first start replays the commit");
        let mut cfg = paged_config(&paged, cache, false);
        cfg.maintenance_tick = Duration::from_secs(3600);
        let (counters, served, held, host) = started(store, cfg, &dir);
        adopted_whole(&counters, served, held, "the first start");
        copy_dir(&paged, &killed);
        let _ = host.shutdown(Duration::from_secs(5));
    }

    let (store, cache) =
        Store::open_paged_dir_with_wal(&killed, 8 << 20, &killed.join("engram.wal")).expect("reopen the copy");
    let cfg = paged_config(&killed, cache, false);
    let (counters, served, held, host) = started(store, cfg, &dir);
    let _ = host.shutdown(Duration::from_secs(5));
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(held, 9, "the premise: the store's rows hold the label's nine members");
    adopted_whole(&counters, served, held, "the start after the second unclean stop");
}

/// How many constraints of an earlier format the start in
/// [`a_compaction_due_at_the_first_tick_waits_for_the_starts_adoption`]
/// upgrades, which its boot says in a line of its own, after it has opened
/// the default graph and before it adopts its sidecar.
const UPGRADED: u64 = 3;

/// The log, held at the boot's line that says it upgraded [`UPGRADED`]
/// constraints: until `store` holds one segment — a compaction has merged
/// the start's two — or a second has passed. `held` says the line came.
/// Every other line is dropped while the sink is installed.
struct HeldAtTheUpgrade {
    store: Store,
    held: Arc<std::sync::atomic::AtomicBool>,
    merged: Arc<std::sync::atomic::AtomicBool>,
}

impl engram_observe::log::LogSink for HeldAtTheUpgrade {
    fn log(&self, _: engram_observe::log::Level, line: &str) {
        if !line.contains(&format!("constraint markers: {UPGRADED} constraint(s) upgraded")) {
            return;
        }
        self.held.store(true, std::sync::atomic::Ordering::SeqCst);
        for _ in 0..100 {
            if self.store.segment_count() == 1 {
                self.merged.store(true, std::sync::atomic::Ordering::SeqCst);
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

/// A COMPACTION DUE AT THE FIRST TICK WAITS FOR THE START'S ADOPTION
/// (ledger L-2008).
///
/// The maintenance thread starts before the boot adopts the default graph's
/// sidecar. With a cadence floor set, the two segments an unclean stop leaves
/// — the files the open found, and the boot's seal of what it replayed — meet
/// it at the first tick, and a compaction that published before the adoption
/// took the set the open found away: the start refused the sidecar by its
/// vintage and rebuilt every structure. Here the boot is held, as a slow one
/// would be, after it has opened the default graph and before it adopts, for
/// a second or until a compaction has merged the segments; the first paged
/// compaction waits until the adoption has run.
#[test]
fn a_compaction_due_at_the_first_tick_waits_for_the_starts_adoption() {
    let dir = scratch("compaction-before-adoption");
    let paged = dir.join("paged");
    std::fs::create_dir_all(&paged).expect("the paged directory");
    an_unclean_stop_after_a_sidecar(&paged, &paged.join("engram.wal"), UPGRADED);
    let (store, cache) = Store::open_paged_dir_with_wal(&paged, 8 << 20, &paged.join("engram.wal")).expect("reopen");
    assert!(store.records_replayed_at_open() > 0, "the premise: the start replays the commit");
    let (merged, upgrade_held) =
        (Arc::new(std::sync::atomic::AtomicBool::new(false)), Arc::new(std::sync::atomic::AtomicBool::new(false)));
    let held = Arc::new(HeldAtTheUpgrade {
        store: store.clone(),
        held: Arc::clone(&upgrade_held),
        merged: Arc::clone(&merged),
    });
    let before = engram_observe::log::set_sink(Some(held as Arc<dyn engram_observe::log::LogSink>));
    let mut cfg = paged_config(&paged, cache, false);
    cfg.maintenance_tick = Duration::from_millis(10);
    cfg.compact_max_interval = Some(Duration::from_millis(1));
    let (counters, served, held, host) = started(store, cfg, &dir);
    engram_observe::log::set_sink(before);
    let _ = host.shutdown(Duration::from_secs(5));
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(held, 9, "the premise: the store's rows hold the label's nine members");
    assert!(
        upgrade_held.load(std::sync::atomic::Ordering::SeqCst),
        "the premise: the boot was never held at its line saying it upgraded {UPGRADED} constraints, so no \
         compaction had the time to land before the adoption: {counters:?}"
    );
    assert!(
        !merged.load(std::sync::atomic::Ordering::SeqCst),
        "a paged compaction merged the segments before the start adopted the default graph's sidecar: {counters:?}"
    );
    adopted_whole(&counters, served, held, "the start");
}
