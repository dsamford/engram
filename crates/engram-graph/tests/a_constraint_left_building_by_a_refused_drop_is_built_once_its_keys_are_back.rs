#![allow(clippy::disallowed_methods)]
//! A constraint whose failed build could not drop it is built again once its
//! keys are back, and its outcomes are told apart (ledger L-2029).
//!
//! A constraint's online build that fails drops what it declared; when the
//! drop itself is refused — the realm's key withdrawn while the build read
//! its population, so the drop's read of the constraint's row is refused
//! too — the constraint stays BUILDING: enforced, a marker miss proving
//! nothing, listed by `SHOW CONSTRAINTS`, and `CREATE CONSTRAINT` told it
//! exists. Nothing built it again, or dropped it, in the process once the
//! key was back: only the next start's resume did, and its line said every
//! build it could not finish was dropped, the one it left building among
//! them. Now a maintenance step builds it once its keys are back, and the
//! resume's line says which of the three it was.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::Value;
use engram_graph::{ColumnGrants, Graph, RunError};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

/// A temp dir that removes itself; unique by pid + a process-local counter.
struct TmpDir(std::path::PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "engram-con-left-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("mkdir");
        TmpDir(p)
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `q`, a statement of its own run by a session holding no grant.
fn run(g: &Graph, q: &str) -> Result<Vec<Vec<Value>>, RunError> {
    let stmt = engram_cypher::parse_any(q).unwrap_or_else(|e| panic!("{q}: {e}"));
    g.with_columns(&ColumnGrants::default(), || engram_graph::run_stmt(g, &stmt, BTreeMap::new()).map(|r| r.rows))
        .expect("keys")
        .0
}

/// A graph of realm 7 over a paged store sealed at rest, 1,500 `:K` nodes in
/// it — two of a build's batches — with a constraint made first, so the
/// graph holds the keyed digest its constraints are named by; its ring and
/// the key table the ring reads a key it does not hold from.
fn sealed_graph(dir: &TmpDir) -> (Graph, Arc<KeyRing>, Arc<MemoryKeyTable>) {
    let rng = Arc::new(SystemKeyRng::new());
    let table = Arc::new(MemoryKeyTable::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
        Arc::clone(&table) as Arc<dyn engram_crypto::KeyTable>,
        rng,
        KeyRingConfig::default(),
    ));
    let store = Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1)));
    ring.provision(Realm(7), 1).expect("tenant key");
    let writer = Graph::new(store.clone(), Realm(7), Namespace(1));
    run(&writer, "UNWIND range(1, 1500) AS v CREATE (:K {v: v})").expect("the nodes");
    drop(writer);
    let _cache = store.into_paged(&dir.0, 64 << 10).expect("into paged");
    let g = Graph::new(store, Realm(7), Namespace(1));
    run(&g, "CREATE CONSTRAINT q_v FOR (n:Q) REQUIRE n.v IS UNIQUE").expect("the constraint made first");
    (g, ring, table)
}

/// Whether a duplicate is refused as one, and a value nobody holds is written: a graph whose keys are out refuses both.
fn refuses_a_duplicate(g: &Graph) -> bool {
    let refused = run(g, "CREATE (:K {v: 7})").is_err_and(|e| e.to_string().contains("a value already exists"));
    run(g, "CREATE (:K {v: -1})").expect("THE CONTROL: a value nobody holds");
    run(g, "MATCH (n:K {v: -1}) DELETE n").expect("taken away again");
    refused
}

/// `k_v` declared over the nodes, its build failing as the realm's
/// key leaves the ring and its key table stops answering, which refuses its
/// drop as well: left BUILDING. The table answers again after.
fn left_building(g: &Graph, ring: &Arc<KeyRing>, table: &Arc<MemoryKeyTable>) {
    let (gone, offline) = (Arc::clone(ring), Arc::clone(table));
    engram_graph::schema::set_constraint_build_hook_for_test(Some(Box::new(move |_: &Graph| {
        gone.evict(Realm(7));
        offline.set_offline(true);
    })));
    let (r, t) = engram_observe::with_trace(|| run(g, "CREATE CONSTRAINT k_v FOR (n:K) REQUIRE n.v IS UNIQUE"));
    engram_graph::schema::set_constraint_build_hook_for_test(None);
    let said = r.expect_err("the premise: the build failed").to_string();
    assert_eq!(
        t.counters().get("graph.constraint failed builds left to the next boot").copied(),
        Some(1),
        "the premise: the constraint was left building: {said}"
    );
}

/// The lines a start's resume says, run as a server's boot runs it, under
/// the graph's maintenance view: said whether or not the view then reports a
/// read it refused.
fn resumed(g: &Graph) -> Vec<String> {
    let mut lines = Vec::new();
    let _ = g.under_maintenance_view(|| lines = g.resume_constraint_builds().expect("the resume"));
    lines
}

/// A maintenance pass that found a constraint left building whose name a
/// build of the process's holds, and passed it over.
const PASSED_OVER: &str = "graph.constraint left building passed over: a build of this process's holds its name";

/// What the server's maintenance step says, run as it runs it, under the
/// graph's maintenance view: nothing when the view cannot be had, its keys
/// out, which the next tick asks again.
fn retried(g: &Graph) -> Vec<String> {
    g.under_maintenance_view(|| g.retry_constraint_builds_left_building()).unwrap_or_default()
}

/// A RESUMED BUILD WHOSE DROP IS REFUSED IS SAID TO BE LEFT BUILDING, NOT
/// DROPPED (ledger L-2029). The resume's line read "could not be built and
/// was dropped" for every build it could not finish, while a refused drop
/// leaves the constraint building and enforced. Here the key leaves again as
/// the resumed build commits its first batch, so its second reads across the
/// refusal: its line says it is left building, and once the key is back the
/// next resume says it finished.
#[test]
fn a_resumed_build_whose_drop_is_refused_is_said_to_be_left_building_not_dropped() {
    let dir = TmpDir::new("resume");
    let (g, ring, table) = sealed_graph(&dir);
    left_building(&g, &ring, &table);
    table.set_offline(false);
    let (gone, offline) = (Arc::clone(&ring), Arc::clone(&table));
    engram_graph::schema::set_constraint_batch_hook_for_test(Some(Box::new(move |_: &Graph, _| {
        gone.evict(Realm(7));
        offline.set_offline(true);
    })));
    let lines = resumed(&g);
    engram_graph::schema::set_constraint_batch_hook_for_test(None);
    table.set_offline(false);
    assert_eq!(lines.len(), 1, "the premise: the resume built one constraint: {lines:?}");
    assert!(
        lines[0].starts_with("`k_v` could not be built and is left building"),
        "a resumed build whose drop was refused was said to be something else: {lines:?}"
    );
    assert!(!lines[0].contains("was dropped"), "a constraint left building was said to be dropped: {lines:?}");
    assert_eq!(resumed(&g), vec!["`k_v` finished building".to_string()], "the next resume, its key back");
}

/// A CONSTRAINT LEFT BUILDING BY A REFUSED DROP IS BUILT ONCE ITS KEYS ARE
/// BACK, IN PROCESS (ledger L-2029). While the key is out the maintenance
/// step leaves it building and says nothing; once the key table answers it
/// builds it, so a start's resume finds nothing left to build, a duplicate
/// is refused by the built constraint, and the step forgets it.
#[test]
fn a_constraint_left_building_by_a_refused_drop_is_built_once_its_keys_are_back() {
    let dir = TmpDir::new("retry");
    let (g, ring, table) = sealed_graph(&dir);
    left_building(&g, &ring, &table);
    let said = retried(&g);
    assert!(said.is_empty(), "a build its keys still refuse was said to end: {said:?}");
    table.set_offline(false);
    let said = retried(&g);
    assert_eq!(
        said,
        vec!["`k_v` finished building".to_string()],
        "a constraint its refused drop left building was not built once its keys were back"
    );
    assert!(resumed(&g).is_empty(), "the constraint was left building for the next start");
    assert!(refuses_a_duplicate(&g), "the built constraint does not refuse a duplicate");
    assert!(retried(&g).is_empty(), "a built constraint was asked again");
}

/// A TICK BETWEEN A DECLARATION'S NOTE AND ITS CLAIM'S RELEASE LOSES NOTHING
/// (the re-review of ledger L-2029). A declaration whose failed build's drop
/// was refused notes the constraint left building while it still holds the
/// name's claim, which it lets go of only as it returns. A tick in between
/// forgot the note as it read the catalogue, found the name claimed and
/// passed it over, noting nothing: the constraint stayed building, enforced,
/// until the graph's next opening. Here the tick runs there, on a thread of
/// its own as the maintenance's does, the key back: the graph still notes
/// the constraint once the declaration returns, and the next tick builds it.
/// The premise, counted on the tick's thread: its pass read the catalogue
/// and passed the claimed name over. A tick whose view could not be had
/// says nothing and keeps the note as well, so without it the test held
/// with the fix taken out.
#[test]
fn a_tick_between_a_declarations_note_and_its_claims_release_loses_nothing() {
    let dir = TmpDir::new("between");
    let (g, ring, table) = sealed_graph(&dir);
    let (gone, offline) = (Arc::clone(&ring), Arc::clone(&table));
    engram_graph::schema::set_constraint_build_hook_for_test(Some(Box::new(move |_: &Graph| {
        gone.evict(Realm(7));
        offline.set_offline(true);
    })));
    let back = Arc::clone(&table);
    let said: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
    let heard = Arc::clone(&said);
    let passed: Arc<std::sync::Mutex<Option<u64>>> = Arc::default();
    let counted = Arc::clone(&passed);
    engram_graph::schema::set_constraint_left_building_hook_for_test(Some(Box::new(move |g: &Graph| {
        std::thread::scope(|s| {
            let tick = s.spawn(|| {
                back.set_offline(false);
                let (lines, t) = engram_observe::with_trace(|| retried(g));
                let over = t.counters().get(PASSED_OVER).copied().unwrap_or(0);
                (lines, over)
            });
            let (lines, over) = tick.join().expect("the tick");
            heard.lock().expect("lines").extend(lines);
            *counted.lock().expect("the count") = Some(over);
        });
    })));
    let (r, t) = engram_observe::with_trace(|| run(&g, "CREATE CONSTRAINT k_v FOR (n:K) REQUIRE n.v IS UNIQUE"));
    engram_graph::schema::set_constraint_build_hook_for_test(None);
    engram_graph::schema::set_constraint_left_building_hook_for_test(None);
    let failed = r.expect_err("the premise: the build failed").to_string();
    assert_eq!(
        t.counters().get("graph.constraint failed builds left to the next boot").copied(),
        Some(1),
        "the premise: the constraint was left building: {failed}"
    );
    assert_eq!(
        *passed.lock().expect("the count"),
        Some(1),
        "the premise: the tick ran between the note and the claim's release, read the catalogue, and passed the \
         claimed name over"
    );
    let said = said.lock().expect("lines").clone();
    assert!(said.is_empty(), "the tick built the name the declaration still held: {said:?}");
    assert!(
        g.has_constraints_left_building(),
        "a tick between the declaration's note and its claim's release lost the note: the constraint stays building"
    );
    assert_eq!(
        retried(&g),
        vec!["`k_v` finished building".to_string()],
        "the next tick did not build the constraint left building"
    );
    assert!(refuses_a_duplicate(&g), "the built constraint does not refuse a duplicate");
}

/// What `SHOW CONSTRAINTS` names.
fn constraint_names(g: &Graph) -> Vec<String> {
    run(g, "SHOW CONSTRAINTS YIELD name")
        .expect("SHOW CONSTRAINTS")
        .into_iter()
        .filter_map(|row| match row.first() {
            Some(Value::Str(name)) => Some(name.clone()),
            _ => None,
        })
        .collect()
}

/// THE MAINTENANCE'S RETRY DOES NOT BUILD A NAME A DECLARATION IS BUILDING
/// (the review of ledger L-2029). The retry picked a constraint up by its
/// name being one a refused drop left building and its row standing
/// `building`. A `DROP CONSTRAINT` and a `CREATE CONSTRAINT` of the name made
/// the new declaration's row that row, and a tick during its backfill ran a
/// second build beside it: the retry's finished first and declared it
/// built, and the declaration's next batch found the row no longer
/// building, failed as a build dropped under it, and dropped the
/// constraint the retry had just declared built. Here the tick lands
/// after the declaration's first batch: the constraint stands, built, and
/// refuses a duplicate.
#[test]
fn the_maintenances_retry_does_not_build_a_name_a_declaration_is_building() {
    let dir = TmpDir::new("race");
    let (g, ring, table) = sealed_graph(&dir);
    left_building(&g, &ring, &table);
    table.set_offline(false);
    run(&g, "DROP CONSTRAINT k_v").expect("the drop, its keys back");
    let said: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
    let heard = Arc::clone(&said);
    engram_graph::schema::set_constraint_batch_hook_for_test(Some(Box::new(move |g: &Graph, committed| {
        if committed == 1 {
            heard.lock().expect("lines").extend(g.retry_constraint_builds_left_building());
        }
    })));
    let made = run(&g, "CREATE CONSTRAINT k_v FOR (n:K) REQUIRE n.v IS UNIQUE");
    engram_graph::schema::set_constraint_batch_hook_for_test(None);
    let said = said.lock().expect("lines").clone();
    made.unwrap_or_else(|e| panic!("the declaration a tick landed in failed: {e}; the tick said {said:?}"));
    assert!(said.is_empty(), "the tick built the name the declaration was building: {said:?}");
    assert!(
        constraint_names(&g).contains(&"k_v".to_string()),
        "the constraint the declaration built was dropped by a second build beside it"
    );
    assert!(refuses_a_duplicate(&g), "the constraint does not refuse a duplicate");
    assert!(resumed(&g).is_empty(), "the constraint was left building");
}

/// A DECLARATION OF A NAME WHOSE CONSTRAINT WAS DROPPED UNDER ITS BUILD WAITS
/// FOR THAT BUILD TO END (the review of ledger L-2029). A `DROP CONSTRAINT`
/// that lands while a declaration's build runs ends that build at its next
/// batch; a `CREATE CONSTRAINT` of the name before then was declared beside
/// it, both builds ran, and whichever finished second dropped the
/// constraint the other had declared built. Here another session drops the
/// constraint after the build's first batch and declares it again: the
/// first build ends as one dropped under it, the second declaration builds
/// after it, and the constraint stands, built.
#[test]
fn a_declaration_of_a_name_whose_constraint_was_dropped_under_its_build_waits_for_that_build() {
    type Second = std::thread::JoinHandle<Result<(), String>>;
    let dir = TmpDir::new("wait");
    let (g, _ring, _table) = sealed_graph(&dir);
    let g = Arc::new(g);
    let second: Arc<std::sync::Mutex<Option<Second>>> = Arc::default();
    let (graph, slot) = (Arc::clone(&g), Arc::clone(&second));
    engram_graph::schema::set_constraint_batch_hook_for_test(Some(Box::new(move |_: &Graph, committed| {
        if committed != 1 {
            return;
        }
        let (dropped, said) = std::sync::mpsc::channel();
        let other = Arc::clone(&graph);
        *slot.lock().expect("the second") = Some(std::thread::spawn(move || {
            run(&other, "DROP CONSTRAINT k_v").expect("the drop");
            dropped.send(()).expect("say the drop committed");
            run(&other, "CREATE CONSTRAINT k_v FOR (n:K) REQUIRE n.v IS UNIQUE").map(|_| ()).map_err(|e| e.to_string())
        }));
        said.recv().expect("the drop committed");
        // Time for the second declaration to reach the name: unheld, it
        // declares and builds the constraint before this build's next batch.
        std::thread::sleep(std::time::Duration::from_millis(500));
    })));
    let first = run(&g, "CREATE CONSTRAINT k_v FOR (n:K) REQUIRE n.v IS UNIQUE");
    engram_graph::schema::set_constraint_batch_hook_for_test(None);
    let later = second.lock().expect("the second").take().expect("the second declaration ran").join().expect("joined");
    let first = first.expect_err("the build its constraint was dropped under ended").to_string();
    assert!(first.contains("was dropped while it was being built"), "the first build ended otherwise: {first}");
    later.unwrap_or_else(|e| panic!("the second declaration failed: {e}"));
    assert!(
        constraint_names(&g).contains(&"k_v".to_string()),
        "the second declaration's constraint was dropped by the first build ending beside it"
    );
    assert!(refuses_a_duplicate(&g), "the constraint does not refuse a duplicate");
    assert!(resumed(&g).is_empty(), "the constraint was left building");
}

/// A TENANT'S GRAPH LET GO OF AND OPENED AGAIN BUILDS WHAT WAS LEFT BUILDING
/// (the review of ledger L-2029). What a refused drop left building was
/// noted on the graph's instance, in memory, and an instance let go of —
/// a holder's trim, or a restart — took the note with it: the graph opened
/// again built nothing, its constraint enforced as building for good. Its
/// opening reads its catalogue now, as a server makes a graph ready, and the
/// maintenance's next ask builds it.
#[test]
fn a_graph_let_go_of_and_opened_again_builds_the_constraint_its_refused_drop_left_building() {
    let dir = TmpDir::new("reopen");
    let (g, ring, table) = sealed_graph(&dir);
    left_building(&g, &ring, &table);
    let store = g.shared_store();
    drop(g);
    table.set_offline(false);
    let again = Graph::new(store, Realm(7), Namespace(1));
    assert!(!again.has_constraints_left_building(), "the premise: a graph opened afresh notes nothing yet");
    let found = again.under_maintenance_view(|| again.note_constraints_left_building()).expect("its view");
    assert_eq!(found, 1, "the opening did not find the constraint left building");
    assert!(again.has_constraints_left_building(), "the opening did not note it");
    assert_eq!(
        retried(&again),
        vec!["`k_v` finished building".to_string()],
        "the graph opened again did not build the constraint left building"
    );
    assert!(!again.has_constraints_left_building(), "a graph with nothing left building still notes some");
    assert!(refuses_a_duplicate(&again), "the built constraint does not refuse a duplicate");
}

/// TWO LIVE INSTANCES OF ONE GRAPH BUILD A NAME ONE AT A TIME (ledger
/// L-2150). A graph the holder let go of while a pass still held it has
/// another instance of its coordinate opened beside it, over the same store
/// and catalogue; each instance kept its own registry of the builds in
/// flight, so a declaration on one did not wait for a build of the name on
/// the other. Here the drop and the declaration again run on a second
/// instance while the first instance's build is between its batches: the
/// first build ends as one dropped under it, the second declaration builds
/// after it, and the constraint stands, built, on both.
#[test]
fn two_instances_of_one_graph_build_a_name_one_at_a_time() {
    type Second = std::thread::JoinHandle<Result<(), String>>;
    let dir = TmpDir::new("twin");
    let (g, _ring, _table) = sealed_graph(&dir);
    let twin = Arc::new(Graph::new(g.shared_store(), Realm(7), Namespace(1)));
    let second: Arc<std::sync::Mutex<Option<Second>>> = Arc::default();
    let (graph, slot) = (Arc::clone(&twin), Arc::clone(&second));
    engram_graph::schema::set_constraint_batch_hook_for_test(Some(Box::new(move |_: &Graph, committed| {
        if committed != 1 {
            return;
        }
        let (dropped, said) = std::sync::mpsc::channel();
        let other = Arc::clone(&graph);
        *slot.lock().expect("the second") = Some(std::thread::spawn(move || {
            run(&other, "DROP CONSTRAINT k_v").expect("the drop, on the second instance");
            dropped.send(()).expect("say the drop committed");
            run(&other, "CREATE CONSTRAINT k_v FOR (n:K) REQUIRE n.v IS UNIQUE").map(|_| ()).map_err(|e| e.to_string())
        }));
        said.recv().expect("the drop committed");
        // Time for the second instance's declaration to reach the name:
        // unheld, it declares and builds the constraint before this build's
        // next batch.
        std::thread::sleep(std::time::Duration::from_millis(500));
    })));
    let first = run(&g, "CREATE CONSTRAINT k_v FOR (n:K) REQUIRE n.v IS UNIQUE");
    engram_graph::schema::set_constraint_batch_hook_for_test(None);
    let later = second.lock().expect("the second").take().expect("the second declaration ran").join().expect("joined");
    let first = first.expect_err("the build its constraint was dropped under ended").to_string();
    assert!(first.contains("was dropped while it was being built"), "the first build ended otherwise: {first}");
    later.unwrap_or_else(|e| panic!("the second instance's declaration failed: {e}"));
    for (which, on) in [("the first instance", &g), ("the second instance", &*twin)] {
        assert!(
            constraint_names(on).contains(&"k_v".to_string()),
            "{which}: the second declaration's constraint was dropped by the first build ending beside it"
        );
        assert!(refuses_a_duplicate(on), "{which}: the constraint does not refuse a duplicate");
    }
    assert!(resumed(&g).is_empty(), "the constraint was left building");
}
