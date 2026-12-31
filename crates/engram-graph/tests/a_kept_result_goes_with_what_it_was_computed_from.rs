#![allow(clippy::disallowed_methods)]
//! A kept result holds an order over what it was computed from, or the values
//! themselves, so its file goes when they do: an `ENCRYPT` of the property, a
//! shred of the realm, a `DROP NAMESPACE`. Each is let in at every step of the
//! writing, and none leaves a file, a temporary among them; and what a crash
//! leaves at any step is held against what is encrypted at the next start. A
//! session that may not read what a result was computed from hears of it no more
//! on disk than in memory, and changes nothing of it.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_any};
use engram_graph::{
    AccessScope, ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph, KeptStep, run_stmt,
    set_kept_result_hook_for_test, with_access,
};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

type Rows = Vec<Vec<Value>>;

const AT: (Realm, Namespace) = (Realm(5), Namespace(1));
const STEPS: [KeptStep; 4] = [KeptStep::Created, KeptStep::Written, KeptStep::Synced, KeptStep::Kept];

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let d = std::env::temp_dir().join(format!(
            "engram-kept-goes-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        Dir(d)
    }

    /// Every file of a kept result, temporaries among them.
    fn kept(&self) -> Vec<String> {
        let mut files: Vec<String> = std::fs::read_dir(&self.0)
            .expect("read dir")
            .flatten()
            .filter_map(|e| e.file_name().to_str().map(str::to_string))
            .filter(|n| n.contains("-kept-"))
            .collect();
        files.sort();
        files
    }

    /// What a power loss here would leave of the kept results.
    fn as_it_lies(&self) -> Dir {
        copy_of(&self.0)
    }
}

fn copy_of(dir: &Path) -> Dir {
    let copy = Dir::new("crash");
    for e in std::fs::read_dir(dir).expect("read dir").flatten() {
        if e.file_name().to_str().is_some_and(|n| n.contains("-kept-")) {
            std::fs::copy(e.path(), copy.0.join(e.file_name())).expect("copy");
        }
    }
    copy
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn sealed() -> (Store, Arc<AtRest>) {
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [3; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    ring.provision(AT.0, 1).expect("the tenant's key");
    let at_rest = AtRest::new(ring, Arc::new(|| 1));
    (Store::with_at_rest(Arc::clone(&at_rest)), at_rest)
}

fn run(g: &Graph, src: &str) -> Result<Rows, String> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).map(|r| r.rows).map_err(|e| e.to_string())
}

fn ok(g: &Graph, src: &str) -> Rows {
    run(g, src).unwrap_or_else(|e| panic!("`{src}`: {e}"))
}

/// A graph over `store` as a start makes it.
fn opened(store: &Store, dir: &Dir, encrypted: Option<ColumnCatalog>) -> Graph {
    let g = Graph::new(store.clone(), AT.0, AT.1);
    g.set_retrieval_dir(Some(dir.0.clone()));
    if let Some(catalog) = encrypted {
        g.set_columns(catalog).expect("columns");
    }
    g.sweep_orphan_sidecars();
    g
}

/// Three desks in a line, each loan with a `fee` and an open `w`.
fn desks(g: &Graph) {
    ok(g, "UNWIND range(0, 2) AS i CREATE (:Desk {k: i})");
    ok(
        g,
        "UNWIND range(1, 2) AS i MATCH (a:Desk {k: i - 1}), (b:Desk {k: i}) CREATE (a)-[:LENT {fee: 3.0 * i, w: 1.0 * i}]->(b)",
    );
}

fn encrypted(at_rest: &AtRest, names: &[&str]) -> ColumnCatalog {
    let mut catalog = ColumnCatalog::default();
    for name in names {
        let key = at_rest.ring().create_column_key(AT.0, 1).expect("a column key");
        let def = ColumnDef { mode: Mode::Randomized, keys: vec![key], audit_reads: false, state: ColumnPhase::Active };
        catalog.columns.insert(name.to_string(), def);
    }
    catalog
}

fn keep_by(property: &str, key: &str) -> String {
    format!(
        "CALL engram.algo.pageRank.mutate({{nodeLabels: ['Desk'], relationshipWeightProperty: '{property}', \
         mutateKey: '{key}', keep: true}}) YIELD nodeCount RETURN nodeCount"
    )
}

/// Kept from rows: whatever the statement could read, it may be computed from.
fn keep_rows(key: &str) -> String {
    format!(
        "MATCH (a:Desk)-[r:LENT]->(b:Desk) WITH collect({{source: id(a), target: id(b), weight: r.w}}) AS edges \
         CALL engram.algo.project({{name: 'lent', nodeLabels: ['Desk'], edges: edges}}) YIELD projection \
         CALL engram.algo.pageRank.mutate({{projection: projection, mutateKey: '{key}', keep: true}}) YIELD nodeCount \
         RETURN nodeCount"
    )
}

fn served(key: &str) -> String {
    format!("CALL engram.algo.result.stream({{mutateKey: '{key}'}}) YIELD nodeId, value RETURN nodeId, value ORDER BY nodeId")
}

fn gone(g: &Graph, dir: &Dir, what: &str) {
    assert_eq!(dir.kept(), Vec::<String>::new(), "{what}: the file outlived what it was computed from");
    let e = run(g, &served("ranks")).map(|rows| rows.len());
    assert!(e.as_ref().is_err_and(|e| e.contains("no cached result")), "{what}: the result is served: {e:?}");
}

/// An `ENCRYPT` of the property, at each step: whether the call names the
/// property or the result comes from rows its statement could have read it in.
/// A call that names it is refused by its name, once it had kept its result too.
#[test]
fn an_encrypt_at_any_step_leaves_no_file() {
    for (how, statement) in [("by name", keep_by("fee", "ranks")), ("from rows", keep_rows("ranks"))] {
        for step in STEPS {
            let what = format!("{how}, {step:?}");
            let (store, at_rest) = sealed();
            let dir = Dir::new("encrypt");
            let g = opened(&store, &dir, None);
            desks(&g);
            let catalog = encrypted(&at_rest, &["fee"]);
            set_kept_result_hook_for_test(step, Box::new(move |g: &Graph| g.set_columns(catalog).expect("encrypt")));
            let answer = run(&g, &statement);
            if how == "from rows" && step == KeptStep::Kept {
                assert_eq!(answer, Ok(vec![vec![Value::Int(3)]]), "{what}");
            } else {
                let says = if how == "by name" { "the encrypted property `fee`" } else { "not kept" };
                assert!(answer.as_ref().is_err_and(|e| e.contains(says)), "{what}: told that it stays: {answer:?}");
            }
            gone(&g, &dir, &what);
        }
    }
}

/// An `ENCRYPT` of another property leaves the result, on disk and in memory.
#[test]
fn an_encrypt_of_what_it_was_not_computed_from_leaves_it() {
    for step in STEPS {
        let (store, at_rest) = sealed();
        let dir = Dir::new("other");
        let g = opened(&store, &dir, None);
        desks(&g);
        let catalog = encrypted(&at_rest, &["fee"]);
        let after = catalog.clone();
        set_kept_result_hook_for_test(step, Box::new(move |g: &Graph| g.set_columns(catalog).expect("encrypt")));
        assert_eq!(run(&g, &keep_by("w", "ranks")), Ok(vec![vec![Value::Int(3)]]), "{step:?}");
        let ranks = ok(&g, &served("ranks"));
        assert_eq!(ok(&opened(&store, &dir, Some(after)), &served("ranks")), ranks, "{step:?}");
    }
}

/// A `DROP NAMESPACE`, in a store that seals nothing, and a shred in one that
/// does. The graph a session still holds keeps nothing after either.
#[test]
fn a_dropped_namespace_and_a_shredded_realm_leave_no_file() {
    for step in STEPS {
        let dir = Dir::new("drop");
        let store = Store::new();
        let g = Arc::new(opened(&store, &dir, None));
        desks(&g);
        let (held, from, at) = (Arc::clone(&g), store.clone(), dir.0.clone());
        set_kept_result_hook_for_test(
            step,
            Box::new(move |_: &Graph| {
                engram_graph::complete_namespace_drop(&from, Some(&at), AT.0, AT.1, &[held]);
            }),
        );
        let answer = run(&g, &keep_by("w", "ranks"));
        assert_eq!(answer.is_ok(), step == KeptStep::Kept, "{step:?}: {answer:?}");
        assert_eq!(dir.kept(), Vec::<String>::new(), "{step:?}: a dropped graph's result is on the disk");
        // A statement that began after the drop.
        assert!(run(&g, &keep_by("w", "later")).is_err(), "{step:?}: a dropped graph keeps a result");
        assert_eq!(dir.kept(), Vec::<String>::new(), "{step:?}: a dropped graph's result is on the disk");

        let dir = Dir::new("shred");
        let (store, at_rest) = sealed();
        let g = Arc::new(opened(&store, &dir, None));
        desks(&g);
        let (held, from, at) = (Arc::clone(&g), store.clone(), dir.0.clone());
        set_kept_result_hook_for_test(
            step,
            Box::new(move |_: &Graph| {
                at_rest.shred(AT.0).expect("shred");
                engram_graph::complete_realm_shred(&from, Some(&at), AT.0, &[held]);
            }),
        );
        let _ = run(&g, &keep_by("w", "ranks"));
        assert_eq!(dir.kept(), Vec::<String>::new(), "{step:?}: a shredded realm's result is on the disk");
    }
}

/// A drop is on the record and has not come to the graph's caches yet: what is
/// written meanwhile gets no name.
#[test]
fn a_graph_that_goes_keeps_nothing() {
    for step in [KeptStep::Created, KeptStep::Written, KeptStep::Synced] {
        let (store, dir) = (Store::new(), Dir::new("goes"));
        let g = opened(&store, &dir, None);
        desks(&g);
        let from = store.clone();
        set_kept_result_hook_for_test(
            step,
            Box::new(move |_: &Graph| {
                let _going = engram_graph::going::begins(&from, engram_graph::going::What::Graph(AT.0, AT.1));
            }),
        );
        let answer = run(&g, &keep_by("w", "ranks"));
        assert!(answer.is_err(), "{step:?}: a graph that goes keeps a result: {answer:?}");
        assert_eq!(dir.kept(), Vec::<String>::new(), "{step:?}: a graph that goes keeps a result on the disk");
    }
}

/// Another `mutate` under the key, at each step: one file, and what is served
/// is what the restart brings.
#[test]
fn two_writers_of_one_key_leave_one_whole_file() {
    for step in STEPS {
        for keep in ["true", "false"] {
            let dir = Dir::new("two");
            let store = Store::new();
            let g = opened(&store, &dir, None);
            desks(&g);
            let between = format!(
                "CALL engram.algo.degree.mutate({{nodeLabels: ['Desk'], mutateKey: 'ranks', keep: {keep}}}) YIELD nodeCount \
                 RETURN nodeCount"
            );
            set_kept_result_hook_for_test(step, Box::new(move |g: &Graph| drop(ok(g, &between))));
            ok(&g, &keep_by("w", "ranks"));
            let now = ok(&g, &served("ranks"));
            let restarted = opened(&store, &dir, None);
            if step == KeptStep::Kept && keep == "false" {
                gone(&restarted, &dir, "the later one was not asked to stay");
                continue;
            }
            assert_eq!(dir.kept().len(), 1, "{step:?}, keep {keep}: {:?}", dir.kept());
            assert_eq!(ok(&restarted, &served("ranks")), now, "{step:?}, keep {keep}");
        }
    }
}

/// The power goes at each step. The next start finds a whole file or none, and
/// deletes the rest; where the property was encrypted before it, it finds none.
#[test]
fn what_a_crash_leaves_is_held_against_what_is_encrypted_at_the_start() {
    for step in STEPS {
        let (store, at_rest) = sealed();
        let dir = Dir::new("power");
        let g = opened(&store, &dir, None);
        desks(&g);
        let left = Arc::new(std::sync::Mutex::new(None));
        let (from, into) = (dir.0.clone(), Arc::clone(&left));
        set_kept_result_hook_for_test(
            step,
            Box::new(move |_: &Graph| *into.lock().expect("lock") = Some(copy_of(&from))),
        );
        ok(&g, &keep_by("fee", "ranks"));
        let ranks = ok(&g, &served("ranks"));
        let left = left.lock().expect("lock").take().expect("the hook ran");
        assert_eq!(left.kept().len(), 1, "the premise, {step:?}: something lies there");
        let again = left.as_it_lies();

        let g = opened(&store, &left, None);
        if step == KeptStep::Kept {
            assert_eq!(ok(&g, &served("ranks")), ranks);
        } else {
            gone(&g, &left, &format!("{step:?}: a file without its name"));
        }
        let g = opened(&store, &again, Some(encrypted(&at_rest, &["fee"])));
        gone(&g, &again, &format!("{step:?}: encrypted before the start"));
    }
}

/// The graph is told what is encrypted before it is told where its files lie,
/// so no `ENCRYPT` finds the file: the first look at it does.
#[test]
fn a_start_asks_what_is_encrypted_now() {
    let (store, at_rest) = sealed();
    let dir = Dir::new("told");
    let g = opened(&store, &dir, None);
    desks(&g);
    ok(&g, &keep_by("fee", "ranks"));
    let first = Graph::new(store.clone(), AT.0, AT.1);
    first.set_columns(encrypted(&at_rest, &["fee"])).expect("columns");
    first.set_retrieval_dir(Some(dir.0.clone()));
    assert_eq!(first.sweep_orphan_sidecars(), 1, "a start left a result of what is encrypted");
    gone(&first, &dir, "a start");
}

/// A file that can't be read once, as a graph with an encrypted property opens, is
/// there at the next opening; an `ENCRYPT` that can't read it takes it.
#[test]
#[cfg(unix)]
fn a_file_an_opening_could_not_read_is_there_for_the_next() {
    let (store, at_rest) = sealed();
    let (dir, aside) = (Dir::new("unread"), Dir::new("aside"));
    let g = opened(&store, &dir, None);
    desks(&g);
    ok(&g, &keep_by("w", "ranks"));
    let ranks = ok(&g, &served("ranks"));
    let (file, away) = (dir.0.join(dir.kept().remove(0)), aside.0.join("away"));
    let catalog = encrypted(&at_rest, &["fee"]);
    let at_opening = || {
        let g = Graph::new(store.clone(), AT.0, AT.1);
        g.set_retrieval_dir(Some(dir.0.clone()));
        g.set_columns_at_opening(catalog.clone()).expect("columns");
        g.sweep_orphan_sidecars();
        g
    };
    // In its place what opens and can't be read: a way to a directory.
    let unreadable = || {
        std::fs::rename(&file, &away).expect("aside");
        std::os::unix::fs::symlink(&dir.0, &file).expect("a link");
    };
    unreadable();
    let e = run(&at_opening(), &served("ranks")).expect_err("it can't be read");
    assert!(e.contains("no cached result"), "{e}");
    assert!(std::fs::symlink_metadata(&file).is_ok(), "an opening deleted a file it could not read");
    std::fs::remove_file(&file).expect("the link");
    std::fs::rename(&away, &file).expect("back");
    let g = at_opening();
    assert_eq!(ok(&g, &served("ranks")), ranks, "readable again, it is not served");

    unreadable();
    let g = at_opening();
    let mut more = catalog.clone();
    more.columns.extend(encrypted(&at_rest, &["grade"]).columns);
    g.set_columns(more).expect("encrypted");
    assert!(std::fs::symlink_metadata(&file).is_err(), "an ENCRYPT left a file nobody can say what it holds of");
}

/// Rows of a statement that could open an encrypted property are never kept, in
/// so many words; those of one that could not are.
#[test]
fn rows_that_could_be_decrypted_are_not_kept() {
    let (store, at_rest) = sealed();
    let dir = Dir::new("rows");
    let g = opened(&store, &dir, Some(encrypted(&at_rest, &["fee"])));
    ok(&g, "CREATE (:Desk)-[:LENT {w: 1.0}]->(:Desk)");
    let grants = |decrypt: &[&str]| ColumnGrants {
        decrypt: decrypt.iter().map(|s| s.to_string()).collect(),
        search: BTreeSet::new(),
    };
    let as_session = |grants: &ColumnGrants, src: &str| g.with_columns(grants, || run(&g, src)).expect("keys").0;
    match as_session(&grants(&["fee"]), &keep_rows("ranks")) {
        Err(e) => assert!(e.contains("could open an encrypted property"), "{e}"),
        Ok(rows) => panic!("a result of rows that could be decrypted was kept: {rows:?}"),
    }
    assert!(dir.kept().is_empty(), "{:?}", dir.kept());
    assert_eq!(as_session(&grants(&[]), &keep_rows("ranks")), Ok(vec![vec![Value::Int(2)]]));
    assert_eq!(dir.kept().len(), 1);
    // A session with DECRYPT may be served what one without it computed.
    assert!(as_session(&grants(&["fee"]), &served("ranks")).is_ok());
}

/// After a restart the result lies on disk alone, and a session that may not
/// read what it was computed from is the first to ask.
#[test]
fn a_session_that_is_not_served_it_hears_of_it_nowhere_and_changes_nothing() {
    let (store, dir) = (Store::new(), Dir::new("hidden"));
    let g = opened(&store, &dir, None);
    desks(&g);
    ok(&g, &keep_by("fee", "ranks"));
    let ranks = ok(&g, &served("ranks"));
    let denied = Arc::new(AccessScope { denied_props: ["fee".to_string()].into(), ..AccessScope::default() });
    let plain = "CALL engram.algo.degree.mutate({nodeLabels: ['Desk'], mutateKey: 'ranks'}) YIELD mutateKey, nodeCount \
                 RETURN mutateKey, nodeCount";
    let kept = plain.replace("'ranks'}", "'ranks', keep: true}");
    let list = "CALL engram.algo.result.list() YIELD mutateKey RETURN mutateKey";
    let drop = "CALL engram.algo.result.drop({mutateKey: 'ranks'}) YIELD dropped RETURN dropped";
    let read = served("ranks");
    for first in [list, drop, plain, kept.as_str(), read.as_str()] {
        let g = opened(&store, &dir, None);
        let ask = |src: &str| with_access(Some(Arc::clone(&denied)), || run(&g, src));
        let _ = ask(first);
        assert_eq!(ask(list), Ok(Vec::new()), "after `{first}`");
        assert_eq!(ask(drop), Ok(vec![vec![Value::Bool(false)]]), "after `{first}`");
        for own in [plain, kept.as_str()] {
            // Word for word what a key nobody holds answers.
            assert_eq!(ask(own), Ok(vec![vec![Value::Str("ranks".into()), Value::Int(3)]]), "after `{first}`");
        }
        let missing = ask(&served("nobodys")).expect_err("none").replace("nobodys", "ranks");
        assert_eq!(ask(&served("ranks")), Err(missing), "after `{first}`");
        assert_eq!(run(&g, &served("ranks")).as_ref(), Ok(&ranks), "after `{first}`: a result it may not read was changed");
        assert_eq!(dir.kept().len(), 1);
    }
    assert_eq!(ok(&opened(&store, &dir, None), &served("ranks")), ranks);
}

/// What a store that seals nothing wrote, put beside one that seals.
#[test]
fn a_file_in_the_clear_is_deleted_by_a_store_that_seals() {
    let (clear, dir) = (Store::new(), Dir::new("clear"));
    let g = opened(&clear, &dir, None);
    desks(&g);
    ok(&g, &keep_by("w", "ranks"));
    assert_eq!(dir.kept().len(), 1);
    let (store, _) = sealed();
    let g = opened(&store, &dir, None);
    desks(&g);
    gone(&g, &dir, "in the clear");
}
