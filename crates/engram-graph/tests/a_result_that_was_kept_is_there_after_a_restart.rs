//! `mutate` with `keep: true` writes its result beside the graph's segments, and
//! a graph opened over them serves it: every kind of result with the values it
//! had, its `asOf` null, since the commits it was counted in are another run's.
//! Nothing is written without the key. What is kept is bounded for each identity
//! by number, and for the graph by the results' size; it may go from memory and
//! is read again, and a file that is not whole, or not its own, is never served.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;

use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_any};
use engram_graph::embed::{EmbedCaller, with_embed_caller};
use engram_graph::{Graph, RECLAIM_HOT_EPOCHS, RECLAIM_SMALL_FLOOR, ReclaimRung, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

type Rows = Vec<Vec<Value>>;

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        use std::sync::atomic::AtomicU64;
        static N: AtomicU64 = AtomicU64::new(0);
        let d = std::env::temp_dir().join(format!(
            "engram-kept-result-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        Dir(d)
    }

    /// The kept results' files, temporaries among them.
    fn kept(&self) -> Vec<PathBuf> {
        let mut files: Vec<PathBuf> = std::fs::read_dir(&self.0)
            .expect("read dir")
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.contains("-kept-")))
            .collect();
        files.sort();
        files
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run(g: &Graph, src: &str) -> Result<Rows, String> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).map(|r| r.rows).map_err(|e| e.to_string())
}

fn ok(g: &Graph, src: &str) -> Rows {
    run(g, src).unwrap_or_else(|e| panic!("`{src}`: {e}"))
}

fn refused(g: &Graph, src: &str) -> String {
    match run(g, src) {
        Err(e) => e,
        Ok(rows) => panic!("`{src}` was answered: {rows:?}"),
    }
}

/// The graph over `store` as a start makes it: nothing of an earlier one in
/// memory, and its directory swept before it serves.
fn opened(store: &Store, dir: &Dir) -> Graph {
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    g.set_retrieval_dir(Some(dir.0.clone()));
    g.sweep_orphan_sidecars();
    g
}

const NODES: i64 = 40;

/// Forty stops in a line, every third with a way to the first, and one stop no
/// way reaches.
fn stops(g: &Graph) {
    ok(g, &format!("UNWIND range(0, {}) AS i CREATE (:Stop {{k: i}})", NODES - 1));
    ok(
        g,
        &format!(
            "UNWIND range(1, {}) AS i MATCH (a:Stop {{k: i - 1}}), (b:Stop {{k: i}}) CREATE (a)-[:WAY {{w: 0.5 * i}}]->(b)",
            NODES - 2
        ),
    );
    ok(g, "MATCH (a:Stop), (b:Stop {k: 0}) WHERE a.k % 3 = 0 AND a.k > 0 CREATE (a)-[:WAY {w: 2.0}]->(b)");
}

fn mutate(algorithm: &str, key: &str, more: &str) -> String {
    format!("CALL engram.algo.{algorithm}.mutate({{nodeLabels: ['Stop'], mutateKey: '{key}'{more}}}) YIELD nodeCount RETURN nodeCount")
}

fn served(key: &str) -> String {
    format!("CALL engram.algo.result.stream({{mutateKey: '{key}'}}) YIELD nodeId, value RETURN nodeId, value ORDER BY nodeId")
}

const LISTED: &str = "CALL engram.algo.result.list() YIELD mutateKey, algorithm, asOf, nodeCount, bytes, stale, kept \
                      RETURN mutateKey, algorithm, asOf, nodeCount, bytes, stale, kept ORDER BY mutateKey";

const PAIRS: &str = "CALL engram.algo.result.pairs({mutateKey: 'alike'}) YIELD node1, node2, similarity \
                     RETURN node1, node2, similarity ORDER BY node1, similarity DESC, node2";

/// A sealed store on disk, closed and opened again: each kind of value comes
/// back as it was, and nothing of it lies in the clear.
#[test]
fn every_kind_of_result_comes_back_as_it_was() {
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [9; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    let sealed = AtRest::new(ring, Arc::new(|| 1));
    let dir = Dir::new("kinds");
    let open = || {
        Store::open_paged_dir_with_wal_with(&dir.0, 8 << 20, &dir.0.join("engram.wal"), Some(Arc::clone(&sealed)))
            .expect("opened")
            .0
    };
    let kinds = [
        ("pageRank", "a_score", ""),
        ("wcc", "a_community", ""),
        ("degree", "a_count", ""),
        ("sssp", "a_distance", ", relationshipWeightProperty: 'w', sourceNode: SOURCE"),
        ("bfs", "a_depth", ", sourceNode: SOURCE"),
    ];
    let store = open();
    let g = opened(&store, &dir);
    stops(&g);
    let source = match ok(&g, "MATCH (s:Stop {k: 0}) RETURN id(s)")[0][0] {
        Value::Int(id) => id.to_string(),
        ref other => panic!("{other:?}"),
    };
    for (algorithm, key, more) in kinds {
        ok(&g, &mutate(algorithm, key, &format!("{}, keep: true", more.replace("SOURCE", &source))));
    }
    ok(&g, &mutate("nodeSimilarity", "alike", ", keep: true"));
    ok(&g, &mutate("degree", "not_asked_to_stay", ""));
    let before: Vec<Rows> = kinds.iter().map(|(_, key, _)| ok(&g, &served(key))).collect();
    let pairs = ok(&g, PAIRS);
    assert!(pairs.len() > 10, "the premise: some stops are alike: {pairs:?}");
    assert!(before[3].iter().any(|r| r[1] == Value::Null), "the premise: a stop no way reaches");
    let listed = ok(&g, LISTED);
    assert_eq!(listed.len(), 7);
    assert_eq!(dir.kept().len(), 6, "a file for each that was asked to stay: {:?}", dir.kept());
    for file in dir.kept() {
        let bytes = std::fs::read(&file).expect("read");
        assert!(!bytes.windows(9).any(|w| w == b"community"), "a key lies in the clear in {file:?}");
    }
    drop((g, store));

    let store = open();
    let g = opened(&store, &dir);
    assert_eq!(dir.kept().len(), 6, "a start's sweep took a result that was kept: {:?}", dir.kept());
    let after = ok(&g, LISTED);
    assert_eq!(after.len(), 6, "{after:?}");
    for row in &after {
        assert_eq!((&row[2], &row[5], &row[6]), (&Value::Null, &Value::Bool(true), &Value::Bool(true)), "{row:?}");
        let was = listed.iter().find(|r| r[0] == row[0]).expect("listed before");
        assert_eq!((&row[1], &row[3], &row[4]), (&was[1], &was[3], &was[4]), "{row:?}");
    }
    for ((_, key, _), before) in kinds.iter().zip(&before) {
        assert_eq!(&ok(&g, &served(key)), before, "`{key}` is not what it was");
    }
    assert_eq!(ok(&g, PAIRS), pairs);
    let as_of = "CALL engram.algo.result.stream({mutateKey: 'a_count'}) YIELD asOf RETURN DISTINCT asOf";
    assert_eq!(ok(&g, as_of), vec![vec![Value::Null]], "the commits of another run are no `asOf`");
    let e = refused(&g, &served("not_asked_to_stay"));
    assert!(e.contains("no cached result under `not_asked_to_stay`") && e.contains("`keep: true`"), "{e}");
}

#[test]
fn what_takes_a_results_place_takes_its_file() {
    let (store, dir) = (Store::new(), Dir::new("place"));
    let g = opened(&store, &dir);
    stops(&g);
    ok(&g, &mutate("degree", "way", ", keep: false"));
    assert!(dir.kept().is_empty(), "nothing is written unasked: {:?}", dir.kept());
    ok(&g, &mutate("degree", "way", ", keep: true"));
    ok(&g, &mutate("pageRank", "way", ", keep: true"));
    assert_eq!(dir.kept().len(), 1, "one key, one file");
    let ranks = ok(&g, &served("way"));
    assert_eq!(ok(&opened(&store, &dir), &served("way")), ranks, "the later of the two");

    // Published again and not asked to stay.
    ok(&g, &mutate("degree", "way", ""));
    assert_ne!(ok(&g, &served("way")), ranks);
    let again = opened(&store, &dir);
    if let Ok(rows) = run(&again, &served("way")) {
        panic!("a result that was overwritten came back with the restart: {} rows", rows.len());
    }

    ok(&g, &mutate("degree", "way", ", keep: true"));
    let g = opened(&store, &dir);
    let drop = "CALL engram.algo.result.drop({mutateKey: 'way'}) YIELD dropped RETURN dropped";
    assert_eq!(ok(&g, drop), vec![vec![Value::Bool(true)]], "one that lies on disk alone is dropped");
    assert_eq!(ok(&g, drop), vec![vec![Value::Bool(false)]]);
    assert!(dir.kept().is_empty(), "{:?}", dir.kept());
}

/// Too large for the results' size: refused, with the result under its key, in
/// memory and on disk, as it was.
#[test]
fn a_mutate_that_is_refused_leaves_the_file() {
    let (store, dir) = (Store::new(), Dir::new("refused"));
    let g = opened(&store, &dir);
    stops(&g);
    ok(&g, &mutate("degree", "way", ", keep: true"));
    let degrees = ok(&g, &served("way"));
    g.set_algo_cache_bytes(8);
    for more in ["", ", keep: true"] {
        let e = refused(&g, &mutate("pageRank", "way", more));
        assert!(e.contains("ENGRAM_ALGO_CACHE_BYTES"), "{e}");
        assert_eq!(dir.kept().len(), 1, "a refused `mutate` deleted the file{more}");
    }
    assert_eq!(ok(&g, &served("way")), degrees);
    assert_eq!(ok(&opened(&store, &dir), &served("way")), degrees, "after a restart");
}

/// What a key and its names take is counted too: nothing else bounds them.
#[test]
fn a_kept_results_names_count_towards_the_size() {
    let (store, dir) = (Store::new(), Dir::new("names"));
    let g = opened(&store, &dir);
    ok(&g, "CREATE (:Stop)-[:WAY]->(:Stop)");
    g.set_algo_cache_bytes(1_000);
    let e = refused(&g, &mutate("degree", &"k".repeat(1_000), ", keep: true"));
    assert!(e.contains("past ENGRAM_ALGO_CACHE_BYTES"), "{e}");
    assert!(dir.kept().is_empty());
    ok(&g, &mutate("degree", "k", ", keep: true"));
}

#[test]
fn keep_is_refused_where_nothing_could_stay() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    stops(&g);
    let e = refused(&g, &mutate("degree", "way", ", keep: true"));
    assert!(e.contains("`keep` writes a result beside the database's files, and this graph has none"), "{e}");
    let e = refused(&g, &mutate("degree", "way", ", keep: 1"));
    assert!(e.contains("`keep` must be true or false"), "{e}");
    let e = refused(&g, "CALL engram.algo.degree.stream({keep: true}) YIELD nodeId RETURN nodeId");
    assert!(e.contains("`keep` is `mutate`'s"), "{e}");
    let dir = Dir::new("written");
    let g = opened(&Store::new(), &dir);
    stops(&g);
    g.begin_txn().expect("begin");
    ok(&g, "CREATE (:Stop {k: -1})");
    let e = refused(&g, &mutate("degree", "way", ", keep: true"));
    assert!(e.contains("cannot run in a transaction that has written"), "{e}");
    g.rollback_txn();
    assert!(dir.kept().is_empty(), "{:?}", dir.kept());
}

/// Room for two results in memory, sixteen bytes a stop.
#[test]
fn a_kept_result_makes_room_before_one_that_would_be_lost() {
    let (store, dir) = (Store::new(), Dir::new("room"));
    let g = opened(&store, &dir);
    stops(&g);
    g.set_algo_cache_bytes(40 * NODES as usize);
    ok(&g, &mutate("degree", "kept_1", ", keep: true"));
    let degrees = ok(&g, &served("kept_1"));
    ok(&g, &mutate("degree", "plain_1", ""));
    ok(&g, &mutate("degree", "kept_2", ", keep: true"));
    let all = |keys: &[&str]| {
        for key in keys {
            assert_eq!(ok(&g, &served(key)), degrees, "`{key}`");
        }
    };
    // Each read of one kept lets go of the other, and of no other.
    all(&["kept_1", "kept_2", "kept_1", "plain_1"]);
    ok(&g, &mutate("degree", "plain_2", ""));
    // No room left but what would be lost: read, and not held.
    all(&["kept_1", "kept_2", "plain_1", "plain_2"]);
    let kept = ok(&g, "CALL engram.algo.result.list() YIELD mutateKey, kept RETURN mutateKey, kept ORDER BY mutateKey");
    let expected: Rows = [("kept_1", true), ("kept_2", true), ("plain_1", false), ("plain_2", false)]
        .into_iter()
        .map(|(key, kept)| vec![Value::Str(key.into()), Value::Bool(kept)])
        .collect();
    assert_eq!(kept, expected);
}

/// The reclaim takes from memory what a file gives again, and nothing else.
#[test]
fn the_reclaim_takes_a_kept_result_and_leaves_one_that_would_be_lost() {
    let (store, dir) = (Store::new(), Dir::new("reclaim"));
    let g = opened(&store, &dir);
    stops(&g);
    let was = (RECLAIM_SMALL_FLOOR.swap(1, Relaxed), RECLAIM_HOT_EPOCHS.swap(0, Relaxed));
    ok(&g, &mutate("degree", "kept", ", keep: true"));
    ok(&g, &mutate("degree", "plain", ""));
    let each = 16 * NODES as usize;
    let report = g.memory_report();
    let held = (report.algo_results, report.algo_result_bytes);
    let may = g.reclaimable().columns;
    g.reclaim(ReclaimRung::Columns, u64::MAX);
    let report = g.memory_report();
    let left = (report.algo_results, report.algo_result_bytes);
    RECLAIM_SMALL_FLOOR.store(was.0, Relaxed);
    RECLAIM_HOT_EPOCHS.store(was.1, Relaxed);
    assert_eq!(held, (2, 2 * each), "the memory line is told of both");
    assert!(may >= each as u64, "{may}");
    assert_eq!(left, (1, each), "the reclaim took a result only its algorithm gives again, or left the one a file does");
    assert_eq!(ok(&g, &served("kept")), ok(&g, &served("plain")), "both are served as before");
}

#[test]
fn what_is_kept_is_bounded_for_each_identity_and_for_the_graph() {
    let (store, dir) = (Store::new(), Dir::new("bounds"));
    let g = opened(&store, &dir);
    ok(&g, "CREATE (:Stop)-[:WAY]->(:Stop)");
    let by = |who: &str, src: &str| {
        let caller = EmbedCaller { principal: Some(who.into()), realm: 1, namespace: 1, connection: 1 };
        with_embed_caller(Some(Arc::new(caller)), || run(&g, src))
    };
    let keep = |key: &str| mutate("degree", key, ", keep: true");
    for i in 0..64 {
        by("one@here", &keep(&format!("mine_{i}"))).expect("within the number");
    }
    match by("one@here", &keep("one_more")) {
        Err(e) => assert!(e.contains("you keep 64 results of this graph"), "{e}"),
        Ok(rows) => panic!("one identity kept a sixty-fifth result: {rows:?}"),
    }
    assert!(by("one@here", &mutate("degree", "one_more", "")).is_ok(), "in memory it is answered");
    assert!(by("one@here", &keep("mine_7")).is_ok(), "one in the place of its own is no more than before");
    assert!(by("another@here", &keep("theirs")).is_ok(), "another's are its own");
    // Counted from the files after a start too.
    let g = opened(&store, &dir);
    let caller = EmbedCaller { principal: Some("one@here".into()), realm: 1, namespace: 1, connection: 2 };
    let e = with_embed_caller(Some(Arc::new(caller)), || refused(&g, &keep("one_more")));
    assert!(e.contains("you keep 64 results"), "{e}");

    // The sum holds results the asking session may not be served: the refusal
    // says the limit's name and no number.
    g.set_algo_cache_bytes(100);
    let e = refused(&g, &keep("past_the_size"));
    assert!(e.contains("past ENGRAM_ALGO_CACHE_BYTES"), "{e}");
    assert!(!e.chars().any(|c| c.is_ascii_digit()), "a number is told: {e}");
}

/// Cut short, changed, under another key's name, or in another namespace: never
/// served, and gone with the next start.
#[test]
fn a_file_that_is_not_its_own_is_not_served() {
    let (store, dir) = (Store::new(), Dir::new("damage"));
    let g = opened(&store, &dir);
    stops(&g);
    ok(&g, &mutate("degree", "way", ", keep: true"));
    let file = dir.kept().remove(0);
    let bytes = std::fs::read(&file).expect("read");
    ok(&g, &mutate("degree", "other", ", keep: true"));
    let other = dir.kept().into_iter().find(|f| *f != file).expect("the other's");
    let flipped = {
        let mut b = bytes.clone();
        let mid = b.len() / 2;
        b[mid] ^= 0x10;
        b
    };
    for (what, key, at, put) in [
        ("cut short", "way", &file, bytes[..bytes.len() - 9].to_vec()),
        ("under another key's name", "other", &other, bytes.clone()),
    ] {
        std::fs::write(at, put).expect("damage");
        let g = opened(&store, &dir);
        assert!(!at.exists(), "{what}: a start left it");
        let e = refused(&g, &served(key));
        assert!(e.contains(&format!("no cached result under `{key}`")), "{what}: {e}");
    }
    // A record past the first: found as its values are read, and deleted then.
    std::fs::write(&file, flipped).expect("damage");
    let g = opened(&store, &dir);
    let e = refused(&g, &served("way"));
    assert!(e.contains("no cached result under `way`"), "{e}");
    assert!(!file.exists(), "a result that could not be read is left");

    // In another namespace.
    let name = file.file_name().and_then(|n| n.to_str()).expect("a name");
    let moved = dir.0.join(name.replace("0000000100000001", "0000000100000002"));
    std::fs::write(&moved, &bytes).expect("moved");
    let g = Graph::new(store.clone(), Realm(1), Namespace(2));
    g.set_retrieval_dir(Some(dir.0.clone()));
    let e = refused(&g, &served("way"));
    assert!(e.contains("no cached result under `way`"), "{e}");
    assert!(!moved.exists(), "another graph's result is left");
}
