//! A POINT AS A PROPERTY, of a node and of a relationship, by itself and in a list: what was
//! written is what is read, from memory and from a directory opened again; what is asked of it is
//! answered the same with every kind of index and with none; it breaks a uniqueness constraint
//! where it is there twice; and in an encrypted column it is sealed.
#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{PointValue, Srid, Value, parse_any, parse_statement};
use engram_graph::{ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph, run_query, run_stmt};
use engram_key::{KeyPrefix, Namespace, Partition, Realm};
use engram_store::paged::BlockCache;
use engram_store::{AtRest, Store};

type Rows = Vec<Vec<Value>>;

fn p(srid: Srid, c: &[f64]) -> Value {
    Value::Point(PointValue::new(srid, c).expect("a point"))
}

fn list(items: Vec<Value>) -> Value {
    Value::List(items.into())
}

fn params(named: &[(&str, Value)]) -> BTreeMap<String, Value> {
    named.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()
}

fn ask(g: &Graph, src: &str, named: &[(&str, Value)]) -> Result<Rows, String> {
    let s = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &s, params(named)).map(|r| r.rows).map_err(|e| e.to_string())
}

fn run(g: &Graph, src: &str, named: &[(&str, Value)]) -> Rows {
    ask(g, src, named).unwrap_or_else(|e| panic!("run `{src}`: {e}"))
}

struct TmpDir(PathBuf);

impl TmpDir {
    fn new() -> TmpDir {
        let dir = std::env::temp_dir().join(format!("engram-points-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        TmpDir(dir)
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn open(dir: &Path) -> (Store, Arc<BlockCache>) {
    Store::open_paged_dir_with_wal(dir, 1 << 20, &dir.join("engram.wal")).expect("open the paged directory")
}

fn on(store: &Store) -> Graph {
    Graph::new(store.clone(), Realm(1), Namespace(1))
}

/// Every way of writing one, and every way of reading it back.
#[test]
fn what_was_written_is_what_is_read_in_memory_and_after_a_restart() {
    let (earth, plane) = (p(Srid::Wgs84, &[12.5, 55.25]), p(Srid::Cartesian, &[-1.0, 0.0]));
    let (high, space) = (p(Srid::Wgs84In3d, &[1.0, 2.0, 3.0]), p(Srid::CartesianIn3d, &[1.0, 2.0, 1e300]));
    let named = [("earth", earth.clone()), ("plane", plane.clone()), ("high", high.clone()), ("space", space.clone())];
    let dates = "[date('2026-01-02'), date('2026-01-03')]";
    let write = |g: &Graph| {
        run(g, "CREATE (:Place {k: 1, at: $earth, name: 'one'})", &named);
        run(g, "CREATE (n:Place {k: 2}) SET n.at = $plane, n.name = 'two'", &named);
        run(g, "CREATE (n:Place {k: 3, at: 'no point yet'}) SET n += {at: $high, name: 'three'}", &named);
        run(g, "MERGE (n:Place {k: 4, at: $space}) ON CREATE SET n.name = 'four'", &named);
        run(g, "MERGE (n:Place {k: 4, at: $space}) ON MATCH SET n.found = true", &named);
        run(g, &format!("CREATE (:Lists {{at: [$earth, $earth], dates: {dates}, numbers: [12.5, 55.25], none: []}})"), &named);
        run(g, "MATCH (a:Place {k: 1}), (b:Place {k: 2}) CREATE (a)-[:NEAR {at: $plane, name: 'near'}]->(b)", &named);
        // A write beside it leaves it what it is.
        run(g, "MATCH (n:Place) SET n.seen = n.k", &named);
    };
    let read = |g: &Graph, when: &str| {
        let all = [&earth, &plane, &high, &space];
        let each: Rows = all.iter().map(|v| vec![(*v).clone()]).collect();
        assert_eq!(run(g, "MATCH (n:Place) RETURN n.at AS at ORDER BY n.k", &[]), each, "{when}");
        assert_eq!(run(g, "MATCH (n:Place) WITH n ORDER BY n.k RETURN properties(n).at AS at", &[]), each, "{when}");
        for (row, v) in run(g, "MATCH (n:Place) RETURN n ORDER BY n.k", &[]).iter().zip(all) {
            let Value::Node { props, .. } = &row[0] else { panic!("{when}: {row:?}") };
            assert_eq!(props.get("at"), Some(v), "{when}");
            assert!(props.contains_key("name") && props.contains_key("seen"), "{when}: what stands beside a point is lost: {props:?}");
        }
        for (k, v) in (1..).zip(all) {
            let found = run(g, "MATCH (n:Place) WHERE n.at = $v RETURN n.k AS k", &[("v", v.clone())]);
            assert_eq!(found, [vec![Value::Int(k)]], "{when}: {v:?}");
        }
        assert_eq!(run(g, "MATCH (n:Place {k: 4}) RETURN n.found AS f", &[]), [vec![Value::Bool(true)]], "{when}: MERGE found none");
        let near = "MATCH ()-[r:NEAR]->() RETURN r.at AS at, r.name AS name, r.at.x AS x";
        assert_eq!(run(g, near, &[]), [vec![plane.clone(), Value::Str("near".into()), Value::Float(-1.0)]], "{when}");
        let lists = "MATCH (n:Lists) RETURN n.at AS at, n.numbers AS numbers, valueType(n.dates) AS dates, n.none AS none";
        let is = [
            list(vec![earth.clone(), earth.clone()]),
            list(vec![Value::Float(12.5), Value::Float(55.25)]),
            Value::Str("LIST<DATE NOT NULL> NOT NULL".into()),
            list(Vec::new()),
        ];
        assert_eq!(run(g, lists, &[]), [is.to_vec()], "{when}: two numbers are no point, and a point no two numbers");
        let near = "MATCH (n:Place) WHERE point.distance(n.at, $earth) < 1 RETURN n.k AS k";
        assert_eq!(run(g, near, &named), [vec![Value::Int(1)]], "{when}");
    };
    let g = on(&Store::new());
    write(&g);
    read(&g, "in memory");

    let dir = TmpDir::new();
    {
        let (store, cache) = open(&dir.0);
        let g = on(&store);
        write(&g);
        store.seal();
        let (_, upto) = store.spill_sealed_into_reporting(&dir.0, &cache).expect("spill");
        read(&g, "sealed");
        if let Some(upto) = upto {
            store.checkpoint_wal(upto).expect("checkpoint the log");
        }
        store.sync_pending().expect("durable");
    }
    let (store, _cache) = open(&dir.0);
    read(&on(&store), "opened again");
}

/// A thousand places, a tenth of them the same point, some with no point and some with a value of
/// another kind there.
fn places(g: &Graph) {
    run(
        g,
        "UNWIND range(1, 1000) AS i CREATE (:Place {k: i, kind: 'k' + toString(i % 7), at: CASE \
         WHEN i % 10 = 0 THEN point({x: 0, y: 0}) \
         WHEN i % 97 = 0 THEN null \
         WHEN i % 89 = 0 THEN 'a place' \
         WHEN i % 83 = 0 THEN [0.0, 0.0] \
         WHEN i % 5 = 1 THEN point({longitude: i % 90, latitude: i % 80}) \
         ELSE point({x: i, y: -i}) END})",
        &[],
    );
}

/// EVERY KIND OF INDEX OVER POINTS AGAINST NONE: one that leaves them out answers no question for
/// them. What asks for a point is held first to the places that were written there, reckoned here
/// and by no graph; and none is a graph that seeks nothing by an index it makes for itself.
#[test]
fn an_index_over_points_loses_none_of_them() {
    let origin = p(Srid::Cartesian, &[0.0, 0.0]);
    let two = p(Srid::Cartesian, &[2.0, -2.0]);
    let earth = p(Srid::Wgs84, &[1.0, 1.0]);
    let named = [
        ("origin", origin.clone()),
        ("two", two.clone()),
        ("some", list(vec![two.clone(), earth.clone(), Value::Str("a place".into()), p(Srid::Cartesian, &[0.5, 0.5])])),
        ("numbers", list(vec![Value::Float(0.0), Value::Float(0.0)])),
    ];
    let questions = [
        "MATCH (n:Place) WHERE n.at = $origin RETURN n.k AS k ORDER BY k",
        "MATCH (n:Place {at: $two}) RETURN n.k AS k ORDER BY k",
        "MATCH (n:Place) WHERE n.at IN $some RETURN n.k AS k ORDER BY k",
        "MATCH (n:Place) WHERE n.at = $numbers RETURN n.k AS k ORDER BY k",
        "MATCH (n:Place) WHERE n.at = $origin AND n.kind = 'k3' RETURN n.k AS k ORDER BY k",
        "MATCH (n:Place {kind: 'k3', at: $origin}) RETURN n.k AS k ORDER BY k",
        "MATCH (n:Place) WHERE n.at IS NOT NULL RETURN count(n) AS n",
        "MATCH (n:Place) WHERE n.at IS NULL RETURN n.k AS k ORDER BY k",
        "MATCH (n:Place) WHERE n.at > $origin RETURN n.k AS k ORDER BY k",
        "MATCH (n:Place) WHERE n.at >= 'a' RETURN n.k AS k ORDER BY k",
        "MATCH (n:Place) WHERE n.at STARTS WITH 'a' RETURN n.k AS k ORDER BY k",
        "MATCH (n:Place) RETURN n.k AS k ORDER BY n.at, k LIMIT 25",
        "MATCH (n:Place) RETURN n.k AS k ORDER BY n.at DESC, k LIMIT 25",
        "MATCH (n:Place) WHERE n.kind = 'k3' AND n.at IS NOT NULL RETURN n.k AS k ORDER BY n.at DESC LIMIT 25",
        "MATCH (n:Place) RETURN count(DISTINCT n.at) AS n, min(n.at) AS lo, max(n.at) AS hi",
        // Of what is a point: asked of a list or a text, it is an error.
        "MATCH (n:Place) WHERE n.at IS :: POINT AND point.withinBBox(n.at, point({x: 0, y: -9}), point({x: 9, y: 0})) \
         RETURN n.k AS k ORDER BY k",
        "UNWIND $some AS s MATCH (n:Place) WHERE n.at = s RETURN n.k AS k ORDER BY k",
    ];
    let indexes = [
        "CREATE INDEX i FOR (n:Place) ON (n.at)",
        "CREATE INDEX i FOR (n:Place) ON (n.kind, n.at)",
        "CREATE INDEX i FOR (n:Place) ON (n.at, n.kind)",
        "CREATE TEXT INDEX i FOR (n:Place) ON (n.at)",
        "CREATE FULLTEXT INDEX i FOR (n:Place) ON EACH [n.at]",
        "CREATE VECTOR INDEX i FOR (n:Place) ON (n.at) OPTIONS {indexConfig: {`vector.dimensions`: 2, `vector.similarity_function`: 'cosine'}}",
    ];
    // Moved after the index was built: a point where there was none, another, and none where there was one.
    let moves = [
        "MATCH (n:Place {k: 97}) SET n.at = $two",
        "MATCH (n:Place {k: 10}) SET n.at = 'a place'",
        "MATCH (n:Place {k: 20}) SET n.at = $two",
        "MATCH (n:Place {k: 30}) REMOVE n.at",
        "CREATE (:Place {k: 1001, kind: 'k3', at: $origin})",
        "MERGE (n:Place {at: $two}) SET n.merged = true",
    ];
    let asked = |g: &Graph| -> Vec<Rows> { questions.iter().map(|q| run(g, q, &named)).collect() };
    // Each tenth is at the origin, and after the moves one more and three fewer.
    let tenths = || (1..=100i64).map(|i| i * 10);
    let there = |ks: Vec<i64>| -> Rows { ks.into_iter().map(|k| vec![Value::Int(k)]).collect() };
    let by_hand = [
        (questions[0], there(tenths().collect()), there(tenths().skip(3).chain([1001]).collect())),
        (questions[1], there(vec![2]), there(vec![2, 20, 97])),
        (questions[4], there(tenths().filter(|k| k % 7 == 3).collect()), there(tenths().skip(3).filter(|k| k % 7 == 3).chain([1001]).collect())),
    ];
    for index in indexes {
        let g = on(&Store::new());
        run(&g, index, &named);
        places(&g);
        // Twice: the first may build what the second is answered from.
        for _ in 0..2 {
            for (q, is, _) in &by_hand {
                assert_eq!(run(&g, q, &named), *is, "`{index}`, built: not the places at that point: {q}");
            }
        }
        moves.iter().for_each(|m| drop(run(&g, m, &named)));
        for (q, _, is) in &by_hand {
            assert_eq!(run(&g, q, &named), *is, "`{index}`, moved: not the places at that point: {q}");
        }
    }
    let plain = on(&Store::new());
    plain.set_property_seek(false);
    places(&plain);
    let before = asked(&plain);
    moves.iter().for_each(|m| drop(run(&plain, m, &named)));
    let after = asked(&plain);
    assert_eq!(before[0].len(), 100, "the premise");
    assert_ne!(before, after, "the premise");
    for index in indexes {
        for page in [false, true] {
            let g = on(&Store::new());
            g.set_index_order_page(page);
            run(&g, index, &named);
            places(&g);
            for (when, is) in [("built", &before), ("moved", &after)] {
                // Twice: the first may build what the second is answered from.
                for _ in 0..2 {
                    for (q, (got, is)) in questions.iter().zip(asked(&g).iter().zip(is)) {
                        assert_eq!(got, is, "`{index}`, {when}: another answer than without it: {q}");
                    }
                }
                if when == "built" {
                    moves.iter().for_each(|m| drop(run(&g, m, &named)));
                }
            }
        }
    }
}

#[test]
fn a_point_that_is_there_twice_breaks_a_uniqueness_constraint() {
    let here = [("p", p(Srid::Cartesian, &[1.0, 2.0])), ("earth", p(Srid::Wgs84, &[1.0, 2.0]))];
    for (declare, write, found) in [
        ("CREATE CONSTRAINT c FOR (n:Place) REQUIRE n.at IS UNIQUE", "CREATE (:Place {at: $p})", "MATCH (n:Place {at: $p}) RETURN count(n) AS n"),
        (
            "CREATE CONSTRAINT c FOR ()-[r:NEAR]-() REQUIRE r.at IS UNIQUE",
            "CREATE (:Place)-[:NEAR {at: $p}]->(:Place)",
            "MATCH ()-[r:NEAR {at: $p}]->() RETURN count(r) AS n",
        ),
    ] {
        let g = on(&Store::new());
        run(&g, declare, &[]);
        run(&g, write, &here);
        let again = ask(&g, write, &here).expect_err("a point is there twice under a uniqueness constraint");
        assert!(!again.contains("1.0"), "the refusal tells a coordinate: {again}");
        run(&g, &write.replace("$p", "$earth"), &here);
        assert_eq!(run(&g, found, &here), [vec![Value::Int(1)]], "{declare}");
        // And over points that are there already.
        let g = on(&Store::new());
        run(&g, write, &here);
        run(&g, write, &here);
        assert!(ask(&g, declare, &[]).is_err(), "declared over a point that is there twice: {declare}");
    }
    // One that must be there is, where it is a point.
    let g = on(&Store::new());
    run(&g, "CREATE CONSTRAINT c FOR (n:Place) REQUIRE n.at IS NOT NULL", &[]);
    run(&g, "CREATE (:Place {at: $p})", &here);
    assert!(ask(&g, "CREATE (:Place {name: 'nowhere'})", &here).is_err(), "the premise");
}

#[test]
fn an_encrypted_point_is_sealed_and_found_by_its_equal_alone() {
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    let store = Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1)));
    let g = Graph::new(store.clone(), Realm(7), Namespace(1));
    ring.provision(Realm(7), 1).expect("tenant key");
    let key = ring.create_column_key(Realm(7), 1).expect("column key");
    let mut cat = ColumnCatalog::default();
    let def = ColumnDef { mode: Mode::Searchable, keys: vec![key], audit_reads: false, state: ColumnPhase::Active };
    cat.columns.insert("at".to_string(), def);
    g.set_columns(cat).expect("columns");
    let home = [("home", p(Srid::Wgs84, &[12.5, 0.0])), ("minus", p(Srid::Wgs84, &[12.5, -0.0]))];
    let ask = |decrypt: bool, src: &str| -> Result<Rows, String> {
        let named = |on: bool| if on { std::iter::once("at".to_string()).collect() } else { Default::default() };
        let grants = ColumnGrants { decrypt: named(decrypt), search: named(true) };
        let q = parse_statement(src).unwrap_or_else(|e| panic!("{src}: {e}"));
        g.with_columns(&grants, || run_query(&g, &q, params(&home))).expect("keys").0.map(|r| r.rows).map_err(|e| e.to_string())
    };
    ask(true, "CREATE (:Place {k: 1, at: $home, open: point({x: 77.125, y: 0})})").expect("written");
    // No row holds its number, not the node's and not that of the index it is sought by.
    let rows: Vec<u8> = [engram_key::Kind::NODE, engram_key::Kind::PROTECTED_INDEX_ENTRY, engram_key::Kind::INDEX_ENTRY]
        .into_iter()
        .flat_map(|kind| store.scan(&KeyPrefix { realm: Realm(7), namespace: Namespace(1), kind, partition: Partition(0) }))
        .flat_map(|(k, v)| k.into_iter().chain(v))
        .collect();
    let held = |n: f64| [n.to_le_bytes(), n.to_be_bytes()].iter().any(|bytes| rows.windows(8).any(|w| w == bytes));
    assert!(held(77.125), "the control: a point that is not encrypted is found");
    assert!(!held(12.5), "an encrypted point's number is in the store in the clear");
    assert_eq!(ask(true, "MATCH (n:Place) RETURN n.at AS at").expect("read"), [vec![home[0].1.clone()]]);
    for v in ["$home", "$minus"] {
        let found = ask(false, &format!("MATCH (n:Place {{at: {v}}}) RETURN n.k AS k")).expect("sought");
        assert_eq!(found, [vec![Value::Int(1)]], "an equal point is not found: {v}");
    }
    for q in ["MATCH (n:Place) RETURN n.at AS at", "MATCH (n:Place) RETURN n.at.x AS x", "MATCH (n:Place) RETURN point.distance(n.at, $home) AS d"] {
        ask(true, q).unwrap_or_else(|e| panic!("this shows nothing, refused to one who may read it: {q}: {e}"));
        assert!(ask(false, q).is_err(), "answered to one who may not read it: {q}");
    }
    let whole = ask(false, "MATCH (n:Place) RETURN n").expect("read");
    let Value::Node { props, .. } = &whole[0][0] else { panic!("{whole:?}") };
    assert!(!props.contains_key("at"), "{props:?}");
}

/// `src` run in a transaction of its own, on a thread of its own, and not committed.
fn begun(g: &Graph, src: &str, named: &[(&str, Value)]) -> Result<engram_graph::GraphTxn, String> {
    std::thread::scope(|s| {
        s.spawn(|| {
            let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
            let (txn, r) = g.with_txn(g.open_txn(), || run_query(g, &q, params(named)));
            match r {
                Ok(_) => Ok(txn),
                Err(e) => {
                    g.rollback_owned(txn);
                    Err(e.to_string())
                }
            }
        })
        .join()
        .expect("the session")
    })
}

/// TWO SESSIONS WRITE ONE POINT UNDER A UNIQUENESS CONSTRAINT, neither seeing the other's, on a
/// node and on a relationship: one stays, whichever commits first. A point has a marker, which
/// both write; nothing walks the population for it.
#[test]
fn two_sessions_that_write_one_point_leave_one_of_it() {
    let here = [("p", p(Srid::Wgs84, &[12.5, 0.0])), ("again", p(Srid::Wgs84, &[372.5, -0.0])), ("other", p(Srid::Cartesian, &[12.5, 0.0]))];
    for (declare, write, count) in [
        ("CREATE CONSTRAINT c FOR (n:Place) REQUIRE n.at IS UNIQUE", "CREATE (:Place {at: $p})", "MATCH (n:Place) RETURN count(n) AS n"),
        (
            "CREATE CONSTRAINT c FOR ()-[r:NEAR]-() REQUIRE r.at IS UNIQUE",
            "CREATE (:Place)-[:NEAR {at: $p}]->(:Place)",
            "MATCH ()-[r:NEAR]->() RETURN count(r) AS n",
        ),
    ] {
        for first in [0, 1] {
            let g = on(&Store::new());
            run(&g, declare, &[]);
            let mut both = vec![begun(&g, write, &here).expect("begun"), begun(&g, &write.replace("$p", "$again"), &here).expect("begun")];
            let (one, two) = (both.remove(first), both.remove(0));
            g.commit_owned(one).expect("the first of the two");
            assert!(g.commit_owned(two).is_err(), "a point is there twice under a uniqueness constraint: {declare}");
            assert!(ask(&g, write, &here).is_err(), "a point is there twice, run again: {declare}");
            assert_eq!(run(&g, count, &[]), [vec![Value::Int(1)]], "{declare}");
            assert_eq!(g.verify_constraint_markers().expect("looked through"), Vec::<String>::new(), "{declare}");
        }
        // Two that differ, in their system alone, do not wait for each other.
        let g = on(&Store::new());
        run(&g, declare, &[]);
        let (one, two) = (begun(&g, write, &here).expect("begun"), begun(&g, &write.replace("$p", "$other"), &here).expect("begun"));
        g.commit_owned(one).expect("one point");
        g.commit_owned(two).expect("another point");
        assert_eq!(run(&g, count, &[]), [vec![Value::Int(2)]], "{declare}");
    }
}

/// A ROW THAT CANNOT BE READ REFUSES A COMMIT ONCE for each time it is changed, and not for ever.
/// Run again, a statement takes a snapshot past it: one that finds what it asks for by an index,
/// declared or one the graph made for it, never reads the row, and commits; one that reads the
/// row's value is told of it by its name.
#[test]
fn a_row_that_cannot_be_read_is_a_conflict_once() {
    for by_an_index in [true, false] {
        let store = Store::new();
        let g = on(&store);
        g.set_precision_locking(true);
        run(&g, "UNWIND range(1, 1000) AS i CREATE (:Place {k: i, at: i + 100000})", &[]);
        // A sum is under no index, so every row is read for it.
        let asks = if by_an_index {
            "CREATE (:Seen) WITH 1 AS one MATCH (n:Place {at: 7}) RETURN n.k AS k"
        } else {
            "CREATE (:Seen) WITH 1 AS one MATCH (n:Place) WHERE n.at + 1 = 8 RETURN n.k AS k"
        };
        if by_an_index {
            run(&g, "CREATE INDEX place_at FOR (n:Place) ON (n.at)", &[]);
            // Asked of twice: held from here on.
            for _ in 0..2 {
                run(&g, "MATCH (n:Place {at: 7}) RETURN n.k AS k", &[]);
            }
        }
        let first = begun(&g, asks, &[]).expect("begun");
        // Another commits one of the rows with a mark behind a list that this version does not know.
        let nodes = KeyPrefix { realm: Realm(1), namespace: Namespace(1), kind: engram_key::Kind::NODE, partition: Partition(0) };
        let was = engram_graph::encode_prop(&Value::Int(100_500)).expect("encoded");
        let row = |(key, record): (Vec<u8>, Vec<u8>)| {
            let mut rec = engram_store::Record::decode(&record).ok()?;
            let of = rec.iter().find(|(_, v)| *v == was.as_slice()).map(|(p, _)| p)?;
            rec.set(of, vec![0x08, 5, 0, 0, 0, 0, 0, 0, 0, 0x90]);
            Some((key, rec.encode()))
        };
        let (key, record) = store.scan(&nodes).into_iter().find_map(row).expect("the node's record");
        store.put(&nodes, &key, engram_store::StoredValue::Plain(record)).expect("put");
        assert!(g.commit_owned(first).is_err(), "a row that cannot be read is no conflict (by an index: {by_an_index})");
        // Opened anew: the row was put beside the graph, which keeps no column of before it.
        let g = on(&store);
        g.set_precision_locking(true);
        if by_an_index {
            for _ in 0..2 {
                let _ = ask(&g, "MATCH (n:Place {at: 7}) RETURN n.k AS k", &[]);
            }
        }
        for again in 0..2 {
            match begun(&g, asks, &[]) {
                Ok(txn) => {
                    assert!(by_an_index, "run again ({again}), it was answered over a value nobody can read");
                    g.commit_owned(txn).unwrap_or_else(|e| panic!("run again ({again}), it is refused again: {e}"));
                }
                Err(said) => {
                    assert!(!by_an_index, "run again ({again}), it read the row: {said}");
                    assert!(said.contains("property at") && said.contains("newer version"), "run again ({again}): {said}");
                }
            }
        }
    }
}

/// HANDED OVER IN A MAP AND IN ROWS, as a client's parameter holds them.
#[test]
fn a_point_in_a_parameters_map_is_stored_as_one() {
    let (a, b) = (p(Srid::Wgs84In3d, &[1.0, 2.0, 3.0]), p(Srid::Cartesian, &[4.0, 5.0]));
    let map = |k: i64, at: &Value| Value::Map(params(&[("k", Value::Int(k)), ("at", at.clone()), ("path", list(vec![at.clone(), at.clone()]))]));
    let named = [("map", map(1, &a)), ("rows", list(vec![map(2, &b), map(3, &a)]))];
    let g = on(&Store::new());
    run(&g, "CREATE (n:Place) SET n = $map", &named);
    run(&g, "CREATE (n:Place {k: 0}) SET n += $map", &named);
    run(&g, "UNWIND $rows AS row CREATE (n:Place) SET n += row", &named);
    run(&g, "UNWIND $rows AS row CREATE (:Place {k: row.k + 10, at: row.at, path: row.path})", &named);
    let is: Rows = [(1, &a), (1, &a), (2, &b), (3, &a), (12, &b), (13, &a)]
        .into_iter()
        .map(|(k, at)| vec![Value::Int(k), at.clone(), list(vec![at.clone(), at.clone()])])
        .collect();
    assert_eq!(run(&g, "MATCH (n:Place) RETURN n.k AS k, n.at AS at, n.path AS path ORDER BY k", &[]), is);
    let found = "MATCH (n:Place) WHERE n.at = $map.at RETURN count(n) AS n";
    assert_eq!(run(&g, found, &named), [vec![Value::Int(4)]]);
}
