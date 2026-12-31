//! A BOOLEAN, A DURATION, A POINT AND A LIST ARE SOUGHT BY A DECLARED INDEX, by `=` and by IN,
//! with the answer the label gives without one. They have no order an index keeps, and no
//! comparison is answered from one. An index that left such a value out is not asked for one,
//! and a property under an encrypted column has none.
#![allow(clippy::disallowed_methods)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_any};
use engram_graph::{ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, IndexKey, RangeIndex, Store};

type Rows = Vec<Vec<Value>>;
type Counts = BTreeMap<String, u64>;

const TOOK: &str = "graph.index equality probe took a value with no order";
const LEFT_ONE_OUT: &str = "graph.index equality probe of a value with no order declined: the index left a value out";
const BUILT: &str = "graph.range index builds";
const SERVED: &str = "graph.range index served from disk, scoped to its label";

/// Values of the four kinds, several of them one value written two ways, beside others an index
/// files elsewhere.
const VALUES: [&str; 26] = [
    "true",
    "false",
    "duration('P1M')",
    "duration('P30D')",
    "duration('PT36H')",
    "duration('P1DT12H')",
    "point({x: 1, y: 2})",
    "point({x: 1.0, y: 2.0})",
    "point({x: 1, y: 2, z: 0})",
    "point({longitude: 1, latitude: 2})",
    "[]",
    "[1, 2]",
    "[1.0, 2.0]",
    "[2, 1]",
    "[0.0]",
    "[-0.0]",
    "[9007199254740993]",
    "[9007199254740992.0]",
    "['a', 'b']",
    "['ab']",
    "[true]",
    "[date('2026-01-01')]",
    "[datetime('2026-03-29T03:00:00+02:00[Europe/Paris]')]",
    "[datetime('2026-03-29T03:00:00+02:00')]",
    "'true'",
    "1",
];

fn ask(g: &Graph, src: &str) -> Result<Rows, String> {
    let s = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &s, BTreeMap::new()).map(|r| r.rows).map_err(|e| e.to_string())
}

fn run(g: &Graph, src: &str) -> Rows {
    ask(g, src).unwrap_or_else(|e| panic!("run `{src}`: {e}"))
}

fn count(c: &Counts, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// `src` by the index, held to the answer without one; what was counted on the way.
fn held(g: &Graph, src: &str, when: &str) -> (Rows, Counts) {
    g.set_property_seek(false);
    let is = run(g, src);
    g.set_property_seek(true);
    let (got, c) = engram_observe::with_counters(|| run(g, src));
    assert_eq!(got, is, "{when}: the index answers otherwise than the label: `{src}`");
    (is, c)
}

/// A thousand lamps: each of the values above held by two, and the rest a number of their own.
fn lamps(g: &Graph) {
    run(g, "UNWIND range(1, 1000) AS i CREATE (:Lamp {k: i, set: 10000 + i})");
    for (i, v) in VALUES.iter().chain(&VALUES).enumerate() {
        run(g, &format!("MATCH (l:Lamp {{k: {}}}) SET l.set = {v}", 11 * i + 1));
    }
}

fn declared() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "CREATE INDEX lamp_set FOR (l:Lamp) ON (l.set)");
    lamps(&g);
    g
}

/// Every question over every value: how often one was sought.
fn ask_all(g: &Graph, when: &str) -> u64 {
    let mut took = 0;
    let mut one = |src: String| {
        let (rows, c) = held(g, &src, when);
        took += count(&c, TOOK);
        rows.len()
    };
    let rows = "RETURN l.k AS k ORDER BY k";
    for v in VALUES {
        assert!(one(format!("MATCH (l:Lamp) WHERE l.set = {v} {rows}")) > 0, "the premise: {v} is held");
        one(format!("MATCH (l:Lamp {{set: {v}}}) {rows}"));
        one(format!("MATCH (l:Lamp) WHERE l.set = {v} RETURN count(l) AS n"));
        one(format!("MATCH (l:Lamp) WHERE l.set IN [{v}, 'x', 10004] {rows}"));
        one(format!("MATCH (l:Lamp) WHERE l.set IN [{v}, null] {rows}"));
        one(format!("MATCH (l:Lamp) WHERE l.set <> {v} RETURN count(l) AS n"));
        for op in ["<", "<=", ">", ">="] {
            one(format!("MATCH (l:Lamp) WHERE l.set {op} {v} {rows}"));
        }
    }
    // Under no key, and equal to nothing or to nothing here.
    for v in ["[0.0 / 0.0]", "[1, null]", "range(1, 256)", "range(1, 257)", "null", "0.0 / 0.0"] {
        one(format!("MATCH (l:Lamp) WHERE l.set = {v} {rows}"));
    }
    one(format!("UNWIND [{}] AS v MATCH (l:Lamp) WHERE l.set = v {rows}", VALUES[..6].join(", ")));
    took
}

#[test]
fn a_value_with_no_order_is_found_by_its_index_as_the_label_has_it() {
    let g = declared();
    assert!(ask_all(&g, "built") > 0, "no such value was sought by the index");
    for w in [
        "MATCH (l:Lamp {k: 1}) SET l.set = false",
        "MATCH (l:Lamp {k: 12}) SET l.set = 'false'",
        "MATCH (l:Lamp {k: 23}) REMOVE l.set",
        "MATCH (l:Lamp {k: 34}) DELETE l",
        "MATCH (l:Lamp {k: 2}) SET l.set = [1, 2.0]",
        "MATCH (l:Lamp) WHERE l.set = [2, 1] SET l.set = [1, 2]",
        "MATCH (l:Lamp {k: 3}) SET l.set = [2, 1]",
        "CREATE (:Lamp {k: 1001, set: duration('P1M')})",
        "CREATE (:Lamp {k: 1002, set: duration('P30D')})",
    ] {
        run(&g, w);
    }
    assert!(ask_all(&g, "moved") > 0);
    // What its own transaction wrote is found in it, and is gone when it is.
    let on = "MATCH (l:Lamp) WHERE l.set = true RETURN l.k AS k ORDER BY k";
    let before = run(&g, on);
    let (txn, ()) = g.with_txn(g.open_txn(), || {
        run(&g, "MATCH (l:Lamp {k: 500}) SET l.set = true");
        assert_eq!(held(&g, on, "in its transaction").0.len(), before.len() + 1, "its own write is not found");
        run(&g, "MATCH (l:Lamp {k: 500}) SET l.set = [true]");
        assert_eq!(held(&g, on, "in its transaction").0, before);
    });
    g.rollback_owned(txn);
    assert_eq!(held(&g, on, "after it was undone").0, before);
    // One left out sends the seeks of its property to the label, and the answers stay.
    run(&g, "MATCH (l:Lamp {k: 4}) SET l.set = range(1, 257)");
    assert_eq!(ask_all(&g, "with one left out"), 0, "an index that left a value out was asked for one");
    assert_eq!(held(&g, "MATCH (l:Lamp) WHERE l.set = range(1, 257) RETURN l.k AS k", "with one left out").0, [vec![Value::Int(4)]]);
}

/// NO INDEX IS BUILT OF ITSELF for such a value, as one is for a number or a string.
#[test]
fn no_index_is_built_for_a_boolean_that_none_is_declared_on() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    lamps(&g);
    for v in ["true", "[1, 2]", "duration('P1M')", "point({x: 1, y: 2})"] {
        for src in [
            format!("MATCH (l:Lamp) WHERE l.set = {v} RETURN l.k AS k ORDER BY k"),
            format!("MATCH (l:Lamp {{set: {v}}}) RETURN l.k AS k ORDER BY k"),
            format!("MATCH (l:Lamp) WHERE l.set IN [{v}] RETURN l.k AS k ORDER BY k"),
        ] {
            let (_, c) = held(&g, &src, "undeclared");
            assert_eq!(count(&c, BUILT), 0, "an index was built for a value of which half the label may hold one: `{src}`");
        }
    }
}

/// A temp dir that removes itself.
struct TmpDir(PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        let p = std::env::temp_dir().join(format!("engram-unordered-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("mkdir");
        TmpDir(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The parts of the sealed set a file in the clear names, as its writer is given them.
fn parts_of(file: &[u8]) -> Vec<(u64, u64)> {
    let rest = file.strip_prefix(b"ENGRIDYP").expect("a file in the clear");
    let eight = |at: usize| u64::from_le_bytes(rest[at..at + 8].try_into().expect("eight bytes"));
    let n = u32::from_le_bytes(rest[8..12].try_into().expect("the count")) as usize;
    (0..n).map(|i| (eight(12 + 16 * i), eight(20 + 16 * i))).collect()
}

/// AN INDEX FROM A FILE WRITTEN BEFORE SUCH VALUES HAD A KEY lacks them and says that it left
/// some out: it is not asked for one, whatever is written since. It answers for a number as ever.
/// The same with the file written today is the control.
#[test]
fn an_index_that_left_such_values_out_is_not_asked_for_one() {
    for older in [false, true] {
        let dir = TmpDir::new(if older { "older" } else { "today" });
        let wal = dir.path().join("engram.wal");
        let at = (Realm(1), Namespace(1));
        {
            let (store, cache) = Store::open_paged_dir_with_wal(dir.path(), 1 << 20, &wal).expect("opened");
            let g = Graph::new(store.clone(), at.0, at.1);
            run(&g, "CREATE INDEX lamp_set FOR (l:Lamp) ON (l.set)");
            lamps(&g);
            store.seal();
            let (_, upto) = store.spill_sealed_into_reporting(dir.path(), &cache).expect("spill");
            assert_eq!(g.persist_indexes_behind(dir.path()).expect("persist"), 1, "the premise: its file is written");
            if older {
                let index = g.range_index_for_test("set", Some("Lamp")).expect("the declared index");
                let [(label, token)] = engram_store::scoped_index_sidecars(dir.path(), at.0, at.1)[..] else {
                    panic!("not one file");
                };
                let file = dir.path().join(engram_store::scoped_index_sidecar_name(at.0, at.1, label, token));
                let parts = parts_of(&std::fs::read(&file).expect("the file"));
                let (left_out, kept): (Vec<_>, Vec<_>) = index
                    .live_entries()
                    .map(|(k, b)| (k.clone(), b.to_vec()))
                    .partition(|(k, _)| matches!(k, IndexKey::Unordered(_)));
                assert!(left_out.len() > 40, "the premise: {}", left_out.len());
                let as_before = RangeIndex::from_entries(index.def().clone(), index.as_of(), kept, left_out.len() as u64);
                Store::write_scoped_index_sidecar(dir.path(), at.0, at.1, label, token, &as_before, &parts, None, &store.bulk_write())
                    .expect("written");
            }
            if let Some(upto) = upto {
                store.checkpoint_wal(upto).expect("checkpoint the log");
            }
            store.sync_pending().expect("durable");
        }
        let (store, _cache) = Store::open_paged_dir_with_wal(dir.path(), 1 << 20, &wal).expect("opened again");
        let g = Graph::new(store, at.0, at.1);
        let (_, c) = held(&g, "MATCH (l:Lamp) WHERE l.set = 10004 RETURN l.k AS k", "a number");
        assert_eq!((count(&c, SERVED), count(&c, BUILT)), (1, 0), "the premise: the file is read: {c:?}");
        let on = "MATCH (l:Lamp) WHERE l.set = true RETURN l.k AS k ORDER BY k";
        let (rows, c) = held(&g, on, "opened again");
        assert_eq!((rows.len(), count(&c, TOOK) > 0, count(&c, LEFT_ONE_OUT) > 0), (2, !older, older), "{c:?}");
        // One is given, one is taken from a node the index does not have it of.
        run(&g, "MATCH (l:Lamp {k: 700}) SET l.set = true");
        run(&g, "MATCH (l:Lamp {k: 1}) SET l.set = 5");
        let (rows, c) = held(&g, on, "written since");
        assert_eq!((rows.len(), count(&c, TOOK) > 0, count(&c, BUILT)), (2, !older, 0), "{c:?}");
        assert_eq!(ask_all(&g, "written since") > 0, !older, "an index that left values out was asked for one");
    }
}

/// NO SUCH KEY OF A PROPERTY UNDER AN ENCRYPTED COLUMN, in a file, in an index or in what a write
/// tells one: built before the property was encrypted, written before and since. The other
/// property of the same nodes is the control.
#[test]
fn an_encrypted_property_has_no_such_key_in_any_file() {
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    let at = (Realm(1), Namespace(1));
    ring.provision(at.0, 1).expect("tenant key");
    let sealed = AtRest::new(Arc::clone(&ring), Arc::new(|| 1));
    let dir = TmpDir::new("encrypted");
    let (store, cache) = Store::open_paged_dir_with_wal_with(dir.path(), 1 << 20, &dir.path().join("engram.wal"), Some(sealed)).expect("opened");
    let g = Graph::new(store.clone(), at.0, at.1);
    run(&g, "CREATE INDEX lamp_open FOR (l:Lamp) ON (l.open)");
    let write = |from: i64| {
        let kinds = "CASE i % 4 WHEN 0 THEN true WHEN 1 THEN [i, 2] WHEN 2 THEN duration({days: i}) ELSE point({x: i, y: 0}) END";
        format!("UNWIND range({from}, {from} + 599) AS i WITH i, {kinds} AS v CREATE (:Lamp {{k: i, open: v, shut: v}})")
    };
    run(&g, &write(0));
    let told = |g: &Graph| g.prop_log_entries_for_test("shut").map_or(0, |(_, keyed)| keyed);
    assert_eq!(g.range_index_len_for_test("shut", Some("Lamp")), Some(600), "the premise: an index over it was built");
    run(&g, "MATCH (l:Lamp {k: 4}) SET l.shut = false");
    assert!(told(&g) > 0, "the premise: a write tells the index its key");

    let key = ring.create_column_key(at.0, 1).expect("column key");
    let shut = ColumnDef { mode: Mode::Randomized, keys: vec![key], audit_reads: false, state: ColumnPhase::Active };
    let mut columns = ColumnCatalog::default();
    columns.columns.insert("shut".to_string(), shut);
    g.set_columns(columns).expect("encrypted");
    let names = BTreeSet::from(["shut".to_string()]);
    let all = ColumnGrants { decrypt: names.clone(), search: names };
    let reader = |src: &str| g.with_columns(&all, || run(&g, src)).expect("keys").0;
    reader(&write(600));
    reader("MATCH (l:Lamp {k: 5}) SET l.shut = true, l.open = true");

    store.seal();
    store.spill_sealed_into_reporting(dir.path(), &cache).expect("spill");
    assert_eq!(g.persist_indexes_behind(dir.path()).expect("persist"), 1, "the control: the other property's file");
    let files = engram_store::scoped_index_sidecars(dir.path(), at.0, at.1);
    let whole = engram_store::index_sidecar_tokens(dir.path(), at.0, at.1);
    assert_eq!((files.len(), whole.len()), (1, 0), "an index of the encrypted property is in a file: {files:?} {whole:?}");
    let open = g.range_index_for_test("open", Some("Lamp")).expect("the declared index");
    assert!(open.live_entries().filter(|(k, _)| matches!(k, IndexKey::Unordered(_))).count() == 1_200, "the control");
    assert_eq!(told(&g), 0, "a write of the encrypted property told its key");
    assert_eq!(g.range_index_overlay_for_test("shut", Some("Lamp")), None, "an index over the encrypted property is held");
    for v in [Value::Bool(true), Value::List(vec![Value::Int(5), Value::Int(2)].into())] {
        for label in [None, Some("Lamp")] {
            let got = g.index_probe_eq_scoped("shut", &v, None, label).expect("probe");
            assert_eq!(got, None, "an index answered for the encrypted property");
        }
    }
    let declared = g.with_columns(&all, || ask(&g, "CREATE INDEX lamp_shut FOR (l:Lamp) ON (l.shut)")).expect("keys").0;
    assert!(declared.is_err(), "an index was declared on the encrypted property");
    // An equality on a property encrypted so is refused, sought or not, and its value is there to read.
    let on = |p: &str| g.with_columns(&all, || ask(&g, &format!("MATCH (l:Lamp) WHERE l.{p} = true RETURN l.k AS k ORDER BY k"))).expect("keys").0;
    let with = (on("open"), on("shut"));
    g.set_property_seek(false);
    assert_eq!(with, (on("open"), on("shut")), "another answer than without an index");
    assert_eq!(with.0.as_ref().map(Vec::len), Ok(301), "the premise");
    assert!(with.1.is_err(), "an equality was answered on a property encrypted RANDOMIZED");
    assert_eq!(reader("MATCH (l:Lamp {k: 5}) RETURN l.shut AS shut"), [[Value::Bool(true)]], "the premise: it holds a value");
}
