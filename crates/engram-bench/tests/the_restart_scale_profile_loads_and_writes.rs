//! `restartscale` builds the store a profile describes, a server serves it,
//! the write mix runs against that server, and a checkpoint leaves it whole
//! on disk.
//!
//! A tiny synthetic profile: three labels (one with a range, a composite, a
//! full-text and a vector index and a wide property; one indexed on `key`
//! alone; one with no index, which only a CREATE names), two relationship
//! types (one naming its ends, one taking the two largest labels), two range
//! indexes on labels no node carries, and one write-mix entry of every
//! shape. `load` at a quarter scale makes exactly the nodes, relationships
//! and indexes the profile says, laid out as its documentation says; a
//! server over that directory, over TLS, takes `hour`'s units for three
//! seconds with none failing, and `checkpoint` leaves no segment resident;
//! the store opened again holds at least what was loaded, and every index.
//! The checked-in sample profile loads too.

use std::collections::{BTreeMap, BTreeSet};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;
use std::time::Duration;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::host::{Host, HostOptions};
use engram_store::Store;
use engram_test_tls::pki;

/// A scratch directory, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        let d = std::env::temp_dir().join(format!("engram-restartscale-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("the scratch directory");
        Scratch(d)
    }

    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const PROFILE: &str = r#"{
  "labels": [
    {"name": "A1", "nodes": 200, "range": ["key", "p1"], "composite": [["c0a", "c0b"]],
     "fulltext": 1, "vector": 1, "wide_bytes": 64},
    {"name": "A2", "nodes": 120, "range": ["key"]},
    {"name": "A3", "nodes": 80}
  ],
  "empty_label_indexes": 2,
  "rel_types": [
    {"name": "T1", "rels": 240, "from": "A1", "to": "A2"},
    {"name": "T2", "rels": 100}
  ],
  "write_mix": [
    {"shape": "upsert_node", "label": "A2", "weight": 2, "set_props": 2, "create_share": 0.5},
    {"shape": "upsert_node", "label": "A3", "weight": 1, "create_share": 1.0},
    {"shape": "upsert_rel", "type": "T1", "weight": 2, "create_share": 0.5},
    {"shape": "set_props", "label": "A1", "weight": 2, "set_props": 3},
    {"shape": "upsert_node_add_labels", "label": "A1", "add": ["A3"], "weight": 1, "create_share": 0.5},
    {"shape": "label_sweep", "label": "A1", "by": "p1", "count_type": "T1", "weight": 1},
    {"shape": "expand_limit_set", "label": "A1", "type": "T1", "to": "A2", "limit": 5, "weight": 1},
    {"shape": "batched_rel_creates", "type": "T2", "batch": 5, "weight": 1}
  ],
  "units_per_hour": 72000
}"#;

const SCALE: &str = "0.25";
const SEED: &str = "7";
const CACHE_MB: usize = 64;

fn said(out: &Output) -> String {
    format!(
        "status {}\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn restartscale(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_restartscale")).args(args).output().expect("restartscale runs")
}

fn path(p: &Path) -> &str {
    p.to_str().expect("a UTF-8 path")
}

/// The one integer `q` answers on `g`.
fn one(g: &Graph, q: &str) -> i64 {
    let stmt = parse_any(q).unwrap_or_else(|e| panic!("{q} does not parse: {e}"));
    let rows = run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("{q}: {e}")).rows;
    match rows.as_slice() {
        [row] => match row.as_slice() {
            [Value::Int(n)] => *n,
            other => panic!("{q} answered {other:?}"),
        },
        other => panic!("{q} answered {other:?}"),
    }
}

fn strs(v: &Value) -> Vec<String> {
    match v {
        Value::List(xs) => xs
            .iter()
            .map(|x| match x {
                Value::Str(s) => s.clone(),
                other => panic!("{other:?} in a list of names"),
            })
            .collect(),
        other => panic!("{other:?} is not a list of names"),
    }
}

type IndexRow = (String, String, Vec<String>, Vec<String>);

/// The indexes `restartscale` declared, as `SHOW INDEXES` lists them: name,
/// type, label and properties.
fn declared(g: &Graph) -> BTreeSet<IndexRow> {
    let q = "SHOW INDEXES YIELD name, type, labelsOrTypes, properties RETURN name, type, labelsOrTypes, properties";
    let stmt = parse_any(q).expect("SHOW INDEXES parses");
    run_stmt(g, &stmt, BTreeMap::new())
        .expect("SHOW INDEXES runs")
        .rows
        .into_iter()
        .filter_map(|r| match r.as_slice() {
            [Value::Str(name), Value::Str(ty), labels, props] if name.starts_with("rscale_") => {
                Some((name.clone(), ty.clone(), strs(labels), strs(props)))
            }
            _ => None,
        })
        .collect()
}

fn expected_indexes() -> BTreeSet<IndexRow> {
    [
        ("rscale_r1", "RANGE", "A1", &["key"][..]),
        ("rscale_r2", "RANGE", "A1", &["p1"][..]),
        ("rscale_c1", "RANGE", "A1", &["c0a", "c0b"][..]),
        ("rscale_f1", "FULLTEXT", "A1", &["txt0"][..]),
        ("rscale_v1", "VECTOR", "A1", &["vec0"][..]),
        ("rscale_r3", "RANGE", "A2", &["key"][..]),
        ("rscale_e1", "RANGE", "E1", &["key"][..]),
        ("rscale_e2", "RANGE", "E2", &["key"][..]),
    ]
    .into_iter()
    .map(|(n, t, l, ps)| {
        (n.to_string(), t.to_string(), vec![l.to_string()], ps.iter().map(|p| p.to_string()).collect())
    })
    .collect()
}

/// What a quarter-scale load holds: each label's and type's count.
const LOADED: [(&str, i64); 6] = [("A1", 50), ("A2", 30), ("A3", 20), ("E1", 0), ("T1", 60), ("T2", 25)];

fn counted(g: &Graph, name: &str) -> i64 {
    if name.starts_with('T') {
        one(g, &format!("MATCH (:A1)-[r:{name}]->(:A2) RETURN count(r)"))
    } else {
        one(g, &format!("MATCH (n:{name}) RETURN count(n)"))
    }
}

/// A server over the loaded directory, as `engram-server --paged-dir`
/// serves one: TLS with the test authority's certificate, its checkpoint
/// drain installed. Runs `hour` and then `checkpoint` against it, and stops
/// it.
fn serve_and_write(store: Store, cache: Arc<engram_store::paged::BlockCache>, dir: &Path, profile: &Path) {
    let text = format!("[auth]\nmode = \"off\"\n\n{}", pki().tls_section());
    let sec = SecurityConfig::parse(&text).expect("the test configuration parses");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        paged_dir: Some(dir.to_path_buf()),
        paged_spill_cache: Some(cache),
        ..ServerConfig::default()
    };
    let host = Host::start(move || (store, Realm(1), Namespace(1)), cfg, HostOptions::default()).expect("boot");
    let server = host.serve(TcpListener::bind("127.0.0.1:0").expect("bind")).expect("serve");
    assert!(server.tls(), "the store is served over TLS");
    let addr = server.local_addr().to_string();
    let ca = pki().ca_file();

    let hour = restartscale(&[
        "hour",
        "--profile",
        path(profile),
        "--bolt",
        &addr,
        "--tls",
        path(&ca),
        "--scale",
        SCALE,
        "--seed",
        SEED,
        "--minutes",
        "0.05",
        "--clients",
        "2",
    ]);
    assert!(hour.status.success(), "the hour did not run clean: {}", said(&hour));
    let stdout = String::from_utf8_lossy(&hour.stdout);
    let done = stdout
        .lines()
        .find(|l| l.starts_with("hour: done: "))
        .unwrap_or_else(|| panic!("no done line: {}", said(&hour)));
    let units: u64 = done
        .split_whitespace()
        .nth(3)
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("no unit count in {done:?}"));
    assert!(units > 0, "the hour ran no unit: {}", said(&hour));
    assert!(done.contains(", failed 0,"), "a unit failed: {}", said(&hour));

    let cp = restartscale(&["checkpoint", "--bolt", &addr, "--tls", path(&ca)]);
    assert!(cp.status.success(), "the checkpoint failed: {}", said(&cp));
    assert!(String::from_utf8_lossy(&cp.stdout).contains("resident 0,"), "a segment is resident: {}", said(&cp));

    let _ = server.shutdown(Duration::from_secs(10));
    // Every thread joined, the log given up and the segment files closed:
    // the directory is free for the next open.
    let report = host.shutdown(Duration::from_secs(30));
    assert!(report.still_running.is_empty(), "the server left work running: {report:?}");
}

#[test]
fn the_restart_scale_profile_loads_and_writes() {
    let scratch = Scratch::new("main");
    let profile = scratch.p("profile.json");
    std::fs::write(&profile, PROFILE).expect("the profile");
    let dir = scratch.p("store");

    let load = restartscale(&[
        "load",
        "--profile",
        path(&profile),
        "--dir",
        path(&dir),
        "--scale",
        SCALE,
        "--seed",
        SEED,
        "--cache-mb",
        "64",
    ]);
    assert!(load.status.success(), "the load failed: {}", said(&load));
    assert!(
        String::from_utf8_lossy(&load.stdout).contains("load: done: nodes 100, rels 85, indexes 8,"),
        "the load made other counts than the profile's: {}",
        said(&load)
    );
    // A directory already holding a store is refused.
    let again = restartscale(&["load", "--profile", path(&profile), "--dir", path(&dir)]);
    assert_eq!(again.status.code(), Some(1), "a second load into the store was not refused: {}", said(&again));

    let wal = dir.join("engram.wal");
    let (store, cache) = Store::open_paged_dir_with_wal(&dir, CACHE_MB << 20, &wal).expect("the loaded store opens");
    {
        let g = Graph::new(store.clone(), Realm(1), Namespace(1));
        for (name, n) in LOADED {
            assert_eq!(counted(&g, name), n, "the load made {n} of {name}");
        }
        // Node 29 of the second label, by the key layout.
        let key = format!("k{}", (1u64 << 40) | 29);
        assert_eq!(one(&g, &format!("MATCH (n:A2 {{key: '{key}'}}) RETURN count(n)")), 1, "no A2 keyed {key}");
        // Fifty nodes take one value of each valued property; the wide
        // property is as wide as the profile says; the vector has four
        // coordinates.
        assert_eq!(one(&g, "MATCH (n:A1) WHERE n.p1 = 'v0' AND n.c0a = 'v0' RETURN count(n)"), 50);
        assert_eq!(one(&g, "MATCH (n:A1 {key: 'k0'}) RETURN size(n.pad)"), 64);
        assert_eq!(one(&g, "MATCH (n:A1 {key: 'k0'}) RETURN size(n.vec0)"), 4);
        assert_eq!(declared(&g), expected_indexes(), "the declared indexes differ from the profile's");
    }

    serve_and_write(store, cache, &dir, &profile);

    // Opened again, as a server started next opens it.
    let (store, _cache) = Store::open_paged_dir_with_wal(&dir, CACHE_MB << 20, &wal).expect("the store opens again");
    let g = Graph::new(store, Realm(1), Namespace(1));
    for (name, n) in LOADED {
        assert!(counted(&g, name) >= n, "{name} lost what the load made");
    }
    assert_eq!(declared(&g), expected_indexes(), "an index was lost");
}

#[test]
fn the_sample_profile_loads() {
    let scratch = Scratch::new("sample");
    let profile = concat!(env!("CARGO_MANIFEST_DIR"), "/profiles/restartscale-sample.json");
    let dir = scratch.p("store");
    let load =
        restartscale(&["load", "--profile", profile, "--dir", path(&dir), "--scale", "0.02", "--cache-mb", "64"]);
    assert!(load.status.success(), "the sample did not load: {}", said(&load));
    assert!(
        String::from_utf8_lossy(&load.stdout).contains("load: done: nodes 176, rels 220, indexes 12,"),
        "the sample loaded other counts than its own: {}",
        said(&load)
    );
}
