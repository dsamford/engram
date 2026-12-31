#![allow(clippy::disallowed_methods)]
//! `plancost` — the weights the planner prices a road by, timed once.
//!
//! The planner reckons a road in entries of a relationship row read in memory
//! (`engram_graph::planner_cost`): so many rows begun, entries read, ids asked of a
//! set, rows made, values and records read. What each of those takes beside one
//! entry is a figure of the machine, the allocator and the engine's own code, and
//! not of any query. This times each piece over a made-up graph with the code a
//! road does it with, and prints it beside the weight in use.
//!
//! The graph: `--nodes` nodes `:Near`, each with one relationship to a node `:Far`
//! chosen by a fixed run of numbers; `--hubs` nodes `:Hub` with `--long` each; a
//! record of about 300 bytes a node. The store is written to segment files and
//! read back through a block cache that holds all of it, as a warm server's is. Ids
//! are asked in no order, as the rows of a stage stand.
//!
//! Every figure is the median of `--reps` runs on one thread, after one that is
//! not counted. A weight off by more than twice is marked.
//!
//! ```text
//! plancost [--nodes 200000] [--hubs 100] [--long 5000] [--reps 9] [--dir DIR]
//! ```

// THE ALLOCATOR THE SERVER RUNS ON, as `engram-server` builds it on musl.
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::collections::BTreeMap;
use std::hint::black_box;
use std::path::PathBuf;
use std::time::Instant;

use engram_cypher::{Value, parse_statement};
use engram_graph::far_ends::NodeSet;
use engram_graph::planner_cost::{Probed, pieces, weights};
use engram_graph::{Dir, Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

struct Args {
    nodes: usize,
    hubs: usize,
    long: usize,
    reps: usize,
    dir: PathBuf,
}

fn args() -> Args {
    let mut a = Args {
        nodes: 200_000,
        hubs: 100,
        long: 5_000,
        reps: 9,
        dir: std::env::temp_dir().join(format!("engram_plancost_{}", std::process::id())),
    };
    let mut given = std::env::args().skip(1);
    while let Some(name) = given.next() {
        let value = given.next().unwrap_or_else(|| panic!("{name} wants a value"));
        let number = || value.parse::<usize>().unwrap_or_else(|_| panic!("{name} wants a number, not {value}")).max(1);
        match name.as_str() {
            "--nodes" => a.nodes = number(),
            "--hubs" => a.hubs = number(),
            "--long" => a.long = number(),
            "--reps" => a.reps = number(),
            "--dir" => a.dir = PathBuf::from(&value),
            _ => panic!("no such argument: {name}"),
        }
    }
    a
}

/// A fixed run of numbers.
struct Run(u64);

impl Run {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }

    fn shuffled(&mut self, mut ids: Vec<u64>) -> Vec<u64> {
        for i in (1..ids.len()).rev() {
            let j = self.below(i + 1);
            ids.swap(i, j);
        }
        ids
    }
}

struct Corpus {
    g: Graph,
    near: Vec<u64>,
    hubs: Vec<u64>,
}

fn corpus(a: &Args) -> Corpus {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_bulk_ingest(true).expect("bulk ingest");
    let mut run = Run(42);
    let none = BTreeMap::new();
    let node = |g: &Graph, label: &str, i: usize| {
        let mut props = BTreeMap::new();
        props.insert("k".to_string(), Value::Int(i as i64));
        props.insert("text".to_string(), Value::Str(format!("{i:>8} {}", "a few words ".repeat(22))));
        g.create_node(&[label.to_string()], &props).expect("a node")
    };
    let far: Vec<u64> = (0..a.nodes).map(|i| node(&g, "Far", i)).collect();
    let near: Vec<u64> = (0..a.nodes).map(|i| node(&g, "Near", i)).collect();
    for id in &near {
        g.create_rel(*id, "ONE", far[run.below(far.len())], &none).expect("a relationship");
    }
    let hubs: Vec<u64> = (0..a.hubs).map(|i| node(&g, "Hub", i)).collect();
    for id in &hubs {
        for _ in 0..a.long {
            g.create_rel(*id, "MANY", far[run.below(far.len())], &none).expect("a relationship");
        }
    }
    g.set_bulk_ingest(false).expect("ingested");
    let store = g.shared_store();
    drop(g);
    std::fs::create_dir_all(&a.dir).expect("the directory");
    let _cache = store.into_paged(&a.dir, 4 << 30).expect("paged");
    let g = Graph::new(store, Realm(1), Namespace(1));
    // Every table at its first question, and the column of `k` kept.
    g.set_degree_table_after(0);
    g.set_columnar_scans(true);
    let q = parse_statement("MATCH (n:Near) WHERE n.k >= 0 RETURN sum(n.k) AS s").expect("parses");
    run_query(&g, &q, BTreeMap::new()).expect("the column");
    Corpus { g, near: run.shuffled(near), hubs }
}

/// The median nanoseconds of `f` over `reps` runs, one before them not counted.
fn nanos(reps: usize, mut f: impl FnMut() -> u64) -> f64 {
    black_box(f());
    let mut took: Vec<u128> = (0..reps)
        .map(|_| {
            let from = Instant::now();
            black_box(f());
            from.elapsed().as_nanos()
        })
        .collect();
    took.sort_unstable();
    took[took.len() / 2] as f64
}

fn main() {
    let a = args();
    println!(
        "plancost: {} nodes, {} hubs of {} relationships, median of {}; allocator {}",
        a.nodes,
        a.hubs,
        a.long,
        a.reps,
        if cfg!(target_env = "musl") {
            "mimalloc on musl, the server's"
        } else {
            "NOT the server's: take no weight from this run"
        }
    );
    let c = corpus(&a);
    let g = &c.g;
    let types = |name: &str| Some(vec![g.type_token_peek(name).expect("the type")]);
    let (one, many) = (types("ONE"), types("MANY"));
    let n = c.near.len() as f64;
    let entries = (a.hubs * a.long) as f64;
    let mut rows: Vec<(&str, f64, u64)> = Vec::new();

    let entry = nanos(a.reps, || pieces::walk(g, &c.hubs, Dir::Out, &many).expect("a table")) / entries;
    rows.push(("ENTRY", entry, weights::ENTRY));
    let begun = nanos(a.reps, || pieces::walk(g, &c.near, Dir::Out, &one).expect("a table")) / n - entry;
    rows.push(("ROW_BEGUN", begun, weights::ROW_BEGUN));
    let alone = nanos(a.reps, || pieces::walk_alone(g, &c.near, Dir::Out, &one)) / n - entry;
    rows.push(("ROW_BEGUN_ALONE", alone, weights::ROW_BEGUN_ALONE));

    let some = &c.near[..c.near.len().min(4_096)];
    let in_store = nanos(a.reps, || pieces::walk_in_the_store(g, &c.hubs, Dir::Out, &many)) / entries;
    rows.push(("ENTRY_IN_THE_STORE", in_store, weights::ENTRY_IN_THE_STORE));
    let begun_in_store =
        nanos(a.reps, || pieces::walk_in_the_store(g, some, Dir::Out, &one)) / some.len() as f64 - in_store;
    rows.push(("ROW_BEGUN_IN_THE_STORE", begun_in_store, weights::ROW_BEGUN_IN_THE_STORE));

    // Sets, asked for ids of which about half are theirs.
    let asked = 1_000_000usize;
    let mut run = Run(7);
    let mut per_halving = Vec::new();
    for len in [1usize << 10, 1 << 14, 1 << 18] {
        let apart = NodeSet::of((0..len as u64).map(|i| i * 200).collect());
        assert_eq!(apart.probed(), Probed::Sorted(len), "the premise: a sorted set");
        let ids: Vec<u64> = (0..asked).map(|_| run.below(len) as u64 * 200 + run.next() % 2).collect();
        let took = nanos(a.reps, || ids.iter().filter(|id| apart.contains(**id)).count() as u64) / asked as f64;
        println!("  a sorted set of {len}: {took:.2} ns an id");
        per_halving.push(took / (len as f64).log2());
    }
    rows.push(("PROBE_HALVING", per_halving.iter().sum::<f64>() / per_halving.len() as f64, weights::PROBE_HALVING));
    let close = NodeSet::of((0..1u64 << 18).map(|i| i * 2).collect());
    assert_eq!(close.probed(), Probed::Bits, "the premise: a set of bits");
    let ids: Vec<u64> = (0..asked).map(|_| run.next() % (1 << 19)).collect();
    let bits = nanos(a.reps, || ids.iter().filter(|id| close.contains(**id)).count() as u64) / asked as f64;
    rows.push(("PROBE_BITS", bits, weights::PROBE_BITS));

    // Rows made: a column a vector that grows, as a chunk's.
    let made = |columns: usize| {
        nanos(a.reps, || {
            let mut out: Vec<Vec<u64>> = vec![Vec::new(); columns];
            for id in &ids {
                for column in &mut out {
                    column.push(*id);
                }
            }
            out.iter().map(|c| c.len() as u64).sum()
        }) / asked as f64
    };
    let (narrow, wide) = (made(1), made(5));
    let column = (wide - narrow) / 4.0;
    rows.push(("COLUMN_MADE", column, weights::COLUMN_MADE));
    rows.push(("ROW_MADE", narrow - column, weights::ROW_MADE));

    let mut per_halving = Vec::new();
    for len in [1usize << 12, 1 << 16, 1 << 20] {
        let ids: Vec<u64> = (0..len).map(|_| run.next()).collect();
        let took = nanos(a.reps, || {
            let mut ids = ids.clone();
            ids.sort_unstable();
            ids[0]
        }) / len as f64;
        println!("  {len} sorted: {took:.2} ns each");
        per_halving.push(took / (len as f64).log2());
    }
    rows.push(("SORT_HALVING", per_halving.iter().sum::<f64>() / per_halving.len() as f64, weights::SORT_HALVING));

    let value = nanos(a.reps, || pieces::column_values(g, "Near", "k", &c.near).expect("a column kept")) / n;
    rows.push(("COLUMN_VALUE", value, weights::COLUMN_VALUE));
    // Fewer than are split over workers: one thread's time.
    let few = &c.near[..c.near.len().min(1_000)];
    let record = nanos(a.reps, || pieces::records(g, "k", few).expect("read")) / few.len() as f64;
    rows.push(("RECORD", record, weights::RECORD));

    // The column read whole each time: none is kept.
    let kept = g.prop_column_budget();
    g.set_prop_column_budget(0);
    let q = parse_statement("MATCH (n:Near) WHERE n.k >= 0 RETURN sum(n.k) AS s").expect("parses");
    let whole = nanos(a.reps, || run_query(g, &q, BTreeMap::new()).expect("answers").rows.len() as u64) / n;
    g.set_prop_column_budget(kept);
    rows.push(("COLUMN_ROW", whole, weights::COLUMN_ROW));

    println!("{:<24} {:>12} {:>12} {:>12}", "weight", "ns", "tenths", "in use");
    for (name, ns, used) in rows {
        let tenths = (ns / entry * 10.0).max(0.0);
        let off = tenths > used as f64 * 2.0 || tenths * 2.0 < used as f64;
        println!(
            "{name:<24} {ns:>12.2} {tenths:>12.0} {used:>12}{}",
            if off { "   OFF by more than twice" } else { "" }
        );
    }
    drop(c);
    let _ = std::fs::remove_dir_all(&a.dir);
}
