#![allow(clippy::disallowed_methods)]
//! Where a chain of hops begins, and what a condition on its ends reads. The start's
//! key begins it unless its hop's type has fewer relationships. And where the ends'
//! columns are cold: the
//! records of the ends for few of them, the whole label only from an eighth of it,
//! and nothing once the columns are held. By the counters, over a store in files; the
//! blocks read are printed and not judged, the memberships' and the rows' among them.
//!
//! The first statement goes from one start by its key over a node it shares with others to
//! what those wrote, filters that by two properties and counts for each what it was
//! reached through. How many ends there are is one writer's: no plan could begin
//! anywhere else for less.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::{PAGED_BLOCK_MISSES, Store};

const GATHERED: &str = "graph.column entries gathered";
const FILTERED: &str = "interp.pipeline bound-var predicate filtered by columns";
const WHOLE: &str = "interp.pipeline bound-var predicate walked its whole label";
const BY_KEY: &str = "interp.pipeline seed sought by its key, not taken from its hop's table";
const FROM_THE_TABLE: &str = "interp.pipeline seed driven from the hop's table";

/// The notes there are, and how many each writer has: the last an eighth of them all.
const NOTES: usize = 40_000;
const ENDS: [usize; 4] = [50, 500, 2_000, 5_000];

const Q: &str = "MATCH (a:Reader {key: $key})-[:JOINED]->(b:Club)<-[:JOINED]-(w)-[:WROTE]->(c:Note) \
                 WHERE c.p <> 'x' AND c.q > $least \
                 WITH c, count(DISTINCT b) AS n WHERE n >= 1 RETURN c.k AS k, n ORDER BY k";

/// The blocks counted are the process's: one test at a time.
fn alone() -> MutexGuard<'static, ()> {
    static ONE: Mutex<()> = Mutex::new(());
    ONE.lock().unwrap_or_else(|e| e.into_inner())
}

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("engram_few_ends_{tag}_{}_{n}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("a directory");
        Scratch(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn props(of: &[(&str, Value)]) -> BTreeMap<String, Value> {
    of.iter().map(|(k, v)| ((*k).to_string(), v.clone())).collect()
}

/// 600 readers with a key each, indexed; for each of [`ENDS`] a club that the
/// reader of that key and one writer joined; and the notes, some twelve to a block,
/// the writers' spread over them all. Every seventh note has the `p` that is not
/// wanted. In files, behind a cache of a mebibyte.
fn world() -> (Scratch, Store) {
    let dir = Scratch::new("cold");
    let store = Store::new();
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    let node = |label: &str, of: &[(&str, Value)]| g.create_node(&[label.to_string()], &props(of)).expect("a node");
    let rel = |a: u64, t: &str, b: u64| {
        g.create_rel(a, t, b, &BTreeMap::new()).expect("a relationship");
    };
    let index = parse_any("CREATE INDEX reader_key FOR (a:Reader) ON (a.key)").expect("parses");
    run_stmt(&g, &index, BTreeMap::new()).expect("the index");
    let of_readers: Vec<u64> =
        (0..600).map(|i| node("Reader", &[("key", Value::Str(format!("r{i}"))), ("fill", fill(300))])).collect();
    let writers: Vec<u64> = ENDS
        .iter()
        .enumerate()
        .map(|(i, _)| {
            let (club, writer) = (node("Club", &[]), node("Writer", &[]));
            rel(of_readers[i], "JOINED", club);
            rel(writer, "JOINED", club);
            writer
        })
        .collect();
    for i in 0..NOTES {
        let p = if i % 7 == 0 { "x" } else { "y" };
        let of = [
            ("k", Value::Int(i as i64)),
            ("p", Value::Str(p.to_string())),
            ("q", Value::Int((i % 10) as i64)),
            ("fill", fill(1_200)),
        ];
        let note = node("Note", &of);
        for (writer, ends) in writers.iter().zip(ENDS) {
            if i % (NOTES / ends) == 0 {
                rel(*writer, "WROTE", note);
            }
        }
    }
    drop(g);
    let _cache = store.into_paged(&dir.0, 1 << 20).expect("in files");
    (dir, store)
}

fn fill(bytes: usize) -> Value {
    Value::Str("some words of a note ".chars().cycle().take(bytes).collect())
}

/// What one run of the statement for the reader `key` answered and read: its rows,
/// its counters, and the blocks read from the files.
fn read(g: &Graph, key: usize) -> (Vec<Vec<Value>>, BTreeMap<String, u64>, u64) {
    let of = props(&[("key", Value::Str(format!("r{key}"))), ("least", Value::Int(4))]);
    let stmt = parse_statement(Q).expect("parses");
    let before = PAGED_BLOCK_MISSES.load(Ordering::SeqCst);
    let (rows, t) = engram_observe::with_trace(|| run_query(g, &stmt, of));
    let blocks = PAGED_BLOCK_MISSES.load(Ordering::SeqCst) - before;
    (rows.expect("answers").rows, t.counters().clone(), blocks)
}

fn n(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// COLD, AND THEN HELD. For 50, 500 and 2,000 ends of 40,000 the ends' own records are
/// read, no more than once for each condition and once for what is answered; for an
/// eighth of the label the label, and its columns are kept. Then the same statements
/// once more over the columns held: no record of a note.
#[test]
fn a_condition_on_few_cold_ends_reads_the_ends_and_not_their_label() {
    let _one = alone();
    let (_dir, store) = world();
    println!("{:>6} {:>10} {:>8} {:>6} {:>7}", "ends", "gathered", "blocks", "whole", "rows");
    for (key, ends) in ENDS.into_iter().enumerate() {
        // A graph of its own: nothing of the columns is held.
        let g = Graph::new(store.clone(), Realm(1), Namespace(1));
        g.set_columnar_scans(true);
        let (rows, c, blocks) = read(&g, key);
        let (gathered, whole) = (n(&c, GATHERED), n(&c, WHOLE));
        println!("{ends:>6} {gathered:>10} {blocks:>8} {whole:>6} {:>7}", rows.len());
        assert!(n(&c, FILTERED) >= 1, "the premise, the ends are filtered by columns: {c:#?}");
        g.set_columnar_scans(false);
        assert_eq!(rows, read(&g, key).0, "the general plan's rows, {ends} ends");
        if ends * 8 < NOTES {
            assert_eq!(whole, 0, "{ends} ends had their label of {NOTES} read whole");
            assert!(gathered <= 4 * ends as u64, "{ends} ends had {gathered} records gathered");
        } else {
            assert!(whole >= 1, "the premise, an eighth of the label reads it whole: {c:#?}");
        }
    }
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    g.set_columnar_scans(true);
    for p in ["p", "q", "k"] {
        let keep = parse_statement(&format!("MATCH (c:Note) RETURN max(c.{p}) AS m")).expect("parses");
        run_query(&g, &keep, BTreeMap::new()).expect("the column");
    }
    for (key, ends) in ENDS.into_iter().enumerate() {
        let (_, c, _) = read(&g, key);
        assert_eq!(n(&c, GATHERED), 0, "{ends} ends of columns held had records gathered: {c:#?}");
    }
}

/// 4,000 readers, each with a key of its own and one of a team, both indexed: team `t1`
/// of one, `t50` of forty-nine, `t900` of nine hundred, the rest without one. 208 of them
/// joined one of eight clubs, some twice: under a sixteenth of the readers.
fn readers() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_columnar_scans(true);
    // So that a hop's table may serve at its first question.
    g.set_degree_table_after(0);
    for (name, key) in [("reader_key", "key"), ("reader_team", "team")] {
        let index = parse_any(&format!("CREATE INDEX {name} FOR (a:Reader) ON (a.{key})")).expect("parses");
        run_stmt(&g, &index, BTreeMap::new()).expect("the index");
    }
    let node = |label: &str, of: &[(&str, Value)]| g.create_node(&[label.to_string()], &props(of)).expect("a node");
    let clubs: Vec<u64> = (0..8).map(|i| node("Club", &[("k", Value::Int(i))])).collect();
    for i in 0..4_000usize {
        let mut of = vec![("key", Value::Str(format!("r{i}"))), ("age", Value::Int((i % 90) as i64))];
        let team = match i {
            100 => Some("t1"),
            _ if i % 80 == 20 => Some("t50"),
            _ if i % 40 < 9 => Some("t900"),
            _ => None,
        };
        if let Some(team) = team {
            of.push(("team", Value::Str(team.to_string())));
        }
        let reader = node("Reader", &of);
        if i % 20 == 0 {
            g.create_rel(reader, "JOINED", clubs[i / 20 % 8], &BTreeMap::new()).expect("a relationship");
        }
        if i % 500 == 0 {
            g.create_rel(reader, "JOINED", clubs[i % 8], &BTreeMap::new()).expect("a relationship");
        }
    }
    g
}

/// THE FEWER BEGIN THE CHAIN: the start's key where it names no more nodes than its
/// hop's type has relationships, and the hop's table where it names more, or has no
/// index. Whichever it is, the rows are the general plan's, in their order.
#[test]
fn a_start_named_by_its_key_is_sought_whatever_its_hops_type_holds() {
    let _one = alone();
    let g = readers();
    let tail = "-[:JOINED]->(b:Club) RETURN a.key AS k, count(b) AS n";
    for (start, by_key, from_the_table) in [
        ("(a:Reader {key: 'r100'})", true, false),
        ("(a:Reader {key: 'r101'})", true, false),
        ("(a:Reader {key: 'nobody'})", true, false),
        ("(a:Reader {team: 't1'})", true, false),
        ("(a:Reader {team: 't50'})", true, false),
        // More of the team than the type has relationships.
        ("(a:Reader {team: 't900'})", false, true),
        // No index of it, none is built for it.
        ("(a:Reader {age: 10})", false, true),
        ("(a:Reader)", false, true),
    ] {
        let q = parse_statement(&format!("MATCH {start}{tail}")).expect("parses");
        let (rows, t) = engram_observe::with_trace(|| run_query(&g, &q, BTreeMap::new()).expect("answers").rows);
        let c = t.counters();
        assert_eq!(n(c, FROM_THE_TABLE) > 0, from_the_table, "whether the hop's table began it: {start}: {c:#?}");
        assert_eq!(n(c, BY_KEY) > 0, by_key, "whether the start's key began it: {start}: {c:#?}");
        g.set_columnar_scans(false);
        let general = run_query(&g, &q, BTreeMap::new()).expect("answers").rows;
        g.set_columnar_scans(true);
        assert_eq!(rows, general, "{start}");
    }
}
