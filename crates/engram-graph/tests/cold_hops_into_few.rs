#![allow(clippy::disallowed_methods)]
//! What a hop into a few nodes reads of a store that was just opened, with no table built: their own
//! relationships, and nothing of a type's others however many lead elsewhere. By the counters and by the
//! blocks read from the files, each statement asked twice of a graph opened for it alone, over two stores
//! that differ in nothing but how many relationships of the type lead elsewhere.
//!
//! Every answer is held to what the graph was made of. The counts of the graph are taken before, as a
//! server's start takes them.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::Ordering;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::{PAGED_BLOCK_MISSES, Store};

type Rows = Vec<Vec<Value>>;

/// What reads a type whole, or the graph.
const WHOLE: [&str; 5] = [
    "graph.rel-driven seed scanned the whole partition",
    "graph.rel-driven seed walked the adjacency table",
    "graph.adjacency side walked whole for a table",
    "graph.relationship populations built",
    "graph.degree tables built",
];

/// Relationships of the type that lead elsewhere: some, and three times as many.
const ELSEWHERE: [u64; 2] = [70_000, 210_000];
const HALLS: u64 = 10;
/// Relationships into each hall, four of one type and two of the other.
const INTO_EACH: u64 = 6;
const CACHE: usize = 1 << 20;

/// The blocks counted are the process's: one test at a time.
static ONE: Mutex<()> = Mutex::new(());

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn int(n: u64) -> Value {
    Value::Int(n as i64)
}

/// The caller `i` of hall `k`: its `p`, which every fifth lacks, and whether it is a porter; else a guest.
fn caller(k: u64, i: u64) -> (Option<u64>, bool) {
    let n = k * INTO_EACH + i;
    ((!n.is_multiple_of(5)).then_some(n % 4), n.is_multiple_of(2))
}

/// `elsewhere` relationships between doors and rooms, the halls' callers made among the doors so that their
/// records lie apart, all in files behind a small cache.
fn world(elsewhere: u64) -> (Scratch, Store) {
    let dir = Scratch(std::env::temp_dir().join(format!("engram_cold_hops_{}_{elsewhere}", std::process::id())));
    std::fs::create_dir_all(&dir.0).expect("a directory");
    let store = Store::new();
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    let fill = || Value::Str("some words of a door ".chars().cycle().take(400).collect());
    let node = |label: &str, mut props: BTreeMap<String, Value>| {
        props.insert("fill".to_string(), fill());
        g.create_node(&[label.to_string()], &props).expect("a node")
    };
    let rel = |a: u64, t: &str, b: u64| {
        g.create_rel(a, t, b, &BTreeMap::new()).expect("a relationship");
    };
    let halls: Vec<u64> = (0..HALLS).map(|k| node("Hall", BTreeMap::from([("key".to_string(), int(k))]))).collect();
    let mut callers: Vec<(u64, u64, u64)> = Vec::new();
    let mut doors: Vec<u64> = Vec::new();
    for d in 0..3_000u64 {
        doors.push(node("Door", BTreeMap::new()));
        let n = d / 50;
        if d.is_multiple_of(50) && n < HALLS * INTO_EACH {
            let (k, i) = (n / INTO_EACH, n % INTO_EACH);
            let (p, is_porter) = caller(k, i);
            let mut props = BTreeMap::from([("n".to_string(), int(n))]);
            props.extend(p.map(|p| ("p".to_string(), int(p))));
            callers.push((node(if is_porter { "Porter" } else { "Guest" }, props), k, i));
        }
    }
    let every = elsewhere / callers.len() as u64;
    let mut left = callers.into_iter();
    for r in 0..elsewhere {
        if r.is_multiple_of(every) {
            if let Some((node, k, i)) = left.next() {
                rel(node, if i < 4 { "LEADS_TO" } else { "OPENS_ON" }, halls[k as usize]);
            }
        }
        rel(doors[(r % 3_000) as usize], "LEADS_TO", doors[((r * 7 + r / 3_000 + 1) % 3_000) as usize]);
    }
    assert!(left.next().is_none(), "the premise: every caller calls");
    drop(g);
    let _cache = store.into_paged(&dir.0, CACHE).expect("in files");
    (dir, store)
}

struct Asked {
    what: &'static str,
    src: &'static str,
    /// The relationships its ends have, both types'.
    into: u64,
    is: Rows,
}

fn callers_of(k: u64) -> Rows {
    (0..INTO_EACH).map(|i| vec![int(k * INTO_EACH + i)]).collect()
}

fn asked() -> Vec<Asked> {
    let of_all = HALLS * INTO_EACH;
    let per_hall = |f: &dyn Fn(Vec<Option<u64>>) -> u64| -> u64 {
        (0..HALLS).map(|k| f((0..INTO_EACH).map(|i| caller(k, i).0).collect())).sum()
    };
    let distinct = per_hall(&|ps| ps.into_iter().flatten().collect::<BTreeSet<u64>>().len() as u64);
    let there = per_hall(&|ps| ps.into_iter().flatten().count() as u64);
    vec![
        Asked {
            what: "a count for each of the few",
            src: "MATCH (e)-[r:LEADS_TO|OPENS_ON]->(c:Hall) \
                  WITH c, count(r) AS a, count(DISTINCT e.p) AS b, count(e.p) AS d \
                  RETURN sum(a) AS a, sum(b) AS b, sum(d) AS d",
            into: of_all,
            is: vec![vec![int(of_all), int(distinct), int(there)]],
        },
        Asked {
            what: "the count of one's",
            src: "MATCH (c:Hall {key: 3}) RETURN COUNT { (c)<-[:LEADS_TO|OPENS_ON]-() } AS n",
            into: INTO_EACH,
            is: vec![vec![int(INTO_EACH)]],
        },
        Asked {
            what: "who leads to one",
            src: "MATCH (c:Hall {key: 3}) MATCH (c)<-[:LEADS_TO|OPENS_ON]-(who) WHERE who:Porter OR who:Guest \
                  RETURN who.n AS n ORDER BY n",
            into: INTO_EACH,
            is: callers_of(3),
        },
        Asked {
            what: "how many lead to one, in one MATCH",
            src: "MATCH (c:Hall {key: 3})<-[:LEADS_TO|OPENS_ON]-(who) WHERE who:Porter OR who:Guest RETURN count(who) AS n",
            into: INTO_EACH,
            is: vec![vec![int(INTO_EACH)]],
        },
        Asked {
            what: "who leads to one, the key in the WHERE and the end last",
            src: "MATCH (who)-[:LEADS_TO|OPENS_ON]->(c:Hall) WHERE c.key = 3 RETURN who.n AS n ORDER BY n",
            into: INTO_EACH,
            is: callers_of(3),
        },
        Asked {
            what: "the same with the start's labels asked",
            src: "MATCH (who)-[:LEADS_TO|OPENS_ON]->(c:Hall) WHERE c.key = 3 AND (who:Porter OR who:Guest) \
                  RETURN who.n AS n ORDER BY n",
            into: INTO_EACH,
            is: callers_of(3),
        },
    ]
}

/// The blocks each statement read, the first time and again, of a graph opened for it.
fn blocks(store: &Store, faults: &mut Vec<String>) -> Vec<[u64; 2]> {
    let run = |g: &Graph, src: &str| -> Rows {
        let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
        run_query(g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
    };
    asked()
        .iter()
        .map(|one| {
            let g = Graph::new(store.clone(), Realm(1), Namespace(1));
            run(&g, "MATCH (n) RETURN count(n) AS n");
            ["the first time", "again"].map(|when| {
                let before = PAGED_BLOCK_MISSES.load(Ordering::SeqCst);
                let (rows, c) = engram_observe::with_counters(|| run(&g, one.src));
                let read = PAGED_BLOCK_MISSES.load(Ordering::SeqCst) - before;
                assert_eq!(rows, one.is, "{}, {when}", one.what);
                for whole in WHOLE {
                    if let Some(n) = c.get(whole).filter(|n| **n > 0) {
                        faults.push(format!("{}, {when}: {whole}: {n}", one.what));
                    }
                }
                read
            })
        })
        .collect()
}

#[test]
fn a_hop_into_a_few_nodes_reads_what_they_have_and_not_the_type() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let mut faults: Vec<String> = Vec::new();
    let [some, many] = ELSEWHERE.map(|elsewhere| {
        let (_dir, store) = world(elsewhere);
        blocks(&store, &mut faults)
    });
    for ((one, some), many) in asked().iter().zip(some).zip(many) {
        println!("{}: {some:?} blocks beside {}, {many:?} beside {}", one.what, ELSEWHERE[0], ELSEWHERE[1]);
        for (when, (some, many)) in ["the first time", "again"].iter().zip(some.into_iter().zip(many)) {
            // For each relationship its key and three records, of the halls each one, and some blocks to find
            // where they lie.
            let most = 8 * one.into + 8 * HALLS + 64;
            if many > most {
                faults.push(format!("{}, {when}: {many} blocks for {} relationships, {most} at most", one.what, one.into));
            }
            if many > 2 * some + 32 {
                faults.push(format!("{}, {when}: {some} blocks, and {many} where more lead elsewhere", one.what));
            }
        }
    }
    assert!(faults.is_empty(), "the type's others were read for a few: {faults:#?}");
}
