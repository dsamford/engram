//! A map's undeclared key whose index finds no room under the memory ceiling
//! (ledger L-2755): the next narrow key is tried in the same look, and where none
//! finds room the map is walked, and not looked at again at every row.
//!
//! The ceiling and the sampled memory are the process's, so these tests are in a
//! file of their own and hold them one at a time.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::Ordering::Relaxed;

use engram_cypher::{Value, parse_any};
use engram_graph::interp::{MEMORY_CACHE_ROOM_MB, MEMORY_MAX_MB, MEMORY_PUBLISHED_SINCE_SAMPLE, MEMORY_RSS_MB};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const SAMPLED: &str = "graph.a map's keys were looked at in a sample of the label";
const NO_ROOM: &str = "interp.pattern map's undeclared key found no room for its index";
const SOUGHT: &str = "interp.pattern map sought an undeclared key's index";
const BUILDS: &str = "graph.range index builds";

static CEILING: Mutex<()> = Mutex::new(());

/// The process past the low-water mark of a ceiling of 1,000 MiB, where a build
/// of more than a mebibyte is refused; put back when dropped.
struct Short([u64; 4]);

impl Short {
    fn of_room() -> Short {
        Short([
            MEMORY_MAX_MB.swap(1_000, Relaxed),
            MEMORY_RSS_MB.swap(850, Relaxed),
            MEMORY_CACHE_ROOM_MB.swap(0, Relaxed),
            MEMORY_PUBLISHED_SINCE_SAMPLE.swap(0, Relaxed),
        ])
    }
}

impl Drop for Short {
    fn drop(&mut self) {
        MEMORY_MAX_MB.store(self.0[0], Relaxed);
        MEMORY_RSS_MB.store(self.0[1], Relaxed);
        MEMORY_CACHE_ROOM_MB.store(self.0[2], Relaxed);
        MEMORY_PUBLISHED_SINCE_SAMPLE.store(self.0[3], Relaxed);
    }
}

fn run(g: &Graph, src: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let q = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let (r, t) = engram_observe::with_trace(|| run_stmt(g, &q, BTreeMap::new()));
    (r.unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows, t.counters().clone())
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// 4,000 nodes among 36,000, so that an index holds its label alone: `id` is a
/// string of some 400 bytes, whose index takes 2 MB, and `k` a number, whose index
/// takes half of one. Both name one node; the shorter one's finds room.
#[test]
fn the_next_narrow_key_is_tried_where_ones_index_finds_no_room() {
    let _held = CEILING.lock().unwrap_or_else(|e| e.into_inner());
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "UNWIND range(1, 32000) AS i CREATE (:Other {i: i})");
    run(
        &g,
        "WITH reduce(s = '', j IN range(1, 40) | s + 'ten bytes ') AS wide UNWIND range(0, 3999) AS i \
         CREATE (:L {a: 'one', id: wide + toString(i), k: i, n: i})",
    );
    let short = Short::of_room();
    let (rows, c) = run(
        &g,
        "WITH reduce(s = '', j IN range(1, 40) | s + 'ten bytes ') AS wide UNWIND range(0, 9) AS i \
         MERGE (x:L {a: 'one', id: wide + toString(i * 377), k: i * 377}) RETURN x.n",
    );
    drop(short);
    assert_eq!(rows, (0..10).map(|i| vec![Value::Int(i * 377)]).collect::<Vec<_>>());
    assert!(count(&c, NO_ROOM) >= 1, "the premise, that the long key's build is refused: {c:#?}");
    assert_eq!(
        count(&c, "interp.pattern map sought by its third key"),
        10,
        "the next key's index was not tried: {c:#?}"
    );
    assert_eq!(count(&c, NO_ROOM), 1, "the long key's build was tried again: {c:#?}");
}

/// No key's index finds room: twelve rows walk, and look three times and not
/// twelve. With room again the narrow key is found once the reads have paid.
#[test]
fn a_map_no_index_finds_room_for_is_not_looked_at_at_every_row() {
    let _held = CEILING.lock().unwrap_or_else(|e| e.into_inner());
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "UNWIND range(0, 17999) AS i CREATE (:L {a: 'one', b: 'two', id: 'id-' + toString(i), n: i})");
    let src = "UNWIND range(0, 11) AS i MERGE (x:L {a: 'one', b: 'two', id: 'id-' + toString(i * 1379)}) RETURN x.n";
    let want: Vec<Vec<Value>> = (0..12).map(|i| vec![Value::Int(i * 1_379)]).collect();
    let short = Short::of_room();
    let (rows, c) = run(&g, src);
    drop(short);
    assert_eq!(rows, want);
    assert_eq!((count(&c, BUILDS), count(&c, SOUGHT)), (0, 0), "the premise, that no build finds room: {c:#?}");
    assert!((1..=4).contains(&count(&c, SAMPLED)), "the map was looked at {} times in 12 rows: {c:#?}", count(&c, SAMPLED));
    let (rows, c) = run(&g, src);
    assert_eq!(rows, want);
    assert!(count(&c, SOUGHT) >= 6, "with room again the rows are still walked: {c:#?}");
}
