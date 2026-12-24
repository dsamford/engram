//! A typed adjacency table a warm let go of is served from its side's
//! untyped table, kept to its type (ledger L-2523), and every row so served
//! must be the row the typed table holds, in the same order.
//!
//! The adjacency key is `tag | node | type | peer | rel`, so a type's run in
//! a node's untyped row is the node's typed row. Held to that over random
//! relationships of three types, out, in and both ways, with self-loops and
//! parallel relationships, after writes and deletes the tables were caught up
//! over: the untyped rows then sit in the repair's overlay as well as in the
//! base.

use std::collections::BTreeMap;

use engram_cypher::Value;
use engram_graph::{Dir, Graph, SlimAdj};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const TYPES: [&str; 3] = ["HOLDS", "LINK", "NEXT"];
const SERVED: &str = "graph.adjacency typed row served from the untyped table";
const WALKED: &str = "graph.adjacency visit walked the store";
const BUILT: &str = "graph.adjacency tables built";

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// A seeded generator: the same relationships every run.
struct Rng(u64);

impl Rng {
    fn step(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

/// `n` relationships among `nodes`: a type of three, every eleventh a
/// self-loop and every seventh made twice, a parallel pair. Their ids.
fn relate(g: &Graph, nodes: &[u64], rng: &mut Rng, n: usize) -> Vec<u64> {
    let none: BTreeMap<String, Value> = BTreeMap::new();
    let mut rels = Vec::new();
    for i in 0..n {
        let x = rng.step();
        let from = nodes[(x % nodes.len() as u64) as usize];
        let to = if i.is_multiple_of(11) { from } else { nodes[((x >> 20) % nodes.len() as u64) as usize] };
        let kind = TYPES[((x >> 40) % TYPES.len() as u64) as usize];
        rels.push(g.create_rel(from, kind, to, &none).expect("a relationship"));
        if i.is_multiple_of(7) {
            rels.push(g.create_rel(from, kind, to, &none).expect("a parallel relationship"));
        }
    }
    rels
}

/// Every node's rows of `types`, out, in and both ways, in the order served.
fn rows(g: &Graph, nodes: &[u64], types: &Option<Vec<u32>>) -> Vec<Vec<SlimAdj>> {
    nodes
        .iter()
        .flat_map(|&n| [Dir::Out, Dir::In, Dir::Both].map(|d| g.adjacent_slim(n, d, types)))
        .collect()
}

#[test]
fn a_row_served_from_the_untyped_table_is_the_typed_tables_row_after_writes() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_degree_table_after(0);
    let none: BTreeMap<String, Value> = BTreeMap::new();
    let nodes: Vec<u64> = (0..160).map(|_| g.create_node(&["Item".to_string()], &none).expect("an item")).collect();
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let rels = relate(&g, &nodes, &mut rng, 900);
    let first = g.warm();
    assert_eq!(first.tables, 8, "the premise: the untyped table and one a type, each direction: {first:?}");

    // Writes the tables are behind: more relationships, and some deleted.
    let _ = relate(&g, &nodes, &mut rng, 300);
    for &rel in rels.iter().step_by(13) {
        g.delete_rel(rel).expect("a delete");
    }
    // A warm catches every table up from the change logs, and keeps it.
    let caught_up = g.warm();
    assert_eq!(caught_up.tables, 0, "the premise: the warm caught the tables up and built none: {caught_up:?}");
    let tokens: Vec<Option<Vec<u32>>> = TYPES.iter().map(|t| g.type_tokens_peek(&[t.to_string()])).collect();
    for types in &tokens {
        for tag in [b'O', b'I'] {
            assert_eq!(g.adj_table_current_for_test(tag, types), Some(true), "the premise: {types:?} is current");
        }
    }
    assert!(
        g.adj_table_parts_for_test(b'O', &None).is_some_and(|p| !p.overlay.is_empty()),
        "the premise: the untyped table holds repaired rows in its overlay"
    );

    // Each typed table let go of, as a warm lets go of one it cannot bring
    // current, and the build thread asked for it.
    g.set_adj_build_on_thread(true);
    for types in &tokens {
        let types = types.as_deref().expect("a minted type");
        for tag in [b'O', b'I'] {
            assert!(g.let_go_of_adj_table_for_test(tag, types), "the premise: a typed table to let go of");
        }
    }
    let (served, trace) = engram_observe::with_trace(|| tokens.iter().map(|t| rows(&g, &nodes, t)).collect::<Vec<_>>());
    let trace = trace.counters().clone();
    assert!(count(&trace, SERVED) > 0, "no row was served from the untyped table: {trace:?}");
    assert_eq!(count(&trace, WALKED), 0, "a typed read walked the store: {trace:?}");
    assert_eq!(count(&trace, BUILT), 0, "a typed read built a table: {trace:?}");

    assert_eq!(
        g.bring_asked_adj_tables_current(&|| false),
        (0, 6),
        "the build thread did not build the typed tables let go of"
    );
    let (tabled, trace) = engram_observe::with_trace(|| tokens.iter().map(|t| rows(&g, &nodes, t)).collect::<Vec<_>>());
    let trace = trace.counters().clone();
    assert_eq!(count(&trace, SERVED), 0, "a row was served from the untyped table past its own table: {trace:?}");
    for ((types, served), tabled) in tokens.iter().zip(&served).zip(&tabled) {
        assert_eq!(served, tabled, "{types:?}: the untyped table kept to the type answers other rows than its table");
    }
    // And the rows the store holds, read by a graph that built every table
    // afresh.
    let fresh = Graph::new(g.shared_store(), Realm(1), Namespace(1));
    fresh.set_degree_table_after(0);
    for (types, tabled) in tokens.iter().zip(&tabled) {
        assert_eq!(&rows(&fresh, &nodes, types), tabled, "{types:?}: the tables answer otherwise than the store");
    }
}
