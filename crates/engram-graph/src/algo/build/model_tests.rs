//! Every array of a projection, against one made the slow and plain way: over small graphs drawn
//! from fixed seeds, with parallel relationships, self-loops, nodes without any, weights that are
//! missing, negative, whole, text or no number, labels and types named twice or never written; as
//! committed, under a transaction's own writes, and once those are committed or undone.

use std::collections::{BTreeMap, BTreeSet};

use engram_key::{Namespace, Realm};

use super::*;
use crate::algo::graph::AlgoGraph;

/// Draws, the same for one seed.
struct Dice(u64);

impl Dice {
    /// One of `0..n`.
    fn roll(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_add(1);
        (crate::hnsw::splitmix(self.0) % n as u64) as usize
    }

    fn weight(&mut self) -> Option<Value> {
        match self.roll(9) {
            0 => None,
            1 => Some(Value::Str("heavy".into())),
            2 => Some(Value::Float(f64::NAN)),
            3 => Some(Value::Float(-0.0)),
            // A whole number no `f64` is.
            4 => Some(Value::Int((1 << 53) + 1)),
            5 => Some(Value::Int(-(self.roll(5) as i64) - 1)),
            6 => Some(Value::Int(self.roll(5) as i64)),
            _ => Some(Value::Float(self.roll(40) as f64 / 8.0 - 2.0)),
        }
    }
}

/// A relationship: its start, its end, its type and its weight.
type Rel = (u64, u64, &'static str, Option<Value>);

/// What the graph holds, said plainly.
#[derive(Clone, Default)]
struct Model {
    nodes: BTreeMap<u64, BTreeSet<String>>,
    rels: BTreeMap<u64, Rel>,
}

/// A projection as lists: each row's targets with their weights.
#[derive(Default)]
struct Plain {
    ids: Vec<u64>,
    rows: Vec<Vec<(u32, f64)>>,
    outside: u64,
}

impl Model {
    fn of(&self, labels: &[String]) -> Vec<u64> {
        let named = |has: &BTreeSet<String>| labels.is_empty() || labels.iter().any(|l| has.contains(l));
        self.nodes.iter().filter(|(_, has)| named(has)).map(|(id, _)| *id).collect()
    }

    fn projected(&self, key: &ProjectionKey) -> Plain {
        let ids = self.of(&key.labels);
        let mut plain = Plain { ids: ids.clone(), ..Plain::default() };
        for id in &ids {
            let mut row: Vec<(u32, u64, f64)> = Vec::new();
            for (rel, (from, to, of, weight)) in &self.rels {
                if !key.types.is_empty() && !key.types.iter().any(|t| t == of) {
                    continue;
                }
                let (out, into) = (from == id, to == id);
                // A self-loop seen from both ends stands twice, at its one node.
                let ends = match key.dir {
                    Dir::Out => [out.then_some(to), None],
                    Dir::In => [into.then_some(from), None],
                    Dir::Both => [out.then_some(to), into.then_some(from)],
                };
                let weight = match (&key.weight, weight) {
                    (Some(p), Some(Value::Float(f))) if p == "w" => *f,
                    (Some(p), Some(Value::Int(i))) if p == "w" => *i as f64,
                    _ => 1.0,
                };
                for end in ends.into_iter().flatten() {
                    match ids.iter().position(|v| v == end) {
                        Some(at) => row.push((at as u32, *rel, weight)),
                        None => plain.outside += 1,
                    }
                }
            }
            row.sort_by_key(|(t, rel, _)| (*t, *rel));
            plain.rows.push(row.into_iter().map(|(t, _, w)| (t, w)).collect());
        }
        plain
    }

    fn joined(&mut self, g: &Graph, from: u64, to: u64, of: &'static str, weight: Option<Value>) {
        let props: BTreeMap<String, Value> = weight.clone().map(|w| ("w".to_string(), w)).into_iter().collect();
        let rel = g.create_rel(from, of, to, &props).expect("a relationship");
        self.rels.insert(rel, (from, to, of, weight));
    }

    fn any_node(&self, dice: &mut Dice) -> Option<u64> {
        (!self.nodes.is_empty()).then(|| *self.nodes.keys().nth(dice.roll(self.nodes.len())).expect("in range"))
    }

    fn any_rel(&self, dice: &mut Dice) -> Option<u64> {
        (!self.rels.is_empty()).then(|| *self.rels.keys().nth(dice.roll(self.rels.len())).expect("in range"))
    }

    /// `nodes` nodes and `rels` relationships more, and some of what there is gone or changed.
    fn grown(&mut self, g: &Graph, dice: &mut Dice, nodes: usize, rels: usize) {
        for _ in 0..nodes {
            let labels: Vec<String> =
                [["A"].as_slice(), &["B"], &["A", "B"], &[]][dice.roll(4)].iter().map(ToString::to_string).collect();
            let id = g.create_node(&labels, &BTreeMap::new()).expect("a node");
            self.nodes.insert(id, labels.into_iter().collect());
        }
        for _ in 0..rels {
            let (Some(from), Some(to)) = (self.any_node(dice), self.any_node(dice)) else { break };
            // One in four a self-loop.
            let to = if dice.roll(4) == 0 { from } else { to };
            let weight = dice.weight();
            self.joined(g, from, to, ["T", "U"][dice.roll(2)], weight);
        }
        if let Some(rel) = self.any_rel(dice) {
            g.delete_rel(rel).expect("deleted");
            self.rels.remove(&rel);
        }
        if let Some(rel) = self.any_rel(dice) {
            let q = format!("MATCH ()-[r]->() WHERE id(r) = {rel} SET r.w = 8.25");
            crate::run_query(g, &engram_cypher::parse_statement(&q).expect("parses"), BTreeMap::new()).expect("set");
            self.rels.get_mut(&rel).expect("there").3 = Some(Value::Float(8.25));
        }
        if self.nodes.len() > 6 {
            let id = self.any_node(dice).expect("there are some");
            g.delete_node(id, true).expect("deleted with its relationships");
            self.nodes.remove(&id);
            self.rels.retain(|_, (from, to, ..)| *from != id && *to != id);
        }
    }
}

impl Plain {
    /// Every relationship turned around, a row's in the order of their sources.
    fn turned(&self) -> Plain {
        let mut turned = Plain { ids: self.ids.clone(), rows: vec![Vec::new(); self.ids.len()], outside: self.outside };
        for (from, row) in self.rows.iter().enumerate() {
            for (to, w) in row {
                turned.rows[*to as usize].push((from as u32, *w));
            }
        }
        turned
    }

    /// `is` holds these very arrays.
    fn is(&self, is: &AlgoGraph, weighted: bool, what: &str) {
        assert_eq!(is.ids, self.ids, "the vertices: {what}");
        let mut offsets = vec![0u64];
        for row in &self.rows {
            offsets.push(offsets.last().expect("one") + row.len() as u64);
        }
        assert_eq!(is.offsets, offsets, "the rows' starts: {what}");
        let all = || self.rows.iter().flatten();
        assert_eq!(is.targets, all().map(|(t, _)| *t).collect::<Vec<_>>(), "the targets: {what}");
        let bits: Option<Vec<u64>> = is.weights.as_ref().map(|w| w.iter().map(|w| w.to_bits()).collect());
        let want = weighted.then(|| all().map(|(_, w)| w.to_bits()).collect::<Vec<_>>());
        assert_eq!(bits, want, "the weights, by their bits: {what}");
        assert_eq!(is.outside, self.outside, "those that left it: {what}");
    }
}

fn graph_of(built: Built, dir: Dir) -> AlgoGraph {
    let Built { ids, offsets, targets, weights, outside, .. } = built;
    AlgoGraph { as_of: 0, ids, offsets, targets, weights, outside, undirected: dir == Dir::Both }
}

fn names(of: &[&str]) -> Vec<String> {
    of.iter().map(ToString::to_string).collect()
}

/// Each direction and each weight, over labels and types drawn anew.
fn agree(g: &Graph, model: &Model, dice: &mut Dice, when: &str) {
    for dir in [Dir::Out, Dir::In, Dir::Both] {
        for weight in [None, Some("w"), Some("never")] {
            let labels: [&[&str]; 6] = [&[], &[], &["A"], &["B"], &["A", "B", "A"], &["Nobody"]];
            let types: [&[&str]; 5] = [&[], &["T"], &["U", "Never"], &["T", "U", "T"], &["Never"]];
            let key = ProjectionKey {
                labels: names(labels[dice.roll(labels.len())]),
                types: names(types[dice.roll(types.len())]),
                dir,
                weight: weight.map(str::to_string),
            };
            let what = format!("{when}, {key:?}");
            let plain = model.projected(&key);
            let built = graph_of(g.build_projection(&key).unwrap_or_else(|e| panic!("{what}: {e}")), dir);
            plain.is(&built, weight.is_some(), &what);
            plain.turned().is(&built.reversed(), weight.is_some(), &format!("turned around, {what}"));
        }
    }
}

#[test]
fn every_array_is_that_of_the_plain_model() {
    let mut loops = 0;
    for seed in 0..120u64 {
        let mut dice = Dice(seed << 32);
        let g = Graph::new(engram_store::Store::new(), Realm(1), Namespace(1));
        let mut model = Model::default();
        agree(&g, &model, &mut dice, &format!("seed {seed}, empty"));
        let (nodes, rels) = (dice.roll(12), dice.roll(40));
        model.grown(&g, &mut dice, nodes, rels);
        loops += model.rels.values().filter(|(from, to, ..)| from == to).count();
        agree(&g, &model, &mut dice, &format!("seed {seed}, committed"));

        let before = model.clone();
        g.begin_txn().expect("begun");
        let (nodes, rels) = (dice.roll(4), dice.roll(8));
        model.grown(&g, &mut dice, nodes, rels);
        agree(&g, &model, &mut dice, &format!("seed {seed}, under its own writes"));
        if seed % 2 == 0 {
            g.commit_txn().expect("committed");
        } else {
            g.rollback_txn();
            model = before;
        }
        agree(&g, &model, &mut dice, &format!("seed {seed}, after its transaction"));
    }
    assert!(loops > 100, "the premise: self-loops were drawn, {loops}");
}

/// More relationships than are read at once, each seen from both ends: a weight is not lost, nor
/// another's, where one part of the reading ends and the next begins.
#[test]
fn weights_read_in_several_parts_stay_with_their_own() {
    let g = Graph::new(engram_store::Store::new(), Realm(1), Namespace(1));
    let mut model = Model::default();
    for _ in 0..40 {
        let id = g.create_node(&names(&["A"]), &BTreeMap::new()).expect("a node");
        model.nodes.insert(id, BTreeSet::from(["A".to_string()]));
    }
    let ids: Vec<u64> = model.nodes.keys().copied().collect();
    let rels = WEIGHTS_AT_ONCE + 700;
    for i in 0..rels {
        // From high nodes to low ones as often as the other way, so that rows and ids are in no one order.
        let (from, to) = (ids[(i * 17) % 40], ids[(i * i + 3) % 40]);
        model.joined(&g, from, to, "T", (i % 5 != 0).then_some(Value::Int(i as i64)));
    }
    for (dir, labels) in [(Dir::Both, vec![]), (Dir::In, names(&["A"]))] {
        let key = ProjectionKey { labels, types: names(&["T"]), dir, weight: Some("w".to_string()) };
        let (built, trace) = engram_observe::with_trace(|| g.build_projection(&key).expect("built"));
        let read = trace.counters().get("graph.column point-gather").copied().unwrap_or(0);
        assert_eq!(read, 2, "the premise: they are read in two parts");
        model.projected(&key).is(&graph_of(built, dir), true, &format!("{key:?}"));
    }
}

/// A statement's rows: the same arrays whatever order they come in, an edge with an end that is no
/// vertex counted once and left out.
#[test]
fn every_array_of_rows_is_that_of_the_plain_model() {
    for seed in 0..120u64 {
        let mut dice = Dice((seed << 32) + 7);
        let g = Graph::new(engram_store::Store::new(), Realm(1), Namespace(1));
        let mut model = Model::default();
        let nodes = dice.roll(12);
        model.grown(&g, &mut dice, nodes, 0);
        let mut ends: Vec<u64> = model.nodes.keys().copied().collect();
        ends.extend([u64::MAX, 1 << 40]);
        let edges: Vec<(u64, u64, f64)> = (0..dice.roll(50))
            .map(|_| {
                let (from, to) = (ends[dice.roll(ends.len())], ends[dice.roll(ends.len())]);
                let weights = [1.0, 0.5, -3.0, 0.0, -0.0, f64::NAN, f64::INFINITY];
                (from, to, weights[dice.roll(weights.len())])
            })
            .collect();
        let labels = names([["A"].as_slice(), &["B"], &["A", "B", "A"], &[]][dice.roll(4)]);
        for dir in [Dir::Out, Dir::In, Dir::Both] {
            let ids = model.of(&labels);
            let mut plain = Plain { rows: vec![Vec::new(); ids.len()], ids, outside: 0 };
            for (from, to, w) in &edges {
                let at = |end: &u64| plain.ids.iter().position(|v| v == end);
                let (Some(from), Some(to)) = (at(from), at(to)) else {
                    plain.outside += 1;
                    continue;
                };
                if dir != Dir::In {
                    plain.rows[from].push((to as u32, *w));
                }
                if dir != Dir::Out {
                    plain.rows[to].push((from as u32, *w));
                }
            }
            plain.rows.iter_mut().for_each(|row| row.sort_by_key(|(t, w)| (*t, w.to_bits())));
            let mut came = edges.clone();
            for order in ["as they came", "the other way about"] {
                let what = format!("seed {seed}, {dir:?}, {labels:?}, {order}");
                let built = g.build_projection_of_rows(&labels, dir, &came).unwrap_or_else(|e| panic!("{what}: {e:?}"));
                plain.is(&graph_of(built, dir), true, &what);
                came.reverse();
            }
        }
    }
}

/// A run that waited for another's build looks at the graph as it stands then: a commit during the
/// wait leaves what the other built of no use, and what was kept since serves it.
#[test]
#[allow(clippy::disallowed_methods)]
fn a_run_that_waited_reads_what_is_kept_as_it_wakes() {
    let g = Graph::new(engram_store::Store::new(), Realm(1), Namespace(1));
    let node = || g.create_node(&names(&["A"]), &BTreeMap::new()).map(drop).expect("a node");
    node();
    let key = ProjectionKey { labels: vec![], types: vec![], dir: Dir::Out, weight: None };
    let at = g.cache_vintage().expect("nothing publishes");
    let others = crate::algo::build_turn::turn(g.graph_id, at, &key).expect("no stop").expect("its turn");
    let (nodes, built) = std::thread::scope(|s| {
        let waits = s.spawn(|| {
            let (run, trace) = engram_observe::with_trace(|| g.algo_graph(&key).expect("a projection").len());
            assert!(trace.counters().contains_key("algo.graph waited for another run's build of it"), "the premise: it waits");
            (run, trace.counters().contains_key("algo.graph built"))
        });
        std::thread::sleep(std::time::Duration::from_millis(300));
        node();
        assert_eq!(g.algo_graph(&key).expect("a projection").len(), 2, "the premise: one is kept since");
        drop(others);
        waits.join().expect("the run that waited")
    });
    assert_eq!((nodes, built), (2, false), "a run that waited built what was there for it");
}

/// A graph that seals at rest, one relationship of weight 5 in it, and what encrypts `w` on it.
fn sealed() -> (Graph, crate::ColumnCatalog) {
    use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
    let rng = std::sync::Arc::new(SystemKeyRng::new());
    let ring = std::sync::Arc::new(KeyRing::new(
        std::sync::Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
        std::sync::Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    ring.provision(Realm(7), 1).expect("the realm's key");
    let at_rest = engram_store::AtRest::new(std::sync::Arc::clone(&ring), std::sync::Arc::new(|| 1));
    let g = Graph::new(engram_store::Store::with_at_rest(at_rest), Realm(7), Namespace(1));
    let mut model = Model::default();
    let node = || g.create_node(&names(&["A"]), &BTreeMap::new()).expect("a node");
    let (from, to) = (node(), node());
    model.joined(&g, from, to, "T", Some(Value::Float(5.0)));
    let mut encrypted = g.column_catalog();
    let def = crate::ColumnDef {
        mode: engram_crypto::column::Mode::Randomized,
        keys: vec![ring.create_column_key(Realm(7), 1).expect("a column key")],
        audit_reads: false,
        state: crate::ColumnPhase::Active,
    };
    encrypted.columns.insert("w".into(), def);
    (g, encrypted)
}

/// A weight encrypted while a run waited for another's build is refused before one is built, and
/// a build that meets encrypted weights refuses them: neither takes them as weights of 1.
#[test]
#[allow(clippy::disallowed_methods)]
fn an_encrypted_weight_is_never_a_missing_one() {
    let key = ProjectionKey { labels: vec![], types: vec![], dir: Dir::Out, weight: Some("w".to_string()) };
    let (g, encrypted) = sealed();
    assert_eq!(g.build_projection(&key).expect("the control").weights, Some(vec![5.0]));
    let at = g.cache_vintage().expect("nothing publishes");
    let others = crate::algo::build_turn::turn(g.graph_id, at, &key).expect("no stop").expect("its turn");
    let (waited, built) = std::thread::scope(|s| {
        let waits = s.spawn(|| {
            let (run, trace) = engram_observe::with_trace(|| g.algo_graph(&key).map(|p| p.weights.clone()));
            (run, trace.counters().contains_key("algo.graph built"))
        });
        std::thread::sleep(std::time::Duration::from_millis(300));
        g.set_columns(encrypted).expect("installed");
        drop(others);
        waits.join().expect("the run that waited")
    });
    assert!(matches!(waited, Err(GraphError::Forbidden(_))), "a weight encrypted during a wait was read: {waited:?}");
    assert!(!built);
    let read = g.build_projection(&key).map(|b| b.weights);
    assert!(matches!(read, Err(GraphError::Forbidden(_))), "an encrypted weight was taken as a missing one: {read:?}");
}

/// A relationship deleted between the walk that met it and the reading of the weights is no edge:
/// it has no weight, and is not one of those that weigh 1 for want of it.
#[test]
fn an_edge_deleted_as_the_weights_are_read_is_left_out() {
    let g = Graph::new(engram_store::Store::new(), Realm(1), Namespace(1));
    let mut model = Model::default();
    let ids: Vec<u64> = (0..3).map(|_| g.create_node(&names(&["A"]), &BTreeMap::new()).expect("a node")).collect();
    model.nodes.extend(ids.iter().map(|id| (*id, BTreeSet::from(["A".to_string()]))));
    for (from, to, w) in [(0, 1, Some(2.0)), (0, 2, Some(3.0)), (1, 1, None), (1, 2, Some(4.0)), (2, 0, Some(6.0))] {
        model.joined(&g, ids[from], ids[to], "T", w.map(Value::Float));
    }
    for dir in [Dir::Out, Dir::In, Dir::Both] {
        let gone = *model.rels.iter().find(|(_, rel)| rel.3.is_some()).expect("one is left").0;
        crate::set_statement_read_race_hook_for_test(Some(Box::new(move |g: &Graph| g.delete_rel(gone).expect("deleted"))));
        let key = ProjectionKey { labels: vec![], types: vec![], dir, weight: Some("w".to_string()) };
        let built = graph_of(g.build_projection(&key).expect("built"), dir);
        model.rels.remove(&gone);
        model.projected(&key).is(&built, true, &format!("deleted meanwhile, {dir:?}"));
    }
}

/// A kept projection's reverse is its graph's, made by whichever run first asks. Once the graph has
/// let go of it, who turns it around is charged for that, and for that alone.
#[test]
fn a_reverse_made_after_its_graph_let_go_is_its_statements() {
    let _alone = crate::stmt_memory::alone();
    let g = Graph::new(engram_store::Store::new(), Realm(1), Namespace(1));
    let mut model = Model::default();
    model.grown(&g, &mut Dice(1), 5, 30);
    let key = ProjectionKey { labels: vec![], types: vec![], dir: Dir::Out, weight: None };
    for let_go in [false, true] {
        let meter = crate::stmt_memory::test_meter(43);
        crate::stmt_memory::with_meter(Some(std::sync::Arc::clone(&meter)), || {
            // Each is a statement of its own: what one built, the thread keeps to its end.
            let _statement = crate::interp::StatementScope::enter();
            let read = g.algo_graph(&key).expect("a projection");
            assert!(!read.reversed_built(), "the premise: nobody has turned this one around");
            assert_eq!(meter.held(), 0, "the premise: its graph keeps it, and answers for it");
            if let_go {
                crate::algo::graph::forget_kept_projections(g.graph_id);
            }
            read.hold_the_reverse().expect("no share is set");
            let own = if let_go { read.bytes() } else { 0 };
            assert_eq!(meter.held(), own, "a reverse nobody keeps is on no meter (let go of: {let_go})");
            assert_eq!(read.reversed().edge_count(), read.edge_count());
            read.hold_the_reverse().expect("no share is set");
            assert_eq!(meter.held(), own, "it is charged once");
        });
        assert_eq!(meter.held(), 0, "what it held is given back");
        // The next is another: this one has its reverse.
        crate::algo::graph::forget_kept_projections(g.graph_id);
    }
}
