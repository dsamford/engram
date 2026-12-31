//! The walk of a `MATCH` of repeated paths: against every path there is on small graphs,
//! told by a walk of its own that knows nothing but the definition; what a session that
//! may not see all is told; and what its reads hold beside another session's commit.
#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use super::clause_tests::{cond, group, path, repeated, single};
use super::*;
use crate::access::{AccessScope, Visibility, with_access};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn empty() -> Graph {
    Graph::new(Store::new(), Realm(1), Namespace(1))
}

fn text(g: &Graph, src: &str) -> Result<Vec<Vec<Value>>, RunError> {
    let stmt = engram_cypher::parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).map(|r| r.rows)
}

fn tree(g: &Graph, q: SingleQuery) -> Result<Vec<Vec<Value>>, RunError> {
    run_query(g, &Query::Single(q), BTreeMap::new()).map(|r| r.rows)
}

fn int(v: &Value) -> i64 {
    match v {
        Value::Int(i) => *i,
        other => panic!("{other:?}"),
    }
}

fn ints(v: &Value) -> Vec<i64> {
    match v {
        Value::List(all) => all.iter().map(int).collect(),
        other => panic!("{other:?}"),
    }
}

/// `m` with its one path under `selector`.
fn under(selector: Option<PathSelector>, mut m: MatchPaths) -> MatchPaths {
    m.paths[0].selector = selector;
    m
}

fn paths(k: i64) -> Option<PathSelector> {
    Some(PathSelector::Paths(Expr::Int(k)))
}

fn lengths(k: i64) -> Option<PathSelector> {
    Some(PathSelector::Lengths(Expr::Int(k)))
}

/// Numbers that look random and are the same every time.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }
}

/// A graph as the oracle sees it: a number and a label for each node, two ends for each
/// relationship, all by their place.
struct Small {
    g: Graph,
    v: Vec<i64>,
    last: Vec<bool>,
    rels: Vec<(usize, usize)>,
}

/// What `small` makes of its numbers, for a graph of a form of its own.
fn made(v: Vec<i64>, last: Vec<bool>, rels: Vec<(usize, usize)>) -> Small {
    let g = empty();
    let mut ids = Vec::new();
    for (n, (v, last)) in v.iter().zip(&last).enumerate() {
        let labels: &[&str] = if *last { &["N", "Last"] } else { &["N"] };
        let labels: Vec<String> = labels.iter().map(|l| l.to_string()).collect();
        let props = BTreeMap::from([("v".to_string(), Value::Int(*v)), ("at".to_string(), Value::Int(n as i64))]);
        ids.push(g.create_node(&labels, &props).expect("a node"));
    }
    for (r, (a, b)) in rels.iter().enumerate() {
        let props = BTreeMap::from([("at".to_string(), Value::Int(r as i64))]);
        g.create_rel(ids[*a], "R", ids[*b], &props).expect("a relationship");
    }
    Small { g, v, last, rels }
}

/// Up to five nodes and seven relationships, parallel ones and loops among them.
fn small(rng: &mut Rng) -> Small {
    let nodes = 2 + rng.below(4) as usize;
    let (mut v, mut last, mut rels) = (Vec::new(), Vec::new(), Vec::new());
    for _ in 0..nodes {
        v.push(rng.below(3) as i64);
        last.push(rng.below(2) == 0);
    }
    for _ in 0..1 + rng.below(7) {
        rels.push((rng.below(nodes as u64) as usize, rng.below(nodes as u64) as usize));
    }
    made(v, last, rels)
}

/// A shape of the oracle: legs of hops by their direction (1 out, -1 in, 0 either), each
/// repeated within bounds; `rising`: the first and the last node of every repetition of
/// a repeated part rise by `v`, or stay.
#[derive(Clone)]
struct Shape {
    what: &'static str,
    legs: Vec<(Vec<i8>, u64, Option<u64>)>,
    rising: bool,
    /// The last node is a `Last`.
    labelled: bool,
    /// The last node's `v` is how often the first leg's part was repeated: a map that
    /// asks by the way and not by the node.
    counting: bool,
}

/// Every path of `shape` in `s`: its first and last node and its relationships in order.
/// By the definition, a relationship at a time, each once in a path.
fn all_paths(s: &Small, shape: &Shape) -> Vec<(usize, usize, Vec<usize>)> {
    struct At {
        leg: usize,
        done: u64,
        hop: usize,
        node: usize,
        began: usize,
    }
    fn go(s: &Small, shape: &Shape, first: usize, at: At, taken: &mut Vec<usize>, out: &mut Vec<(usize, usize, Vec<usize>)>) {
        if at.leg == shape.legs.len() {
            let counts = !shape.counting || usize::try_from(s.v[at.node]) == Ok(taken.len());
            if counts && (!shape.labelled || s.last[at.node]) {
                out.push((first, at.node, taken.clone()));
            }
            return;
        }
        let (hops, min, max) = &shape.legs[at.leg];
        if at.hop == 0 && at.done >= *min {
            go(s, shape, first, At { leg: at.leg + 1, done: 0, hop: 0, node: at.node, began: at.node }, taken, out);
        }
        if at.hop == 0 && max.is_some_and(|m| at.done >= m) {
            return;
        }
        let began = if at.hop == 0 { at.node } else { at.began };
        for (r, (a, b)) in s.rels.iter().enumerate() {
            if taken.contains(&r) {
                continue;
            }
            let mut ends = Vec::new();
            if hops[at.hop] >= 0 && *a == at.node {
                ends.push(*b);
            }
            if hops[at.hop] <= 0 && *b == at.node && (a != b || hops[at.hop] < 0) {
                ends.push(*a);
            }
            for node in ends {
                let whole = at.hop + 1 == hops.len();
                if whole && shape.rising && s.v[began] > s.v[node] {
                    continue;
                }
                let (done, hop) = if whole { (at.done + 1, 0) } else { (at.done, at.hop + 1) };
                taken.push(r);
                go(s, shape, first, At { leg: at.leg, done, hop, node, began }, taken, out);
                taken.pop();
            }
        }
    }
    let mut out = Vec::new();
    for first in 0..s.v.len() {
        go(s, shape, first, At { leg: 0, done: 0, hop: 0, node: first, began: first }, &mut Vec::new(), &mut out);
    }
    out.sort();
    out
}

/// `shape` as a clause: `(a) … (b)`, each leg a repeated part of its own names, the last
/// node `b`, the path `p`.
fn clause_of(shape: &Shape) -> MatchPaths {
    let mut steps = Vec::new();
    for (at, (hops, min, max)) in shape.legs.iter().enumerate() {
        let mut src = format!("(x{at})");
        for (h, dir) in hops.iter().enumerate() {
            let (l, r) = match dir {
                1 => ("-", "->"),
                -1 => ("<-", "-"),
                _ => ("-", "-"),
            };
            let end = if h + 1 == hops.len() { format!("(y{at})") } else { "()".to_string() };
            src.push_str(&format!("{l}[r{at}x{h}:R]{r}{end}"));
        }
        let rising = if shape.rising { format!("x{at}.v <= y{at}.v") } else { String::new() };
        let mut step = group(&src, &rising);
        if let PathStep::Group(g) = &mut step {
            (g.min, g.max) = (*min, *max);
        }
        let end = match (at + 1 == shape.legs.len(), shape.labelled) {
            (true, true) => "(b:Last)",
            (true, false) if shape.counting => "(b {v: size(r0x0)})",
            (true, false) => "(b)",
            _ => "()",
        };
        steps.push((step, path(end).start));
    }
    let (var, start) = (Some("p".to_string()), path("(a:N)").start);
    let one = PathMatch { var, selector: None, mode: Default::default(), start, steps, where_: None };
    MatchPaths { optional: false, paths: vec![one], where_: None, seen: None }
}

/// The first node, the last and the relationships of each path answered.
fn as_places(rows: &[Vec<Value>]) -> Vec<(usize, usize, Vec<usize>)> {
    let place = |i: i64| usize::try_from(i).expect("a place");
    let mut out: Vec<_> = rows
        .iter()
        .map(|r| (place(int(&r[0])), place(int(&r[1])), ints(&r[2]).into_iter().map(place).collect()))
        .collect();
    out.sort();
    out
}

fn answered(s: &Small, before: &str, m: MatchPaths) -> Vec<(usize, usize, Vec<usize>)> {
    let after = "RETURN a.at AS a, b.at AS b, [r IN relationships(p) | r.at] AS r";
    as_places(&tree(&s.g, single(before, m, after)).unwrap_or_else(|e| panic!("{e}")))
}

/// Whether `got` is what a selector may take of `all`: of each pair its shortest, by paths
/// or by whole lengths, each a path there is and none twice.
fn chosen(all: &[(usize, usize, Vec<usize>)], got: &[(usize, usize, Vec<usize>)], takes: Takes) -> Result<(), String> {
    let by_pair = |of: &[(usize, usize, Vec<usize>)]| {
        let mut pairs: BTreeMap<(usize, usize), Vec<Vec<usize>>> = BTreeMap::new();
        for (a, b, r) in of {
            pairs.entry((*a, *b)).or_default().push(r.clone());
        }
        pairs.values_mut().for_each(|p| p.sort_by_key(|r| (r.len(), r.clone())));
        pairs
    };
    let (all, got) = (by_pair(all), by_pair(got));
    if all.keys().ne(got.keys()) {
        return Err(format!("the pairs {:?} and not {:?}", got.keys(), all.keys()));
    }
    for (pair, there) in &all {
        let taken = &got[pair];
        // Two parts may share out one path's relationships in two ways, and it is two.
        let times = |of: &[Vec<usize>], r: &Vec<usize>| of.iter().filter(|o| *o == r).count();
        if taken.iter().any(|r| times(taken, r) > times(there, r)) {
            return Err(format!("{pair:?}: {taken:?}, among {there:?}"));
        }
        let lens = |of: &[Vec<usize>]| of.iter().map(Vec::len).collect::<Vec<_>>();
        let wants = match takes {
            Takes::Paths(k) => lens(&there[..there.len().min(k as usize)]),
            Takes::Lengths(k) => {
                let mut each = lens(there);
                each.dedup();
                each.truncate(k as usize);
                lens(there).into_iter().filter(|l| each.contains(l)).collect()
            }
        };
        if lens(taken) != wants {
            return Err(format!("{pair:?}: of the lengths {:?} and not {wants:?}", lens(taken)));
        }
    }
    Ok(())
}

/// One relationship at a time, `min` to `max` of them.
fn single_hop(what: &'static str, dir: i8, min: u64, max: Option<u64>, rising: bool, labelled: bool) -> Shape {
    Shape { what, legs: vec![(vec![dir], min, max)], rising, labelled, counting: false }
}

fn shapes() -> Vec<Shape> {
    vec![
        single_hop("out, once or more", 1, 1, None, false, false),
        single_hop("out, none or more, to a Last", 1, 0, None, false, true),
        single_hop("either way, once or more", 0, 1, None, false, true),
        single_hop("either way, none or more, rising", 0, 0, None, true, false),
        single_hop("in, two to three", -1, 2, Some(3), false, true),
        single_hop("either way, at most two", 0, 0, Some(2), true, true),
        Shape {
            what: "two hops a time",
            legs: vec![(vec![1, -1], 1, None)],
            rising: true,
            labelled: false,
            counting: false,
        },
        Shape {
            what: "two parts side by side",
            legs: vec![(vec![1], 0, Some(2)), (vec![0], 1, Some(2))],
            rising: false,
            labelled: true,
            counting: false,
        },
        Shape { counting: true, ..single_hop("out, to a node that counts", 1, 1, None, false, false) },
        Shape { counting: true, ..single_hop("either way, to a node that counts", 0, 0, None, false, false) },
    ]
}

const SEED: u64 = 0x9E37_79B9_7F4A_7C15;

fn every_selector() -> [(Option<PathSelector>, Takes); 4] {
    [
        (paths(1), Takes::Paths(1)),
        (paths(3), Takes::Paths(3)),
        (lengths(1), Takes::Lengths(1)),
        (lengths(2), Takes::Lengths(2)),
    ]
}

/// AGAINST THE DEFINITION: every path there is, and of them what each selector may take,
/// over two hundred and fifty graphs and shapes with bounds, directions and conditions;
/// from the first node, and with the last bound before, where the walk begins at it.
#[test]
fn it_answers_what_the_definition_says() {
    let mut rng = Rng(SEED);
    let shapes = shapes();
    let mut found = 0;
    for n in 0..250 {
        let seed = rng.0;
        let s = small(&mut rng);
        let shape = &shapes[n % shapes.len()];
        let what = format!("graph {n} of seed {seed:#x}, {}: {:?} {:?} {:?}", shape.what, s.v, s.last, s.rels);
        let all = all_paths(&s, shape);
        found += all.len();
        assert_eq!(answered(&s, "", clause_of(shape)), all, "every path: {what}");
        for (selector, takes) in every_selector() {
            for before in ["", "MATCH (b:N)"] {
                let mut m = under(selector.clone(), clause_of(shape));
                if !before.is_empty() {
                    // Bound, it is what the walk begins at: the first says less.
                    m.paths[0].start.labels.clear();
                }
                let got = answered(&s, before, m);
                if let Err(e) = chosen(&all, &got, takes) {
                    panic!("{takes:?} with `{before}` before: {e}: {what}");
                }
            }
        }
    }
    assert!(found > 1_000, "the graphs hold paths: {found}");
}

/// THE BOUNDS BESIDE WHAT LEAVES WAYS OUT: one relationship at a time, with bounds that
/// let a longer way to a node be left out and one that does not, both ways and one, for
/// one path and for two, with neither end bound, either and both. And with a WHERE that
/// turns the shortest down: the clause's own leaves what a selector took without it, the
/// path's own has it take from the longer ones.
#[test]
fn no_bound_leaves_out_a_way_that_is_wanted() {
    let mut rng = Rng(SEED.rotate_left(17));
    let bounds = [(0, Some(3)), (1, Some(3)), (1, None), (2, Some(3))];
    let takes = [
        (paths(1), Takes::Paths(1)),
        (paths(2), Takes::Paths(2)),
        (lengths(1), Takes::Lengths(1)),
        (lengths(2), Takes::Lengths(2)),
    ];
    for n in 0..24 {
        let seed = rng.0;
        let s = small(&mut rng);
        for (min, max) in bounds {
            for dir in [0, 1] {
                let shape = single_hop("by bounds", dir, min, max, n % 2 == 0, false);
                let what = format!("graph {n} of seed {seed:#x}, {min} to {max:?}, {dir}: {:?} {:?}", s.v, s.rels);
                let all = all_paths(&s, &shape);
                let longer: Vec<_> = all.iter().filter(|(_, _, r)| r.len() > 1).cloned().collect();
                for (selector, takes) in &takes {
                    for before in ["", "MATCH (a:N)", "MATCH (b:N)", "MATCH (a:N), (b:N)"] {
                        let of = |own: &str, outside: &str| {
                            let mut m = under(selector.clone(), clause_of(&shape));
                            m.paths[0].where_ = cond(own);
                            m.where_ = cond(outside);
                            answered(&s, before, m)
                        };
                        let at = format!("{takes:?} with `{before}` before: {what}");
                        let plain = of("", "");
                        chosen(&all, &plain, *takes).unwrap_or_else(|e| panic!("{e}: {at}"));
                        let kept: Vec<_> = plain.into_iter().filter(|(_, _, r)| r.len() > 1).collect();
                        assert_eq!(of("", "length(p) > 1"), kept, "the clause's WHERE replaces nothing: {at}");
                        let own = of("length(p) > 1", "");
                        chosen(&longer, &own, *takes).unwrap_or_else(|e| panic!("the path's own: {e}: {at}"));
                    }
                }
            }
        }
    }
}

/// THE WAY BACK to the first node over relationships walked both ways, where leaving out a
/// node come to before could lose it: a first node that hangs by one relationship from
/// what may hold cycles or none; a ring as long as it is wide, the only way back being all
/// of it, alone and with nodes hanging from it; two rings of two lengths that meet. With
/// and without a condition that reads the direction walked, under bounds the ring is
/// longer than and shorter, for one path, for more and for whole lengths, neither end
/// bound, either and both.
#[test]
fn the_way_back_is_found_wherever_there_is_one() {
    let mut rng = Rng(SEED.rotate_left(33));
    let ring = |at: usize, long: usize, turn: u64| -> Vec<(usize, usize)> {
        // From node 0 over `long - 1` nodes that begin at `at`, each relationship either way.
        let place = |i: usize| if i.is_multiple_of(long) { 0 } else { at + i - 1 };
        (0..long).map(|i| (place(i), place(i + 1))).map(|(a, b)| if turn >> a & 1 == 0 { (a, b) } else { (b, a) }).collect()
    };
    let mut back = 0;
    for n in 0..32 {
        let seed = rng.0;
        let turn = rng.below(256);
        let mut rels = match n % 4 {
            0 => {
                // Node 0 hangs from another graph.
                let other = small(&mut rng);
                let from = 1 + rng.below(other.v.len() as u64) as usize;
                let mut rels: Vec<_> = other.rels.iter().map(|(a, b)| (a + 1, b + 1)).collect();
                rels.push(if turn.is_multiple_of(2) { (0, from) } else { (from, 0) });
                rels
            }
            1 => ring(1, 3 + n % 5, turn),
            2 => [ring(1, 3, turn), ring(3, 4, turn / 2)].concat(),
            // Node 0 with a relationship to itself and two to another, in some graph.
            _ => small(&mut rng).rels.into_iter().take(4).chain([(0, 0), (0, 1), (1, 0)]).collect(),
        };
        let mut nodes = 1 + rels.iter().map(|(a, b)| *a.max(b)).max().unwrap_or(0);
        if n % 4 == 1 {
            // One node hangs from the ring at its first, one at another.
            rels.extend([(0, nodes), (2, nodes + 1)]);
            nodes += 2;
        }
        let v = (0..nodes).map(|_| rng.below(3) as i64).collect();
        let s = made(v, vec![true; nodes], rels);
        for (min, max, rising) in [(1, None, false), (1, None, true), (1, Some(4), false), (0, None, false), (2, None, false)] {
            let shape = single_hop("the way back", 0, min, max, rising, false);
            let what = format!("graph {n} of seed {seed:#x}, {min} to {max:?}, rising {rising}: {:?} {:?}", s.v, s.rels);
            let all = all_paths(&s, &shape);
            back += all.iter().filter(|(a, b, r)| a == b && r.len() > 2).count();
            if (min, max, rising) == (1, None, false) {
                // A way and the same way round are two, as they are to a MATCH of a length.
                let src = "MATCH p = (a:N)-[:R*1..]-(b:N) RETURN a.at, b.at, [r IN relationships(p) | r.at]";
                assert_eq!(as_places(&text(&s.g, src).expect("answered")), all, "a MATCH of a length: {what}");
            }
            for (selector, takes) in every_selector() {
                for before in ["", "MATCH (a:N)", "MATCH (b:N)", "MATCH (a:N), (b:N)"] {
                    let got = answered(&s, before, under(selector.clone(), clause_of(&shape)));
                    if let Err(e) = chosen(&all, &got, takes) {
                        panic!("the way back: {takes:?} with `{before}` before: {e}: {what}");
                    }
                }
            }
        }
    }
    assert!(back > 100, "the premise: there are ways back of more than two: {back}");
}

/// A LAST NODE THAT ASKS BY THE WAY: the shortest way to it fails its map, a longer one
/// meets it, and no way to a node is left out for a shorter one.
#[test]
fn a_last_node_that_counts_its_way_is_come_to_by_the_longer_one() {
    let g = empty();
    text(
        &g,
        "CREATE (a:Item {k: 0, n: 0}), (b:Item {k: 1, n: 3}), (a)-[:R]->(b), \
         (a)-[:R]->(:Item {k: 2, n: 0})-[:R]->(:Item {k: 3, n: 0})-[:R]->(b)",
    )
    .expect("made");
    for selector in [paths(1), lengths(1)] {
        let mut m = under(selector.clone(), repeated("(a:Item {k: 0})", ("(x)-[r:R]->(y)", ""), "(b {n: size(r)})", ""));
        let rows = tree(&g, single("", m.clone(), "RETURN size(r) AS n")).expect("answered");
        assert_eq!(rows, vec![vec![Value::Int(3)]], "{selector:?}: by the longer way");
        // A relationship of a length as well, whose list the map reads.
        let rel = path("()-[r:R*1..]->()").hops.remove(0).0;
        m.paths[0].steps[0].0 = PathStep::Hop(rel);
        let rows = tree(&g, single("", m, "RETURN size(r) AS n")).expect("answered");
        assert_eq!(rows, vec![vec![Value::Int(3)]], "{selector:?}: over a relationship of a length");
    }
}

/// A STEP AFTER A REPEATED PART reads the part's names in its maps, the relationship's and
/// its node's: they are lists by then, as long as the way so far.
#[test]
fn a_step_after_a_repeated_part_reads_its_lists() {
    let g = empty();
    text(
        &g,
        "CREATE (:Item {k: 0})-[:R]->(one:Item {k: 1})-[:R]->(two:Item {k: 2}), \
         (one)-[:S {w: 5}]->(:Goal {n: 1}), (two)-[:S {w: 2}]->(:Goal {n: 2}), (two)-[:S {w: 5}]->(:Goal {n: 5})",
    )
    .expect("made");
    for (what, hop, end, wants) in [
        ("the relationship's", "()-[s:S {w: size(r)}]->()", "(b)", vec![2]),
        ("its node's", "()-[s:S]->()", "(b {n: size(r)})", vec![1, 2]),
    ] {
        for selector in [None, lengths(9)] {
            let mut m = under(selector.clone(), repeated("(a:Item {k: 0})", ("(x)-[r:R]->(y)", ""), "()", ""));
            m.paths[0].steps.push((PathStep::Hop(path(hop).hops.remove(0).0), path(end).start));
            let rows = tree(&g, single("", m, "RETURN size(r) AS n ORDER BY n")).expect("answered");
            let got: Vec<i64> = rows.iter().map(|r| int(&r[0])).collect();
            assert_eq!(got, wants, "{what}, {selector:?}");
        }
    }
}

/// ITS NAMES: a list for each of a repeated part's, in the order it was written whichever
/// end the walk began at, empty for no repetition; and nulls where an optional one finds
/// nothing.
#[test]
fn a_repeated_parts_names_are_lists_in_the_order_written() {
    let g = empty();
    text(&g, "CREATE (:Item {k: 0})-[:NEXT {w: 1}]->(:Item {k: 1})-[:NEXT {w: 2}]->(:Item {k: 2, end: true})").expect("made");
    let lists = "RETURN [n IN x | n.k] AS x, [n IN y | n.k] AS y, [n IN r | n.w] AS r";
    let expect = |rows: Vec<Vec<Value>>| -> Vec<Vec<i64>> {
        assert_eq!(rows.len(), 1, "one path: {rows:?}");
        rows[0].iter().map(ints).collect()
    };
    let part = ("(x)-[r:NEXT]->(y)", "");
    for (what, start, end) in [
        ("from its first node", "(a:Item {k: 0})", "(b {k: 2})"),
        ("from its last node", "(a)", "(b:Item {k: 2})"),
    ] {
        let mut m = repeated(start, part, end, "");
        if start == "(a)" {
            m.where_ = cond("size(x) = 2");
        }
        let got = expect(tree(&g, single("", m, lists)).expect("answered"));
        assert_eq!(got, [vec![0, 1], vec![1, 2], vec![1, 2]], "{what}");
    }
    let mut none = repeated("(a:Item {k: 2})", part, "(b:Item)", "");
    if let PathStep::Group(g) = &mut none.paths[0].steps[0].0 {
        g.min = 0;
    }
    let got = expect(tree(&g, single("", none, lists)).expect("answered"));
    assert_eq!(got, [vec![], vec![], Vec::<i64>::new()], "no repetition");
    let optional = MatchPaths { optional: true, ..repeated("(a:Item {k: 2})", part, "(b)", "") };
    let rows = tree(&g, single("", optional, "RETURN a, x, b")).expect("answered");
    assert_eq!(rows, vec![vec![Value::Null; 3]], "an optional one that finds nothing");
}

/// A SELECTOR CHOOSES FIRST: the clause's WHERE is asked of what it took, and the path's
/// own condition of what it may take.
#[test]
fn a_where_after_a_selector_replaces_nothing() {
    let g = empty();
    text(&g, "CREATE (a:Item {k: 0})-[:NEXT]->(b:Item {k: 1}), (a)-[:NEXT]->(:Item {k: 5})-[:NEXT]->(b)").expect("made");
    let of = |outside: &str, own: &str| {
        let mut m = under(paths(1), repeated("(a:Item {k: 0})", ("(x)-[r:NEXT]->(y)", ""), "(b:Item {k: 1})", outside));
        m.paths[0].where_ = cond(own);
        let rows = tree(&g, single("", m, "RETURN size(r) AS n")).expect("answered");
        rows.iter().map(|r| int(&r[0])).collect::<Vec<_>>()
    };
    assert_eq!(of("", ""), [1], "the shortest");
    assert_eq!(of("size(r) > 1", ""), Vec::<i64>::new(), "the shortest, turned down by the WHERE");
    assert_eq!(of("", "size(r) > 1"), [2], "the shortest of those the path allows");
    for bad in [Expr::Int(0), Expr::Int(-1), Expr::Str("two".to_string())] {
        let m = under(Some(PathSelector::Paths(bad.clone())), repeated("(a:Item)", ("(x)-[r]->(y)", ""), "(b)", ""));
        let got = tree(&g, single("", m, "RETURN size(r) AS n"));
        assert!(got.is_err_and(|e| e.to_string().contains("positive number")), "{bad:?} is no count");
    }
}

/// NO RELATIONSHIP TWICE AMONG THE PATHS of a clause, and a second path joins the first.
#[test]
fn the_paths_of_a_clause_share_no_relationship() {
    let g = empty();
    text(&g, "CREATE (:Item {k: 0})-[:NEXT]->(:Item {k: 1})-[:NEXT]->(:Item {k: 2})").expect("made");
    let mut m = repeated("(a:Item)", ("(x)-[r]->(y)", ""), "(b)", "");
    let second = repeated("(b)", ("(z)-[s]-(w)", ""), "(c)", "");
    m.paths.extend(second.paths);
    let rows = tree(&g, single("", m, "RETURN a.k AS a, b.k AS b, c.k AS c ORDER BY a, b, c")).expect("answered");
    let got: Vec<Vec<i64>> = rows.iter().map(|r| r.iter().map(int).collect()).collect();
    // From 0 to 1 and on to 2. A first path that ends at 2 went over the one relationship
    // there is at 2, and leaves the second none.
    assert_eq!(got, [vec![0, 1, 2]], "each relationship once");
}

/// `label` and `ty` hidden.
fn hides(label: &[&str], ty: &[&str]) -> Option<Arc<AccessScope>> {
    let all = |names: &[&str]| Visibility { only: None, hidden: names.iter().map(|n| n.to_string()).collect() };
    Some(Arc::new(AccessScope { labels: all(label), types: all(ty), ..AccessScope::default() }))
}

/// 0 to 9 over one node that is `Shut`, over two that are not, and over three; and by a
/// relationship that is `SHUT`. The `Shut` node alone has `z` 0.
fn guarded() -> Graph {
    let g = empty();
    text(
        &g,
        "CREATE (a:Item {k: 0, z: 1}), (b:Item {k: 9, z: 1}), \
         (a)-[:NEXT]->(:Item:Shut {k: 1, z: 0})-[:NEXT]->(b), \
         (a)-[:NEXT]->(:Item {k: 2, z: 1})-[:NEXT]->(:Item {k: 3, z: 1})-[:NEXT]->(b), \
         (a)-[:NEXT]->(:Item {k: 4, z: 1})-[:NEXT]->(:Item {k: 5, z: 1})-[:NEXT]->(:Item {k: 6, z: 1})-[:NEXT]->(b), \
         (a)-[:SHUT]->(b)",
    )
    .expect("made");
    g
}

/// The lengths of the paths from 0 to 9 over any relationship, shortest first.
fn guarded_lengths(g: &Graph, scope: Option<Arc<AccessScope>>, selector: Option<PathSelector>, inside: &str) -> Result<Vec<i64>, RunError> {
    let m = under(selector, repeated("(a:Item {k: 0})", ("(x)-[r]->(y)", inside), "(b:Item {k: 9})", ""));
    let rows = with_access(scope, || tree(g, single("", m, "RETURN size(r) AS n ORDER BY n")))?;
    Ok(rows.iter().map(|r| int(&r[0])).collect())
}

/// A HIDDEN NODE OR RELATIONSHIP IS NOT THERE: not on a path, not counted among the
/// lengths a selector takes, and not told of by an error.
#[test]
fn what_a_session_may_not_see_is_not_there() {
    let g = guarded();
    let both = || hides(&["Shut"], &["SHUT"]);
    for (what, scope, selector, wants) in [
        ("all of it", None, None, vec![1, 2, 3, 4]),
        ("the shortest of all", None, paths(1), vec![1]),
        ("a hidden type", hides(&[], &["SHUT"]), paths(1), vec![2]),
        ("a hidden node too", both(), paths(1), vec![3]),
        ("every path", both(), None, vec![3, 4]),
        ("all of the shortest", both(), lengths(1), vec![3]),
        ("two lengths", both(), lengths(2), vec![3, 4]),
        ("more than there are", both(), paths(9), vec![3, 4]),
    ] {
        assert_eq!(guarded_lengths(&g, scope, selector, "").expect("answered"), wants, "{what}");
    }
    // The only way.
    text(&g, "MATCH (n:Item) WHERE n.k IN [2, 5] SET n:Shut").expect("shut");
    assert_eq!(guarded_lengths(&g, both(), paths(1), "").expect("answered"), Vec::<i64>::new(), "no way is left");
    // A first node that may not be seen begins none, and a last one ends none.
    for (what, start, end) in [("a hidden first node", "(a:Item {k: 1})", "(b)"), ("a hidden last node", "(a:Item)", "(b {k: 1})")] {
        let m = || repeated(start, ("(x)-[r:NEXT]->(y)", ""), end, "");
        let rows = |scope| with_access(scope, || tree(&g, single("", m(), "RETURN size(r) AS n"))).expect("answered").len();
        assert_eq!((rows(None), rows(both())), (1, 0), "{what}");
    }
}

/// A CONDITION IS NOT ASKED OF WHAT MAY NOT BE SEEN: one that fails on the hidden node
/// alone fails for the session that sees it, and for no other.
#[test]
fn an_error_tells_nothing_of_a_hidden_node() {
    let g = guarded();
    let hidden = || hides(&["Shut"], &["SHUT"]);
    let fails = "10 / y.z > 0";
    for (what, scope, selector) in [("every path", hidden(), None), ("the shortest", hidden(), paths(1)), ("lengths", hidden(), lengths(2))] {
        assert!(guarded_lengths(&g, None, selector.clone(), fails).is_err(), "{what}: the condition fails on it");
        let got = guarded_lengths(&g, scope, selector, fails);
        assert!(got.as_ref().is_ok_and(|n| n.first() == Some(&3)), "{what}: a hidden node was asked: {got:?}");
    }
    // Of a relationship too, in a map and in a condition, one that may not be seen.
    let q = |inner: &str, inside: &str| repeated("(a:Item {k: 0})", (inner, inside), "(b:Item {k: 9})", "");
    text(&g, "MATCH (:Item {k: 0})-[r:SHUT]->() SET r.z = 0").expect("set");
    let by = "10 / coalesce(r.z, 1) > 0";
    let run = |scope| with_access(scope, || tree(&g, single("", q("(x)-[r]->(y)", by), "RETURN size(r) AS n")));
    assert!(run(None).is_err(), "the condition fails on the hidden relationship");
    assert_eq!(run(hidden()).expect("a hidden relationship was asked").len(), 2);
}

type Beside<'b> = (&'b str, &'b str, bool);

/// Whether a transaction that ran `reads` and then wrote is refused where `beside` was
/// committed between.
fn refused(make: &dyn Fn() -> Graph, reads: &dyn Fn(&Graph), beside: &str) -> bool {
    let g = make();
    g.set_precision_locking(true);
    let (txn, ()) = g.with_txn(g.open_txn(), || {
        reads(&g);
        text(&g, "CREATE (:Kept)").expect("written");
    });
    text(&g, beside).unwrap_or_else(|e| panic!("{beside}: {e}"));
    match g.commit_owned(txn) {
        Ok(()) => false,
        Err(GraphError::TxnConflict) => true,
        Err(e) => panic!("the commit failed otherwise than by a conflict: {e:?}"),
    }
}

/// BESIDE ANOTHER SESSION: a relationship made at the first node, in the middle and at the
/// last, a node turned down that changes, and a path found that goes, each refuse the
/// commit; what no path could meet does not.
#[test]
fn a_path_made_meanwhile_refuses_the_commit() {
    let make = || {
        let g = empty();
        text(&g, "CREATE (:Item {k: 0})-[:NEXT]->(:Item {k: 1})-[:NEXT]->(:Item {k: 2, shut: true})-[:NEXT]->(:Item {k: 3}), (:Box)")
            .expect("made");
        g
    };
    let cases: [Beside<'_>; 7] = [
        ("at the first node", "MATCH (n:Item {k: 0}) CREATE (n)-[:NEXT]->(:Item {k: 9})", true),
        ("where it stood in the middle", "MATCH (n:Item {k: 1}) CREATE (n)-[:NEXT]->(:Item {k: 9})", true),
        ("a condition of a node turned down", "MATCH (n:Item {k: 2}) SET n.shut = false", true),
        ("a relationship it went over", "MATCH (:Item {k: 0})-[r:NEXT]->() DELETE r", true),
        ("a relationship of another type", "MATCH (n:Item {k: 1}) CREATE (n)-[:OTHER]->(:Item {k: 9})", false),
        ("past the node turned down", "MATCH (n:Item {k: 3}) CREATE (n)-[:NEXT]->(:Item {k: 9})", false),
        ("a node of its own", "CREATE (:Box)", false),
    ];
    for selector in [None, paths(1), lengths(1)] {
        for (what, beside, refuses) in cases {
            let reads = |g: &Graph| {
                let part = ("(x)-[r:NEXT]->(y)", "coalesce(y.shut, false) = false");
                let m = under(selector.clone(), repeated("(a:Item {k: 0})", part, "(b)", ""));
                tree(g, single("", m, "RETURN size(r) AS n")).expect("answered");
            };
            assert_eq!(refused(&make, &reads, beside), refuses, "{what}, under {selector:?}");
        }
    }
}

/// WHAT A REFUSED COMMIT TELLS OF A HIDDEN NODE, beside a MATCH of a length over the same
/// graph: no more than that one does.
#[test]
fn a_refused_commit_tells_no_more_of_a_hidden_node_than_a_match_does() {
    let scope = || hides(&["Shut"], &["SHUT"]);
    let as_paths = |g: &Graph| {
        guarded_lengths(g, scope(), paths(1), "").expect("answered");
    };
    let as_a_length = |g: &Graph| {
        let src = "MATCH (a:Item {k: 0})-[r*]->(b:Item {k: 9}) RETURN size(r) AS n";
        with_access(scope(), || text(g, src)).expect("answered");
    };
    // Beside each: whether this walk's commit is refused, and a MATCH of a length's.
    for (what, beside, told) in [
        ("changed", "MATCH (n:Shut) SET n.z = 5", (true, true)),
        ("gone", "MATCH (n:Shut) DETACH DELETE n", (true, true)),
        ("joined to another", "MATCH (n:Shut) CREATE (n)-[:NEXT]->(:Item {k: 9})", (false, true)),
    ] {
        let (paths, length) = (refused(&guarded, &as_paths, beside), refused(&guarded, &as_a_length, beside));
        // Of a node it may not see a session is told by its commit that it changed, by this
        // walk as by a MATCH's: both read the node to know that it may not be seen.
        assert!(length || !paths, "a hidden node {what}: this walk is refused: {paths}; a MATCH: {length}");
        assert_eq!((paths, length), told, "a hidden node {what}: what this walk's commit and a MATCH's tell");
    }
}

/// Twelve nodes, each joined to each.
fn dense() -> Graph {
    let g = empty();
    text(&g, "UNWIND range(0, 11) AS i CREATE (:Item {k: i})").expect("made");
    text(&g, "MATCH (a:Item), (b:Item) WHERE a.k < b.k CREATE (a)-[:NEXT]->(b)").expect("made");
    g
}

/// MORE PATHS THAN CAN BE WALKED end by what a statement may hold, or as soon as it is
/// told to stop; a bound no walk comes to costs nothing.
#[test]
fn paths_without_number_end_by_their_room_or_a_cancel() {
    let many = |selector: Option<PathSelector>| {
        let mut m = under(selector, repeated("(a:Item {k: 0})", ("(x)-[r]-(y)", ""), "(b)", ""));
        if let PathStep::Group(g) = &mut m.paths[0].steps[0].0 {
            g.max = Some(i64::MAX.unsigned_abs());
        }
        single("", m, "RETURN count(*) AS n")
    };
    for selector in [None, paths(i64::MAX)] {
        let g = dense();
        g.set_row_budget(Some(20_000));
        assert!(tree(&g, many(selector.clone())).is_err(), "{selector:?}: past its room");
        let g = dense();
        g.set_row_budget(None);
        let stop = Arc::new(AtomicBool::new(false));
        let set = Arc::clone(&stop);
        let told = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            set.store(true, Ordering::Release);
            Instant::now()
        });
        let got = crate::with_cancel(Some(stop), || tree(&g, many(selector.clone())));
        let ended = Instant::now();
        assert!(matches!(got, Err(RunError::Cancelled)), "{selector:?}: {got:?}");
        let after = ended.saturating_duration_since(told.join().expect("told"));
        assert!(after < Duration::from_secs(1), "{selector:?}: it ended {after:?} after it was told");
    }
    // The shortest to each node comes to an end here: no node is walked from twice.
    let g = dense();
    let rows = tree(&g, many(paths(1))).expect("answered");
    assert_eq!(int(&rows[0][0]), 12, "one to each node, and one back to the first");
}

/// A walk of `m`'s one path from node `id`, for what no statement can bring about.
fn walk_of<T>(g: &Graph, m: &MatchPaths, id: u64, f: impl FnOnce(&mut Walk<'_>) -> T) -> T {
    let (base, params) = (Row::new(), BTreeMap::new());
    let legs = legs(g, &m.paths[0]);
    let first = Link::new(0, None, 0, id);
    f(&mut Walk {
        graph: g,
        params: &params,
        path: &m.paths[0],
        legs: &legs,
        seen: None,
        base: &base,
        used: &[],
        links: vec![first],
        held: crate::stmt_memory::Charge::new(),
        reads: Meter::new(),
        making: Making::new(),
    })
}

fn id_of(g: &Graph, src: &str) -> u64 {
    u64::try_from(int(&text(g, src).expect("found")[0][0])).expect("an id")
}

/// WHAT A WALK HAS LET GO IS NOT COUNTED: more than a hundred thousand paths of two, one
/// after another, under a budget none of them comes near.
#[test]
fn paths_told_one_by_one_are_not_added_up() {
    let g = empty();
    text(&g, "CREATE (c:Hub {k: -9}) WITH c UNWIND range(0, 319) AS i CREATE (c)-[:R]->(:Leaf {k: i})").expect("made");
    g.set_row_budget(Some(2_000));
    let mut m = repeated("(a:Leaf)", ("(x)-[r:R]-(y)", ""), "(b:Leaf)", "a.k + b.k = 1");
    if let PathStep::Group(g) = &mut m.paths[0].steps[0].0 {
        (g.min, g.max) = (2, Some(2));
    }
    let rows = tree(&g, single("", m, "RETURN a.k AS a, b.k AS b ORDER BY a")).expect("held within its budget");
    let got: Vec<Vec<i64>> = rows.iter().map(|r| r.iter().map(int).collect()).collect();
    assert_eq!(got, [vec![0, 1], vec![1, 0]], "of 320 times 319 paths the two the WHERE keeps");
}

/// A RELATIONSHIP GONE since its node's were listed is on no path: named or not a name of
/// the path, it is dropped without an error.
#[test]
fn a_relationship_gone_meanwhile_is_on_no_path() {
    let g = empty();
    text(&g, "CREATE (:Item {k: 0}), (:Item {k: 1})").expect("made");
    let (from, to) = (id_of(&g, "MATCH (n:Item {k: 0}) RETURN id(n) AS i"), id_of(&g, "MATCH (n:Item {k: 1}) RETURN id(n) AS i"));
    let mut named = repeated("(a)", ("(x)-[]->(y)", ""), "(b)", "");
    named.paths[0].var = Some("p".to_string());
    let m = repeated("(a)", ("(x)-[r]->(y)", ""), "(b)", "");
    for (what, m) in [("its own name", m), ("the path's", named)] {
        let told = walk_of(&g, &m, from, |walk| {
            let place = Some(Place { leg: 0, repetition: 0, hop: 0 });
            walk.links.push(Link::new(0, place, 999_999, to));
            walk.whole(1, false).map(|row| row.is_some())
        });
        assert!(matches!(told, Ok(false)), "{what}: {told:?}");
    }
}

/// THE WAY BACK to the first node, over relationships that may be walked both ways, is
/// looked for from each relationship of it, a node once for each: the row budget ends that
/// search where it is long, and a cancel does. From a node that hangs by one relationship
/// it comes to an end, and where more than the shortest is wanted it is left to its budget.
#[test]
fn the_search_for_a_way_back_is_ended_by_its_budget_and_a_cancel() {
    let g = empty();
    text(&g, "UNWIND range(0, 199) AS i CREATE (:Item {k: i})").expect("made");
    text(&g, "MATCH (a:Item), (b:Item) WHERE b.k = a.k + 1 CREATE (a)-[:R]->(b)").expect("made");
    let part = ("(x)-[r:R]-(y)", "");
    let back = || under(paths(1), repeated("(a:Item {k: 0})", part, "(a)", ""));
    let answer = |m: MatchPaths| tree(&g, single("", m, "RETURN size(r) AS n"));
    g.set_row_budget(Some(500));
    assert!(answer(back()).expect("within its budget").is_empty(), "a row of nodes has no way back");
    g.set_row_budget(Some(60));
    assert!(answer(back()).is_err(), "past its budget");
    let id = id_of(&g, "MATCH (n:Item {k: 0}) RETURN id(n) AS i");
    let m = back();
    let told = crate::with_cancel(Some(Arc::new(AtomicBool::new(true))), || {
        walk_of(&g, &m, id, |walk| walk.by_length(Takes::Paths(1), false, Some(id), Ways::Back, &mut |_, _| Ok(())))
    });
    assert!(matches!(told, Err(RunError::Cancelled)), "{told:?}");
    // Twelve nodes joined each to each, and one that hangs from them by a single
    // relationship, which no way back can go over twice.
    let g = dense();
    text(&g, "MATCH (n:Item {k: 3}) CREATE (:Tail {k: 99})-[:NEXT]->(n)").expect("made");
    g.set_row_budget(Some(5_000));
    let of = |selector: Option<PathSelector>, end: &str| {
        let m = under(selector, repeated("(a:Tail)", ("(x)-[r:NEXT]-(y)", ""), end, ""));
        tree(&g, single("", m, "RETURN b.k AS k")).map(|rows| rows.len())
    };
    for end in ["(b:Item)", "(b)"] {
        assert_eq!(of(paths(1), end).expect("it comes to an end"), 12, "{end}: one to each other node, and none back");
    }
    assert!(of(paths(2), "(b)").is_err(), "two of each are looked for by every way, to the budget");
}

/// A PATH AS LONG AS IT LIKES costs no stack: thousands of nodes in a row, on a small one.
#[test]
fn a_long_path_is_walked_on_a_small_stack() {
    let walked = std::thread::Builder::new().stack_size(4 << 20).spawn(|| {
        let g = empty();
        let mut ids = Vec::new();
        for k in 0..3_000 {
            let props = BTreeMap::from([("k".to_string(), Value::Int(k))]);
            ids.push(g.create_node(&["Item".to_string()], &props).expect("a node"));
        }
        for w in ids.windows(2) {
            g.create_rel(w[0], "NEXT", w[1], &BTreeMap::new()).expect("a relationship");
        }
        let part = ("(x)-[r:NEXT]->(y)", "");
        let m = || repeated("(a:Item {k: 0})", part, "(b:Item {k: 2999})", "");
        for selector in [None, paths(1)] {
            let rows = tree(&g, single("", under(selector, m()), "RETURN size(r) AS n")).expect("answered");
            assert_eq!(rows, vec![vec![Value::Int(2_999)]]);
        }
    });
    walked.expect("a thread").join().expect("walked");
}
