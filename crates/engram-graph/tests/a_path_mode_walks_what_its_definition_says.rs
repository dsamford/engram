//! `REPEATABLE ELEMENTS`, `WALK`, `TRAIL` and `ACYCLIC` as they are written: against every
//! path there is on small graphs, told by a walk of the test's own that knows nothing but
//! the definition; among the paths of one MATCH; for a session that may not see all; and
//! beside another session's commit.
#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use engram_cypher::{Value, parse_any};
use engram_graph::access::{AccessScope, Visibility, with_access};
use engram_graph::{Graph, GraphError, RunError, run_stmt, with_cancel};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn empty() -> Graph {
    Graph::new(Store::new(), Realm(1), Namespace(1))
}

fn run(g: &Graph, src: &str) -> Result<Vec<Vec<Value>>, RunError> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).map(|r| r.rows)
}

fn rows(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    run(g, src).unwrap_or_else(|e| panic!("{src}: {e}"))
}

fn int(v: &Value) -> i64 {
    match v {
        Value::Int(i) => *i,
        other => panic!("{other:?}"),
    }
}

/// The rows as numbers, sorted.
fn numbers(g: &Graph, src: &str) -> Vec<Vec<i64>> {
    let mut out: Vec<Vec<i64>> = rows(g, src).iter().map(|r| r.iter().map(int).collect()).collect();
    out.sort();
    out
}

/// Numbers that look random and are the same every time.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }
}

/// Two to five nodes and one to five relationships, parallel ones and loops among them.
fn small(rng: &mut Rng) -> (Graph, usize, Vec<(usize, usize)>) {
    let g = empty();
    let nodes = 2 + rng.below(4);
    let at = |i: usize| BTreeMap::from([("at".to_string(), Value::Int(i as i64))]);
    let ids: Vec<u64> = (0..nodes).map(|n| g.create_node(&["N".to_string()], &at(n)).expect("a node")).collect();
    let mut rels = Vec::new();
    for r in 0..1 + rng.below(5) {
        let (a, b) = (rng.below(nodes), rng.below(nodes));
        g.create_rel(ids[a], "R", ids[b], &at(r)).expect("a relationship");
        rels.push((a, b));
    }
    (g, nodes, rels)
}

/// Hops by their direction (1 out, -1 in, 0 either), repeated within bounds.
type Leg = (&'static [i8], usize, Option<usize>);

const SHAPES: [&[Leg]; 11] = [
    &[(&[1], 1, Some(3))],
    &[(&[0], 1, Some(3))],
    &[(&[0], 0, Some(2))],
    &[(&[-1], 2, Some(3))],
    &[(&[0], 1, None)],
    &[(&[1], 1, None)],
    &[(&[0], 0, None)],
    &[(&[1, -1], 1, Some(2))],
    &[(&[1], 0, Some(2)), (&[0], 1, Some(2))],
    &[(&[0], 1, Some(1))],
    &[(&[1], 1, Some(1)), (&[-1], 1, Some(1))],
];

/// `legs` as a statement writes them, from `(a:N)` to `(b:N)`.
fn written(legs: &[Leg]) -> String {
    let mut out = String::from("(a:N)");
    for (at, (hops, min, max)) in legs.iter().enumerate() {
        let one = |dir: &i8| match dir {
            1 => "-[:R]->",
            -1 => "<-[:R]-",
            _ => "-[:R]-",
        };
        let times = match max {
            Some(1) if *min == 1 => String::new(),
            Some(max) => format!("{{{min},{max}}}"),
            None => format!("{{{min},}}"),
        };
        match hops {
            [dir] => out.push_str(&format!("{}{times}", one(dir))),
            _ => {
                let part: String = hops.iter().map(|d| format!("{}()", one(d))).collect();
                out.push_str(&format!(" ((){part}){times} "));
            }
        }
        out.push_str(if at + 1 == legs.len() { "(b:N)" } else { "()" });
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Once {
    Nothing,
    Relationships,
    Nodes,
}

/// A path by the places of its first node, its last and its relationships.
type Told = (i64, i64, Vec<i64>);

/// Every path of `legs`: each way to share out the repetitions, and each walk of it.
fn all_paths(nodes: usize, rels: &[(usize, usize)], legs: &[Leg], once: Once) -> Vec<Told> {
    let mut ways: Vec<Vec<i8>> = vec![Vec::new()];
    for (hops, min, max) in legs {
        let most = max.unwrap_or(rels.len()).max(*min);
        ways = ways.iter().flat_map(|w| (*min..=most).map(move |n| [w.clone(), hops.repeat(n)].concat())).collect();
    }
    let mut out = Vec::new();
    for way in &ways {
        for first in 0..nodes {
            let mut paths: Vec<(Vec<usize>, Vec<i64>)> = vec![(vec![first], Vec::new())];
            for dir in way {
                let mut longer = Vec::new();
                for (passed, over) in &paths {
                    let here = passed[passed.len() - 1];
                    for (r, (a, b)) in rels.iter().enumerate() {
                        let out_of = (*dir >= 0 && *a == here).then_some(*b);
                        let into = (*b == here && (*dir < 0 || *dir == 0 && a != b)).then_some(*a);
                        for to in out_of.into_iter().chain(into) {
                            let again = match once {
                                Once::Nothing => false,
                                Once::Relationships => over.contains(&(r as i64)),
                                Once::Nodes => passed.contains(&to),
                            };
                            if !again {
                                let (mut passed, mut over) = (passed.clone(), over.clone());
                                passed.push(to);
                                over.push(r as i64);
                                longer.push((passed, over));
                            }
                        }
                    }
                }
                paths = longer;
            }
            out.extend(paths.into_iter().map(|(p, over)| (first as i64, p[p.len() - 1] as i64, over)));
        }
    }
    out.sort();
    out
}

fn answered(g: &Graph, src: &str) -> Vec<Told> {
    let list = |v: &Value| match v {
        Value::List(all) => all.iter().map(int).collect(),
        other => panic!("{other:?}"),
    };
    let src = format!("{src} RETURN a.at AS a, b.at AS b, [r IN relationships(p) | r.at] AS r");
    let mut out: Vec<Told> = rows(g, &src).iter().map(|r| (int(&r[0]), int(&r[1]), list(&r[2]))).collect();
    out.sort();
    out
}

/// Whether `got` is what a selector may take of `all`: for each pair the `k` shortest, or
/// all of the `k` shortest lengths, each a path there is and none more often than it is.
fn is_chosen(all: &[Told], got: &[Told], k: usize, lengths: bool) -> Result<(), String> {
    let mut pairs: BTreeMap<(i64, i64), (Vec<usize>, Vec<usize>)> = BTreeMap::new();
    for (a, b, r) in all {
        pairs.entry((*a, *b)).or_default().0.push(r.len());
    }
    for told in got {
        let times = |of: &[Told]| of.iter().filter(|o| *o == told).count();
        if times(got) > times(all) {
            return Err(format!("{told:?} is told {} times", times(got)));
        }
        pairs.entry((told.0, told.1)).or_default().1.push(told.2.len());
    }
    for (pair, (mut there, mut taken)) in pairs {
        there.sort_unstable();
        taken.sort_unstable();
        if lengths {
            let mut each = there.clone();
            each.dedup();
            each.truncate(k);
            there.retain(|l| each.contains(l));
        } else {
            there.truncate(k);
        }
        if taken != there {
            return Err(format!("{pair:?}: of the lengths {taken:?} and not {there:?}"));
        }
    }
    Ok(())
}

/// AGAINST THE DEFINITION: every path, and what each selector may take of them, for each
/// way to write each mode, with neither end bound before, the last, and both.
#[test]
fn each_mode_answers_what_its_definition_says() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let modes = [
        ("", "TRAIL", Once::Relationships),
        ("DIFFERENT RELATIONSHIPS", "WALK", Once::Relationships),
        ("", "ACYCLIC", Once::Nodes),
        ("REPEATABLE ELEMENTS", "", Once::Nothing),
        ("REPEATABLE ELEMENTS", "WALK", Once::Nothing),
    ];
    let selectors =
        [("SHORTEST 1", 1, false), ("SHORTEST 2", 2, false), ("ALL SHORTEST", 1, true), ("SHORTEST 2", 2, true)];
    let mut found = 0;
    for n in 0..110 {
        let (g, nodes, rels) = small(&mut rng);
        let legs = SHAPES[n % SHAPES.len()];
        let path = written(legs);
        for (among, mode, once) in modes {
            // Without an upper bound a walk is refused.
            if once == Once::Nothing && legs.iter().any(|(_, _, max)| max.is_none()) {
                continue;
            }
            let all = all_paths(nodes, &rels, legs, once);
            found += all.len();
            for before in ["", "MATCH (b:N) ", "MATCH (a:N), (b:N) "] {
                let src = format!("{before}MATCH {among} p = {mode} {path}");
                assert_eq!(answered(&g, &src), all, "every path of graph {n}, {rels:?}: {src}");
                for (selector, k, lengths) in selectors {
                    let groups = if lengths && k > 1 { "GROUPS" } else { "" };
                    let src = format!("{before}MATCH {among} p = {selector} {mode} {groups} {path}");
                    if let Err(e) = is_chosen(&all, &answered(&g, &src), k, lengths) {
                        panic!("what a selector takes of graph {n}, {rels:?}: {e}: {src}");
                    }
                }
            }
        }
    }
    assert!(found > 2_000, "the graphs hold paths: {found}");
}

/// ON A RING an ACYCLIC path comes back to no node, its first among them, though a path
/// whose relationships differ does.
#[test]
fn an_acyclic_path_does_not_end_where_it_began() {
    let g = empty();
    rows(&g, "CREATE (a:N {k: 0})-[:R]->(b:N {k: 1})-[:R]->(:N {k: 2})-[:R]->(a)");
    let back = |mode: &str, end: &str| rows(&g, &format!("MATCH {mode} (a:N)-[:R]->{end} RETURN a.k AS k")).len();
    for selector in ["", "SHORTEST 1", "ALL SHORTEST", "SHORTEST 9"] {
        assert_eq!(back(&format!("{selector} ACYCLIC"), "+(b:N)"), 6, "{selector}: none back to its first node");
        assert_eq!(back(&format!("{selector} ACYCLIC"), "+(a)"), 0, "{selector}: none back to its first node by name");
        assert_eq!(back(selector, "+(b:N)"), 9, "{selector}: a ring is a path of relationships that differ");
        assert_eq!(back(&format!("{selector} ACYCLIC"), "*(a)"), 3, "{selector}: a node alone is one");
    }
}

/// AMONG THE PATHS OF ONE MATCH a relationship stands once, in the first and the third as
/// in two side by side, an ACYCLIC path's too; under REPEATABLE ELEMENTS as often as it
/// fits, and in a MATCH of nothing repeated as well.
#[test]
fn the_paths_of_a_match_share_what_its_mode_lets_them() {
    let g = empty();
    rows(&g, "CREATE (a:Item {k: 0})-[:R]->(b:Item {k: 1}), (b)-[:R]->(a)");
    let n = |src: &str| numbers(&g, &format!("MATCH {src} RETURN count(*) AS n"))[0][0];
    let three = "(a:Item {k: 0}) ((x)-[r]->(y)){1} (b), (b)-[s]-(c), (c)-[t]-(d)";
    assert_eq!(n(three), 0, "the third path goes over none of the first's");
    // One relationship out, either of two back, either of two on.
    assert_eq!(n(&format!("REPEATABLE ELEMENTS {three}")), 4, "each path goes over any");
    assert_eq!(n("ACYCLIC (a:Item {k: 0})-[r]->(b), (b)-[s]-(c), (c)-[t]-(d)"), 0, "an ACYCLIC one's stand once too");

    let g = empty();
    rows(&g, "CREATE (:Item {k: 0})-[:R]->(:Item {k: 1})<-[:R]-(:Item {k: 2})");
    let ends = |mode: &str| numbers(&g, &format!("MATCH {mode} (a)-->(b)<--(c) RETURN a.k AS a, c.k AS c"));
    assert_eq!(ends(""), [[0, 2], [2, 0]]);
    assert_eq!(ends("ACYCLIC"), [[0, 2], [2, 0]]);
    assert_eq!(ends("REPEATABLE ELEMENTS"), [[0, 0], [0, 2], [2, 0], [2, 2]], "there and back over one");
    let count = "MATCH (b {k: 1}) RETURN COUNT { REPEATABLE ELEMENTS (a)-->(b)<--(c) } AS n";
    assert_eq!(numbers(&g, count), [[4]], "in a subquery's braces");
}

/// A HIDDEN NODE OR RELATIONSHIP IS NOT THERE: what a session that may not see them is
/// told is what one that sees all is told of a graph without them.
#[test]
fn what_a_session_may_not_see_is_walked_by_no_mode() {
    let made = |hidden: bool| {
        let g = empty();
        rows(
            &g,
            "CREATE (a:Item {k: 0})-[:NEXT]->(b:Item {k: 1})-[:NEXT]->(:Item {k: 2})-[:NEXT]->(a), (b)-[:NEXT]->(a)",
        );
        if hidden {
            rows(
                &g,
                "MATCH (a:Item {k: 0}), (b:Item {k: 1}), (c:Item {k: 2}) \
                 CREATE (a)-[:NEXT]->(:Item:Shut {k: 8})-[:NEXT]->(b), (a)-[:SHUT]->(c), (c)-[:SHUT]->(c)",
            );
        }
        g
    };
    let all = |names: &[&str]| Visibility { only: None, hidden: names.iter().map(|n| n.to_string()).collect() };
    let scope = AccessScope { labels: all(&["Shut"]), types: all(&["SHUT"]), ..AccessScope::default() };
    let (whole, without) = (made(true), made(false));
    for form in [
        "REPEATABLE ELEMENTS (a:Item)--{1,3}(b)",
        "REPEATABLE ELEMENTS (a:Item)-->(m)<--(b)",
        "REPEATABLE ELEMENTS SHORTEST 2 GROUPS (a:Item)--{1,3}(b)",
        "ACYCLIC (a:Item)--+(b)",
        "ALL SHORTEST ACYCLIC (a:Item)--+(b)",
    ] {
        let src = format!("MATCH {form} RETURN a.k AS a, b.k AS b");
        let told = with_access(Some(Arc::new(scope.clone())), || numbers(&whole, &src));
        assert_eq!(told, numbers(&without, &src), "a hidden one is not there: {form}");
        assert_ne!(told, numbers(&whole, &src), "the premise: it would be walked: {form}");
    }
}

/// BESIDE ANOTHER SESSION: a relationship made where a walk stood and looked on refuses
/// the commit, and one it could not have gone over does not.
#[test]
fn a_relationship_made_where_a_walk_looked_refuses_the_commit() {
    let refused = |reads: &str, beside: &str| {
        let g = empty();
        rows(&g, "CREATE (:Item {k: 0})-[:NEXT]->(:Item {k: 1})-[:NEXT]->(:Item {k: 2})");
        g.set_precision_locking(true);
        let (txn, ()) = g.with_txn(g.open_txn(), || {
            rows(&g, &format!("MATCH {reads} RETURN b.k AS k"));
            rows(&g, "CREATE (:Kept)");
        });
        rows(&g, beside);
        match g.commit_owned(txn) {
            Ok(()) => false,
            Err(GraphError::TxnConflict) => true,
            Err(e) => panic!("the commit failed otherwise than by a conflict: {e:?}"),
        }
    };
    let on = "MATCH (n:Item {k: 2}) CREATE (n)-[:NEXT]->(:Item {k: 3})";
    let back = "MATCH (n:Item {k: 2}), (m:Item {k: 0}) CREATE (n)-[:NEXT]->(m)";
    let of_another_type = "MATCH (n:Item {k: 2}) CREATE (n)-[:OTHER]->(:Item {k: 3})";
    for (reads, beside, wants) in [
        ("REPEATABLE ELEMENTS (a:Item {k: 0})-[:NEXT]->{1,3}(b)", on, true),
        ("REPEATABLE ELEMENTS (a:Item {k: 0})-[:NEXT]->{1,3}(b)", back, true),
        ("REPEATABLE ELEMENTS (a:Item {k: 0})-[:NEXT]->{1,3}(b)", of_another_type, false),
        ("REPEATABLE ELEMENTS (a:Item {k: 0})-[:NEXT]->{1,2}(b)", on, false),
        ("ACYCLIC (a:Item {k: 0})-[:NEXT]->+(b)", on, true),
        ("SHORTEST 1 ACYCLIC (a:Item {k: 0})-[:NEXT]->+(b)", on, true),
        ("ACYCLIC (a:Item {k: 0})-[:NEXT]->+(b)", of_another_type, false),
    ] {
        assert_eq!(refused(reads, beside), wants, "{reads} beside {beside}");
    }
}

/// A STOP ENDS IT: three relationships of a node to itself have more walks of sixty than
/// can be walked, and hold next to nothing.
#[test]
fn a_walk_past_all_use_hears_a_stop() {
    let g = empty();
    rows(&g, "CREATE (a:Item {k: 0}), (a)-[:R]->(a), (a)-[:R]->(a), (a)-[:R]->(a)");
    let stop = Arc::new(AtomicBool::new(false));
    let set = Arc::clone(&stop);
    let told = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(50));
        set.store(true, Ordering::Release);
    });
    let src = "MATCH REPEATABLE ELEMENTS (a:Item)-[:R]->{1,60}(b) WHERE a.k + b.k = 9 RETURN count(*) AS n";
    let got = with_cancel(Some(stop), || run(&g, src));
    told.join().expect("told");
    assert!(matches!(got, Err(RunError::Cancelled)), "a stop is heard: {got:?}");
}

/// THE PLAN says by which mode a path is walked.
#[test]
fn a_plan_says_the_mode() {
    let g = empty();
    let shown = |src: &str| {
        let stmt = parse_any(&format!("MATCH {src} RETURN b")).unwrap_or_else(|e| panic!("parse {src}: {e}"));
        format!("{:?}", engram_graph::explain::describe(&g, &stmt, &BTreeMap::new()).expect("described").root)
    };
    for (src, words) in [
        ("REPEATABLE ELEMENTS (a)-[:R]->(b)", ["Repeat(Walk)", "WALK (a)-[:R]->(b)"]),
        ("ACYCLIC (a)-[:R]->(b)", ["Repeat(Acyclic)", "ACYCLIC (a)-[:R]->(b)"]),
        ("SHORTEST 2 ACYCLIC GROUPS (a)-[:R]->+(b)", ["StatefulShortestPath", "SHORTEST 2 ACYCLIC GROUPS (a)"]),
        ("TRAIL (a) ((x)-[:R]->(y))+ (b)", ["Repeat(Trail)", "(a) ((x)-[:R]->(y)"]),
    ] {
        let plan = shown(src);
        assert!(words.iter().all(|w| plan.contains(w)), "the plan of `{src}` says {words:?}: {plan}");
    }
}
