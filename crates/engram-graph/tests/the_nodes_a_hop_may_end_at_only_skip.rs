//! What is learnt of the nodes a hop may end at only skips: a stage walked with
//! the sets gives the very rows it gives without them, in their order, over random
//! graphs with relationships side by side, to the node itself and both ways; and a
//! hop made from its ends gives the rows the hop from its starts does.

use std::collections::BTreeMap;

use engram_cypher::{Expr, Value, parse_any, parse_expression};
use engram_graph::far_ends::{Begins, By, Learnt, Made, NodeSet, Step, cannot_raise, from_behind, learn, sides};
use engram_graph::planner_cost::{Allowance, Pick, Work};
use engram_graph::{Dir, Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// A fixed run of numbers.
struct Run(u64);

impl Run {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        ((z ^ (z >> 31)) % n.max(1) as u64) as usize
    }

    fn of<'a, T>(&mut self, of: &'a [T]) -> &'a T {
        &of[self.below(of.len())]
    }
}

/// What `q` answers, a statement of the schema too.
fn rows(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    run_stmt(g, &parse_any(q).unwrap_or_else(|e| panic!("{q}: {e}")), BTreeMap::new())
        .unwrap_or_else(|e| panic!("{q}: {e:?}"))
        .rows
}

const LABELS: [&str; 3] = ["Shelf", "Box", "Tag"];
const TYPES: [&str; 2] = ["HOLDS", "NEAR"];
const DIRS: [Dir; 3] = [Dir::Out, Dir::In, Dir::Both];
/// Conditions on `x`; the properties are missing on some nodes and of several kinds.
const CONDITIONS: [&str; 9] = [
    "x.n = 3",
    "x.n = 3.0",
    "x.n IN [1, 2.0, 'two', null]",
    "x.n IN []",
    "x.n < 4 AND x.name <> 'b'",
    "x.n IS NULL OR x.name = 'a'",
    "NOT x.n = 2",
    "x.name > 'a'",
    "NOT x.n IN [1, null]",
];

/// Up to 60 nodes with one label or two, and relationships of two types anywhere.
fn world(run: &mut Run) -> (Graph, Vec<u64>) {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let mut ids = Vec::new();
    for _ in 0..10 + run.below(50) {
        let mut labels = vec![run.of(&LABELS).to_string()];
        if run.below(4) == 0 {
            let more = run.of(&LABELS).to_string();
            if !labels.contains(&more) {
                labels.push(more);
            }
        }
        let mut props = BTreeMap::new();
        match run.below(6) {
            0 => {}
            1 => drop(props.insert("n".to_string(), Value::Float(run.below(5) as f64))),
            2 => drop(props.insert("n".to_string(), Value::Str("two".to_string()))),
            _ => drop(props.insert("n".to_string(), Value::Int(run.below(6) as i64))),
        }
        if run.below(3) > 0 {
            props.insert("name".to_string(), Value::Str(run.of(&["a", "b", "c"]).to_string()));
        }
        ids.push(g.create_node(&labels, &props).expect("a node"));
    }
    for _ in 0..run.below(ids.len() * 4) {
        let (a, b) = (*run.of(&ids), if run.below(12) == 0 { None } else { Some(*run.of(&ids)) });
        for _ in 0..1 + run.below(2) * run.below(2) {
            g.create_rel(a, run.of::<&str>(&TYPES), b.unwrap_or(a), &BTreeMap::new()).expect("a relationship");
        }
    }
    g.set_degree_table_after(0);
    hold_the_tables(&g, &ids);
    (g, ids)
}

/// Every table a hop here reads, held.
fn hold_the_tables(g: &Graph, ids: &[u64]) {
    let names: [&[&str]; 4] = [&[], &["HOLDS"], &["NEAR"], &["HOLDS", "NEAR"]];
    for types in names {
        let types = g.type_tokens_peek(&types.iter().map(ToString::to_string).collect::<Vec<_>>());
        for id in ids.iter().take(1) {
            g.adjacent_slim_for_each(*id, Dir::Both, &types, |_| ());
        }
    }
}

/// A row's entries as a hop makes them: from the last of the node's row to the first.
fn entries(g: &Graph, node: u64, dir: Dir, types: &[String]) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    g.adjacent_slim_for_each(node, dir, &g.type_tokens_peek(types), |e| out.push((e.peer, e.rel)));
    out.reverse();
    out
}

/// The stage walked as its hops stand, each end held to its labels and its
/// conditions, and skipped first where `learnt` has a set without it: the rows, and
/// how many a hop made before its condition was asked.
fn walk(
    g: &Graph,
    steps: &[Step<'_>],
    passes: &[Option<NodeSet>],
    learnt: Option<&Learnt>,
) -> (Vec<Vec<(u64, u64)>>, usize) {
    let Begins::At(starts) = steps[0].from else { panic!("the first begins at rows") };
    let mut rows: Vec<Vec<(u64, u64)>> = starts.iter().map(|id| vec![(*id, 0)]).collect();
    let mut made = 0;
    for (i, step) in steps.iter().enumerate() {
        let labelled = (!step.labels.is_empty())
            .then(|| NodeSet::of(g.members_all(step.labels).expect("members").iter().collect()));
        let set = learnt.and_then(|l| l.sets[i].as_ref());
        let mut next = Vec::new();
        for row in &rows {
            let from = match step.from {
                Begins::At(_) => row[0].0,
                Begins::EndOf(j) => row[j + 1].0,
            };
            for (peer, rel) in entries(g, from, step.dir, step.types) {
                if set.is_some_and(|s| !s.contains(peer)) || labelled.as_ref().is_some_and(|l| !l.contains(peer)) {
                    continue;
                }
                made += 1;
                if passes[i].as_ref().is_none_or(|p| p.contains(peer)) {
                    let mut row = row.clone();
                    row.push((peer, rel));
                    next.push(row);
                }
            }
        }
        rows = next;
    }
    (rows, made)
}

#[test]
fn a_stage_with_the_sets_gives_the_rows_it_gives_without_them() {
    let none = BTreeMap::new();
    let mut run = Run(3);
    let (mut any, mut carried, mut fewer) = (0, 0, 0);
    for case in 0..250 {
        let (g, ids) = world(&mut run);
        let starts: Vec<u64> = (0..run.below(8)).map(|_| *run.of(&ids)).collect();
        let many = 1 + run.below(3);
        let labels: Vec<Vec<String>> = (0..many)
            .map(|_| (0..[1, 1, 1, 0, 2][run.below(5)]).map(|_| run.of(&LABELS).to_string()).collect())
            .collect();
        let types: Vec<Vec<String>> =
            (0..many).map(|_| (0..run.below(3)).map(|i| TYPES[i].to_string()).collect()).collect();
        let texts: Vec<Option<&str>> = (0..many).map(|_| (run.below(2) == 0).then(|| *run.of(&CONDITIONS))).collect();
        let conditions: Vec<Option<Expr>> =
            texts.iter().map(|t| t.map(|t| parse_expression(t).expect("parses"))).collect();
        let steps: Vec<Step<'_>> = (0..many)
            .map(|i| Step {
                from: if i == 0 || run.below(5) == 0 { Begins::At(&starts) } else { Begins::EndOf(run.below(i)) },
                dir: *run.of(&DIRS),
                types: &types[i],
                labels: &labels[i],
                var: "x",
                conditions: conditions[i].iter().collect(),
                plain: true,
            })
            .collect();
        // What each condition holds true on, asked of the general plan.
        let passes: Vec<Option<NodeSet>> = texts
            .iter()
            .map(|t| {
                t.map(|t| {
                    let ids = rows(&g, &format!("MATCH (x) WHERE {t} RETURN id(x) AS i"));
                    NodeSet::of(
                        ids.iter()
                            .filter_map(|r| if let Value::Int(i) = r[0] { Some(i as u64) } else { None })
                            .collect(),
                    )
                })
            })
            .collect();
        let learnt = learn(&g, &steps, &[], &none, By::Force).expect("no stop");
        let what = format!("case {case}: {texts:?}, {labels:?}, {types:?}");
        let (want, made) = walk(&g, &steps, &passes, None);
        let (got, with) = walk(&g, &steps, &passes, learnt.as_ref());
        assert_eq!(got, want, "a set lost, added or moved a row: {what}");
        assert!(with <= made, "{what}: {with} rows made with the sets, {made} without");
        if let Some(l) = &learnt {
            any += usize::from(l.any());
            carried += l.sets.iter().zip(&texts).filter(|(s, t)| s.is_some() && t.is_none()).count();
            fewer += usize::from(with < made);
        }
    }
    assert!(
        any > 50 && carried > 15 && fewer > 30,
        "the premise: {any} stages had sets, {carried} were carried, {fewer} made fewer rows"
    );
}

#[test]
fn a_hop_made_from_its_ends_gives_the_rows_of_the_hop_from_its_starts() {
    let mut run = Run(11);
    let (mut rows_made, mut twice) = (0, 0);
    for case in 0..250 {
        let (g, ids) = world(&mut run);
        let starts: Vec<u64> = (0..run.below(20)).map(|_| *run.of(&ids)).collect();
        let ends = NodeSet::of((0..run.below(20)).map(|_| *run.of(&ids)).collect());
        let types = vec![run.of(&TYPES).to_string()];
        if g.type_token_peek(&types[0]).is_none() {
            continue;
        }
        let dir = DIRS[run.below(2)];
        let mut want: Vec<Made> = Vec::new();
        for (row, id) in starts.iter().enumerate() {
            let its = entries(&g, *id, dir, &types).into_iter().filter(|(end, _)| ends.contains(*end));
            want.extend(its.map(|(end, rel)| Made { row: row as u32, end, rel }));
        }
        let all = Allowance::of(Work::NONE.walk(0, u64::MAX));
        let got = from_behind(&g, &starts, dir, &types, &ends, &all).expect("no stop").expect("made");
        assert_eq!(
            got,
            want,
            "case {case}: rows of the hop from its ends, {dir:?} from {starts:?} to {:?}",
            ends.ids()
        );
        rows_made += want.len();
        twice += usize::from(want.windows(2).any(|w| w[0].row == w[1].row && w[0].end == w[1].end));
        // Where the order is not known, it is not made.
        for (dir, types) in [(Dir::Both, types.clone()), (dir, Vec::new()), (dir, TYPES.map(str::to_string).to_vec())] {
            let several = types.len() != 1 || dir == Dir::Both;
            let known = g.type_tokens_peek(&types).is_some_and(|t| t.len() == 1);
            if several && !(known && dir != Dir::Both) {
                assert_eq!(from_behind(&g, &starts, dir, &types, &ends, &all).expect("no stop"), None);
            }
        }
        // An allowance that ends part way gives nothing.
        let some =
            from_behind(&g, &starts, dir, &types, &ends, &Allowance::of(Work::NONE.walk(1, 1))).expect("no stop");
        assert!(some.is_none() || some.as_ref() == Some(&want), "case {case}: half a hop was handed on");
    }
    assert!(
        rows_made > 300 && twice > 5,
        "the premise: {rows_made} rows, {twice} with two relationships between two nodes"
    );
}

/// `starts` shelves with `boxes` each,
/// each box with one of `tags` tags.
fn skewed([shelf, holds, bx, has, tag]: [&str; 5], starts: usize, boxes: usize, tags: usize) -> (Graph, Vec<u64>) {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    rows(&g, &format!("UNWIND range(0, {}) AS i CREATE (:{tag} {{n: i}})", tags - 1));
    rows(&g, &format!("CREATE INDEX tag_n FOR (t:{tag}) ON (t.n)"));
    rows(
        &g,
        &format!(
            "UNWIND range(1, {starts}) AS s CREATE (a:{shelf} {{n: s}}) WITH a, s UNWIND range(1, {boxes}) AS i \
             MATCH (t:{tag} {{n: (s * {boxes} + i) % {tags}}}) CREATE (a)-[:{holds}]->(b:{bx} {{n: i}})-[:{has}]->(t)"
        ),
    );
    g.set_degree_table_after(0);
    let ids = g.members_ids(Some(shelf)).expect("members").to_vec();
    for name in [holds, has] {
        let types = Some(vec![g.type_token_peek(name).expect("the type")]);
        for dir in [Dir::Out, Dir::In] {
            g.adjacent_slim_for_each(ids[0], dir, &types, |_| ());
        }
    }
    (g, ids)
}

const NAMES: [[&str; 5]; 2] =
    [["Shelf", "HOLDS", "Box", "HAS", "Tag"], ["Person", "WROTE", "Post", "IS_ABOUT", "Topic"]];

/// THE CHOICE, by cost alone, and the same under other names: many rows and one tag
/// wanted, its boxes are found first; one shelf with two boxes, and no label is
/// read for it.
#[test]
fn a_set_is_learnt_where_it_saves_more_than_it_costs() {
    let none = BTreeMap::new();
    let wanted = parse_expression("t.n = 7").expect("parses");
    for names in NAMES {
        let [_, holds, bx, has, tag] = names.map(|n| vec![n.to_string()]);
        for (starts, boxes, tags, learnt) in [(40, 100, 200, true), (1, 2, 4_000, false)] {
            let (g, ids) = skewed(names, starts, boxes, tags);
            let steps = [
                Step {
                    from: Begins::At(&ids),
                    dir: Dir::Out,
                    types: &holds,
                    labels: &bx,
                    var: "b",
                    conditions: Vec::new(),
                    plain: true,
                },
                Step {
                    from: Begins::EndOf(0),
                    dir: Dir::Out,
                    types: &has,
                    labels: &tag,
                    var: "t",
                    conditions: vec![&wanted],
                    plain: true,
                },
            ];
            let got = learn(&g, &steps, &[], &none, By::Cost).expect("no stop").expect("asked");
            let what = format!("{starts} shelves of {boxes} boxes, {tags} tags: {:?}", got.weighed);
            assert_eq!(got.sets.iter().map(Option::is_some).collect::<Vec<_>>(), [learnt, learnt], "{what}");
            assert!(!got.weighed.is_empty(), "nothing is told of what was weighed");
            if learnt {
                let boxes_of_it = got.sets[0].as_ref().expect("carried back");
                assert_eq!(boxes_of_it.len(), starts * boxes / tags, "{what}");
                // And the hop from those boxes is the cheaper side.
                let choice = sides(&g, &ids, Dir::Out, &holds, boxes_of_it);
                assert_eq!(choice.pick(), Pick::Other, "{choice}");
            }
        }
    }
}

/// THE FAR SIDE IS DEARER: twenty shelves of fifty boxes, and a tag on two thousand
/// boxes, nearly all on other shelves. The tag is found first; the way back from it
/// is weighed and left, and what was weighed says both costs.
#[test]
fn a_far_side_with_more_to_walk_is_left_and_says_why() {
    let none = BTreeMap::new();
    let wanted = parse_expression("t.n = 7").expect("parses");
    for names in NAMES {
        let [_, holds, bx, has, tag] = names.map(|n| vec![n.to_string()]);
        let (g, ids) = skewed(names, 400, 50, 10);
        let steps = [
            Step {
                from: Begins::At(&ids[..20]),
                dir: Dir::Out,
                types: &holds,
                labels: &bx,
                var: "b",
                conditions: Vec::new(),
                plain: true,
            },
            Step {
                from: Begins::EndOf(0),
                dir: Dir::Out,
                types: &has,
                labels: &tag,
                var: "t",
                conditions: vec![&wanted],
                plain: true,
            },
        ];
        let got = learn(&g, &steps, &[], &none, By::Cost).expect("no stop").expect("asked");
        assert!(got.sets[1].is_some(), "the premise, one tag is found first: {:?}", got.weighed);
        assert!(got.sets[0].is_none(), "two thousand boxes were walked to skip some of a thousand: {:?}", got.weighed);
        let (at, why) = got.weighed.last().expect("weighed");
        assert_eq!((*at, why.pick()), (0, Pick::Written), "{why}");
        let text = why.to_string();
        assert!(
            text.starts_with("every end of the hop before (") && text.contains(", not those that lead to one ("),
            "{text}"
        );
        assert!(!text.contains("not known"), "{text}");
        // Nor is the hop made from those boxes, were they known.
        let boxes = rows(&g, &format!("MATCH (b:{})-[:{}]->(:{} {{n: 7}}) RETURN id(b) AS i", bx[0], has[0], tag[0]));
        let ends = NodeSet::of(
            boxes.iter().filter_map(|r| if let Value::Int(i) = r[0] { Some(i as u64) } else { None }).collect(),
        );
        assert_eq!(ends.len(), 2_000);
        let choice = sides(&g, &ids[..20], Dir::Out, &holds, &ends);
        assert_eq!(choice.pick(), Pick::Written, "{choice}");
    }
}

/// Where nothing may be learnt nothing is: a condition that could fail, on an end
/// or on anything else; an optional leg's end; a transaction's own writes; no table.
#[test]
fn near_stages_learn_nothing() {
    let none = BTreeMap::new();
    let names = NAMES[0];
    let (g, ids) = skewed(names, 40, 100, 200);
    let [_, holds, bx, has, tag] = names.map(|n| vec![n.to_string()]);
    let (wanted, flag) = (parse_expression("t.n = 7").expect("parses"), parse_expression("b.n").expect("parses"));
    let steps = |plain: bool| {
        [
            Step {
                from: Begins::At(&ids),
                dir: Dir::Out,
                types: &holds,
                labels: &bx,
                var: "b",
                conditions: Vec::new(),
                plain,
            },
            Step {
                from: Begins::EndOf(0),
                dir: Dir::Out,
                types: &has,
                labels: &tag,
                var: "t",
                conditions: vec![&wanted],
                plain: true,
            },
        ]
    };
    assert!(
        learn(&g, &steps(true), &[], &none, By::Force).expect("no stop").is_some_and(|l| l.sets[0].is_some()),
        "the premise"
    );
    assert!(
        learn(&g, &steps(true), &[&flag], &none, By::Force).expect("no stop").is_none(),
        "a row whose condition fails was skipped"
    );
    let past_a_leg = learn(&g, &steps(false), &[], &none, By::Force).expect("no stop").expect("asked");
    assert!(past_a_leg.sets[0].is_none(), "a set was carried through an optional leg");
    g.begin_txn().expect("begin");
    rows(&g, "CREATE (:Tag {n: 7})");
    assert!(
        learn(&g, &steps(true), &[], &none, By::Force).expect("no stop").is_none(),
        "learnt beside a transaction's own writes"
    );
    g.rollback_txn();
    g.set_columnar_scans(false);
    assert!(learn(&g, &steps(true), &[], &none, By::Force).expect("no stop").is_none());
}

#[test]
fn a_condition_that_could_fail_is_known_by_its_form() {
    let mut params = BTreeMap::new();
    params.insert("list".to_string(), Value::List(vec![Value::Int(1)].into()));
    params.insert("one".to_string(), Value::Int(1));
    for (text, want) in [
        ("x.n = 3", true),
        ("x.n > $one AND NOT x.n IN $list", true),
        ("x.n IS NOT NULL OR x = y", true),
        ("x.n IN [1, -2, null]", true),
        ("x.n", false),
        ("NOT x.n", false),
        ("x.n IN $one", false),
        ("x.n = $unknown", false),
        ("toInteger(x.n) = 3", false),
        ("x.n + 1 = 3", false),
        ("x.n = 1 OR x.flag", false),
        ("x.name STARTS WITH 'a'", false),
    ] {
        assert_eq!(cannot_raise(&parse_expression(text).expect("parses"), &params), want, "{text}");
    }
}

/// BESIDE A WRITER: rows that stand unchanged from before the sets are learnt to
/// after the hop are never lost, while other ends come and go, meet the condition
/// and cease to, on a thread beside and between the learning and the hop.
#[test]
fn a_row_that_stands_the_whole_time_is_never_skipped_beside_a_writer() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let none = BTreeMap::new();
    let wanted = parse_expression("t.n = 7").expect("parses");
    let [_, holds, bx, has, tag] = NAMES[0].map(|n| vec![n.to_string()]);
    let (g, ids) = skewed(NAMES[0], 10, 20, 40);
    let node = |label: &str, n: i64| {
        g.create_node(&[label.to_string()], &BTreeMap::from([("n".to_string(), Value::Int(n))])).expect("a node")
    };
    // Rows of their own, which nobody changes.
    let still: Vec<(u64, u64, u64)> = (0..5)
        .map(|_| {
            let (b, t) = (node("Box", 1), node("Tag", 7));
            let rel = g.create_rel(ids[0], "HOLDS", b, &BTreeMap::new()).expect("a relationship");
            g.create_rel(b, "HAS", t, &BTreeMap::new()).expect("a relationship");
            (b, t, rel)
        })
        .collect();
    let (others, theirs): (Vec<u64>, Vec<u64>) = (0..10).map(|_| (node("Box", 2), node("Tag", 3))).unzip();
    // One of two that meet on a tag may be refused: how many were written is asked below.
    let written = std::sync::atomic::AtomicUsize::new(0);
    let write = |i: usize| {
        let (b, t) = (others[i % 10], theirs[(i / 2) % 10]);
        let of_it = [
            g.set_prop(true, t, "n", &Value::Int([7, 3][i % 2])).is_ok(),
            g.create_rel(b, "HAS", t, &BTreeMap::new()).is_ok(),
            g.create_rel(ids[0], "HOLDS", b, &BTreeMap::new()).is_ok(),
        ];
        written.fetch_add(usize::from(of_it == [true; 3]), Ordering::Relaxed);
    };
    let done = AtomicBool::new(false);
    let (mut learnt, mut made) = (0, 0);
    std::thread::scope(|s| {
        s.spawn(|| {
            for i in 0..5_000 {
                if done.load(Ordering::Acquire) {
                    break;
                }
                write(i);
            }
        });
        for round in 0..300 {
            let steps = [
                Step {
                    from: Begins::At(&ids),
                    dir: Dir::Out,
                    types: &holds,
                    labels: &bx,
                    var: "b",
                    conditions: Vec::new(),
                    plain: true,
                },
                Step {
                    from: Begins::EndOf(0),
                    dir: Dir::Out,
                    types: &has,
                    labels: &tag,
                    var: "t",
                    conditions: vec![&wanted],
                    plain: true,
                },
            ];
            let Some(got) = learn(&g, &steps, &[], &none, By::Force).expect("no stop") else { continue };
            write(round);
            let back = got.sets[0].as_ref().and_then(|ends| {
                learnt += 1;
                let all = Allowance::of(Work::NONE.walk(0, u64::MAX));
                from_behind(&g, &ids[..1], Dir::Out, &holds, ends, &all).expect("no stop")
            });
            made += usize::from(back.is_some());
            for (b, t, rel) in &still {
                let has_it = |set: &Option<NodeSet>, id: u64| set.as_ref().is_none_or(|s| s.contains(id));
                assert!(
                    has_it(&got.sets[0], *b) && has_it(&got.sets[1], *t),
                    "round {round}: a set lost a row that stood unchanged"
                );
                assert!(
                    back.as_ref().is_none_or(|rows| rows.contains(&Made { row: 0, end: *b, rel: *rel })),
                    "round {round}: a hop from its ends lost a row that stood unchanged"
                );
            }
        }
        done.store(true, Ordering::Release);
    });
    let written = written.load(Ordering::Relaxed);
    assert!(
        learnt > 0 && made > 0 && written > 100,
        "the premise: {learnt} sets learnt beside {written} writes, {made} hops made of them"
    );
}
