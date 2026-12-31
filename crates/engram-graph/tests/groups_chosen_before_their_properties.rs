//! `WITH t, count(h) AS c WHERE .. RETURN t.a, t.b ORDER BY c DESC LIMIT 5`: the groups that
//! are answered with are chosen by their aggregates before a property of any group is read.
//! The rows and their order are the general plan's, whatever is tied or null; what the
//! aggregates cannot say, and what could raise for a group left out, is answered as it was.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const CHOSEN: &str = "interp.agg groups chosen by the clauses after their WITH before their properties were read";
const GATHERED: &str = "graph.column entries gathered";
const RUNS: &str = "interp.pipeline aggregate runs";

type Rows = Vec<Vec<Value>>;

/// The names of a world: its labels, its types and the properties of what is grouped by.
struct Names {
    mill: &'static str,
    grain: &'static str,
    trough: &'static str,
    grinds: &'static str,
    feeds: &'static str,
    name: &'static str,
    kind: &'static str,
    depth: &'static str,
    text: &'static str,
}

const PLAIN: Names = Names {
    mill: "Mill",
    grain: "Grain",
    trough: "Trough",
    grinds: "GRINDS",
    feeds: "FEEDS",
    name: "name",
    kind: "kind",
    depth: "depth",
    text: "text",
};

/// The same world under other words, one of them quoted.
const RENAMED: Names = Names {
    mill: "Loom",
    grain: "Odd Yarn",
    trough: "Basket",
    grinds: "WINDS",
    feeds: "FILLS",
    name: "tag",
    kind: "weave",
    depth: "count",
    text: "limit",
};

/// Numbers that look drawn, the same at every run.
struct Draws(u64);

impl Draws {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % n
    }
}

/// Mill 0 grinds a few grains that the other mills grind too, and those feed `troughs` of the
/// `label` troughs: how many of its grains a trough is reached through is one of a few
/// numbers, so most troughs are tied with many. A third of them have no `depth`, and one in
/// seven of the others has 0. Each has a long text.
fn world(n: &Names, troughs: u64, label: u64, seed: u64) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_columnar_scans(true);
    let mut draws = Draws(seed);
    let node = |label: &str, of: &[(&str, Value)]| {
        let of: BTreeMap<String, Value> = of.iter().map(|(k, v)| ((*k).to_string(), v.clone())).collect();
        g.create_node(&[label.to_string()], &of).expect("a node")
    };
    let rel = |a: u64, t: &str, b: u64| {
        g.create_rel(a, t, b, &BTreeMap::new()).expect("a relationship");
    };
    let grains: Vec<u64> = (0..6).map(|i| node(n.grain, &[("w", Value::Int(i))])).collect();
    let mills: Vec<u64> = (0..24).map(|i| node(n.mill, &[("key", Value::Int(i))])).collect();
    for &grain in &grains[..4] {
        rel(mills[0], n.grinds, grain);
    }
    for &mill in &mills[1..] {
        rel(mill, n.grinds, grains[draws.below(6) as usize]);
        rel(mill, n.grinds, grains[draws.below(6) as usize]);
    }
    let every = label / troughs;
    for i in 0..label {
        let mut of = vec![
            (n.name, Value::Str(format!("t{i}"))),
            (n.kind, Value::Str(format!("k{}", i % 5))),
            (n.text, Value::Str("a long text of a trough ".repeat(40))),
        ];
        if !(i / every).is_multiple_of(3) {
            of.push((n.depth, Value::Int((i / every % 7) as i64)));
        }
        let trough = node(n.trough, &of);
        if i % every == 0 {
            for _ in 0..=draws.below(3) {
                rel(mills[1 + draws.below(23) as usize], n.feeds, trough);
            }
        }
    }
    g
}

/// The chain every statement here begins with, and `rest`, in the words of `n`: `$name`,
/// `$kind`, `$depth` and `$text` are the properties of `t`.
fn stated(n: &Names, rest: &str) -> String {
    let rest = rest.replace("$name", n.name).replace("$kind", n.kind);
    let rest = rest.replace("$depth", &format!("`{}`", n.depth)).replace("$text", &format!("`{}`", n.text));
    format!(
        "MATCH (a:{mill} {{key: 0}})-[:{grinds}]->(h:`{grain}`)<-[:{grinds}]-(m:{mill})-[:{feeds}]->(t:{trough}) {rest}",
        mill = n.mill,
        grain = n.grain,
        trough = n.trough,
        grinds = n.grinds,
        feeds = n.feeds,
    )
}

fn run(g: &Graph, src: &str) -> (Result<Rows, String>, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let (r, t) = engram_observe::with_trace(|| run_query(g, &q, BTreeMap::new()));
    (r.map(|r| r.rows).map_err(|e| e.to_string()), t.counters().clone())
}

fn n_of(c: &BTreeMap<String, u64>, key: &str) -> u64 {
    c.get(key).copied().unwrap_or(0)
}

/// `src` as it is served, by the general plan, and with every group's properties read.
fn three_ways(g: &Graph, src: &str) -> ([Result<Rows, String>; 3], BTreeMap<String, u64>) {
    let (served, c) = run(g, src);
    g.set_columnar_scans(false);
    let general = run(g, src).0;
    g.set_columnar_scans(true);
    g.set_agg_topk_before_project(false);
    let (every, without) = run(g, src);
    g.set_agg_topk_before_project(true);
    assert_eq!(n_of(&without, CHOSEN), 0, "its switch is off: {src}");
    ([served, general, every], c)
}

/// SAME ROWS, SAME ORDER, over worlds with many ties: by a count, by an aggregate that is null
/// for some, by two, up and down, with a WHERE, a SKIP, a page past the end and none at all.
#[test]
fn the_groups_kept_are_those_the_general_plan_keeps_in_its_order() {
    let mut ties = 0;
    for (names, seed) in [(&PLAIN, 1), (&PLAIN, 2), (&RENAMED, 3)] {
        let g = world(names, 120, 240, seed);
        for with in [
            "WITH t, count(DISTINCT h) AS c",
            "WITH t, count(DISTINCT h) AS c, max(t.$depth) AS d",
            "WITH t, t.$kind AS kind, count(m) AS c, min(t.$depth) AS d, sum(h.w) AS s",
        ] {
            let mut wheres = vec!["", "WHERE c >= 1", "WHERE c > 1 AND c < 4", "WHERE c > 1000", "WHERE NOT c = 2"];
            let mut orders = vec!["", "ORDER BY c DESC", "ORDER BY c"];
            if with.contains(" AS d") {
                wheres.extend(["WHERE d > 3", "WHERE d IS NULL OR c = 1", "WHERE c + d > 4"]);
                orders.extend(["ORDER BY d", "ORDER BY d DESC", "ORDER BY c DESC, d", "ORDER BY d, c DESC"]);
            }
            for where_ in &wheres {
                for order in &orders {
                    for page in ["", "LIMIT 5", "SKIP 3 LIMIT 4", "LIMIT 0", "LIMIT 1000", "SKIP 100 LIMIT 100"] {
                        let src = stated(
                            names,
                            &format!("{with} {where_} RETURN t.$name AS a, t.$text AS b, c {order} {page}"),
                        );
                        let ([served, general, every], c) = three_ways(&g, &src);
                        let served = served.unwrap_or_else(|e| panic!("run `{src}`: {e}"));
                        assert_eq!(Ok(&served), general.as_ref(), "the general plan's rows: {src}");
                        assert_eq!(Ok(&served), every.as_ref(), "the rows where every group is read: {src}");
                        assert!(n_of(&c, RUNS) > 0, "the premise, the pipeline serves it: {src}: {c:#?}");
                        if page == "LIMIT 5" && !order.is_empty() && served.len() == 5 {
                            assert!(n_of(&c, CHOSEN) > 0, "its groups were chosen first: {src}: {c:#?}");
                            ties += usize::from(served[0].last() == served[4].last());
                        }
                    }
                }
            }
        }
    }
    assert!(ties > 20, "the premise, pages are cut among equals: {ties}");
}

/// The page may hang on the WITH itself, the four properties of a group be named after it, and
/// the group be answered with whole.
#[test]
fn a_page_of_the_withs_own_chooses_too() {
    for names in [&PLAIN, &RENAMED] {
        let g = world(names, 120, 240, 7);
        for rest in [
            "WITH t, count(DISTINCT h) AS c WHERE c >= 1 ORDER BY c DESC LIMIT 5 \
             RETURN t.$name AS a, t.$kind AS b, t.$depth AS d, t.$text AS e",
            "WITH t, count(DISTINCT h) AS c WHERE c >= 1 RETURN t, c AS shared ORDER BY shared DESC SKIP 2 LIMIT 5",
            "WITH t AS u, count(DISTINCT h) AS c RETURN u.$name AS a, c ORDER BY c DESC LIMIT 5",
        ] {
            let src = stated(names, rest);
            let ([served, general, every], c) = three_ways(&g, &src);
            assert_eq!(served.as_ref().expect("answers").len(), 5, "{src}");
            assert_eq!(served, general, "{src}");
            assert_eq!(served, every, "{src}");
            assert!(n_of(&c, CHOSEN) > 0, "its groups were chosen first: {src}: {c:#?}");
        }
    }
}

/// WHAT THE AGGREGATES DO NOT SAY IS NOT CHOSEN BY THEM: a second WITH with items of its own, a
/// DISTINCT, a column that takes the sort key's name for something else, a sort or a WHERE that
/// reads the group. The rows are the general plan's.
#[test]
fn what_the_aggregates_cannot_say_is_answered_as_it_was() {
    let g = world(&PLAIN, 120, 240, 11);
    for rest in [
        "WITH t, count(DISTINCT h) AS c WHERE c >= 1 WITH t, c ORDER BY c DESC, t.$name LIMIT 5 RETURN t.$name AS a",
        "WITH t, count(DISTINCT h) AS c RETURN DISTINCT t.$kind AS k, c ORDER BY c DESC, k LIMIT 3",
        "WITH t, count(DISTINCT h) AS c, max(t.$depth) AS d RETURN d AS c, t.$name AS a ORDER BY c DESC LIMIT 5",
        "WITH t, count(DISTINCT h) AS c RETURN t.$name AS c, c AS shared ORDER BY c DESC LIMIT 5",
        "WITH t, count(DISTINCT h) AS c RETURN t.$name AS a ORDER BY t.$depth, a LIMIT 5",
        "WITH t, count(DISTINCT h) AS c WHERE t.$depth > 2 RETURN t.$name AS a, c ORDER BY c DESC LIMIT 5",
    ] {
        let src = stated(&PLAIN, rest);
        let ([served, general, every], c) = three_ways(&g, &src);
        assert!(!served.as_ref().expect("answers").is_empty(), "{src}");
        assert_eq!(served, general, "the general plan's rows: {src}");
        assert_eq!(served, every, "{src}");
        assert_eq!(n_of(&c, CHOSEN), 0, "no group was chosen by the aggregates: {src}: {c:#?}");
    }
}

/// AN ERROR IS NOT LEFT OUT WITH ITS GROUP: a sort key, an item of the RETURN or of the WITH and
/// the WHERE that divide by nought for one group raise, though the page would not have held it.
/// The general plan evaluates the RETURN's items for its page alone, and is not asked of those.
#[test]
fn what_raises_for_a_group_left_out_still_raises() {
    let g = world(&PLAIN, 120, 240, 13);
    for rest in [
        "WITH t, count(DISTINCT h) AS c RETURN 10 / t.$depth AS r, c ORDER BY c DESC LIMIT 1",
        "WITH t, count(DISTINCT h) AS c RETURN 10 / t.$depth AS r, c ORDER BY c LIMIT 1",
        "WITH t, count(DISTINCT h) AS c RETURN t.$name AS a, c ORDER BY c DESC, 10 / t.$depth LIMIT 1",
        "WITH t, count(DISTINCT h) AS c, 10 / max(t.$depth) AS r RETURN t.$name AS a, c ORDER BY c DESC LIMIT 1",
        "WITH t, count(DISTINCT h) AS c, max(t.$depth) AS d WHERE 10 / d > 0 RETURN t.$name AS a ORDER BY c LIMIT 1",
    ] {
        let src = stated(&PLAIN, rest);
        let ([served, general, every], _) = three_ways(&g, &src);
        let mut all = vec![("as served", served), ("with every group read", every)];
        if !rest.contains("RETURN 10") {
            all.push(("by the general plan", general));
        }
        for (how, got) in all {
            let said = got.expect_err(&format!("{how}, a group's division by nought raises: {src}"));
            assert!(said.to_lowercase().contains("zero"), "{how}: {said}");
        }
    }
}

/// THE RECORDS READ ARE THE PAGE'S. Of a label of 6,000 the 300 groups' records are read for
/// what is answered where every group is read, and the five's where they are chosen.
#[test]
fn the_records_read_for_the_properties_are_the_pages() {
    for names in [&PLAIN, &RENAMED] {
        let rest = "WITH t, count(DISTINCT h) AS c WHERE c >= 1 RETURN t.$name AS a, t.$kind AS b, t.$depth AS d, \
                    t.$text AS e ORDER BY c DESC SKIP 2 LIMIT 5";
        let gathered = |chosen: bool| {
            // A graph of its own: nothing of the columns is held.
            let g = world(names, 300, 6_000, 17);
            g.set_agg_topk_before_project(chosen);
            let (rows, c) = run(&g, &stated(names, rest));
            assert_eq!(n_of(&c, CHOSEN) > 0, chosen, "whether the groups were chosen first: {c:#?}");
            let every = stated(names, "WITH t, count(h) AS c RETURN count(t) AS n");
            let groups = run(&g, &every).0.expect("answers");
            (rows.expect("answers"), n_of(&c, GATHERED), groups)
        };
        let ((rows, page, _), (same, all, groups)) = (gathered(true), gathered(false));
        assert_eq!(rows.len(), 5);
        assert_eq!(rows, same);
        let groups = match groups[0][0] {
            Value::Int(n) => n as u64,
            _ => panic!("a count: {groups:?}"),
        };
        assert!(groups > 100, "the premise, many groups: {groups}");
        assert_eq!(all - page, groups - 7, "the records of SKIP and LIMIT, not of every group: {all}, {page}");
    }
}
