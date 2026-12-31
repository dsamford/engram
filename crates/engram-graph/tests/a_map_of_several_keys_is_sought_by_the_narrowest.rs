//! A writing statement's start whose map has several keys is sought by the key
//! that names the fewest nodes, whatever order they are written in (ledger
//! L-2755).
//!
//! It was sought by the first. `MERGE (x:L {a: $a, b: $b, id: row.id})` over a
//! label whose nodes all share `a` and `b` read every one of them for each row,
//! where `{id: row.id, a: $a, b: $b}` read one; so did a map whose first key has
//! a declared index, which was held against no other key.
//!
//! Held here by COUNTS, never by a clock, and each answer against the walk's
//! (`Graph::set_undeclared_map_seek(false)`).

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::{Value, parse_any};
use engram_graph::explain::{PlanOperator, describe};
use engram_graph::{Graph, GraphError, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const WALKED: &str = "interp.seed walked its label";
const SOUGHT: &str = "interp.pattern map sought an undeclared key's index";
const BUILDS: &str = "graph.range index builds";

/// The label's nodes: all share `a`, `b` and `c`, and each has an `id` of its own.
const N: i64 = 2_000;

type Rows = Vec<Vec<Value>>;
type Counters = BTreeMap<String, u64>;

fn text(s: &str) -> Value {
    Value::Str(s.into())
}

fn run(g: &Graph, src: &str, params: &BTreeMap<String, Value>) -> Rows {
    let q = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &q, params.clone())
        .unwrap_or_else(|e| panic!("run `{src}`: {e}"))
        .rows
}

fn traced(g: &Graph, src: &str, params: &BTreeMap<String, Value>) -> (Rows, Counters) {
    let (rows, t) = engram_observe::with_trace(|| run(g, src, params));
    (rows, t.counters().clone())
}

fn count(c: &Counters, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// The records a statement read, a projected read among them.
fn reads(c: &Counters) -> u64 {
    count(c, "store.gets")
}

fn none() -> BTreeMap<String, Value> {
    BTreeMap::new()
}

fn corpus(on: bool) -> Arc<Graph> {
    let g = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    run(
        &g,
        &format!(
            "UNWIND range(0, {}) AS i CREATE (:L {{a: 'one', b: 'two', c: 'three', id: 'id-' + toString(i), n: i}})",
            N - 1
        ),
        &none(),
    );
    g.set_undeclared_map_seek(on);
    g
}

/// `rows` ids spread over the label, and the two values every node shares.
fn batch(rows: i64) -> BTreeMap<String, Value> {
    let ids: Vec<Value> = (0..rows).map(|i| text(&format!("id-{}", (i * 137) % N))).collect();
    BTreeMap::from([
        ("ids".to_string(), Value::List(ids.into())),
        ("a".to_string(), text("one")),
        ("b".to_string(), text("two")),
    ])
}

const ORDERS: [&str; 6] = [
    "a: $a, b: $b, id: id",
    "a: $a, id: id, b: $b",
    "b: $b, a: $a, id: id",
    "b: $b, id: id, a: $a",
    "id: id, a: $a, b: $b",
    "id: id, b: $b, a: $a",
];

// ── What a start reads ─────────────────────────────────────────────────────

/// Forty rows read forty nodes and what one index's build reads, in every order
/// of the keys: sought by its first key, a map that begins with `a` read 80,000.
#[test]
fn a_merge_reads_a_node_a_row_in_every_order_of_its_keys() {
    for keys in ORDERS {
        let g = corpus(true);
        let (rows, c) = traced(&g, &format!("UNWIND $ids AS id MERGE (x:L {{{keys}}}) RETURN x.n"), &batch(40));
        let want: Rows = (0..40).map(|i| vec![Value::Int((i * 137) % N)]).collect();
        assert_eq!(rows, want, "{{{keys}}}");
        assert!(
            reads(&c) < 4 * N as u64,
            "{{{keys}}} read {} records for 40 rows of a label of {N}: {c:#?}",
            reads(&c)
        );
        assert_eq!(count(&c, BUILDS), 1, "{{{keys}}}: only the narrow key's index is built: {c:#?}");
        assert_eq!(count(&c, SOUGHT), 40, "{{{keys}}}: {c:#?}");
    }
}

/// A declared index on the key they all share is no reason to read them all: the
/// first row's reads pay for the narrow key's index, and the rest use it.
#[test]
fn a_declared_key_that_names_many_gives_way() {
    for keys in ORDERS {
        let g = corpus(true);
        run(&g, "CREATE INDEX l_a FOR (n:L) ON (n.a)", &none());
        let (rows, c) = traced(&g, &format!("UNWIND $ids AS id MERGE (x:L {{{keys}}}) RETURN x.n"), &batch(40));
        assert_eq!(rows.len(), 40, "{{{keys}}}");
        assert!(
            reads(&c) < 4 * N as u64,
            "{{{keys}}} read {} records beside a declared key: {c:#?}",
            reads(&c)
        );
        assert!(count(&c, SOUGHT) >= 39, "{{{keys}}}: {c:#?}");
    }
    // A declared key that names few is taken as it was, and nothing is built
    // beside it but its own index.
    let g = corpus(true);
    run(&g, "CREATE INDEX l_id FOR (n:L) ON (n.id)", &none());
    let (_, c) = traced(&g, "UNWIND $ids AS id MERGE (x:L {a: $a, b: $b, id: id}) RETURN x.n", &batch(40));
    assert_eq!((count(&c, SOUGHT), count(&c, "interp.pattern map seeks")), (0, 40), "{c:#?}");
    assert_eq!(count(&c, BUILDS), 1, "{c:#?}");
}

/// A writing MATCH, whose walk is tested from the label's columns: with no index
/// the narrow key's is built at once; with the broad key's held, once the walks
/// have cost what the build does, at a sixteenth of a read a member.
#[test]
fn a_writing_match_stops_walking_its_label() {
    let src = "UNWIND $ids AS id MATCH (x:L {a: $a, b: $b, id: id}) SET x.hit = true RETURN x.n";
    let g = corpus(true);
    let (rows, c) = traced(&g, src, &batch(40));
    assert_eq!((rows.len(), count(&c, WALKED)), (40, 0), "{c:#?}");

    let g = corpus(true);
    run(&g, "MERGE (x:L {a: 'one'}) RETURN count(x)", &none());
    let (rows, c) = traced(&g, src, &batch(40));
    assert_eq!(rows.len(), 40);
    assert!(
        count(&c, WALKED) <= 17,
        "the label was walked for {} of 40 rows: {c:#?}",
        count(&c, WALKED)
    );
}

/// A map whose keys all name everything reads what the walk reads, one build and
/// a sample now and then: no second index is built for it.
#[test]
fn a_map_whose_keys_are_all_broad_pays_a_sample_and_no_more() {
    let src = "UNWIND range(1, 12) AS i MERGE (x:L {a: 'one', b: 'two', c: 'three'}) RETURN i, count(x)";
    let (g, walk) = (corpus(true), corpus(false));
    let (got, c) = traced(&g, src, &none());
    let (want, w) = traced(&walk, src, &none());
    assert_eq!(got, want);
    assert_eq!(count(&c, BUILDS), 1, "an index was built that names no fewer: {c:#?}");
    let (read, walked) = (reads(&c), reads(&w));
    assert!(walked >= 12 * N as u64, "the control reads the label a row: {walked}");
    // The build's label once, and at most sixteen records a row.
    assert!(read <= walked + N as u64 + 13 * 16, "{read} records read, and {walked} by the walk");
}

/// THE KEY KEPT IS LET GO WHERE ITS HITS JUMP. `id` names one node in most rows
/// and 500 in the others, where `k` names one; and `k` names 1,500 where `id`
/// names one. Whichever won the row before, the narrow one wins this.
#[test]
fn the_key_that_won_is_asked_against_the_others_where_it_names_many() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(
        &g,
        "UNWIND range(0, 1999) AS i CREATE (:L {n: i, id: CASE WHEN i < 500 THEN 'dup' ELSE 'id-' + toString(i) END, \
         k: CASE WHEN i < 500 THEN 'k-' + toString(i) ELSE 'none' END})",
        &none(),
    );
    let src = "UNWIND $rows AS r MERGE (x:L {id: r[0], k: r[1]}) RETURN x.n";
    let of = |ns: &[i64]| {
        let rows = ns.iter().map(|n| {
            let (id, k) = if *n < 500 {
                ("dup".to_string(), format!("k-{n}"))
            } else {
                (format!("id-{n}"), "none".to_string())
            };
            Value::List(vec![text(&id), text(&k)].into())
        });
        BTreeMap::from([("rows".to_string(), Value::List(rows.collect::<Vec<_>>().into()))])
    };
    let answers = |ns: &[i64]| ns.iter().map(|n| vec![Value::Int(*n)]).collect::<Rows>();
    let narrow: Vec<i64> = (600..620).collect();
    let (rows, _) = traced(&g, src, &of(&narrow));
    assert_eq!(rows, answers(&narrow));
    // The other key's index is built once five hundred reads a row have paid
    // for it: read by `id` alone, forty rows read 20,000.
    let jumped: Vec<i64> = (0..40).collect();
    let (rows, c) = traced(&g, src, &of(&jumped));
    assert_eq!(rows, answers(&jumped));
    assert!(reads(&c) < 3 * N as u64 + 1_000, "{} records read after the jump: {c:#?}", reads(&c));
    // Both held: each row is sought by its own narrow key.
    let mixed: Vec<i64> = (0..40).map(|i| if i % 2 == 0 { 100 + i } else { 1_000 + i }).collect();
    let (rows, c) = traced(&g, src, &of(&mixed));
    assert_eq!(rows, answers(&mixed));
    assert!(reads(&c) < 400, "{} records read for 40 mixed rows: {c:#?}", reads(&c));
    assert_eq!(count(&c, BUILDS), 0, "{c:#?}");
}

// ── What a start answers ───────────────────────────────────────────────────

fn in_txn(g: &Graph, steps: &[(String, BTreeMap<String, Value>)]) -> (Result<(), GraphError>, Vec<Rows>) {
    let mut txn = g.open_txn();
    let mut out = Vec::new();
    for (src, params) in steps {
        let q = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
        let (back, r) = g.with_txn(txn, || run_stmt(g, &q, params.clone()));
        txn = back;
        out.push(r.unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows);
    }
    (g.commit_owned(txn), out)
}

/// The walk's rows, in its order, for every order of the keys and with a declared
/// index on none of them, the broad one or the narrow one: in a transaction that
/// has made, moved and deleted nodes of the map, and after it.
#[test]
fn every_order_answers_what_the_walk_answers() {
    let one = |id: &str| {
        BTreeMap::from([
            ("ids".to_string(), Value::List(vec![text(id)].into())),
            ("a".to_string(), text("one")),
            ("b".to_string(), text("two")),
        ])
    };
    let answers = |on: bool, keys: &str, declared: Option<&str>| {
        let g = corpus(on);
        if let Some(key) = declared {
            run(&g, &format!("CREATE INDEX l_key FOR (n:L) ON (n.{key})"), &none());
        }
        // The indexes are held before the transaction writes.
        run(&g, &format!("UNWIND $ids AS id MERGE (x:L {{{keys}}}) RETURN x.n"), &batch(5));
        let merge = format!("UNWIND $ids AS id MERGE (x:L {{{keys}}}) ON CREATE SET x.n = -1 RETURN x.n");
        let find = format!("UNWIND $ids AS id MATCH (x:L {{{keys}}}) SET x.seen = true RETURN x.n");
        let (r, mut out) = in_txn(
            &g,
            &[
                ("CREATE (:L {a: 'one', b: 'two', id: 'made', n: 9000})".into(), none()),
                ("MATCH (x:L {id: 'id-7'}) SET x.id = 'made'".into(), none()),
                ("MATCH (x:L {id: 'id-8'}) SET x.b = 'other'".into(), none()),
                ("MATCH (x:L {id: 'id-9'}) DELETE x".into(), none()),
                (find.clone(), one("made")),
                (merge.clone(), one("made")),
                (merge.clone(), one("id-7")),
                (merge.clone(), one("id-8")),
                (merge.clone(), one("id-9")),
                (find.clone(), batch(12)),
            ],
        );
        r.expect("commits");
        out.push(run(&g, &merge, &one("made")));
        out.push(run(&g, "MATCH (x:L) RETURN count(x), sum(x.n)", &none()));
        // Values of another type, one no index orders, and one nobody holds.
        for map in [
            "{a: 'one', n: 5.0}",
            "{n: 5, a: 'one'}",
            "{a: 'one', seen: true}",
            "{a: 1, id: 'id-3'}",
            "{a: 'one', gone: 'x'}",
        ] {
            out.push(run(&g, &format!("MATCH (x:L {map}) SET x.last = 1 RETURN x.n"), &none()));
        }
        out.push(run(
            &g,
            "UNWIND [null, 'id-3'] AS id MATCH (x:L {a: 'one', id: id}) SET x.last = 2 RETURN x.n",
            &none(),
        ));
        out
    };
    for keys in ORDERS {
        let want = answers(false, keys, None);
        assert_eq!(
            want[4],
            [[Value::Int(7)], [Value::Int(9_000)]],
            "the walk finds the node moved in and the one made"
        );
        assert_eq!(want[6], [[Value::Int(-1)]], "and makes the one that was moved out");
        for declared in [None, Some("a"), Some("id")] {
            assert_eq!(answers(true, keys, declared), want, "{{{keys}}}, declared {declared:?}");
        }
    }
}

/// What the transaction registers is the pattern's predicate, whichever key it
/// was sought by: a node committed beside the MERGE that the map would match
/// refuses it, and one that shares only the sought key does not.
#[test]
fn a_concurrent_writer_is_judged_by_the_whole_map() {
    let cases = [
        ("CREATE (:L {a: 'one', b: 'two', id: 'race', n: 1})", true),
        ("CREATE (:L {a: 'one', b: 'other', id: 'race', n: 1})", false),
        ("CREATE (:L {a: 'one', b: 'two', id: 'elsewhere', n: 1})", false),
    ];
    for declared in [false, true] {
        for (other, refused) in cases {
            let g = corpus(true);
            g.set_precision_locking(true);
            if declared {
                run(&g, "CREATE INDEX l_a FOR (n:L) ON (n.a)", &none());
            }
            run(&g, "UNWIND $ids AS id MERGE (x:L {a: $a, b: $b, id: id}) RETURN x.n", &batch(3));
            let beside = Arc::clone(&g);
            g.set_merge_race_hook_for_test(Some(Arc::new(move |_: &Graph| {
                let beside = Arc::clone(&beside);
                std::thread::scope(|s| {
                    s.spawn(move || run(&beside, other, &none()));
                });
            })));
            let merge = "MERGE (x:L {a: 'one', b: 'two', id: 'race'}) ON CREATE SET x.n = 2 RETURN x.n";
            let (r, _) = in_txn(&g, &[(merge.into(), none())]);
            assert_eq!(
                matches!(r, Err(GraphError::TxnConflict)),
                refused,
                "`{other}`, declared {declared}: {r:?}"
            );
            // Run again it finds the other's node, or its own.
            run(&g, merge, &none());
            let n = run(&g, "MATCH (x:L) WHERE x.id = 'race' AND x.b = 'two' RETURN count(x)", &none());
            assert_eq!(n, [[Value::Int(1)]], "`{other}`, declared {declared}");
        }
    }
}

/// A SESSION THAT MAY NOT SEE EVERY LABEL has no member read to choose a key: its
/// first key is built for, as before, and its rows are the walk's.
#[test]
fn a_restricted_session_takes_no_sample() {
    use std::collections::BTreeSet;

    use engram_graph::{AccessScope, Visibility, with_access};

    const SAMPLED: &str = "graph.a map's keys were looked at in a sample of the label";
    let src = "UNWIND $ids AS id MATCH (x:L {a: $a, b: $b, id: id}) SET x.hit = true RETURN x.n";
    let restricted = |on: bool| {
        let g = corpus(on);
        // Not found by a key of the map: that would build the key's index here.
        run(&g, "MATCH (x:L) WHERE x.n = 137 SET x:Sealed", &none());
        let scope = AccessScope {
            labels: Visibility { only: None, hidden: BTreeSet::from(["Sealed".to_string()]) },
            ..AccessScope::default()
        };
        let (rows, c) = with_access(Some(Arc::new(scope)), || traced(&g, src, &batch(20)));
        (g, rows, c)
    };
    let (g, rows, c) = restricted(true);
    let (_, walked, _) = restricted(false);
    assert_eq!(rows, walked);
    assert_eq!(rows.len(), 19, "the hidden node is not matched");
    assert_eq!(count(&c, SAMPLED), 0, "members were read to choose a key: {c:#?}");
    assert_eq!(count(&c, BUILDS), 1, "the first key's index alone is built: {c:#?}");
    // The control: the same rows of an unrestricted session are looked at.
    let (_, c) = traced(&g, src, &batch(20));
    assert!(count(&c, SAMPLED) >= 1 && count(&c, SOUGHT) >= 1, "{c:#?}");
}

// ── What it says of itself ─────────────────────────────────────────────────

fn said(g: &Graph, src: &str) -> String {
    fn all(op: &PlanOperator, out: &mut String) {
        out.push_str(&format!("{}({})\n", op.operator, op.details.as_deref().unwrap_or_default()));
        for child in &op.children {
            all(child, out);
        }
    }
    let plan = describe(g, &parse_any(src).expect("parses"), &batch(1)).unwrap_or_else(|e| panic!("describe `{src}`: {e}"));
    let mut out = String::new();
    all(&plan.root, &mut out);
    out
}

#[test]
fn the_plan_lists_the_keys_and_the_run_counts_the_one_it_took() {
    let g = corpus(true);
    let narrowest = "chosen at run time a row at a time, of the undeclared x:L(a), built once its reads have paid for it; \
                     x:L(b), built once its reads have paid for it; x:L(id), built once its reads have paid for it;";
    for src in [
        "UNWIND $ids AS id MERGE (x:L {a: $a, b: $b, id: id})",
        "UNWIND $ids AS id MATCH (x:L {a: $a, b: $b, id: id}) SET x.q = 1",
    ] {
        assert!(said(&g, src).contains(narrowest), "{}", said(&g, src));
    }
    // A read is found by its first key, as it was, and says so.
    let read = said(&g, "UNWIND $ids AS id MATCH (x:L {a: $a, b: $b, id: id}) RETURN x.n");
    assert!(
        read.contains("the index engram keeps for x:L(a), its key undeclared") && !read.contains("the fewest"),
        "{read}"
    );
    // Which key won, by its place in the map.
    for (keys, place) in [(ORDERS[0], "third"), (ORDERS[1], "second"), (ORDERS[4], "first")] {
        let (_, c) = traced(&g, &format!("UNWIND $ids AS id MERGE (x:L {{{keys}}})"), &batch(10));
        assert_eq!(
            count(&c, &format!("interp.pattern map sought by its {place} key")),
            10,
            "{{{keys}}}: {c:#?}"
        );
    }
    // Beside a declared key, whose own seek is said before it.
    run(&g, "CREATE INDEX l_a FOR (n:L) ON (n.a)", &none());
    let beside = said(&g, "UNWIND $ids AS id MERGE (x:L {a: $a, b: $b, id: id})");
    let (declared, narrowest) = (beside.find("RANGE INDEX l_a"), beside.find("of the undeclared x:L(b)"));
    assert!(declared.is_some() && declared < narrowest, "{beside}");
}
