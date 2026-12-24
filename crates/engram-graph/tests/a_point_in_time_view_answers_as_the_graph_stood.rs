#![allow(non_snake_case)]
//! Point-in-time reads (the remediation plan's A6): a view of the graph at a
//! past commit timestamp answers every read as the graph stood then, and
//! refuses every write.
//!
//! The mechanism is one frozen clock: every store read clamps to
//! `Store::now_ts`, so a store handle whose clock is frozen at `ts` reads as
//! of `ts` through every path, and a graph over it builds every derived
//! structure — memberships, adjacency, range, fulltext and vector indexes —
//! as of `ts` too. The battery below is what holds that to account: a broad
//! set of reads, answered live, then again through a view after heavy writes.
//!
//! Also held:
//! * a view is read-only, at the graph and at the store;
//! * a timestamp in the future, or below what compaction retired, is refused;
//!   a snapshot pinned before the compaction still answers exactly;
//! * named pins through Cypher: pin, list, run, release, the cap, expiry;
//! * a snapshot read inside an open transaction neither sees that
//!   transaction's writes nor disturbs them.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, QueryResult, SNAPSHOT_PIN_MAX, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::{Store, StoreError, StoredValue};

fn graph(store: &Store) -> Graph {
    Graph::new(store.clone(), Realm(1), Namespace(1))
}

fn run(g: &Graph, src: &str) -> QueryResult {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}"))
}

fn try_run(g: &Graph, src: &str) -> Result<QueryResult, String> {
    let stmt = parse_any(src).map_err(|e| e.to_string())?;
    run_stmt(g, &stmt, BTreeMap::new()).map_err(|e| e.to_string())
}

/// A graph with every kind of structure a read might use.
fn populate(g: &Graph) {
    run(g, "CREATE INDEX person_name FOR (p:Person) ON (p.name)");
    run(g, "CREATE FULLTEXT INDEX bios FOR (p:Person) ON EACH [p.bio]");
    run(g, "CREATE VECTOR INDEX faces FOR (p:Person) ON p.face");
    for i in 0..40 {
        run(
            g,
            &format!(
                "CREATE (:Person {{i: {i}, name: 'p{i}', bio: 'likes {} and {}', \
                 face: [{}.0, 1.0, {}.0]}})",
                ["graphs", "vectors", "tea"][i % 3],
                ["music", "chess"][i % 2],
                i % 7,
                i % 5
            ),
        );
    }
    run(g, "MATCH (a:Person), (b:Person) WHERE b.i = a.i + 1 CREATE (a)-[:KNOWS {w: a.i}]->(b)");
    run(g, "MATCH (p:Person) WHERE p.i % 4 = 0 SET p:Admin");
}

/// Reads over every structure, each as a sorted, printable answer.
const BATTERY: &[&str] = &[
    "MATCH (p:Person) RETURN count(p) AS n",
    "MATCH (p:Admin) RETURN p.i AS i ORDER BY i",
    "MATCH (p:Person {name: 'p7'}) RETURN p.i AS i",
    "MATCH (p:Person) WHERE p.name = 'p13' RETURN p.bio AS bio",
    "MATCH (a:Person {i: 3})-[:KNOWS*1..3]->(b) RETURN b.i AS i ORDER BY i",
    "MATCH (a:Person)-[r:KNOWS]->(b:Person) RETURN sum(r.w) AS s, count(r) AS n",
    "MATCH (p:Person) RETURN p.i % 3 AS k, count(*) AS n ORDER BY k",
    "CALL db.index.fulltext.queryNodes('bios', 'chess tea') YIELD node, score \
     RETURN node.i AS i, score ORDER BY score DESC, i LIMIT 8",
    "CALL db.index.vector.queryNodes('faces', 5, [3.0, 1.0, 2.0]) YIELD node, score \
     RETURN node.i AS i, score",
    "MATCH (p:Person) WHERE p.bio CONTAINS 'graphs' RETURN count(p) AS n",
    "CALL db.labels() YIELD label RETURN label ORDER BY label",
];

fn answers(g: &Graph) -> Vec<Vec<Vec<Value>>> {
    BATTERY.iter().map(|q| run(g, q).rows).collect()
}

/// Heavy writes over everything the battery reads.
fn churn(g: &Graph) {
    run(g, "MATCH (p:Person) WHERE p.i % 3 = 0 SET p.name = p.name + 'x', p.bio = 'likes nothing'");
    run(g, "MATCH (p:Person) WHERE p.i % 5 = 1 DETACH DELETE p");
    run(g, "MATCH (p:Person) WHERE p.i % 4 = 2 SET p:Admin SET p.face = [9.0, 9.0, 9.0]");
    run(g, "MATCH (p:Admin) WHERE p.i % 8 = 0 REMOVE p:Admin");
    for i in 100..120 {
        run(g, &format!("CREATE (:Person {{i: {i}, name: 'p{i}', bio: 'likes tea', face: [3.0, 1.0, 2.0]}})"));
    }
    run(g, "MATCH (a:Person {i: 100}), (b:Person {i: 3}) CREATE (a)-[:KNOWS {w: 1000}]->(b)");
    run(g, "CREATE (:Robot {i: 0})");
}

#[test]
fn a_view_answers_every_read_as_the_graph_stood() {
    let store = Store::new();
    let g = graph(&store);
    populate(&g);
    let then = answers(&g);
    let ts = store.now_ts();
    churn(&g);
    let now = answers(&g);
    let changed = then.iter().zip(&now).filter(|(a, b)| a != b).count();
    assert!(changed >= 9, "the churn must change most answers ({changed} of {})", BATTERY.len());
    let view = g.as_of(ts).expect("a view");
    assert_eq!(view.view_ts(), Some(ts));
    for (i, (want, got)) in then.iter().zip(answers(&view)).enumerate() {
        assert_eq!(&got, want, "`{}` through the view", BATTERY[i]);
    }
    // The live graph is untouched by the view.
    assert_eq!(answers(&g), now);
}

#[test]
fn a_view_is_read_only() {
    let store = Store::new();
    let g = graph(&store);
    populate(&g);
    let view = g.as_of(store.now_ts()).expect("a view");
    for src in [
        "CREATE (:X)",
        "MATCH (p:Person) SET p.x = 1",
        "MATCH (p:Person) DETACH DELETE p",
        "CREATE INDEX x FOR (n:X) ON (n.y)",
        "DROP INDEX person_name",
    ] {
        let e = try_run(&view, src).expect_err("refused");
        assert!(e.contains("read-only"), "`{src}`: {e}");
    }
    assert!(try_run(&view, "SHOW INDEXES").is_ok());
    // And at the store, below the graph.
    let sv = store.as_of(store.now_ts()).expect("a store view");
    let prefix = engram_key::KeyPrefix {
        realm: Realm(9),
        namespace: Namespace(9),
        kind: engram_key::Kind::NODE,
        partition: engram_key::Partition(0),
    };
    assert!(matches!(
        sv.put(&prefix, b"k", StoredValue::Plain(vec![1])),
        Err(StoreError::ReadOnlySnapshot { .. })
    ));
}

#[test]
fn the_future_and_the_compacted_past_are_refused_but_a_pin_survives_compaction() {
    let store = Store::new();
    let g = graph(&store);
    populate(&g);
    let e = g.as_of(store.now_ts() + 100).err().expect("the future is refused").to_string();
    assert!(e.contains("no point-in-time view"), "{e}");
    let unpinned = store.now_ts();
    let pinned = g.snapshot_pin("before", 600_000, 0).expect("pin");
    let want: Vec<Vec<Vec<Value>>> = answers(&g);
    store.seal();
    churn(&g);
    store.seal();
    store.compact();
    // The pin held compaction's watermark at `pinned`, so the view is exact.
    let view = g.snapshot_graph(pinned, 0).expect("the pinned view");
    assert_eq!(answers(&view), want);
    // Released, the next compaction may retire below the present.
    assert!(g.snapshot_release("before", 0));
    drop(view);
    store.seal();
    store.compact();
    let e = g.as_of(unpinned).err().expect("retired").to_string();
    assert!(e.contains("compaction may have retired"), "{e}");
    assert!(store.view_floor() > unpinned);
}

#[test]
fn named_snapshots_through_cypher() {
    let store = Store::new();
    let g = graph(&store);
    // The graph reads no clock of its own: the server injects wall time.
    g.set_wall_ms(1_000_000);
    populate(&g);
    let r = run(&g, "CALL engram.snapshot.pin('eval-set', 3600) YIELD name, bookmark RETURN name, bookmark");
    let Value::Str(ref bm) = r.rows[0][1] else { panic!("{r:?}") };
    let bm = bm.clone();
    // With no session sealing it, the clear form, as an unauthenticated
    // session's bookmarks are — of the graph's own commit point.
    assert_eq!(bm, format!("eg:{}", g.commit_point()));
    churn(&g);
    let r = run(
        &g,
        &format!(
            "CALL engram.snapshot.run('{bm}', 'MATCH (p:Person) RETURN count(p) AS n, $k AS k', {{k: 7}}) \
             YIELD value RETURN value.n AS n, value.k AS k"
        ),
    );
    assert_eq!(r.rows, vec![vec![Value::Int(40), Value::Int(7)]]);
    let live = run(&g, "MATCH (p:Person) RETURN count(p) AS n");
    assert_ne!(live.rows[0][0], Value::Int(40));
    let r = run(
        &g,
        "CALL engram.snapshot.list() YIELD name, bookmark, expiresInSeconds RETURN name, bookmark, expiresInSeconds",
    );
    assert_eq!(r.rows.len(), 1);
    assert_eq!(r.rows[0][0], Value::Str("eval-set".into()));
    assert_eq!(r.rows[0][1], Value::Str(bm.clone()), "the pin lists the bookmark it returned");
    assert!(matches!(r.rows[0][2], Value::Int(s) if s > 3500));
    // A writing statement is refused through the view.
    let e = try_run(&g, &format!("CALL engram.snapshot.run('{bm}', 'CREATE (:X)') YIELD value RETURN value"))
        .expect_err("refused");
    assert!(e.contains("read-only"), "{e}");
    assert!(!e.chars().any(|c| c.is_ascii_digit()), "the refusal names no point: {e}");
    let r = run(&g, "CALL engram.snapshot.release('eval-set') YIELD released RETURN released");
    assert_eq!(r.rows, vec![vec![Value::Bool(true)]]);
    assert!(run(&g, "CALL engram.snapshot.list() YIELD name RETURN name").rows.is_empty());
    // Expiry, on the injected clock: a pin lives until its time passes.
    let now = 1_000_000;
    g.snapshot_pin("short", 5_000, now).expect("pin");
    assert_eq!(g.snapshots(now + 4_999).len(), 1);
    assert!(g.snapshots(now + 5_000).is_empty(), "expired at its time");
    g.snapshot_pin("gone", 0, now).expect("pin");
    assert!(g.snapshots(now).is_empty(), "no time to live");
    // The cap.
    for i in 0..SNAPSHOT_PIN_MAX {
        g.snapshot_pin(&format!("s{i}"), 60_000, now).expect("under the cap");
    }
    let e = g.snapshot_pin("one more", 60_000, now).expect_err("capped");
    assert!(e.to_string().contains("already pinned"), "{e}");
    g.snapshot_pin("s0", 60_000, now).expect("re-pinning a name is not a new pin");
    // Expired pins free their places.
    assert!(g.snapshot_pin("one more", 60_000, now + 60_000).is_ok());
}

#[test]
fn a_snapshot_read_inside_a_transaction_neither_sees_nor_disturbs_it() {
    let store = Store::new();
    let g = graph(&store);
    populate(&g);
    let bm = format!("eg:{}", g.commit_point());
    let txn = g.open_txn();
    let (txn, inside) = g.with_txn(txn, || {
        run(&g, "CREATE (:Person {i: 999, name: 'buffered'})");
        let snap = run(
            &g,
            &format!(
                "CALL engram.snapshot.run('{bm}', 'MATCH (p:Person) RETURN count(p) AS n') \
                 YIELD value RETURN value.n AS n"
            ),
        );
        let own = run(&g, "MATCH (p:Person {name: 'buffered'}) RETURN count(p) AS n");
        (snap.rows[0][0].clone(), own.rows[0][0].clone())
    });
    assert_eq!(inside.0, Value::Int(40), "the view does not see the buffered write");
    assert_eq!(inside.1, Value::Int(1), "the transaction still sees its own write after the snapshot read");
    g.commit_owned(txn).expect("the transaction commits intact");
    assert_eq!(
        run(&g, "MATCH (p:Person {name: 'buffered'}) RETURN count(p) AS n").rows[0][0],
        Value::Int(1)
    );
}

// ─── At the rebase (A6): positions, not the store's clock ──────────────────

/// A pin names the graph's OWN commit point: another namespace's commits move
/// the store's clock and nothing of this graph, so a second pin with nothing
/// committed here between names the same point (the security review's §2.14:
/// one tenant must not count another's commits through a position).
#[test]
fn a_pin_names_the_graphs_own_point_not_the_stores_clock() {
    let store = Store::new();
    let mine = graph(&store);
    let theirs = Graph::new(store.clone(), Realm(1), Namespace(2));
    populate(&mine);
    let pin = |name: &str| {
        let r = run(&mine, &format!("CALL engram.snapshot.pin('{name}', 60) YIELD bookmark RETURN bookmark"));
        r.rows[0][0].clone()
    };
    let first = pin("a");
    let clock = store.now_ts();
    for i in 0..25 {
        run(&theirs, &format!("CREATE (:Other {{i: {i}}})"));
    }
    assert!(store.now_ts() > clock, "the neighbour moved the store's clock");
    assert_eq!(pin("b"), first, "and not this graph's point");
    run(&mine, "CREATE (:Person {i: 500})");
    assert_ne!(pin("c"), first, "its own commit moves it");
}

/// Below the retention horizon: a graph quiet since its point reads there as
/// at the horizon — every point between reads it alike — however busy the
/// rest of the store was; one that committed since is refused, and the
/// refusal names no number (each is the store's clock).
#[test]
fn a_quiet_graphs_point_below_the_horizon_is_read_and_a_moved_one_is_refused_without_a_number() {
    let store = Store::new();
    let mine = graph(&store);
    let theirs = Graph::new(store.clone(), Realm(1), Namespace(2));
    populate(&mine);
    let point = mine.commit_point();
    let want = answers(&mine);
    for i in 0..50 {
        run(&theirs, &format!("CREATE (:Other {{i: {i}}})"));
    }
    store.seal();
    store.compact();
    assert!(store.view_floor() > point, "the horizon passed the point");
    assert!(mine.as_of(point).is_err(), "as a raw view it is gone");
    let view = mine.view_at_point(point).expect("a quiet graph's point is still read");
    assert_eq!(answers(&view), want);
    let r = run(
        &mine,
        &format!("CALL engram.snapshot.run('eg:{point}', 'MATCH (p:Person) RETURN count(p) AS n') YIELD value RETURN value.n"),
    );
    assert_eq!(r.rows, vec![vec![Value::Int(40)]]);

    // It commits; the horizon passes again: now the point is refused.
    churn(&mine);
    store.seal();
    store.compact();
    assert!(mine.view_at_point(point).is_err(), "a moved graph's old point is gone");
    let e = try_run(
        &mine,
        &format!("CALL engram.snapshot.run('eg:{point}', 'MATCH (p:Person) RETURN count(p) AS n') YIELD value RETURN value"),
    )
    .expect_err("below the horizon");
    assert!(e.contains("no longer held"), "{e}");
    assert!(!e.chars().any(|c| c.is_ascii_digit()), "no point, horizon or clock in the refusal: {e}");
}

/// A bookmark, never a store timestamp; a point ahead of the clock was never
/// a commit; and a statement run by snapshot.run may not run another.
#[test]
fn snapshot_run_takes_a_bookmark_never_a_store_timestamp() {
    let store = Store::new();
    let g = graph(&store);
    populate(&g);
    let point = g.commit_point();
    let q = |arg: &str| format!("CALL engram.snapshot.run({arg}, 'MATCH (p:Person) RETURN count(p) AS n') YIELD value RETURN value");
    let e = try_run(&g, &q(&point.to_string())).expect_err("an integer");
    assert!(e.contains("never a store timestamp"), "{e}");
    for not_one in ["'42'", "'eg:+42'", "'eg3:00'", "'eg:042'"] {
        let e = try_run(&g, &q(not_one)).expect_err(not_one);
        assert!(e.contains("not issued by this server"), "{not_one}: {e}");
    }
    let e = try_run(&g, &q(&format!("'eg:{}'", store.now_ts() + 1_000))).expect_err("the future");
    assert!(e.contains("no longer held") || e.contains("not issued"), "{e}");
    assert!(g.view_at_point(store.now_ts() + 1_000).is_err(), "a point ahead of the clock is no point");
    let nested = format!(
        "CALL engram.snapshot.run('eg:{point}', \"CALL engram.snapshot.run('eg:{point}', 'RETURN 1 AS x') YIELD value RETURN value\") \
         YIELD value RETURN value"
    );
    let e = try_run(&g, &nested).expect_err("nested");
    assert!(e.contains("may not itself call engram.snapshot.run"), "{e}");
}

/// A view keeps what the server installed on the live graph that an answer
/// depends on: the row budget (a view must not be the way around it) and the
/// embedding providers.
#[test]
fn a_view_keeps_the_live_graphs_limits_and_providers() {
    let store = Store::new();
    let g = graph(&store);
    populate(&g);
    g.set_embedder("hash", Some(std::sync::Arc::new(engram_graph::embed::HashEmbedder::new(8))));
    g.set_row_budget(Some(5));
    let view = g.view_at_point(g.commit_point()).expect("view");
    let e = try_run(&view, "MATCH (p:Person) RETURN p.i AS i").expect_err("the budget holds on the view");
    assert!(e.contains("budget") || e.contains("rows"), "{e}");
    let r = run(&view, "RETURN size(toFloatList(ai.text.embed('tea and chess', 'hash'))) AS n");
    assert_eq!(r.rows, vec![vec![Value::Int(8)]], "the provider answers on the view");
    // And the list allowance an operator set.
    g.set_list_values(Some(5));
    let view = g.view_at_point(g.commit_point()).expect("view");
    let e = try_run(&view, "RETURN size(range(1, 10)) AS n").expect_err("the list allowance holds on the view");
    assert!(e.contains("would build more values"), "{e}");
}

/// And the caches' budgets, which a server sets each graph to its realm's
/// share of the process's: a view, left at the defaults, built an adjacency
/// table or a property column past the share, beside its graph. A view of
/// its own is lent the whole of each; a transaction's view of its snapshot
/// one of the parts its graph keeps for such views, so they hold together
/// what the graph may (L-1088's review).
#[test]
fn a_view_is_held_to_the_live_graphs_cache_budgets() {
    let store = Store::new();
    let g = std::sync::Arc::new(graph(&store));
    populate(&g);
    g.set_adj_table_max_entries(64_000);
    g.set_prop_column_budget(1 << 20);
    let view = g.view_at_point(g.commit_point()).expect("view");
    assert_eq!(view.adj_table_max_entries(), 64_000, "a view's adjacency budget");
    assert_eq!(view.prop_column_budget(), 1 << 20, "a view's property-column budget");
    let (txn, at) = g.open_txn_at();
    run(&g, "CREATE (:Person {i: 100})");
    let (snapshot, hold) = g.view_at_snapshot(&at).expect("the transaction's view");
    assert_eq!(snapshot.adj_table_max_entries(), 64_000 / engram_graph::SNAPSHOT_VIEWS_MAX);
    assert_eq!(snapshot.prop_column_budget(), (1 << 20) / engram_graph::SNAPSHOT_VIEWS_MAX);
    // Lent again as the graph's move.
    g.set_adj_table_max_entries(32_000);
    let snapshot = g.view_refreshed(&std::sync::Arc::new(snapshot)).expect("the view, again");
    assert_eq!(snapshot.adj_table_max_entries(), 32_000 / engram_graph::SNAPSHOT_VIEWS_MAX);
    drop((snapshot, hold));
    g.rollback_owned(txn);
}

/// A graph keeps at most `SNAPSHOT_VIEWS_MAX` views of its transactions'
/// snapshots at once: each holds a copy of what its statements read, and
/// unbounded, one tenant's read-only transactions beside its own writer held
/// one each. Past them a view is refused by name, as transient, and a place
/// is free again once a transaction lets its view go.
#[test]
fn a_graph_keeps_a_bounded_number_of_views_of_its_transactions_snapshots() {
    let store = Store::new();
    let g = std::sync::Arc::new(graph(&store));
    run(&g, "CREATE (:Person {i: 1})");
    let max = engram_graph::SNAPSHOT_VIEWS_MAX;
    let txns: Vec<_> = (0..=max).map(|_| g.open_txn_at()).collect();
    run(&g, "CREATE (:Person {i: 2})");
    let mut held = Vec::new();
    for (_, at) in txns.iter().take(max) {
        held.push(g.view_at_snapshot(at).expect("a place is free"));
    }
    assert_eq!(g.snapshot_views_held(), max);
    let past = &txns[max].1;
    match g.view_at_snapshot(past) {
        Err(engram_graph::GraphError::SnapshotViewsHeld(n)) => assert_eq!(n, max),
        other => panic!("a view past the places its graph keeps: {:?}", other.map(|_| ())),
    }
    let e = engram_graph::GraphError::SnapshotViewsHeld(max).to_string();
    assert!(e.contains("views of their snapshots") && e.contains("retry"), "{e}");
    let (view, _) = held.pop().expect("one");
    // Its place given back, the view still reads: the place is the hold's.
    assert_eq!(run(&view, "MATCH (p:Person) RETURN count(p) AS n").rows, vec![vec![Value::Int(1)]]);
    let (view, hold) = g.view_at_snapshot(past).expect("a place given back is taken again");
    assert_eq!(run(&view, "MATCH (p:Person) RETURN count(p) AS n").rows, vec![vec![Value::Int(1)]]);
    drop(held);
    assert_eq!(g.snapshot_views_held(), 1);
    drop(hold);
    assert_eq!(g.snapshot_views_held(), 0);
    for (txn, _) in txns {
        g.rollback_owned(txn);
    }
}

/// A pin's view and a read at a point (`BEGIN {engram.asOf}`,
/// `engram.snapshot.run`) are views of the graph's past as a transaction's
/// is, and are held to the same places: each takes one of the
/// `SNAPSHOT_VIEWS_MAX` for as long as it lives and is lent that part of the
/// graph's budgets. They took none and were lent the whole of each, so a
/// tenant's pins and point reads built past its share beside the views the
/// bound was meant to hold. Past the places, both are refused by name, as
/// transient; pins take at most `SNAPSHOT_PIN_MAX` of them, and the rest are
/// shared by transactions' views and reads at a point.
#[test]
fn a_pin_and_a_read_at_a_point_take_places_among_the_views_and_are_lent_their_part() {
    let max = engram_graph::SNAPSHOT_VIEWS_MAX;
    let store = Store::new();
    let g = std::sync::Arc::new(graph(&store));
    populate(&g);
    g.set_adj_table_max_entries(64_000);
    g.set_prop_column_budget(1 << 20);
    let pinned = g.snapshot_pin("held", 600_000, 0).expect("pin");
    assert_eq!(g.snapshot_views_held(), 1, "a pin's view holds a place");
    let view = g.snapshot_graph(pinned, 0).expect("the pinned view");
    assert_eq!(view.adj_table_max_entries(), 64_000 / max, "a pin's view is lent its part");
    assert_eq!(view.prop_column_budget(), (1 << 20) / max);
    assert_eq!(g.snapshot_views_held(), 1, "the pin's own view takes no second place");
    drop(view);
    run(&g, "CREATE (:Person {i: 100})");
    let point = g.commit_point();
    let read = g.snapshot_graph(point, 0).expect("a view at a point");
    assert_eq!(g.snapshot_views_held(), 2, "a read at a point holds a place while it lives");
    assert_eq!(read.adj_table_max_entries(), 64_000 / max, "and is lent its part");
    assert_eq!(read.prop_column_budget(), (1 << 20) / max);
    drop(read);
    assert_eq!(g.snapshot_views_held(), 1, "given back with the view");
    // Every place held: a read at a point and a pin are refused, as transient.
    let txns: Vec<_> = (0..max - 1).map(|_| g.open_txn_at()).collect();
    run(&g, "CREATE (:Person {i: 101})");
    let held: Vec<_> = txns.iter().map(|(_, at)| g.view_at_snapshot(at).expect("a place is free")).collect();
    assert_eq!(g.snapshot_views_held(), max);
    match g.snapshot_graph(point, 0) {
        Err(engram_graph::GraphError::SnapshotViewsHeld(n)) => assert_eq!(n, max),
        other => panic!("a read at a point past the places: {:?}", other.map(|_| ())),
    }
    match g.snapshot_pin("more", 600_000, 0) {
        Err(engram_graph::GraphError::SnapshotViewsHeld(n)) => assert_eq!(n, max),
        other => panic!("a pin past the places: {:?}", other.map(|_| ())),
    }
    drop(held);
    for (txn, _) in txns {
        g.rollback_owned(txn);
    }
    assert!(g.snapshot_release("held", 0));
    assert_eq!(g.snapshot_views_held(), 0, "a released pin gives its place back");
    // Pins take at most half the places; the rest are transactions' views'
    // and reads at a point.
    assert!(SNAPSHOT_PIN_MAX < max, "pins leave transactions room");
    for i in 0..SNAPSHOT_PIN_MAX {
        g.snapshot_pin(&format!("p{i}"), 600_000, 0).expect("under the cap");
    }
    assert_eq!(g.snapshot_views_held(), SNAPSHOT_PIN_MAX);
    let e = g.snapshot_pin("one more", 600_000, 0).expect_err("capped");
    assert!(e.to_string().contains("already pinned"), "{e}");
}

/// Every place among a graph's views held: its pins, at the cap, and the
/// rest its transactions' views. The graph, its wall clock at 0 and each pin
/// to live a second; the transactions, whose views hold places; and one more
/// transaction, whose view finds none.
type EveryPlaceHeld = (
    std::sync::Arc<Graph>,
    Vec<(engram_graph::GraphTxn, engram_graph::SnapshotAt)>,
    Vec<(Graph, engram_graph::SnapshotViewHold)>,
    (engram_graph::GraphTxn, engram_graph::SnapshotAt),
);

fn every_place_held() -> EveryPlaceHeld {
    let max = engram_graph::SNAPSHOT_VIEWS_MAX;
    let g = std::sync::Arc::new(graph(&Store::new()));
    run(&g, "CREATE (:Person {i: 1})");
    g.set_wall_ms(0);
    for i in 0..SNAPSHOT_PIN_MAX {
        g.snapshot_pin(&format!("p{i}"), 1_000, 0).expect("under the cap");
    }
    let txns: Vec<_> = (0..max - SNAPSHOT_PIN_MAX).map(|_| g.open_txn_at()).collect();
    let late = g.open_txn_at();
    run(&g, "CREATE (:Person {i: 2})");
    let held: Vec<_> = txns.iter().map(|(_, at)| g.view_at_snapshot(at).expect("a place is free")).collect();
    assert_eq!(g.snapshot_views_held(), max);
    match g.view_at_snapshot(&late.1) {
        Err(engram_graph::GraphError::SnapshotViewsHeld(n)) => assert_eq!(n, max),
        other => panic!("a view past the places, the pins live: {:?}", other.map(|_| ())),
    }
    (g, txns, held, late)
}

/// An expired pin gives its place among the views back when the next view
/// needs it, not only when a pin procedure next looks at the pins: one that
/// kept its place until then left a transaction's view refused as transient
/// while the places were held by pins no one could read any more.
#[test]
fn an_expired_pin_gives_its_place_back_when_a_view_needs_it() {
    let max = engram_graph::SNAPSHOT_VIEWS_MAX;
    let (g, txns, held, (late, at)) = every_place_held();
    // Every pin expires on the graph's wall clock, and nothing asks for one.
    g.set_wall_ms(5_000);
    let (view, hold) = g.view_at_snapshot(&at).expect("the expired pins gave their places back");
    assert_eq!(run(&view, "MATCH (p:Person) RETURN count(p) AS n").rows, vec![vec![Value::Int(1)]]);
    assert_eq!(g.snapshot_views_held(), max - SNAPSHOT_PIN_MAX + 1);
    assert!(g.snapshots(5_000).is_empty(), "the expired pins are gone");
    drop((view, hold, held));
    g.rollback_owned(late);
    for (txn, _) in txns {
        g.rollback_owned(txn);
    }
    assert_eq!(g.snapshot_views_held(), 0);
}

/// A name pinned again with every place held is pinned again in the place
/// its earlier pin held: the new view took a place before the old one gave
/// its up, and was refused, though the count of views would not have risen.
#[test]
fn a_name_pinned_again_with_every_place_held_keeps_its_own_place() {
    let max = engram_graph::SNAPSHOT_VIEWS_MAX;
    let (g, txns, held, (late, _)) = every_place_held();
    let point = g.snapshot_pin("p0", 1_000, 0).expect("a name pinned again, with every place held");
    assert_eq!(point, g.commit_point(), "pinned again where the graph stands now");
    assert_eq!(g.snapshot_views_held(), max, "in the place its earlier pin held");
    assert_eq!(g.snapshots(0).len(), SNAPSHOT_PIN_MAX);
    drop(held);
    g.rollback_owned(late);
    for (txn, _) in txns {
        g.rollback_owned(txn);
    }
    assert_eq!(g.snapshot_views_held(), SNAPSHOT_PIN_MAX, "the pins hold theirs");
}

/// A statement at a point in time — on a pin's view, a `BEGIN
/// {engram.asOf}` transaction's or a read at a point — that calls
/// `engram.snapshot.*` is refused by name. A view keeps no pins of its own
/// and holds none of its graph's places: a pin taken on one went with it,
/// and a read at another point from one took a place from the view's own
/// count, not its graph's, so it was held to no bound and counted nowhere.
#[test]
fn a_statement_at_a_point_in_time_may_not_call_engram_snapshot() {
    let store = Store::new();
    let g = std::sync::Arc::new(graph(&store));
    run(&g, "CREATE (:Person {i: 1})");
    let point = g.commit_point();
    let view = g.snapshot_graph(point, 0).expect("a read at a point");
    assert_eq!(g.snapshot_views_held(), 1);
    for q in [
        format!("CALL engram.snapshot.run('eg:{point}', 'MATCH (p:Person) RETURN count(p) AS n') YIELD value RETURN value"),
        "CALL engram.snapshot.pin('there', 60) YIELD bookmark RETURN bookmark".to_string(),
        "CALL engram.snapshot.list() YIELD name RETURN name".to_string(),
        "CALL engram.snapshot.release('there') YIELD released RETURN released".to_string(),
    ] {
        let e = try_run(&view, &q).expect_err("refused at a point in time");
        assert!(e.contains("engram.snapshot.") && e.contains("point in time"), "{q}: {e}");
    }
    assert_eq!(g.snapshot_views_held(), 1, "no view was taken beyond the graph's places");
    drop(view);
    assert_eq!(g.snapshot_views_held(), 0);
}

/// A realm whose key was shredded: its past is gone with its present — a
/// view at a point before the shred opens none of its values.
#[test]
fn a_shredded_realms_past_never_opens() {
    use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
    use engram_store::AtRest;
    use std::sync::Arc;
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [5; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    let ar = AtRest::new(ring, Arc::new(|| 1));
    let store = Store::with_at_rest(Arc::clone(&ar));
    let g = Graph::new(store.clone(), Realm(2), Namespace(1));
    for i in 0..10 {
        run(&g, &format!("CREATE (:Secret {{i: {i}, v: 'kept-{i}'}})"));
    }
    let point = g.commit_point();
    let before = g.view_at_point(point).expect("view");
    assert_eq!(run(&before, "MATCH (s:Secret) RETURN count(s) AS n").rows, vec![vec![Value::Int(10)]]);
    drop(before);
    ar.shred(Realm(2)).expect("shred");
    let after = match g.view_at_point(point) {
        Ok(view) => view,
        Err(_) => return, // refused outright: nothing opened
    };
    // Refused outright opens nothing either.
    if let Ok(r) = try_run(&after, "MATCH (s:Secret) RETURN s.v AS v") {
        assert!(
            r.rows.iter().all(|row| !matches!(&row[0], Value::Str(v) if v.starts_with("kept-"))),
            "a shredded value opened through the past: {:?}",
            r.rows
        );
    }
}

/// A VIEW TAKES ITS GRAPH'S DECLARED-INDEX CATALOGUE when that was read at or
/// below the view's point (ledger L-2002): no index was declared or dropped
/// since, so the catalogue at the point is the one the graph holds. Built
/// afresh, a view read every `idx:` row of its graph's and parsed each at its
/// first statement over a declared index — under a steady writer, every
/// explicit transaction's view. A view below a change to the catalogue
/// reads its own, and plans without what was declared after its point.
#[test]
fn a_view_at_or_above_its_graphs_catalogue_reads_no_index_row() {
    let store = Store::new();
    let g = graph(&store);
    populate(&g);
    // A seek from a node whose key a declared index covers: planned from the
    // declared catalogue.
    let q = "MATCH (a:Person {name: 'p7'})-[:KNOWS]->(b) RETURN b.i AS i";
    assert_eq!(run(&g, q).rows, vec![vec![Value::Int(8)]], "the fixture: the graph reads its catalogue");
    run(&g, "CREATE (:Person {i: 40, name: 'p40'})");
    let point = g.commit_point();
    let view = g.as_of(point).expect("a view at the newest point");
    let (answered, tr) = engram_observe::with_trace(|| run(&view, q));
    assert_eq!(answered.rows, vec![vec![Value::Int(8)]], "the view answers otherwise than the graph");
    assert_eq!(
        tr.counters().get("graph.range index catalogue read from the store").copied().unwrap_or(0),
        0,
        "a view at or above the point its graph's catalogue was read at read its catalogue from the store: {:?}",
        tr.counters()
    );

    // The control: a view below an index declared since reads its own.
    let below = g.commit_point();
    run(&g, "CREATE INDEX person_i FOR (p:Person) ON (p.i)");
    let seek = "MATCH (a:Person {i: 3})-[:KNOWS]->(b) RETURN b.name AS name";
    run(&g, seek);
    let view = g.as_of(below).expect("a view below the declaration");
    let (read, tr) = engram_observe::with_trace(|| run(&view, seek));
    assert_eq!(read.rows, vec![vec![Value::Str("p4".into())]], "the view below the declaration answers otherwise");
    assert_eq!(
        tr.counters().get("graph.range index catalogue read from the store").copied().unwrap_or(0),
        1,
        "a view below a declaration did not read the catalogue as it stood at its point: {:?}",
        tr.counters()
    );
}
