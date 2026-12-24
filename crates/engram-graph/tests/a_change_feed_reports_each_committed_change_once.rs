#![allow(non_snake_case)]
//! The change feed (the remediation plan's A5): Neo4j's `db.cdc.current`,
//! `db.cdc.earliest` and `db.cdc.query`, read from the commit log.
//!
//! What it is held to:
//!
//! * every committed change to a node or relationship is an event — created,
//!   updated or deleted, with its labels or type and endpoints, and the NAMES
//!   of the properties that changed; a write of the same bytes is not one;
//! * property values only when asked for;
//! * a consumer that resumes from the last id it saw sees each change once,
//!   however it pages;
//! * one transaction's changes share a `txId`, numbered from 0;
//! * Neo4j's selectors, and a refusal for a key it does not know;
//! * one namespace never sees another's changes;
//! * a position the log no longer holds is refused, and a before-image the
//!   log no longer holds is read from the store and marked so.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{CdcSelector, ChangeEvent, Graph, QueryResult, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const LEFT: &str = "graph.a SET left its entity as it was: nothing written";

fn run(g: &Graph, src: &str) -> QueryResult {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}"))
}

fn get<'a>(v: &'a Value, path: &[&str]) -> &'a Value {
    let mut cur = v;
    for k in path {
        let Value::Map(m) = cur else {
            panic!("`{k}` of a non-map: {cur:?}")
        };
        cur = m.get(*k).unwrap_or_else(|| panic!("no `{k}` in {m:?}"));
    }
    cur
}

fn s(v: &Value) -> &str {
    match v {
        Value::Str(s) => s,
        other => panic!("not a string: {other:?}"),
    }
}

fn strs(v: &Value) -> Vec<String> {
    match v {
        Value::List(items) => items.iter().map(|i| s(i).to_string()).collect(),
        other => panic!("not a list: {other:?}"),
    }
}

fn feed(g: &Graph, from: &str) -> Vec<ChangeEvent> {
    g.cdc_query(from, &[], false, 1_000).expect("query")
}

/// `(operation, elementId, changed)` of each event.
fn summary(events: &[ChangeEvent]) -> Vec<(String, String, Vec<String>)> {
    events
        .iter()
        .map(|e| {
            (
                s(get(&e.event, &["operation"])).to_string(),
                s(get(&e.event, &["elementId"])).to_string(),
                strs(get(&e.event, &["changed"])),
            )
        })
        .collect()
}

#[test]
fn a_create_an_update_and_a_delete_are_three_events() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let start = g.cdc_current().expect("current");
    let id = match &run(&g, "CREATE (n:Person {name: 'Ada', born: 1815}) RETURN id(n) AS id").rows[0][0] {
        Value::Int(i) => *i,
        other => panic!("{other:?}"),
    };
    run(&g, "MATCH (n:Person) SET n.born = 1816");
    run(&g, "MATCH (n:Person) SET n:Mathematician");
    run(&g, "MATCH (n:Person) DETACH DELETE n");
    let events = feed(&g, &start);
    let el = format!("n:{id}");
    assert_eq!(
        summary(&events),
        vec![
            ("c".into(), el.clone(), vec!["born".into(), "name".into()]),
            ("u".into(), el.clone(), vec!["born".into()]),
            ("u".into(), el.clone(), vec![]),
            ("d".into(), el.clone(), vec!["born".into(), "name".into()]),
        ]
    );
    // Labels: after the change, and before a deletion.
    assert_eq!(strs(get(&events[0].event, &["labels"])), ["Person"]);
    assert_eq!(strs(get(&events[2].event, &["labels"])), ["Mathematician", "Person"]);
    assert_eq!(strs(get(&events[2].event, &["state", "before", "labels"])), ["Person"]);
    assert_eq!(strs(get(&events[3].event, &["labels"])), ["Mathematician", "Person"]);
    assert_eq!(get(&events[3].event, &["state", "after"]), &Value::Null);
    assert_eq!(get(&events[0].event, &["state", "before"]), &Value::Null);
    // No values unless asked for.
    let Value::Map(after) = get(&events[1].event, &["state", "after"]) else { panic!() };
    assert!(!after.contains_key("properties"), "{after:?}");
    for e in &events {
        assert_eq!(s(get(&e.metadata, &["beforeImage"])), "log");
        assert_eq!(s(get(&e.event, &["eventType"])), "n");
    }
    // Nothing after the last event.
    assert!(feed(&g, &events[3].id).is_empty());
}

#[test]
fn values_come_only_when_asked_for() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let start = g.cdc_current().expect("current");
    run(&g, "CREATE (:Doc {title: 'a', body: 'b'})");
    run(&g, "MATCH (d:Doc) SET d.title = 'z'");
    let events = g.cdc_query(&start, &[], true, 100).expect("query");
    assert_eq!(
        get(&events[1].event, &["state", "before", "properties", "title"]),
        &Value::Str("a".into())
    );
    assert_eq!(
        get(&events[1].event, &["state", "after", "properties", "title"]),
        &Value::Str("z".into())
    );
}

#[test]
fn a_relationship_event_names_its_type_and_endpoints() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "CREATE (:P {i: 1}), (:P {i: 2})");
    let start = g.cdc_current().expect("current");
    run(&g, "MATCH (a:P {i: 1}), (b:P {i: 2}) CREATE (a)-[:KNOWS {since: 2020}]->(b)");
    run(&g, "MATCH ()-[r:KNOWS]->() SET r.since = 2021");
    let events = feed(&g, &start);
    let rels: Vec<&ChangeEvent> = events
        .iter()
        .filter(|e| s(get(&e.event, &["eventType"])) == "r")
        .collect();
    assert_eq!(rels.len(), 2, "{:?}", summary(&events));
    assert_eq!(s(get(&rels[0].event, &["operation"])), "c");
    assert_eq!(s(get(&rels[0].event, &["type"])), "KNOWS");
    assert!(s(get(&rels[0].event, &["start", "elementId"])).starts_with("n:"));
    assert_eq!(s(get(&rels[1].event, &["operation"])), "u");
    assert_eq!(strs(get(&rels[1].event, &["changed"])), ["since"]);
}

#[test]
fn the_same_bytes_written_again_are_not_a_change() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "CREATE (:P {i: 1})");
    let start = g.cdc_current().expect("current");
    run(&g, "MATCH (n:P) SET n.i = 1");
    assert!(
        summary(&feed(&g, &start)).iter().all(|e| e.0 != "u"),
        "{:?}",
        summary(&feed(&g, &start))
    );
}

#[test]
fn a_consumer_that_resumes_from_the_last_id_sees_each_change_once() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let start = g.cdc_current().expect("current");
    for i in 0..25 {
        run(&g, &format!("CREATE (:Item {{i: {i}}})"));
    }
    run(&g, "MATCH (n:Item) WHERE n.i % 5 = 0 SET n.hot = true");
    let all = feed(&g, &start);
    assert_eq!(all.len(), 30);
    for page in [1, 4, 7, 30, 100] {
        let mut seen = Vec::new();
        let mut from = start.clone();
        loop {
            let got = g.cdc_query(&from, &[], false, page).expect("page");
            if got.is_empty() {
                break;
            }
            assert!(got.len() <= page);
            from = got.last().expect("non-empty").id.clone();
            seen.extend(got);
        }
        assert_eq!(seen, all, "paging by {page}");
    }
}

#[test]
fn one_transactions_changes_share_a_txid() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let start = g.cdc_current().expect("current");
    let txn = g.open_txn();
    let (txn, ()) = g.with_txn(txn, || {
        run(&g, "CREATE (:A {i: 1})");
        run(&g, "CREATE (:A {i: 2})");
        run(&g, "CREATE (:A {i: 3})");
    });
    g.commit_owned(txn).expect("commit");
    run(&g, "CREATE (:B)");
    let events = feed(&g, &start);
    assert_eq!(events.len(), 4);
    let tx = events[0].tx_id.clone();
    assert!(events[..3].iter().all(|e| e.tx_id == tx));
    assert_eq!(events[..3].iter().map(|e| e.seq).collect::<Vec<_>>(), [0, 1, 2]);
    assert_ne!(events[3].tx_id, tx);
    // A transaction is named by a bookmark of its commit, never the clock
    // bare: with no session sealing it, the clear form.
    assert!(tx.starts_with("eg:") && !tx.contains('.'), "{tx}");
    assert_eq!(events[3].seq, 0);
}

#[test]
fn selectors_filter_as_neo4js_do() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let start = g.cdc_current().expect("current");
    run(&g, "CREATE (a:Person:Admin {name: 'a'}), (b:Person {name: 'b'}), (a)-[:MANAGES]->(b)");
    run(&g, "MATCH (p:Person {name: 'b'}) SET p.email = 'b@x'");
    run(&g, "MATCH (p:Person {name: 'a'}) SET p.name = 'aa'");
    let sel = |src: &str| -> Vec<(String, String, Vec<String>)> {
        let v = match &run(&g, &format!("RETURN {src} AS s")).rows[0][0] {
            Value::List(items) => items.iter().map(|i| CdcSelector::from_value(i).expect("selector")).collect::<Vec<_>>(),
            other => panic!("{other:?}"),
        };
        summary(&g.cdc_query(&start, &v, false, 100).expect("query"))
    };
    assert_eq!(sel("[{select: 'r'}]").len(), 1);
    assert_eq!(sel("[{select: 'n'}]").len(), 4);
    assert_eq!(sel("[{select: 'n', operation: 'u'}]").len(), 2);
    assert_eq!(sel("[{labels: ['Admin']}]").len(), 2, "a's create and update");
    assert_eq!(sel("[{changesTo: ['email']}]").len(), 1);
    assert_eq!(sel("[{select: 'n', changesTo: ['name'], operation: 'u'}]").len(), 1);
    assert_eq!(sel("[{type: 'MANAGES'}]").len(), 1);
    // Any selector matching is enough.
    assert_eq!(sel("[{select: 'r'}, {changesTo: ['email']}]").len(), 2);
    let admin = sel("[{labels: ['Admin']}]");
    assert_eq!(sel(&format!("[{{elementId: '{}'}}]", admin[0].1)).len(), 2);
    for bad in [
        "{chnagesTo: ['x']}",
        "{select: 'x'}",
        "{operation: 'create'}",
        "{select: 'n', type: 'T'}",
        "{select: 'r', labels: ['L']}",
    ] {
        let v = match &run(&g, &format!("RETURN {bad} AS s")).rows[0][0] {
            v @ Value::Map(_) => v.clone(),
            other => panic!("{other:?}"),
        };
        assert!(CdcSelector::from_value(&v).is_err(), "{bad} must be refused");
    }
}

#[test]
fn the_procedures_answer_through_cypher() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let from = match &run(&g, "CALL db.cdc.current() YIELD id RETURN id").rows[0][0] {
        Value::Str(s) => s.clone(),
        other => panic!("{other:?}"),
    };
    // Nothing of this graph held yet: the earliest position is the current one.
    assert_eq!(run(&g, "CALL db.cdc.earliest() YIELD id RETURN id").rows[0][0], Value::Str(from.clone()));
    run(&g, "CREATE (:Doc {t: 'x'})");
    let r = run(
        &g,
        &format!(
            "CALL db.cdc.query('{from}', [{{select: 'n'}}], {{includeValues: true}}) \
             YIELD id, txId, seq, metadata, event \
             RETURN event.operation AS op, event.state.after.properties.t AS t, seq"
        ),
    );
    assert_eq!(r.rows, vec![vec![Value::Str("c".into()), Value::Str("x".into()), Value::Int(0)]]);
    for (src, says) in [
        ("CALL db.cdc.query('nope') YIELD id RETURN id".to_string(), "not issued by this server"),
        ("CALL db.cdc.query('eg:0') YIELD id RETURN id".to_string(), "not issued by this server"),
        ("CALL db.cdc.query('eg:999999.0') YIELD id RETURN id".to_string(), "not issued by this server"),
        (format!("CALL db.cdc.query('{from}', [], {{limit: 0}}) YIELD id RETURN id"), "not an option"),
        (format!("CALL db.cdc.query('{from}', [], {{includeVals: true}}) YIELD id RETURN id"), "not an option"),
    ] {
        let src = src.as_str();
        let stmt = parse_any(src).expect("parses");
        let e = run_stmt(&g, &stmt, BTreeMap::new()).expect_err("refused").to_string();
        assert!(e.contains(says), "`{src}`: {e}");
    }
}

#[test]
fn one_namespace_never_sees_anothers_changes() {
    let store = Store::new();
    let a = Graph::new(store.clone(), Realm(1), Namespace(1));
    let b = Graph::new(store, Realm(1), Namespace(2));
    let (fa, fb) = (a.cdc_current().expect("current"), b.cdc_current().expect("current"));
    run(&a, "CREATE (:Secret {v: 1})");
    run(&b, "CREATE (:Public {v: 2})");
    let (ea, eb) = (feed(&a, &fa), feed(&b, &fb));
    assert_eq!(ea.len(), 1);
    assert_eq!(eb.len(), 1);
    assert_eq!(strs(get(&ea[0].event, &["labels"])), ["Secret"]);
    assert_eq!(strs(get(&eb[0].event, &["labels"])), ["Public"]);
}

#[test]
fn a_released_log_refuses_the_old_position_and_marks_store_before_images() {
    let store = Store::new();
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    let start = g.cdc_current().expect("current");
    run(&g, "CREATE (:P {i: 1})");
    // Release the log below this point, as the server does once it is durable.
    let upto = store.log_len();
    store.truncate_log_below(upto);
    // Nothing of this graph held: the earliest position is the current one.
    assert_eq!(g.cdc_earliest().expect("earliest"), g.cdc_current().expect("current"));
    let e = g.cdc_query(&start, &[], false, 10).expect_err("before earliest").to_string();
    assert!(e.contains("before the earliest change still held"), "{e}");
    // The update's before-image predates what the log holds: it comes from
    // the store, and says so.
    run(&g, "MATCH (n:P) SET n.i = 2");
    let events = feed(&g, &g.cdc_earliest().expect("earliest"));
    let upd: Vec<&ChangeEvent> = events
        .iter()
        .filter(|e| s(get(&e.event, &["eventType"])) == "n")
        .collect();
    assert_eq!(upd.len(), 1);
    assert_eq!(s(get(&upd[0].event, &["operation"])), "u");
    assert_eq!(strs(get(&upd[0].event, &["changed"])), ["i"]);
    assert_eq!(s(get(&upd[0].metadata, &["beforeImage"])), "store");
}

// ─── At the rebase (A5): positions of the graph's own stream ───────────────

/// The feed's positions are the graph's own: another namespace's commits move
/// the store's clock and the log, and nothing of this graph's positions.
#[test]
fn a_position_is_of_the_graphs_own_stream() {
    let store = Store::new();
    let mine = Graph::new(store.clone(), Realm(1), Namespace(1));
    let theirs = Graph::new(store.clone(), Realm(1), Namespace(2));
    run(&mine, "CREATE (:Doc {v: 1})");
    let (cur, early) = (mine.cdc_current().expect("current"), mine.cdc_earliest().expect("earliest"));
    for i in 0..20 {
        run(&theirs, &format!("CREATE (:Other {{i: {i}}})"));
    }
    assert_eq!(mine.cdc_current().expect("current"), cur, "the neighbour did not move it");
    assert_eq!(mine.cdc_earliest().expect("earliest"), early);
    assert!(feed(&mine, &cur).is_empty(), "and it reads none of the neighbour's changes");
    run(&mine, "CREATE (:Doc {v: 2})");
    assert_ne!(mine.cdc_current().expect("current"), cur, "its own commit moves it");
    assert_eq!(feed(&mine, &cur).len(), 1);
}

/// A release never cuts a commit: the oldest commit the log holds is whole,
/// so the feed from the earliest position returns all of its changes.
#[test]
fn a_release_keeps_a_commit_whole() {
    let store = Store::new();
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    run(&g, "CREATE (:Before)");
    let first = store.log_len();
    let txn = g.open_txn();
    let (txn, ()) = g.with_txn(txn, || {
        for i in 0..3 {
            run(&g, &format!("CREATE (:Whole {{i: {i}}})"));
        }
    });
    g.commit_owned(txn).expect("commit");
    // The transaction's records: the first of them is the one that says more
    // of its commit follow (a label's first use is its own commit before it).
    let start = store
        .log_range(first, store.log_len())
        .iter()
        .find(|e| e.header.continues)
        .map(|e| e.seq)
        .expect("a multi-record commit");
    // A release point inside it.
    store.truncate_log_below(start + 1);
    assert_eq!(store.log_earliest(), start, "taken back to the commit's start");
    let events = feed(&g, &g.cdc_earliest().expect("earliest"));
    assert_eq!(events.len(), 3, "{:?}", summary(&events));
    assert_eq!(events.iter().map(|e| e.seq).collect::<Vec<_>>(), [0, 1, 2]);
}

/// A position after which nothing of this graph was committed is never
/// refused as released, however much of the log was: there is nothing to
/// have lost. One after which the graph committed, released, is refused.
#[test]
fn a_quiet_graphs_position_survives_a_release_and_a_moved_ones_is_refused() {
    let store = Store::new();
    let mine = Graph::new(store.clone(), Realm(1), Namespace(1));
    let theirs = Graph::new(store.clone(), Realm(1), Namespace(2));
    run(&mine, "CREATE (:Doc {v: 1})");
    let quiet = mine.cdc_current().expect("current");
    for i in 0..20 {
        run(&theirs, &format!("CREATE (:Other {{i: {i}}})"));
    }
    store.truncate_log_below(store.log_len());
    assert!(feed(&mine, &quiet).is_empty(), "not refused: nothing of this graph was released");
    run(&mine, "CREATE (:Doc {v: 2})");
    store.truncate_log_below(store.log_len());
    let e = mine.cdc_query(&quiet, &[], false, 10).expect_err("released").to_string();
    assert!(e.contains("before the earliest change still held"), "{e}");
    assert!(!e.chars().any(|c| c.is_ascii_digit()), "the window's bounds are the store's clock: {e}");
}

/// A position is refused as released only when a release took one of its
/// own graph's changes after it (ledger L-1575). The log in memory is every
/// tenant's, released below a point, and a release that took only other
/// tenants' records — or this graph's from before the position — took
/// nothing the position's feed had to answer. A position taken before the
/// graph's first commit, and a quiet one, were refused as "before the
/// earliest change" once the graph committed after such a release, though
/// the log held every change of the graph's after them; on a paged server a
/// checkpoint is such a release.
#[test]
fn a_position_survives_a_release_that_took_none_of_its_graphs_changes_after_it() {
    let store = Store::new();
    let mine = Graph::new(store.clone(), Realm(1), Namespace(1));
    let theirs = Graph::new(store.clone(), Realm(1), Namespace(2));
    let before_any = mine.cdc_current().expect("current");
    run(&theirs, "UNWIND range(1, 20) AS i CREATE (:Other {i: i})");
    store.truncate_log_below(store.log_len());
    assert!(store.log_earliest() > 0, "the fixture: the release took the neighbour's records");
    for v in 0..3 {
        run(&mine, &format!("CREATE (:Doc {{v: {v}}})"));
    }
    match mine.cdc_query(&before_any, &[], false, 100) {
        Ok(events) => assert_eq!(events.len(), 3, "{:?}", summary(&events)),
        Err(e) => panic!("a position before the graph's first commit was refused after a release of none of its changes: {e}"),
    }
    // A quiet position: the release takes the graph's changes before it, and
    // the neighbour's after it, and none of the graph's after it.
    let quiet = mine.cdc_current().expect("current");
    run(&theirs, "UNWIND range(1, 20) AS i CREATE (:Later {i: i})");
    store.truncate_log_below(store.log_len());
    run(&mine, "CREATE (:Doc {v: 3})");
    match mine.cdc_query(&quiet, &[], false, 100) {
        Ok(events) => assert_eq!(events.len(), 1, "{:?}", summary(&events)),
        Err(e) => panic!("a quiet position was refused after a release of none of its graph's changes after it: {e}"),
    }
    // And one after which the graph's own change was released is refused.
    let moved = mine.cdc_current().expect("current");
    run(&mine, "CREATE (:Doc {v: 4})");
    store.truncate_log_below(store.log_len());
    run(&mine, "CREATE (:Doc {v: 5})");
    for (what, from) in [("after", &moved), ("before the graph's first commit", &before_any)] {
        let e = mine.cdc_query(from, &[], false, 100).expect_err("released").to_string();
        assert!(e.contains("before the earliest change still held"), "a position {what}: {e}");
    }
}

/// A release of the log in memory can land between two chunks of a query's
/// walk: the server makes one at every storage pass, the window
/// `--cdc-retain` keeps trailing the head, and at a checkpoint and a history
/// purge. The walk read its next chunk from where it stood, past what the
/// release took, and the read was judged against the release only before the
/// walk began, so the changes released under it were never reported and the
/// read answered short with no error: the position after its last event was
/// past them. A read is answered whole, or refused as one before the
/// earliest change still held; never short.
#[test]
fn a_release_that_lands_in_a_feeds_walk_is_answered_whole_or_refused_never_short() {
    let store = Store::new();
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    run(&g, "CREATE (:P {c: -1, i: 0})");
    let from = g.cdc_current().expect("current");
    // Six commits of this graph's, 2,000 creations each: the walk takes
    // several chunks of the log to read them.
    let mut starts = Vec::new();
    for c in 0..6 {
        starts.push(store.log_len());
        run(&g, &format!("UNWIND range(1, 2000) AS i CREATE (:P {{c: {c}, i: i}})"));
    }
    // After the walk's first chunk, the log is released below the fifth
    // commit: the third's rest and the fourth, not yet read, go with it.
    let (s2, cut) = (store.clone(), starts[4]);
    engram_graph::set_cdc_chunk_hook_for_test(Some(Box::new(move || {
        assert!(s2.truncate_log_below(cut) > 0, "the fixture: the release took nothing");
    })));
    let answered = g.cdc_query(&from, &[], false, 100_000);
    engram_graph::set_cdc_chunk_hook_for_test(None);
    assert_eq!(store.log_earliest(), cut, "the fixture: the release did not land in the walk");
    match answered {
        Ok(events) => assert_eq!(
            events.len(),
            12_000,
            "a read a release landed in answered short, its last event's id past the changes it took"
        ),
        Err(e) => assert!(e.to_string().contains("before the earliest change still held"), "{e}"),
    }
}

/// A release that lands in a query's walk and takes none of its graph's
/// changes it has not read — another graph's records, and its own it already
/// read — leaves the read answered whole: a release is every tenant's, and
/// one that took nothing a read still had to report takes nothing from it
/// (ledger L-1575).
#[test]
fn a_release_in_a_feeds_walk_that_takes_none_of_its_unread_changes_leaves_it_answered_whole() {
    let store = Store::new();
    let mine = Graph::new(store.clone(), Realm(1), Namespace(1));
    let theirs = Graph::new(store.clone(), Realm(1), Namespace(2));
    // The label's and the properties' first use, before the position: the
    // position's own commit is then the first the walk reads.
    run(&mine, "CREATE (:Doc {v: 0}), (:Pad {k: 0})");
    let at_position = store.log_len();
    run(&mine, "CREATE (:Doc {v: 0})");
    let from = mine.cdc_current().expect("current");
    run(&mine, "UNWIND range(1, 1500) AS i CREATE (:Doc {v: i})");
    // This graph's records from the position fill the walk's first chunk
    // (4,096 of them) exactly, so the chunk ends where the neighbour's
    // records begin, and the release below passes the point the walk reads
    // on from while taking none of this graph's changes it has not read.
    let mine_since = |s: &Store| {
        s.log_range(at_position, s.log_len())
            .iter()
            .filter(|e| e.header.realm == Realm(1) && e.header.namespace == Namespace(1))
            .count()
    };
    let mut updates = 0;
    while mine_since(&store) < 4_096 {
        updates += 1;
        run(&mine, &format!("MATCH (n:Pad) SET n.k = {updates}"));
    }
    assert_eq!(mine_since(&store), 4_096, "the fixture: the first chunk does not end at the neighbour's records");
    run(&theirs, "UNWIND range(1, 3000) AS i CREATE (:Other {i: i})");
    let cut = store.log_len();
    run(&mine, "UNWIND range(1, 1500) AS i CREATE (:Late {v: i})");
    let s2 = store.clone();
    engram_graph::set_cdc_chunk_hook_for_test(Some(Box::new(move || {
        assert!(s2.truncate_log_below(cut) > 0, "the fixture: the release took nothing");
    })));
    let answered = mine.cdc_query(&from, &[], false, 100_000);
    engram_graph::set_cdc_chunk_hook_for_test(None);
    assert_eq!(store.log_earliest(), cut, "the fixture: the release did not land in the walk");
    match answered {
        Ok(events) => assert_eq!(events.len(), 1500 + updates + 1500, "each change after the position, once"),
        Err(e) => panic!("a release that took none of the read's unread changes refused it: {e}"),
    }
}

/// A history purge of a log held in memory alone rewrites it without what it
/// targets, rather than letting the whole window go (ledger L-1712). A
/// neighbour whose history the purge does not take — it created, updated and
/// deleted, and the purge's compaction retired the versions it superseded —
/// answers every position as before, with the same events under the same
/// ids. The graph the purge names has its positions refused up to the
/// compaction's watermark, not only those before the versions it took: past
/// one, the feed could not read the next change's before-image, so read
/// again, the commit would describe its changes differently — an update as a
/// creation, a write of the same value again as a change — and number their
/// `seq` differently. Ids count records, and do not move. Its
/// `db.cdc.earliest()` is a position its feed answers, and a change after the
/// purge is reported from it as what it is.
#[test]
fn a_purge_of_the_log_in_memory_refuses_only_positions_before_changes_it_took() {
    let store = Store::new();
    let mine = Graph::new(store.clone(), Realm(1), Namespace(1));
    let theirs = Graph::new(store.clone(), Realm(1), Namespace(2));
    let before_theirs = theirs.cdc_current().expect("current");
    run(&theirs, "UNWIND range(1, 20) AS i CREATE (:Other {i: i})");
    run(&theirs, "MATCH (n:Other) WHERE n.i <= 5 SET n.i = n.i + 100");
    run(&theirs, "MATCH (n:Other) WHERE n.i > 15 AND n.i < 100 DETACH DELETE n");
    let theirs_before = feed(&theirs, &before_theirs);
    assert_eq!(
        summary(&theirs_before).iter().map(|(op, _, _)| op.as_str()).collect::<String>(),
        format!("{}{}{}", "c".repeat(20), "u".repeat(5), "d".repeat(5)),
        "the fixture: the neighbour's creations, updates and deletions"
    );
    let before_mine = mine.cdc_current().expect("current");
    run(&mine, "CREATE (:Doc {v: 0})");
    run(&mine, "CREATE (:Kept {v: 0})");
    run(&mine, "MATCH (d:Doc) SET d.v = 1");
    let between_updates = mine.cdc_current().expect("current");
    run(&mine, "MATCH (d:Doc) SET d.v = 2");
    // One commit: the kept node's value written again, which is no change,
    // and a new node, its commit's one change. Changed and changed back, so
    // the commit writes the record: a SET of the value the record holds
    // writes nothing (ledger L-2397).
    let txn = mine.open_txn();
    let (txn, left) = mine.with_txn(txn, || {
        let (_, c) = engram_observe::with_counters(|| run(&mine, "MATCH (k:Kept) SET k.v = 1 SET k.v = 0"));
        run(&mine, "CREATE (:Kept {v: 5})");
        c.get(LEFT).copied().unwrap_or(0)
    });
    assert_eq!(left, 0, "the fixture: each SET of the kept node changes its record");
    mine.commit_owned(txn).expect("commit");
    let late_commit = store.log_range(0, store.log_len()).last().map(|e| e.header.commit_ts).expect("a record");
    let written_at_late = store
        .log_range(0, store.log_len())
        .iter()
        .filter(|e| e.header.namespace == Namespace(1) && e.header.commit_ts == late_commit && e.header.kind == engram_key::Kind::NODE)
        .count();
    assert_eq!(written_at_late, 2, "the fixture: the commit writes the kept node again and the new one");
    let mine_before = feed(&mine, &before_mine);
    let late = mine_before.last().expect("the new node's event");
    assert_eq!(
        (s(get(&late.event, &["operation"])), late.seq),
        ("c", 0),
        "the fixture: the value written again is no change, and the new node its commit's first: {:?}",
        summary(&mine_before)
    );
    let after_late = feed(&mine, &late.id);

    // The purge's pass on a store with no log file, for a purge of this
    // graph's history — a column shred's, say: its compaction retires every
    // graph's superseded versions, then the log in memory is rewritten
    // without this graph's.
    store.request_history_purge_of(Realm(1), Namespace(1));
    store.seal();
    store.compact_all();
    assert!(store.purge_log_window() > 0, "the fixture: the purge took the superseded versions");

    // The neighbour: every position as before, each event the same.
    match theirs.cdc_query(&before_theirs, &[], false, 100) {
        Ok(events) => assert_eq!(
            events.iter().map(|e| (e.id.clone(), e.event.clone())).collect::<Vec<_>>(),
            theirs_before.iter().map(|e| (e.id.clone(), e.event.clone())).collect::<Vec<_>>(),
            "the neighbour's feed changed under a purge that took none of its history: {:?}",
            summary(&events)
        ),
        Err(e) => panic!("the neighbour's position was refused by a purge that took none of its history: {e}"),
    }
    for (i, e) in theirs_before.iter().enumerate() {
        match theirs.cdc_query(&e.id, &[], false, 100) {
            Ok(events) => assert_eq!(events.len(), theirs_before.len() - i - 1, "resuming the neighbour from its event {i}"),
            Err(err) => panic!("the neighbour's event {i}'s id was refused by a purge that took none of its history: {err}"),
        }
    }

    // This graph: a position before the changes the purge took, and one
    // between two updates, whose second's before-image it took, are refused.
    for (what, from) in [("before its changes", &before_mine), ("between its updates", &between_updates)] {
        match mine.cdc_query(from, &[], false, 100) {
            Err(e) => assert!(e.to_string().contains("before the earliest change still held"), "{what}: {e}"),
            Ok(events) => panic!("{what}: a position whose before-images the purge took is answered: {:?}", summary(&events)),
        }
    }
    // An id handed out before the purge is refused, or keeps its meaning:
    // resumed from, it never reports the change it named again.
    match mine.cdc_query(&late.id, &[], false, 100) {
        Err(e) => assert!(e.to_string().contains("before the earliest change still held"), "{e}"),
        Ok(events) => assert_eq!(
            summary(&events),
            summary(&after_late),
            "an id handed out before the purge means another place in the feed after it"
        ),
    }
    let earliest = mine.cdc_earliest().expect("earliest");
    run(&mine, "MATCH (d:Doc) SET d.v = 3");
    match mine.cdc_query(&earliest, &[], false, 100) {
        Ok(events) => {
            let ops: Vec<(String, Vec<String>)> = summary(&events).into_iter().map(|(op, _, changed)| (op, changed)).collect();
            assert_eq!(ops, vec![("u".to_string(), vec!["v".to_string()])], "the change after the purge, as what it is");
        }
        Err(e) => panic!("db.cdc.earliest() named a position the feed refuses: {e}"),
    }
}

/// On a store that seals at rest the log holds each value as its tenant's
/// envelope: the feed opens it through the key view, as every read does, and
/// reports each change as on a store that does not seal.
#[test]
fn the_feed_reads_a_store_that_seals_at_rest() {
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
    let sealed = Graph::new(Store::with_at_rest(AtRest::new(ring, Arc::new(|| 1))), Realm(1), Namespace(1));
    let plain = Graph::new(Store::new(), Realm(1), Namespace(1));
    let mut got = Vec::new();
    for g in [&sealed, &plain] {
        let from = g.cdc_current().expect("current");
        run(g, "CREATE (:Doc {title: 'a', n: 1})");
        run(g, "MATCH (d:Doc) SET d.title = 'b'");
        run(g, "MATCH (d:Doc) DETACH DELETE d");
        let events = g.cdc_query(&from, &[], true, 100).expect("the feed reads it");
        let changes: Vec<(String, Vec<String>, Value)> = events
            .iter()
            .map(|e| {
                (
                    s(get(&e.event, &["operation"])).to_string(),
                    strs(get(&e.event, &["changed"])),
                    get(&e.event, &["state", if s(get(&e.event, &["operation"])) == "d" { "before" } else { "after" }, "properties", "title"]).clone(),
                )
            })
            .collect();
        got.push(changes);
    }
    assert_eq!(got[0], got[1], "sealed at rest, the feed says what it says of a plain store");
    assert_eq!(got[0].len(), 3);
    assert_eq!(got[0][1], ("u".to_string(), vec!["title".to_string()], Value::Str("b".into())));
}

/// A read of the feed opens its log entries as one run, which asks the key
/// ring once for each key it meets rather than once for each entry
/// (remediation plan V5): on a store that seals at rest, a feed of a hundred
/// changes under one key asks the ring no more often than a feed of ten.
#[test]
fn a_read_of_the_feed_fetches_each_key_once() {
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
    let g = Graph::new(Store::with_at_rest(AtRest::new(ring, Arc::new(|| 1))), Realm(1), Namespace(1));
    run(&g, "CREATE (:Doc {n: 0})");
    // What a read of the feed of `n` new changes asked the ring for: hits,
    // unwraps and derivations.
    let lookups = |n: usize| -> u64 {
        let from = g.cdc_current().expect("current");
        run(&g, &format!("UNWIND range(1, {n}) AS i CREATE (:Doc {{n: i}})"));
        let (events, t) = engram_observe::with_trace(|| g.cdc_query(&from, &[], true, 10_000).expect("the feed reads it"));
        assert_eq!(events.len(), n, "the feed reported each change");
        ["keyring.cache hits", "keyring.keys unwrapped", "keyring.namespace keys derived"]
            .iter()
            .map(|c| t.counters().get(*c).copied().unwrap_or(0))
            .sum()
    };
    let (ten, hundred) = (lookups(10), lookups(100));
    assert!(
        hundred <= ten,
        "a feed of a hundred changes under one key asked the key ring {hundred} times, one of ten {ten}: \
         the feed asks once for each entry it opens"
    );
}

/// A data directory's log that a history purge rewrote keeps, at and below
/// its floor, only the versions a compaction left — an update's superseded
/// creation is gone from it (remediation plan L10). A position below the
/// floor is refused by name, as one before released records is, before and
/// after a restart; the earliest position is past the floor, and a change
/// committed after the purge is reported from it, once.
#[test]
fn a_position_below_a_purged_logs_floor_is_refused_and_one_past_it_is_served() {
    let dir = std::env::temp_dir().join(format!("engram-cdc-floor-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let wal = dir.join("engram.wal");
    let store = Store::open_wal(&wal).expect("open the data directory's log");
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    let start = g.cdc_current().expect("current");
    run(&g, "CREATE (:P {i: 1})");
    run(&g, "MATCH (n:P) SET n.i = 2");
    assert_eq!(feed(&g, &start).len(), 2, "the control: before the purge both changes are reported");
    // The purge a shred asks of a data directory: a compaction of every
    // segment, and the log rewritten to what it kept.
    store.seal();
    store.compact_all();
    let purge = store.purge_log_history().expect("the rewrite").expect("the superseded creation to drop");
    assert!(purge.dropped >= 1, "{purge:?}");
    assert!(store.log_history_floor() > 0, "the rewritten log says where its history begins");
    let refused = |g: &Graph| g.cdc_query(&start, &[], false, 10).expect_err("a position below the floor").to_string();
    let e = refused(&g);
    assert!(e.contains("before the earliest change still held"), "{e}");
    let earliest = g.cdc_earliest().expect("earliest");
    run(&g, "MATCH (n:P) SET n.i = 3");
    let after = |g: &Graph| summary(&feed(g, &earliest)).into_iter().map(|(op, _, changed)| (op, changed)).collect::<Vec<_>>();
    assert_eq!(after(&g), vec![("u".to_string(), vec!["i".to_string()])], "the change after the purge, once");
    drop((g, store));

    let store = Store::open_wal(&wal).expect("reopen");
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    assert_eq!(store.log_history_floor(), purge_floor(&wal), "the floor comes back from the log's header");
    let e = refused(&g);
    assert!(e.contains("before the earliest change still held"), "after a restart: {e}");
    assert_eq!(after(&g), vec![("u".to_string(), vec!["i".to_string()])], "after a restart");
    drop((g, store));
    let _ = std::fs::remove_dir_all(&dir);
}

fn purge_floor(wal: &std::path::Path) -> u64 {
    engram_log::Wal::read_history_floor(wal).expect("a log")
}

/// A history purge that lands in the middle of a feed's walk of the log
/// numbers its records again under it, so the walk, which goes on by
/// sequence, may skip records or meet some twice. The read is run again
/// when the log's generation moved: a deterministic hook lands the purge
/// after the walk's first chunk — a commit of this graph's large enough to
/// take several — and three updates after it, and each update is reported
/// exactly once; and a position the purge put below its floor is refused by
/// name, never answered in part.
#[test]
fn a_purge_that_lands_in_a_feeds_walk_leaves_each_change_reported_once() {
    let dir = std::env::temp_dir().join(format!("engram-cdc-midwalk-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let store = Store::open_wal(&dir.join("engram.wal")).expect("open the data directory's log");
    let other = Graph::new(store.clone(), Realm(1), Namespace(2));
    let g = std::sync::Arc::new(Graph::new(store.clone(), Realm(1), Namespace(1)));
    // What the purge drops: another graph's superseded creation.
    run(&other, "CREATE (:Q {i: 1})");
    run(&other, "MATCH (n:Q) SET n.i = 2");
    let before = g.cdc_current().expect("current");
    // One commit of this graph's that takes several chunks to walk, and the
    // position after it: every change at the purge's floor is behind it.
    run(&g, "UNWIND range(1, 4500) AS i CREATE (:P {i: i})");
    let from = g.cdc_current().expect("current");
    let (s2, g2) = (store.clone(), std::sync::Arc::clone(&g));
    engram_graph::set_cdc_chunk_hook_for_test(Some(Box::new(move || {
        s2.seal();
        s2.compact_all();
        let purge = s2.purge_log_history().expect("the rewrite").expect("the superseded creation to drop");
        assert!(purge.dropped >= 1, "{purge:?}");
        for v in 1..=3 {
            run(&g2, &format!("MATCH (n:P {{i: {v}}}) SET n.seen = true"));
        }
    })));
    let events = feed(&g, &from);
    engram_graph::set_cdc_chunk_hook_for_test(None);
    let ids: Vec<String> = summary(&events).into_iter().map(|(op, id, changed)| format!("{op} {id} {changed:?}")).collect();
    assert_eq!(ids.len(), 3, "each update after the purge, once: {ids:?}");
    let distinct: std::collections::BTreeSet<&String> = ids.iter().collect();
    assert_eq!(distinct.len(), 3, "no change met twice: {ids:?}");
    assert!(ids.iter().all(|i| i.starts_with("u ") && i.ends_with("[\"seen\"]")), "{ids:?}");
    // A position before the floor the purge set: refused, never answered
    // from the part of the log the walk read before the rewrite.
    let e = g.cdc_query(&before, &[], false, 100_000).expect_err("a position below the floor").to_string();
    assert!(e.contains("before the earliest change still held"), "{e}");
    drop((g, other, store));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A history purge can land in a feed's walk after the walk has remembered
/// where, below its position, the keys it met were last written. The purge
/// numbers the log again, and a remembered position can then name another
/// tenant's record. The walk reads a remembered position as one of its own
/// graph's, as it reads the rest of the log: another tenant's record there is
/// no before-image of its, and no read outside the statement's key view, so
/// nothing is refused or latched, and the read run again after the rewrite
/// answers, each change once. Read raw, from every tenant's log, the record
/// was refused outside the statement's view and the refusal latched, so the
/// statement failed as though it had reached for another tenant's data.
#[test]
fn a_purge_that_moves_a_remembered_position_onto_another_tenants_record_is_read_again_not_refused() {
    let dir = std::env::temp_dir().join(format!("engram-cdc-renumbered-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let store = Store::open_wal(&dir.join("engram.wal")).expect("open the data directory's log");
    let other = Graph::new(store.clone(), Realm(2), Namespace(1));
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    // What the purge drops, below everything of this graph's: another
    // tenant's superseded creations, so each of this graph's records moves
    // down by a hundred places or more.
    run(&other, "UNWIND range(1, 100) AS i CREATE (:Q {i: i})");
    run(&other, "MATCH (n:Q) SET n.i = n.i + 1000");
    // This graph's records below the position, then the other tenant's, at
    // whose places this graph's are remembered once the purge moved them.
    run(&g, "UNWIND range(1, 3) AS i CREATE (:P {i: i})");
    run(&other, "UNWIND range(1, 1000) AS i CREATE (:R {i: i})");
    run(&g, "CREATE (:Mark)");
    // A reader pinned at the position keeps every version it can read from
    // the purge, so the purge's floor is the position, and the query run
    // again after it is answered rather than refused as below the floor.
    let pin = store.pin_snapshot();
    let from = g.cdc_current().expect("current");
    // After the position: a commit that fills the walk's first chunk, then
    // updates of the keys whose writes below the position the walk remembers.
    run(&g, "UNWIND range(1, 4500) AS i CREATE (:N {i: i})");
    run(&g, "MATCH (n:P) SET n.seen = true");
    // The purge lands after the walk's second chunk is read, before what its
    // keys held is: the first chunk's read remembered the positions.
    let purged = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (s2, purged2) = (store.clone(), std::sync::Arc::clone(&purged));
    engram_graph::set_cdc_chunk_hook_for_test(Some(Box::new(move || {
        engram_graph::set_cdc_chunk_hook_for_test(Some(Box::new(move || {
            // On a thread of its own, under no statement's key view, as an
            // administrator's purge runs.
            std::thread::scope(|s| {
                s.spawn(|| {
                    s2.seal();
                    s2.compact_all();
                    let purge = s2.purge_log_history().expect("the rewrite").expect("the superseded creations to drop");
                    assert!(purge.dropped >= 100, "{purge:?}");
                })
                .join()
                .expect("the purge");
            });
            purged2.store(true, std::sync::atomic::Ordering::Relaxed);
        })));
    })));
    let src = format!("CALL db.cdc.query('{from}') YIELD metadata, event RETURN event.operation AS op, metadata.beforeImage AS image");
    let stmt = parse_any(&src).expect("parses");
    let answered = run_stmt(&g, &stmt, BTreeMap::new());
    engram_graph::set_cdc_chunk_hook_for_test(None);
    assert!(purged.load(std::sync::atomic::Ordering::Relaxed), "the fixture: the purge did not land in the walk");
    let rows = match answered {
        Ok(r) => r.rows,
        Err(e) => panic!(
            "a purge that moved a remembered position onto another tenant's record failed the change feed's \
             query: {e}"
        ),
    };
    let count = |op: &str, image: &str| {
        rows.iter()
            .filter(|r| r[0] == Value::Str(op.into()) && r[1] == Value::Str(image.into()))
            .count()
    };
    assert_eq!(count("c", "log") + count("c", "store"), 4500, "each creation after the position, once");
    let updates: Vec<&Vec<Value>> = rows.iter().filter(|r| r[0] == Value::Str("u".into())).collect();
    assert_eq!(count("u", "log"), 3, "each update, once, its before-image from the log: {updates:?}");
    assert_eq!(rows.len(), 4503, "nothing else");
    drop((pin, g, other, store));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Arm the change feed's chunk hook `left` times over: each time a read of
/// the log meets its first chunk, another graph's write is superseded and a
/// history purge rewrites the log without the old version — on a thread of
/// its own, under no statement's key view, as an administrator's purge runs
/// — and the hook arms itself for the read's next attempt.
fn rewrite_under_every_read(
    store: Store,
    other: std::sync::Arc<Graph>,
    purges: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    left: usize,
) {
    if left == 0 {
        return;
    }
    engram_graph::set_cdc_chunk_hook_for_test(Some(Box::new(move || {
        std::thread::scope(|s| {
            s.spawn(|| {
                run(&other, "MATCH (n:Q) SET n.i = n.i + 1");
                store.seal();
                store.compact_all();
                if store.purge_log_history().expect("the rewrite").is_some() {
                    purges.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
            })
            .join()
            .expect("the purge");
        });
        rewrite_under_every_read(store, other, purges, left - 1);
    })));
}

/// A read of the log that a history purge rewrote under every attempt is
/// refused as that, and told to run again: never as a key that cannot be
/// produced, which is all `GraphError::Unavailable` is, and which a server
/// tells its client as "keys unavailable" and files on its operator log as
/// a key custodian's outage (ledger L-1555).
#[test]
fn a_read_a_purge_rewrote_under_every_attempt_is_refused_as_that_not_as_a_key_outage() {
    let dir = std::env::temp_dir().join(format!("engram-cdc-rewritten-always-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let store = Store::open_wal(&dir.join("engram.wal")).expect("open the data directory's log");
    let other = std::sync::Arc::new(Graph::new(store.clone(), Realm(1), Namespace(2)));
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    run(&g, "CREATE (:P {i: 1})");
    run(&other, "CREATE (:Q {i: 0})");
    let purges = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    rewrite_under_every_read(store.clone(), std::sync::Arc::clone(&other), std::sync::Arc::clone(&purges), 8);
    let refused = g.cdc_earliest().expect_err("a read the log was rewritten under at every attempt");
    engram_graph::set_cdc_chunk_hook_for_test(None);
    assert!(
        purges.load(std::sync::atomic::Ordering::Relaxed) >= 3,
        "the fixture: a purge did not rewrite the log under each attempt"
    );
    assert!(
        !matches!(refused, engram_graph::GraphError::Unavailable(_)),
        "a read a purge kept rewriting was refused as a key that cannot be produced: {refused}"
    );
    assert!(refused.to_string().contains("rewritten by a history purge"), "{refused}");
    // The purges over, the read answers.
    assert!(g.cdc_earliest().is_ok(), "the read run again was not answered");
    drop((g, other, store));
    let _ = std::fs::remove_dir_all(&dir);
}

// ─── Positions inside a released commit (ledger L-1803, L-1804) ────────────

/// `statements` run in one transaction, committed: one commit.
fn one_commit(g: &Graph, statements: &[&str]) {
    let txn = g.open_txn();
    let (txn, ()) = g.with_txn(txn, || {
        for src in statements {
            run(g, src);
        }
    });
    g.commit_owned(txn).expect("commit");
}

/// A release of the graph's last commit took the changes after an event id
/// inside it, and the read from that id was answered with none of them: a
/// position at the graph's last commit was taken for one past it, whatever
/// followed it in the commit (ledger L-1803). It is refused, as one before the
/// earliest change still held. The commit's last change hands out the position
/// past the commit, so it is answered after the release as a quiet graph's
/// position is; so is the graph's current position.
#[test]
fn an_event_id_inside_a_released_last_commit_is_refused_and_its_last_changes_id_answered() {
    let store = Store::new();
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    // The label's and the property's first use, a commit of their own.
    run(&g, "CREATE (:P {i: 0})");
    let from = g.cdc_current().expect("current");
    one_commit(&g, &["CREATE (:P {i: 1})", "CREATE (:P {i: 2})", "CREATE (:P {i: 3})"]);
    let events = feed(&g, &from);
    assert_eq!(events.len(), 3, "the fixture: one commit of three creations: {:?}", summary(&events));
    assert!(events.iter().all(|e| e.tx_id == events[0].tx_id), "the fixture: one commit");
    // The log in memory released below its end, the graph's last commit with
    // it, as a window `--cdc-retain` keeps trailing the head releases it.
    store.truncate_log_below(store.log_len());
    assert_eq!(store.log_earliest(), store.log_len(), "the fixture: the release took the commit");
    for (i, e) in events[..2].iter().enumerate() {
        match g.cdc_query(&e.id, &[], false, 100) {
            Err(err) => assert!(err.to_string().contains("before the earliest change still held"), "{err}"),
            Ok(got) => panic!(
                "the id of the commit's change {i}, inside the released last commit, was answered with {} of the {} \
                 changes after it",
                got.len(),
                2 - i
            ),
        }
    }
    for (what, from) in [("the commit's last change's id", &events[2].id), ("the current position", &g.cdc_current().expect("current"))] {
        match g.cdc_query(from, &[], false, 100) {
            Ok(got) => assert!(got.is_empty(), "{what}: {:?}", summary(&got)),
            Err(e) => panic!("{what} was refused after a release that took nothing after it: {e}"),
        }
    }
    // The graph commits again: the last change's id reads on from past its
    // commit, and the id inside it is still refused.
    run(&g, "CREATE (:P {i: 4})");
    assert_eq!(feed(&g, &events[2].id).len(), 1, "the change after the released commit, once");
    assert!(g.cdc_query(&events[0].id, &[], false, 100).is_err(), "an id inside the released commit was answered");
}

/// A commit's last change is past the commit however the read is paged: an
/// id handed out at the end of a page, where the walk had still to see
/// whether more of the commit followed, is the same id a read of the whole
/// commit hands out.
#[test]
fn a_commits_last_change_has_one_id_however_a_read_is_paged() {
    let store = Store::new();
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    run(&g, "CREATE (:P {i: 0})");
    let from = g.cdc_current().expect("current");
    for c in 0..3 {
        let creations: Vec<String> = (1..=3).map(|i| format!("CREATE (:P {{c: {c}, i: {i}}})")).collect();
        one_commit(&g, &creations.iter().map(String::as_str).collect::<Vec<_>>());
    }
    let all = feed(&g, &from);
    assert_eq!(all.len(), 9);
    for page in [1, 2, 3, 4] {
        let mut got = Vec::new();
        let mut at = from.clone();
        loop {
            let next = g.cdc_query(&at, &[], false, page).expect("page");
            if next.is_empty() {
                break;
            }
            at = next.last().expect("a page").id.clone();
            got.extend(next);
        }
        assert_eq!(got, all, "paging by {page}");
    }
    // Released, the last commit's last change reads on; every other id is
    // refused, the last commit's first two changes' among them.
    store.truncate_log_below(store.log_len());
    for (i, e) in all.iter().enumerate() {
        let answered = g.cdc_query(&e.id, &[], false, 100);
        assert_eq!(answered.is_ok(), i == 8, "change {i} of three commits of three: {:?}", answered.map(|v| v.len()));
    }
}

/// A value written again is no change. Its earlier record released from the
/// log and its earlier version retired by a compaction, it reads from the
/// store as a creation; it was then counted where it had not been, and every
/// later change of its commit was numbered one further on than the ids handed
/// out for them: a consumer resuming from one was handed the change it named
/// again (ledger L-1804). A position counts each of the commit's records,
/// whether it is a change or not, so no id depends on a before-image.
#[test]
fn a_before_image_lost_to_a_release_and_a_compaction_moves_no_id_of_its_commit() {
    let store = Store::new();
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    // The labels' and properties' first use, commits of their own.
    run(&g, "CREATE (:K {v: 0})");
    run(&g, "CREATE (:N {i: 0})");
    let from = g.cdc_current().expect("current");
    let commit_starts = store.log_len();
    // One commit: the kept node's value written again, which is no change,
    // and two new nodes, after it in key order.
    let txn = g.open_txn();
    let (txn, ()) = g.with_txn(txn, || {
        run(&g, "MATCH (k:K) SET k.v = 0");
        run(&g, "CREATE (:N {i: 1})");
        run(&g, "CREATE (:N {i: 2})");
    });
    g.commit_owned(txn).expect("commit");
    run(&g, "CREATE (:N {i: 3})");
    let before = feed(&g, &from);
    assert_eq!(
        summary(&before).iter().map(|(op, _, _)| op.as_str()).collect::<String>(),
        "ccc",
        "the fixture: the value written again is no change: {:?}",
        summary(&before)
    );
    let first = &before[0];
    // The kept node's creation released from the log, and its version, which
    // the commit's write superseded, retired by a compaction.
    store.truncate_log_below(commit_starts);
    assert!(store.log_earliest() > 0, "the fixture: the release took nothing");
    store.seal();
    store.compact_all();
    let reread = feed(&g, &from);
    assert!(
        reread.iter().any(|e| s(get(&e.metadata, &["beforeImage"])) == "store"),
        "the fixture: the value written again was read with its before-image from the log: {:?}",
        summary(&reread)
    );
    match g.cdc_query(&first.id, &[], false, 100) {
        Ok(resumed) => assert_eq!(
            summary(&resumed),
            summary(&before[1..]),
            "resumed from the id of the commit's first change, the feed reported it again: the commit's changes \
             were numbered again once a before-image was lost"
        ),
        Err(e) => panic!("the id of a change the release took nothing after was refused: {e}"),
    }
}

/// A commit of a new node, then a relationship's value written again, which
/// is no change: a node's record sorts before a relationship's, so the
/// value written again follows the commit's one change. Changed and changed
/// back, so the commit writes the record: a SET of the value the record
/// holds writes nothing (ledger L-2397). Returns that
/// change's event, whose id is the last change of its commit the session saw,
/// and the commit's timestamp.
fn a_change_then_a_value_written_again(store: &Store, g: &Graph) -> (ChangeEvent, u64) {
    // The label's, the type's and the properties' first use, commits of
    // their own; then the relationship whose value is written again.
    run(g, "CREATE (:A {i: 0}), (:A {i: 1})");
    run(g, "MATCH (a:A {i: 0}), (b:A {i: 1}) CREATE (a)-[:R {w: 1}]->(b)");
    let from = g.cdc_current().expect("current");
    let (_, c) =
        engram_observe::with_counters(|| one_commit(g, &["CREATE (:A {i: 2})", "MATCH ()-[r:R]->() SET r.w = 2 SET r.w = 1"]));
    assert_eq!(c.get(LEFT).copied().unwrap_or(0), 0, "the fixture: each SET of the relationship changes its record");
    let entries = store.log_range(0, store.log_len());
    let at = entries.last().map(|e| e.header.commit_ts).expect("a record");
    let kinds: Vec<engram_key::Kind> = entries
        .iter()
        .filter(|e| e.header.commit_ts == at && matches!(e.header.kind, engram_key::Kind::NODE | engram_key::Kind::EDGE))
        .map(|e| e.header.kind)
        .collect();
    assert_eq!(
        kinds,
        [engram_key::Kind::NODE, engram_key::Kind::EDGE],
        "the fixture: the commit writes the new node, then the relationship again"
    );
    let events = feed(g, &from);
    assert_eq!(
        summary(&events).iter().map(|(op, el, _)| format!("{op} {}", &el[..1])).collect::<Vec<_>>(),
        ["c n"],
        "the fixture: the value written again is no change, and the new node the commit's one"
    );
    (events.into_iter().next().expect("the event"), at)
}

/// A history purge leaves a commit's records where they are and takes the
/// versions they superseded, so a commit it noted reads otherwise when read
/// again: a value written again after a session's last change, whose earlier
/// version the purge took, reads as a creation. So every position inside the
/// commit a purge of the log in memory noted is refused — the id of the last
/// change of it the session saw included, which a release would answer as
/// past the commit — and is never answered with a creation the commit did
/// not make.
#[test]
fn the_last_seen_id_inside_a_commit_a_purge_noted_is_refused_never_answered_with_a_creation() {
    let store = Store::new();
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    let (last, at) = a_change_then_a_value_written_again(&store, &g);
    // The purge's pass on a store with no log file, for a purge of this
    // graph's history: its compaction retires the relationship's version the
    // commit superseded, and the log in memory is rewritten without it.
    store.request_history_purge_of(Realm(1), Namespace(1));
    store.seal();
    store.compact_all();
    assert!(store.purge_log_window() > 0, "the fixture: the purge took the superseded version");
    assert!(
        store.log_purged_after(Realm(1), Namespace(1), at, 0) && !store.log_purged_after(Realm(1), Namespace(1), at, u64::MAX),
        "the fixture: the purge noted the commit itself"
    );
    match g.cdc_query(&last.id, &[], false, 100) {
        Err(e) => assert!(e.to_string().contains("before the earliest change still held"), "{e}"),
        Ok(got) => panic!(
            "the id of the last change the session saw, inside the commit the purge noted, was answered with {:?}: the \
             value written again after it read as a creation",
            summary(&got)
        ),
    }
}

/// [`the_last_seen_id_inside_a_commit_a_purge_noted_is_refused_never_answered_with_a_creation`]
/// for a data directory's log, which a history purge rewrites with a floor:
/// the id of the last change of the commit at the floor that the session saw
/// is refused, never answered with a creation the commit did not make.
#[test]
fn the_last_seen_id_inside_the_commit_at_a_purged_logs_floor_is_refused_never_answered_with_a_creation() {
    let dir = std::env::temp_dir().join(format!("engram-cdc-floor-last-seen-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let store = Store::open_wal(&dir.join("engram.wal")).expect("open the data directory's log");
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    let (last, at) = a_change_then_a_value_written_again(&store, &g);
    store.seal();
    store.compact_all();
    let purge = store.purge_log_history().expect("the rewrite").expect("the superseded version to drop");
    assert!(purge.dropped >= 1, "{purge:?}");
    assert_eq!(store.log_history_floor(), at, "the fixture: the floor is the commit's");
    match g.cdc_query(&last.id, &[], false, 100) {
        Err(e) => assert!(e.to_string().contains("before the earliest change still held"), "{e}"),
        Ok(got) => panic!(
            "the id of the last change the session saw, inside the commit at the purged log's floor, was answered \
             with {:?}: the value written again after it read as a creation",
            summary(&got)
        ),
    }
    drop((g, store));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A history purge of the log held in memory notes the graph it purges, and
/// a checkpoint writes the note in the release stamps beside the log, where a
/// restart reads it back as a release (ledger L-1713). An event id inside the
/// commit the note names is refused after the restart as before it: read back
/// as a release, it fell under the rule that took a position at the graph's
/// last commit for one past it (ledger L-1804).
#[test]
fn an_event_id_inside_the_commit_a_purge_noted_is_refused_after_a_restart() {
    let dir = std::env::temp_dir().join(format!("engram-cdc-purge-restart-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let open = || Store::open_paged_dir_with_wal(&dir, 1 << 20, &dir.join("engram.wal")).expect("open the paged directory");
    let settle = |store: &Store, cache: &std::sync::Arc<engram_store::paged::BlockCache>| {
        store.seal();
        let (_, upto) = store.spill_sealed_into_reporting(&dir, cache).expect("spill");
        if let Some(upto) = upto {
            store.checkpoint_wal(upto).expect("checkpoint");
        }
    };
    let events = {
        let (store, cache) = open();
        store.set_log_kept_at_checkpoint(u64::MAX);
        let g = Graph::new(store.clone(), Realm(1), Namespace(1));
        run(&g, "CREATE (:P {i: 0})");
        // What the purge takes: a version the graph superseded.
        run(&g, "MATCH (n:P) SET n.i = 1");
        let from = g.cdc_current().expect("current");
        one_commit(&g, &["CREATE (:P {i: 2})", "CREATE (:P {i: 3})", "CREATE (:P {i: 4})"]);
        let events = feed(&g, &from);
        assert_eq!(events.len(), 3, "the fixture: one commit of three creations");
        // The window kept below the checkpoint, then the purge's pass.
        store.request_history_purge_of(Realm(1), Namespace(1));
        settle(&store, &cache);
        store.compact_paged_purging(&dir, &cache, None).expect("the purge's compaction");
        assert!(store.purge_log_window() > 0, "the fixture: the purge took nothing from the window");
        assert!(
            g.cdc_query(&events[0].id, &[], false, 100).is_err(),
            "the fixture: before the restart, an id inside the commit the purge noted is refused"
        );
        // A checkpoint past the purge writes its note in the stamps.
        settle(&store, &cache);
        drop((g, store, cache));
        events
    };
    let (store, _cache) = open();
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    match g.cdc_query(&events[0].id, &[], false, 100) {
        Err(e) => assert!(e.to_string().contains("before the earliest change still held"), "{e}"),
        Ok(got) => panic!(
            "after a restart, an id inside the commit a purge noted was answered with {} of the 2 changes after it",
            got.len()
        ),
    }
    drop((g, store));
    let _ = std::fs::remove_dir_all(&dir);
}
