// Real threads: the commit the schedule holds in its window runs on a thread
// of its own.
#![allow(clippy::disallowed_methods)]
//! A MERGE of a relationship between two bound nodes, over an adjacency table
//! the maintenance pass cut short below a commit that recorded late, creates
//! the relationship once (ledger L-2550b).
//!
//! The schedule is the one of
//! `an_adjacency_table_cut_short_below_a_late_entry_answers_as_the_records`:
//! the `:LINK` out-table is built; W1 makes `a1 -> b1` and is held in its
//! window; W2 and W3 make relationships of other nodes and record; W1
//! records, filed behind W3; the pass repairs the table within one row, so it
//! stands at W2's stamp without W1's relationship. Then
//! `MATCH (a), (b) WHERE id(a) = a1 AND id(b) = b1 MERGE (a)-[:LINK]->(b)`
//! runs, as an autocommit statement (in a transaction of its own, as the
//! server runs a statement that may write) and inside an explicit
//! transaction. The MERGE reads a1's row from the type's table
//! (`edges_to_peer_slim`, through the single-node read of a stale table).
//!
//! The records must hold one `a1 -> b1` relationship afterwards, counted by
//! reading every relationship record by id: a road that uses no table. The
//! setup checks that the MERGE matched from adjacency while the table stood
//! at its cut, and says which single-node road it took.

use std::collections::BTreeMap;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::thread::Scope;
use std::time::Duration;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Dir, Graph, GraphError, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

type Counters = BTreeMap<String, u64>;

/// The `:Syn` nodes.
const SYNS: i64 = 64;
/// The corpus's `:LINK` relationships, `key` k to k + 1 for k below this.
const LINK_COUNT: i64 = 16;
/// The writers' relationships, by their ends' keys.
const W1_LINK: (usize, usize) = (40, 41);
const W2_LINK: (usize, usize) = (50, 51);
const W3_LINK: (usize, usize) = (52, 53);

const TRUNCATED: &str = "graph.adjacency repair truncated to a row budget";
const TABLES_BUILT: &str = "graph.adjacency tables built";
/// The MERGE matched the pair from adjacency.
const FROM_ADJACENCY: &str = "interp.merge matched a relationship between two bound nodes from their adjacency";
/// The single-node read of a stale table served the node's row as it stood.
const SERVED_STALE: [&str; 2] =
    ["graph.adjacency change filter cleared a node", "graph.adjacency stale table served an unmoved node"];
/// The table was brought to its epoch by the read instead.
const REPAIRED: &str = "graph.adjacency tables repaired";

fn rows(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    run_query(g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("run {src}: {e}")).rows
}

fn count_of(c: &Counters, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

fn any_of(c: &Counters, ks: &[&str]) -> u64 {
    ks.iter().map(|k| count_of(c, k)).sum()
}

fn moved(c: &Counters) -> BTreeMap<String, u64> {
    c.iter()
        .filter(|(k, _)| k.starts_with("graph.adjacency") || k.starts_with("interp.merge"))
        .map(|(k, v)| (k.clone(), *v))
        .collect()
}

fn in_txn(g: &Graph, writes: impl FnOnce() -> Result<(), GraphError>) -> Result<(), String> {
    g.begin_txn().map_err(|e| format!("begin: {e}"))?;
    if let Err(e) = writes() {
        g.rollback_txn();
        return Err(format!("write: {e}"));
    }
    g.commit_txn().map_err(|e| format!("commit: {e}"))
}

fn ended(what: &str, r: Result<(), String>) -> Option<String> {
    r.err().map(|e| format!("setup: {what} did not commit: {e}"))
}

enum Event {
    InWindow(u64),
    Done(Result<(), String>),
}

const WAIT: Duration = Duration::from_secs(300);

struct Held {
    what: &'static str,
    ts: Option<u64>,
    events: Receiver<Event>,
    release: Option<Sender<()>>,
    ended: Option<Result<(), String>>,
}

impl Held {
    fn release(&mut self) -> Result<(), String> {
        if let Some(r) = &self.ended {
            return r.clone();
        }
        if let Some(release) = self.release.take() {
            let _ = release.send(());
        }
        let r = match self.events.recv_timeout(WAIT) {
            Ok(Event::Done(r)) => r,
            Ok(Event::InWindow(_)) => panic!("{} opened a second window", self.what),
            Err(e) => panic!("{} did not end once released: {e}", self.what),
        };
        self.ended = Some(r.clone());
        r
    }
}

/// Begin `commit` on a thread of `s`, held in its window, its rows visible
/// and its entries not recorded. The hook is disarmed before this returns.
fn hold<'scope, 'env: 'scope>(
    s: &'scope Scope<'scope, 'env>,
    g: &'env Graph,
    what: &'static str,
    commit: impl FnOnce(&Graph) -> Result<(), String> + Send + 'scope,
) -> Held {
    let (tell, events) = channel::<Event>();
    let (release, released) = channel::<()>();
    let done = tell.clone();
    let (tell, released) = (Mutex::new(tell), Mutex::new(released));
    g.set_commit_window_hook_for_test(Some(Arc::new(move |_: &Graph, ts: u64| {
        let _ = tell.lock().unwrap_or_else(|e| e.into_inner()).send(Event::InWindow(ts));
        let _ = released.lock().unwrap_or_else(|e| e.into_inner()).recv_timeout(WAIT);
    })));
    s.spawn(move || {
        let r = commit(g);
        let _ = done.send(Event::Done(r));
    });
    let mut held = Held {
        what,
        ts: None,
        events,
        release: Some(release),
        ended: None,
    };
    match held.events.recv_timeout(WAIT) {
        Ok(Event::InWindow(ts)) => held.ts = Some(ts),
        Ok(Event::Done(r)) => held.ended = Some(r),
        Err(e) => panic!("{what} neither reached its window nor ended: {e}"),
    }
    g.set_commit_window_hook_for_test(None);
    held
}

fn make_link(g: &Graph, made: &Mutex<Vec<u64>>, src: u64, dst: u64) -> Result<(), String> {
    in_txn(g, || {
        let r = g.create_rel(src, "LINK", dst, &BTreeMap::new())?;
        made.lock().expect("made").push(r);
        Ok(())
    })
}

/// The graph after the pass cut its `:LINK` out-table short below W1, and
/// what the setup found.
struct Cut {
    g: Graph,
    link: u32,
    a1: u64,
    b1: u64,
    /// Every id the corpus and the writers minted, the bound of the scan.
    highest: u64,
    stamps: String,
    setup: Vec<String>,
}

impl Cut {
    fn table_at(&self) -> Option<u64> {
        self.g.adj_table_parts_for_test(b'O', &Some(vec![self.link])).map(|p| p.at)
    }

    /// The `:LINK` relationships from a1 to b1 the store holds, read record by
    /// record, every id from 0 past the highest minted.
    fn a1_to_b1_in_the_records(&self) -> usize {
        (0..=self.highest + 256)
            .filter(|&id| match self.g.rel(id).unwrap_or_else(|e| panic!("the relationship {id}: {e}")) {
                Some(r) => r.src == self.a1 && r.dst == self.b1 && r.rel_type == "LINK",
                None => false,
            })
            .count()
    }
}

fn cut() -> Cut {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.begin_txn().expect("begin the corpus");
    rows(&g, &format!("UNWIND range(0, {}) AS i CREATE (:Syn {{key: i}})", SYNS - 1));
    g.commit_txn().expect("commit the corpus's nodes");
    g.begin_txn().expect("begin the corpus's links");
    rows(
        &g,
        &format!("MATCH (a:Syn) WHERE a.key < {LINK_COUNT} MATCH (b:Syn {{key: a.key + 1}}) CREATE (a)-[:LINK]->(b)"),
    );
    g.commit_txn().expect("commit the corpus's links");
    let syns: Vec<u64> = rows(&g, "MATCH (s:Syn) RETURN s.key AS k, id(s) AS id ORDER BY k")
        .iter()
        .map(|r| match r.as_slice() {
            [Value::Int(_), Value::Int(id)] => *id as u64,
            other => panic!("a node's key and id: {other:?}"),
        })
        .collect();
    assert_eq!(syns.len(), SYNS as usize, "the corpus's nodes");
    let links: Vec<u64> = rows(&g, "MATCH ()-[r:LINK]->() RETURN id(r) AS id")
        .iter()
        .map(|r| match r.as_slice() {
            [Value::Int(id)] => *id as u64,
            other => panic!("a relationship's id: {other:?}"),
        })
        .collect();
    assert_eq!(links.len(), LINK_COUNT as usize, "the corpus's links");
    let link = g.type_token_peek("LINK").expect("the type's token");
    let mut setup = Vec::new();
    g.set_degree_table_after(0);
    let (_, built) = engram_observe::with_counters(|| g.adjacent_slim(syns[0], Dir::Out, &Some(vec![link])));
    let built_at = g.adj_table_parts_for_test(b'O', &Some(vec![link])).map(|p| p.at);
    if count_of(&built, TABLES_BUILT) == 0 || built_at.is_none() {
        setup.push(format!("setup: the type's out-side table was not built before the schedule; it moved {:?}", moved(&built)));
    }
    let made: Mutex<Vec<u64>> = Mutex::new(Vec::new());
    let (a1, b1) = (syns[W1_LINK.0], syns[W1_LINK.1]);
    let (a2, b2) = (syns[W2_LINK.0], syns[W2_LINK.1]);
    let (a3, b3) = (syns[W3_LINK.0], syns[W3_LINK.1]);
    let made_ref = &made;
    let (t1, t2, t3) = std::thread::scope(|s| {
        let mut first = hold(s, &g, "W1", move |g: &Graph| make_link(g, made_ref, a1, b1));
        setup.extend(ended("W2", make_link(&g, &made, a2, b2)));
        let t2 = g.now_ts();
        setup.extend(ended("W3", make_link(&g, &made, a3, b3)));
        let t3 = g.now_ts();
        setup.extend(ended("W1", first.release()));
        (first.ts, t2, t3)
    });
    let (_, pass) = engram_observe::with_counters(|| g.refresh_stale_derived_within(1, 0, &|| 0));
    let cut_at = g.adj_table_parts_for_test(b'O', &Some(vec![link])).map(|p| p.at);
    let stamps = format!("W1 stamped {t1:?}, W2 {t2}, W3 {t3}; the table built at {built_at:?}, cut at {cut_at:?}");
    if !matches!((built_at, t1), (Some(b), Some(t1)) if b < t1 && t1 < t2 && t2 < t3) {
        setup.push(format!("setup: the stamps are not the schedule's: {stamps}"));
    }
    if count_of(&pass, TRUNCATED) == 0 || cut_at != Some(t2) {
        setup.push(format!("setup: the pass did not cut the table's repair short at W2's stamp: {stamps}; it moved {:?}", moved(&pass)));
    }
    let highest = syns.iter().chain(links.iter()).chain(made.lock().expect("made").iter()).copied().max().unwrap_or(0);
    Cut {
        g,
        link,
        a1,
        b1,
        highest,
        stamps,
        setup,
    }
}

/// How the MERGE is run.
#[derive(Clone, Copy, Debug)]
enum Form {
    /// In a transaction of its own, committed at its end: what the server does
    /// with a statement that may write, serialisable autocommit being on.
    Autocommit,
    /// Inside a transaction the session began, committed after it.
    Explicit,
}

fn merge_once(form: Form) {
    let c = cut();
    let g = &c.g;
    let mut setup = c.setup.clone();
    let before = c.a1_to_b1_in_the_records();
    if before != 1 {
        setup.push(format!("setup: the records hold {before} a1 -> b1 relationship(s) before the MERGE, not W1's one"));
    }
    let epoch = g.adjacency_epoch_for_test(&[c.link]);
    if c.table_at().is_none_or(|at| at >= epoch) {
        setup.push(format!("setup: the table is not stale at its cut when the MERGE begins: at {:?}, the epoch {epoch}", c.table_at()));
    }
    let src = format!("MATCH (a), (b) WHERE id(a) = {} AND id(b) = {} MERGE (a)-[:LINK]->(b)", c.a1, c.b1);
    let q = parse_statement(&src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (r, counters) = engram_observe::with_counters(|| match form {
        Form::Autocommit => {
            let txn = g.open_txn();
            let (txn, r) = g.with_txn(txn, || run_query(g, &q, BTreeMap::new()));
            match r {
                Ok(_) => g.commit_owned(txn).map_err(|e| format!("commit: {e:?}")),
                Err(e) => {
                    g.rollback_owned(txn);
                    Err(format!("run: {e:?}"))
                }
            }
        }
        Form::Explicit => in_txn(g, || run_query(g, &q, BTreeMap::new()).map(|_| ()).map_err(|e| GraphError::Corrupt(format!("{e:?}")))),
    });
    if let Err(e) = r {
        setup.push(format!("setup: the MERGE did not commit: {e}"));
    }
    // The road: matched from adjacency, from a1's row of the table that stood
    // at its cut; served stale, or repaired by the read.
    let road = if any_of(&counters, &SERVED_STALE) > 0 {
        "the single-node read served a1's row from the table as it stood"
    } else if count_of(&counters, REPAIRED) > 0 {
        "the single-node read repaired the table first"
    } else {
        "neither"
    };
    if count_of(&counters, FROM_ADJACENCY) == 0 || road == "neither" {
        setup.push(format!(
            "setup: the MERGE did not match from a1's row of the table: it moved {:?}",
            moved(&counters)
        ));
    }
    let after = c.a1_to_b1_in_the_records();
    eprintln!("{form:?}: {road}; a1 -> b1 relationships in the records: {before} before, {after} after; {}", c.stamps);
    assert!(setup.is_empty(), "{form:?}: the schedule did not run as written:\n{}", setup.join("\n"));
    assert_eq!(
        after,
        1,
        "{form:?}: the MERGE created a1 -> b1 again: the records hold {after}, the one W1 made among them; {road}; it \
         moved {:?}; {}",
        moved(&counters),
        c.stamps
    );
}

#[test]
fn an_autocommit_merge_creates_the_relationship_once() {
    merge_once(Form::Autocommit);
}

#[test]
fn a_merge_in_an_explicit_transaction_creates_the_relationship_once() {
    merge_once(Form::Explicit);
}
