//! AN INDEX OVER A PROPERTY OF RELATIONSHIPS THAT IS ENCRYPTED LATER: declared and used while the
//! property is in the clear, so that it stands in memory, and then the property encrypted, its values
//! rewritten to the last. Asked as it is encrypted, as its values are rewritten, after, and after writes;
//! by the way an index is asked for and by the walk; in a transaction that stood meanwhile; and with the
//! index declared after.
//!
//! EACH MODE ON A GRAPH OF ITS OWN, for what may be asked is not the same. SEARCHABLE answers an equality
//! and an IN, and each has to give the rows that were written: to one who may decrypt, whose statement is
//! planned as any other and so comes to the index's door, and to one who may only search, who is answered
//! from the blind index. RANDOMIZED answers neither, by name, before a plan is made. Neither answers a
//! range or a beginning. What both answer to one who may decrypt is the value itself, given back.
//!
//! What each answers is printed, every one before the first that is wrong fails. A refusal for another
//! reason than the mode's is wrong, and so is an index made of what is sealed, each in words of its own.
#![allow(clippy::disallowed_methods)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_any};
use engram_graph::{ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

const R: Realm = Realm(7);
const SOUGHT: &str = "interp.relationships sought by a declared index";
const BUILT: &str = "graph.relationship index built";
const N: i64 = 3_000;
const NODES: i64 = 1_000;

/// What a relationship holds: a number, a text, or nothing.
#[derive(Clone, Debug, PartialEq)]
enum P {
    Int(i64),
    Text(String),
    None,
}

/// A relationship as it was written.
#[derive(Clone, Debug)]
struct Link {
    k: i64,
    from: i64,
    to: i64,
    p: P,
}

type Holds = fn(&Link) -> bool;

fn int(l: &Link, f: impl Fn(i64) -> bool) -> bool {
    matches!(l.p, P::Int(n) if f(n))
}

fn text(l: &Link, f: impl Fn(&str) -> bool) -> bool {
    matches!(&l.p, P::Text(t) if f(t))
}

/// What a question asks of the property: an equality or an IN, which SEARCHABLE answers, or an order,
/// which no mode does.
#[derive(Clone, Copy, PartialEq)]
enum By {
    Equal,
    Order,
}

/// Each question, what it asks, and what it holds of. Without a direction each relationship gives two rows.
const ASKS: [(&str, By, Holds, usize); 13] = [
    ("MATCH ()-[r:LINK {p: 4}]->() RETURN r.k", By::Equal, |l| int(l, |n| n == 4), 1),
    ("MATCH ()-[r:LINK {p: 'x5'}]->() RETURN r.k", By::Equal, |l| text(l, |t| t == "x5"), 1),
    ("MATCH ()-[r:LINK]->() WHERE r.p = 4 RETURN r.k", By::Equal, |l| int(l, |n| n == 4), 1),
    ("MATCH ()-[r:LINK]->() WHERE r.p IN [4, 8, 'x7', 'nobody'] RETURN r.k", By::Equal, four_eight_or_x7, 1),
    ("MATCH (b)<-[r:LINK {p: 4}]-(a) RETURN r.k", By::Equal, |l| int(l, |n| n == 4), 1),
    ("MATCH (a)-[r:LINK {p: 4}]-(b) RETURN r.k", By::Equal, |l| int(l, |n| n == 4), 2),
    // From the far end, which is known, and from the near one.
    ("MATCH (a)-[r:LINK {p: 4}]->(b:Item {k: 5}) RETURN r.k", By::Equal, |l| int(l, |n| n == 4) && l.to == 5, 1),
    ("MATCH (a:Item {k: 4})-[r:LINK {p: 4}]->(b) RETURN r.k", By::Equal, |l| int(l, |n| n == 4) && l.from == 4, 1),
    ("MATCH (a)-[r:LINK]->(b:Item {k: 9}) WHERE r.p IN [4, 8, 'x7'] RETURN r.k", By::Equal, |l| four_eight_or_x7(l) && l.to == 9, 1),
    ("MATCH (a:Item {k: 8})-[r:LINK]->(b) WHERE r.p IN [4, 8, 'x7'] RETURN r.k", By::Equal, |l| four_eight_or_x7(l) && l.from == 8, 1),
    ("MATCH ()-[r:LINK]->() WHERE r.p > 590 RETURN r.k", By::Order, |l| int(l, |n| n > 590), 1),
    ("MATCH ()-[r:LINK]->() WHERE r.p >= 2 AND r.p < 9 RETURN r.k", By::Order, |l| int(l, |n| (2..9).contains(&n)), 1),
    ("MATCH ()-[r:LINK]->() WHERE r.p STARTS WITH 'x59' RETURN r.k", By::Order, |l| text(l, |t| t.starts_with("x59")), 1),
];

/// The values given back, with nothing asked of them.
const GIVES_BACK: &str = "MATCH ()-[r:LINK]->() RETURN r.k, r.p";

fn four_eight_or_x7(l: &Link) -> bool {
    int(l, |n| n == 4 || n == 8) || text(l, |t| t == "x7")
}

/// The refusal a column in `mode` gives `by`, by its words; `None` where it answers.
fn refusal(mode: Mode, by: By) -> Option<&'static str> {
    match (mode, by) {
        (Mode::Searchable, By::Equal) => None,
        (Mode::Randomized, By::Equal) => Some("on `p` is refused: the property is encrypted RANDOMIZED and only a SEARCHABLE column answers it"),
        (Mode::Randomized, By::Order) => Some("on `p` is refused: the property is encrypted RANDOMIZED. Range and prefix"),
        (Mode::Searchable, By::Order) => Some("on `p` is refused: the property is encrypted SEARCHABLE. Range and prefix"),
    }
}

/// What the rows have to be, ascending.
fn wanted(links: &[Link], holds: Holds, twice: usize) -> Vec<i64> {
    let mut want: Vec<i64> = links.iter().filter(|l| holds(l)).flat_map(|l| std::iter::repeat_n(l.k, twice)).collect();
    want.sort_unstable();
    assert!(!want.is_empty(), "the premise: every question has rows at every stage");
    want
}

struct Fixture {
    g: Arc<Graph>,
    /// What the property is encrypted in, when it is.
    mode: Mode,
    ring: Arc<KeyRing>,
    links: Vec<Link>,
    wrong: Mutex<Vec<String>>,
}

fn may() -> ColumnGrants {
    ColumnGrants { decrypt: ["p".to_string()].into_iter().collect(), search: Default::default() }
}

fn may_only_search() -> ColumnGrants {
    ColumnGrants { decrypt: Default::default(), search: ["p".to_string()].into_iter().collect() }
}

/// What a statement answered, or why it was refused, and what it counted.
type Told = (Result<Vec<Vec<Value>>, String>, BTreeMap<String, u64>);

/// `src` as a session that holds `grants` runs it, and its counters.
fn run_as(g: &Graph, grants: &ColumnGrants, src: &str) -> Told {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let asked = g.with_columns(grants, || engram_observe::with_counters(|| run_stmt(g, &stmt, BTreeMap::new())));
    match asked {
        Ok(((rows, c), _)) => {
            (rows.map(|r| r.rows).map_err(|e| e.to_string()), c.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
        }
        Err(e) => (Err(e.to_string()), BTreeMap::new()),
    }
}

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    run_as(g, &may(), src).0.unwrap_or_else(|e| panic!("run `{src}`: {e}"))
}

fn keys(rows: &[Vec<Value>]) -> Vec<i64> {
    let mut ks: Vec<i64> = rows.iter().map(|r| if let Some(Value::Int(k)) = r.first() { *k } else { -1 }).collect();
    ks.sort_unstable();
    ks
}

impl Fixture {
    fn new(declare: bool, mode: Mode) -> Fixture {
        let rng = Arc::new(SystemKeyRng::new());
        let ring = Arc::new(KeyRing::new(
            Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
            Arc::new(MemoryKeyTable::new()),
            rng,
            KeyRingConfig::default(),
        ));
        ring.provision(R, 1).expect("tenant key");
        let g = Graph::new(Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1))), R, Namespace(1));
        run(&g, "CREATE INDEX item_k FOR (n:Item) ON (n.k)");
        if declare {
            run(&g, "CREATE INDEX link_p FOR ()-[r:LINK]-() ON (r.p)");
        }
        run(&g, &format!("UNWIND range(0, {}) AS i CREATE (:Item {{k: i}})", NODES - 1));
        run(
            &g,
            &format!(
                "UNWIND range(0, {}) AS i MATCH (a:Item {{k: i % {NODES}}}) MATCH (b:Item {{k: (i + 1) % {NODES}}}) \
                 CREATE (a)-[:LINK {{k: i, p: CASE i % 2 WHEN 0 THEN i % 600 ELSE 'x' + toString(i % 600) END}}]->(b)",
                N - 1
            ),
        );
        let links = (0..N)
            .map(|i| Link {
                k: i,
                from: i % NODES,
                to: (i + 1) % NODES,
                p: if i % 2 == 0 { P::Int(i % 600) } else { P::Text(format!("x{}", i % 600)) },
            })
            .collect();
        Fixture { g: Arc::new(g), mode, ring, links, wrong: Mutex::default() }
    }

    fn wrong(&self, what: String) {
        println!("  WRONG {what}");
        self.wrong.lock().unwrap_or_else(|e| e.into_inner()).push(what);
    }

    /// `src`'s answer held to `want`, or to the `refusal` it has to give.
    fn hold(&self, when: &str, src: &str, got: Result<Vec<i64>, String>, want: &[i64], refusal: Option<&str>) {
        match (got, refusal) {
            (Ok(k), None) if k == want => {}
            (Ok(k), None) => {
                let (n, of) = (k.len(), want.len());
                let (k, w): (BTreeSet<i64>, BTreeSet<i64>) = (k.into_iter().collect(), want.iter().copied().collect());
                let (lacks, more): (Vec<_>, Vec<_>) = (w.difference(&k).take(5).collect(), k.difference(&w).take(5).collect());
                self.wrong(format!("OTHER ROWS, {when}: `{src}` gives {n} of {of}, lacks {lacks:?} and has {more:?} too"));
            }
            (Err(e), Some(says)) if e.contains(says) => {}
            (Err(e), Some(says)) => self.wrong(format!("REFUSED FOR ANOTHER REASON than \"{says}\", {when}: `{src}`: {e}")),
            (Err(e), None) => self.wrong(format!("REFUSED WHERE IT IS TO ANSWER, {when}: `{src}`: {e}")),
            (Ok(k), Some(_)) => self.wrong(format!("ANSWERED WHERE IT IS TO REFUSE, {when}: `{src}`: {} rows", k.len())),
        }
    }

    /// Every question on `g`, to one who may decrypt, by the way an index is asked for and by the walk, held
    /// to what `links` say or to the refusal of the mode it `is` encrypted in; and the values given back. How
    /// many were sought by an index, and how many made one: none of what is sealed.
    fn ask_on(&self, g: &Graph, links: &[Link], is: Option<Mode>, when: &str) -> (usize, usize) {
        println!("-- {when}, {:?}", self.mode);
        let (mut sought, mut made) = (0, 0);
        for by_an_index in [true, false] {
            let when = format!("{when}, {}", if by_an_index { "an index allowed" } else { "by the walk" });
            g.set_property_seek(by_an_index);
            for (src, by, holds, twice) in ASKS {
                let want = wanted(links, holds, twice);
                let (got, c) = run_as(g, &may(), src);
                let has = |k: &str| c.get(k).copied().unwrap_or(0);
                sought += usize::from(has(SOUGHT) > 0);
                made += usize::from(has(BUILT) > 0);
                let got = got.map(|rows| keys(&rows));
                println!(
                    "  {} rows of {}, sought {}, index made {}, {when}: `{src}`",
                    got.as_ref().map_or_else(|e| format!("REFUSED ({e})"), |k| k.len().to_string()),
                    want.len(),
                    has(SOUGHT),
                    has(BUILT)
                );
                self.hold(&when, src, got, &want, is.and_then(|mode| refusal(mode, by)));
                if is.is_some() && has(SOUGHT) > 0 {
                    self.wrong(format!("SOUGHT WHILE ENCRYPTED, {when}: `{src}`"));
                }
                if is.is_some() && has(BUILT) > 0 {
                    self.wrong(format!("AN INDEX MADE OF WHAT IS ENCRYPTED, {when}: `{src}`"));
                }
            }
            made += self.gives_back(g, links, is, &when);
        }
        g.set_property_seek(true);
        println!("  {sought} of {} sought by an index, {made} made one", ASKS.len());
        (sought, made)
    }

    /// Every value as it was written, to one who may decrypt; how many indexes were made with it, none of what
    /// is sealed.
    fn gives_back(&self, g: &Graph, links: &[Link], is: Option<Mode>, when: &str) -> usize {
        let of = |l: &Link| match &l.p {
            P::Int(n) => Value::Int(*n),
            P::Text(t) => Value::Str(t.as_str().into()),
            P::None => Value::Null,
        };
        let want: BTreeMap<i64, String> = links.iter().map(|l| (l.k, format!("{:?}", of(l)))).collect();
        let (got, c) = run_as(g, &may(), GIVES_BACK);
        let has = |k: &str| c.get(k).copied().unwrap_or(0);
        println!("  sought {}, index made {}, {when}: `{GIVES_BACK}`", has(SOUGHT), has(BUILT));
        if is.is_some() && has(SOUGHT) + has(BUILT) > 0 {
            self.wrong(format!("AN INDEX SOUGHT OR MADE OF WHAT IS ENCRYPTED, {when}: `{GIVES_BACK}`"));
        }
        match got {
            Ok(rows) => {
                let got: BTreeMap<i64, String> =
                    rows.iter().map(|row| (if let Value::Int(k) = &row[0] { *k } else { -1 }, format!("{:?}", row[1]))).collect();
                let other: Vec<_> = want.iter().filter(|&(k, v)| got.get(k) != Some(v)).take(5).collect();
                println!("  {} values given back of {}, {} of them otherwise, {when}", rows.len(), want.len(), other.len());
                if rows.len() != want.len() || !other.is_empty() {
                    self.wrong(format!("OTHER VALUES, {when}: {} rows of {}, not as {other:?}", rows.len(), want.len()));
                }
            }
            Err(e) => self.wrong(format!("REFUSED WHERE IT IS TO ANSWER, {when}: `{GIVES_BACK}`: {e}")),
        }
        usize::from(has(BUILT) > 0)
    }

    fn ask(&self, is: Option<Mode>, when: &str) -> (usize, usize) {
        self.ask_on(&self.g, &self.links, is, when)
    }

    /// To one who may not decrypt it: refused each, where that one may not search it either or it can't be
    /// searched yet, and otherwise what a blind index answers. No index over relationships is had for either.
    fn others(&self, is_whole: bool, when: &str) {
        for (who, grants, may_search) in [("one who may nothing", ColumnGrants::default(), false), ("one who may only search", may_only_search(), true)] {
            let when = format!("{when}, to {who}");
            for (src, by, holds, twice) in ASKS {
                let want = wanted(&self.links, holds, twice);
                let (got, c) = run_as(&self.g, &grants, src);
                let got = got.map(|rows| keys(&rows));
                println!("  {} of {}, {when}: `{src}`", got.as_ref().map_or_else(|_| "refused".to_string(), |k| k.len().to_string()), want.len());
                let says = match refusal(self.mode, by) {
                    None if may_search && is_whole => None,
                    None => Some("on `p` is refused: the property is encrypted, and this session holds no DECRYPT on it."),
                    says => says,
                };
                self.hold(&when, src, got, &want, says);
                if c.contains_key(SOUGHT) || c.contains_key(BUILT) {
                    self.wrong(format!("AN INDEX SOUGHT OR MADE OF WHAT IS ENCRYPTED, {when}: `{src}`"));
                }
            }
        }
    }

    /// The questions in the transaction this thread stands in, on `g`.
    fn ask_in(&self, g: &Graph, links: &[Link], is: Option<Mode>, when: &str) {
        println!("-- {when}, {:?}", self.mode);
        for (src, by, holds, twice) in ASKS {
            let want = wanted(links, holds, twice);
            let (got, c) = run_as(g, &may(), src);
            let got = got.map(|rows| keys(&rows));
            println!("  {got:?}\n    of {want:?}, sought {}, index made {}: `{src}`", c.contains_key(SOUGHT), c.contains_key(BUILT));
            self.hold(when, src, got, &want, is.and_then(|mode| refusal(mode, by)));
            if is.is_some() && (c.contains_key(SOUGHT) || c.contains_key(BUILT)) {
                self.wrong(format!("AN INDEX SOUGHT OR MADE OF WHAT IS ENCRYPTED, {when}: `{src}`"));
            }
        }
        self.gives_back(g, links, is, when);
    }

    fn catalogue(&self, state: ColumnPhase) -> ColumnCatalog {
        let key = self.ring.create_column_key(R, 1).expect("column key");
        let mut cat = ColumnCatalog::default();
        cat.columns.insert("p".into(), ColumnDef { mode: self.mode, keys: vec![key], audit_reads: false, state });
        cat
    }

    /// The property encrypted, as a server's ENCRYPT does it: installed, and then rewritten to its end.
    fn encrypt(&self) {
        self.g.set_columns(self.catalogue(ColumnPhase::Pending)).expect("installed");
        let done = self.g.encrypt_existing("p").expect("the backfill");
        assert_eq!(done.rewritten, N as u64, "the premise: every value was rewritten");
    }

    /// One gets the value sought, one loses it, one is made with it, and one that had it goes.
    fn write(&mut self) {
        for w in [
            "MATCH (a:Item {k: 10})-[r:LINK {k: 10}]->() SET r.p = 4",
            "MATCH (a:Item {k: 4})-[r:LINK {k: 4}]->() SET r.p = 'x5'",
            "MATCH (a:Item {k: 604})-[r:LINK {k: 604}]->() REMOVE r.p",
            "MATCH (a:Item {k: 4}), (b:Item {k: 5}) CREATE (a)-[:LINK {k: 9000, p: 4}]->(b)",
            "MATCH (a:Item {k: 6})-[r:LINK {k: 6}]->() DELETE r",
        ] {
            run(&self.g, w);
        }
        for l in &mut self.links {
            match l.k {
                10 => l.p = P::Int(4),
                4 => l.p = P::Text("x5".into()),
                604 => l.p = P::None,
                _ => {}
            }
        }
        self.links.retain(|l| l.k != 6);
        self.links.push(Link { k: 9_000, from: 4, to: 5, p: P::Int(4) });
    }

    fn end(self) {
        let wrong = self.wrong.into_inner().unwrap_or_else(|e| e.into_inner());
        assert!(wrong.is_empty(), "{} answers are wrong:\n{}", wrong.len(), wrong.join("\n"));
    }
}

/// DECLARED AND USED, THEN ENCRYPTED: asked as it is installed, in the middle of the rewriting, at its
/// end, and after writes.
fn used_and_then_encrypted(mode: Mode) {
    let f = Fixture::new(true, mode);
    let (sought, made) = f.ask(None, "in the clear");
    assert!(sought >= 6 && made > 0, "the premise: the index stands and is used: {sought} sought, {made} made one");

    f.g.set_columns(f.catalogue(ColumnPhase::Pending)).expect("installed");
    f.ask(Some(mode), "installed, nothing rewritten");
    f.others(false, "installed, nothing rewritten");

    // Once, between two of the rewriting's batches: some values are sealed and some are not.
    let mut f = {
        let f = Arc::new(f);
        let asks = Arc::downgrade(&f);
        let asked = Arc::new(AtomicBool::new(false));
        let has_asked = Arc::clone(&asked);
        // A hook is run once, before the first batch: it sets the one that asks before the second.
        f.g.set_column_rewrite_hook_for_test(Some(Arc::new(move |g: &Graph| {
            let (asks, asked) = (asks.clone(), Arc::clone(&asked));
            g.set_column_rewrite_hook_for_test(Some(Arc::new(move |g: &Graph| {
                if let Some(f) = asks.upgrade() {
                    f.ask_on(g, &f.links, Some(mode), "between two batches of the rewriting");
                    asked.store(true, Ordering::SeqCst);
                }
            })));
        })));
        f.g.encrypt_existing("p").expect("the backfill");
        f.g.set_column_rewrite_hook_for_test(None);
        assert!(has_asked.load(Ordering::SeqCst), "the premise: asked between two batches");
        Arc::into_inner(f).expect("nobody else holds it")
    };
    f.ask(Some(mode), "rewritten to the end");
    f.others(true, "rewritten to the end");
    f.write();
    f.ask(Some(mode), "written since");
    f.others(true, "written since");
    // And once more, by what the first asks may have left in memory.
    f.ask(Some(mode), "asked again");
    f.end();
}

#[test]
fn an_index_used_before_its_property_is_encrypted_searchable_answers_nothing_wrong_after() {
    used_and_then_encrypted(Mode::Searchable);
}

#[test]
fn an_index_used_before_its_property_is_encrypted_randomized_answers_nothing_wrong_after() {
    used_and_then_encrypted(Mode::Randomized);
}

/// A TRANSACTION THAT STOOD as the property was encrypted is given what was there as it began, and one
/// begun after what is there.
fn stood_as_it_was_encrypted(mode: Mode) {
    let mut f = Fixture::new(true, mode);
    f.ask(None, "in the clear");
    let began = f.links.clone();
    let (txn, at) = f.g.open_txn_at();
    let (txn, ()) = f.g.with_txn(txn, || f.ask_in(&f.g, &began, None, "in it, in the clear"));
    f.encrypt();
    let (txn, ()) = f.g.with_txn(txn, || f.ask_in(&f.g, &began, Some(mode), "in it, on its graph, encrypted since"));
    // The install raises the floor of what a view may reach back to, so none is had of the time before it: it is
    // told so, and begins again. One that is had is asked like the rest.
    let txn = match f.g.view_at_snapshot(&at) {
        Ok((view, hold)) => {
            let (txn, ()) = f.g.with_txn(txn, || f.ask_in(&view, &began, Some(mode), "in it, on its view, encrypted since"));
            drop((view, hold));
            txn
        }
        Err(e) => {
            let e = format!("{e:?}");
            assert!(e.contains("SnapshotUnavailable"), "no view, and for another reason: {e}");
            println!("-- no view of its snapshot is had: {e}");
            txn
        }
    };
    f.g.rollback_owned(txn);
    let (txn, ()) = f.g.with_txn(f.g.open_txn(), || f.ask_in(&f.g, &began, Some(mode), "in one begun after"));
    f.g.rollback_owned(txn);
    f.write();
    let after = f.links.clone();
    let (txn, ()) = f.g.with_txn(f.g.open_txn(), || {
        run(&f.g, "CREATE (:Kept)");
        f.ask_in(&f.g, &after, Some(mode), "in one that has written, after writes");
    });
    f.g.rollback_owned(txn);
    f.end();
}

#[test]
fn a_transaction_that_stood_as_the_property_was_encrypted_searchable_is_given_nothing_wrong() {
    stood_as_it_was_encrypted(Mode::Searchable);
}

#[test]
fn a_transaction_that_stood_as_the_property_was_encrypted_randomized_is_given_nothing_wrong() {
    stood_as_it_was_encrypted(Mode::Randomized);
}

/// NONE DECLARED BEFORE: the questions make none, before the property is encrypted or after; one
/// declared after is refused, and the build thread's turn makes none of it either.
fn declared_after_it_was_encrypted(mode: Mode) {
    let mut f = Fixture::new(false, mode);
    f.g.set_index_build_on_thread(true);
    let (sought, _) = f.ask(None, "in the clear, no index declared");
    println!("  build thread: {} made", f.g.build_asked_range_indexes(&|| false));
    assert_eq!(sought, 0, "the premise: an index over relationships is sought only where one is declared");
    f.encrypt();
    f.ask(Some(mode), "encrypted, no index declared");
    let (declared, _) = run_as(&f.g, &may(), "CREATE INDEX link_p FOR ()-[r:LINK]-() ON (r.p)");
    println!("-- declared after: {declared:?}");
    assert!(declared.is_err(), "an index was declared over an encrypted property");
    f.ask(Some(mode), "encrypted, an index declared after");
    println!("  build thread: {} made", f.g.build_asked_range_indexes(&|| false));
    f.ask(Some(mode), "after the build thread's turn");
    f.write();
    f.ask(Some(mode), "written since");
    f.others(true, "written since");
    f.end();
}

#[test]
fn an_index_declared_after_its_property_is_encrypted_searchable_answers_nothing_wrong() {
    declared_after_it_was_encrypted(Mode::Searchable);
}

#[test]
fn an_index_declared_after_its_property_is_encrypted_randomized_answers_nothing_wrong() {
    declared_after_it_was_encrypted(Mode::Randomized);
}
