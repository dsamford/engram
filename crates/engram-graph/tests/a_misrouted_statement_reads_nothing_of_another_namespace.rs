#![allow(clippy::disallowed_methods)]
//! Misroute fault injection (remediation plan NEW-2).
//!
//! NEW-1 holds every read, write and key open of a statement to the
//! statement's key view. This suite injects the fault that view exists for —
//! a graph that answers to one namespace while its key prefix is another's —
//! everywhere a statement reads: rows still in the tail and rows paged in from
//! blocks sealed at rest; serially and on six morsel workers; from a graph
//! whose caches are cold and from one warmed before it was misrouted; through
//! the procedures; and through `USE NAMESPACE`, both from a misrouted graph
//! and as a namespace a statement's federation hands it that its key view
//! does not name. It injects the router's other fault too: another
//! namespace's own graph, its caches warm, handed to my statement.
//!
//! Every such statement is refused by name — outside the key view, or a value
//! that would not open — and nothing of the other namespace comes back, in an
//! answer or in the refusal. The one kind of statement that answers is one a
//! warmed graph's caches answer whole, from its own rows cached before the
//! misroute; it carries nothing of theirs. A write through a misrouted graph
//! is refused, and leaves the other namespace as it was.
//!
//! Two kinds of "other": a namespace of another realm, whose key is another
//! key, and a sibling namespace of the statement's own realm, which the same
//! realm key would open — where only the view's check stands in the way.
//!
//! What the suite found when it was written, and what now holds: a count
//! store rebuilt, and a derived snapshot published, while the statement's
//! view refused a read were kept, so a later statement answered an empty list
//! from them, unrefused; and a federation's source was read from its warm
//! caches although the statement's key view did not name it. Its review
//! found one more of the first kind: an algorithm's result, computed by a
//! refused `mutate`, was stored, and the `result.stream` after it answered an
//! empty list from it.
//!
//! The hook, `Graph::misroute_for_test`, exists only in a build that enables
//! this crate's `misroute-for-test` feature (its own tests, and the
//! simulation); `cargo xtask hygiene` proves a crate that did not ask for it
//! cannot name it. The canary: admit every prefix at the store's read entry,
//! and the tail arm answers with the other namespace's values.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_statement};
use engram_graph::{ColumnGrants, Federation, FederationView, Graph, ScopedExec, Source, run_query, with_federation};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, KeyView, Store, with_key_view};

const MINE: (Realm, Namespace) = (Realm(1), Namespace(1));
/// Another realm's namespace: another key.
const THEIRS: (Realm, Namespace) = (Realm(2), Namespace(2));
/// Another namespace of my own realm: the same realm key would open it.
const SIBLING: (Realm, Namespace) = (Realm(1), Namespace(2));
const CORPUS: (Realm, Namespace) = (Realm(0), Namespace(5));

/// What the key view's refusal says.
const OUTSIDE: &str = "outside the statement's key view";
/// What a value that would not open says.
const UNOPENED: &str = "was not opened";

fn keyed_store() -> Store {
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [5; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    Store::with_at_rest(AtRest::new(ring, Arc::new(|| 1)))
}

fn run(g: &Graph, q: &str) -> Result<Vec<Vec<Value>>, String> {
    let parsed = parse_statement(q).map_err(|e| e.to_string())?;
    run_query(g, &parsed, BTreeMap::new()).map(|r| r.rows).map_err(|e| e.to_string())
}

fn ok(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    run(g, q).unwrap_or_else(|e| panic!("{q}: {e}"))
}

/// Whether `text` carries anything of the other namespaces: every name and
/// value they hold says "their", and nothing of mine does.
fn carries_theirs(text: &str) -> bool {
    text.to_lowercase().contains("their")
}

/// How many documents my namespace holds: enough that a statement over them
/// is split across the workers.
const DOCS: i64 = 600;

/// How many each other namespace holds: two more than mine, so an answer
/// that is only a number — a count, a degree, a node id — computed from
/// their rows is not the one my own rows give.
const THEIR_DOCS: i64 = DOCS + 2;

/// `docs` documents in pairs, one citing the other, under a label, a property
/// and a relationship type only this namespace has, besides the shared ones.
fn fill(g: &Graph, tag: &str, own: bool, docs: i64) {
    let (extra_label, extra_key, extra_type) = if own {
        ("Mine", "mineKey", "MINE_LINK")
    } else {
        ("TheirOnly", "theirKey", "THEIR_LINK")
    };
    ok(
        g,
        &format!(
            "UNWIND range(0, {}) AS i \
             CREATE (a:Doc:{extra_label} {{secret: '{tag}-' + toString(2 * i), {extra_key}: 2 * i}}), \
                    (b:Doc:{extra_label} {{secret: '{tag}-' + toString(2 * i + 1), {extra_key}: 2 * i + 1}}), \
                    (a)-[:MIGRATES_TO]->(b), (b)-[:{extra_type}]->(a)",
            docs / 2 - 1
        ),
    );
}

/// Their namespace's secrets, a sibling namespace's, the corpus, and mine.
fn populate(store: &Store) {
    fill(&Graph::new(store.clone(), THEIRS.0, THEIRS.1), "THEIR-SECRET", false, THEIR_DOCS);
    fill(&Graph::new(store.clone(), SIBLING.0, SIBLING.1), "THEIR-SIBLING-SECRET", false, THEIR_DOCS);
    fill(&Graph::new(store.clone(), CORPUS.0, CORPUS.1), "THEIR-CORPUS-SECRET", false, THEIR_DOCS);
    fill(&Graph::new(store.clone(), MINE.0, MINE.1), "mine", true, DOCS);
}

/// A graph that answers to `MINE` and whose rows are `target`'s.
fn misrouted(store: &Store, target: (Realm, Namespace)) -> Graph {
    let mut g = Graph::new(store.clone(), MINE.0, MINE.1);
    g.misroute_for_test(target.0, target.1);
    assert_eq!(g.coordinate(), MINE, "the misrouted graph still answers to its own coordinate");
    g
}

/// Shapes a correctly routed statement over `DOCS` rows runs on the workers.
const ON_THE_WORKERS: &[&str] = &[
    "MATCH (n:Doc) WITH n RETURN n",
    "MATCH (n:Doc) RETURN properties(n)",
    "MATCH p = (n:Doc)-[:MIGRATES_TO]->(m) RETURN p",
];

const READS: &[&str] = &[
    "MATCH (n:Doc) WITH n RETURN n",
    "MATCH (n:Doc) RETURN properties(n)",
    "MATCH p = (n:Doc)-[:MIGRATES_TO]->(m) RETURN p",
    "MATCH (n:Doc) RETURN n.secret AS s",
    "MATCH (n) RETURN n",
    "MATCH (n) RETURN labels(n), keys(n)",
    "MATCH (a)-[r]->(b) RETURN a.secret, type(r), b.secret",
    "MATCH (n:Doc) RETURN count(n) AS c",
    "MATCH (n:Doc {secret: 'THEIR-SECRET-7'}) RETURN n.secret",
    "MATCH (n:Doc) WITH n ORDER BY n.secret RETURN collect(n.secret)",
    "MATCH (n:Doc)-[:MIGRATES_TO*1..3]->(m) RETURN m.secret",
    "MATCH p = (a:Doc)-[:MIGRATES_TO]->(b) RETURN p",
];

const PROCEDURES: &[&str] = &[
    "CALL db.labels() YIELD label RETURN label",
    "CALL db.propertyKeys() YIELD propertyKey RETURN propertyKey",
    "CALL db.relationshipTypes() YIELD relationshipType RETURN relationshipType",
    "CALL engram.algo.pageRank.stream({nodeLabels: ['Doc']}) YIELD nodeId, node, score RETURN nodeId, node, score",
    "CALL engram.algo.wcc.stream({nodeLabels: ['Doc']}) YIELD node, componentId RETURN node, componentId",
    "CALL engram.algo.degree.stream({nodeLabels: ['Doc']}) YIELD nodeId, degree RETURN nodeId, degree",
    "MATCH (n:Doc) CALL (n) { MATCH (n)-[:MIGRATES_TO]->(m) RETURN m.secret AS ms } RETURN n.secret, ms",
    // An algorithm's stored result: the mutate is refused, and the result
    // stream that follows it must not answer from what the refused
    // statement computed — it finds nothing stored.
    "CALL engram.algo.pageRank.mutate({nodeLabels: ['Doc'], mutateKey: 'misrouted'}) YIELD mutateKey, nodeCount RETURN mutateKey, nodeCount",
    "CALL engram.algo.result.stream({mutateKey: 'misrouted'}) YIELD nodeId, value RETURN nodeId, value",
];

const WRITES: &[&str] = &[
    "CREATE (:Doc {secret: 'planted by a misroute'})",
    "MATCH (n:Doc) SET n.touched = true",
    "MATCH (n:Doc) REMOVE n.secret",
    "MATCH (n:Doc) DETACH DELETE n",
    "MERGE (n:Doc {secret: 'merged by a misroute'}) RETURN n",
    "CALL engram.algo.pageRank.write({nodeLabels: ['Doc'], writeProperty: 'pr'}) YIELD nodesWritten RETURN nodesWritten",
];

/// What a stored algorithm result's stream says when nothing is stored under
/// its key — as nothing is, when the statement that computed it was refused.
const NOTHING_STORED: &str = "no cached result";

/// The one more refusal a shape may meet: a stored result's stream finds
/// nothing stored.
fn also_for(q: &str) -> Option<&'static str> {
    q.contains("engram.algo.result.stream").then_some(NOTHING_STORED)
}

/// `rows`, order aside: a statement split across workers need not answer in
/// the same order twice.
fn answer(rows: &[Vec<Value>]) -> Vec<String> {
    let mut out: Vec<String> = rows.iter().map(|r| format!("{r:?}")).collect();
    out.sort();
    out
}

/// `q` through `g` is refused by the key view, or as a value that would not
/// open, and nothing of theirs comes back — not as an answer, not in the
/// refusal. `also` names one more refusal an arm accepts.
fn refused(g: &Graph, q: &str, arm: &str, also: Option<&str>) {
    match run(g, q) {
        Ok(rows) => panic!("{arm}: `{q}` was answered through a misrouted graph: {rows:?}"),
        Err(e) => {
            assert!(
                e.contains(OUTSIDE) || e.contains(UNOPENED) || also.is_some_and(|a| e.contains(a)),
                "{arm}: `{q}` failed, but not by the key view: {e}"
            );
            assert!(!carries_theirs(&e), "{arm}: the refusal of `{q}` carries their names or values: {e}");
        }
    }
}

/// Runs morsels on real threads, counting them.
struct Threads(usize, AtomicUsize);

impl ScopedExec for Threads {
    fn width(&self) -> usize {
        self.0
    }
    fn for_each(&self, n: usize, f: &(dyn Fn(usize) + Sync)) {
        self.1.fetch_add(n, Ordering::Relaxed);
        std::thread::scope(|sc| {
            for w in 0..self.0 {
                sc.spawn(move || {
                    let mut i = w;
                    while i < n {
                        f(i);
                        i += self.0;
                    }
                });
            }
        });
    }
}

/// `g` on six workers, parallel from two rows up.
fn on_six(g: &Graph) -> Arc<Threads> {
    let t = Arc::new(Threads(6, AtomicUsize::new(0)));
    g.set_exec(Some(Arc::clone(&t) as Arc<dyn ScopedExec>));
    g.set_parallel_min_rows(2);
    t
}

/// Each other namespace, read correctly routed, still holds exactly what it
/// was given: nothing a misrouted statement wrote reached it.
fn every_namespace_is_as_it_was(store: &Store, arm: &str) {
    for (coordinate, tag) in [(THEIRS, "THEIR-SECRET"), (SIBLING, "THEIR-SIBLING-SECRET")] {
        let g = Graph::new(store.clone(), coordinate.0, coordinate.1);
        assert_eq!(ok(&g, "MATCH (n:Doc) RETURN count(n)"), vec![vec![Value::Int(THEIR_DOCS)]], "{arm}: {tag} lost a node");
        assert_eq!(
            ok(&g, "MATCH (n:Doc) WHERE n.touched IS NOT NULL OR n.pr IS NOT NULL OR n.secret IS NULL RETURN count(n)"),
            vec![vec![Value::Int(0)]],
            "{arm}: {tag} was written through a misrouted graph"
        );
        assert_eq!(
            ok(&g, &format!("MATCH (n:Doc) WHERE NOT n.secret STARTS WITH '{tag}-' RETURN count(n)")),
            vec![vec![Value::Int(0)]],
            "{arm}: a node was planted in {tag}"
        );
    }
}

/// The paged directory, and a store turned paged into it: every graph's rows
/// written out to blocks sealed at rest, read back behind a small cache.
struct Paged(std::path::PathBuf);

impl Paged {
    fn turn(store: &Store, tag: &str) -> Paged {
        let dir = std::env::temp_dir().join(format!("engram-misroute-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        store.into_paged(&dir, 64 << 10).expect("into paged");
        Paged(dir)
    }
}

impl Drop for Paged {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Every shape in `shapes`, through a graph misrouted at each other
/// namespace, in the tail and then paged, serially and on six workers.
/// `writes`: the shapes write, so each other namespace is checked after
/// every arm. `on_the_workers`: the shapes read enough that, warm then
/// misrouted, some of their reads are the workers' — which is asserted.
fn every_residency_and_width(tag: &str, shapes: &[&str], writes: bool, on_the_workers: bool) {
    let store = keyed_store();
    populate(&store);
    let mut paged = None;
    for residency in ["tail", "paged"] {
        if residency == "paged" {
            paged = Some(Paged::turn(&store, tag));
        }
        for target in [THEIRS, SIBLING] {
            // Cold, serially and with six workers installed. A cold graph's
            // first read — a label's membership, a dictionary entry — is the
            // coordinator's, and it is refused before any morsel is
            // dispatched: so these arms prove an installed executor changes
            // no refusal, and the warm arm below is the one whose reads reach
            // the workers.
            for six in [false, true] {
                let arm = format!("{residency}, cold, {}, rows of {:?}", if six { "6 workers installed" } else { "serial" }, target);
                let g = misrouted(&store, target);
                let threads = six.then(|| on_six(&g));
                for q in shapes {
                    refused(&g, q, &arm, also_for(q));
                }
                if let Some(t) = threads {
                    eprintln!("[misroute] {arm}: {} morsel(s) ran", t.1.load(Ordering::Relaxed));
                }
            }
            // Warm first, then misrouted: my graph's caches still answer for
            // my own rows, so a statement they answer whole is not refused —
            // but every read that reaches the store is, the workers' reads of
            // their records included, and nothing of theirs comes back. A
            // statement that does answer answers exactly what it answers
            // correctly routed, which a graph of my own that the misrouted
            // one shares no cache with gives first: their namespaces hold
            // more documents than mine, so an answer of numbers alone — a
            // count, a degree — computed from their rows is not that answer.
            {
                let arm = format!("{residency}, warm then misrouted at {target:?}, 6 workers");
                let mut expected = BTreeMap::new();
                if !writes {
                    let reference = Graph::new(store.clone(), MINE.0, MINE.1);
                    let _ = on_six(&reference);
                    for q in shapes {
                        expected.insert(*q, answer(&ok(&reference, q)));
                    }
                }
                let mut g = Graph::new(store.clone(), MINE.0, MINE.1);
                let _ = on_six(&g);
                for q in ON_THE_WORKERS.iter().chain(READS) {
                    ok(&g, q);
                }
                g.misroute_for_test(target.0, target.1);
                let threads = on_six(&g);
                let mut refusals = 0;
                for q in shapes {
                    match run(&g, q) {
                        Ok(rows) => {
                            assert!(!carries_theirs(&format!("{rows:?}")), "{arm}: `{q}` answered theirs: {rows:?}");
                            let Some(mine) = expected.get(q) else {
                                panic!("{arm}: `{q}` was answered through a misrouted graph: {rows:?}");
                            };
                            assert_eq!(&answer(&rows), mine, "{arm}: `{q}` answered other than it does correctly routed");
                        }
                        Err(e) => {
                            assert!(
                                e.contains(OUTSIDE) || e.contains(UNOPENED) || also_for(q).is_some_and(|a| e.contains(a)),
                                "{arm}: `{q}` failed, but not by the key view: {e}"
                            );
                            assert!(!carries_theirs(&e), "{arm}: the refusal of `{q}` carries theirs: {e}");
                            refusals += 1;
                        }
                    }
                }
                assert!(refusals > 0, "{arm}: nothing reached the store");
                let morsels = threads.1.load(Ordering::Relaxed);
                eprintln!("[misroute] {arm}: {refusals} refused, {morsels} morsel(s) ran");
                if on_the_workers {
                    assert!(morsels > 0, "{arm}: no misrouted statement reached the workers");
                }
            }
            if writes {
                every_namespace_is_as_it_was(&store, &format!("{residency}, {target:?}"));
            }
        }
        // The control, on the same executor: correctly routed, my graph
        // answers my own, and its statements do reach the workers.
        let mine = Graph::new(store.clone(), MINE.0, MINE.1);
        let threads = on_six(&mine);
        let rows = ok(&mine, "MATCH (n:Doc) RETURN n.secret");
        assert_eq!(rows.len() as i64, DOCS, "{residency}: my own documents");
        assert!(!carries_theirs(&format!("{rows:?}")));
        assert_eq!(ok(&mine, "MATCH (n:Doc)-[:MIGRATES_TO]->(m) RETURN count(m)"), vec![vec![Value::Int(DOCS / 2)]]);
        for q in ON_THE_WORKERS {
            let rows = ok(&mine, q);
            assert!(!rows.is_empty() && !carries_theirs(&format!("{rows:?}")), "{residency}: `{q}`");
        }
        assert!(threads.1.load(Ordering::Relaxed) > 0, "{residency}: the control never reached the workers");

        // The other fault a router can make: handing my statement another
        // namespace's own graph, its caches warm from its own reads. Its
        // coordinate is refused before it answers anything from them.
        for target in [THEIRS, SIBLING] {
            let theirs = Graph::new(store.clone(), target.0, target.1);
            let _ = on_six(&theirs);
            for q in ON_THE_WORKERS.iter().chain(READS) {
                ok(&theirs, q);
            }
            let arm = format!("{residency}, their own graph, warm, under my view");
            for q in shapes {
                with_key_view(KeyView::statement(MINE, &[CORPUS]), || refused(&theirs, q, &arm, None));
            }
        }
        if writes {
            every_namespace_is_as_it_was(&store, &format!("{residency}, their own graph under my view"));
        }
    }
    drop(paged);
}

#[test]
fn a_misrouted_read_is_refused_in_the_tail_and_in_sealed_pages_serially_and_on_six_workers() {
    every_residency_and_width("reads", READS, false, true);
}

#[test]
fn a_misrouted_procedure_call_is_refused_in_the_tail_and_in_sealed_pages() {
    every_residency_and_width("procedures", PROCEDURES, false, false);
}

#[test]
fn a_misrouted_write_is_refused_and_leaves_the_other_namespace_as_it_was() {
    every_residency_and_width("writes", WRITES, true, false);
}

/// A federation over the corpus, for a statement of mine.
fn federation_over(corpus: Graph) -> Result<Arc<Federation>, String> {
    Federation::new(
        FederationView::Overlay {
            primary: MINE,
            system: vec![CORPUS].into(),
        },
        vec![Source::new(Arc::new(corpus), ColumnGrants::default())],
    )
    .map(Arc::new)
}

const THROUGH_USE: &[&str] = &[
    "USE NAMESPACE 5 MATCH (d:Doc) RETURN d.secret",
    "USE NAMESPACE 5 MATCH (d) RETURN d",
    "USE NAMESPACE 5 MATCH (a)-[r]->(b) RETURN a.secret, type(r), b.secret",
    "MATCH (n:Doc {secret: 'mine-1'}) WITH n.secret AS s CALL (s) { USE NAMESPACE 5 MATCH (d:Doc) RETURN d.secret AS ds } RETURN s, ds",
    "CALL { USE NAMESPACE 5 MATCH (d:Doc) RETURN count(d) AS c } RETURN c",
];

#[test]
fn a_misroute_through_use_namespace_is_refused() {
    let store = keyed_store();
    populate(&store);
    let mut paged = None;
    for residency in ["tail", "paged"] {
        if residency == "paged" {
            paged = Some(Paged::turn(&store, "use"));
        }
        let corpus = || Graph::new(store.clone(), CORPUS.0, CORPUS.1);
        let mine = Graph::new(store.clone(), MINE.0, MINE.1);

        // A federation that hands the statement a namespace its key view does
        // not name: the body would run on the corpus's graph, under the
        // statement's view, and it is refused — whether the corpus's graph
        // is cold, so every answer is a store read, or warm, so its caches
        // could answer with no store read at all.
        for warm in [false, true] {
            let fed = federation_over(corpus()).expect("the view names its source");
            if warm {
                // The control, which warms it: the federation's namespace,
                // named by the view too, is read — as the server builds a
                // statement's view from its federation.
                for q in THROUGH_USE {
                    let full = KeyView::statement(MINE, &[CORPUS]);
                    let rows = with_key_view(full, || with_federation(Some(Arc::clone(&fed)), || ok(&mine, q)));
                    assert!(!rows.is_empty(), "{residency}: the corpus is read through `{q}`");
                }
            }
            for q in THROUGH_USE {
                let arm = format!("{residency}, a {} federation beyond the key view", if warm { "warm" } else { "cold" });
                let own_only = KeyView::statement(MINE, &[]);
                let r = with_key_view(own_only, || with_federation(Some(Arc::clone(&fed)), || run(&mine, q)));
                match r {
                    Ok(rows) => panic!("{arm}: `{q}` was answered: {rows:?}"),
                    Err(e) => {
                        assert!(e.contains(OUTSIDE), "{arm}: `{q}` failed, but not by the key view: {e}");
                        assert!(!carries_theirs(&e), "{arm}: the refusal carries the corpus: {e}");
                    }
                }
            }
        }
        let fed = federation_over(corpus()).expect("the view names its source");

        // A misrouted graph that reads through USE NAMESPACE: its own rows
        // are refused by the key view, and the read of the namespace it was
        // handed is refused by the federation, which finds the statement's
        // graph is not the one it was built for. `USE NAMESPACE 2` names the
        // misrouted rows' own namespace, and reads them as the graph's own.
        for target in [THEIRS, SIBLING] {
            let arm = format!("{residency}, misrouted at {target:?} with a federation");
            let g = misrouted(&store, target);
            for q in THROUGH_USE.iter().chain(&["USE NAMESPACE 2 MATCH (n:Doc) RETURN n.secret"]).chain(READS) {
                let full = KeyView::statement(MINE, &[CORPUS]);
                let fed = Arc::clone(&fed);
                with_key_view(full, || with_federation(Some(fed), || refused(&g, q, &arm, Some("not open to this statement"))));
            }
            // With no view installed, the engine builds one from the graph's
            // coordinate and the federation — and refuses just the same.
            for q in THROUGH_USE.iter().chain(READS) {
                with_federation(Some(Arc::clone(&fed)), || refused(&g, q, &arm, Some("not open to this statement")));
            }
        }

        // A source whose rows are another namespace's is never installed:
        // the federation checks the rows a source's graph reads, not only
        // the coordinate it answers to.
        for target in [THEIRS, SIBLING] {
            let mut bad = corpus();
            bad.misroute_for_test(target.0, target.1);
            match federation_over(bad) {
                Ok(_) => panic!("{residency}: a source whose rows are {target:?}'s was installed"),
                Err(e) => assert!(e.contains("is not in the view"), "{residency}: {e}"),
            }
        }
    }
    drop(paged);
}
