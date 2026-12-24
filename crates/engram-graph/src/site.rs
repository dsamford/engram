//! The sites of a statement's run, named by what they say (ledger L-2428).
//!
//! The interpreter keeps memos per site of a statement: an EXISTS body's
//! end set, its first hop's answers, a comprehension's answers, a first
//! hop's survivors. They were keyed by the address of the syntax node they
//! answer for, which holds only while every node lives for the whole run.
//! It does not: `run_single` rewrites what it runs into copies freed when it
//! returns, and a UNION's arms, a CALL body's invocations and a general
//! EXISTS body's rows each run on such a copy. A later copy of one body was
//! allocated where an earlier copy of another lay, and was handed the other
//! body's answers.
//!
//! A site is what it SAYS: its content, compared whole with `==`, and the
//! values of the parameters that content reads, compared by identity. The
//! engine builds parameters of its own inside a run (an aggregate's value
//! per group, a filter's row invariants per row), so equal text can be
//! asked under other values; a site whose values differ from its entry's
//! gets no site and walks.
//!
//! One text at two places of a statement is ONE site, and the places can
//! bind different variables. So a memo keyed by a site keys or checks, per
//! call, everything else its answer reads of the row, which variables are
//! bound included. A comprehension's answers are keyed by the bindings it
//! reads, and its grouped form keeps the bindings it was built under and
//! serves no row that binds others.
//!
//! Its id carries the run it was asked in and the graph it was asked of.
//! A memo of what the graph holds keys it by the run's ERA too: what the
//! run has published of its own so far, an autocommitted write or a
//! `CALL {} IN TRANSACTIONS` batch's commit, on the run's thread or on a
//! worker running part of it. An entry made before the run published is
//! never read after it, and nothing is kept
//! inside a transaction that has written: those are the writes a memo's
//! answer could miss. Another session's commit ends no era. A statement
//! reads committed data, so an answer from earlier in it is still a
//! committed answer, as it was before sites were named. The end set and the
//! prefilter keep the graph's commit vintage besides, as they did: what
//! they keep is read at the vintage it was made at alone
//! ([`SiteId::vintage`]). The address the site was asked at is a hint and
//! never decides: two sites may hold one address, and the content picks.
//!
//! The registry is per thread, as the memos are, and holds at most the
//! run's bound of sites ([`crate::interp::Run`]), past which a site walks
//! without its memo.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::marker::PhantomData;

use engram_cypher::reads::Reads;
use engram_cypher::stmt::{PathPattern, Pattern, SubqueryBody};
use engram_cypher::{Expr, Value};
use engram_observe::counted;

use crate::Graph;

/// What a site says, borrowed from what is being run.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Said<'a> {
    /// An EXISTS body of two MATCHes, for the joined pattern kept for it.
    Body(&'a SubqueryBody),
    /// A pattern and the WHERE asked over it: an EXISTS body's end set,
    /// first hop and prefilter.
    Clause(&'a Pattern, Option<&'a Expr>),
    /// A pattern comprehension: its path, filter and map.
    Comp(&'a PathPattern, Option<&'a Expr>, &'a Expr),
    /// A clause's path and the conjuncts tested at its first hop.
    Hop(&'a PathPattern, &'a [Expr]),
    /// A both-bound path answered as a join at its first interior node,
    /// with the property keys the stage demands of each node and hop.
    Middle(&'a PathPattern, &'a [Option<BTreeSet<String>>]),
    /// A path, priced for a join order.
    Path(&'a PathPattern),
}

/// What a site said, kept by its entry.
#[derive(Debug)]
enum Kept {
    Body(SubqueryBody),
    Clause(Pattern, Option<Expr>),
    Comp(PathPattern, Option<Expr>, Expr),
    Hop(PathPattern, Vec<Expr>),
    Middle(PathPattern, Vec<Option<BTreeSet<String>>>),
    Path(PathPattern),
}

impl Said<'_> {
    fn keep(self) -> Kept {
        match self {
            Said::Body(b) => Kept::Body(b.clone()),
            Said::Clause(p, w) => Kept::Clause(p.clone(), w.cloned()),
            Said::Comp(p, f, m) => Kept::Comp(p.clone(), f.cloned(), m.clone()),
            Said::Hop(p, c) => Kept::Hop(p.clone(), c.to_vec()),
            Said::Middle(p, d) => Kept::Middle(p.clone(), d.to_vec()),
            Said::Path(p) => Kept::Path(p.clone()),
        }
    }

    /// What its content reads.
    fn reads(self) -> Reads {
        let mut r = Reads::default();
        match self {
            Said::Body(b) => r.subquery(b),
            Said::Clause(p, w) => {
                r.pattern(p);
                r.opt(w);
            }
            Said::Comp(p, f, m) => {
                r.path(p);
                r.opt(f);
                r.expr(m);
            }
            Said::Hop(p, c) => {
                r.path(p);
                c.iter().for_each(|e| r.expr(e));
            }
            Said::Middle(p, _) | Said::Path(p) => r.path(p),
        }
        r
    }

    /// Where it was asked: the hint, and nothing more.
    fn address(self) -> usize {
        #[cfg(any(test, feature = "race-hooks-for-test"))]
        if ONE_ADDRESS.with(Cell::get) {
            return 1;
        }
        match self {
            Said::Body(b) => std::ptr::from_ref(b).addr(),
            Said::Clause(p, _) => std::ptr::from_ref(p).addr(),
            Said::Comp(p, _, _) | Said::Hop(p, _) | Said::Middle(p, _) | Said::Path(p) => std::ptr::from_ref(p).addr(),
        }
    }
}

impl Kept {
    /// Whether it is what `said` says: equal content of the same kind.
    fn says(&self, said: Said<'_>) -> bool {
        match (self, said) {
            (Kept::Body(k), Said::Body(s)) => k == s,
            (Kept::Clause(kp, kw), Said::Clause(sp, sw)) => kp == sp && kw.as_ref() == sw,
            (Kept::Comp(kp, kf, km), Said::Comp(sp, sf, sm)) => kp == sp && kf.as_ref() == sf && km == sm,
            (Kept::Hop(kp, kc), Said::Hop(sp, sc)) => kp == sp && kc.as_slice() == sc,
            (Kept::Middle(kp, kd), Said::Middle(sp, sd)) => kp == sp && kd.as_slice() == sd,
            (Kept::Path(kp), Said::Path(sp)) => kp == sp,
            _ => false,
        }
    }
}

/// One site of the run.
struct Entry {
    kept: Kept,
    /// The graph it was asked of ([`Graph`]'s `graph_id`, never reused).
    graph: u64,
    /// The address it was last asked at: the hint.
    at: usize,
    /// The parameters its content reads, with their values when it was
    /// first asked: `None` for one the statement was not given.
    params: Vec<(String, Option<Value>)>,
    serial: u64,
}

struct Sites {
    /// The run the entries are of.
    run: u64,
    entries: Vec<Entry>,
}

thread_local! {
    static SITES: RefCell<Sites> = const { RefCell::new(Sites { run: 0, entries: Vec::new() }) };
    /// Every entry's serial, never reused on this thread: an id a frame of
    /// the run still holds never names another site after the registry is
    /// let go of mid-run.
    static NEXT_SERIAL: Cell<u64> = const { Cell::new(1) };
}

#[cfg(any(test, feature = "race-hooks-for-test"))]
thread_local! {
    static ONE_ADDRESS: Cell<bool> = const { Cell::new(false) };
}

/// Run `f` with every site asked at ONE address, on this thread
/// (`race-hooks-for-test`): what memory reuse does to a key by address,
/// made certain. Keyed by address, every road would alias every other on
/// every run; keyed by what a site says, nothing changes.
#[doc(hidden)]
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub fn with_one_site_address_for_test<T>(f: impl FnOnce() -> T) -> T {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            ONE_ADDRESS.with(|o| o.set(self.0));
        }
    }
    let _restore = Restore(ONE_ADDRESS.with(|o| o.replace(true)));
    f()
}

/// A site of the run, of one graph, in one of the run's eras. Not `Send`:
/// an id names an entry of this thread's registry only.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SiteId {
    run: u64,
    era: u64,
    graph: u64,
    vintage: Option<u64>,
    serial: u64,
    _here: PhantomData<*const ()>,
}

/// A site's id as a memo of what the graph holds keys it: the run's era
/// ([`crate::interp::Run::era`]) included, which is unique to the run and
/// to its own commits so far.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct SiteKey {
    era: u64,
    graph: u64,
    serial: u64,
}

/// A site's id without its era: for what spans the run's commits (an end
/// set's rereads, a prefilter's refusal, a joined pattern, a price), and
/// for what is kept under the vintage it was read at.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct SitePlace {
    run: u64,
    graph: u64,
    serial: u64,
}

impl SiteId {
    pub(crate) fn key(&self) -> SiteKey {
        SiteKey {
            era: self.era,
            graph: self.graph,
            serial: self.serial,
        }
    }

    pub(crate) fn place(&self) -> SitePlace {
        SitePlace {
            run: self.run,
            graph: self.graph,
            serial: self.serial,
        }
    }

    /// The graph's commit vintage the site was asked at, `None` while a
    /// commit publishes: what an end set or a prefilter keeps is read at the
    /// vintage it was made at alone, and is not kept without one.
    pub(crate) fn vintage(&self) -> Option<u64> {
        self.vintage
    }
}

impl SiteKey {
    /// The era it was asked in: what a store keeps for one era it clears
    /// as another's key comes.
    pub(crate) fn era(&self) -> u64 {
        self.era
    }

    /// A key no site was asked for, of no run: what a memo's own tests file
    /// an entry under.
    #[cfg(test)]
    pub(crate) fn unasked(serial: u64) -> SiteKey {
        SiteKey { era: 0, graph: 0, serial }
    }
}

impl SitePlace {
    /// The run it was asked in: what a store kept for one run clears on.
    pub(crate) fn run(&self) -> u64 {
        self.run
    }
}

/// The site `said` is, for a memo of what `graph` holds: `None` outside a
/// run, inside a transaction that has written, past the run's bound, or
/// where a parameter the content reads holds another value than its
/// entry's. The road then walks.
pub(crate) fn site_of(graph: &Graph, said: Said<'_>, params: &BTreeMap<String, Value>) -> Option<SiteId> {
    if graph.in_txn_with_writes() {
        return None;
    }
    let (run, serial) = entry_of(graph, said, params)?;
    Some(SiteId {
        run: run.generation,
        era: run.era,
        graph: graph.graph_id,
        vintage: graph.cache_vintage(),
        serial,
        _here: PhantomData,
    })
}

/// The site `said` is, for what depends on its content alone (a joined
/// pattern, a price, a count of asks): as [`site_of`], but kept across
/// the run's commits and inside a transaction that has written.
pub(crate) fn place_of(graph: &Graph, said: Said<'_>, params: &BTreeMap<String, Value>) -> Option<SitePlace> {
    let (run, serial) = entry_of(graph, said, params)?;
    Some(SitePlace {
        run: run.generation,
        graph: graph.graph_id,
        serial,
    })
}

/// The run and the serial of the entry for `said`, pushed if new.
fn entry_of(
    graph: &Graph,
    said: Said<'_>,
    params: &BTreeMap<String, Value>,
) -> Option<(crate::interp::Run, u64)> {
    let run = crate::interp::statement_run()?;
    debug_assert!(
        said.reads().unequal_floats == 0,
        "a site holds a float `==` cannot tell from another (a negative zero or a NaN): {said:?}"
    );
    let at = said.address();
    let graph_id = graph.graph_id;
    SITES.with(|s| {
        let mut s = s.borrow_mut();
        if s.run != run.generation {
            s.run = run.generation;
            s.entries.clear();
        }
        // The hint, then the rest: the content decides either way.
        let found = s
            .entries
            .iter()
            .position(|e| e.at == at && e.graph == graph_id && e.kept.says(said))
            .or_else(|| {
                s.entries
                    .iter()
                    .position(|e| e.at != at && e.graph == graph_id && e.kept.says(said))
            });
        if let Some(i) = found {
            let e = &mut s.entries[i];
            e.at = at;
            if !e.params.iter().all(|(name, v)| same(params.get(name), v.as_ref())) {
                counted!("interp.a site read params other than its entry's and walked without its memo");
                return None;
            }
            return Some((run, e.serial));
        }
        if s.entries.len() >= run.bound {
            counted!("interp.a site past the run's bound walked without its memo");
            return None;
        }
        let serial = NEXT_SERIAL.with(|n| {
            let v = n.get();
            n.set(v + 1);
            v
        });
        let params = said
            .reads()
            .params
            .into_iter()
            .map(|name| {
                let v = params.get(&name).cloned();
                (name, v)
            })
            .collect();
        s.entries.push(Entry {
            kept: said.keep(),
            graph: graph_id,
            at,
            params,
            serial,
        });
        Some((run, serial))
    })
}

/// Let go of this thread's sites, as its run's memos are let go of. Serials
/// go on from where they were.
pub(crate) fn let_go_of_sites() {
    let _ = SITES.try_with(|s| {
        let mut s = s.borrow_mut();
        s.run = 0;
        s.entries = Vec::new();
    });
}

/// Whether two parameter maps hold the same names with the same values
/// ([`same`]).
pub(crate) fn same_params(a: &BTreeMap<String, Value>, b: &BTreeMap<String, Value>) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|((ka, va), (kb, vb))| ka == kb && same(Some(va), Some(vb)))
}

/// Whether two parameter values are the same value: by pointer where they
/// share their allocation, else by identity ([`crate::interp::identity_key`]),
/// which tells apart what `=` does not (`3` and `3.0`, `0.0` and `-0.0`, a
/// NaN and itself).
fn same(a: Option<&Value>, b: Option<&Value>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => match (a, b) {
            (Value::Null, Value::Null) => true,
            (Value::Bool(x), Value::Bool(y)) => x == y,
            (Value::Int(x), Value::Int(y)) => x == y,
            (Value::Float(x), Value::Float(y)) => x.to_bits() == y.to_bits(),
            (Value::Str(x), Value::Str(y)) => x == y,
            (Value::List(x), Value::List(y)) | (Value::Path(x), Value::Path(y)) if std::sync::Arc::ptr_eq(x, y) => true,
            _ => {
                let (mut ka, mut kb) = (Vec::new(), Vec::new());
                crate::interp::identity_key(a, &mut ka);
                crate::interp::identity_key(b, &mut kb);
                ka == kb
            }
        },
        _ => false,
    }
}

/// How many sites this thread's registry holds for the run it last asked
/// for (`race-hooks-for-test`): what the registry's own tests read.
#[doc(hidden)]
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub fn sites_held_for_test() -> usize {
    SITES.with(|s| s.borrow().entries.len())
}

#[cfg(test)]
mod tests {
    //! The registry alone (unit K's test 0): what makes two asks one site,
    //! and what keeps them two.

    use super::*;
    use engram_cypher::stmt::{Clause, Query};
    use engram_key::{Namespace, Realm};
    use engram_store::Store;

    fn graph() -> Graph {
        Graph::new(Store::new(), Realm(1), Namespace(1))
    }

    /// The pattern and the WHERE of `MATCH <text>`, as an EXISTS body says
    /// them.
    fn clause(text: &str) -> (Pattern, Option<Expr>) {
        let Ok(Query::Single(q)) = engram_cypher::parse_statement(&format!("MATCH {text} RETURN 1")) else {
            panic!("{text} parses as one query")
        };
        let Some(Clause::Match { pattern, where_, .. }) = q.clauses.into_iter().next() else {
            panic!("{text} opens with its MATCH")
        };
        (pattern, where_)
    }

    /// `f` inside a run of a statement of `paths` path patterns, on this
    /// thread.
    fn in_a_run<T>(paths: usize, f: impl FnOnce() -> T) -> T {
        let _scope = crate::interp::StatementScope::enter();
        crate::interp::note_statement_paths(paths);
        f()
    }

    fn no_params() -> BTreeMap<String, Value> {
        BTreeMap::new()
    }

    fn key(g: &Graph, c: &(Pattern, Option<Expr>), params: &BTreeMap<String, Value>) -> Option<SiteKey> {
        site_of(g, Said::Clause(&c.0, c.1.as_ref()), params).map(|s| s.key())
    }

    fn counted(trace: &engram_observe::Trace, name: &str) -> u64 {
        trace.counters().get(name).copied().unwrap_or(0)
    }

    #[test]
    fn one_address_saying_two_things_is_two_sites() {
        let g = graph();
        let (a, b) = (clause("(w:Crate)-[:STOWED_IN]->(d:Depot) WHERE d.k = 1"), clause("(w:Crate)-[:STOWED_IN]->(d:Depot) WHERE d.k = 2"));
        let (ka, kb) = in_a_run(1, || with_one_site_address_for_test(|| (key(&g, &a, &no_params()), key(&g, &b, &no_params()))));
        assert!(ka.is_some() && kb.is_some(), "the fixture: both are sites");
        assert_ne!(ka, kb, "two bodies differing only in their WHERE, asked at one address, were one site");
    }

    #[test]
    fn one_thing_said_at_two_addresses_is_one_site() {
        let g = graph();
        let a = clause("(w:Crate)-[:STOWED_IN]->(d:Depot) WHERE d.k = 1");
        let copy = a.clone();
        let (ka, kc) = in_a_run(1, || (key(&g, &a, &no_params()), key(&g, &copy, &no_params())));
        assert!(ka.is_some(), "the fixture: a site");
        assert_eq!(ka, kc, "a copy of a body, at another address, was another site: a CALL body's invocations share no memo");
    }

    #[test]
    fn the_hint_never_decides_without_the_content() {
        // A at X, B at X, A at X: A's id, B's id, A's id again, two entries.
        let g = graph();
        let (a, b) = (clause("(w:Crate)-[:STOWED_IN]->(d:Depot) WHERE d.k = 1"), clause("(w:Crate)-[:STOWED_IN]->(d:Depot) WHERE d.k = 2"));
        let (k1, k2, k3, held) = in_a_run(1, || {
            with_one_site_address_for_test(|| {
                let k1 = key(&g, &a, &no_params());
                let k2 = key(&g, &b, &no_params());
                let k3 = key(&g, &a, &no_params());
                (k1, k2, k3, sites_held_for_test())
            })
        });
        assert_eq!(k1, k3, "A asked again at the address B took was not A");
        assert_ne!(k1, k2);
        assert_eq!(held, 2, "the ping-pong pushed an entry per ask");
    }

    #[test]
    fn another_runs_site_never_matches() {
        let g = graph();
        let a = clause("(w:Crate)-[:STOWED_IN]->(d:Depot)");
        let first = in_a_run(1, || key(&g, &a, &no_params()));
        let second = in_a_run(1, || key(&g, &a, &no_params()));
        assert!(first.is_some() && second.is_some());
        assert_ne!(first, second, "two runs of one text named one site");
    }

    #[test]
    fn another_graphs_site_never_matches() {
        let (g, h) = (graph(), graph());
        let a = clause("(w:Crate)-[:STOWED_IN]->(d:Depot)");
        let (on_g, on_h) = in_a_run(1, || (key(&g, &a, &no_params()), key(&h, &a, &no_params())));
        assert!(on_g.is_some() && on_h.is_some());
        assert_ne!(on_g, on_h, "one text on two graphs in one run named one site");
    }

    /// The key, the place and the vintage of `a` asked now.
    fn asked(g: &Graph, a: &(Pattern, Option<Expr>)) -> (SiteKey, SitePlace, Option<u64>) {
        let s = site_of(g, Said::Clause(&a.0, a.1.as_ref()), &no_params()).expect("a site");
        (s.key(), s.place(), s.vintage())
    }

    #[test]
    fn the_runs_own_commit_is_another_key_at_the_same_place() {
        let g = graph();
        let a = clause("(w:Crate)-[:STOWED_IN]->(d:Depot)");
        let (before, after) = in_a_run(1, || {
            let before = asked(&g, &a);
            // As a `CALL {} IN TRANSACTIONS` batch commits.
            g.begin_txn().expect("begin");
            crate::interp::run_stmt(&g, &engram_cypher::parse_any("CREATE (:Depot {k: 1})").expect("parse"), no_params())
                .expect("create");
            g.commit_installed_and_renew().expect("commit");
            let after = asked(&g, &a);
            g.rollback_txn();
            (before, after)
        });
        assert_ne!(before.0, after.0, "the run's own commit left the site's key as it was: a memo of it would miss the run's writes");
        assert_eq!(before.1, after.1, "the run's own commit moved the site's place: what spans the run's commits would start again");
        assert_ne!(before.2, after.2, "the fixture: the commit moved the graph's vintage");
    }

    #[test]
    fn another_sessions_commit_keeps_the_key_and_moves_the_vintage() {
        let g = graph();
        let a = clause("(w:Crate)-[:STOWED_IN]->(d:Depot)");
        let (before, after) = in_a_run(1, || {
            let before = asked(&g, &a);
            std::thread::scope(|s| {
                s.spawn(|| {
                    crate::interp::run_stmt(&g, &engram_cypher::parse_any("CREATE (:Depot {k: 1})").expect("parse"), no_params())
                        .expect("another session's create");
                })
                .join()
                .expect("another session");
            });
            (before, asked(&g, &a))
        });
        assert_eq!(before.0, after.0, "another session's commit moved the site's key: every memo of the run would restart at each commit");
        assert_eq!(before.1, after.1);
        let (Some(was), Some(now)) = (before.2, after.2) else {
            panic!("the fixture: a vintage either side")
        };
        assert_ne!(was, now, "the fixture: another session's commit moved the graph's vintage, which the end set reads by");
    }

    #[test]
    fn no_site_in_a_transaction_that_has_written() {
        let g = graph();
        let a = clause("(w:Crate)-[:STOWED_IN]->(d:Depot)");
        let (written, place) = in_a_run(1, || {
            g.begin_txn().expect("begin");
            crate::interp::run_stmt(&g, &engram_cypher::parse_any("CREATE (:Depot {k: 1})").expect("parse"), no_params())
                .expect("create");
            let written = key(&g, &a, &no_params());
            let place = place_of(&g, Said::Clause(&a.0, a.1.as_ref()), &no_params());
            g.rollback_txn();
            (written, place)
        });
        assert_eq!(written, None, "a memo was keyed inside a transaction that has written");
        assert!(place.is_some(), "what depends on the content alone has its place there too");
    }

    #[test]
    fn past_the_runs_bound_no_site_is_named() {
        let g = graph();
        let bound = 8; // one path, SITES_PER_PATH
        let bodies: Vec<_> = (0..=bound).map(|i| clause(&format!("(w:Crate)-[:STOWED_IN]->(d:Depot) WHERE d.k = {i}"))).collect();
        let (keys, trace) = engram_observe::with_trace(|| in_a_run(1, || bodies.iter().map(|b| key(&g, b, &no_params())).collect::<Vec<_>>()));
        assert!(keys[..bound].iter().all(Option::is_some), "a site within the bound was refused");
        assert_eq!(keys[bound], None, "a site past the run's bound was named");
        assert_eq!(counted(&trace, "interp.a site past the run's bound walked without its memo"), 1);
        let again = in_a_run(1, || key(&g, &bodies[0], &no_params()));
        assert!(again.is_some(), "the next run's bound started from the last run's count");
    }

    #[test]
    fn a_site_reading_a_param_is_a_site_of_its_value() {
        let g = graph();
        let a = clause("(w:Crate)-[:STOWED_IN]->(d:Depot) WHERE d.k = $k");
        let p = |v: Value| BTreeMap::from([("k".to_string(), v)]);
        let ((first, other, same), trace) = engram_observe::with_trace(|| {
            in_a_run(1, || (key(&g, &a, &p(Value::Int(1))), key(&g, &a, &p(Value::Int(2))), key(&g, &a, &p(Value::Int(1)))))
        });
        assert!(first.is_some(), "the fixture: a site");
        assert_eq!(other, None, "one text read under another value of its param was handed the first value's site");
        assert_eq!(same, first, "the same value again was not the same site");
        assert_eq!(counted(&trace, "interp.a site read params other than its entry's and walked without its memo"), 1);
    }

    #[test]
    fn a_params_value_is_compared_by_identity() {
        let g = graph();
        let a = clause("(w:Crate)-[:STOWED_IN]->(d:Depot) WHERE d.k IN $ks AND d.f = $f");
        let p = |ks: Vec<Value>, f: f64| {
            BTreeMap::from([("ks".to_string(), Value::List(std::sync::Arc::new(ks))), ("f".to_string(), Value::Float(f))])
        };
        let (first, another_list, negative_zero, three) = in_a_run(1, || {
            (
                key(&g, &a, &p(vec![Value::Int(1), Value::Int(2)], 0.0)),
                // equal values in another allocation: the same site
                key(&g, &a, &p(vec![Value::Int(1), Value::Int(2)], 0.0)),
                // `=` cannot tell -0.0 from 0.0; an expression can
                key(&g, &a, &p(vec![Value::Int(1), Value::Int(2)], -0.0)),
                // nor 3 from 3.0
                key(&g, &a, &p(vec![Value::Int(1), Value::Float(2.0)], 0.0)),
            )
        });
        assert!(first.is_some());
        assert_eq!(another_list, first, "an equal list in another allocation was another value");
        assert_eq!(negative_zero, None, "-0.0 was taken for 0.0");
        assert_eq!(three, None, "2.0 was taken for 2");
    }

    #[test]
    fn outside_a_run_no_site_is_named() {
        let g = graph();
        let a = clause("(w:Crate)-[:STOWED_IN]->(d:Depot)");
        assert_eq!(key(&g, &a, &no_params()), None);
        assert_eq!(place_of(&g, Said::Clause(&a.0, a.1.as_ref()), &no_params()), None);
    }

    /// The registry compares content by `==`, which cannot tell a negative
    /// zero from a zero nor a NaN from itself: every ask checks that its
    /// content holds neither, so every test of every road checks it.
    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "a site holds a float")]
    fn a_site_holding_a_negative_zero_is_refused_in_a_debug_build() {
        let g = graph();
        let (mut pattern, _) = clause("(w:Crate)-[:STOWED_IN]->(d:Depot)");
        pattern.paths[0].start.props = Some(Expr::Map(vec![("k".to_string(), Expr::Float(-0.0))]));
        in_a_run(1, || site_of(&g, Said::Clause(&pattern, None), &no_params()));
    }
}
