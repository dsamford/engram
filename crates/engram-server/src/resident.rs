//! The graphs a server holds open: one per coordinate, and a bounded number
//! of them (remediation plan L8).
//!
//! The resolver kept every graph a session had named in a map nothing ever
//! removed from. In an embedding every coordinate a HELLO names opens one,
//! so a client walking coordinates grew the server without bound, each graph
//! with its caches. Past the cap, the least recently used graph that nothing
//! is using is dropped, and opened again when a session next names it — from
//! the same store, so a dropped coordinate loses its caches and nothing else.
//!
//! # One realm never drops another's
//!
//! "Nothing else" is still everything the graph had built in memory: its
//! adjacency tables, memberships, kept projections, range indexes and
//! property columns, which its tenant's next statement pays to build again
//! and can time. With one cap for every realm, the least recently used idle
//! graph went whoever's it was — so a tenant opening enough of its own
//! declared namespaces, or simply being busy, dropped its neighbours'
//! graphs, and the channel the engine closes inside a graph (what it keeps
//! is kept against its own commits, remediation plan M39) was open again one
//! level up, with whole derived structures for a lever.
//!
//! So on a server that keeps tenants apart — one with a security
//! configuration, whose registry says which realms it serves — the cap is
//! divided among the tenants' realms SERVED, and opening a graph drops only
//! idle graphs of the realm it is opened for. A realm's share is the cap
//! over the realms the registry declares ([`RealmsServed`]), never the
//! realms that happen to hold a graph, so it moves with what the operator
//! declares and with nothing any tenant does; and it is at least one, so a
//! realm's graph is not dropped for want of a share. The graphs open that
//! nothing is using are then at most the cap, or one for each realm where
//! more realms are served than the cap, beside the server's own — and beside
//! one more of each realm: the graph its last open counted in use at its own
//! insert, idle once that session let go of it, and let go of at the realm's
//! next open or when the next maintenance pass ends ([`Resident::trim`]),
//! whichever comes first.
//!
//! The server's own realm — the system realm its shared namespaces are
//! addressed in — is no tenant's, and every tenant granted a shared
//! namespace reads the one graph of it. Dropped when some tenant's read
//! opened another shared namespace, it would cost every other reader its
//! rebuild: the same channel, through the one graph tenants do share. So
//! its graphs are never dropped there. They are the namespaces the
//! operator declared and no more, since a registry serves nothing else.
//!
//! Without a security configuration nothing confines a session to a realm:
//! any HELLO names any coordinate, and a walk of realms is the very growth
//! the cap exists for. There one cap stands, for every realm together.
//!
//! # Only an idle graph is dropped
//!
//! A graph a session holds is never dropped: the next session of its
//! coordinate would open a second graph beside it, and the two would keep
//! caches and change logs that the other's writes do not move — every
//! derived structure assumes one graph per coordinate. A graph is idle when
//! this holder has the only reference to it. So the graphs open are at most
//! the cap plus the coordinates sessions are bound to, which the connection
//! limit bounds.
//!
//! A maintenance pass is one more user: its refresh, folds, persists and
//! memory report each hold the graph they are working on. Each lists the
//! graphs weakly ([`Resident::listed`]) and holds one at a time, and when
//! it ends lets go of what is past its realm's share ([`Resident::trim`]):
//! of the realms an open, or an earlier pass, left past their shares for
//! want of idle graphs, which the holder notes as it lets go — not of every
//! realm, a walk of every graph held, under the lock every session's open
//! takes.
//! Passes that held their whole list held every graph on it for as long as
//! they ran: a realm that opened namespaces during a pass kept every graph
//! the pass held, and passes back to back, each listing what the last kept,
//! let a realm hold every namespace it named (L-1064). A paged compaction
//! still holds the graphs it emits derived bases into until it ends, and
//! lets go of what is past the shares then.
//!
//! # A reopened graph goes on from where it was dropped
//!
//! A graph's commit sequence (an algorithm's `asOf`) and its commit point (a
//! bookmark's) are counted in memory. Opened again, it started at zero and at
//! the store's clock — a client's `asOf` went back, and its bookmark moved
//! without a commit of its own, to a point that counted every other tenant's
//! commits since. So the holder keeps both for a graph it drops, and the
//! next graph of the coordinate resumes them. A coordinate no graph has
//! committed to since the store opened goes on from the store's clock then,
//! which holds every write it has: what every graph of it would have named.
//! Only coordinates that committed are kept, so what is kept grows with the
//! data the store holds, not with the coordinates named.
//!
//! # One budget, shared among the realms held
//!
//! The adjacency entry budget, the property-column cache's bytes, the range
//! and composite indexes' bytes and the row budget are each derived for the
//! whole process (remediation plan M40). Set whole on every graph, as they
//! were, N tenants were handed N times the container, and a tenant that
//! opened another namespace another budget. So each is divided among the
//! realms with a graph held here, and a realm's share among its own graphs, by
//! what each holds and with a floor for each (`shares`): a realm with ten
//! namespaces or databases holds what a realm with one does, and one that is
//! empty takes next to nothing from the others. The index
//! bytes were not divided at all: one process-wide budget, first come, first
//! served, so one tenant's declared indexes, built and held for ever, took
//! the room every other tenant's builds were held to. The row budget is a realm's share alone — its statements
//! across all of its graphs divide it among themselves in the engine. The
//! realms held are counted in steps — exactly up to 16, then one in sixteen
//! more each time — never below how many there are, so what another realm
//! does moves a realm's shares only when the realms held pass a step, as
//! realms' first graphs open or their last are dropped; a realm's own
//! adjacency and column shares move too with how many of its namespaces are
//! open and with what each holds; none moves with what any realm runs. Where
//! tenants are kept apart,
//! the index bytes are divided by at least the realms the registry serves
//! ([`Resident::index_divided_by`]): a declared index is never let go of when
//! a share falls, so divided by the realms held, the first tenant to open
//! built up to the whole and kept it, and the tenants that came after it were
//! declined builds within their own shares. An open hands out its own
//! realm's shares alone, and every realm's only at a step: handed out at
//! every open, every tenant's graphs were walked under the lock each LOGON
//! takes (L-1594).
//!
//! A share is never told to a client. A statement refused under the row
//! budget is told the process's budget — the operator's setting — and not
//! its realm's part of it, which is that budget over the realms held and
//! would say how many those are
//! (`a_row_budget_refusal_names_the_processes_budget_and_never_a_realms_share`).
//! An adjacency table built under a larger share than its graph now has is
//! retired when the share is lowered, as a column cache is evicted to its
//! new budget: a realm that built while few realms were held does not keep
//! what the realms that came later are refused. Within one realm, where a share
//! falls because another of its own graphs filled, it falls in steps, and a
//! graph keeps what it built for as long as that is within a third of its
//! share (`engram_graph::shares`).
//!
//! # A graph with a live pin is kept
//!
//! A pin (`engram.snapshot.pin`) is in its graph's memory, so a graph that has
//! a live one is not let go of though nothing else holds it. It counts among
//! its realm's idle ones, so the others go before their time and nothing is
//! held past the cap for it; and once as many of a realm's graphs have one as
//! may stay idle, the pin of a further graph is refused
//! ([`Resident::may_pin`]).
//!
//! # A graph is made ready to serve outside the holder's lock
//!
//! Before a graph serves its first statement it installs its encrypted
//! properties from the security catalogue, moves its unique-constraint
//! markers under keyed digests (remediation plan M23) and sweeps what its
//! directory keeps of indexes the catalogue no longer declares. All three
//! read the graph's sealed rows, so each may wait on its tenant's key
//! manager — over a network, for a customer-held key — and the move is as
//! long as the graph has markers. Every tenant's LOGON and federated read
//! resolves its graph through this holder, so that work is never done under
//! its lock: the graph is built and configured under it, its column
//! catalogue read there, an [`Opening`] is left for its coordinate, and the
//! lock is let go. Another resolver of the same
//! coordinate waits on that opening, and nobody else waits at all. A graph
//! that could not be made ready is refused, and refused again at once for
//! [`RETRY_REFUSED_AFTER`], so a tenant whose key manager is down does not
//! have every LOGON of it wait out the same failure back to back.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::time::{Duration, Instant};

use engram_authz::RealmsServed;
use engram_graph::{Commits, Graph};
use engram_key::{Namespace, Realm};

mod shares;

/// One graph's coordinate.
pub(crate) type Coordinate = (Realm, Namespace);

/// The process's memory budgets, divided among the realms held — see the
/// module docs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Budgets {
    /// The most entries one adjacency table may hold; `0` declines every table.
    pub(crate) adj_entries: usize,
    /// The bytes the property-column caches may hold; `0` caches nothing.
    pub(crate) column_bytes: usize,
    /// The rows statements may materialise; `None` is unbounded.
    pub(crate) rows: Option<usize>,
    /// The bytes the range and composite indexes may hold, with their
    /// builds in flight (`Graph::set_derived_index_budget`); `usize::MAX`
    /// is unbounded.
    pub(crate) index_bytes: usize,
}

/// What one realm is handed of `budgets` when `realms` realms are held, and
/// the index bytes are divided among `index_realms`
/// ([`Resident::index_divided_by`]): what its graphs share (`shares`).
pub(crate) fn share_of(budgets: Budgets, realms: usize, index_realms: usize) -> Budgets {
    let (realms, index_realms) = (realms.max(1), index_realms.max(1));
    // A budget that is set stays set: a share rounded to nothing would turn
    // a bound into "decline everything", which is a different setting.
    let part = |whole: usize, by: usize| if whole == 0 { 0 } else { (whole / by).max(1) };
    Budgets {
        adj_entries: part(budgets.adj_entries, realms),
        column_bytes: part(budgets.column_bytes, realms),
        // The realm's, whole on each of its graphs: its statements, on
        // whichever of them they run, share it in the engine.
        rows: budgets.rows.map(|rows| part(rows, realms)),
        // Unbounded stays unbounded: no bound is a setting, not a size.
        index_bytes: match budgets.index_bytes {
            usize::MAX => usize::MAX,
            whole => part(whole, index_realms),
        },
    }
}

/// Up to this many realms held, the budgets are divided by the realms held
/// exactly, both ways ([`divided_for`]).
const EXACT_TO: usize = 16;

/// The count the budgets are divided by while `held` realms hold a graph
/// (L-1594): the realms held up to [`EXACT_TO`], and past it the first of
/// 16, 17, 18, … each one sixteenth more than the last, at or above `held`.
fn divided_for(held: usize) -> usize {
    if held <= EXACT_TO {
        return held.max(1);
    }
    let mut d = EXACT_TO;
    while d < held {
        d += (d / EXACT_TO).max(1);
    }
    d
}

/// The coordinates of `realm`'s graphs, a range of the holder's map.
fn realm_span(realm: Realm) -> std::ops::RangeInclusive<Coordinate> {
    (realm, Namespace(0))..=(realm, Namespace(u32::MAX))
}

/// How long a graph refused when it was made ready to serve is refused
/// again at once, before the next resolver of it tries again — see the
/// module docs.
pub(crate) const RETRY_REFUSED_AFTER: Duration = Duration::from_secs(2);

/// A graph being made ready to serve outside the holder's lock, and what its
/// coordinate's other resolvers wait on meanwhile — see the module docs.
pub(crate) struct Opening {
    /// `None` until its opener is done; then the graph, or `None` within
    /// for a refusal.
    done: Mutex<Option<Option<Arc<Graph>>>>,
    ready: Condvar,
    /// The resolvers in [`Opening::wait`] now.
    waiting: AtomicUsize,
}

impl Opening {
    fn new() -> Arc<Opening> {
        Arc::new(Opening {
            done: Mutex::new(None),
            ready: Condvar::new(),
            waiting: AtomicUsize::new(0),
        })
    }

    /// Wait for the opener: the graph it made ready, or `None` when it was
    /// refused.
    pub(crate) fn wait(&self) -> Option<Arc<Graph>> {
        let mut done = self.done.lock().unwrap_or_else(|e| e.into_inner());
        self.waiting.fetch_add(1, Ordering::SeqCst);
        let graph = loop {
            if let Some(graph) = done.as_ref() {
                break graph.clone();
            }
            done = self.ready.wait(done).unwrap_or_else(|e| e.into_inner());
        };
        self.waiting.fetch_sub(1, Ordering::SeqCst);
        graph
    }

    /// Hand every waiter what the opener ended with: the first answer
    /// stands, so an opener that unwinds after answering changes nothing.
    pub(crate) fn publish(&self, graph: Option<Arc<Graph>>) {
        let mut done = self.done.lock().unwrap_or_else(|e| e.into_inner());
        if done.is_none() {
            *done = Some(graph);
        }
        self.ready.notify_all();
    }
}

/// The graphs a server holds open — see the module docs.
pub(crate) struct Resident {
    /// Idle graphs held at most; see `ServerConfig::resident_graphs`.
    cap: usize,
    /// The tenants' realms the server's registry declares, where it keeps
    /// tenants apart: the cap is divided among them, and a realm drops only
    /// its own. `None` without a security configuration — one cap, for
    /// every realm. See the module docs.
    tenants: Option<Arc<RealmsServed>>,
    /// Each open graph, with when it was last named (`tick`).
    graphs: BTreeMap<Coordinate, (Arc<Graph>, u64)>,
    /// What each of them was handed of the budgets last, once it was.
    handed: BTreeMap<Coordinate, Budgets>,
    /// Advanced at every lookup; the least recently used has the lowest.
    tick: u64,
    /// The commits of dropped graphs that committed, by coordinate.
    carried: BTreeMap<Coordinate, Commits>,
    /// The store's clock when the server opened it: where a coordinate no
    /// graph has committed to since goes on from.
    opened_at: u64,
    /// The budgets each graph held is handed its share of, once set.
    budgets: Option<Budgets>,
    /// The graphs being made ready to serve outside the lock, by
    /// coordinate: one at a time for each.
    opening: BTreeMap<Coordinate, Arc<Opening>>,
    /// The coordinates whose graph was refused when it was made ready, and
    /// when: refused again at once until [`RETRY_REFUSED_AFTER`] has passed.
    /// Only coordinates a resolver was let build a graph for, so it is
    /// bounded as the graphs opened are, and each entry goes when it lapses.
    refused: BTreeMap<Coordinate, Instant>,
    /// The realms left holding more graphs than their share when last let
    /// go of past it, for want of idle ones — a session's, or a pass's, in
    /// use: what [`Resident::trim`] looks at again. Without tenants kept
    /// apart, the one cap's, under any realm. Each goes once its realm is
    /// back within its share, so it holds the realms with graphs in use past
    /// a share, which the connection limit bounds.
    past_share: BTreeSet<Realm>,
    /// The realms served when [`Resident::trim`] last looked at every realm
    /// held: a share falls as realms are served, and one that fell leaves
    /// realms past it that no open of theirs has let go of.
    served_seen: usize,
    /// The realms with a graph held.
    realms_held: usize,
    /// What the budgets are divided by now ([`divided_for`]): `0` until they
    /// are first handed out.
    divided_by: usize,
    /// What the index bytes are divided by now
    /// ([`Resident::index_divided_by`]): `0` until they are first handed out.
    index_divided_by: usize,
    /// What the index bytes were divided by when their share was last said
    /// in the log ([`Resident::note_index_share`]): `0` until it is.
    index_said: usize,
    /// The graphs handed their shares of the budgets, counted (tests only):
    /// what an open costs under the holder's lock, at thousands of realms.
    #[cfg(test)]
    shares_handed: std::cell::Cell<usize>,
    /// The lines that said the derived-index share (tests only).
    #[cfg(test)]
    shares_said: std::cell::RefCell<Vec<String>>,
}

impl Resident {
    /// Hold at most `cap` idle graphs of a store whose clock read
    /// `opened_at` when the server opened it — `cap` across every realm, or
    /// divided among the `tenants`' realms served where the server keeps
    /// tenants apart.
    pub(crate) fn new(cap: usize, opened_at: u64, tenants: Option<Arc<RealmsServed>>) -> Resident {
        Resident {
            cap,
            tenants,
            graphs: BTreeMap::new(),
            handed: BTreeMap::new(),
            tick: 0,
            carried: BTreeMap::new(),
            opened_at,
            budgets: None,
            opening: BTreeMap::new(),
            refused: BTreeMap::new(),
            past_share: BTreeSet::new(),
            served_seen: 0,
            realms_held: 0,
            divided_by: 0,
            index_divided_by: 0,
            index_said: 0,
            #[cfg(test)]
            shares_handed: std::cell::Cell::new(0),
            #[cfg(test)]
            shares_said: std::cell::RefCell::new(Vec::new()),
        }
    }

    /// The making ready of `at`'s graph under way, if one is: what another
    /// resolver of `at` waits on, outside the lock.
    pub(crate) fn opening(&self, at: Coordinate) -> Option<Arc<Opening>> {
        self.opening.get(&at).map(Arc::clone)
    }

    /// How many resolvers of `at` wait on its opening now: none when its
    /// graph is not being made ready.
    pub(crate) fn waiting_on(&self, at: Coordinate) -> usize {
        self.opening.get(&at).map_or(0, |o| o.waiting.load(Ordering::SeqCst))
    }

    /// Whether `at`'s graph was refused when it was made ready, less than
    /// `retry` before `now`. Every lapsed refusal is let go of here.
    pub(crate) fn refused_lately(&mut self, at: Coordinate, now: Instant, retry: Duration) -> bool {
        self.refused.retain(|_, when| now.saturating_duration_since(*when) < retry);
        self.refused.contains_key(&at)
    }

    /// Begin making `at`'s graph ready to serve, outside the lock: the
    /// opening its other resolvers wait on meanwhile.
    pub(crate) fn begin_opening(&mut self, at: Coordinate) -> Arc<Opening> {
        let opening = Opening::new();
        self.opening.insert(at, Arc::clone(&opening));
        opening
    }

    /// End `opening`, the making ready of `at`'s graph: whether it was still
    /// the one under way. It is not when the coordinate was forgotten
    /// meanwhile — a shred, a `DROP NAMESPACE`, a close — and then its graph
    /// is not held: the forget came after the resolution, as it would have
    /// with the lock held throughout.
    pub(crate) fn end_opening(&mut self, at: Coordinate, opening: &Arc<Opening>) -> bool {
        match self.opening.get(&at) {
            Some(o) if Arc::ptr_eq(o, opening) => {
                self.opening.remove(&at);
                true
            }
            _ => false,
        }
    }

    /// Note that `at`'s graph was refused when it was made ready, at `now`.
    pub(crate) fn note_refused(&mut self, at: Coordinate, now: Instant) {
        self.refused.insert(at, now);
    }

    /// Divide `budgets` among the realms held, now and whenever a realm
    /// comes or goes.
    pub(crate) fn set_budgets(&mut self, budgets: Budgets) {
        self.budgets = Some(budgets);
        self.divided_by = 0;
        self.index_divided_by = 0;
        self.index_said = 0;
        self.share_budgets(std::iter::empty());
    }

    /// What the range and composite indexes' bytes are divided by: what the
    /// other budgets are, and where the server keeps tenants apart at least
    /// the realms its registry serves (the owner's item 48: a per-tenant
    /// structure reserves room for arrivals).
    ///
    /// The other budgets bind what a graph built before its share fell — a
    /// lowered adjacency share retires its tables, a lowered column budget
    /// evicts — so dividing them by the realms held costs a realm that came
    /// later nothing. A declared index is never let go of when a share falls,
    /// and the index bytes were divided by the realms held too: the first
    /// tenant to open held the whole, its warm, its seeks and its first
    /// settled tick's persist built its declared indexes up to the line every
    /// build is held to, and they stayed when the next tenant arrived, in the
    /// memory that line is judged by, so the tenant arriving was declined
    /// builds within its own share. Divided by the realms served, a tenant
    /// alone builds no more than its part, and what it holds leaves every
    /// tenant still to come its own. Without tenants kept apart, nothing
    /// confines a session to a realm, and the realms held are what there is.
    fn index_divided_by(&self) -> usize {
        let served = self.tenants.as_ref().map_or(0, |t| t.get());
        self.divided_by.max(served).max(1)
    }

    /// Say what each realm's share of the derived-index bytes is now, of
    /// `whole`, with `held` realms holding a graph: when a graph first holds
    /// it and whenever what it is divided by moves, once and not once a
    /// graph, so an operator can set it beside what a realm's declared
    /// indexes hold (the memory line's `range indexes`). Nothing said it: a
    /// tenant whose declared indexes did not fit its share learned of it
    /// only from a decline's line, one index at a time, and a measurement
    /// could not say which share its figures were taken under.
    fn note_index_share(&self, whole: usize, held: usize) {
        let served = self.tenants.as_ref().map(|t| t.get());
        let served = served.map_or_else(|| "no tenants kept apart".to_string(), |s| format!("{s} tenant realm(s) served"));
        let line = if whole == usize::MAX {
            format!("[engram-server] derived-index share: unbounded ({held} realm(s) held, {served})")
        } else {
            let by = self.index_divided_by.max(1);
            format!(
                "[engram-server] derived-index share: {} MB a realm, the {} MB the range and composite indexes may \
                 hold divided by {by} realm(s) ({held} held, {served}); a realm's share is divided among its open \
                 graphs, and a build past its graph's share is declined, its seeks answered by a scan",
                (whole / by) >> 20,
                whole >> 20
            )
        };
        engram_observe::log_line!("{line}");
        #[cfg(test)]
        self.shares_said.borrow_mut().push(line);
    }

    /// The graphs `realm` holds.
    fn realm_graphs(&self, realm: Realm) -> usize {
        self.graphs.range(realm_span(realm)).count()
    }

    /// Hand the graphs of each realm in `touched` — those whose graphs came
    /// or went — their shares of the budgets, and every graph its share
    /// when the realms held have passed the count the budgets are divided
    /// by ([`divided_for`]).
    ///
    /// Every open handed every graph held its share: a walk of every
    /// tenant's graphs, each one's caches told their budgets, under the lock
    /// every session's LOGON takes, so at 10,000 realms an open cost
    /// 10,000 graphs' work (L-1594). Divided by a count that moves in steps,
    /// a realm's arrival or departure moves no other realm's share until the
    /// realms held pass a step — every count to 16, then one in sixteen more
    /// each time — so on the way to 10,000 realms the graphs are handed their
    /// shares some seventeen times each, not once at each arrival. The count is
    /// never below the realms held, so the shares never hold more than the
    /// budgets together; it falls only once the realms held are three
    /// quarters of it or fewer, so a realm whose last graph comes and goes at
    /// a step does not have every graph handed its share each time.
    fn share_budgets(&mut self, touched: impl IntoIterator<Item = Realm>) {
        let Some(budgets) = self.budgets else {
            return;
        };
        let held = self.realms_held;
        let wanted = divided_for(held);
        let regrows = held > self.divided_by;
        let shrinks = wanted < self.divided_by && (self.divided_by <= EXACT_TO || held * 4 <= self.divided_by * 3);
        if regrows || shrinks {
            self.divided_by = wanted;
        }
        // The realms served move only with what the operator declares.
        let index_by = self.index_divided_by();
        let index_moved = index_by != self.index_divided_by;
        self.index_divided_by = index_by;
        // Said once a graph holds it: the budgets are set before the first
        // graph opens.
        if held > 0 && index_by != self.index_said {
            self.index_said = index_by;
            self.note_index_share(budgets.index_bytes, held);
        }
        let realms: Vec<Realm> = if regrows || shrinks || index_moved {
            let mut all: Vec<Realm> = self.graphs.keys().map(|(r, _)| *r).collect();
            all.dedup();
            all
        } else {
            let mut touched: Vec<Realm> = touched.into_iter().collect();
            touched.sort_unstable();
            touched.dedup();
            touched
        };
        for realm in realms {
            self.hand_out(realm, budgets);
        }
    }

    /// Hand `realm`'s part of `budgets` to its open graphs, by what each holds
    /// (`shares`): at once to a graph handed nothing yet, and to every one
    /// where the realm's part itself fell; else as a share within the realm
    /// moves, which lets go of little at a time ([`engram_graph::shares`]).
    fn hand_out(&mut self, realm: Realm, budgets: Budgets) {
        let part = share_of(budgets, self.divided_by, self.index_divided_by);
        let graphs: Vec<(Coordinate, &Arc<Graph>)> =
            self.graphs.range(realm_span(realm)).map(|(at, (g, _))| (*at, g)).collect();
        let weights: Vec<Option<u64>> = graphs.iter().map(|(_, g)| g.holds_about()).collect();
        let last: Vec<Option<Budgets>> = graphs.iter().map(|(at, _)| self.handed.get(at).copied()).collect();
        let of = |whole: usize, which: fn(&Budgets) -> usize| {
            let held: Vec<Option<usize>> = last.iter().map(|b| b.as_ref().map(which)).collect();
            shares::handed(whole, &held, &weights)
        };
        let (adj, adj_cut) = of(part.adj_entries, |b| b.adj_entries);
        let (columns, columns_cut) = of(part.column_bytes, |b| b.column_bytes);
        let (index, index_cut) = of(part.index_bytes, |b| b.index_bytes);
        for (i, (at, g)) in graphs.iter().enumerate() {
            #[cfg(test)]
            self.shares_handed.set(self.shares_handed.get() + 1);
            let share = Budgets {
                adj_entries: adj[i],
                column_bytes: columns[i],
                rows: part.rows,
                index_bytes: index[i],
            };
            let first = last[i].is_none();
            // Only what moved: a cache told its budget again would take its
            // lock for nothing.
            if first || adj_cut {
                if g.adj_table_max_entries() != share.adj_entries {
                    g.set_adj_table_max_entries(share.adj_entries);
                }
            } else {
                g.share_adj_entries(share.adj_entries);
            }
            if first || columns_cut {
                if g.prop_column_budget() != share.column_bytes {
                    g.set_prop_column_budget(share.column_bytes);
                }
            } else {
                g.share_column_bytes(share.column_bytes);
            }
            if first || index_cut {
                if g.derived_index_budget() != share.index_bytes {
                    g.set_derived_index_budget(share.index_bytes);
                }
            } else {
                g.share_index_bytes(share.index_bytes);
            }
            // The realm's share is what its statements are held to; the
            // process's budget is what a refusal names, so the number a
            // tenant is told does not move as other realms come and go.
            if g.row_budget() != share.rows || g.row_budget_named() != budgets.rows {
                g.share_row_budget(share.rows, budgets.rows);
            }
            self.handed.insert(*at, share);
        }
    }

    /// The realms with more than one graph held, whose shares move with what
    /// their graphs hold: for [`Resident::share_again`].
    pub(crate) fn realms_of_several(&self) -> Vec<Realm> {
        let mut several = Vec::new();
        let mut before = None;
        for (realm, _) in self.graphs.keys() {
            if before == Some(*realm) && several.last() != Some(realm) {
                several.push(*realm);
            }
            before = Some(*realm);
        }
        several
    }

    /// Hand `realm`'s graphs their shares by what they hold now, a step on
    /// from those they have: asked now and then, since a graph fills with no
    /// graph being opened.
    pub(crate) fn share_again(&mut self, realm: Realm) {
        if let Some(budgets) = self.budgets {
            self.hand_out(realm, budgets);
        }
    }

    /// Whether the graph at `at`, which has no live pin, may take one, since
    /// it is then kept open: while fewer of its realm's others have one than
    /// graphs may stay idle.
    pub(crate) fn may_pin(&self, at: Coordinate) -> bool {
        let Some((span, cap)) = self.may_stay_idle(at.0) else {
            return true;
        };
        self.graphs.range(span).filter(|(c, (g, _))| **c != at && g.is_pinned()).count() < cap.max(1)
    }

    /// The graphs counted with `realm`'s where idle ones are let go of, and
    /// how many of them may stay. `None`: `realm` is the server's own, whose
    /// graphs every tenant may read and which are never let go of.
    fn may_stay_idle(&self, realm: Realm) -> Option<(std::ops::RangeInclusive<Coordinate>, usize)> {
        match &self.tenants {
            Some(_) if crate::admin::reserved_realm(realm) => None,
            Some(served) => Some((realm_span(realm), (self.cap / served.get().max(1)).max(1))),
            None => Some(((Realm(0), Namespace(0))..=(Realm(u32::MAX), Namespace(u32::MAX)), self.cap)),
        }
    }

    /// The open graph of `at`, now the most recently used.
    pub(crate) fn get(&mut self, at: Coordinate) -> Option<Arc<Graph>> {
        self.tick += 1;
        let tick = self.tick;
        self.graphs.get_mut(&at).map(|(g, used)| {
            *used = tick;
            Arc::clone(g)
        })
    }

    /// Where a graph opened for `at` goes on from: the commits it was
    /// dropped at, or the store's opening.
    pub(crate) fn resume_from(&self, at: Coordinate) -> Commits {
        self.carried.get(&at).copied().unwrap_or(Commits {
            seq: 0,
            point: self.opened_at,
        })
    }

    /// Whether a graph of `at` was dropped after it committed — what
    /// [`Resident::resume_from`] then hands back is its own.
    pub(crate) fn was_dropped(&self, at: Coordinate) -> bool {
        self.carried.contains_key(&at)
    }

    /// Hold `g` as the open graph of `at`, then let go of the least recently
    /// used idle graphs past the cap — of `at`'s realm alone, where the
    /// server keeps tenants apart. The graphs let go of, for the caller to
    /// drop once it has released whatever lock it holds this under: a
    /// graph's last reference going frees every structure it built, which is
    /// long for a large graph, and takes the process's kept-projection lock,
    /// and every LOGON and every federated read of every tenant resolves its
    /// graph through this holder.
    #[must_use = "the graphs let go of are dropped by the caller, outside the holder's lock"]
    pub(crate) fn insert(&mut self, at: Coordinate, g: Arc<Graph>) -> Vec<Arc<Graph>> {
        self.tick += 1;
        let arrives = self.realm_graphs(at.0) == 0;
        if self.graphs.insert(at, (g, self.tick)).is_none() && arrives {
            self.realms_held += 1;
        }
        self.refused.remove(&at);
        let gone = self.let_go_past_share(at.0);
        // Without tenants kept apart, what goes past the one cap may be any
        // realm's: each realm that let go of a graph has its shares handed
        // out again, as a pass's do (`Resident::trim`).
        self.share_budgets(std::iter::once(at.0).chain(gone.iter().map(|g| g.realm())));
        gone
    }

    /// Let go of the least recently used idle graphs past the cap, as an
    /// open does ([`Resident::insert`]): of `realm` alone where the server
    /// keeps tenants apart, of every realm's otherwise; with no `realm`, of
    /// each realm an open or a pass last left past its share for want of
    /// idle graphs, and of every realm held once the realms served have
    /// changed since it last looked. What a maintenance pass calls once it
    /// has let go of the graphs it worked on: one it was working on when its
    /// realm opened another was in use then, and kept, and is idle now
    /// (L-1064). The graphs let go of, for the caller to drop outside the
    /// holder's lock.
    ///
    /// Under the holder's lock, which every session's open takes, and asked
    /// every poll of the range-fold and adjacency threads: it looked at
    /// every realm held, a walk of every graph with thousands of tenants
    /// (L-1064's review). The realms past their share are what it looks at,
    /// and none, most of the time.
    #[must_use = "the graphs let go of are dropped by the caller, outside the holder's lock"]
    pub(crate) fn trim(&mut self, realm: Option<Realm>) -> Vec<Arc<Graph>> {
        let mut served_moved = false;
        let realms: Vec<Realm> = match (realm, &self.tenants) {
            (Some(r), _) => vec![r],
            // One cap for every realm: let go of past it once, if an open
            // left it past.
            (None, None) => self.past_share.iter().copied().collect(),
            (None, Some(served)) => {
                let now = served.get();
                if now == self.served_seen {
                    self.past_share.iter().copied().collect()
                } else {
                    self.served_seen = now;
                    served_moved = true;
                    let mut held: Vec<Realm> = self.graphs.keys().map(|(r, _)| *r).collect();
                    held.dedup();
                    held
                }
            }
        };
        let mut gone = Vec::new();
        for r in realms {
            gone.extend(self.let_go_past_share(r));
        }
        // The realms served divide the index bytes too: once they move, every
        // realm's index share does (`Resident::index_divided_by`).
        if !gone.is_empty() || served_moved {
            let touched: Vec<Realm> = gone.iter().map(|g: &Arc<Graph>| g.realm()).collect();
            self.share_budgets(touched);
        }
        gone
    }

    /// Let go of the least recently used idle graphs past the cap that
    /// `realm`'s open counts against — see [`Resident::insert`].
    fn let_go_past_share(&mut self, realm: Realm) -> Vec<Arc<Graph>> {
        // Whose idle graphs are counted and may go, and how many may stay. A
        // realm's graphs are a range of the map: an open walks its own
        // realm's, not every tenant's, which with thousands of tenants held
        // was every graph the server held at every open.
        let Some((span, cap)) = self.may_stay_idle(realm) else {
            return Vec::new();
        };
        // Noted under its realm, or under none for the one cap.
        let noted = if self.tenants.is_some() { realm } else { Realm(0) };
        // No more held than may stay idle: nothing to let go of, and nothing
        // allocated to find that out.
        let held = self.graphs.range(span.clone()).count();
        if held <= cap {
            self.past_share.remove(&noted);
            return Vec::new();
        }
        let mut idle: Vec<(u64, Coordinate)> = self
            .graphs
            .range(span)
            .filter(|(_, (g, _))| Arc::strong_count(g) == 1)
            .map(|(c, (_, used))| (*used, *c))
            .collect();
        // One with a live pin is counted among them and stays: the others go.
        let past = idle.len().saturating_sub(cap);
        if past > 0 {
            idle.retain(|(_, c)| self.graphs.get(c).is_some_and(|(g, _)| !g.is_pinned()));
        }
        let past = past.min(idle.len());
        // Past its share still, for want of graphs that may go: looked at
        // again by the next trim, once those in use may have gone idle.
        if held - past > cap {
            self.past_share.insert(noted);
        } else {
            self.past_share.remove(&noted);
        }
        if past == 0 {
            return Vec::new();
        }
        // The least recently used first.
        idle.sort_unstable();
        idle.into_iter().take(past).filter_map(|(_, c)| self.drop_graph(c)).collect()
    }

    /// Forget every graph of realm `r` (a shred), idle or not. The graphs
    /// forgotten, for the caller to drop outside the holder's lock, as
    /// [`Resident::insert`]'s are.
    #[must_use = "the graphs forgotten are dropped by the caller, outside the holder's lock"]
    pub(crate) fn forget_realm(&mut self, r: Realm) -> Vec<Arc<Graph>> {
        // A graph being made ready is forgotten too: its opener holds
        // nothing once it is done (`Resident::end_opening`).
        self.opening.retain(|(realm, _), _| *realm != r);
        self.refused.retain(|(realm, _), _| *realm != r);
        let gone: Vec<Coordinate> = self.graphs.keys().filter(|(realm, _)| *realm == r).copied().collect();
        let gone = gone.into_iter().filter_map(|c| self.drop_graph(c)).collect();
        self.share_budgets([r]);
        gone
    }

    /// Forget the graph at `at` (a `DROP NAMESPACE`), idle or not, as
    /// [`Resident::forget_realm`] forgets a realm's: the graph forgotten, for
    /// the caller to drop outside the holder's lock.
    #[must_use = "the graph forgotten is dropped by the caller, outside the holder's lock"]
    pub(crate) fn forget_graph(&mut self, at: Coordinate) -> Vec<Arc<Graph>> {
        self.opening.remove(&at);
        self.refused.remove(&at);
        let gone = self.drop_graph(at).into_iter().collect();
        self.share_budgets([at.0]);
        gone
    }

    /// Every open graph.
    pub(crate) fn graphs(&self) -> Vec<Arc<Graph>> {
        self.graphs.values().map(|(g, _)| Arc::clone(g)).collect()
    }

    /// Every open graph, held weakly, in coordinate order: what a
    /// maintenance pass lists. A pass holds one of them at a time, while it
    /// works on it, so an open lets go of the others as it would with no pass
    /// running; a pass that held its whole list kept every graph on it from
    /// being let go of for as long as it ran (L-1064).
    pub(crate) fn listed(&self) -> Vec<Weak<Graph>> {
        self.graphs.values().map(|(g, _)| Arc::downgrade(g)).collect()
    }

    /// Whether `g` is the open graph of its coordinate: not one let go of
    /// since a pass listed it. A pass that writes what a graph holds to disk
    /// asks, under this holder's lock, once it holds the graph: one let go of
    /// may have a graph of its coordinate opened again beside it, which its
    /// own caches do not see the writes of.
    pub(crate) fn holds(&self, g: &Arc<Graph>) -> bool {
        self.graphs.get(&g.coordinate()).is_some_and(|(held, _)| Arc::ptr_eq(held, g))
    }

    /// Let go of every graph, idle or not: a close, after which the store's
    /// last references are its owner's.
    pub(crate) fn clear(&mut self) {
        self.graphs.clear();
        self.handed.clear();
        self.realms_held = 0;
        self.opening.clear();
        self.refused.clear();
    }

    /// How many graphs are open.
    pub(crate) fn len(&self) -> usize {
        self.graphs.len()
    }

    /// Let go of the graph of `at`, keeping its commits if it made any
    /// since it was opened. The graph, for the caller to drop.
    fn drop_graph(&mut self, at: Coordinate) -> Option<Arc<Graph>> {
        let (g, _) = self.graphs.remove(&at)?;
        self.handed.remove(&at);
        if self.realm_graphs(at.0) == 0 {
            self.realms_held -= 1;
        }
        let commits = g.commits();
        if commits != self.resume_from(at) {
            self.carried.insert(at, commits);
        }
        Some(g)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use engram_store::Store;

    fn graph(store: &Store, at: Coordinate) -> Arc<Graph> {
        Arc::new(Graph::new(store.clone(), at.0, at.1))
    }

    fn at(r: u32) -> Coordinate {
        (Realm(r), Namespace(1))
    }

    #[test]
    fn the_least_recently_used_idle_graph_goes_first() {
        let store = Store::new();
        let mut held = Resident::new(2, store.now_ts(), None);
        for r in 1..=2 {
            assert!(held.insert(at(r), graph(&store, at(r))).is_empty());
        }
        // 1 is named again, so 2 is the least recently used.
        assert!(held.get(at(1)).is_some());
        let gone = held.insert(at(3), graph(&store, at(3)));
        assert_eq!(gone.iter().map(|g| g.realm()).collect::<Vec<_>>(), vec![Realm(2)]);
        assert!(held.get(at(2)).is_none(), "the least recently used stayed");
        assert!(held.get(at(1)).is_some() && held.get(at(3)).is_some());
    }

    #[test]
    fn a_graph_in_use_is_never_dropped() {
        let store = Store::new();
        let mut held = Resident::new(1, store.now_ts(), None);
        let in_use: Vec<Arc<Graph>> = (1..=4)
            .map(|r| {
                let g = graph(&store, at(r));
                assert!(held.insert(at(r), Arc::clone(&g)).is_empty());
                g
            })
            .collect();
        assert_eq!(held.len(), 4, "a graph a session holds was dropped");
        drop(in_use);
        // The graphs let go of are the caller's to drop: held, they are
        // still whole, and nothing of them was freed under the holder.
        let gone = held.insert(at(5), graph(&store, at(5)));
        assert_eq!(held.len(), 1, "idle graphs past the cap stayed");
        assert_eq!(gone.len(), 4, "the graphs let go of were not handed back");
        assert!(gone.iter().all(|g| Arc::strong_count(g) == 1), "a graph let go of is still held");
    }

    fn of(r: u32, ns: u32) -> Coordinate {
        (Realm(r), Namespace(ns))
    }

    #[test]
    fn one_realm_opening_past_the_cap_never_drops_another_realms_idle_graph() {
        let store = Store::new();
        // Two tenants' realms served, and room for four idle graphs: two each.
        let served = RealmsServed::new(2);
        let mut held = Resident::new(4, store.now_ts(), Some(Arc::clone(&served)));
        // Realm 1's graph is idle, and the least recently used there is.
        assert!(held.insert(of(1, 1), graph(&store, of(1, 1))).is_empty());
        // Realm 2 opens ten of its own.
        let mut gone = Vec::new();
        for ns in 1..=10 {
            gone.extend(held.insert(of(2, ns), graph(&store, of(2, ns))));
        }
        assert!(
            held.get(of(1, 1)).is_some(),
            "realm 2 opening its own namespaces dropped realm 1's idle graph"
        );
        assert!(gone.iter().all(|g| g.realm() == Realm(2)), "a realm dropped a graph that is not its own");
        assert_eq!(gone.len(), 8, "realm 2 holds more than its share of the cap");
        assert_eq!(held.len(), 3, "realm 1's one graph, and realm 2's share of two");
        // Its least recently used went first.
        assert!(held.get(of(2, 9)).is_some() && held.get(of(2, 10)).is_some() && held.get(of(2, 8)).is_none());

        // A third realm declared: each share is one now, and a realm sheds
        // down to it when it next opens a graph — never when another does.
        served.set(3);
        assert!(held.insert(of(3, 1), graph(&store, of(3, 1))).is_empty());
        assert_eq!(held.len(), 4, "realm 3's arrival dropped another realm's graph");
        let gone = held.insert(of(2, 11), graph(&store, of(2, 11)));
        assert_eq!(gone.len(), 2, "realm 2 did not shed to its smaller share when it next opened a graph");
        assert!(gone.iter().all(|g| g.realm() == Realm(2)));
        assert!(held.get(of(1, 1)).is_some() && held.get(of(3, 1)).is_some());
    }

    #[test]
    fn the_servers_own_shared_graphs_are_never_dropped_where_tenants_are_kept_apart() {
        let store = Store::new();
        let system = engram_store::SYSTEM_REALM.0;
        let mut held = Resident::new(1, store.now_ts(), Some(RealmsServed::new(2)));
        // Three shared namespaces, each opened by some tenant's read of it.
        for ns in 5..=7 {
            assert!(
                held.insert(of(system, ns), graph(&store, of(system, ns))).is_empty(),
                "a shared namespace's graph was dropped for another's"
            );
        }
        // Nor does a tenant's own graph opening drop one.
        assert!(held.insert(of(1, 1), graph(&store, of(1, 1))).is_empty());
        assert!(held.insert(of(1, 2), graph(&store, of(1, 2))).iter().all(|g| g.realm() == Realm(1)));
        assert!((5..=7).all(|ns| held.get(of(system, ns)).is_some()));
        // Where no tenant is kept apart, the system realm is a realm like
        // any other a HELLO may name, and the one cap holds for it.
        let mut held = Resident::new(1, store.now_ts(), None);
        let mut gone = Vec::new();
        for ns in 5..=7 {
            gone.extend(held.insert(of(system, ns), graph(&store, of(system, ns))));
        }
        assert_eq!((gone.len(), held.len()), (2, 1));
    }

    #[test]
    fn more_realms_than_the_cap_leave_each_realm_one_idle_graph() {
        let store = Store::new();
        let mut held = Resident::new(2, store.now_ts(), Some(RealmsServed::new(8)));
        for r in 1..=8 {
            assert!(held.insert(of(r, 1), graph(&store, of(r, 1))).is_empty(), "a realm's only graph was dropped");
        }
        assert_eq!(held.len(), 8);
        // A realm's second namespace costs it its first, and nobody else's.
        let gone = held.insert(of(4, 2), graph(&store, of(4, 2)));
        assert_eq!(gone.iter().map(|g| g.coordinate()).collect::<Vec<_>>(), vec![of(4, 1)]);
        assert_eq!(held.len(), 8);
    }

    const BUDGETS: Budgets = Budgets {
        adj_entries: 64 << 20,
        column_bytes: 512 << 20,
        rows: Some(20_000_000),
        index_bytes: 16 << 30,
    };

    /// What every graph held is handed, summed.
    fn handed(held: &Resident) -> Budgets {
        let graphs = held.graphs();
        Budgets {
            adj_entries: graphs.iter().map(|g| g.adj_table_max_entries()).sum(),
            column_bytes: graphs.iter().map(|g| g.prop_column_budget()).sum(),
            rows: Some(graphs.iter().filter_map(|g| g.row_budget()).sum()),
            index_bytes: graphs.iter().map(|g| g.derived_index_budget()).sum(),
        }
    }

    /// Realm `r`'s adjacency entries and column bytes over all its graphs,
    /// and the row budget each of them holds.
    fn realm_share(held: &Resident, r: u32) -> (usize, usize, Option<usize>) {
        let gs: Vec<Arc<Graph>> = held.graphs().into_iter().filter(|g| g.realm() == Realm(r)).collect();
        (
            gs.iter().map(|g| g.adj_table_max_entries()).sum(),
            gs.iter().map(|g| g.prop_column_budget()).sum(),
            gs[0].row_budget(),
        )
    }

    #[test]
    fn n_realms_share_one_adjacency_budget_rather_than_multiplying_it() {
        let store = Store::new();
        let mut held = Resident::new(64, store.now_ts(), None);
        held.set_budgets(BUDGETS);
        let _ = held.insert(at(1), graph(&store, at(1)));
        assert_eq!(handed(&held), BUDGETS, "one realm alone holds the whole of every budget");
        // Three tenants, the third with three namespaces.
        let _ = held.insert(at(2), graph(&store, at(2)));
        for ns in 1..=3 {
            let _ = held.insert((Realm(3), Namespace(ns)), graph(&store, (Realm(3), Namespace(ns))));
        }
        let total = handed(&held);
        assert!(
            total.adj_entries <= BUDGETS.adj_entries
                && total.column_bytes <= BUDGETS.column_bytes
                && total.index_bytes <= BUDGETS.index_bytes,
            "five graphs of three realms were handed {total:?} of one process's {BUDGETS:?}: N tenants \
             hold N times the container"
        );
        assert_eq!(realm_share(&held, 1), realm_share(&held, 2), "two tenants with one graph each hold equal shares");
        let (adj1, col1, rows1) = realm_share(&held, 1);
        let (adj3, col3, rows3) = realm_share(&held, 3);
        assert!(
            adj3 <= adj1 && col3 <= col1,
            "a tenant with three namespaces holds more than one with one: {:?} against {:?}",
            (adj3, col3),
            (adj1, col1)
        );
        assert_eq!(rows1, rows3, "the row budget is the realm's, shared by its statements on all its graphs");
        assert!(
            rows1.is_some_and(|r| r.saturating_mul(3) <= BUDGETS.rows.unwrap_or(0)),
            "three realms' row budgets together exceed the process's: {rows1:?} each"
        );
        // A realm that goes hands its share back.
        assert_eq!(held.forget_realm(Realm(3)).len(), 3, "the graphs forgotten were not handed back");
        assert_eq!(held.forget_realm(Realm(2)).len(), 1);
        assert_eq!(handed(&held), BUDGETS, "the realm left alone holds the whole of every budget again");

        // The share binds what a realm built before it was lowered, too:
        // realm 1 builds tables of sixty entries while it holds a budget of a
        // hundred alone, and they are retired when realm 2's graph opens and
        // its share is fifty. Kept, a realm that built while few were held
        // held more than its share for as long as its graph stayed open.
        let mut held = Resident::new(64, store.now_ts(), None);
        held.set_budgets(Budgets {
            adj_entries: 100,
            ..BUDGETS
        });
        let first = graph(&store, at(1));
        let _ = held.insert(at(1), Arc::clone(&first));
        engram_graph::run_stmt(
            &first,
            &engram_cypher::parse_any("UNWIND range(1, 60) AS i CREATE (:A {i: i})-[:R]->(:B {i: i})").expect("parse"),
            BTreeMap::new(),
        )
        .expect("edges");
        let _ = first.warm();
        assert!(first.memory_report().adjacency_tables > 0, "realm 1 built no table under its whole budget");
        let _ = held.insert(at(2), graph(&store, at(2)));
        assert_eq!(first.adj_table_max_entries(), 50);
        assert_eq!(
            first.memory_report().adjacency_tables,
            0,
            "realm 1 kept tables of sixty entries under a share of fifty: the share binds only what is built \
             after another realm arrives"
        );
    }

    /// A graph of about `n` nodes, or an empty one.
    fn holding(store: &Store, at: Coordinate, n: usize) -> Arc<Graph> {
        let g = graph(store, at);
        g.note_what_it_holds();
        if n > 0 {
            let q = format!("UNWIND range(1, {n}) AS i CREATE (:P {{i: i}})");
            engram_graph::run_stmt(&g, &engram_cypher::parse_any(&q).expect("parse"), BTreeMap::new()).expect("nodes");
        }
        g
    }

    /// What `g` is handed, as parts of `BUDGETS` in the thousand: its
    /// adjacency entries, its columns and its indexes.
    fn thousandths(g: &Graph) -> [usize; 3] {
        [
            g.adj_table_max_entries() / (BUDGETS.adj_entries / 1000),
            g.prop_column_budget() / (BUDGETS.column_bytes / 1000),
            g.derived_index_budget() / (BUDGETS.index_bytes / 1000),
        ]
    }

    fn within(total: Budgets) -> bool {
        total.adj_entries <= BUDGETS.adj_entries
            && total.column_bytes <= BUDGETS.column_bytes
            && total.index_bytes <= BUDGETS.index_bytes
    }

    /// Ninety-nine empty databases beside a first one leave it nine tenths of
    /// its realm's budgets and every table it has built.
    #[test]
    fn empty_graphs_cost_the_realms_first_next_to_nothing() {
        // Its statements may hold more than a share the reclaim's tests set.
        let _figures = crate::memory_reclaim::MEMORY_FIGURES_SET.lock().unwrap_or_else(|e| e.into_inner());
        let store = Store::new();
        let mut held = Resident::new(1_000, store.now_ts(), None);
        held.set_budgets(BUDGETS);
        let first = holding(&store, of(1, 1), 5_000);
        let _ = held.insert(of(1, 1), Arc::clone(&first));
        for ns in 2..=100 {
            let _ = held.insert(of(1, ns), holding(&store, of(1, ns), 0));
            assert!(within(handed(&held)), "{ns} graphs of one realm hold more than its part: {:?}", handed(&held));
        }
        let share = thousandths(&first);
        assert!(share.iter().all(|s| *s >= 900), "ninety-nine empty graphs left the first {share:?} of a thousand");
        let last = held.get(of(1, 100)).expect("held");
        assert!(last.adj_table_max_entries() >= 40_000 && last.prop_column_budget() >= 300_000, "a new graph has no room to work in");

        // A table that fills the whole budget stands, too.
        let mut held = Resident::new(1_000, store.now_ts(), None);
        held.set_budgets(Budgets {
            adj_entries: 1_000,
            ..BUDGETS
        });
        let first = graph(&store, of(2, 1));
        let _ = held.insert(of(2, 1), Arc::clone(&first));
        let q = "UNWIND range(1, 990) AS i CREATE (:A {i: i})-[:R]->(:B {i: i})";
        engram_graph::run_stmt(&first, &engram_cypher::parse_any(q).expect("parse"), BTreeMap::new()).expect("edges");
        let _ = first.warm();
        let built = first.memory_report().adjacency_tables;
        assert!(built > 0, "the control: the first built tables of nearly its whole budget");
        for ns in 2..=20 {
            let _ = held.insert(of(2, ns), holding(&store, of(2, ns), 0));
            held.share_again(Realm(2));
        }
        assert_eq!(first.memory_report().adjacency_tables, built, "an empty database opened, and the first lost a table");
    }

    /// Two that hold as much have half each, and get there in steps: the
    /// second is given what the first has given up.
    #[test]
    fn two_graphs_that_hold_as_much_have_half_each() {
        // Its statements may hold more than a share the reclaim's tests set.
        let _figures = crate::memory_reclaim::MEMORY_FIGURES_SET.lock().unwrap_or_else(|e| e.into_inner());
        let store = Store::new();
        let mut held = Resident::new(1_000, store.now_ts(), None);
        held.set_budgets(BUDGETS);
        let (a, b) = (holding(&store, of(1, 1), 5_000), holding(&store, of(1, 2), 5_000));
        let _ = held.insert(of(1, 1), Arc::clone(&a));
        let _ = held.insert(of(1, 2), Arc::clone(&b));
        assert!(thousandths(&a).iter().all(|s| *s >= 700), "the first lost its half at once: {:?}", thousandths(&a));
        assert_eq!(held.realms_of_several(), [Realm(1)]);
        for _ in 0..5 {
            assert!(within(handed(&held)), "two graphs of one realm hold more than its part: {:?}", handed(&held));
            held.share_again(Realm(1));
        }
        for g in [&a, &b] {
            assert!(thousandths(g).iter().all(|s| (499..=501).contains(s)), "{:?}", thousandths(g));
        }
        // One of them grows, with nothing opened.
        let q = "UNWIND range(1, 15000) AS i CREATE (:P {i: i})";
        engram_graph::run_stmt(&b, &engram_cypher::parse_any(q).expect("parse"), BTreeMap::new()).expect("nodes");
        for _ in 0..10 {
            held.share_again(Realm(1));
            assert!(within(handed(&held)));
        }
        assert!(thousandths(&b).iter().all(|s| *s > 700), "a graph that filled kept its share: {:?}", thousandths(&b));
    }

    /// A graph with a live pin is not let go of, whatever its realm opens; it
    /// counts among the idle ones, and the pin past what may stay is refused.
    #[test]
    fn a_pinned_graph_stays_and_its_realm_holds_no_more_for_it() {
        let store = Store::new();
        let holder = Arc::new(Mutex::new(Resident::new(4, store.now_ts(), Some(RealmsServed::new(2)))));
        let lock = || holder.lock().unwrap_or_else(|e| e.into_inner());
        // Room for two idle graphs of each realm.
        let open = |c: Coordinate| {
            let g = graph(&store, c);
            g.set_wall_ms(1_000);
            let keeper = Arc::downgrade(&holder);
            g.set_may_pin(Arc::new(move |at| {
                keeper.upgrade().is_none_or(|h| h.lock().unwrap_or_else(|e| e.into_inner()).may_pin(at))
            }));
            let gone = lock().insert(c, Arc::clone(&g));
            drop(gone);
            g
        };
        open(of(1, 1)).snapshot_pin("month", 60_000, 1_000).expect("the first pin");
        for ns in 2..=9 {
            drop(open(of(1, ns)));
        }
        let _ = lock().trim(Some(Realm(1)));
        assert!(lock().get(of(1, 1)).is_some_and(|g| g.is_pinned()), "a graph with a live pin was let go of");
        assert!(lock().len() <= 3, "a realm holds more graphs for a pin: {}", lock().len());

        open(of(1, 20)).snapshot_pin("month", 60_000, 1_000).expect("a second graph's pin");
        let third = open(of(1, 21));
        let refused = third.snapshot_pin("month", 60_000, 1_000).expect_err("a third graph is kept open").to_string();
        assert!(refused.contains("release one of theirs"), "{refused}");
        assert!(!refused.contains(|c: char| c.is_ascii_digit()), "a refusal tells how many graphs may stay: {refused}");
        open(of(2, 1)).snapshot_pin("month", 60_000, 1_000).expect("another realm's pin is refused for the first's");
        // Another pin in a graph that has one asks nobody, and one released
        // makes room.
        let first = lock().get(of(1, 1)).expect("held");
        first.snapshot_pin("year", 60_000, 1_000).expect("a second pin of one graph");
        assert!(first.snapshot_release("month", 1_000) && first.snapshot_release("year", 1_000));
        assert!(!first.is_pinned(), "a graph whose pins were released is kept for them");
        third.snapshot_pin("month", 60_000, 1_000).expect("a pin where one was released");
    }

    /// An open at 10,000 realms hands budgets to its own realm's graphs, and
    /// realms arriving hand every realm's out only now and then (L-1594; the
    /// owner's item 48). Every open handed every graph held its share — a
    /// walk of every tenant's graphs, each one's caches told their budgets,
    /// under the lock every session's LOGON takes — so an open cost as much
    /// as the realms held: one cost of that size under that lock, while what
    /// else made the tenancy sweep's realms slower at 10,000 than at 1,000
    /// is owed to the run on the benchmark machine. A realm's shares move when its
    /// own graphs do; every realm's when the realms held pass one of the
    /// counts the budgets are divided by, about a hundred and thirty times on
    /// the way to 10,000, and never past what the budgets hold together.
    #[test]
    fn an_open_at_ten_thousand_realms_hands_budgets_to_its_own_realms_graphs_alone() {
        const REALMS: u32 = 10_000;
        let store = Store::new();
        let mut held = Resident::new(4 * REALMS as usize, store.now_ts(), Some(RealmsServed::new(REALMS as usize)));
        for r in 1..=REALMS {
            drop(held.insert(of(r, 1), graph(&store, of(r, 1))));
        }
        held.set_budgets(BUDGETS);
        let handed_out = |held: &Resident| held.shares_handed.get();
        // A realm held opens a second namespace: the realms held are as they
        // were.
        let before = handed_out(&held);
        drop(held.insert(of(5_000, 2), graph(&store, of(5_000, 2))));
        let second = handed_out(&held) - before;
        assert!(
            second <= 2,
            "an open of realm 5000's second namespace handed {second} graphs their shares, at 10,000 realms held"
        );
        // A hundred realms more arrive, one graph each.
        let before = handed_out(&held);
        for r in REALMS + 1..=REALMS + 100 {
            drop(held.insert(of(r, 1), graph(&store, of(r, 1))));
        }
        let arrivals = handed_out(&held) - before;
        let graphs = held.len();
        eprintln!(
            "[L-1594] at 10,000 realms held an open of a realm's second namespace handed {second} graphs their \
             shares, and a hundred realms arriving {arrivals}, of {graphs} graphs"
        );
        assert!(
            arrivals <= 3 * graphs,
            "a hundred realms arriving beside 10,000 handed {arrivals} graphs their shares, of {graphs} held"
        );
        let total = handed(&held);
        assert!(
            total.adj_entries <= BUDGETS.adj_entries
                && total.column_bytes <= BUDGETS.column_bytes
                && total.index_bytes <= BUDGETS.index_bytes,
            "{graphs} graphs of {} realms were handed {total:?} of one process's {BUDGETS:?}",
            REALMS + 100
        );
        // Each realm's index bytes are its part of the whole, and the same
        // for every realm of one graph: one tenant's declared indexes take
        // none of another's (the owner's item 48).
        let (one, other) = (
            held.get(of(1, 1)).expect("realm 1").derived_index_budget(),
            held.get(of(9_999, 1)).expect("realm 9999").derived_index_budget(),
        );
        assert_eq!(one, other, "two realms of one graph each hold different index shares at 10,100 realms");
        assert!(
            one.saturating_mul(10_100) <= BUDGETS.index_bytes && one > 0,
            "a realm's index share, {one}, is not its part of the process's {} among 10,100 realms",
            BUDGETS.index_bytes
        );
        assert!(
            realm_share(&held, 5_000).2.zip(BUDGETS.rows).is_some_and(|(r, all)| r.saturating_mul(10_100) <= all),
            "a realm's row budget, {:?}, is more than its part of the process's {:?} among 10,100 realms",
            realm_share(&held, 5_000).2,
            BUDGETS.rows
        );
    }

    /// Where tenants are kept apart, a tenant alone holds only its part of
    /// the index bytes, so one arriving after it builds within its own (the
    /// owner's item 48: a per-tenant structure reserves room for arrivals).
    /// Divided by the realms that held a graph, the first tenant to open held
    /// the whole: its warm, its seeks and its first settled tick's persist
    /// built its declared indexes up to the line every build is held to, and
    /// the share lowered when another tenant arrived let go of its undeclared
    /// indexes only. Its declared ones stayed, in the memory that line is
    /// judged by, and the tenant arriving was declined builds within its own
    /// share. In the order it happens: tenant 1 alone builds its declared
    /// indexes, tenant 2 arrives, and tenant 2's declared build within its
    /// share has its room.
    #[test]
    fn a_tenant_alone_builds_only_its_part_of_the_index_bytes_so_one_arriving_after_it_has_its_room() {
        // Its statements may hold more than a share the reclaim's tests set.
        let _figures = crate::memory_reclaim::MEMORY_FIGURES_SET.lock().unwrap_or_else(|e| e.into_inner());
        const WHOLE: usize = 16 << 20;
        let run = |g: &Graph, q: &str| {
            engram_graph::run_stmt(g, &engram_cypher::parse_any(q).expect("parse"), BTreeMap::new())
                .unwrap_or_else(|e| panic!("`{q}`: {e:?}"))
        };
        let store = Store::new();
        let mut held = Resident::new(8, store.now_ts(), Some(RealmsServed::new(2)));
        held.set_budgets(Budgets {
            index_bytes: WHOLE,
            ..BUDGETS
        });
        let first = graph(&store, at(1));
        let _ = held.insert(at(1), Arc::clone(&first));
        // Tenant 1, alone, declares a dozen indexes over a label whose
        // indexes hold together about the whole, and its warm builds them.
        let props: Vec<String> = (0..12).map(|i| format!("p{i}")).collect();
        for p in &props {
            run(&first, &format!("CREATE INDEX big_{p} FOR (n:Big) ON (n.{p})"));
        }
        let values: Vec<String> = props.iter().map(|p| format!("{p}: i")).collect();
        run(&first, &format!("UNWIND range(1, 20000) AS i CREATE (:Big {{{}}})", values.join(", ")));
        let _ = first.warm();
        let built = first.memory_report().range_index_bytes;
        // Tenant 2 arrives.
        let second = graph(&store, at(2));
        let _ = held.insert(at(2), Arc::clone(&second));
        let share = second.derived_index_budget();
        assert!(
            built + share <= WHOLE,
            "tenant 1, alone, built {built} bytes of declared indexes of the whole {WHOLE}, and tenant 2 arriving is \
             handed {share}: together past the line every build is held to, so tenant 2's builds within its share \
             are declined beside tenant 1's indexes, which its lowered share never lets go of"
        );
        assert_eq!(first.derived_index_budget(), share, "two tenants of one graph each hold different index shares");
        // And tenant 2's declared build within its share is built.
        run(&second, "CREATE INDEX t_k FOR (n:T) ON (n.k)");
        run(&second, "UNWIND range(1, 15000) AS i CREATE (:T {k: i})");
        let seek = second.index_probe_eq_scoped("k", &engram_cypher::Value::Int(3), None, Some("T")).expect("a seek");
        assert_eq!(seek.map(|ids| ids.len()), Some(1), "tenant 2's declared build within its share was declined");
    }

    /// The derived-index share a realm is handed is said in the log, with
    /// what it was divided by, when it is first handed out and whenever that
    /// moves: once, and not once a graph. Nothing said it, so an operator
    /// could not set it beside what a tenant's declared indexes hold, and a
    /// measurement of declared indexes could not say which share its figures
    /// were taken under: a build past it is declined for good and its seeks
    /// scan. At 10,000 realms arriving one at a time it is said at the steps
    /// the shares move at, a few hundred times at the most, not at each
    /// arrival.
    #[test]
    fn the_derived_index_share_is_said_when_it_moves_and_not_once_a_graph() {
        let store = Store::new();
        // A server whose registry serves one tenant realm, its default
        // coordinate's.
        let mut held = Resident::new(64, store.now_ts(), Some(RealmsServed::new(1)));
        held.set_budgets(BUDGETS);
        let g = graph(&store, at(1));
        let _ = held.insert(at(1), Arc::clone(&g));
        let said = held.shares_said.borrow().clone();
        assert_eq!(said.len(), 1, "the share handed out was said {} time(s): {said:?}", said.len());
        let whole_mb = BUDGETS.index_bytes >> 20;
        assert!(
            said[0].contains(&format!("derived-index share: {whole_mb} MB a realm"))
                && said[0].contains("divided by 1 realm(s) (1 held, 1 tenant realm(s) served)"),
            "the line does not say the share and what it is divided by: {said:?}"
        );
        assert_eq!(g.derived_index_budget() >> 20, whole_mb, "the share said is not the share the graph holds");
        // A second graph of the realm moves no realm's share.
        let _ = held.insert(of(1, 2), graph(&store, of(1, 2)));
        assert_eq!(held.shares_said.borrow().len(), 1, "a realm's second graph said the share again");
        // A second tenant realm served, and its graph opened: said once.
        let mut held = Resident::new(64, store.now_ts(), Some(RealmsServed::new(2)));
        held.set_budgets(BUDGETS);
        let _ = held.insert(at(1), graph(&store, at(1)));
        let _ = held.insert(at(2), graph(&store, at(2)));
        let said = held.shares_said.borrow().clone();
        assert!(
            said.len() == 1 && said[0].contains(&format!("{} MB a realm", (BUDGETS.index_bytes / 2) >> 20)),
            "two tenant realms served: {said:?}"
        );
        // 10,000 realms arriving one at a time, with no tenants kept apart:
        // the share moves with the realms held, at its steps.
        const REALMS: u32 = 10_000;
        let mut held = Resident::new(4 * REALMS as usize, store.now_ts(), None);
        held.set_budgets(BUDGETS);
        for r in 1..=REALMS {
            drop(held.insert(of(r, 1), graph(&store, of(r, 1))));
        }
        let said = held.shares_said.borrow().len();
        assert!(said <= 300, "10,000 realms arriving said the derived-index share {said} times");
        let last = held.shares_said.borrow().last().cloned().unwrap_or_default();
        let share_mb = held.get(of(1, 1)).expect("realm 1").derived_index_budget() >> 20;
        assert!(
            last.contains(&format!("derived-index share: {share_mb} MB a realm")),
            "the last line said is not the share each realm holds, {share_mb} MB: {last}"
        );
    }

    /// An open past the one cap — no tenants kept apart — that lets go of
    /// another realm's idle graph hands that realm's graphs left their shares
    /// again, as a pass that lets go of graphs does. Realm 1 holds two
    /// graphs, realm 2 opens its second past a cap of three, and realm 1's
    /// least recently used goes: its graph left kept the share of a realm of
    /// two graphs, a quarter of the budgets where its realm's half was its
    /// own, until something else touched it.
    #[test]
    fn an_open_past_the_one_cap_hands_the_realm_it_let_go_of_its_shares_again() {
        let store = Store::new();
        let mut held = Resident::new(3, store.now_ts(), None);
        held.set_budgets(BUDGETS);
        for c in [of(1, 1), of(1, 2), of(2, 1)] {
            assert!(held.insert(c, graph(&store, c)).is_empty(), "the fixture: a graph was let go of under the cap");
        }
        let gone = held.insert(of(2, 2), graph(&store, of(2, 2)));
        assert_eq!(
            gone.iter().map(|g| g.coordinate()).collect::<Vec<_>>(),
            [of(1, 1)],
            "the fixture: realm 2's open did not let go of realm 1's least recently used graph"
        );
        drop(gone);
        let (adj, columns, _) = realm_share(&held, 1);
        assert_eq!(
            (adj, columns),
            (BUDGETS.adj_entries / 2, BUDGETS.column_bytes / 2),
            "realm 1's graph left kept the share of a realm of two graphs after realm 2's open let go of its other"
        );
        assert_eq!(realm_share(&held, 2), realm_share(&held, 1), "two realms held, each its half");
    }

    #[test]
    fn a_row_budget_refusal_names_the_processes_budget_and_never_a_realms_share() {
        // Its statements may hold more than a share the reclaim's tests set.
        let _figures = crate::memory_reclaim::MEMORY_FIGURES_SET.lock().unwrap_or_else(|e| e.into_inner());
        let store = Store::new();
        let mut held = Resident::new(64, store.now_ts(), None);
        held.set_budgets(Budgets {
            rows: Some(100_000),
            ..BUDGETS
        });
        let g = graph(&store, at(1));
        let _ = held.insert(at(1), Arc::clone(&g));
        let run = |q: &str| engram_graph::run_stmt(&g, &engram_cypher::parse_any(q).expect("parse"), BTreeMap::new());
        run("UNWIND range(1, 40) AS i CREATE (:N {v: i})").expect("seed");
        // 2,560,000 rows: past the budget whatever share of it the realm has.
        let refusal = || {
            run("MATCH (a:N), (b:N), (c:N), (d:N) RETURN a.v")
                .expect_err("a four-way product of forty nodes exceeds the budget")
                .to_string()
        };
        let alone = refusal();
        let numbers: Vec<&str> = alone.split(|c: char| !c.is_ascii_digit()).filter(|n| !n.is_empty()).collect();
        assert_eq!(numbers, ["100000"], "the configured budget is the only number the client is told: {alone}");
        // Other realms' graphs open, one at a time: realm 1's share falls to
        // a half, a third, a quarter — and its refusal says none of it.
        for r in 2..=4 {
            let _ = held.insert(at(r), graph(&store, at(r)));
            assert_eq!(g.row_budget(), Some(100_000 / r as usize), "the realm's statements are held to its share");
            assert_eq!(
                refusal(),
                alone,
                "with {r} realms held the refusal changed: a tenant reads off it how many realms the server \
                 holds graphs for"
            );
        }
        // And says nothing when they go.
        for r in 2..=4 {
            assert_eq!(held.forget_realm(Realm(r)).len(), 1);
            assert_eq!(refusal(), alone);
        }
        assert_eq!(g.row_budget(), Some(100_000));
    }

    #[test]
    fn the_lists_one_expression_may_build_do_not_move_with_the_realms_held() {
        // Its statements may hold more than a share the reclaim's tests set.
        let _figures = crate::memory_reclaim::MEMORY_FIGURES_SET.lock().unwrap_or_else(|e| e.into_inner());
        // The list allowance is the configured budget, never a share of it:
        // one evaluation's bound, which must not tell a tenant what else the
        // server holds. Two million rows, so the allowance is above the
        // million-value floor every budget has, and half of it is not.
        let store = Store::new();
        let mut held = Resident::new(64, store.now_ts(), None);
        held.set_budgets(Budgets {
            rows: Some(2_000_000),
            ..BUDGETS
        });
        let g = graph(&store, at(1));
        let _ = held.insert(at(1), Arc::clone(&g));
        let builds = |n: usize| {
            let q = engram_cypher::parse_any(&format!("RETURN size(range(1, {n})) AS n")).expect("parse");
            engram_graph::run_stmt(&g, &q, BTreeMap::new()).map(|r| r.rows)
        };
        let fits = vec![vec![engram_cypher::Value::Int(1_500_000)]];
        assert_eq!(builds(1_500_000).expect("a list within the budget"), fits);
        let refused = builds(2_500_000).expect_err("a list past the budget").to_string();
        // Realm 2's graph opens: realm 1's share of the rows is a million.
        let _ = held.insert(at(2), graph(&store, at(2)));
        assert_eq!(g.row_budget(), Some(1_000_000));
        assert_eq!(
            builds(1_500_000).map_err(|e| e.to_string()),
            Ok(fits),
            "a list realm 1 could build alone was refused once realm 2's graph opened: where its list \
             refusals begin tells a tenant how many realms the server holds graphs for"
        );
        assert_eq!(builds(2_500_000).expect_err("still past the budget").to_string(), refused);
    }

    #[test]
    fn a_dropped_graph_that_committed_is_resumed_and_one_that_did_not_is_not_kept() {
        let store = Store::new();
        let opened = store.now_ts();
        let mut held = Resident::new(0, opened, None);
        // As the resolver opens one: going on from where `held` says.
        let open = |held: &Resident, c: Coordinate| {
            let g = graph(&store, c);
            g.resume_commits(held.resume_from(c));
            g
        };
        let busy = open(&held, at(1));
        busy.create_node(&["N".to_string()], &BTreeMap::new()).expect("a commit");
        let commits = busy.commits();
        assert!(commits.seq > 0 && commits.point > opened);
        drop(held.insert(at(1), busy));
        // Opened after the store's clock moved, and committing nothing.
        let idle = open(&held, at(2));
        drop(held.insert(at(2), idle));
        assert_eq!(held.len(), 0, "a cap of zero holds nothing idle");
        assert_eq!(held.resume_from(at(1)), commits, "the commits it was dropped at");
        assert_eq!(held.resume_from(at(2)), Commits { seq: 0, point: opened });
        assert!(held.was_dropped(at(1)) && !held.was_dropped(at(2)), "only what committed is kept");
    }

    #[test]
    fn a_graph_forgotten_while_it_was_made_ready_is_not_held_and_its_waiters_are_answered() {
        let store = Store::new();
        let mut held = Resident::new(4, store.now_ts(), None);
        let opening = held.begin_opening(at(1));
        assert!(held.opening(at(1)).is_some_and(|o| Arc::ptr_eq(&o, &opening)), "its resolvers find nothing to wait on");
        assert!(held.forget_realm(Realm(1)).is_empty());
        assert!(held.opening(at(1)).is_none(), "a shred left the opening for the next resolver to wait on");
        assert!(!held.end_opening(at(1), &opening), "a graph a shred forgot while it was made ready would be held");
        // What its opener ends with is what its waiters are answered, once.
        let g = graph(&store, at(1));
        opening.publish(Some(Arc::clone(&g)));
        opening.publish(None);
        assert!(opening.wait().is_some_and(|w| Arc::ptr_eq(&w, &g)));
        // One nothing forgot is the opening under way when it ends.
        let opening = held.begin_opening(at(2));
        assert!(held.end_opening(at(2), &opening));
        assert!(held.opening(at(2)).is_none());
    }

    #[test]
    fn a_refused_graph_is_refused_again_for_its_interval_and_no_longer() {
        let mut held = Resident::new(4, 0, None);
        let t = std::time::Instant::now();
        held.note_refused(at(1), t);
        assert!(held.refused_lately(at(1), t + Duration::from_millis(10), RETRY_REFUSED_AFTER));
        assert!(!held.refused_lately(at(2), t, RETRY_REFUSED_AFTER), "another coordinate is refused with it");
        assert!(!held.refused_lately(at(1), t + RETRY_REFUSED_AFTER, RETRY_REFUSED_AFTER));
        assert!(held.refused.is_empty(), "a lapsed refusal is kept");
        // And a graph held is no longer refused.
        held.note_refused(at(3), t);
        drop(held.insert(at(3), graph(&Store::new(), at(3))));
        assert!(!held.refused_lately(at(3), t, RETRY_REFUSED_AFTER));
    }

    #[test]
    fn an_opening_counts_the_resolvers_waiting_on_it_until_its_opener_answers() {
        let mut held = Resident::new(4, 0, None);
        assert_eq!(held.waiting_on(at(1)), 0, "a graph not being made ready");
        let opening = held.begin_opening(at(1));
        assert_eq!(held.waiting_on(at(1)), 0, "an opening nobody waits on");
        std::thread::scope(|s| {
            let waiter = s.spawn(|| opening.wait());
            while held.waiting_on(at(1)) == 0 {
                assert!(!waiter.is_finished(), "a waiter was answered before its opener was");
                std::thread::yield_now();
            }
            assert_eq!(held.waiting_on(at(2)), 0, "another coordinate's resolvers wait on it");
            opening.publish(None);
            assert!(waiter.join().expect("the waiter").is_none(), "the opener's refusal");
        });
        assert_eq!(held.waiting_on(at(1)), 0, "a waiter answered is still counted");
        assert!(held.end_opening(at(1), &opening));
    }

    /// A realm's refresh pass held every graph of the realm it listed for
    /// the whole pass, and [`Resident::insert`] lets go only of a graph
    /// nothing else holds: a realm that opened a namespace during its pass
    /// kept every graph the pass held, and passes back to back, each listing
    /// what the last kept, let its graphs grow to every namespace it named
    /// (L-1064). Here each graph's pass, as it begins, sees the realm's
    /// session open its next namespace, run, and let go; and the realm's
    /// passes run back to back as the server's maintenance pool runs them
    /// (`refresh_work_held`).
    #[test]
    fn a_realm_cycling_namespaces_during_back_to_back_maintenance_passes_stays_within_its_share_and_one() {
        use std::sync::atomic::AtomicU32;
        let store = Store::new();
        // Two tenants' realms served, room for four idle graphs: two each.
        let holder: crate::GraphCache =
            Arc::new(Mutex::new(Resident::new(4, store.now_ts(), Some(RealmsServed::new(2)))));
        let share = 2usize;
        let next = Arc::new(AtomicU32::new(1));
        let most = Arc::new(AtomicUsize::new(0));
        // Realm 1's graphs held now.
        fn realm_ones(holder: &crate::GraphCache) -> Vec<Arc<Graph>> {
            let all = holder.lock().unwrap_or_else(|e| e.into_inner()).graphs();
            all.into_iter().filter(|g| g.realm() == Realm(1)).collect()
        }
        // The realm's session opens its next namespace, runs, and lets go.
        let open = {
            let (holder, store, next, most) = (Arc::clone(&holder), store.clone(), Arc::clone(&next), Arc::clone(&most));
            Arc::new(move || {
                let at = (Realm(1), Namespace(next.fetch_add(1, Ordering::SeqCst)));
                let g = graph(&store, at);
                let gone = holder.lock().unwrap_or_else(|e| e.into_inner()).insert(at, Arc::clone(&g));
                drop(gone);
                most.fetch_max(realm_ones(&holder).len(), Ordering::SeqCst);
                drop(g);
            })
        };
        for _ in 0..share {
            open();
        }
        for pass in 0..4 {
            let listed = realm_ones(&holder);
            for g in &listed {
                let open = Arc::clone(&open);
                g.set_refresh_hook_for_test(Some(Arc::new(move |_: &Graph, report: Option<&engram_graph::RefreshReport>| {
                    if report.is_none() {
                        open();
                    }
                })));
            }
            let graphs = listed.iter().map(Arc::downgrade).collect();
            drop(listed);
            // The realm's pass, as the maintenance pool runs it.
            let job = crate::RefreshJob { graphs, realms: 2, allowance: true, handed: None };
            drop(crate::refresh_work_held(&holder, Realm(1), job, pass));
            let held = realm_ones(&holder);
            for g in &held {
                g.set_refresh_hook_for_test(None);
            }
            assert!(
                held.len() <= share + 1,
                "pass {pass}: realm 1 holds {} graphs once its pass let go, past its share of {share} and the one \
                 its last open counted in use",
                held.len()
            );
        }
        // During a pass: its share, the graph its session had open, and the
        // one the pass was working on.
        let most = most.load(Ordering::SeqCst);
        assert!(most <= share + 2, "realm 1 held {most} graphs during a pass");
    }

    /// The realms of `held`, each with how many graphs it holds.
    fn per_realm(held: &Resident) -> BTreeMap<u32, usize> {
        let mut n = BTreeMap::new();
        for (r, _) in held.graphs.keys() {
            *n.entry(r.0).or_default() += 1;
        }
        n
    }

    /// A trim with no realm, which the maintenance passes and the range-fold
    /// and adjacency threads' polls ask for under the holder's lock, looks
    /// at the realms an open left past their share for want of idle graphs:
    /// each is back at its share once its graphs in use are let go of, and a
    /// realm at its share is never looked at. Once more realms are served,
    /// every realm is looked at again, since each one's share fell.
    #[test]
    fn a_trim_with_no_realm_lets_go_of_what_opens_left_past_the_shares() {
        let store = Store::new();
        let served = RealmsServed::new(2);
        // Room for four idle graphs: two each.
        let mut held = Resident::new(4, store.now_ts(), Some(Arc::clone(&served)));
        assert!(held.trim(None).is_empty(), "nothing held");
        // Realm 1 opens three namespaces, each still in use when the next
        // opens; realm 2 opens two, one at a time.
        let in_use: Vec<Arc<Graph>> = (1..=3)
            .map(|ns| {
                let g = graph(&store, of(1, ns));
                assert!(held.insert(of(1, ns), Arc::clone(&g)).is_empty(), "nothing idle to let go of");
                g
            })
            .collect();
        for ns in 1..=2 {
            assert!(held.insert(of(2, ns), graph(&store, of(2, ns))).is_empty());
        }
        assert_eq!(held.past_share, [Realm(1)].into_iter().collect(), "realm 1 is left past its share");
        // Still in use: nothing is let go of, and realm 1 is looked at again.
        assert!(held.trim(None).is_empty());
        assert_eq!(held.past_share.len(), 1);
        drop(in_use);
        let gone = held.trim(None);
        assert_eq!(gone.iter().map(|g| g.realm()).collect::<Vec<_>>(), vec![Realm(1)], "realm 1's oldest goes");
        assert_eq!(per_realm(&held), [(1, 2), (2, 2)].into_iter().collect());
        assert!(held.past_share.is_empty(), "realm 1 is back at its share");
        assert!(held.trim(None).is_empty());
        // Four realms served: a share of one each, and both realms are past
        // it, though no open of theirs left them so.
        served.set(4);
        let gone = held.trim(None);
        assert_eq!(gone.len(), 2, "each realm let go of its oldest");
        assert_eq!(per_realm(&held), [(1, 1), (2, 1)].into_iter().collect());
        assert!(held.trim(None).is_empty());
    }

    /// And with one cap for every realm, as a server without tenants kept
    /// apart holds them.
    #[test]
    fn a_trim_with_no_realm_lets_go_of_what_opens_left_past_the_one_cap() {
        let store = Store::new();
        let mut held = Resident::new(2, store.now_ts(), None);
        let in_use: Vec<Arc<Graph>> = (1..=3)
            .map(|r| {
                let g = graph(&store, at(r));
                assert!(held.insert(at(r), Arc::clone(&g)).is_empty());
                g
            })
            .collect();
        assert!(held.trim(None).is_empty(), "every graph is in use");
        drop(in_use);
        assert_eq!(held.trim(None).len(), 1, "the one past the cap goes");
        assert_eq!(held.len(), 2);
        assert!(held.past_share.is_empty());
    }

    /// What a trim with no realm holds the holder's lock for, with
    /// thousands of tenants (L-1064's review): the walk of every realm held,
    /// as it was, against the realms left past their share, as it is — none
    /// here, and one. Each of `REALMS` realms served holds two graphs, its
    /// share. A measurement, not a gate: `cargo test --release -p
    /// engram-server --lib -- --ignored --nocapture what_a_trim_holds_the_holders_lock_for`.
    #[test]
    #[ignore]
    fn what_a_trim_holds_the_holders_lock_for() {
        const TRIMS: u32 = 200;
        for realms in [1_000u32, 10_000] {
            let store = Store::new();
            let served = RealmsServed::new(realms as usize);
            let mut held = Resident::new(2 * realms as usize, store.now_ts(), Some(served));
            for r in 1..=realms {
                for ns in 1..=2 {
                    drop(held.insert(of(r, ns), graph(&store, of(r, ns))));
                }
            }
            assert!(held.trim(None).is_empty(), "the first looks at every realm");
            let every: Vec<Realm> = (1..=realms).map(Realm).collect();
            let time = |held: &mut Resident, walk_every: bool| {
                let t = std::time::Instant::now();
                for _ in 0..TRIMS {
                    let gone = if walk_every {
                        every.iter().flat_map(|r| held.trim(Some(*r))).collect()
                    } else {
                        held.trim(None)
                    };
                    assert!(gone.is_empty());
                }
                t.elapsed().as_nanos() as f64 / f64::from(TRIMS) / 1_000.0
            };
            let every_realm = time(&mut held, true);
            let none_past = time(&mut held, false);
            // One realm holding a third graph, in use.
            let busy = graph(&store, of(1, 3));
            drop(held.insert(of(1, 3), Arc::clone(&busy)));
            let one_past = time(&mut held, false);
            drop(busy);
            eprintln!(
                "[L-1064] {realms} realms of 2 graphs: a trim held the holder's lock {every_realm:.1} us walking every \
                 realm (before), {none_past:.2} us with none past its share, {one_past:.2} us with one"
            );
        }
    }
}
