//! Reading another namespace (security milestone §7: F1 and F2).
//!
//! A statement runs against ONE graph — one `(realm, namespace)` — and ids are
//! per namespace: node 12 of a tenant and node 12 of a shared corpus are two
//! different nodes. A statement reads another namespace only through
//! `USE NAMESPACE n`, as its own first clause or a `CALL` body's:
//!
//! ```text
//! MATCH (p:Islet)
//! CALL (p) { USE NAMESPACE 5 MATCH (d:Caraway {code: p.drug}) RETURN d }
//! RETURN p.name, d.name
//! ```
//!
//! **F1 — the reference.** A node or relationship the other namespace returns
//! is wrapped at this boundary as a [`Value::Peer`], which names its source.
//! `Value::Node` itself is untouched (owner decision (d), option 2): the
//! single-namespace path is the code that shipped, and a peer is a different
//! value that nothing on that path constructs. A peer compares equal only to a
//! peer of the same source and id, never to a local node — which is the §2.6
//! equality bug this closes — and goes out on the wire with an element id that
//! names its namespace, `n:<ns>:<id>`. Those of a namespace are minted in one
//! place, `mint` (what `db.schema.visualization()` makes up is a peer of no
//! namespace, `engram_cypher::made_up`), and are read, never resolved: a
//! peer's properties are the ones its
//! own namespace materialised, and anything that would need its graph —
//! matching or traversing from it, writing it, `id()` of it — is refused by
//! name before the statement runs (`check`), never evaluated against the
//! graph where its id means something else. Traversal across namespaces is F3,
//! and out of scope.
//!
//! **F2 — the read.** The session decides which namespaces a statement may
//! read and hands them in as a [`Federation`]: the view, and for each source
//! its graph and the session's column grants there. The session resolves each
//! source through `TenantSession::source` — a system corpus is read under the
//! system realm, a tenant's own namespaces under its realm, anything else is
//! refused — and authorizes it separately, so a read is authorized per source.
//! The engine refuses a namespace it was not handed, a read that writes, a
//! source reached from inside another source, and an entity of this namespace
//! passed into another. A source's encrypted columns are checked against its
//! own catalogue, under the grants the session holds THERE, and opened with
//! keys of the view's realms only.
//!
//! **The single-namespace path.** A statement with no `USE` of another
//! namespace never reaches this module past one walk of its clauses that
//! allocates nothing. `a_single_namespace_query_never_takes_the_federation_path`
//! holds it to that: the same answers and the same trace digest with a view
//! installed as without, and no peer minted.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use engram_cypher::stmt::{
    Clause, MatchPaths, PathPattern, Projection, Query, RemoveItem, SetItem, SingleQuery, SubqueryBody,
};
use engram_cypher::{Expr, Value};
use engram_key::{Namespace, Realm};
use engram_observe::{Canary, Gate, Registration, Subsystem, counted, crash_point, sometimes};

use crate::Graph;
use crate::columns::{ColumnGrants, ColumnReport};
use crate::interp::{QueryResult, Row, RunError};

// ─── The reference ──────────────────────────────────────────────────────────

/// Where an entity read from another namespace came from, and which it is
/// there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PeerRef {
    /// The source's realm.
    pub realm: Realm,
    /// The source's namespace.
    pub ns: Namespace,
    /// Its id in that namespace.
    pub id: u64,
    /// A relationship, not a node.
    pub relationship: bool,
}

impl PeerRef {
    /// The reference a peer carries; `None` for any other value.
    pub fn of(v: &Value) -> Option<PeerRef> {
        let Value::Peer { realm, ns, value } = v else {
            return None;
        };
        let (id, relationship) = match value.as_ref() {
            Value::Node { id, .. } => (*id, false),
            Value::Rel { id, .. } => (*id, true),
            _ => return None,
        };
        Some(PeerRef {
            realm: Realm(*realm),
            ns: Namespace(*ns),
            id,
            relationship,
        })
    }
}

/// Wrap every node and relationship in `v`, at any depth, as read from
/// `(realm, ns)`. The one place a peer of a namespace is made; one that is in no
/// graph already names where it is from, and stays what it is.
pub(crate) fn mint(realm: Realm, ns: Namespace, v: Value) -> Value {
    match v {
        Value::Node { .. } | Value::Rel { .. } => {
            counted!("federation.peer_ref minted");
            Value::Peer {
                realm: realm.0,
                ns: ns.0,
                value: Box::new(v),
            }
        }
        Value::List(items) => Value::List(Arc::new(
            Arc::unwrap_or_clone(items).into_iter().map(|x| mint(realm, ns, x)).collect(),
        )),
        Value::Path(items) => Value::Path(Arc::new(
            Arc::unwrap_or_clone(items).into_iter().map(|x| mint(realm, ns, x)).collect(),
        )),
        Value::Map(m) => Value::Map(m.into_iter().map(|(k, x)| (k, mint(realm, ns, x))).collect()),
        other => other,
    }
}

/// Whether `v` holds a node, relationship, path or peer anywhere.
pub(crate) fn carries_entity(v: &Value) -> bool {
    match v {
        Value::Node { .. } | Value::Rel { .. } | Value::Path(_) | Value::Peer { .. } => true,
        Value::List(items) => items.iter().any(carries_entity),
        Value::Map(m) => m.values().any(carries_entity),
        _ => false,
    }
}

// ─── The view ───────────────────────────────────────────────────────────────

/// What a statement may read. A view with ONE source is its own variant,
/// not a one-element list, so the single-namespace case has no loop, no
/// per-row branch and no allocation the pre-federation code lacked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FederationView {
    /// The statement's own graph, and nothing else.
    Local(Realm, Namespace),
    /// The statement's graph and the other namespaces it may read.
    Overlay {
        /// The statement's own graph.
        primary: (Realm, Namespace),
        /// The others.
        system: Box<[(Realm, Namespace)]>,
    },
}

impl FederationView {
    /// The statement's own coordinate.
    pub fn primary(&self) -> (Realm, Namespace) {
        match self {
            FederationView::Local(r, n) => (*r, *n),
            FederationView::Overlay { primary, .. } => *primary,
        }
    }

    /// Whether the view names `(realm, ns)`.
    pub fn admits(&self, realm: Realm, ns: Namespace) -> bool {
        match self {
            FederationView::Local(r, n) => (*r, *n) == (realm, ns),
            FederationView::Overlay { primary, system } => {
                *primary == (realm, ns) || system.contains(&(realm, ns))
            }
        }
    }

    /// Every realm the view names — the realms whose keys a read under it may
    /// open.
    pub fn realms(&self) -> Vec<Realm> {
        let mut out = vec![self.primary().0];
        if let FederationView::Overlay { system, .. } = self {
            for (r, _) in system.iter() {
                if !out.contains(r) {
                    out.push(*r);
                }
            }
        }
        out
    }
}

/// One namespace a statement may read besides its own.
pub struct Source {
    graph: Arc<Graph>,
    grants: ColumnGrants,
    scope: Option<Arc<crate::access::AccessScope>>,
}

impl Source {
    /// `graph`, read under the session's column `grants` there.
    pub fn new(graph: Arc<Graph>, grants: ColumnGrants) -> Source {
        Source {
            graph,
            grants,
            scope: None,
        }
    }

    /// Read under the session's access `scope` there — its own labels,
    /// relationship types and properties, never the statement's graph's.
    pub fn with_scope(mut self, scope: Option<Arc<crate::access::AccessScope>>) -> Source {
        self.scope = scope;
        self
    }
}

/// A body prepared for its source once per statement: the arm without its
/// leading `USE` — so the source's planners see an ordinary query, which they
/// would otherwise decline for a clause they do not know — rewritten if the
/// column check rewrote it, and the parameters it runs with.
type Checked = Arc<(Box<SingleQuery>, BTreeMap<String, Value>)>;

/// One body kept for the statement ([`Federation`]'s `checked`): its source's
/// namespace, the arm as it is written, the parameters it was asked with, and
/// the body prepared from them.
type KeptBody = (u32, SingleQuery, BTreeMap<String, Value>, Checked);

/// What one statement may read: its view, and each other namespace's graph
/// and grants. Built by the session, per statement, after it has authorized
/// every source.
pub struct Federation {
    view: FederationView,
    sources: BTreeMap<u32, Source>,
    reports: Mutex<BTreeMap<(Realm, Namespace), ColumnReport>>,
    /// Bodies prepared for their source, for the statement: by namespace,
    /// by what the arm SAYS and by the values of the parameters it runs
    /// with (ledger L-2428). An arm's address was no identity: a UNION's
    /// arms and a CALL body's invocations run on copies freed as each
    /// returns, so one arm could be handed another's prepared body. A
    /// prepared body is a function of these and of the source's grants,
    /// which are the statement's. One is kept per namespace and arm, the
    /// last prepared: the statement's arms bound them, where the values an
    /// arm is asked under (one set per row, for a body asked per row) do
    /// not.
    checked: Mutex<Vec<KeptBody>>,
    /// The values the statement's `SEARCH` looked up through a blind index,
    /// in its own graph and every source together (remediation plan M24):
    /// the bound on them is the statement's, and each source's body is
    /// checked, and each statement nested in one run, under a column reader
    /// of its own, whose count would start again at nothing.
    searched: AtomicU64,
}

impl Federation {
    /// A statement's federation. Refuses a source the view does not name.
    pub fn new(view: FederationView, sources: Vec<Source>) -> Result<Federation, String> {
        let mut by_ns = BTreeMap::new();
        for s in sources {
            let (r, n) = (s.graph.realm(), s.graph.namespace());
            if !view.admits(r, n) {
                return Err(format!("{}/{} is not in the view", r.0, n.0));
            }
            by_ns.insert(n.0, s);
        }
        Ok(Federation {
            view,
            sources: by_ns,
            reports: Mutex::new(BTreeMap::new()),
            checked: Mutex::new(Vec::new()),
            searched: AtomicU64::new(0),
        })
    }

    /// The view.
    pub fn view(&self) -> &FederationView {
        &self.view
    }

    /// The column catalogue of the source in namespace `ns`, for the audit
    /// trail's `AUDIT READS`.
    pub fn source_catalog(&self, ns: Namespace) -> Option<crate::columns::ColumnCatalog> {
        self.sources.get(&ns.0).map(|s| s.graph.column_catalog())
    }

    /// What the statement decrypted in each source, for the audit trail —
    /// taken, so a second call answers nothing.
    pub fn take_reports(&self) -> BTreeMap<(Realm, Namespace), ColumnReport> {
        std::mem::take(&mut *self.reports.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

thread_local! {
    /// The running statement's federation, if it reads beyond its graph.
    static FEDERATION: RefCell<Option<Arc<Federation>>> = const { RefCell::new(None) };
    /// Whether this thread is running a source's body right now.
    static INSIDE: Cell<bool> = const { Cell::new(false) };
}

/// Run `f` as a statement that may read `fed`'s sources — `None` for one
/// that reads only its own graph. The previous federation is restored however
/// `f` ends, unwinding included, so a statement never inherits another's.
pub fn with_federation<R>(fed: Option<Arc<Federation>>, f: impl FnOnce() -> R) -> R {
    struct Restore(Option<Option<Arc<Federation>>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            if let Some(prev) = self.0.take() {
                FEDERATION.with(|c| *c.borrow_mut() = prev);
            }
        }
    }
    let prev = FEDERATION.with(|c| c.replace(fed));
    let _restore = Restore(Some(prev));
    f()
}

/// The realm of the statement this thread runs, when that statement reads
/// beyond its own graph: its view's primary. `None` for one that reads only
/// its own graph, whose realm is that graph's.
///
/// A body reading another namespace runs ON that namespace's graph, so the
/// graph's realm is the source's (realm 0, for a shared corpus), not the
/// caller's. Whatever a statement is charged for is charged to this.
pub(crate) fn primary_realm() -> Option<Realm> {
    FEDERATION.with(|c| c.borrow().as_ref().map(|f| f.view.primary().0))
}

/// The namespaces a statement on `(realm, ns)` was handed to read, besides
/// its own: its federation's, when one is installed for that coordinate —
/// what the statement's key view names as read-only sources when the engine
/// builds the view itself (`statement_view`). Empty otherwise.
pub(crate) fn installed_sources(realm: Realm, ns: Namespace) -> Vec<(Realm, Namespace)> {
    FEDERATION.with(|c| match c.borrow().as_ref() {
        Some(f) if f.view.primary() == (realm, ns) => match &f.view {
            FederationView::Overlay { system, .. } => system.to_vec(),
            FederationView::Local(..) => Vec::new(),
        },
        _ => Vec::new(),
    })
}

/// Count `n` more values the statement on this thread looks up through a
/// blind index, and answer how many it has looked up in all — when the
/// statement reads beyond its graph, whose count spans every graph it reads.
/// `None` for one that reads only its own graph: its column reader counts.
pub(crate) fn count_searched(n: u64) -> Option<u64> {
    FEDERATION.with(|c| {
        c.borrow()
            .as_ref()
            .map(|f| f.searched.fetch_add(n, Ordering::Relaxed).saturating_add(n))
    })
}

/// Which of its view's namespaces a statement reads, as the column check
/// holds what one returns (remediation plan M24): [`namespaces_read`].
pub(crate) enum NamespacesRead {
    /// No view is installed for the statement's graph: the single-namespace
    /// path.
    None,
    /// Every namespace of the view: the statement runs one that the check
    /// cannot read before it runs (`engram.snapshot.run`), which may read any
    /// of them, or the A/B's arm asks for every one
    /// ([`crate::columns::set_federated_check_holds_every_source`]).
    Every,
    /// Those its `USE` clauses name, at any depth.
    Named(BTreeSet<u32>),
}

impl NamespacesRead {
    fn reads(&self, ns: u32) -> bool {
        match self {
            NamespacesRead::None => false,
            NamespacesRead::Every => true,
            NamespacesRead::Named(named) => named.contains(&ns),
        }
    }
}

/// Which namespaces of the view installed for `graph` the statement `query`
/// reads ([`NamespacesRead`]). The view the server installs holds only the
/// namespaces a statement names; one the engine's caller installs may hold
/// many more, and the column check built a space for every one of them on
/// every statement, at about 0.12-0.2 µs a source (the R3 close's RP11
/// measurement): it is built for those the statement reads.
pub(crate) fn namespaces_read(graph: &Graph, query: &engram_cypher::stmt::Query) -> NamespacesRead {
    let installed = FEDERATION.with(|c| c.borrow().as_ref().is_some_and(|f| f.view.primary() == (graph.realm(), graph.namespace())));
    if !installed {
        return NamespacesRead::None;
    }
    if crate::columns::federated_check_holds_every_source() || query.effects().procedures.contains("engram.snapshot.run") {
        return NamespacesRead::Every;
    }
    NamespacesRead::Named(query.namespaces_used())
}

/// Whether the statement on this thread, `graph`'s own, reads a namespace
/// that has encrypted columns, of those `read` names — asked without copying
/// anything, so a read of namespaces that encrypt nothing costs the column
/// check nothing.
pub(crate) fn reads_encrypted_sources(graph: &Graph, read: &NamespacesRead) -> bool {
    FEDERATION.with(|c| match c.borrow().as_ref() {
        Some(f) if f.view.primary() == (graph.realm(), graph.namespace()) => f
            .sources
            .iter()
            .any(|(ns, s)| *ns != graph.namespace().0 && read.reads(*ns) && !s.graph.columns.load().is_empty()),
        _ => false,
    })
}

/// The namespaces the statement on this thread reads besides `graph`'s own,
/// of those `read` names, when `graph` is the statement's own: each with its
/// graph and the session's column grants there — what the column check holds
/// a read of what one returned to (remediation plan M24). Empty otherwise,
/// and on the single-namespace path, where no federation is installed.
pub(crate) fn sources_of(graph: &Graph, read: &NamespacesRead) -> Vec<(u32, Arc<Graph>, ColumnGrants)> {
    FEDERATION.with(|c| match c.borrow().as_ref() {
        Some(f) if f.view.primary() == (graph.realm(), graph.namespace()) => f
            .sources
            .iter()
            .filter(|(ns, _)| **ns != graph.namespace().0 && read.reads(**ns))
            .map(|(ns, s)| (*ns, Arc::clone(&s.graph), s.grants.clone()))
            .collect(),
        _ => Vec::new(),
    })
}

/// The graph namespace `ns` is read from by the statement on this thread,
/// and the session's access scope there, when `graph` is the statement's own
/// and `ns` one of its sources: where a planner hint under `USE NAMESPACE
/// ns` is looked up ([`Graph::index_hint_unserved`]), as the arm it is in
/// runs ([`run_arm`]). `None` otherwise: no federation, or a namespace not
/// open to the statement, which its arm refuses by name as it runs.
pub(crate) fn source_for_hints(graph: &Graph, ns: u32) -> Option<(Arc<Graph>, Option<Arc<crate::access::AccessScope>>)> {
    FEDERATION.with(|c| match c.borrow().as_ref() {
        Some(f) if f.view.primary() == (graph.realm(), graph.namespace()) => f
            .sources
            .get(&ns)
            .filter(|s| f.view.admits(s.graph.realm(), s.graph.namespace()))
            .map(|s| (Arc::clone(&s.graph), s.scope.clone())),
        _ => None,
    })
}

/// Whether a federation is installed on this thread — the check the crash
/// point's test makes after an unwind.
pub fn federation_installed() -> bool {
    FEDERATION.with(|c| c.borrow().is_some()) || INSIDE.with(Cell::get)
}

struct Inside;

impl Inside {
    fn enter() -> Inside {
        INSIDE.with(|c| c.set(true));
        Inside
    }
}

impl Drop for Inside {
    fn drop(&mut self) {
        INSIDE.with(|c| c.set(false));
    }
}

// ─── Recognising a read of another namespace ────────────────────────────────

/// The namespace `q` reads, when it is not `graph`'s.
pub(crate) fn elsewhere(graph: &Graph, q: &SingleQuery) -> Option<u32> {
    match q.clauses.first() {
        Some(Clause::Use { namespace }) if *namespace != graph.namespace().0 => Some(*namespace),
        _ => None,
    }
}

/// Whether any arm of `q` reads another namespace.
pub(crate) fn query_elsewhere(graph: &Graph, q: &Query) -> bool {
    arms(q).iter().any(|a| elsewhere(graph, a).is_some())
}

/// Whether `q` reads another namespace anywhere — an arm, or a `CALL` body at
/// any depth. Allocates nothing: the single-namespace path's only cost here.
pub(crate) fn mentions_elsewhere(graph: &Graph, q: &Query) -> bool {
    arms(q).iter().any(|a| {
        elsewhere(graph, a).is_some()
            || a.clauses.iter().any(|c| match c {
                Clause::CallSubquery { query, .. } => mentions_elsewhere(graph, query),
                _ => false,
            })
    })
}

/// Whether any arm of `q` begins `USE NAMESPACE`, whichever it names — for a
/// planner that has no graph to compare with.
pub(crate) fn begins_with_use(q: &Query) -> bool {
    arms(q).iter().any(|a| matches!(a.clauses.first(), Some(Clause::Use { .. })))
}

fn arms(q: &Query) -> &[SingleQuery] {
    match q {
        Query::Single(s) => std::slice::from_ref(s),
        Query::Union { arms, .. } => arms,
    }
}

fn refused(message: String) -> RunError {
    RunError::Forbidden(message)
}

// ─── Running a read of another namespace ────────────────────────────────────

/// Run `arm` — which begins `USE NAMESPACE ns` — on its source, seeded with
/// `seeds`, and return its rows with every entity minted as a peer.
pub(crate) fn run_arm(
    graph: &Graph,
    ns: u32,
    arm: &SingleQuery,
    params: &BTreeMap<String, Value>,
    seeds: Vec<Row>,
) -> Result<QueryResult, RunError> {
    let Some(fed) = FEDERATION.with(|c| c.borrow().clone()) else {
        sometimes!("federation.a read of a namespace outside the view was refused", true);
        return Err(refused(format!(
            "this statement reads its own namespace only: namespace {ns} is not open to it"
        )));
    };
    if INSIDE.with(Cell::get) {
        return Err(refused(format!(
            "a read of another namespace reads no third: namespace {ns} is named inside one"
        )));
    }
    let Some(src) = fed.sources.get(&ns) else {
        sometimes!("federation.a read of a namespace outside the view was refused", true);
        return Err(refused(format!(
            "namespace {ns} is not open to this statement"
        )));
    };
    let (realm, sns) = (src.graph.realm(), src.graph.namespace());
    // Built only through `Federation::new`, which checked it; the check is
    // repeated because this is the one place a source is read.
    if !fed.view.admits(realm, sns) || fed.view.primary() != (graph.realm(), graph.namespace()) {
        sometimes!("federation.a read of a namespace outside the view was refused", true);
        return Err(refused(format!("namespace {ns} is not open to this statement")));
    }
    if arm.may_write() {
        return Err(refused(format!(
            "a read of namespace {ns} does not write it: its body may not create, set, remove, \
             delete or merge"
        )));
    }
    // The source's graph answers to the statement's key view as the
    // statement's own graph does (`statement_view::run_under`): the body runs
    // on it directly, and a graph serves what its caches already hold without
    // a store read, so the store's own check never sees that plaintext. A
    // federation that hands the statement a namespace its view does not name
    // — a routing fault between the two (remediation plan NEW-2) — is refused
    // here, by name, before the body runs.
    if let Some(view) = engram_store::current_key_view() {
        let (sr, sn) = src.graph.coordinate();
        if !view.admits(sr, sn) {
            sometimes!("federation.a source outside the statement's key view was refused", true);
            return Err(RunError::Graph(crate::GraphError::Store(engram_store::StoreError::OutsideView {
                realm: sr,
                namespace: sn,
                write: false,
            })));
        }
    }
    sometimes!("federation.a statement read another namespace", true);
    counted!("federation.sources read");
    // The source is read under the session's scope THERE, and the body held
    // to it, never to the statement's own graph's.
    let mut report = ColumnReport::default();
    let result = crate::access::with_access(src.scope.clone(), || {
        // The statement's parameters too: a node value names an id in
        // whichever namespace reads it, and the scope here may hide it.
        crate::access::hold_params(params)?;
        let checked = checked_body(&fed, ns, &src.graph, arm, params)?;
        let body: &SingleQuery = &checked.0;
        let params = &checked.1;
        let _inside = Inside::enter();
        let realms = fed.view.realms();
        src.graph
            .with_columns_in(&src.grants, Some(&realms), &mut report, || {
                crate::interp::run_single(&src.graph, body, params, seeds)
            })
            .map_err(RunError::Graph)
    });
    // Before its failure is answered with: what it read there it has read.
    if !report.decrypted.is_empty() {
        fed.reports.lock().unwrap_or_else(|e| e.into_inner()).entry((realm, sns)).or_default().add(report);
    }
    let mut result = result??;
    // Read, not yet returned: a crash here must leave no row half-minted and
    // nothing of the source installed on this thread.
    crash_point("federation.between_reading_a_source_and_returning_it");
    for row in &mut result.rows {
        for v in row.iter_mut() {
            let taken = std::mem::replace(v, Value::Null);
            *v = mint(realm, sns, taken);
        }
    }
    Ok(result)
}

/// `arm` checked against its source's encrypted columns under the session's
/// grants there — once per statement, and kept for it.
fn checked_body(
    fed: &Federation,
    ns: u32,
    src: &Graph,
    arm: &SingleQuery,
    params: &BTreeMap<String, Value>,
) -> Result<Checked, RunError> {
    let held = |kept: &[KeptBody]| {
        kept.iter()
            .find(|(n, a, p, _)| *n == ns && a == arm && crate::site::same_params(p, params))
            .map(|(_, _, _, c)| Arc::clone(c))
    };
    if let Some(c) = held(&fed.checked.lock().unwrap_or_else(|e| e.into_inner())) {
        return Ok(c);
    }
    let src_grants = &fed.sources[&ns].grants;
    let mut p = params.clone();
    let realms = fed.view.realms();
    let body = crate::access::enforce_single(
        src,
        SingleQuery {
            clauses: arm.clauses.iter().skip(1).cloned().collect(),
        },
    )?;
    let rewritten = src
        .with_columns_in(src_grants, Some(&realms), &mut ColumnReport::default(), || {
            crate::columns::check_single(src, &body, &mut p)
        })
        .map_err(RunError::Graph)?;
    let c: Checked = Arc::new((Box::new(rewritten?.unwrap_or(body)), p));
    let mut kept = fed.checked.lock().unwrap_or_else(|e| e.into_inner());
    // Another worker may have prepared it meanwhile: one entry is kept.
    if let Some(c) = held(&kept) {
        return Ok(c);
    }
    // One per namespace and arm: under other values, this one replaces it.
    match kept.iter_mut().find(|(n, a, _, _)| *n == ns && a == arm) {
        Some(entry) => {
            entry.2 = params.clone();
            entry.3 = Arc::clone(&c);
        }
        None => kept.push((ns, arm.clone(), params.clone(), Arc::clone(&c))),
    }
    Ok(c)
}

/// A `CALL` whose body reads another namespace, over the outer `rows`. Each
/// arm that reads elsewhere is seeded with what the call imports — the scoped
/// list, or the variables the body's leading `WITH` names — and nothing else;
/// an arm of this namespace runs as a `CALL` body always has.
pub(crate) fn call(
    graph: &Graph,
    query: &Query,
    imports: &[String],
    optional: bool,
    params: &BTreeMap<String, Value>,
    rows: Vec<Row>,
) -> Result<Vec<Row>, RunError> {
    if INSIDE.with(Cell::get) {
        return Err(refused(
            "a read of another namespace reads no third: a CALL inside one names another namespace"
                .into(),
        ));
    }
    let (all, arms) = match query {
        Query::Single(s) => (true, std::slice::from_ref(s)),
        Query::Union { all, arms } => (*all, arms.as_slice()),
    };
    let mut out = Vec::new();
    for mut row in rows {
        let mut columns: Option<Vec<String>> = None;
        let mut sub_rows: Vec<Vec<Value>> = Vec::new();
        for arm in arms {
            let r = match elsewhere(graph, arm) {
                Some(ns) => {
                    let seed = seed_for(&row, arm, imports, ns)?;
                    run_arm(graph, ns, arm, params, vec![seed])?
                }
                None => crate::interp::run_single(graph, arm, params, vec![row.clone()])?,
            };
            match &columns {
                None => columns = Some(r.columns),
                Some(c) if *c != r.columns => {
                    return Err(RunError::Semantic(format!(
                        "UNION arms must project the same columns: {:?} vs {:?}",
                        c, r.columns
                    )));
                }
                Some(_) => {}
            }
            sub_rows.extend(r.rows);
        }
        if !all {
            let mut nonce = 0u64;
            let mut seen = BTreeSet::new();
            sub_rows.retain(|r| seen.insert(crate::interp::agg_key_of(r, &mut nonce)));
        }
        let columns = columns.unwrap_or_default();
        if optional && sub_rows.is_empty() {
            crate::interp::row_with_nulls_for(&mut row, &columns, query);
            out.push(row);
            continue;
        }
        if columns.is_empty() {
            out.push(row);
            continue;
        }
        for sub in sub_rows {
            let mut r = row.clone();
            for (c, v) in columns.iter().zip(sub) {
                r.insert(c.clone(), v);
            }
            out.push(r);
        }
    }
    Ok(out)
}

/// What a body reading namespace `ns` is seeded with: the imported variables,
/// none of which may carry an entity of this namespace.
fn seed_for(row: &Row, arm: &SingleQuery, imports: &[String], ns: u32) -> Result<Row, RunError> {
    let names: Vec<String> = if imports.iter().any(|i| i == "*") {
        row.iter().map(|(k, _)| k.clone()).collect()
    } else if !imports.is_empty() {
        imports.to_vec()
    } else {
        // The classic form imports through a leading WITH of bare variables.
        match arm.clauses.get(1) {
            Some(Clause::With { proj, .. }) => proj
                .items
                .iter()
                .filter_map(|it| match &it.expr {
                    Expr::Var(v) => Some(v.clone()),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        }
    };
    let mut seed = Row::new();
    for n in names {
        let Some(v) = row.get(&n) else { continue };
        if carries_entity(v) {
            sometimes!("federation.an entity was refused passage into another namespace", true);
            return Err(refused(format!(
                "`{n}` holds a {} of this namespace, which namespace {ns} cannot read: pass its \
                 properties instead",
                v.type_name()
            )));
        }
        seed.insert(n, v.clone());
    }
    Ok(seed)
}

// ─── The check before a statement runs ──────────────────────────────────────

/// Refuse, by name and before anything runs, every use of an entity read from
/// another namespace that would need its graph: matching or traversing from
/// it, writing it, or handing it to a procedure. A name is tainted by coming
/// out of a body that reads elsewhere, and stays tainted through every
/// projection that mentions it.
pub(crate) fn check(graph: &Graph, query: &Query) -> Result<(), RunError> {
    for arm in arms(query) {
        if elsewhere(graph, arm).is_some() {
            if arm.may_write() {
                return Err(refused(
                    "a read of another namespace does not write it: its body may not create, set, \
                     remove, delete or merge"
                        .into(),
                ));
            }
            continue;
        }
        let mut tainted = BTreeSet::new();
        clauses(graph, &arm.clauses, &mut tainted)?;
    }
    Ok(())
}

/// The refusal of a use of an entity read from another namespace, the same
/// whichever layer finds it: the walk above, before the statement runs, or
/// the use itself ([`peer_refused`]), for an entity that reached it some way
/// the walk does not see. It names the statement's variable and the use, and
/// nothing of the entity.
fn taint_refused(var: &str, what: &str) -> RunError {
    sometimes!("federation.a use of an entity from another namespace was refused", true);
    refused(format!(
        "`{var}` was read from another namespace, and {what} needs it to be of this one — \
         traversal across namespaces is not supported"
    ))
}

/// The refusal of a peer ([`Value::Peer`]) met where an entity of this
/// namespace is needed — a pattern's start, a write — at the use itself: the
/// barrier behind [`check`], which refuses what it can see before anything
/// runs. A peer is never resolved here, so this holds whatever the walk
/// missed, and a parameter, which the walk does not see. The same denial as
/// the walk's, named by the variable where the use has one. It holds what
/// `db.schema.visualization()` made up too, which no walk looks for: that one
/// is in no graph at all, and the sentence says what is so of both.
///
/// A peer bound as a pattern's END, or as its relationship, is not refused:
/// it is no entity of this graph, so the pattern matches nothing, and
/// nothing is resolved by its id (`reading_another_namespace` pins both, in
/// every lane). Only a start, which the matcher would walk from, and a
/// write need the refusal.
pub(crate) fn peer_refused(var: Option<&str>, what: &str) -> RunError {
    sometimes!("federation.a use of an entity from another namespace was refused", true);
    let named = var.map_or_else(|| "a value".to_string(), |v| format!("`{v}`"));
    refused(format!(
        "{named} is no node or relationship stored in this namespace: it was read from another namespace, or made up by \
         db.schema.visualization(), and {what} needs one that is stored here"
    ))
}

/// Which tainted name `e` may read, over-approximated: its free variables and
/// every name a subquery, a pattern predicate or a pattern comprehension in
/// it mentions ([`crate::interp::expr_mentions`]). A pattern comprehension's
/// map that hands on the entity (`[(c)-->(x) | d]`) taints what it makes, as
/// any other expression over it does (ledger L-2433). Where a body cannot be
/// seen through, the expression is taken to read a tainted name.
fn mentions(e: &Expr, tainted: &BTreeSet<String>) -> Option<String> {
    if tainted.is_empty() {
        return None;
    }
    let mut vars = Vec::new();
    if crate::interp::expr_mentions(e, &mut vars).is_none() {
        return tainted.iter().next().cloned();
    }
    vars.into_iter().find(|v| tainted.contains(v))
}

fn clauses(graph: &Graph, cs: &[Clause], tainted: &mut BTreeSet<String>) -> Result<(), RunError> {
    for c in cs {
        match c {
            Clause::Use { .. } | Clause::Finish => {}
            Clause::Search(sr) => {
                expr(graph, &sr.query, tainted)?;
                for f in &sr.filters {
                    expr(graph, &f.operand, tainted)?;
                }
                if let Some(e) = &sr.skip {
                    expr(graph, e, tainted)?;
                }
                expr(graph, &sr.limit, tainted)?;
                tainted.remove(&sr.var);
                if let Some(e) = &sr.post {
                    expr(graph, e, tainted)?;
                }
            }
            Clause::Match { pattern, where_, .. } => {
                for p in &pattern.paths {
                    path(graph, p, tainted, "matching")?;
                }
                if let Some(w) = where_ {
                    expr(graph, w, tainted)?;
                }
            }
            Clause::MatchPaths(m) => match_paths(graph, m, tainted)?,
            Clause::Named(n) => {
                for p in &n.places {
                    expr(graph, &p.name, tainted)?;
                }
                clauses(graph, std::slice::from_ref(&n.clause), tainted)?;
            }
            Clause::Create { pattern } => {
                for p in &pattern.paths {
                    path(graph, p, tainted, "creating")?;
                }
            }
            Clause::Merge { path: p, on_create, on_match } => {
                path(graph, p, tainted, "merging")?;
                set_items(graph, on_create, tainted)?;
                set_items(graph, on_match, tainted)?;
            }
            Clause::Set { items } => set_items(graph, items, tainted)?,
            Clause::Remove { items } => {
                for it in items {
                    match it {
                        RemoveItem::Prop { base, .. } => {
                            if let Some(v) = mentions(base, tainted) {
                                return Err(taint_refused(&v, "REMOVE"));
                            }
                        }
                        RemoveItem::Labels { var, .. } if tainted.contains(var) => {
                            return Err(taint_refused(var, "REMOVE"));
                        }
                        RemoveItem::Labels { .. } => {}
                    }
                }
            }
            Clause::Delete { exprs, .. } => {
                for e in exprs {
                    if let Some(v) = mentions(e, tainted) {
                        return Err(taint_refused(&v, "DELETE"));
                    }
                }
            }
            Clause::Foreach { var, source, updates } => {
                expr(graph, source, tainted)?;
                let mut inner = tainted.clone();
                if mentions(source, tainted).is_some() {
                    inner.insert(var.clone());
                } else {
                    inner.remove(var);
                }
                clauses(graph, updates, &mut inner)?;
            }
            Clause::Unwind { expr: e, alias } => {
                expr(graph, e, tainted)?;
                if mentions(e, tainted).is_some() {
                    tainted.insert(alias.clone());
                } else {
                    tainted.remove(alias);
                }
            }
            Clause::With { proj, where_ } => {
                *tainted = projection(graph, proj, tainted)?;
                if let Some(w) = where_ {
                    expr(graph, w, tainted)?;
                }
            }
            Clause::Return { proj } => {
                projection(graph, proj, tainted)?;
            }
            Clause::CallSubquery { query, .. } => {
                for arm in arms(query) {
                    if elsewhere(graph, arm).is_some() {
                        if arm.may_write() {
                            return Err(refused(
                                "a read of another namespace does not write it: its body may not \
                                 create, set, remove, delete or merge"
                                    .into(),
                            ));
                        }
                        for name in returned(arm) {
                            tainted.insert(name);
                        }
                    } else {
                        let mut inner = tainted.clone();
                        clauses(graph, &arm.clauses, &mut inner)?;
                        if let Some(Clause::Return { proj }) = arm.clauses.last() {
                            for (i, it) in proj.items.iter().enumerate() {
                                if mentions(&it.expr, &inner).is_some() {
                                    tainted.insert(item_name(it, i));
                                }
                            }
                        }
                    }
                }
            }
            Clause::CallProcedure { args, where_, .. } => {
                for a in args {
                    if let Some(v) = mentions(a, tainted) {
                        return Err(taint_refused(&v, "a procedure"));
                    }
                }
                if let Some(w) = where_ {
                    expr(graph, w, tainted)?;
                }
            }
        }
    }
    Ok(())
}

/// The names a body's final `RETURN` gives its columns.
fn returned(arm: &SingleQuery) -> Vec<String> {
    match arm.clauses.last() {
        Some(Clause::Return { proj }) => proj.items.iter().enumerate().map(|(i, it)| item_name(it, i)).collect(),
        _ => Vec::new(),
    }
}

/// The name the run gives the column of item `i`: its alias, or else its text.
pub(crate) fn item_name(it: &engram_cypher::stmt::ProjItem, i: usize) -> String {
    it.alias
        .clone()
        .or_else(|| it.text.clone())
        .unwrap_or_else(|| crate::interp::column_name(&it.expr, i))
}

fn projection(graph: &Graph, proj: &Projection, tainted: &BTreeSet<String>) -> Result<BTreeSet<String>, RunError> {
    let mut next = if proj.star { tainted.clone() } else { BTreeSet::new() };
    for (i, it) in proj.items.iter().enumerate() {
        expr(graph, &it.expr, tainted)?;
        if mentions(&it.expr, tainted).is_some() {
            next.insert(item_name(it, i));
        }
    }
    for o in &proj.order {
        expr(graph, &o.expr, tainted)?;
    }
    Ok(next)
}

fn set_items(graph: &Graph, items: &[SetItem], tainted: &BTreeSet<String>) -> Result<(), RunError> {
    for it in items {
        match it {
            SetItem::Prop { base, value, .. } => {
                if let Some(v) = mentions(base, tainted) {
                    return Err(taint_refused(&v, "SET"));
                }
                expr(graph, value, tainted)?;
            }
            SetItem::Replace { var, value } | SetItem::Merge { var, value } => {
                if tainted.contains(var) {
                    return Err(taint_refused(var, "SET"));
                }
                expr(graph, value, tainted)?;
            }
            SetItem::Labels { var, .. } => {
                if tainted.contains(var) {
                    return Err(taint_refused(var, "SET"));
                }
            }
        }
    }
    Ok(())
}

/// A MATCH of repeated paths: its names, a repeated part's among them, and the patterns
/// inside what it asks.
fn match_paths(graph: &Graph, m: &MatchPaths, tainted: &BTreeSet<String>) -> Result<(), RunError> {
    if let Some(v) = m.binds().find(|v| tainted.contains(*v)) {
        return Err(taint_refused(v, "matching"));
    }
    m.exprs().into_iter().try_for_each(|(e, _)| expr(graph, e, tainted))
}

/// A path's variables, and the patterns inside its inline maps and its
/// per-relationship predicates.
fn path(graph: &Graph, p: &PathPattern, tainted: &BTreeSet<String>, what: &str) -> Result<(), RunError> {
    let vars = std::iter::once(p.var.as_ref())
        .chain(std::iter::once(p.start.var.as_ref()))
        .chain(p.hops.iter().flat_map(|(r, n)| [r.var.as_ref(), n.var.as_ref()]));
    for v in vars.flatten() {
        if tainted.contains(v) {
            return Err(taint_refused(v, what));
        }
    }
    let maps = std::iter::once(p.start.props.as_ref()).chain(
        p.hops
            .iter()
            .flat_map(|(r, n)| [r.props.as_ref(), r.each.as_ref().map(|(_, x)| x), n.props.as_ref()]),
    );
    for m in maps.flatten() {
        expr(graph, m, tainted)?;
    }
    Ok(())
}

/// Patterns inside an expression — a pattern predicate, a pattern
/// comprehension, an EXISTS or COUNT body — at any depth.
fn expr(graph: &Graph, e: &Expr, tainted: &BTreeSet<String>) -> Result<(), RunError> {
    crate::cancel::check()?;
    if tainted.is_empty() {
        return Ok(());
    }
    match e {
        Expr::PatternPredicate(p) => path(graph, p, tainted, "a pattern")?,
        // Its WHERE and its map too: `[(c)-->(x) | [(d)-->(y) | y]]` reads
        // from `d` inside the map (ledger L-2433).
        Expr::PatternComp { path: p, filter, map } => {
            path(graph, p, tainted, "a pattern comprehension")?;
            if let Some(f) = filter {
                expr(graph, f, tainted)?;
            }
            expr(graph, map, tainted)?;
        }
        Expr::ExistsSub(body) | Expr::CountSub(body) => match body.as_ref() {
            SubqueryBody::Pattern { pattern, where_, bare: _ } => {
                for p in &pattern.paths {
                    path(graph, p, tainted, "a subquery")?;
                }
                if let Some(w) = where_ {
                    expr(graph, w, tainted)?;
                }
            }
            SubqueryBody::Query(q) => {
                let mut inner = tainted.clone();
                clauses(graph, &q.clauses, &mut inner)?;
            }
        },
        Expr::RowsSub(body) => {
            for arm in body.query.arms() {
                let mut inner = tainted.clone();
                clauses(graph, &arm.clauses, &mut inner)?;
            }
        }
        _ => {}
    }
    let mut out = Ok(());
    crate::interp::for_each_child(e, &mut |c| {
        if out.is_ok() {
            out = expr(graph, c, tainted);
        }
    });
    out
}

// ─── D3 registration ────────────────────────────────────────────────────────

/// Reading another namespace, as a registered subsystem.
pub struct FederationSeam;

impl Subsystem for FederationSeam {
    const NAME: &'static str = "federation";

    fn register() -> Registration {
        Registration::new()
            .crash_point("federation.between_reading_a_source_and_returning_it")
            .sometimes("federation.a statement read another namespace")
            .sometimes("federation.a read of a namespace outside the view was refused")
            .sometimes("federation.a source outside the statement's key view was refused")
            .sometimes("federation.a use of an entity from another namespace was refused")
            .sometimes("federation.an entity was refused passage into another namespace")
            .counter("federation.peer_ref minted")
            .counter("federation.sources read")
            .gate(Gate::new(
                "a single-namespace query never takes the federation path",
                Canary::new("d3-a-use-of-the-own-namespace-takes-the-federation-path"),
            ))
            .gate(Gate::new(
                "a read of another namespace is authorized per source",
                Canary::new("g3-a-federation-takes-a-source-its-view-does-not-name"),
            ))
            .gate(Gate::new(
                "a source outside the statement's key view is never read, from its caches or its rows",
                Canary::new("g3-a-source-outside-the-key-view-is-read"),
            ))
            .gate(Gate::new(
                "an entity of one namespace is never read as another's",
                Canary::new("d3-a-peer-is-matched-as-a-pattern-variable"),
            ))
    }
}
