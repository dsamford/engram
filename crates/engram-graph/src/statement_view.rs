//! The statement's key view, from the engine's side (remediation plan NEW-1).
//!
//! The store holds every read, write and key open of a thread to the
//! [`KeyView`] installed on it (`engram_store::key_view`). The engine's part
//! is to make sure every statement has one, and fails with what it refused:
//!
//! - a statement a session runs arrives with the session's view installed —
//!   its bound coordinate and the namespaces it authorized for the statement
//!   — and is checked first: its graph must be one the view names, so a
//!   session handed the wrong graph reads nothing of it;
//! - a statement run through the engine directly, with no view, gets one of
//!   its graph's own coordinate and the namespaces its federation hands it;
//! - the morsel executor carries the view to every worker ([`CarryKeyView`]),
//!   as it carries the column reader and the access scope;
//! - a refusal latched under the view is the statement's error, whatever the
//!   statement itself answered — a read the store refused answered none, and
//!   an answer built on it is not one to return.

use std::sync::Arc;

use engram_store::{KeyView, StoreError};
use engram_observe::{counted, sometimes};

use crate::interp::RunError;
use crate::{Graph, GraphError};

/// Run `f`, a statement on `graph`, under its key view (see the module
/// documentation).
pub(crate) fn run_under<T>(graph: &Graph, f: impl FnOnce() -> Result<T, RunError>) -> Result<T, RunError> {
    let (realm, ns) = graph.coordinate();
    if let Some(view) = engram_store::current_key_view() {
        if !view.admits(realm, ns) {
            sometimes!("graph.a statement on a graph outside its key view was refused", true);
            return Err(RunError::Graph(GraphError::Store(StoreError::OutsideView {
                realm,
                namespace: ns,
                write: false,
            })));
        }
        let r = f();
        return settle(graph, &view, r);
    }
    let sources = crate::federation::installed_sources(realm, ns);
    let view = KeyView::statement((realm, ns), &sources);
    // Its keys, resolved before it touches the store (remediation plan M26):
    // a remote custodian is waited on here, under no latch, and never inside.
    if let Some(at_rest) = graph.store.at_rest() {
        if let Err(e) = at_rest.resolve(&view) {
            return Err(RunError::Graph(GraphError::Store(StoreError::ReadRefused(e))));
        }
    }
    let r = engram_store::with_key_view(Arc::clone(&view), f);
    settle(graph, &view, r)
}

/// `graph`'s maintenance view — its index, derived-table and backfill work
/// (remediation plan NEW-1) — with its keys resolved at the pass's start, as
/// a statement's are (M26): inside the pass a remote custodian is never
/// waited on, so a key it misses is refused as pending. A custodian that
/// cannot answer at the start refuses the whole pass at once, latched in the
/// view, and the next pass asks again. Only the keys that exist are
/// resolved: a pass makes no key, so opening a graph makes none at its
/// tenant's key manager — a statement's start does.
pub(crate) fn maintenance_view(graph: &Graph) -> Arc<KeyView> {
    let (realm, ns) = graph.coordinate();
    let view = engram_store::MaintenanceView::graph(realm, ns);
    if let Some(at_rest) = graph.store.at_rest() {
        // Refused, the view holds the refusal and the pass does nothing.
        let _ = at_rest.resolve(&view);
    }
    view
}

impl Graph {
    /// Run `f` — work on this graph that is not a statement: its opening, a
    /// column's backfill, a sidecar persisted — under the graph's
    /// maintenance view ([`engram_store::MaintenanceView::graph`]), its keys
    /// resolved at the start as a pass's are: this graph's rows and its
    /// realm's keys, and
    /// nothing else (remediation plan NEW-1). Once a server's boot completes
    /// its store refuses work with no view at all, so a server runs what it
    /// does to one graph outside a statement through here. Nested in another
    /// view — a statement's — the pass hands that view its refusal when it
    /// ends. `Err`: something under the view was refused, and what `f`
    /// answered was built across a read answered as absent, so it is not
    /// the answer.
    ///
    /// `f` does not run at all when the view is refused before it starts —
    /// the graph's keys could not be had — nor inside work whose own view
    /// refused something already, which a fresh view of its own would not
    /// know: a pass whose every read is refused builds nothing to keep, and a
    /// write after a refused read is one its work has failed already.
    pub fn under_maintenance_view<R>(&self, f: impl FnOnce() -> R) -> Result<R, GraphError> {
        if let Some(e) = view_refusal() {
            return Err(GraphError::Store(e));
        }
        let view = maintenance_view(self);
        if let Some(e) = view.refusal() {
            return Err(GraphError::Store(e));
        }
        let r = engram_store::with_key_view(Arc::clone(&view), f);
        match view.refusal() {
            Some(e) => Err(GraphError::Store(e)),
            None => Ok(r),
        }
    }
}

/// Whether what this work built may be kept for the work after it — the one
/// question every cache the graph keeps between statements asks before it
/// keeps anything (remediation plan M26, NEW-1's residue). Not when the
/// thread's key view refused a read: a refused read answered none, so what
/// was built across it holds a value that exists as absent, and kept, it
/// would answer the statements after the key came back with that value
/// missing, until the data next changed. It serves its builder's failing
/// statement, and nothing after it. Nor when the statement read as absent a
/// value its catalogue of encrypted properties could not answer for (ledger
/// L-1899), which refuses it as one to run again.
pub(crate) fn keeps() -> bool {
    let refused = engram_store::current_key_view().is_some_and(|v| v.is_refused());
    if refused {
        counted!("graph.a cache kept nothing: a read under its view was refused");
    }
    // What it built holds that value missing.
    let outdated = crate::columns::statement_on_this_thread_outdated();
    if outdated {
        counted!("graph.a cache kept nothing: its statement's encrypted properties moved under it");
    }
    !refused && !outdated
}

/// The refusal latched in this thread's key view, if it refused anything:
/// what a catalogue the graph keeps for later statements asks before keeping
/// what this work read. A refused read answered none, so a list built across
/// one is missing rows that exist — a constraint list kept that way would
/// enforce nothing for every statement after the outage that caused it.
pub(crate) fn view_refusal() -> Option<StoreError> {
    engram_store::current_key_view().and_then(|v| v.refusal())
}

/// The statement's answer, unless its view refused something: then the
/// refusal, which is why whatever it answered cannot be trusted. Nor when it
/// read a value as absent that the encrypted properties' catalogue it began
/// under could not answer for — one sealed under a generation named since, a
/// property encrypted since (ledger L-1899): refused as one to run again,
/// which a statement run again under the catalogue as it stands answers.
fn settle<T>(graph: &Graph, view: &KeyView, r: Result<T, RunError>) -> Result<T, RunError> {
    let cut_short = CUT_SHORT.with(|c| c.replace(false));
    match view.refusal() {
        Some(e) => Err(RunError::Graph(GraphError::Store(e))),
        None if graph.statement_outdated() => Err(RunError::Graph(GraphError::ColumnsChanged)),
        None if cut_short && r.is_ok() => Err(RunError::Cancelled),
        None => r,
    }
}

std::thread_local! {
    /// Whether a read the statement running on this thread answered from was
    /// cut short by the statement's stop ([`note_cut_short`]).
    static CUT_SHORT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// A read of the statement running on this thread was cut short by its stop
/// — a timeout, a RESET, its client gone, a stop for memory — and what it
/// answered is short of the store: the statement is answered as stopped at
/// its end, whatever it went on to answer (ledger L-2087). A read that cannot
/// fail, as the count store's rebuild cannot, ends at its statement's stop
/// this way rather than read on to its end.
pub(crate) fn note_cut_short() {
    CUT_SHORT.with(|c| c.set(true));
}

/// Carries the statement's key view onto every morsel worker, so a worker's
/// reads are held to exactly what the statement's are — and a refusal on a
/// worker fails the statement.
pub(crate) struct CarryKeyView {
    pub(crate) inner: Arc<dyn crate::ScopedExec>,
    pub(crate) view: Arc<KeyView>,
}

impl crate::ScopedExec for CarryKeyView {
    fn width(&self) -> usize {
        self.inner.width()
    }

    fn for_each(&self, n: usize, f: &(dyn Fn(usize) + Sync)) {
        let view = &self.view;
        self.inner
            .for_each(n, &|i| engram_store::with_key_view(Arc::clone(view), || f(i)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use engram_key::{Namespace, Realm};
    use engram_store::Store;
    use std::sync::Mutex;

    /// An executor that runs every morsel on a thread of its own, so what a
    /// worker sees is what the carrier gave it, not its caller's thread.
    struct Spawning;

    impl crate::ScopedExec for Spawning {
        fn width(&self) -> usize {
            2
        }
        #[allow(clippy::disallowed_methods)]
        fn for_each(&self, n: usize, f: &(dyn Fn(usize) + Sync)) {
            std::thread::scope(|s| {
                for i in 0..n {
                    s.spawn(move || f(i));
                }
            });
        }
    }

    #[test]
    fn every_morsel_worker_runs_under_the_statements_key_view() {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        g.set_exec(Some(Arc::new(Spawning)));
        let view = KeyView::statement((Realm(1), Namespace(1)), &[]);
        let seen: Mutex<Vec<bool>> = Mutex::new(Vec::new());
        engram_store::with_key_view(Arc::clone(&view), || {
            let exec = g.exec().expect("an executor is installed");
            exec.for_each(4, &|_| {
                let on = engram_store::current_key_view().is_some_and(|v| Arc::ptr_eq(&v, &view));
                seen.lock().expect("lock").push(on);
            });
        });
        let seen = seen.into_inner().expect("lock");
        assert_eq!(seen, vec![true; 4], "a worker ran outside the statement's key view");
    }

    #[test]
    fn a_refusal_on_a_worker_fails_the_statement() {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        g.set_exec(Some(Arc::new(Spawning)));
        let other = Graph::new(g.shared_store(), Realm(2), Namespace(1));
        let r: Result<(), RunError> = run_under(&g, || {
            let exec = g.exec().expect("an executor is installed");
            exec.for_each(2, &|_| {
                let _ = other.node(0);
            });
            Ok(())
        });
        match r {
            Err(RunError::Graph(GraphError::Store(StoreError::OutsideView { realm, .. }))) => {
                assert_eq!(realm, Realm(2));
            }
            other => panic!("a worker's read outside the view did not fail the statement: {other:?}"),
        }
    }
}
