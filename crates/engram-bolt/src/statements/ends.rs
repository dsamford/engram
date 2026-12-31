//! What stands on a graph, and how a drop of the graph ends it.
//!
//! A connection's place says which graphs what it holds stands on: its running statement, the
//! transaction its BEGIN opened, and each result its client has not read. A drop has set the
//! graphs' mark by then ([`engram_graph::going`]), so whatever says so after the drop has
//! looked at the place finds the mark itself.

use std::sync::{Arc, Weak};

use engram_graph::Graph;
use engram_graph::going::{Mark, What};

use super::{Now, StatementHandle, StatementRegistry, StopReason};
use crate::results::OpenResult;

/// The graphs a statement, a transaction or a result stands on: its own, and those it reads.
#[derive(Debug)]
pub(crate) struct On(pub(crate) Vec<Arc<Mark>>);

impl On {
    /// Whether one of them goes.
    pub(crate) fn goes(&self) -> bool {
        self.0.iter().any(|mark| mark.goes())
    }

    fn is_on(&self, what: What) -> bool {
        self.0.iter().any(|mark| what.holds(mark.coordinate()))
    }
}

/// Rolls an open transaction back where it stands idle, and lets go of its views: whether
/// nothing of it is left.
#[derive(Clone)]
pub(crate) struct LetsGo(pub(crate) Arc<dyn Fn() -> bool + Send + Sync>);

impl std::fmt::Debug for LetsGo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LetsGo")
    }
}

/// A result its client has not read, and what it stands on.
#[derive(Debug)]
pub(super) struct Unread {
    on: Arc<On>,
    rows: Weak<OpenResult>,
}

impl Now {
    /// Whether the statement running here, or the COMMIT, stands on `what`.
    fn runs_on(&self, what: What) -> bool {
        let running = self.running.as_ref().and_then(|r| r.says.as_ref()).and_then(|s| s.on.as_ref());
        running.is_some_and(|on| on.is_on(what))
            || self.open.as_ref().is_some_and(|o| o.is_closing() && o.on.is_on(what))
    }
}

impl StatementHandle {
    /// `rows`, which stand on `on`, wait for their client from now on.
    pub(crate) fn unread(&self, on: &Arc<On>, rows: &Arc<OpenResult>) {
        {
            let mut now = self.lock();
            now.unread.retain(|u| u.rows.strong_count() > 0);
            now.unread.push(Unread { on: Arc::clone(on), rows: Arc::downgrade(rows) });
        }
        if on.goes() {
            rows.its_graph_goes();
        }
    }

    /// End what stands here on `what`: whether something of it is still ending.
    fn end_on(&self, what: What, graphs: &mut Vec<Arc<Graph>>) -> bool {
        let (runs, lets_go, unread) = {
            let now = self.lock();
            let runs = now.runs_on(what);
            if runs {
                self.stop_running(&now, StopReason::GraphGone);
            }
            let lets_go = now.open.as_ref().filter(|o| o.on.is_on(what)).map(|o| o.lets_go.clone());
            let unread: Vec<Arc<OpenResult>> =
                now.unread.iter().filter(|u| u.on.is_on(what)).filter_map(|u| u.rows.upgrade()).collect();
            // The graph itself, which the session keeps until it leaves it.
            let graph = now.told.as_ref().and_then(|told| told.graph.upgrade());
            graphs.extend(graph.filter(|g| what.holds(g.coordinate())));
            (runs, lets_go, unread)
        };
        // Freed with the place let go of.
        let rolled_back = lets_go.is_none_or(|lets_go| (lets_go.0)());
        // Every one is told, also after one that couldn't let go.
        let mut released = true;
        for rows in &unread {
            released &= rows.its_graph_goes();
        }
        runs || !rolled_back || !released
    }
}

impl StatementRegistry {
    /// End every statement, open transaction and unread result that stands on `what`, whose
    /// mark is set: how many connections have something of it that has not ended yet. A
    /// statement hears its stop at its next checkpoint, so this is asked again until it
    /// answers 0 or its caller waits no longer.
    pub fn end_on(&self, what: What) -> usize {
        let mut graphs: Vec<Arc<Graph>> = Vec::new();
        let mut left = 0;
        for shard in &self.shards {
            let places: Vec<Arc<StatementHandle>> =
                shard.lock().unwrap_or_else(|e| e.into_inner()).connections.values().map(Arc::clone).collect();
            left += places.iter().filter(|place| place.end_on(what, &mut graphs)).count();
        }
        // One the server let go of and a session still holds has caches of its own.
        graphs.sort_by_key(|g| Arc::as_ptr(g) as usize);
        graphs.dedup_by(|a, b| Arc::ptr_eq(a, b));
        for graph in &graphs {
            graph.forget_all_cached();
        }
        left
    }
}
