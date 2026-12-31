//! A session whose graph goes: what it stood on ends, and it is told so once.
//!
//! A drop ends the statements and the transactions on its graph. The session asks the graph's
//! mark ([`engram_graph::going`]) where it would begin something, where a statement has ended,
//! and before it sends a row; so a statement that hears no stop answers nothing either. After
//! that one answer the session is told what any session is of a graph that is not served.

use std::sync::Arc;

use engram_graph::{Graph, QueryResult, RunError};

use super::{BoltServer, WireError};
use crate::results::OpenResult;
use crate::statements::ends::{LetsGo, On};
use crate::statements::{RunningStatement, StopReason};

/// What a session stands on.
#[derive(Debug, Default)]
pub(super) struct Stands {
    /// The graph in use alone, kept from one statement to the next.
    own: Option<Arc<On>>,
    /// The graph in use and those the last statement read beside it, kept as `own` is.
    beside: Option<Arc<On>>,
    /// What the statement now running, or just run, stands on: taken by its result.
    pub(super) statement: Option<Arc<On>>,
}

impl BoltServer {
    /// The graph in use, and those the statement reads beside it.
    pub(super) fn stands_on(&mut self) -> Arc<On> {
        let own = self.at.graph().mark();
        let read = match self.statement_federation.as_deref().map(|f| f.view()) {
            Some(engram_graph::FederationView::Overlay { system, .. }) if !system.is_empty() => {
                // The marks are asked for under one lock of the process's: once, while the
                // session's statements read the same graphs.
                let same = |on: &&Arc<On>| {
                    on.0.split_first().is_some_and(|(first, rest)| {
                        Arc::ptr_eq(first, own) && rest.iter().map(|m| m.coordinate()).eq(system.iter().copied())
                    })
                };
                if let Some(on) = self.stands.beside.as_ref().filter(same) {
                    return Arc::clone(on);
                }
                let mut all = vec![Arc::clone(own)];
                all.extend(system.iter().map(|at| own.beside(*at)));
                Some(Arc::new(On(all)))
            }
            _ => None,
        };
        if let Some(on) = read {
            self.stands.beside = Some(Arc::clone(&on));
            return on;
        }
        if let Some(on) = self.stands.own.as_ref().filter(|on| on.0.first().is_some_and(|m| Arc::ptr_eq(m, own))) {
            return Arc::clone(on);
        }
        let on = Arc::new(On(vec![Arc::clone(own)]));
        self.stands.own = Some(Arc::clone(&on));
        on
    }

    /// Stop `running` where a graph it stands on went before it said that it does.
    pub(super) fn stop_on_a_gone_graph(&self, running: &RunningStatement) {
        if self.stands.statement.as_ref().is_some_and(|on| on.goes()) {
            running.handle().stop(StopReason::GraphGone);
        }
    }

    /// What lets go of the open transaction where it stands idle: its writes, the view of its
    /// snapshot, and what a view of the past it reads has cached.
    pub(super) fn lets_go_of_the_open_transaction(&self) -> LetsGo {
        let txn = Arc::downgrade(&self.txn.txn);
        let held = self.txn_snapshot.as_ref().map(|s| Arc::downgrade(&s.held));
        let past: Option<std::sync::Weak<Graph>> = self.as_of.as_ref().map(Arc::downgrade);
        LetsGo(Arc::new(move || {
            // Each is taken out under its own lock and dropped after it.
            let view = held.as_ref().and_then(std::sync::Weak::upgrade).map(|held| match held.try_lock() {
                Ok(mut held) => Ok(std::mem::take(&mut *held)),
                Err(_) => Err(()),
            });
            if let Some(past) = past.as_ref().and_then(std::sync::Weak::upgrade) {
                past.forget_all_cached();
            }
            let gone = txn.upgrade().map(|slot| match slot.try_lock() {
                Ok(mut slot) => Ok(slot.take()),
                Err(_) => Err(()),
            });
            !matches!(view, Some(Err(()))) && !matches!(gone, Some(Err(())))
        }))
    }

    /// `rows` wait for the client from now on, and stand on what their statement did.
    pub(super) fn waits_unread(&mut self, rows: &Arc<OpenResult>) -> Option<Arc<On>> {
        let on = self.stands.statement.take()?;
        if let Some(place) = self.statement_place.as_ref() {
            place.unread(&on, rows);
        }
        Some(on)
    }

    /// Whether the graph of the open transaction goes: then the transaction is rolled back, its
    /// results are let go of, and the failure is written. Asked before anything else of the
    /// session is, so that it is told this once.
    pub(super) fn its_graph_goes(&mut self, out: &mut Vec<u8>) -> Result<bool, WireError> {
        if !self.transaction_is_open() || !self.at.graph().mark().goes() {
            return Ok(false);
        }
        self.ends_and_says_so(out)?;
        Ok(true)
    }

    /// Whether a graph the stream `qid` was read from goes: then every stream of the session
    /// ends, and the failure is written.
    pub(super) fn its_rows_graph_goes(&mut self, qid: i64, out: &mut Vec<u8>) -> Result<bool, WireError> {
        if !self.reads_a_gone_graph(qid) {
            return Ok(false);
        }
        self.ends_and_says_so(out)?;
        Ok(true)
    }

    /// Whether a graph the stream `qid` was read from goes.
    pub(super) fn reads_a_gone_graph(&self, qid: i64) -> bool {
        self.streams.get(&qid).and_then(|s| s.on.as_ref()).is_some_and(|on| on.goes())
    }

    /// What the session stood on ends, and the failure is written.
    pub(super) fn ends_and_says_so(&mut self, out: &mut Vec<u8>) -> Result<(), WireError> {
        self.end_with_its_graph();
        let (code, message) = StopReason::GraphGone.failure();
        self.fail(out, code, message)
    }

    /// What a statement that has just ended is answered with: as it ended, or, where a graph
    /// it stands on goes, as stopped, whatever it computed.
    pub(super) fn ended_on_its_graph(
        &mut self,
        ran: Result<QueryResult, RunError>,
        stopped: Option<StopReason>,
    ) -> (Result<QueryResult, RunError>, Option<StopReason>) {
        if !self.stands.statement.as_ref().is_some_and(|on| on.goes()) {
            return (ran, stopped);
        }
        self.end_with_its_graph();
        (Err(RunError::Cancelled), Some(StopReason::GraphGone))
    }

    fn end_with_its_graph(&mut self) {
        if let Some(open) = self.txn.end() {
            open.roll_back();
        }
        self.end_streams();
        self.in_explicit_tx = false;
        self.read_only_tx = false;
        self.tx_deadline = None;
        self.as_of = None;
        self.txn_snapshot = None;
        self.stands.statement = None;
    }
}
