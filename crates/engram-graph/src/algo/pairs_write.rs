//! `write` of a result that is pairs of nodes: a relationship from each node to
//! every one it is paired with, holding how alike the two are.
//!
//! The computation is over before the first is made, as every algorithm's `write`
//! is (`algo::run`). They are made by [`Graph::create_rel`], as a `CREATE` makes
//! them, which asks the session's write scope for the type, the property and both
//! ends; and in ONE transaction, the statement's: a refusal, a stop or a rule one
//! of them breaks leaves none. A second run makes them again.

use std::collections::BTreeMap;

use engram_cypher::Value;
use engram_observe::counted;

use super::modes::{AlgoConfig, AlgoResult};
use super::pairs::Pairs;
use super::proc::{CallError, Row};
use crate::cancel::{cancel_requested, every};
use crate::{Graph, GraphError, counts};

/// What one relationship stands for in the price of a `write`: its record, its
/// rows at both ends and what its transaction notes of them, until the commit. A
/// round figure and not a measure: the statement's meter counts what is buffered.
const BUFFERED: u64 = 1024;

/// Whether the procedure `name` makes something each time it is run, so that two
/// rows which ask the same of it are two runs. Every other one leaves the graph as
/// one run would.
pub(super) fn makes_anew(name: &str) -> bool {
    matches!(name, "engram.algo.nodesimilarity.write" | "engram.algo.knn.write")
}

/// The relationship type and the property a `write` names.
fn named(cfg: &AlgoConfig) -> Result<(&str, &str), CallError> {
    match (cfg.pairs.write_type.as_deref(), cfg.write_property.as_deref()) {
        (None, _) => Err("`write` needs a `writeRelationshipType`, the type of the relationships it makes".into()),
        (_, None | Some("")) => {
            Err("`write` needs a `writeProperty`, the property it keeps the similarity under".into())
        }
        (Some(rel_type), Some(property)) => Ok((rel_type, property)),
    }
}

impl Graph {
    /// Refuse a `write` that could not be made, before anything is compared for
    /// it.
    pub(super) fn algo_pairs_writable(&self, cfg: &AlgoConfig) -> Result<(), CallError> {
        named(cfg)?;
        if self.in_explicit_txn() {
            return Err(
                "an algorithm's `write` mode cannot run inside an open transaction: use `stream` and `CREATE` \
                        here, or `write` outside."
                    .into(),
            );
        }
        Ok(())
    }

    /// Make a relationship of each of `pairs`, the result `of`'s, and answer how
    /// many.
    pub(super) fn algo_write_pairs(
        &self,
        of: &AlgoResult,
        pairs: &Pairs,
        cfg: &AlgoConfig,
    ) -> Result<Vec<Row>, CallError> {
        let (rel_type, property) = named(cfg)?;
        let count = pairs.others.len() as u64;
        self.algo_hold_bytes(&of.algorithm, "bytes of relationships to write", count.saturating_mul(BUFFERED))
            .map_err(|e| CallError::Semantic(e.to_string()))?;
        let ends = pairs.each().map(|(one, other, score)| (of.ids[one], of.ids[other], score));
        let written = self.relate_pairs(rel_type, property, ends).map_err(CallError::Write)?;
        counted!("algo.write of pairs");
        Ok(vec![vec![
            ("writeRelationshipType", Value::Str(rel_type.to_string())),
            ("writeProperty", Value::Str(property.to_string())),
            ("nodesCompared", Value::Int(pairs.compared as i64)),
            ("nodesLeftOut", Value::Int(pairs.left_out as i64)),
            ("relationshipsWritten", Value::Int(written as i64)),
            ("exact", Value::Bool(pairs.exact)),
            ("iterations", Value::Int(i64::from(of.iterations))),
            ("converged", Value::Bool(of.converged)),
            ("asOf", Value::Int(of.as_of as i64)),
            ("committedAt", Value::Int(self.commit_seq() as i64)),
        ]])
    }

    /// Make a relationship of `rel_type` for each of `pairs`, its score under
    /// `property`: all of them or none.
    fn relate_pairs(
        &self,
        rel_type: &str,
        property: &str,
        pairs: impl Iterator<Item = (u64, u64, f64)>,
    ) -> Result<u64, GraphError> {
        let make = || {
            let mut made = 0u64;
            for (one, other, score) in pairs {
                if every(made as u32) && cancel_requested() {
                    return Err(GraphError::Cancelled);
                }
                let props = BTreeMap::from([(property.to_string(), Value::Float(score))]);
                self.create_rel(one, rel_type, other, &props)?;
                made += 1;
            }
            Ok(made)
        };
        // The statement's transaction commits them or does not. A bulk load has
        // none, and one loader.
        if self.in_txn() || self.bulk_ingest.get() {
            return make();
        }
        let txn = self.open_txn();
        let ((txn, made), counted) = counts::attempt(|| self.with_autocommit_txn(txn, make));
        // A write the statement's key view refused was not buffered, and the
        // others went on: nothing is committed beside it.
        let made = match (made, crate::statement_view::view_refusal()) {
            (Ok(_), Some(e)) => Err(GraphError::Store(e)),
            (made, _) => made,
        };
        match made {
            Ok(made) => {
                self.commit_owned(txn)?;
                counts::keep(counted);
                Ok(made)
            }
            Err(e) => {
                self.rollback_owned(txn);
                Err(e)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

    use engram_key::{Namespace, Realm};
    use engram_store::Store;

    use crate::cancel::with_cancel;
    use crate::{Graph, GraphError};

    /// Told to stop at the 1,500th of 5,000, it stops, and none is there.
    #[test]
    fn a_write_stopped_midway_leaves_none() {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        let node = || g.create_node(&["Reader".into()], &BTreeMap::new()).expect("a node");
        let (one, other) = (node(), node());
        let related = |stop_at: u64| {
            let flag = Arc::new(AtomicBool::new(false));
            let pairs = (0..5_000u64).map(|i| {
                if i == stop_at {
                    flag.store(true, Relaxed);
                }
                (one, other, 0.5)
            });
            with_cancel(Some(Arc::clone(&flag)), || g.relate_pairs("ALIKE", "score", pairs))
        };
        assert!(matches!(related(1_500), Err(GraphError::Cancelled)), "stopped among the relationships");
        assert_eq!(g.count_all_rels(), 0, "a stopped write left some");
        assert_eq!(related(u64::MAX).expect("not stopped"), 5_000);
        assert_eq!(g.count_all_rels(), 5_000);
    }
}
