//! Imported identity (ledger L-2348): a node may keep an `elementId` it was given, such as the Neo4j elementId it had
//! before a migration, so that every reference to it in that form still resolves.
//!
//! An imported identity is ONE string, set once, never a property:
//!
//! - `elementId(n)` answers it, in the Cypher function and wherever a node's element id leaves the engine (a Bolt
//!   node and a relationship's endpoints, exports, change feeds). A node without one answers `n:<id>`, as always.
//! - `MATCH (n) WHERE elementId(n) = $x` (and `IN $xs`) finds the node by it, as by a native id.
//! - `properties(n)`, `keys(n)` and a node's property map never show it.
//! - `id(n)` is engram's integer, unchanged.
//!
//! It is stored as two index rows, written and deleted in the node's own transaction, and never in the node's record,
//! so the record format is what it was and an older binary reads every record it could before:
//!
//! | row     | key                          | value                     |
//! |---------|------------------------------|---------------------------|
//! | forward | `'X' ‖ digest(identity)[16]` | the owner node's id (u64) |
//! | reverse | `'Y' ‖ node id (u64 BE)`     | the identity's bytes      |
//!
//! The forward key digests the identity under the namespace's key wherever the store seals at rest (as a constraint
//! marker's tuple digest does, `Graph::marker_hasher`), so no identity is plaintext in a key; both values are non-empty
//! and are sealed at rest with the rest. A forward hit is verified against the owner's reverse row, so a digest
//! collision reads as a miss, never as the wrong node.
//!
//! A flag row in kv, `IDENTITY_FLAG` (`ident:imported-v1`), is written with the first identity a graph adopts. Until it
//! exists, nothing here reads a row: a graph that never imported pays nothing.
//!
//! Setting one is an authority. Platform code authorizes reads and writes by `WHERE elementId(n) = $id`, so a
//! principal that could set identities could make its node answer to another's id. Over Bolt the procedure that sets
//! one, `engram.identity.adopt`, takes the tenant_admin role of the graph's realm (engram-bolt's procedure gate): the
//! tenant's own administrator, since the server's roles hold no tenant data by design.
//!
//! An adopt writes only index rows and that kv flag: no node record and no label membership, so a step that adopts
//! changes no property column's content (ledger L-2352 carries such a step).

use std::sync::atomic::Ordering;

use engram_observe::counted;
use engram_store::{Record, StoredValue};

use crate::{Graph, GraphError, access};

/// The index-partition tag of an identity's forward row (`'X' ‖ digest → node`).
pub(crate) const FORWARD_TAG: u8 = b'X';
/// The index-partition tag of a node's reverse row (`'Y' ‖ node → identity`).
pub(crate) const REVERSE_TAG: u8 = b'Y';
/// The kv row that records this graph has adopted an identity, written once.
pub(crate) const IDENTITY_FLAG: &[u8] = b"ident:imported-v1";
/// The longest identity accepted. A Neo4j elementId is about 45 bytes.
pub const MAX_IDENTITY_BYTES: usize = 512;

/// `Graph::identities_present`: not yet read from the flag row.
pub(crate) const IDENTITIES_UNKNOWN: usize = 0;
/// `Graph::identities_present`: the flag row is absent (no identity adopted).
pub(crate) const IDENTITIES_ABSENT: usize = 1;
/// `Graph::identities_present`: the graph has adopted an identity (never undone).
pub(crate) const IDENTITIES_PRESENT: usize = 2;

/// Why an identity is refused before any row is read: empty, too long, or in engram's own `n:`/`r:` form (which would
/// make one string name two nodes).
pub fn identity_refusal(identity: &str) -> Option<String> {
    if identity.is_empty() {
        return Some("an imported identity cannot be empty".into());
    }
    if identity.len() > MAX_IDENTITY_BYTES {
        return Some(format!(
            "an imported identity is at most {MAX_IDENTITY_BYTES} bytes; this one is {}",
            identity.len()
        ));
    }
    if identity.starts_with("n:") || identity.starts_with("r:") {
        return Some(format!(
            "'{identity}' is in engram's own element id form (n:… / r:…); an imported identity must not be"
        ));
    }
    None
}

fn reverse_key(node: u64) -> Vec<u8> {
    let mut k = Vec::with_capacity(9);
    k.push(REVERSE_TAG);
    k.extend_from_slice(&node.to_be_bytes());
    k
}

fn owner_of(value: Option<Vec<u8>>) -> Option<u64> {
    value.and_then(|v| v.as_slice().try_into().ok().map(u64::from_be_bytes))
}

fn identity_text(node: u64, value: Option<Vec<u8>>) -> Result<Option<String>, GraphError> {
    match value {
        None => Ok(None),
        Some(bytes) => String::from_utf8(bytes)
            .map(Some)
            .map_err(|_| GraphError::Corrupt(format!("node {node}'s imported identity is not UTF-8"))),
    }
}

impl Graph {
    /// The forward row's key for `identity`: keyed wherever the store seals (the namespace's own name key, domain
    /// "identity"), an unkeyed BLAKE3 digest otherwise, as a constraint marker's.
    fn identity_forward_key(&self, identity: &str) -> Result<Vec<u8>, GraphError> {
        let digest: [u8; 16] = match self.marker_hasher()? {
            Some(h) => h.hash_bytes("identity", identity.as_bytes()),
            None => {
                let mut h = blake3::Hasher::new();
                h.update(b"engram-imported-identity-v1\0");
                h.update(identity.as_bytes());
                h.finalize().as_bytes()[..16].try_into().expect("16")
            }
        };
        let mut k = Vec::with_capacity(17);
        k.push(FORWARD_TAG);
        k.extend_from_slice(&digest);
        Ok(k)
    }

    /// Whether this graph has adopted any identity. Read once from the flag row, then held: the flag is never removed,
    /// and an adopt in this process sets it here as it writes the row.
    pub fn has_imported_identities(&self) -> bool {
        match self.identities_present.get() {
            IDENTITIES_PRESENT => true,
            IDENTITIES_ABSENT => false,
            _ => {
                // Absent is held too: only an adopt writes the row, and every adopt in this process sets the cell.
                let present = self.store.get(&self.kv, IDENTITY_FLAG).is_some();
                self.identities_present.set(if present { IDENTITIES_PRESENT } else { IDENTITIES_ABSENT });
                present
            }
        }
    }

    /// The imported identity of `node`, if it has one, as this read sees the store (a transaction's own writes
    /// included; read as the general accessors read, `Graph::store_get_peek`). A committed identity is served from the
    /// resolver cache once a read has found it (`identity_cache`, ledger L-2362), outside a point-in-time view and
    /// where this thread's key view admits the read; the read is recorded in a transaction's read set either way.
    pub fn imported_identity(&self, node: u64) -> Result<Option<String>, GraphError> {
        if !self.has_imported_identities() {
            return Ok(None);
        }
        counted!("graph.identity read a node's imported identity");
        let key = reverse_key(node);
        if let Some(own) = self.store_peek_buffered(&self.index, &key) {
            return identity_text(node, own);
        }
        let cacheable = self.view_ts().is_none();
        if cacheable && self.store.admits_read(&self.index) {
            if let Some(held) = crate::identity_cache::get(self.graph_id, node) {
                return Ok(Some(held.to_string()));
            }
        }
        // Taken before the read: a delete that commits across it moves it, and what was read is not put.
        let seen = self.identity_forgets.load(Ordering::SeqCst);
        let read = identity_text(node, self.store.get(&self.index, &key))?;
        if let (true, Some(identity)) = (cacheable, &read) {
            // That it may hold entries, for its drop (the cache registers it under its coordinate for a shred).
            if !self.identities_cached.load(Ordering::Acquire) {
                self.identities_cached.store(true, Ordering::Release);
            }
            let at = (self.realm(), self.namespace());
            crate::identity_cache::put_unless_forgotten(at, self.graph_id, node, identity, &self.identity_forgets, seen);
        }
        Ok(read)
    }

    /// Let go of the cached identities of `nodes`, whose deletes forgot them and are visible now: the forget epoch
    /// moves first, so a reader that read a row before the delete was visible does not put it back
    /// (`identity_cache`, ledger L-2362).
    pub(crate) fn let_go_of_forgotten_identities(&self, nodes: &[u64]) {
        self.identity_forgets.fetch_add(1, Ordering::SeqCst);
        for &node in nodes {
            crate::identity_cache::forget(self.graph_id, node);
        }
        counted!("graph.identity a commit let go of the identities its deletes forgot");
    }

    /// [`Graph::imported_identity`] read from the store alone: for the change feed, which names deleted nodes too,
    /// and must name each as the store has it when the feed is read.
    pub(crate) fn imported_identity_stored(&self, node: u64) -> Result<Option<String>, GraphError> {
        if !self.has_imported_identities() {
            return Ok(None);
        }
        counted!("graph.identity read a node's imported identity");
        identity_text(node, self.store_get_peek(&self.index, &reverse_key(node)))
    }

    /// Entries the identity resolver cache holds for this graph now (ledger L-2362).
    #[doc(hidden)]
    pub fn identities_cached_for_test(&self) -> usize {
        crate::identity_cache::held_for_test(self.graph_id)
    }

    /// This graph's `graph_id`, which the identity resolver cache keys its entries by, for a test that asks after the
    /// graph is dropped ([`identities_cached_of_graph_for_test`]).
    #[doc(hidden)]
    pub fn graph_id_for_test(&self) -> u64 {
        self.graph_id
    }

    /// A node's element id as it leaves the engine (an export row, a search procedure's `elementId` column, a change
    /// feed): its imported identity where it has one, else `n:<id>`.
    pub fn node_element_id(&self, node: u64) -> Result<String, GraphError> {
        Ok(self.imported_identity(node)?.unwrap_or_else(|| self.own_element_id('n', node)))
    }

    /// The node whose imported identity is `identity`, if any. The forward row is checked against the owner's reverse
    /// row, so a digest collision, or a row a crash stranded, answers `None`, never another node.
    pub fn node_by_identity(&self, identity: &str) -> Result<Option<u64>, GraphError> {
        if !self.has_imported_identities() || identity_refusal(identity).is_some() {
            return Ok(None);
        }
        counted!("graph.identity sought a node by its imported identity");
        let key = self.identity_forward_key(identity)?;
        let Some(owner) = owner_of(self.store_get_peek(&self.index, &key)) else {
            return Ok(None);
        };
        match self.store_get_peek(&self.index, &reverse_key(owner)) {
            Some(bytes) if bytes == identity.as_bytes() => Ok(Some(owner)),
            _ => {
                counted!("graph.identity forward row did not verify against its owner");
                Ok(None)
            }
        }
    }

    /// Give `node` the imported identity `identity` (ledger L-2348). Refused when:
    /// - the string is empty, over [`MAX_IDENTITY_BYTES`], or in engram's own `n:`/`r:` form;
    /// - the node does not exist;
    /// - the node already has a DIFFERENT identity (an identity is set once; the same one again is a no-op, so a
    ///   retried load is harmless);
    /// - another live node holds it (unique).
    ///
    /// Writes only the two index rows and, the first time, the kv flag. Its reads of both rows are RECORDED, so two
    /// transactions adopting one identity, or giving one node two, conflict at validation and one retries.
    pub fn adopt_identity(&self, node: u64, identity: &str) -> Result<(), GraphError> {
        if let Some(done) = self.own_txn_if_direct(|| self.adopt_identity(node, identity)) {
            return done;
        }
        if let Some(why) = identity_refusal(identity) {
            return Err(GraphError::BadPropertyValue(why));
        }
        let _fence = self.fence();
        let _latch = self.entity_latch(true, node);
        let Some(bytes) = self.store_get_w(&self.nodes, &node.to_be_bytes()) else {
            return Err(self.unseen_or_missing(&self.nodes, &node.to_be_bytes(), "node", node));
        };
        // Held to the session's scopes as a write to the node that adds nothing: the node must be one the session
        // sees and may WRITE, as for any primitive's write to it.
        if access::writes_checked() {
            let rec = Record::decode(&bytes).map_err(|e| GraphError::Corrupt(format!("{e:?}")))?;
            let target = self.write_target(true, &rec)?;
            access::authorize_write(access::WriteOp::AddLabels { target: &target, labels: &[] }, self)?;
        }
        let reverse = reverse_key(node);
        match self.store_get_w(&self.index, &reverse) {
            Some(held) if held == identity.as_bytes() => {
                counted!("graph.identity adopt of the identity a node already has");
                return Ok(());
            }
            Some(held) => {
                return Err(GraphError::ConstraintViolation(format!(
                    "node {node} already has the imported identity '{}'; an imported identity is set once",
                    String::from_utf8_lossy(&held)
                )));
            }
            None => {}
        }
        let forward = self.identity_forward_key(identity)?;
        if let Some(owner) = owner_of(self.store_get_w(&self.index, &forward)) {
            if owner != node {
                // Verify-on-hit: refused only against a LIVE owner that holds this very identity. A stranded or
                // colliding forward row is taken over.
                let live = self.store_get_w(&self.nodes, &owner.to_be_bytes()).is_some()
                    && self.store_get_w(&self.index, &reverse_key(owner)).as_deref() == Some(identity.as_bytes());
                if live {
                    counted!("graph.identity adopt refused: another node holds the identity");
                    return Err(GraphError::ConstraintViolation(format!(
                        "the imported identity '{identity}' is already node {owner}'s"
                    )));
                }
                counted!("graph.identity adopt took over a forward row no live node held");
            }
        }
        self.store_put(&self.index, &forward, StoredValue::Plain(node.to_be_bytes().to_vec()))
            .map_err(GraphError::Store)?;
        self.store_put(&self.index, &reverse, StoredValue::Plain(identity.as_bytes().to_vec()))
            .map_err(GraphError::Store)?;
        if self.store_get_w(&self.kv, IDENTITY_FLAG).is_none() {
            self.store_put(&self.kv, IDENTITY_FLAG, StoredValue::Plain(b"1".to_vec()))
                .map_err(GraphError::Store)?;
        }
        self.identities_present.set(IDENTITIES_PRESENT);
        counted!("graph.identity adopted");
        Ok(())
    }

    /// Whether an element id of this graph's is one only the graph knows: a
    /// node has an identity it was imported with, or the ids name the graph
    /// ([`Graph::ids_number`]).
    fn only_the_graph_names_its_ids(&self) -> bool {
        self.ids_number().is_some() || self.has_imported_identities()
    }

    /// Whether a lane that evaluates without the graph (batch.rs's columnar lanes, which evaluate with no hooks) must
    /// decline `q`: it calls `elementId()`, and this graph has imported identities, or ids that name it, which only
    /// the graph's own evaluation answers. Never true for a graph with neither. The statement is asked first, so one that
    /// does not call `elementId()` reads nothing.
    pub(crate) fn element_id_declines_query(&self, q: &engram_cypher::stmt::SingleQuery) -> bool {
        let declines = q.effects().functions.contains("elementid") && self.only_the_graph_names_its_ids();
        if declines {
            counted!("graph.identity a lane without the graph declined a statement calling elementId()");
        }
        declines
    }

    /// [`Graph::element_id_declines_query`] for a stage's clauses.
    pub(crate) fn element_id_declines_clauses<'a>(
        &self,
        clauses: impl IntoIterator<Item = &'a engram_cypher::stmt::Clause>,
    ) -> bool {
        let declines = clauses.into_iter().any(|c| c.effects().functions.contains("elementid"))
            && self.only_the_graph_names_its_ids();
        if declines {
            counted!("graph.identity a lane without the graph declined a statement calling elementId()");
        }
        declines
    }

    /// Delete `node`'s identity rows, inside the delete that removes the node: the reverse row, and the forward row
    /// where it is still this node's (ownership-checked, as `remove_owned_markers`). The identity is then free.
    pub(crate) fn forget_identity(&self, node: u64) -> Result<(), GraphError> {
        if !self.has_imported_identities() {
            return Ok(());
        }
        let reverse = reverse_key(node);
        let Some(held) = self.store_get_w(&self.index, &reverse) else {
            return Ok(());
        };
        self.store_delete_w(&self.index, &reverse);
        // The cached entry goes when the delete is visible: at the transaction's commit, or now for a direct delete,
        // which is visible as it is written.
        if self.in_txn() {
            self.txn_touch(|t| t.identities_forgotten.push(node));
        } else {
            self.let_go_of_forgotten_identities(&[node]);
        }
        if let Ok(identity) = std::str::from_utf8(&held) {
            let forward = self.identity_forward_key(identity)?;
            if owner_of(self.store_get_w(&self.index, &forward)) == Some(node) {
                self.store_delete_w(&self.index, &forward);
            }
        }
        counted!("graph.identity forgotten with its node");
        Ok(())
    }
}

/// Entries the identity resolver cache holds for the graph whose `graph_id` was `graph`, dropped or not (ledger
/// L-2362): what a test asks after the graph is gone.
#[doc(hidden)]
pub fn identities_cached_of_graph_for_test(graph: u64) -> usize {
    crate::identity_cache::held_for_test(graph)
}
