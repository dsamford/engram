//! A full-text index over relationships: `CREATE FULLTEXT INDEX notes FOR
//! ()-[r:SENT|LENT]-() ON EACH [r.note]`, and its question,
//! `db.index.fulltext.queryRelationships`.
//!
//! # Its documents
//!
//! The relationships of the index's types that have AT LEAST ONE WORD in a
//! covered property, and no other: one without is not counted, so no score
//! depends on it. Counted, they would drift: a relationship made or deleted
//! without a covered property is named by no log this index reads, and the
//! number of documents is part of every score.
//!
//! # How it is kept
//!
//! As a node index is: a [`TermIndex`] in memory, never written, built by its
//! first question or ahead of it by a warm, and carried on from a change log.
//! The log is the relationship properties' (`rel_prop_log`): a relationship
//! made, written or deleted notes every property it holds there, and its type
//! never changes, so no other log is asked. The relationship vector indexes
//! read the same log, so it is pruned to the oldest snapshot of all its
//! readers ([`Graph::rel_prop_log_floor`]), and where it can't be trusted all
//! of them build anew ([`Graph::retract_rel_prop_readers`]). Whoever reads the
//! log besides them adds a line to both.
//!
//! Its indexes have a cache of their own: a node index and a relationship
//! index may have borne one name over one word, `Note` the label and `Note`
//! the type. It holds the words of its properties, so whatever empties the
//! node indexes' cache empties it too.
//!
//! # Who is answered
//!
//! Whoever sees every relationship of the graph and may read every property
//! the index covers. To a session that sees only some labels or types the
//! statement's rewrite refuses the call before anything is read
//! (`access::Enforcer`): a score is made of how many documents there are, how
//! many have the word and how long they are, and the hidden ones are in all
//! three. To one that may not read a covered property the index doesn't exist
//! (`access::hold_call`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use engram_cypher::Value;
use engram_observe::counted;
use engram_store::PropertyId;
use engram_store::fulltext::analyzers::{Analyzer, ReadBy};
use engram_store::term::{DocChange, FieldContent, FieldId, TermIndex, document_at, string_of_tagged};

use crate::derived::{Slot, Snapshot};
use crate::fulltext_analyzers::term_key;
use crate::fulltext_ask::{Documents, bm25_hits};
use crate::schema::{FulltextWindow, IndexDef};
use crate::stmt_memory::{Charge, graph_err};
use crate::{CatchUpStamp, FulltextIndexStats, Graph, GraphError, SpentOn, TermKey};

/// What the build holds for each relationship that has a word, until the
/// index stands: its id, in a set.
const FOUND_BYTES: u64 = 16;

/// A relationship that is no document: gone, of another type, or without a
/// word.
fn no_document() -> DocChange {
    DocChange { gone: true, ..DocChange::default() }
}

/// `change` as this index takes it: a document only where some field has a
/// word.
fn worded(change: DocChange) -> DocChange {
    let words = |(_, content): &(FieldId, Option<FieldContent>)| content.as_ref().is_some_and(|c| c.len > 0);
    if change.fields.iter().any(words) { change } else { no_document() }
}

/// Whether the relationship whose record is `bytes` is of one of `types`:
/// `None` where the record names no type.
fn is_of(bytes: &[u8], types: &[u32]) -> Option<bool> {
    match engram_store::get_property(bytes, crate::P_TYPE).as_deref().and_then(crate::decode_prop_opt) {
        Some(Value::Int(t)) if t >= 0 => Some(types.iter().any(|of| i64::from(*of) == t)),
        _ => None,
    }
}

impl Graph {
    /// `db.index.fulltext.queryRelationships(index, query)`: the
    /// relationships of a RELATIONSHIP full-text index with a word of
    /// `query`, best first, scored as `queryNodes` scores nodes.
    pub fn fulltext_query_relationships(
        &self,
        index: &str,
        query: &str,
        window: FulltextWindow,
    ) -> Result<Vec<(Value, f64)>, GraphError> {
        self.fulltext_query_relationships_over(index, self.index_def(index)?, query, window)
    }

    /// [`Self::fulltext_query_relationships`] over `def`, the definition of
    /// `index` its caller read and held, `None` if there was none: a second
    /// read could find another index of the name, which nothing held.
    pub(crate) fn fulltext_query_relationships_over(
        &self,
        index: &str,
        def: Option<IndexDef>,
        query: &str,
        window: FulltextWindow,
    ) -> Result<Vec<(Value, f64)>, GraphError> {
        let refuse = |why: String| Err(GraphError::SchemaConflict(why));
        let Some(def) = def else {
            return refuse(format!("no such index `{index}`"));
        };
        let IndexDef::Fulltext { labels: types, props, analyzer, on_relationships, .. } = def else {
            return refuse(format!("`{index}` is not a fulltext index"));
        };
        let by = window.read_by(analyzer);
        if !on_relationships {
            return refuse(format!(
                "`{index}` is a node fulltext index: query it with db.index.fulltext.queryNodes"
            ));
        }
        // An index an ENCRYPT raced its CREATE over is neither built nor
        // served.
        if let Some(p) = props.iter().find(|p| self.is_encrypted_property(p)) {
            return refuse(format!(
                "index `{index}` covers the encrypted property `{p}`: it is neither built nor served (drop the index)"
            ));
        }
        if self.bm25_scoring.get() {
            if let Some(hits) = self.rel_fulltext_bm25(index, &types, &props, by, query, window.reach())? {
                counted!("graph.fulltext answered from the index");
                return Ok(window.apply(hits));
            }
            counted!("graph.fulltext index declined");
        }
        counted!("graph.fulltext fell back to a scan");
        let documents = Documents {
            listed: &|name| self.rel_ids_of_type(name),
            read: &|id| self.rel_of(id, &types),
            wordless: false,
            by,
        };
        Graph::bm25_by_scan(&types, &props, query, &documents).map(|hits| window.apply(hits))
    }

    /// Relationship `id` as the statement sees it, if it is of one of
    /// `types`.
    pub(crate) fn rel_of(&self, id: u64, types: &[String]) -> Result<Option<Value>, GraphError> {
        Ok(self.rel(id)?.filter(|r| types.contains(&r.rel_type)).map(|r| r.to_value()))
    }

    /// The answer of the term index, or `None` to scan.
    fn rel_fulltext_bm25(
        &self,
        index: &str,
        types: &[String],
        props: &[String],
        by: ReadBy,
        query: &str,
        reach: Option<usize>,
    ) -> Result<Option<Vec<(Value, f64)>>, GraphError> {
        let Some(idx) = self.ensure_rel_term_index(index, types, props, by.documents)? else {
            // Stopped while it waited on the index's build or built it: it
            // is answered as stopped, and never by the scan.
            if crate::cancel::cancel_requested() {
                return Err(GraphError::Cancelled);
            }
            return Ok(None);
        };
        // What the statement's own copy holds, until its hits are built.
        let mut copy = Charge::new();
        let Some(idx) = self.rel_term_index_with_own_writes(idx, types, props, &mut copy)? else {
            return Ok(None);
        };
        bm25_hits(&idx, by.question, query, reach, &|id| self.rel_of(id, types)).map(Some)
    }

    /// The term index over `types`' `props`, as current as every write
    /// recorded so far: as it stands, carried on from the log, or built. `None`
    /// where the scan answers, a property nobody has written among the
    /// reasons, and where the statement was stopped.
    pub(crate) fn ensure_rel_term_index(
        &self,
        index: &str,
        types: &[String],
        props: &[String],
        analyzer: Analyzer,
    ) -> Result<Option<Arc<TermIndex>>, GraphError> {
        // Asked here as well as where a question is answered: a warm asks
        // no question.
        if props.iter().any(|p| self.is_encrypted_property(p)) {
            counted!("graph.term index over an encrypted property not built");
            return Ok(None);
        }
        let tokens: Option<Vec<u32>> = props.iter().map(|p| self.token_peek("prop:", &self.props, p)).collect();
        let Some(prop_tokens) = tokens else {
            return Ok(None);
        };
        self.index_build_seam();
        let slot = self.rel_term_slot(term_key(index, types, props, analyzer));
        let epoch = || prop_tokens.iter().map(|t| self.rel_prop_epoch(*t)).max().unwrap_or(0);

        if let Some(snap) = slot.load() {
            let carried = self.incremental_caches.get();
            if snap.at >= self.store.now_ts() || (carried && snap.at >= epoch()) {
                counted!("graph.relationship term index still current");
                return Ok(Some(Arc::clone(&snap.value)));
            }
            if carried {
                if let Some(next) = self.rel_term_index_caught_up(&slot, &snap, &prop_tokens, types) {
                    return Ok(Some(next));
                }
            }
        }
        let _spent = crate::spent::spending(SpentOn::Term);
        let Some(_build) = slot.enter_build_unless(&crate::cancel::cancel_requested) else {
            counted!("graph.a statement stopped while it waited on another's build");
            crate::statement_view::note_cut_short();
            return Ok(None);
        };
        if let Some(snap) = slot.load() {
            if snap.at >= epoch() {
                counted!("graph.relationship term index built by another worker");
                return Ok(Some(Arc::clone(&snap.value)));
            }
        }
        // A transaction's view of its snapshot takes the index from its
        // graph, carried to the snapshot, as a node index is taken.
        let key = term_key(index, types, props, analyzer);
        if let Some(idx) = self.view_seeded(|graph, ts| graph.rel_term_index_at_view_point(&key, ts, self)) {
            counted!("graph.a view of a transaction's snapshot took a relationship term index from its graph");
            // Encrypted since it was looked at, it is kept nowhere, as a build
            // is not, below.
            let kept = self.may_keep_build_over(prop_tokens.iter().copied());
            if kept {
                slot.publish(self.store.now_ts(), Arc::clone(&idx));
            } else {
                self.rel_term_cache.borrow_mut().retain(|_, s| !Arc::ptr_eq(s, &slot));
            }
            return Ok(Some(idx));
        }
        // The logs before the scan, so that no write falls between the two.
        for t in &prop_tokens {
            self.rel_prop_log.borrow_mut().entry(*t).or_insert_with(|| self.new_rel_prop_log());
        }
        let at = self.store.now_ts();
        let held = self.held_before_the_members(at);
        // `_gathered` keeps the ids on the statement's meter till the index
        // stands.
        let (found, _gathered) = self.rels_with_a_word(&prop_tokens, types, analyzer, at)?;
        let rows = found.len();
        counted!("graph.relationship term index built");
        if !crate::WARMING_TERMS.with(std::cell::Cell::get) {
            crate::counters::TERM_INDEX_BUILDS_BY_READERS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        let stopped = std::cell::Cell::new(false);
        let bodies = found.into_iter().map(|id| id.to_be_bytes().to_vec());
        let idx = Arc::new(TermIndex::build_by(
            analyzer,
            &self.store,
            &self.rels,
            prop_tokens.iter().map(|t| PropertyId(*t)).collect(),
            at,
            crate::stoppable_input(bodies, &slot, &stopped),
        ));
        if stopped.get() {
            counted!("graph.a term or trigram index build was stopped with its statement");
            crate::statement_view::note_cut_short();
            return Ok(None);
        }
        // Encrypted since it was looked at, a property was read in the clear
        // into a slot the ENCRYPT may never have seen: the index serves this
        // statement, and no cache keeps it.
        if !self.may_keep_build_over(prop_tokens.iter().copied()) {
            self.rel_term_cache.borrow_mut().retain(|_, s| !Arc::ptr_eq(s, &slot));
            return Ok(Some(idx));
        }
        for t in &prop_tokens {
            self.widen_rel_prop_log(*t, rows);
        }
        slot.publish(held, Arc::clone(&idx));
        for t in &prop_tokens {
            self.prune_rel_prop_log(*t);
        }
        Ok(Some(idx))
    }

    /// The tokens of `types`, of those a relationship has ever been of. Asked
    /// once the point the relationships are read at is taken, never before: a
    /// type first written between the two would be missed, its relationships
    /// passed over, and the index judged current without them from then on.
    fn tokens_of_types(&self, types: &[String]) -> Vec<u32> {
        types.iter().filter_map(|t| self.token_peek("typ:", &self.types, t)).collect()
    }

    /// The relationships of `types` that have a word in one of `props`, as
    /// `analyzer` reads it and as they stood at `at`: each property's column
    /// over all relationships, and
    /// the type of each that has a word, read from its record. What is held
    /// is on the meter of the statement whose question builds the index, for
    /// as long as the look handed back beside it lives, and its stop is heard
    /// as the columns are walked.
    fn rels_with_a_word(
        &self,
        props: &[u32],
        types: &[String],
        analyzer: Analyzer,
        at: u64,
    ) -> Result<(BTreeSet<u64>, crate::build_budget::ScanStop), GraphError> {
        let types = self.tokens_of_types(types);
        let found: std::cell::RefCell<BTreeSet<u64>> = std::cell::RefCell::default();
        let mut stop = crate::build_budget::ScanStop::statement();
        for prop in props {
            let mut corrupt: Option<GraphError> = None;
            let complete = self.store.scan_column_each(
                &self.rels,
                &[],
                *prop,
                at,
                &mut |read| stop.look(read.saturating_add(found.borrow().len() as u64 * FOUND_BYTES)),
                &mut |body, tagged| {
                    let has_a_word = || string_of_tagged(tagged).is_some_and(|t| analyzer.finds_a_word(&t));
                    let Ok(id) = <[u8; 8]>::try_from(body).map(u64::from_be_bytes) else {
                        return;
                    };
                    if corrupt.is_some() || found.borrow().contains(&id) || !has_a_word() {
                        return;
                    }
                    let Some(record) = self.store.get_at(&self.rels, body, at) else {
                        return;
                    };
                    match is_of(&record, &types) {
                        Some(true) => {
                            found.borrow_mut().insert(id);
                        }
                        Some(false) => {}
                        None => corrupt = Some(GraphError::Corrupt(format!("relationship {id} lacks type"))),
                    }
                },
            );
            if let Some(e) = corrupt {
                return Err(e);
            }
            if !complete {
                return Err(stop.stopped());
            }
        }
        let found = found.into_inner();
        // The last of them too, found since the walk's last look.
        if !stop.look(found.len() as u64 * FOUND_BYTES) {
            return Err(stop.stopped());
        }
        Ok((found, stop))
    }

    /// `snap` carried on from the logs of its properties, or `None` to build
    /// anew: each relationship they name since is read again, as the build
    /// reads it, so the result is what a build at the same stamp gives.
    fn rel_term_index_caught_up(
        &self,
        slot: &Slot<TermIndex>,
        snap: &Snapshot<TermIndex>,
        props: &[u32],
        types: &[String],
    ) -> Option<Arc<TermIndex>> {
        let mut bodies: BTreeSet<Vec<u8>> = BTreeSet::new();
        let mut stamp = CatchUpStamp::above(snap.at);
        for t in props {
            // Taken under the log's lock, read after it.
            let delta = {
                let logs = self.rel_prop_log.borrow();
                let log = logs.get(t)?;
                if !log.covers(snap.at) {
                    return None;
                }
                stamp.look(self, log.epoch());
                log.delta_since(snap.at)
            };
            self.fire_catch_up_section_hook();
            bodies.extend(delta.iter().map(|(_, (body, _))| body.clone()));
        }
        let fields: Vec<PropertyId> = props.iter().map(|t| PropertyId(*t)).collect();
        let at = self.store.now_ts();
        let types = self.tokens_of_types(types);
        let analyzer = snap.value.analyzer();
        let mut changes: BTreeMap<Vec<u8>, DocChange> = BTreeMap::new();
        for body in bodies {
            // Its statement is told to stop: the build, which is next, hears
            // it and says so.
            if crate::cancel::cancel_requested() {
                return None;
            }
            let ours = self.store.get_at(&self.rels, &body, at).is_some_and(|r| is_of(&r, &types) == Some(true));
            let change = if ours {
                worded(document_at(&self.store, &self.rels, &fields, analyzer, &body, at))
            } else {
                no_document()
            };
            changes.insert(body, change);
        }
        let next = Arc::new(snap.value.with_changes(&changes, at)?);
        counted!("graph.relationship term index incrementally maintained");
        slot.publish(stamp.at(), Arc::clone(&next));
        for t in props {
            self.prune_rel_prop_log(*t);
        }
        Some(next)
    }

    /// This graph's index `key` as it stood at `ts`, for `view`, a view of one
    /// of its transactions' snapshots there: the index as this graph holds it,
    /// whichever side of `ts` it stands, with every relationship its
    /// properties' logs name since the older of the two read again through
    /// `view`. Exact on the grounds of a node index's
    /// (`Graph::term_index_at_view_point`); a relationship's type never
    /// changes, so no other log is asked. `None`, and the view builds the
    /// index: this graph holds none, a log is younger than the snapshot or no
    /// longer reaches it, or more changed than is worth carrying.
    fn rel_term_index_at_view_point(&self, key: &TermKey, ts: u64, view: &Graph) -> Option<Arc<TermIndex>> {
        let (_, types, props) = key;
        let slot = self.rel_term_cache.borrow().get(key).cloned()?;
        // Its graph's build in flight is waited for, under the view's
        // statement's stop, rather than made a second time beside it.
        if slot.load().is_none() {
            let _spent = crate::spent::spending(SpentOn::Term);
            drop(slot.enter_build_unless(&crate::cancel::cancel_requested));
        }
        let held = slot.load()?;
        let tokens = props.iter().map(|p| self.token_peek("prop:", &self.props, p)).collect::<Option<Vec<u32>>>()?;
        if !self.settle_writers_visible_now() {
            return None;
        }
        let since = held.at.min(ts);
        let mut named: BTreeSet<Vec<u8>> = BTreeSet::new();
        for t in &tokens {
            let delta = {
                let logs = self.rel_prop_log.borrow();
                logs.get(t).filter(|log| since >= log.born() && log.covers(since))?.delta_since(since)
            };
            named.extend(delta.iter().map(|(_, (body, _))| body.clone()));
        }
        if named.is_empty() {
            return Some(Arc::clone(&held.value));
        }
        if named.len() > crate::view_seed_reads_max(held.value.doc_count()) {
            return None;
        }
        let fields: Vec<PropertyId> = tokens.iter().map(|t| PropertyId(*t)).collect();
        let types = view.tokens_of_types(types);
        let as_it_stood = |body: Vec<u8>| {
            let ours = view.store.get_at(&view.rels, &body, ts).is_some_and(|r| is_of(&r, &types) == Some(true));
            let change = if ours {
                worded(document_at(&view.store, &view.rels, &fields, held.value.analyzer(), &body, ts))
            } else {
                no_document()
            };
            (body, change)
        };
        let changes: BTreeMap<Vec<u8>, DocChange> = named.into_iter().map(as_it_stood).collect();
        Some(Arc::new(held.value.with_changes(&changes, ts)?))
    }

    /// How many documents the largest full-text index over relationship
    /// property `token` has: what a transaction's view can carry of it goes by
    /// that (`Graph::snapshot_log_floor_in`).
    pub(crate) fn rel_term_docs_at_most(&self, token: u32) -> usize {
        let over = |props: &[String]| props.iter().any(|p| self.token_peek("prop:", &self.props, p) == Some(token));
        let cache = self.rel_term_cache.borrow();
        let held = cache.iter().filter(|((_, _, props), _)| over(props)).filter_map(|(_, slot)| slot.load());
        held.map(|snap| snap.value.doc_count()).max().unwrap_or(0)
    }

    /// `idx` with the active transaction's own writes laid over it: every
    /// relationship it made, deleted or wrote a covered property of, read as
    /// the transaction sees it. The copy is the statement's and is kept
    /// nowhere. `idx` itself where it wrote none; `None` where it wrote more
    /// than an index takes in one step, and the scan answers. `held` is
    /// charged what the copy holds before it is made.
    pub(crate) fn rel_term_index_with_own_writes(
        &self,
        idx: Arc<TermIndex>,
        types: &[String],
        props: &[String],
        held: &mut Charge,
    ) -> Result<Option<Arc<TermIndex>>, GraphError> {
        if !self.in_txn_with_writes() {
            return Ok(Some(idx));
        }
        let mut touched: BTreeSet<u64> = BTreeSet::new();
        for t in props.iter().filter_map(|p| self.token_peek("prop:", &self.props, p)) {
            touched.extend(self.txn_touched_rel_ids(t));
        }
        if touched.is_empty() {
            return Ok(Some(idx));
        }
        let mut bytes = idx.docs_bytes() as u64;
        held.set(bytes).map_err(graph_err)?;
        let mut changes: BTreeMap<Vec<u8>, DocChange> = BTreeMap::new();
        for id in touched {
            crate::cancel::check().map_err(graph_err)?;
            let change = match self.rel(id)?.filter(|r| types.contains(&r.rel_type)) {
                Some(rel) => {
                    let content = |(f, p): (usize, &String)| match rel.props.get(p) {
                        Some(Value::Str(text)) => (f as FieldId, Some(FieldContent::by(idx.analyzer(), text))),
                        _ => (f as FieldId, None),
                    };
                    worded(DocChange { fields: props.iter().enumerate().map(content).collect(), whole: true, gone: false })
                }
                None => no_document(),
            };
            // Each term twice: as it was read, and in the copy's postings.
            let terms = change.fields.iter().filter_map(|(_, c)| c.as_ref()).flat_map(|c| &c.freqs);
            bytes += terms.map(|(term, _)| 2 * (term.len() + 48) as u64).sum::<u64>();
            held.set(bytes).map_err(graph_err)?;
            changes.insert(id.to_be_bytes().to_vec(), change);
        }
        Ok(idx.with_changes(&changes, self.store.now_ts()).map(Arc::new))
    }

    /// The slot of the index `key` names, made if there is none. At the
    /// cache's bound the least recently asked index is let go of, never one in
    /// its build.
    fn rel_term_slot(&self, key: TermKey) -> Arc<Slot<TermIndex>> {
        let held = self.rel_term_cache.borrow().get(&key).cloned();
        let slot = held.unwrap_or_else(|| {
            // Read from the store, so before the cache's lock is taken.
            let bound = self.term_cache_bound(true);
            let mut cache = self.rel_term_cache.borrow_mut();
            if !cache.contains_key(&key) && cache.len() >= bound {
                let idle = cache.iter().filter(|(_, slot)| slot.try_enter_build().is_some());
                let victim = idle.min_by_key(|(_, slot)| slot.used()).map(|(k, _)| k.clone());
                if let Some(victim) = victim {
                    cache.remove(&victim);
                    counted!("graph.term index let go of at the term cache's bound");
                }
            }
            Arc::clone(cache.entry(key).or_insert_with(|| Arc::new(Slot::default())))
        });
        slot.touch_as_asked();
        slot
    }

    /// Build full-text index `index`, over nodes or over relationships, ahead
    /// of its first question, as a warm does: whether it stands.
    pub(crate) fn warm_term_index(
        &self,
        index: &str,
        names: &[String],
        props: &[String],
        analyzer: Analyzer,
        on_relationships: bool,
    ) -> bool {
        crate::as_the_warm(|| {
            if on_relationships {
                self.ensure_rel_term_index(index, names, props, analyzer).is_ok_and(|built| built.is_some())
            } else {
                self.ensure_term_index(index, names, props, analyzer).is_some()
            }
        })
    }

    /// How many relationships are of `types`: what a warm weighs an index by.
    pub(crate) fn rels_of_types(&self, types: &[String]) -> u64 {
        self.type_edge_count(&Some(self.tokens_of_types(types)))
    }

    /// The oldest snapshot any reader of relationship property `token`'s log
    /// stands at: what the log is pruned to. `None` where nothing reads it.
    pub(crate) fn rel_prop_log_floor(&self, token: u32) -> Option<u64> {
        let over = |props: &[String]| props.iter().any(|p| self.token_peek("prop:", &self.props, p) == Some(token));
        let cache = self.rel_term_cache.borrow();
        let texts = cache.iter().filter(|((_, _, props), _)| over(props)).filter_map(|(_, slot)| slot.load().map(|s| s.at));
        texts.chain(self.rel_vector_log_floor(token)).min()
    }

    /// Have every reader of the relationship properties' logs build anew: the
    /// answer to a log that can't be trusted.
    pub(crate) fn retract_rel_prop_readers(&self) {
        self.retract_rel_vector_indexes();
        self.retract_rel_indexes();
        for slot in self.rel_term_cache.borrow().values() {
            slot.retract();
        }
    }

    /// What relationship full-text index `name` holds right now, as last
    /// published: `None` until a question or a warm has built it. As
    /// [`Graph::fulltext_index_stats`] tells it of a node index.
    #[must_use]
    pub fn relationship_fulltext_index_stats(&self, name: &str) -> Option<FulltextIndexStats> {
        let cache = self.rel_term_cache.borrow();
        let snap = cache.iter().find(|((n, _, _), _)| n == name).and_then(|(_, slot)| slot.load())?;
        Some(FulltextIndexStats { docs: snap.value.doc_count(), pending: snap.value.overlay_len() })
    }
}
