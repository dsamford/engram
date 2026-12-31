//! The change feed — the remediation plan's A5: Neo4j's `db.cdc.earliest`,
//! `db.cdc.current` and `db.cdc.query`, read from the commit log.
//!
//! # What it reads
//!
//! The store's commit log already holds every committed write, in commit
//! order, stamped with its commit timestamp (`engram-log`, "CDC tails it").
//! The feed reads the entries for THIS graph's node and relationship records
//! — its realm and namespace, so one tenant's feed never shows another's
//! writes — and turns each into an event: which entity, created, updated or
//! deleted, its labels or type, and the properties that changed.
//!
//! # Change identifiers
//!
//! A change identifier names a POSITION in THIS graph's own stream of
//! changes: a commit of the graph, and how many of that commit's records of
//! the graph's nodes and relationships the feed has read past — every one,
//! a value written again and a change no session sees among them. It
//! counted the commit's changes, and whether a record is a change depends on
//! its before-image: one lost to a release and a compaction made a value
//! written again read as a creation, and the commit's later changes were
//! numbered otherwise than the ids already handed out (ledger L-1804).
//! Counted by records, a position never depends on a before-image. It is
//! never a log position or the store's clock, which every
//! tenant's commits move — a feed that handed those out let one tenant count
//! another's commits (the security review's H4). The position is sealed for
//! the session ([`crate::positions`]): an authenticated Bolt session's opens
//! only in its realm and only for this namespace, and an unauthenticated
//! one's is the clear `eg:<ts>.<n>`. It survives a restart: a commit's
//! timestamp is durable.
//!
//! `db.cdc.current()` is the position after the graph's last change — its
//! own commit point — so a query from it returns only what commits later;
//! `db.cdc.earliest()` is the position before its first change still held.
//! Every event carries the position AFTER itself as its `id`, so a consumer
//! that stores the last id it processed and resumes from it sees each change
//! once, and one that stores it before processing sees each change at least
//! once — also from the middle of a transaction. A query returns at most
//! `limit` events (10,000 by default): page by resuming from the last id.
//! An event's `txId` is a bookmark of its commit, which `BEGIN
//! {engram.asOf}` can open to read the graph as that commit left it.
//!
//! The log is released only between commits, so the oldest commit it holds
//! is whole. A position before the oldest held commit is refused by name —
//! unless nothing of this graph was committed after it, when there is
//! nothing to have lost. So is one inside a commit a release took: the
//! changes of the commit after it went with it. A position at the graph's
//! last commit was once taken for one past it, so an event's id inside a
//! released last commit was answered with none of the changes after it
//! (ledger L-1803). The id of the last change of its commit that the
//! session sees says so ([`LAST_SEEN`]), and every event's id names the view
//! of the graph it was handed to: a keyed hash of the encrypted properties
//! withheld from its session, and of those it reads decrypted with the first
//! column key generation each is read under ([`Graph::view_mark`]), which are
//! what decides which of a commit's changes a session sees — a property
//! decrypted by force and encrypted again under the same key opens the log's
//! old values again, and its view is not the one between (ledger L-1900). The walk reads on from such an
//! id as from any position. A release that took its commit is judged as of a
//! position past the commit for a statement of the same view, since nothing
//! that view reads came after it. Which change is a view's last is its own,
//! from what it sees, as an event's `seq` is: a change it cannot see after
//! it — a write to a property withheld from it — neither moves its id nor
//! makes a release refuse it, which would tell it a withheld property
//! changed there. Any other view — another session's that sees more, or the
//! same consumer's once it is granted `DECRYPT` — may see a change after the
//! id that the release took, so the id is judged as the count it carries: it
//! is refused once its commit is gone, whether or not such a change
//! followed, so the refusal tells it nothing, and it is never answered
//! short. Before a release, any view reads on from it as from its own id. So
//! two sessions that see different properties are handed different ids for
//! one event, and whoever holds both learns nothing from whether they match.
//! A read decodes its whole walk under the one catalogue of encrypted
//! properties its ids' mark was taken from, and is read again when an
//! `ENCRYPT`, a `DECRYPT FORCE` or a shred changed which of them are
//! withheld from its session while it read ([`GraphError::ColumnsChanged`]
//! when one did at every attempt); one that leaves the same properties
//! withheld neither runs it again nor refuses it. So is a read whose
//! statement, as an attempt begins, opens a property it reads decrypted
//! under other column key generations than the graph names then, which no
//! change of what is withheld shows. A statement that began before a
//! `ROTATE COLUMN KEY` holds no key of the new generation, and a change
//! written under it would read to it as none. One that began before a
//! `DECRYPT FORCE`, or before a reseal's end took its key's old generations
//! out of the catalogue, still opens what the log holds sealed under them
//! until they are destroyed, which a statement begun since reads as absent,
//! and resumed from that statement's id of the change before such a value
//! would be judged past its commit. Either is refused as one to run again,
//! never answered with ids that skip a change or from ids that skipped one.
//! Such a change landing while an attempt reads the log is answered as
//! read: the walk ends where the log stood as the attempt began, before a
//! value could be sealed under a generation named later, and the statement
//! still opens what it read under one taken out.
//!
//! # A store that seals at rest
//!
//! There the log holds each value as its tenant's envelope, and the feed
//! opens it through the running statement's key view, as every read does:
//! a namespace outside the view is refused, a shredded realm reads as absent,
//! and an encrypted property is opened only for a statement entitled to it,
//! and counted for the audit trail like any other read of it.
//!
//! # Before-images
//!
//! An update's changed keys, and its `before` state, need the record as it
//! was before the write. The log itself holds that — the previous entry for
//! the same key — so the feed looks for it there, first in what it has
//! already scanned and then backwards from the query's start: once per
//! query, over at most [`CDC_PRIOR_SCAN`] of this graph's entries. Where the
//! log does not hold it within that (the in-memory log is released once
//! durable elsewhere, `--keep-full-log` keeps it), the store's own version
//! below the commit is read instead, and the event's metadata says so
//! (`beforeImage: 'store'`). Once the log has been released, compaction keeps
//! every version a record it still holds superseded
//! (`engram_store::Store::before_images_retired_below`), so that read is
//! exact for every record of the window. A version compaction may have
//! retired all the same — before the log was released, past a log never
//! released further back than the scan, in segments an earlier process
//! compacted, of a graph a history purge took — reads as absent, and the
//! update as a creation; to a session that withholds a property, where a
//! write to that property alone would read as a change it sees, such a read
//! is refused as one below the window (ledger L-1864) — unless the log was
//! never released nor rewritten by a purge, and so still holds the key's
//! previous write: the before-image is then read from it, past the scan's
//! bound, through the graph's index of its log by key ([`FeedKeys`], ledger
//! L-1923). Where the graph holds none — its share of the derived-index bytes
//! or the memory ceiling had no room for it — a pass down the log looks for
//! it within [`CDC_WHOLE_LOG_SCAN`] more of this graph's entries a query, and
//! a key whose previous write lies further back, or a creation whose key was
//! never written, on a graph whose log below the position holds more than
//! that, is refused all the same. A log never released (`earliest` is
//! `eg:0`) answers exactly every before-image of a key written within that
//! window. On a log released or purged, such a view's `db.cdc.earliest()` is
//! before the graph's first change committed after what a compaction may
//! have retired ([`Graph::cdc_earliest`], ledger L-1922), so a consumer
//! refused below it starts again where every change it sees is answered.
//!
//! # Cost
//!
//! The feed reads only this graph's entries of the shared log
//! (`Store::log_range_of`), so a query's work — and the time it holds the
//! log latch every commit takes — follows this graph's changes, never
//! another tenant's (the rev 275 review). Each step copies at most
//! [`CDC_SCAN_CHUNK`] of them under the latch.
//!
//! Below its position a query reads at most [`CDC_PRIOR_SCAN`] of the
//! graph's entries, once, remembering each key it meets. A view that
//! withholds a property needs more on a log kept whole (`--keep-full-log`),
//! for before-images a compaction took from the store, and finds it in the
//! graph's index of its log by key ([`FeedKeys`], ledger L-1923): read once,
//! by the first such read, its keys alone copied a chunk a latch hold, and
//! caught up by each read after with what the log gained since, so a
//! consumer catching up through `H` entries of history reads them once, not
//! on every page. Reads catch it up in turn, a step each, taken in the order
//! they asked, so one waits a step for each read ahead of it; a point-in-time
//! view's read catches up its graph's index as the graph's own do. The index
//! holds a position for each of the graph's writes and an entry for each of
//! its keys — about 16 and 128 bytes — against the graph's share of the
//! derived-index bytes, is given back with its undeclared indexes, and is
//! let go of once the log is released or purged. Where it does not fit, a
//! query passes down the log instead, once for each chunk of its walk that
//! needs it, looking for that chunk's keys alone, at most
//! [`CDC_WHOLE_LOG_SCAN`] entries a query (ledger L-1864's re-review): a
//! creation's pass reads to the log's start, so such a consumer pays on each
//! page a read of the graph's log below its position, up to that budget, and
//! past it is refused.
//!
//! Whether it fits is found once (ledger L-1923's re-review). An index whose
//! positions alone, counted before any entry is read, would not fit is never
//! begun; one that does not fit part way is let go of, having read into it
//! at most what the share had room for; and either decline is remembered,
//! so the reads after it — the walk's next chunk, the next page — take the
//! pass at once, reading nothing into the index, until room for the whole
//! index, as the declined catch-up reckoned it, has appeared. A catch-up
//! lets go of the graph's undeclared indexes to make room only where the
//! whole index, reckoned at what it has held an entry so far, would fit once
//! they are gone; and a point-in-time view's declined step leaves its
//! graph's index as it stood.
//!
//! # Values
//!
//! Events carry labels, types, endpoints and the NAMES of the properties that
//! changed. Property VALUES are included only when asked for
//! (`{includeValues: true}`): a feed is often shipped further than the data it
//! describes, and the names are what a reconciler needs to decide what to
//! re-read.

use std::collections::{BTreeMap, BTreeSet};

use engram_cypher::Value;
use engram_key::KeyPrefix;
use engram_observe::counted;
use engram_store::{LogOpener, Record, Store};

use crate::columns::Withheld;
use crate::{Graph, GraphError};

/// What each key held before a position: `(is a relationship, key body)` to
/// its value, `None` for absent.
type Prior = BTreeMap<(bool, Vec<u8>), Option<Vec<u8>>>;

/// Entries read per step when scanning the log, forwards or back.
const CDC_SCAN_CHUNK: u64 = 4_096;

/// This graph's entries a query reads back from its start for before-images,
/// at most: past them a before-image is read from the store.
pub const CDC_PRIOR_SCAN: usize = 65_536;

/// This graph's entries a query of a view that withholds a property reads
/// back past [`CDC_PRIOR_SCAN`], at most, on a log kept whole, for the
/// before-images a compaction may have taken from the store, where its graph
/// holds no index of its log by key (`FeedKeys`, ledger L-1923): past them
/// the read is refused as one below the window, as it is where the log
/// cannot answer. Copied in steps of 4,096 under the log latch every commit
/// takes (ledger L-1864's re-review).
pub const CDC_WHOLE_LOG_SCAN: usize = 1 << 20;

#[cfg(any(test, feature = "race-hooks-for-test"))]
std::thread_local! {
    static WHOLE_LOG_SCAN_FOR_TEST: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

/// Hold the change-feed reads on this thread to `entries` past
/// [`CDC_PRIOR_SCAN`] in place of [`CDC_WHOLE_LOG_SCAN`] — `None` puts it
/// back — so a test reaches the bound without a million writes. Only in a
/// build with the `race-hooks-for-test` feature.
#[doc(hidden)]
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub fn set_cdc_whole_log_scan_for_test(entries: Option<usize>) {
    WHOLE_LOG_SCAN_FOR_TEST.with(|b| b.set(entries));
}

/// [`CDC_WHOLE_LOG_SCAN`], or what a test set in its place.
fn whole_log_scan() -> usize {
    #[cfg(any(test, feature = "race-hooks-for-test"))]
    if let Some(entries) = WHOLE_LOG_SCAN_FOR_TEST.with(std::cell::Cell::get) {
        return entries;
    }
    CDC_WHOLE_LOG_SCAN
}

/// Events a query returns when it names no `limit`.
pub const CDC_DEFAULT_LIMIT: usize = 10_000;

/// The bit of an event id's count that says the change it follows was the
/// last of its commit that the view it was handed to saw (ledger L-1803): a
/// release of the commit took nothing that view reads after it. Never set
/// in `u64::MAX`, the position past all of a commit, whose count reads as
/// that whatever its bits.
const LAST_SEEN: u64 = 1 << 63;

/// Where an event id's count holds the mark of the view it was handed to
/// ([`Graph::view_mark`]): the bits between [`LAST_SEEN`] and the records
/// counted.
const VIEW_SHIFT: u32 = 36;

/// How wide a view's mark is: two views withholding different properties
/// share a mark with probability 2^-27.
const VIEW_BITS: u32 = 27;

/// The records of one commit an event id counts past, at most: 2^36 - 1,
/// more than any commit holds, which is built in memory first.
const COUNT_MAX: u64 = (1 << VIEW_SHIFT) - 1;

/// A position's count read: how many of its commit's records of the graph's
/// nodes and relationships it is past (`u64::MAX`: all of them), and, when it
/// follows the last change of its commit that its view saw ([`LAST_SEEN`]),
/// that view's mark. An id of an earlier build counted at most a commit's
/// changes and carries neither.
fn read_count(count: u64) -> (u64, Option<u64>) {
    if count == u64::MAX {
        return (u64::MAX, None);
    }
    let view = (count >> VIEW_SHIFT) & ((1 << VIEW_BITS) - 1);
    (count & COUNT_MAX, (count & LAST_SEEN != 0).then_some(view))
}

/// An event's id count: past `seen` of its commit's records, handed to the
/// view marked `view`, and marked as after the last change of its commit
/// that view sees when `last_seen`. Refused past [`COUNT_MAX`] records, which
/// no commit holds, rather than named as another position.
fn event_count(seen: u64, view: u64, last_seen: bool) -> Result<u64, GraphError> {
    if seen > COUNT_MAX {
        return Err(GraphError::BadPropertyValue(format!(
            "a commit of more than {COUNT_MAX} node and relationship records of one graph is past what a change \
             identifier can name"
        )));
    }
    Ok(seen | (view << VIEW_SHIFT) | if last_seen { LAST_SEEN } else { 0 })
}

/// An event found, its id not yet sealed: its commit, the count of the
/// commit's records its position is past, and the event.
type Held = (u64, u64, ChangeEvent);

/// Times a read of the log is run when a history purge rewrites the log
/// under it ([`Graph::cdc_query`]): a purge is an administrator's rare
/// step, so a second rewrite in one query's time is rarer still.
const CDC_REWRITE_ATTEMPTS: usize = 3;

/// What a test runs inside a change-feed read, once, after the read's first
/// chunk of the log: where a history purge that rewrites the log lands in
/// production, numbering its records again under the walk, and where a
/// release of the log in memory does, taking records the walk has not read.
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub type CdcChunkHook = Box<dyn FnOnce()>;

#[cfg(any(test, feature = "race-hooks-for-test"))]
std::thread_local! {
    static CDC_CHUNK_HOOK: std::cell::RefCell<Option<CdcChunkHook>> = const { std::cell::RefCell::new(None) };
}

/// Run `hook` once, on this thread, inside the next change-feed read
/// (`db.cdc.query`, `db.cdc.earliest`), after its first chunk of the log.
/// Only in a build with the `race-hooks-for-test` feature: a build that
/// serves has no hook to set.
#[doc(hidden)]
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub fn set_cdc_chunk_hook_for_test(hook: Option<CdcChunkHook>) {
    CDC_CHUNK_HOOK.with(|h| *h.borrow_mut() = hook);
}

/// Where a change-feed read stands between two chunks of the log: an armed
/// [`set_cdc_chunk_hook_for_test`] runs here, once.
#[cfg(any(test, feature = "race-hooks-for-test"))]
fn between_chunks() {
    if let Some(hook) = CDC_CHUNK_HOOK.with(|h| h.borrow_mut().take()) {
        hook();
    }
}

/// None: a build that serves has no hook.
#[cfg(not(any(test, feature = "race-hooks-for-test")))]
fn between_chunks() {}

#[cfg(any(test, feature = "race-hooks-for-test"))]
std::thread_local! {
    static FEED_KEYS_STEP_HOOK: std::cell::RefCell<Option<CdcChunkHook>> = const { std::cell::RefCell::new(None) };
}

/// Run `hook` once, on this thread, after the next step of a catch-up of a
/// graph's index of its log by key (`FeedKeys`), its lock let go of: where
/// another read of the graph's feed lands in production while the first
/// reads the graph's log into the index. Only in a build with the
/// `race-hooks-for-test` feature: a build that serves has no hook to set.
#[doc(hidden)]
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub fn set_feed_keys_step_hook_for_test(hook: Option<CdcChunkHook>) {
    FEED_KEYS_STEP_HOOK.with(|h| *h.borrow_mut() = hook);
}

/// Where a catch-up of a graph's index of its log stands between two steps:
/// an armed [`set_feed_keys_step_hook_for_test`] runs here, once.
#[cfg(any(test, feature = "race-hooks-for-test"))]
fn between_feed_keys_steps() {
    if let Some(hook) = FEED_KEYS_STEP_HOOK.with(|h| h.borrow_mut().take()) {
        hook();
    }
}

/// None: a build that serves has no hook.
#[cfg(not(any(test, feature = "race-hooks-for-test")))]
fn between_feed_keys_steps() {}

/// What a test runs at the end of each step of a catch-up of a graph's index
/// of its log on a thread, its turn still held: the order the steps of reads
/// on several threads take their turns in (ledger L-2033).
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub type FeedKeysStepRecorder = Box<dyn FnMut()>;

#[cfg(any(test, feature = "race-hooks-for-test"))]
std::thread_local! {
    static FEED_KEYS_TURN_HOOK: std::cell::RefCell<Option<CdcChunkHook>> = const { std::cell::RefCell::new(None) };
    static FEED_KEYS_STEP_RECORDER: std::cell::RefCell<Option<FeedKeysStepRecorder>> =
        const { std::cell::RefCell::new(None) };
}

/// Run `hook` once, on this thread, inside the next turn a read takes at a
/// graph's index of its log by key (`FeedKeys`), as soon as it has the turn
/// and before it takes the index's lock: where another read of the graph's
/// feed asks for its own turn in production while this one holds one. Only
/// in a build with the `race-hooks-for-test` feature: a build that serves
/// has no hook to set.
#[doc(hidden)]
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub fn set_feed_keys_turn_hook_for_test(hook: Option<CdcChunkHook>) {
    FEED_KEYS_TURN_HOOK.with(|h| *h.borrow_mut() = hook);
}

/// Run `record`, on this thread, at the end of every step of a catch-up of
/// a graph's index of its log by key, its turn still held, until it is set
/// to `None` ([`FeedKeysStepRecorder`]). Only in a build with the
/// `race-hooks-for-test` feature: a build that serves has no hook to set.
#[doc(hidden)]
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub fn set_feed_keys_step_recorder_for_test(record: Option<FeedKeysStepRecorder>) {
    FEED_KEYS_STEP_RECORDER.with(|h| *h.borrow_mut() = record);
}

/// Where a read stands once it has its turn at the index: an armed
/// [`set_feed_keys_turn_hook_for_test`] runs here, once.
#[cfg(any(test, feature = "race-hooks-for-test"))]
fn in_a_feed_keys_turn() {
    if let Some(hook) = FEED_KEYS_TURN_HOOK.with(|h| h.borrow_mut().take()) {
        hook();
    }
}

/// None: a build that serves has no hook.
#[cfg(not(any(test, feature = "race-hooks-for-test")))]
fn in_a_feed_keys_turn() {}

/// Where a step of a catch-up ends, its turn still held: an armed
/// [`set_feed_keys_step_recorder_for_test`] runs here, taken while it runs
/// and put back after.
#[cfg(any(test, feature = "race-hooks-for-test"))]
fn a_feed_keys_step_ends() {
    let Some(mut record) = FEED_KEYS_STEP_RECORDER.with(|h| h.borrow_mut().take()) else {
        return;
    };
    record();
    FEED_KEYS_STEP_RECORDER.with(|h| {
        let mut h = h.borrow_mut();
        if h.is_none() {
            *h = Some(record);
        }
    });
}

/// None: a build that serves has no hook.
#[cfg(not(any(test, feature = "race-hooks-for-test")))]
fn a_feed_keys_step_ends() {}

/// Which changes a query wants — one of Neo4j's CDC selectors. A change is
/// returned when it matches ANY selector (all of them when none is given);
/// within a selector every stated condition must hold.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CdcSelector {
    /// `select`: `'n'` nodes, `'r'` relationships; `None` for both (`'e'`).
    pub select: Option<char>,
    /// `operation`: `'c'`, `'u'` or `'d'`.
    pub operation: Option<char>,
    /// `labels`: a node must carry every one (after the change; before it,
    /// for a deletion).
    pub labels: Vec<String>,
    /// `type`: a relationship's type.
    pub rel_type: Option<String>,
    /// `changesTo`: every one of these properties must have changed.
    pub changes_to: Vec<String>,
    /// `elementId`: one entity.
    pub element_id: Option<String>,
}

impl CdcSelector {
    /// A selector from its Cypher map, refusing any key it does not know —
    /// an ignored misspelling of `changesTo` would return every change.
    pub fn from_value(v: &Value) -> Result<CdcSelector, GraphError> {
        let refuse = |why: String| GraphError::BadPropertyValue(format!("CDC selector: {why}"));
        let Value::Map(m) = v else {
            return Err(refuse(format!("a selector is a map, got {}", v.type_name())));
        };
        let one_char = |k: &str, v: &Value, allowed: &str| -> Result<char, GraphError> {
            match v {
                Value::Str(s) if s.len() == 1 && allowed.contains(s.as_str()) => {
                    Ok(s.chars().next().expect("one char"))
                }
                other => Err(refuse(format!("`{k}` is one of {allowed:?} as a string, got {other:?}"))),
            }
        };
        let strings = |k: &str, v: &Value| -> Result<Vec<String>, GraphError> {
            match v {
                Value::List(items) => items
                    .iter()
                    .map(|i| match i {
                        Value::Str(s) => Ok(s.clone()),
                        other => Err(refuse(format!("`{k}` lists strings, got {other:?}"))),
                    })
                    .collect(),
                other => Err(refuse(format!("`{k}` is a list of strings, got {other:?}"))),
            }
        };
        let mut sel = CdcSelector::default();
        for (k, v) in m.iter() {
            match k.as_str() {
                "select" => {
                    sel.select = match one_char(k, v, "enr")? {
                        'e' => None,
                        c => Some(c),
                    }
                }
                "operation" => sel.operation = Some(one_char(k, v, "cud")?),
                "labels" => sel.labels = strings(k, v)?,
                "type" => match v {
                    Value::Str(s) => sel.rel_type = Some(s.clone()),
                    other => return Err(refuse(format!("`type` is a string, got {other:?}"))),
                },
                "changesTo" => sel.changes_to = strings(k, v)?,
                "elementId" => match v {
                    Value::Str(s) => sel.element_id = Some(s.clone()),
                    other => return Err(refuse(format!("`elementId` is a string, got {other:?}"))),
                },
                other => {
                    return Err(refuse(format!(
                        "`{other}` is not a selector key (select, operation, labels, type, \
                         changesTo, elementId)"
                    )));
                }
            }
        }
        if sel.select == Some('n') && sel.rel_type.is_some() {
            return Err(refuse("a node selector names no relationship `type`".into()));
        }
        if sel.select == Some('r') && !sel.labels.is_empty() {
            return Err(refuse("a relationship selector names no `labels`".into()));
        }
        Ok(sel)
    }

    fn matches(&self, e: &Change) -> bool {
        let kind = if e.is_rel { 'r' } else { 'n' };
        self.select.is_none_or(|s| s == kind)
            && self.operation.is_none_or(|o| o == e.operation)
            && self.element_id.as_ref().is_none_or(|id| *id == e.element_id)
            && (self.labels.is_empty()
                || (!e.is_rel && self.labels.iter().all(|l| e.state().labels.contains(l))))
            && self
                .rel_type
                .as_ref()
                .is_none_or(|t| e.state().rel.as_ref().is_some_and(|r| r.0 == *t))
            && self.changes_to.iter().all(|k| e.changed.contains(k))
    }
}

/// One change, as a `db.cdc.query` row.
#[derive(Debug, Clone, PartialEq)]
pub struct ChangeEvent {
    /// The position AFTER this change: resume from it.
    pub id: String,
    /// The transaction: a bookmark of its commit (never the store's clock).
    pub tx_id: String,
    /// This change's place within its transaction, from 0.
    pub seq: u64,
    /// `{beforeImage}`.
    pub metadata: Value,
    /// Neo4j's event map: `elementId`, `eventType`, `operation`, `labels` or
    /// `type`/`start`/`end`, `state: {before, after}`, and Engram's `changed`.
    pub event: Value,
}

/// What the log was told of values the feed could not read.
static UNREADABLE_TOLD: std::sync::Mutex<Told> = std::sync::Mutex::new(Told { last: BTreeMap::new() });

/// How long a line about one property stands before another, in milliseconds.
const TOLD_EVERY_MS: i64 = 10_000;

/// How many properties are remembered: past it the one told longest ago is
/// forgotten.
const TOLD_NAMES: usize = 256;

/// When each property was last told of, by its graph and its name, and how
/// many of its values were left out since.
struct Told {
    last: BTreeMap<(u32, u32, String), (i64, u64)>,
}

impl Told {
    /// Whether a value of `of` met at `now` is told of, and with how many left
    /// out since the last that was.
    fn tell(&mut self, of: (u32, u32, String), now: i64) -> Option<u64> {
        if let Some((at, left_out)) = self.last.get_mut(&of) {
            // A clock set back is no reason to be silent.
            if (0..TOLD_EVERY_MS).contains(&now.saturating_sub(*at)) {
                *left_out += 1;
                return None;
            }
            let before = *left_out;
            (*at, *left_out) = (now, 0);
            return Some(before);
        }
        if self.last.len() >= TOLD_NAMES {
            let oldest = self.last.iter().min_by_key(|(_, (at, _))| *at).map(|(of, _)| of.clone());
            if let Some(of) = oldest {
                self.last.remove(&of);
            }
        }
        self.last.insert(of, (now, 0));
        Some(0)
    }
}

/// A record as the feed sees it.
#[derive(Debug, Clone, Default, PartialEq)]
struct EntityState {
    labels: Vec<String>,
    props: BTreeMap<String, Value>,
    /// The properties whose bytes are no value to this version, with them: two
    /// states that differ there are two. A session is told their names.
    unreadable: BTreeMap<String, Vec<u8>>,
    /// A relationship's `(type, start id, end id)`.
    rel: Option<(String, u64, u64)>,
    /// A relationship's start and end element ids, each its node's imported
    /// identity where it has one (ledger L-2348), else `n:<id>`.
    ends: Option<(String, String)>,
}

/// One decoded change, before it becomes an event.
struct Change {
    is_rel: bool,
    element_id: String,
    operation: char,
    before: Option<EntityState>,
    after: Option<EntityState>,
    changed: BTreeSet<String>,
}

impl Change {
    /// The state the change is described by: after it, or before a deletion.
    fn state(&self) -> &EntityState {
        self.after
            .as_ref()
            .or(self.before.as_ref())
            .expect("a change has a before or an after")
    }
}

/// Where a change's before-image came from.
#[derive(Clone, Copy, PartialEq, Eq)]
enum BeforeFrom {
    Log,
    Store,
}

/// A log entry's routing header as the prefix it addresses.
macro_rules! entry_prefix {
    ($e:expr) => {
        KeyPrefix {
            realm: $e.header.realm,
            namespace: $e.header.namespace,
            kind: $e.header.kind,
            partition: $e.header.partition,
        }
    };
}

/// The log below a query's start, read backwards ONCE for the whole query.
///
/// Each forward chunk's new keys used to send a scan from the start down to
/// the log's earliest entry — all of it, for a key first written after the
/// start, which is never found — so a query's work grew with its window times
/// the log below it, every step copied under the latch commits take (the rev
/// 275 review). Every key met is remembered here, by the position of its
/// newest write below the start, so a later chunk's keys are answered from
/// what was already read; and the scan stops after [`CDC_PRIOR_SCAN`] of this
/// graph's entries, past which a before-image is the store's.
///
/// Past that bound a view that withholds a property reads on, on a log kept
/// whole, for the before-images a compaction may have taken from the store
/// ([`PriorScan::resolve_from_a_whole_log`]): from the graph's index of its
/// log by key ([`FeedKeys`]) where the graph holds one, and otherwise
/// remembering only the keys it looks for, at most [`CDC_WHOLE_LOG_SCAN`]
/// entries a query.
struct PriorScan {
    /// The query's start: what each before-image is the newest write below.
    start: u64,
    /// The lowest position read so far: the scan continues below it.
    hi: u64,
    /// The log's earliest retained position when the query began.
    earliest: u64,
    /// Each key met, to the position of its newest write below the start.
    met: BTreeMap<(bool, Vec<u8>), u64>,
    /// This graph's entries read so far.
    read: usize,
    /// Whether the scan reached `earliest`.
    exhausted: bool,
    /// What the passes past the bound found, for the keys they looked for
    /// and the walk has not taken yet: each to the position of its newest
    /// write below the start, or `None` where a pass read every entry below
    /// without meeting it — a key never written before the start.
    deep: BTreeMap<(bool, Vec<u8>), Option<u64>>,
    /// This graph's entries the passes past the bound read, this query.
    deep_read: usize,
}

impl PriorScan {
    fn new(start: u64, earliest: u64) -> Self {
        PriorScan {
            start,
            hi: start,
            earliest,
            met: BTreeMap::new(),
            read: 0,
            exhausted: start <= earliest,
            deep: BTreeMap::new(),
            deep_read: 0,
        }
    }

    /// Whether the log is kept whole, as it was when the query began: never
    /// released — not even since — nor rewritten by a history purge, which
    /// keeps below its floor only the versions a compaction left.
    fn kept_whole(&self, g: &Graph) -> bool {
        self.earliest == 0 && g.store.log_earliest() == 0 && g.store.log_history_floor() == 0
    }

    /// The value each of `keys` held just before the start, as far as the
    /// log says. A key the log never wrote maps to `None` — absent — when the
    /// scan read the whole of a log never released; otherwise it is left
    /// out, for the caller to read from the store. Entries are opened through
    /// the query's `run`.
    fn resolve(
        &mut self,
        g: &Graph,
        keys: &BTreeSet<(bool, Vec<u8>)>,
        run: &mut LogOpener,
    ) -> Result<Prior, GraphError> {
        while !self.exhausted && self.read < CDC_PRIOR_SCAN && keys.iter().any(|k| !self.met.contains_key(k)) {
            self.step(g, (CDC_PRIOR_SCAN - self.read).min(CDC_SCAN_CHUNK as usize));
        }
        self.answer(g, keys, run)
    }

    /// The value `key` held just before the start, read from the log past
    /// [`CDC_PRIOR_SCAN`] where the log is kept whole — never released, nor
    /// rewritten by a history purge — and so holds every write of the key:
    /// `None` where the log cannot answer, no longer could by the end, or
    /// answers only further back than the query's budget,
    /// [`CDC_WHOLE_LOG_SCAN`] of this graph's entries.
    ///
    /// For a before-image the store may no longer hold, which a view that
    /// withholds a property cannot be answered without (ledger L-1864): on a
    /// log kept whole (`--keep-full-log`) a compaction retires against its
    /// full watermark, so a key last written further back than the scan
    /// reads lost its before-image to the first compaction, and every read
    /// that began after that write was refused, `db.cdc.earliest()`'s
    /// included.
    ///
    /// One pass, down from the scan's bound, looks for `key` and every key of
    /// `wanted` not yet answered — the walk's chunk's keys that may need the
    /// same — and remembers those alone: a pass that remembered every key it
    /// met held one entry for each key of the graph's history, counted
    /// against no budget, and one that looked for the asked key alone read
    /// the history again for the next. It stops once it has met them all, at
    /// the log's start, or at the query's budget; a creation, whose key was
    /// never written before, reads to the start. So a query reads at most the
    /// budget past the bound, in a pass for each chunk of its walk that needs
    /// one, and holds an entry only for the keys of its walk.
    ///
    /// FROM THE GRAPH'S INDEX OF ITS LOG, where it holds one (ledger L-1923).
    /// Past its budget the read was refused, and a consumer catching up
    /// through history paid the read of the graph's log below its position on
    /// every page, so on a graph whose log below a consumer's position held
    /// more than the budget, such a consumer was refused for good. The graph
    /// keeps an index of its log by key ([`FeedKeys`]), read once and caught
    /// up as the log grows, held to its share of the derived-index bytes: it
    /// answers every key the pass would look for, exactly, on the graph and
    /// on its point-in-time views alike, and the pass runs only where the
    /// graph holds none that reaches the start — declined for room, now or
    /// by an earlier read with no room for it since, let go of under memory
    /// pressure or while the read caught it up, or a read stopped part way.
    fn resolve_from_a_whole_log(
        &mut self,
        g: &Graph,
        key: &(bool, Vec<u8>),
        wanted: &BTreeSet<(bool, Vec<u8>)>,
        run: &mut LogOpener,
    ) -> Result<Option<Option<Vec<u8>>>, GraphError> {
        if !self.kept_whole(g) {
            return Ok(None);
        }
        if !self.met.contains_key(key) && !self.deep.contains_key(key) {
            let look: BTreeSet<&(bool, Vec<u8>)> = wanted
                .iter()
                .chain(std::iter::once(key))
                .filter(|k| !self.met.contains_key(*k) && !self.deep.contains_key(*k))
                .collect();
            let (start, deep) = (self.start, &mut self.deep);
            let indexed = g.with_feed_keys_to(start, |keys| {
                for k in &look {
                    deep.insert((*k).clone(), keys.newest_below(k, start));
                }
                look.len() as u64
            });
            match indexed {
                Some(n) => counted!("graph.cdc before-images found by the graph's index of its log", n),
                None => self.pass(g, look),
            }
        }
        let asked = BTreeSet::from([key.clone()]);
        let answered = self.answer(g, &asked, run)?.into_values().next();
        // Taken by the walk, which reads the key's later writes from its own.
        self.deep.remove(key);
        Ok(answered)
    }

    /// One pass past the scan's bound, newest first, for the keys of `look`:
    /// see [`PriorScan::resolve_from_a_whole_log`].
    fn pass(&mut self, g: &Graph, look: BTreeSet<&(bool, Vec<u8>)>) {
        counted!("graph.cdc passes past the scan's bound, for a withheld view");
        // By family, so an entry's key is looked up as it lies in the entry,
        // never copied to be asked.
        let mut nodes: BTreeMap<&[u8], Option<u64>> = BTreeMap::new();
        let mut rels: BTreeMap<&[u8], Option<u64>> = BTreeMap::new();
        for (is_rel, body) in &look {
            let family = if *is_rel { &mut rels } else { &mut nodes };
            family.insert(body.as_slice(), None);
        }
        let budget = whole_log_scan();
        let mut hi = self.hi;
        let mut left = look.len();
        let mut reached_the_start = self.exhausted;
        while !reached_the_start && left > 0 {
            if self.deep_read >= budget {
                counted!("graph.cdc passes past the scan's bound stopped at the query's budget");
                break;
            }
            let want = (budget - self.deep_read).min(CDC_SCAN_CHUNK as usize);
            let chunk = g.store.log_range_of(&g.nodes, self.earliest, hi, want, true);
            counted!("graph.cdc log entries read before the position", chunk.len() as u64);
            counted!(
                "graph.cdc log entries read before the position past the scan's bound, for a withheld view",
                chunk.len() as u64
            );
            self.deep_read += chunk.len();
            let Some(lowest) = chunk.last() else {
                reached_the_start = true;
                break;
            };
            hi = lowest.seq;
            if chunk.len() < want {
                reached_the_start = true; // nothing of this graph's is left below
            }
            for e in &chunk {
                let Some(is_rel) = g.entity_kind(&entry_prefix!(e)) else {
                    continue;
                };
                let Some((body, _)) = Store::log_entry_parts(e) else {
                    continue;
                };
                let family = if is_rel { &mut rels } else { &mut nodes };
                if let Some(at @ None) = family.get_mut(body) {
                    *at = Some(e.seq);
                    left -= 1;
                }
            }
        }
        for k in &look {
            let family = if k.0 { &rels } else { &nodes };
            match family.get(k.1.as_slice()).copied().flatten() {
                Some(seq) => {
                    self.deep.insert((*k).clone(), Some(seq));
                }
                // Read to the start without meeting it: never written before.
                None if reached_the_start => {
                    self.deep.insert((*k).clone(), None);
                }
                // Past the budget: the log was not read far enough to say.
                None => {}
            }
        }
    }

    /// Read the next `want` of this graph's entries below the scan, newest
    /// first, noting each key met by its newest write.
    fn step(&mut self, g: &Graph, want: usize) {
        let chunk = g.store.log_range_of(&g.nodes, self.earliest, self.hi, want, true);
        counted!("graph.cdc log entries read before the position", chunk.len() as u64);
        let Some(lowest) = chunk.last() else {
            self.exhausted = true;
            return;
        };
        self.hi = lowest.seq;
        self.read += chunk.len();
        if chunk.len() < want {
            self.exhausted = true; // nothing of this graph's is left below
        }
        for e in &chunk {
            let Some(is_rel) = g.entity_kind(&entry_prefix!(e)) else {
                continue;
            };
            let Some((body, _)) = Store::log_entry_parts(e) else {
                continue;
            };
            self.met.entry((is_rel, body.to_vec())).or_insert(e.seq);
        }
    }

    /// What the scan so far says each of `keys` held just before the start:
    /// see [`PriorScan::resolve`].
    fn answer(&self, g: &Graph, keys: &BTreeSet<(bool, Vec<u8>)>, run: &mut LogOpener) -> Result<Prior, GraphError> {
        // The whole log, never released — not even while the scan ran — nor
        // rewritten by a history purge, which keeps below its floor only the
        // versions a compaction left.
        let kept_whole = self.kept_whole(g);
        let whole = self.exhausted && kept_whole;
        let mut found: Prior = BTreeMap::new();
        for k in keys {
            // Met by the scan, or by a pass past its bound
            // ([`PriorScan::resolve_from_a_whole_log`]), which read to the
            // log's start where it says the key was never written.
            let at = match (self.met.get(k), self.deep.get(k)) {
                (Some(&seq), _) | (None, Some(&Some(seq))) => Some(seq),
                (None, Some(None)) if kept_whole => {
                    found.insert(k.clone(), None);
                    continue;
                }
                _ => None,
            };
            match at {
                Some(seq) => {
                    // Read again by its position, as one of this graph's, as
                    // the rest of the walk is read: one released since the
                    // scan is left to the store, and so is one a history
                    // purge numbered again, whose position may now hold
                    // another tenant's record — no read outside the view,
                    // and the walk is read again (`Graph::reading_the_log`).
                    if let Some(e) = g.store.log_range_of(&g.nodes, seq, seq + 1, 1, false).first() {
                        if let Some((_, value)) = g.store.log_entry_opened_in(e, run).map_err(GraphError::Store)? {
                            found.insert(k.clone(), value);
                        }
                    }
                }
                None if whole => {
                    found.insert(k.clone(), None);
                }
                None => {}
            }
        }
        Ok(found)
    }
}

/// What a key first met is reckoned to hold in a graph's index of its log
/// ([`FeedKeys`]): its entry in its family's map — the key's body on the
/// heap and the list of its positions — and its share of the map's nodes.
/// An estimate from the layout, as the build budget's are.
const FEED_KEY_BYTES: u64 = 128;

/// What each write of a key is reckoned to hold in a graph's index of its
/// log: its position, and its share of the room its list grows into.
const FEED_WRITE_BYTES: u64 = 16;

/// A graph's index of its log by key, on a log kept whole (ledger L-1923):
/// each of its node and relationship keys, to the positions of its writes,
/// for every position of the log below `upto`.
///
/// A view that withholds a property reads a before-image a compaction may
/// have taken from the store in the log, which on a log kept whole holds
/// every write ([`PriorScan::resolve_from_a_whole_log`]). Found by a pass
/// down the log, a creation's — a key never written before — read the
/// graph's whole log below the query's start, so a consumer catching up
/// through history paid about the square of it over its page size, and past
/// the pass's budget was refused at every position, `db.cdc.earliest()`'s
/// included. The index is read once, by the first such read that needs it,
/// and caught up from where it stands by each one after; a key's newest
/// write below any position is then a search of its list.
///
/// HELD TO ITS GRAPH'S SHARE of the derived-index bytes, as an index a
/// statement builds is: each step of its catch-up reserves what it adds
/// against the share and the memory ceiling, and one that does not fit lets
/// the index go, the read taking the bounded pass, refused past its budget
/// as before — once: the decline is remembered, and later reads take the
/// pass at once until room for it has appeared (`Graph::with_feed_keys_to`,
/// ledger L-1923's re-review). Counted in what the graph's indexes hold, so
/// one tenant's index takes no room another tenant's builds are held to; and
/// given back with the graph's undeclared indexes, under memory pressure,
/// for a build within the share, or to a share lowered below what the graph
/// holds. Let go of once the log is no longer whole, or a purge numbered it
/// again, where the graph next counts what its indexes hold or reads its
/// feed (`Graph::settle_feed_keys`).
///
/// It holds positions and the keys' bodies, never a value: which entity a
/// write was to, at which position, is the routing the log keeps in the
/// clear, and every value a before-image needs is read from the entry and
/// opened through the reading statement's key view and withholding.
pub(crate) struct FeedKeys {
    /// Which index this is, of those its graph has read
    /// (`FeedKeysCell::made`): a read that caught one up and finds another
    /// at its next step knows the one it caught up was let go of meanwhile.
    id: u64,
    /// The store's log generation it was read in: a history purge numbers
    /// the log again ([`engram_store::Store::log_generation`]).
    generation: u64,
    /// Every position of the graph's log below it is read.
    upto: u64,
    /// The graph's log entries read into it: what it holds an entry, so
    /// far, is what the rest of a catch-up is reckoned by
    /// (`Graph::reserve_feed_keys_step`).
    read: u64,
    /// Each node key's body, to the positions of its writes, ascending.
    nodes: BTreeMap<Vec<u8>, Vec<u64>>,
    /// Each relationship key's body, to the positions of its writes.
    rels: BTreeMap<Vec<u8>, Vec<u64>>,
}

impl FeedKeys {
    /// The position of `key`'s newest write below `start`, or `None` where
    /// the log holds none: a key never written before it. Asked only of a
    /// start the index has read to.
    fn newest_below(&self, key: &(bool, Vec<u8>), start: u64) -> Option<u64> {
        let family = if key.0 { &self.rels } else { &self.nodes };
        let seqs = family.get(key.1.as_slice())?;
        let at = seqs.partition_point(|s| *s < start);
        at.checked_sub(1).map(|i| seqs[i])
    }
}

/// A graph's index of its log by key, and what it holds: shared by the graph
/// and its point-in-time views ([`FeedKeys`]).
#[derive(Default)]
pub(crate) struct FeedKeysCell {
    /// The index, while the graph holds one. Locked a step of a catch-up at
    /// a time, or for one read's lookups, each in its turn
    /// (`Graph::with_feed_keys_to`).
    keys: std::sync::Mutex<Option<FeedKeys>>,
    /// What it holds, as charged to its graph's share: read beside the
    /// index's lock, by the share's charge and the memory line.
    bytes: std::sync::atomic::AtomicU64,
    /// How many indexes the graph has begun to read: the next one's id.
    made: std::sync::atomic::AtomicU64,
    /// The last catch-up that did not fit, until a read finds room for what
    /// it needed ([`FeedKeysDeclined`]). Locked only under the index's lock.
    declined: std::sync::Mutex<Option<FeedKeysDeclined>>,
    /// Whose turn it is at the index ([`FeedKeysCell::take_turn`]).
    turns: std::sync::Mutex<Turns>,
    /// Signalled as each turn ends.
    turn_ended: std::sync::Condvar,
}

/// A catch-up of a graph's index of its log that did not fit its graph's
/// share or the memory ceiling (ledger L-1923's re-review). Remembered, so a
/// read takes the bounded pass at once until room for the whole index has
/// appeared: forgotten, every chunk of a walk that needed a before-image past
/// the scan's bound, and every page after it, read the graph's log into a new
/// index from its start until the share declined it again.
struct FeedKeysDeclined {
    /// The store's log generation it was declined in.
    generation: u64,
    /// The room the whole index needs past what the index holds now, as the
    /// catch-up reckoned it: what the index held, the declined step's bytes
    /// and the rest of the catch-up at what the index had held an entry so
    /// far (`Graph::reserve_feed_keys_step`), where it was let go of; the
    /// step's and the rest's, where a view's decline kept it; the least the
    /// whole index would hold, where it was declined before any of it was
    /// read. Judged, as each decline judged it, with the room letting go of
    /// the graph's undeclared indexes would make, so the decline holds until
    /// the whole index fits. Remembered as what the index held and the
    /// declined step, it was overshot by at most a step's bytes, some 576
    /// KiB: room grown by that much had the next read read the log into a new
    /// index from its start, declined again at the same edge.
    more: u64,
    /// Declined to a point-in-time view, which judges its graph's share by
    /// what the graph last noted its indexes holding and makes no room: it
    /// binds views alone, and the graph's own reads try again.
    by_view: bool,
}

/// The turns at a graph's index of its log: handed out in order, and taken
/// in that order ([`FeedKeysCell::take_turn`]).
#[derive(Default)]
struct Turns {
    /// The next turn to hand out.
    next: u64,
    /// The turn being taken now.
    serving: u64,
}

/// A read's turn at its graph's index of its log: the next read's once
/// dropped.
struct Turn<'a>(&'a FeedKeysCell);

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        self.0.turns.lock().unwrap_or_else(|e| e.into_inner()).serving += 1;
        self.0.turn_ended.notify_all();
    }
}

impl FeedKeysCell {
    /// What the index holds, as charged.
    pub(crate) fn bytes(&self) -> u64 {
        self.bytes.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Wait for a turn at the index, in the order the reads asked: a step of
    /// a catch-up, or one read's lookups, is a turn of its own (ledger
    /// L-1923's re-review). The index's lock was let go of between steps,
    /// but a lock is not handed to a read waiting on it, and the read that
    /// let it go could take it again at once: the one waiting waited on the
    /// whole of the other's catch-up all the same. A read that asks while
    /// another holds a turn now has the next, so it waits a step for each
    /// read ahead of it, never longer.
    fn take_turn(&self) -> Turn<'_> {
        let mut turns = self.turns.lock().unwrap_or_else(|e| e.into_inner());
        let mine = turns.next;
        turns.next += 1;
        if turns.serving != mine {
            counted!("graph.cdc turns a read waited for at the graph's index of its log");
            while turns.serving != mine {
                turns = self.turn_ended.wait(turns).unwrap_or_else(|e| e.into_inner());
            }
        }
        Turn(self)
    }

    /// Remember a catch-up that did not fit ([`FeedKeysDeclined`]).
    fn note_declined(&self, declined: FeedKeysDeclined) {
        *self.declined.lock().unwrap_or_else(|e| e.into_inner()) = Some(declined);
    }
}

impl Graph {
    /// How many reads wait for a turn at this graph's index of its log by
    /// key behind the one taking its turn now ([`FeedKeysCell::take_turn`]):
    /// what a test of the turns waits on. Only in a build with the
    /// `race-hooks-for-test` feature.
    #[doc(hidden)]
    #[cfg(any(test, feature = "race-hooks-for-test"))]
    pub fn feed_keys_reads_waiting_for_test(&self) -> u64 {
        let turns = self.feed_keys.turns.lock().unwrap_or_else(|e| e.into_inner());
        turns.next.saturating_sub(turns.serving).saturating_sub(1)
    }
}

impl Graph {
    /// Run `f` with this graph's index of its log by key, caught up to
    /// `start` (ledger L-1923, [`FeedKeys`]): `None` where it cannot be —
    /// the log is not kept whole, the index did not fit its graph's share or
    /// the memory ceiling, or did not before and no room for it has appeared
    /// since, the statement was cancelled or a read of its was refused while
    /// it caught up, or the index it caught up was let go of meanwhile, for
    /// room.
    ///
    /// The catch-up reads only this graph's entries, their keys alone
    /// ([`engram_store::Store::log_keys_of`]), a chunk a latch hold, and
    /// keeps what it read for the next read: one stopped part way leaves the
    /// index where it got to. A chunk read under a key view that refused one
    /// of the graph's entries is not kept: the index would say a key the
    /// refusal hid was never written.
    ///
    /// A STEP AT A TIME, the index's lock held for one chunk or one read's
    /// lookups and never across a whole catch-up (ledger L-1923's re-review).
    /// Held for the first read's catch-up, which reads the graph's whole log,
    /// it kept every other such read of the graph waiting, unable to see its
    /// cancellation or its timeout, on a worker it held. Each step, and each
    /// read's lookups, is a turn of its own, taken in the order the reads
    /// asked ([`FeedKeysCell::take_turn`]): a read waits a step for each read
    /// ahead of it, on the order of the log latch's own hold, and the reads
    /// that need the index catch it up in turn, each to its own start. A
    /// point-in-time view catches up its graph's index as the graph does:
    /// the log is the store's whatever the view's point, and the index, held
    /// to the graph's share and not the view's part, outlives the view.
    ///
    /// HELD TO WHAT FITS, AND DECLINED ONCE (ledger L-1923's re-review). A
    /// step that did not fit let the index go, and nothing remembered it: the
    /// walk's next chunk that needed the index, and every page after it, read
    /// the graph's log into a new one from its start until the share declined
    /// it again, letting go of the graph's undeclared indexes at each step to
    /// make room for an index then thrown away, and only then took the
    /// bounded pass: a read of up to the share's worth of the log, on top of
    /// the pass, for each such chunk and page. Now:
    /// - an index not begun is not begun where even the positions of the
    ///   graph's writes below `start`, counted before any is read
    ///   ([`engram_store::Store::log_count_of`]), would not fit;
    /// - a step makes room by letting go of the graph's undeclared indexes
    ///   only where the whole of what the index is reckoned to need still
    ///   fits once they are gone, reckoned at what it has held an entry so
    ///   far (`Graph::reserve_feed_keys_step`); otherwise it is held to the
    ///   room free now;
    /// - a decline is remembered ([`FeedKeysDeclined`]), and a read takes the
    ///   bounded pass at once, reading nothing into the index, until room for
    ///   the whole index that catch-up reckoned it needed has appeared — not
    ///   for the step it was declined at, which room grown by a step's bytes
    ///   gave, to be declined again at the same edge: the graph's share
    ///   raised, or its indexes, or the process, holding less;
    /// - a point-in-time view's declined step leaves its graph's index as it
    ///   stood. A view judges the share by what its graph last noted its
    ///   indexes holding and makes no room, and its decline let go of an
    ///   index the graph's own reads still answered from, which the graph's
    ///   next read then read again from the start.
    pub(crate) fn with_feed_keys_to<R>(&self, start: u64, f: impl FnOnce(&FeedKeys) -> R) -> Option<R> {
        let generation = self.store.log_generation();
        let view = self.view_ts().is_some();
        // The index this read has caught up, once it has stepped.
        let mut caught: Option<u64> = None;
        loop {
            let turn = self.feed_keys.take_turn();
            in_a_feed_keys_turn();
            let mut held = self.feed_keys.keys.lock().unwrap_or_else(|e| e.into_inner());
            // A release or a purge, before this read or while it caught up,
            // took entries it may have missed.
            let whole = self.store.log_earliest() == 0 && self.store.log_history_floor() == 0;
            if !whole || held.as_ref().is_some_and(|k| k.generation != generation) {
                if held.take().is_some() {
                    counted!("graph.cdc index of the log let go of: the log is no longer kept whole as it was read");
                }
                self.feed_keys_now_hold(0);
                if !whole || caught.is_some() {
                    return None;
                }
            }
            match held.as_ref() {
                Some(keys) if caught.is_none_or(|id| id == keys.id) && keys.upto >= start => {
                    return Some(f(keys));
                }
                // Let go of, for room, between this read's steps: it takes
                // the pass rather than read the log again from its start.
                Some(_) | None if caught.is_some_and(|id| held.as_ref().is_none_or(|k| k.id != id)) => {
                    counted!("graph.cdc index of the log let go of while a read caught it up");
                    return None;
                }
                _ => {}
            }
            // Cancelled, or a read of the statement's refused already, which
            // fails it: where the index got to is kept, and the read takes
            // the pass.
            if crate::cancel::cancel_requested() || crate::statement_view::view_refusal().is_some() {
                return None;
            }
            if caught.is_none() && !self.feed_keys_may_step(generation, view) {
                return None;
            }
            // Not begun: the least the whole index would hold is a position
            // for each of the graph's entries below `start`, counted before
            // any is read.
            if held.is_none() {
                let least = self.store.log_count_of(&self.nodes, 0, start).saturating_mul(FEED_WRITE_BYTES);
                if !self.room_for_feed_keys(least, true) {
                    counted!("graph.cdc index of the log not read: the least it would hold does not fit its graph's share or the memory ceiling");
                    self.feed_keys.note_declined(FeedKeysDeclined {
                        generation,
                        more: least,
                        by_view: view,
                    });
                    return None;
                }
            }
            let keys = held.get_or_insert_with(|| FeedKeys {
                id: self.feed_keys.made.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
                generation,
                upto: 0,
                read: 0,
                nodes: BTreeMap::new(),
                rels: BTreeMap::new(),
            });
            caught = Some(keys.id);
            let want = CDC_SCAN_CHUNK as usize;
            let chunk = self.store.log_keys_of(&self.nodes, keys.upto, start, want);
            counted!("graph.cdc log entries read into the graph's index of its log", chunk.len() as u64);
            // Refused by the statement's key view: the chunk is short of what
            // it refused, and is not kept.
            if crate::statement_view::view_refusal().is_some() {
                return None;
            }
            // What the chunk adds: a position for each write of an entity
            // of the graph's, and an entry for each key not met before.
            let mut fresh: BTreeSet<(bool, &[u8])> = BTreeSet::new();
            let mut writes = 0u64;
            for (_, header, body) in &chunk {
                let Some(body) = body else {
                    continue;
                };
                let Some(is_rel) = self.entity_kind(&KeyPrefix {
                    realm: header.realm,
                    namespace: header.namespace,
                    kind: header.kind,
                    partition: header.partition,
                }) else {
                    continue;
                };
                writes += 1;
                let family = if is_rel { &keys.rels } else { &keys.nodes };
                if !family.contains_key(body.as_slice()) {
                    fresh.insert((is_rel, body.as_slice()));
                }
            }
            let next = match chunk.last() {
                // A whole chunk: more of the graph's may follow below `start`.
                Some((seq, _, _)) if chunk.len() == want => seq + 1,
                // Fewer: nothing of the graph's is left below it.
                _ => start,
            };
            let read = keys.read.saturating_add(chunk.len() as u64);
            let adds = writes
                .saturating_mul(FEED_WRITE_BYTES)
                .saturating_add((fresh.len() as u64).saturating_mul(FEED_KEY_BYTES));
            if adds > 0 {
                // What the rest of the catch-up is reckoned to need: the
                // graph's entries left below `start`, at what the index has
                // held an entry so far.
                let rest = || {
                    if next >= start {
                        return 0;
                    }
                    let left = self.store.log_count_of(&self.nodes, next, start);
                    let so_far = self.feed_keys.bytes().saturating_add(adds);
                    u64::try_from(u128::from(left) * u128::from(so_far) / u128::from(read.max(1))).unwrap_or(u64::MAX)
                };
                // A decline answers what the step and the rest of the
                // catch-up were reckoned to need together: with what the
                // index holds, the whole index, which it is remembered by.
                let reserved = match self.reserve_feed_keys_step(adds, rest) {
                    Ok(reserved) => reserved,
                    Err(step_and_rest) => {
                        let more = if view {
                            // The graph's index as it stood, which the graph's
                            // own reads answer from and catch up, making room
                            // as a view cannot.
                            counted!("graph.cdc index of the log kept as it stood: a point-in-time view's catch-up of it did not fit");
                            step_and_rest
                        } else {
                            // At the share or the ceiling: what it holds goes
                            // back, since an index that cannot reach the
                            // reads' starts holds room other builds are held
                            // to.
                            counted!("graph.cdc index of the log not kept: it did not fit its graph's share or the memory ceiling");
                            let more = self.feed_keys.bytes().saturating_add(step_and_rest);
                            *held = None;
                            self.feed_keys_now_hold(0);
                            more
                        };
                        self.feed_keys.note_declined(FeedKeysDeclined {
                            generation,
                            more,
                            by_view: view,
                        });
                        return None;
                    }
                };
                for (seq, header, body) in chunk.iter() {
                    let Some(body) = body else {
                        continue;
                    };
                    let Some(is_rel) = self.entity_kind(&KeyPrefix {
                        realm: header.realm,
                        namespace: header.namespace,
                        kind: header.kind,
                        partition: header.partition,
                    }) else {
                        continue;
                    };
                    let family = if is_rel { &mut keys.rels } else { &mut keys.nodes };
                    family.entry(body.clone()).or_default().push(*seq);
                }
                self.feed_keys_now_hold(self.feed_keys.bytes().saturating_add(adds));
                crate::build_budget::note_published(adds);
                drop(reserved);
            }
            keys.upto = next;
            keys.read = read;
            a_feed_keys_step_ends();
            drop(held);
            drop(turn);
            between_feed_keys_steps();
        }
    }

    /// Whether a read may begin to catch up this graph's index of its log:
    /// `false`, counted, where the last catch-up in the log's `generation`
    /// did not fit and no room for the whole index it reckoned has appeared
    /// since ([`FeedKeysDeclined`]); a view's decline binds views alone.
    /// Otherwise the decline is forgotten, and the read catches the index up.
    /// Asked under the index's lock.
    fn feed_keys_may_step(&self, generation: u64, view: bool) -> bool {
        let mut declined = self.feed_keys.declined.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(d) = declined.as_ref() {
            if d.generation == generation && (view || !d.by_view) && !self.room_for_feed_keys(d.more, true) {
                counted!("graph.cdc index of the log not read again: no room for the whole of it has appeared since it did not fit");
                return false;
            }
        }
        *declined = None;
        true
    }

    /// What this graph's index of its log holds, once it has let it go of if
    /// the log no longer holds what it was read from — released, or
    /// rewritten by a history purge (ledger L-1923's re-review). A read asks
    /// for the index only while the log is kept whole, so once a log not
    /// kept by `--keep-full-log` was first released — and until then every
    /// log is whole — no read let go of it: it was held, counted against the
    /// graph's share, until memory pressure took it. Asked wherever the
    /// graph counts what its indexes hold, and by every feed read. A view
    /// lets go of nothing; a read catching the index up lets it go of itself.
    ///
    /// Whether the log is still whole is the store's answer as of the log
    /// latch's last hold, read without the latch (ledger L-2032): the graph
    /// counts its indexes on paths that read no store — a share lowered
    /// under the lock every LOGON takes, every build's charge — and each took
    /// the latch twice, waiting on a history purge's install, which holds it
    /// through its swap, and at 10,000 tenants twice for each graph holding
    /// an index at every share step.
    pub(crate) fn settle_feed_keys(&self) -> u64 {
        let bytes = self.feed_keys.bytes();
        if bytes == 0 || self.view_ts().is_some() {
            return bytes;
        }
        if self.store.log_kept_whole() {
            return bytes;
        }
        let Ok(mut held) = self.feed_keys.keys.try_lock() else {
            return bytes;
        };
        if held.take().is_some() {
            counted!("graph.cdc index of the log let go of: the log is no longer kept whole as it was read");
        }
        self.feed_keys_now_hold(0);
        0
    }

    /// Note that this graph's index of its log holds `bytes`, and move what
    /// its share counts its indexes holding by the difference.
    fn feed_keys_now_hold(&self, bytes: u64) {
        let was = self.feed_keys.bytes.swap(bytes, std::sync::atomic::Ordering::AcqRel);
        if self.index_share.share().is_some() {
            self.index_share.graph_held_moved(bytes.saturating_sub(was), was.saturating_sub(bytes));
        }
        if bytes < was {
            crate::build_budget::room_moved();
        }
    }

    /// Let go of this graph's index of its log, if no read holds it now — a
    /// step of a catch-up, or one read's lookups — for room `why`: what it
    /// held, `None` when there was none to let go of. The next read that
    /// needs it reads it again, if it fits; one that was catching it up takes
    /// the pass.
    pub(crate) fn let_go_feed_keys(&self, why: &str) -> Option<u64> {
        if self.view_ts().is_some() {
            return None;
        }
        let mut held = self.feed_keys.keys.try_lock().ok()?;
        held.take()?;
        let bytes = self.feed_keys.bytes();
        self.feed_keys_now_hold(0);
        counted!("graph.cdc index of the log let go of for room");
        engram_observe::log_line!(
            "[engram-graph] let go of graph {}/{}'s change-feed index of its log ({} KiB): {why}",
            self.realm().0,
            self.namespace().0,
            bytes / 1024
        );
        Some(bytes)
    }

    /// What this graph's index of its log holds that letting it go of would
    /// free now: none while a read holds it, or on a view.
    pub(crate) fn feed_keys_idle_bytes(&self) -> u64 {
        if self.view_ts().is_some() || self.settle_feed_keys() == 0 {
            return 0;
        }
        match self.feed_keys.keys.try_lock() {
            Ok(held) if held.is_some() => self.feed_keys.bytes(),
            _ => 0,
        }
    }

    /// `db.cdc.earliest()`: the oldest position this graph's feed can still
    /// answer from — just before its first change the log still holds — or,
    /// with none held, [`Graph::cdc_current`].
    ///
    /// A log a history purge rewrote holds, at or below its floor, only the
    /// versions a compaction left, so its earliest position is past the
    /// floor ([`engram_store::Store::log_history_floor`]). A purge of a log
    /// held in memory alone that took this graph's superseded versions
    /// ([`engram_store::Store::purge_log_window`]) refuses its positions up
    /// to the compaction's watermark, and keeps records before it: the
    /// earliest position is past that too, where the feed answers.
    ///
    /// What the log released of this graph's records is read with each
    /// chunk of its entries, in the latch hold that copies them, and every
    /// entry of the chunk is judged against that copy: the latch every
    /// commit takes is taken once a chunk, never once an entry.
    ///
    /// For a session that withholds an encrypted property, on a log released
    /// or rewritten by a purge, the earliest position is also past every
    /// change committed at or below what a compaction may have retired the
    /// before-images of (`Store::before_images_retired_below`, ledger
    /// L-1922). A read there of a write whose before-image is gone is
    /// refused to such a view, as one below the window, and the oldest
    /// change the log holds may be one: a compaction before the log's first
    /// release retires against its full watermark. Such a consumer was
    /// refused at the earliest position too, and got past only from
    /// `db.cdc.current()`, past every change after the watermark as well.
    /// From before the first of the graph's changes committed after it, every
    /// change the view sees is answered: the store keeps each before-image a
    /// change the log still holds superseded. Which position that is depends
    /// on compactions and releases alone, never on what the view withholds,
    /// so it says nothing of a withheld property. The walk starts at the
    /// first record committed past what a compaction may have retired, found
    /// by a search of the log rather than walked to. A log kept whole answers
    /// those before-images from itself — through the graph's index of its
    /// log by key, or where that does not fit within a query's budget — and
    /// its earliest position is the same to every view.
    pub fn cdc_earliest(&self) -> Result<String, GraphError> {
        let withholds = !self.withheld().for_the_change_feed().tokens().is_empty();
        self.reading_the_log(|| {
            let end = self.store.log_len();
            let floor = self.store.log_history_floor();
            let mut at = self.store.log_earliest();
            let kept_whole = at == 0 && floor == 0;
            let lost_below = if withholds && !kept_whole {
                self.store.before_images_retired_below(self.realm(), self.namespace())
            } else {
                0
            };
            // FROM THE FIRST RECORD COMMITTED PAST IT, found by a search of the
            // log's commit timestamps, which never fall along it: walked to,
            // each step copied a chunk under the latch every commit takes and
            // went past every change at or below the line, most of the window
            // a log released after its first compaction holds, on every call
            // (ledger L-1922's re-review).
            if lost_below > 0 {
                let past = self.store.log_seq_at_ts(lost_below.saturating_add(1));
                if past > at {
                    counted!("graph.cdc earliest of a withheld view past a change whose before-image may be gone");
                    at = past;
                }
            }
            while at < end {
                let (chunk, released) =
                    self.store
                        .log_range_of_and_released(&self.nodes, at, end, CDC_SCAN_CHUNK as usize);
                between_chunks();
                counted!("graph.cdc log entries read for the earliest position", chunk.len() as u64);
                let (Some(last), Some(released)) = (chunk.last(), released) else {
                    break;
                };
                at = last.seq + 1;
                for e in &chunk {
                    let past_the_floor = floor == 0 || e.header.commit_ts > floor;
                    // Past every change of this graph's a purge took out of
                    // the log in memory too: one may lie after a record the
                    // purge kept (ledger L-1712), and a position before it is
                    // one the feed refuses.
                    let ts = e.header.commit_ts;
                    if past_the_floor && self.entity_kind(&entry_prefix!(e)).is_some() && !released.after(ts, 0) {
                        return self.seal_cursor(ts, 0).map(Some);
                    }
                }
            }
            // It decodes nothing, so no change of the encrypted properties
            // moves what it answers.
            self.cdc_current().map(Some)
        })
    }

    /// Run `read`, a walk of the log by sequence across latch holds, again
    /// when a history purge rewrote the log under it: the rewrite numbers the
    /// records again (`engram_store::Store::purge_log_history`), so a walk it
    /// landed in may have skipped records or met some twice. A position is a
    /// commit timestamp, and means the same before and after, so the walk is
    /// simply read again; a log rewritten under every attempt is refused by
    /// name ([`GraphError::LogRewritten`]), as a read to run again and never
    /// as a key outage.
    ///
    /// A walk that answers `None` is read again too: which of the graph's
    /// encrypted properties are withheld from its session changed under it,
    /// so the catalogue it decoded with — the one its ids name — no longer
    /// stands, or its statement's reader opens a property under other column
    /// key generations than the catalogue names: a rotation, a `DECRYPT
    /// FORCE` or a reseal's end since the statement began (ledger L-1803).
    /// One they changed under at every attempt is refused by name, as a read
    /// to run again ([`GraphError::ColumnsChanged`]): every attempt reads with
    /// the statement's reader, so a move it was made before refuses each. A
    /// read run again counts the values of an encrypted property it opens
    /// again, so the statement's report of what it decrypted may count one
    /// twice, and never misses one.
    fn reading_the_log<T>(&self, mut read: impl FnMut() -> Result<Option<T>, GraphError>) -> Result<T, GraphError> {
        let mut refusal = GraphError::LogRewritten;
        for _ in 0..CDC_REWRITE_ATTEMPTS {
            let generation = self.store.log_generation();
            let out = read()?;
            if self.store.log_generation() != generation {
                counted!("graph.cdc reads run again: the log was rewritten under them");
                refusal = GraphError::LogRewritten;
                continue;
            }
            match out {
                Some(out) => return Ok(out),
                None => {
                    counted!("graph.cdc reads run again: the encrypted properties changed under them");
                    refusal = GraphError::ColumnsChanged;
                }
            }
        }
        Err(refusal)
    }

    /// `db.cdc.current()`: the position after this graph's last change — its
    /// own commit point, which only its own commits move, so a consumer
    /// polling it learns nothing of another tenant's.
    pub fn cdc_current(&self) -> Result<String, GraphError> {
        self.seal_cursor(self.commit_point(), u64::MAX)
    }

    /// A position of this graph's stream, sealed for the running statement's
    /// session ([`crate::positions`]): past `seen` of the node and
    /// relationship records committed at `ts` (`u64::MAX` — all of them), an
    /// event's id with its view's mark ([`event_count`]).
    fn seal_cursor(&self, ts: u64, seen: u64) -> Result<String, GraphError> {
        crate::positions::current()
            .seal_cursor(self.namespace().0, ts, seen)
            .map_err(GraphError::Unavailable)
    }

    /// Hand out `held`, an event found, with its id sealed: the position
    /// after it, handed to the view marked `view`, and marked — `last_seen` —
    /// as after the last change of its commit that view sees ([`LAST_SEEN`]).
    fn hand_out(&self, held: Option<Held>, last_seen: bool, view: u64, out: &mut Vec<ChangeEvent>) -> Result<(), GraphError> {
        if let Some((ts, seen, mut event)) = held {
            event.id = self.seal_cursor(ts, event_count(seen, view, last_seen)?)?;
            out.push(event);
        }
        Ok(())
    }

    /// The mark of the view of this graph a read decodes with (ledger
    /// L-1803): a keyed hash of `withheld`, the encrypted properties withheld
    /// from the running statement under the column catalogue the read took —
    /// those it holds no `DECRYPT` on, and a shredded one — and of
    /// `read_under`, those it reads decrypted, each with the first column key
    /// generation the catalogue names for it ([`Withheld::read_under`]).
    /// Together they are exactly what decides which of a commit's changes it
    /// sees: what is withheld, and which of the log's sealed values open. 0
    /// for a view of a graph that encrypts nothing. Every event's id carries
    /// it, so a release is judged as past an id's commit only for the view
    /// that saw nothing after the id there, and two views are never handed
    /// one id for one event.
    ///
    /// The withheld properties alone made one mark of every view that
    /// withholds nothing: a `DECRYPT` holder's while a property was
    /// decrypted by force, when the log's sealed values of it opened for no
    /// reader, and once it was encrypted again under the same column key,
    /// when they opened again. An id one handed out as its commit's last was
    /// honoured by the other, and a release answered it short (ledger
    /// L-1900). A rotation names a newer generation and leaves the first, and
    /// the mark, where they were: the log's past values open as before.
    ///
    /// Keyed wherever the store seals, under the graph's namespace key, as a
    /// constraint's markers are ([`Graph::marker_hasher`]): a session handed
    /// the clear form of an id does not learn by guessing which properties
    /// are withheld. Where the store does not seal, the names it would hide
    /// sit on disk in the clear, and the hash is unkeyed.
    fn view_mark(&self, withheld: &[u32], read_under: &[(u32, u32)]) -> Result<u64, GraphError> {
        if withheld.is_empty() && read_under.is_empty() {
            return Ok(0);
        }
        // A view that reads no encrypted property decrypted is hashed as it
        // was, so its ids keep their mark; one that does, under a label of
        // its own, with the withheld count first so the two lists never run
        // into each other.
        let mut data: Vec<u8> = Vec::with_capacity(4 + withheld.len() * 4 + read_under.len() * 8);
        let label = if read_under.is_empty() {
            "cdc-view"
        } else {
            data.extend_from_slice(&(withheld.len() as u32).to_be_bytes());
            "cdc-view-read"
        };
        data.extend(withheld.iter().flat_map(|t| t.to_be_bytes()));
        for (t, first) in read_under {
            data.extend_from_slice(&t.to_be_bytes());
            data.extend_from_slice(&first.to_be_bytes());
        }
        let digest: [u8; 8] = match self.marker_hasher()? {
            Some(h) => h.hash_bytes(label, &data)[..8].try_into().expect("8 of 16 bytes"),
            None => {
                let mut h = blake3::Hasher::new();
                h.update(b"engram-");
                h.update(label.as_bytes());
                h.update(b"-v1:");
                h.update(&data);
                h.finalize().as_bytes()[..8].try_into().expect("8 of 32 bytes")
            }
        };
        // Never 0, which a view withholding nothing is marked by.
        Ok((u64::from_be_bytes(digest) >> (64 - VIEW_BITS)).max(1))
    }

    /// `db.cdc.query(from, selectors)`: the changes to this graph's nodes and
    /// relationships after position `from`, oldest first, at most `limit` of
    /// them, with property values only when `include_values`.
    ///
    /// A log a history purge rewrote holds, at or below its floor, only the
    /// versions a compaction left: a position at or before the floor is
    /// refused as one before released records is, unless it is past all of
    /// this graph's last commit. So is one before the point a purge of the
    /// log held in memory noted for this graph
    /// ([`engram_store::Store::log_purged_after`]), or inside its commit. A
    /// position inside a commit a release took is refused unless it follows
    /// the last change of the commit that its view of the graph saw — which
    /// an event's `id` says, naming the encrypted properties withheld from
    /// the session it was handed to — and this statement reads with the same
    /// view.
    pub fn cdc_query(
        &self,
        from: &str,
        selectors: &[CdcSelector],
        include_values: bool,
        limit: usize,
    ) -> Result<Vec<ChangeEvent>, GraphError> {
        // An index of the log a release or a purge left behind goes first:
        // no read past it asks for it again.
        self.settle_feed_keys();
        // Decoded as the change feed: a value of a property encrypted since
        // the statement began is withheld as the walk's view withholds it,
        // and refuses nothing (`columns::reading_the_change_feed`).
        self.reading_the_log(|| {
            crate::columns::reading_the_change_feed(|| self.cdc_query_once(from, selectors, include_values, limit))
        })
    }

    /// One attempt at [`Graph::cdc_query`]; `None` when which of the graph's
    /// encrypted properties are withheld from its session changed under it,
    /// or its statement's reader opens one under other column key
    /// generations than the graph names, for the read to be run again.
    fn cdc_query_once(
        &self,
        from: &str,
        selectors: &[CdcSelector],
        include_values: bool,
        limit: usize,
    ) -> Result<Option<Vec<ChangeEvent>>, GraphError> {
        let positions = crate::positions::current();
        let ns = self.namespace().0;
        // Only a position issued for THIS graph to this session's realm opens
        // (the construction binds both); a raw store position is no position.
        // A cursor of a live key generation the ring cannot produce now may
        // well be this server's: refused as transient, so its client retries
        // it rather than losing its place in the feed.
        let issued = match positions.open_cursor(ns, from) {
            Ok(at) => Some(at).filter(|(ts, _)| *ts <= self.store.now_ts()),
            Err(crate::positions::Unopened::NotIssued) => None,
            Err(crate::positions::Unopened::Unavailable(cause)) => {
                return Err(GraphError::Unavailable(format!("the change identifier's key: {cause}")));
            }
        };
        let Some((from_ts, from_count)) = issued else {
            return Err(GraphError::BadPropertyValue(
                "the change identifier was not issued by this server for this graph: take one from \
                 db.cdc.current() or db.cdc.earliest(), or an event's `id`"
                    .into(),
            ));
        };
        let below_the_window = || {
            GraphError::BadPropertyValue(
                "the change identifier is before the earliest change still held: the log below it was \
                 released, or purged of what a compaction retired; start again from db.cdc.earliest()"
                    .into(),
            )
        };
        // Where the walk starts, found before the release is judged: a
        // release between the two is then the judgement's, and one after it
        // is the walk's own check (below). Found after it, a release in
        // between moved the start past what it took, and nothing saw it go.
        let start = self.store.log_seq_at_ts(from_ts);
        let end = self.store.log_len();
        // The view this statement reads with: what decides which changes it
        // sees, and the mark every id it is handed carries. Taken once, and
        // every record of the walk is decoded under it: decoded under the
        // catalogue as it stood when the walk reached each record, an
        // `ENCRYPT` landing partway hid changes the mark said the view saw,
        // so an id marked for a view that withholds nothing could be handed
        // out as its commit's last when a change such a view sees followed
        // it — answered short, once the commit was released, to every
        // session of that view (ledger L-1803).
        let hide = self.withheld().for_the_change_feed();
        // And the keys it decodes with. The statement's reader holds those of
        // the column key generations its catalogue named when the statement
        // began, and opens a value sealed under any of them while it holds
        // the key. A catalogue moved since may withhold nothing more — the
        // mark stands — and still name other generations of a property the
        // reader opens. A `ROTATE COLUMN KEY` names one the reader lacks: a
        // change the view sees, written under it, would read as one it cannot
        // see, and the change before it be handed out as its commit's last. A
        // `DECRYPT FORCE` takes the property out, and a reseal's end its
        // key's old generations, which the reader opens until they are
        // destroyed and a reader made since does not: a statement of the view
        // begun since hands out the change before the one it reads as none as
        // its commit's last, and this read, resumed from that id, would be
        // judged past the commit. Either way, once the commit is released, a
        // session of the view is answered short (ledger L-1803). A reader that
        // opens a property under other generations than the catalogue names
        // is one the read cannot decode with: it is read again, and refused
        // as one to run again ([`GraphError::ColumnsChanged`]), since every
        // attempt reads with the statement's reader, and the statement run
        // again reads with a reader made under the catalogue as it stands. A
        // generation named after this point seals nothing the walk reads: a
        // value is sealed under one only once a catalogue naming it is
        // installed, and the walk ends at `end`, read before the catalogue
        // was taken.
        if !self.reader_opens_as_named(&hide) {
            return Ok(None);
        }
        let withheld = hide.tokens();
        let view = self.view_mark(&withheld, &hide.read_under())?;
        // How many of its commit's records the position is past, and, when
        // it follows the last change of its commit that its view saw, which
        // view that was.
        let (from_seen, last_seen_by) = read_count(from_count);
        // As a release judges it: past the commit, when nothing that view
        // reads came after it there — for this statement only when it reads
        // with that view. Any other view may see a change after it there,
        // which the release took: judged by the count it carries, it is
        // refused once its commit is released, whether or not one followed,
        // so the refusal tells it nothing it could not see; it is never
        // answered short (ledger L-1803).
        let judged = match last_seen_by {
            Some(by) if by == view => u64::MAX,
            _ => from_seen,
        };
        // Below the window: the log released a record of this graph's
        // committed after `from`, which it can no longer answer. A release
        // is every tenant's, and one that took only other tenants' records,
        // or this graph's from before `from`, took nothing of it (ledger
        // L-1575): the log tells released records by tenant
        // (`Store::log_released_after`). A release takes whole commits, so a
        // position inside a commit it took is one whose changes after it
        // went with it: refused, unless nothing its view reads came after it
        // in the commit and this statement reads with that view (ledger
        // L-1803). So it is at or below the floor of
        // a log a history purge rewrote, which keeps there only what a
        // compaction left. The window's bounds are the store's clock, so the
        // refusal names none of them.
        let released = self.store.log_released_after(self.realm(), self.namespace(), from_ts, judged);
        // A position after every change at the floor is past it.
        let floor = self.store.log_history_floor();
        // A purge leaves a commit's records and takes the versions they
        // superseded (ledger L-1712): read again, the commit's changes are
        // described otherwise — an update as a creation, a value written
        // again as a change, an event no session was handed before — so a
        // position inside the last commit it noted is refused, an event's id
        // after the last change its session saw included.
        let purged = (floor > 0 && (from_ts < floor || (from_ts == floor && from_seen != u64::MAX)))
            || self.store.log_purged_after(self.realm(), self.namespace(), from_ts, from_seen);
        // Nothing of the graph's was committed after a position past its
        // last commit, so there is nothing to have lost.
        let commit_point = self.commit_point();
        let before_the_last_change = |seen: u64| (from_ts, seen) < (commit_point, u64::MAX);
        if (released && before_the_last_change(judged)) || (purged && before_the_last_change(from_seen)) {
            return Err(below_the_window());
        }
        counted!("graph.cdc queries");
        let earliest = self.store.log_earliest();
        let mut out: Vec<ChangeEvent> = Vec::new();
        // The point the walk has read to, as a position: past every record
        // of this graph's it has read, and past all of a commit once its
        // last record is read. A release that takes a record of this graph's
        // committed after it took one the walk had still to report. From a
        // position after the last change of its commit that this statement's
        // view saw, the walk has nothing of the commit left to report.
        let mut reached = (from_ts, judged);
        // What each key held as of the scan position; seeded lazily from the
        // log below `start` (see `prior`).
        let mut last: BTreeMap<(bool, Vec<u8>), Option<Vec<u8>>> = BTreeMap::new();
        // The commit being read, and how many of this graph's node and
        // relationship records in it have been met — every one, a change or
        // not, and whether a selector keeps it or not, so a position means
        // one thing to every consumer of the feed and never depends on a
        // before-image (ledger L-1804).
        let mut tx: Option<(u64, u64)> = None;
        // The commit being read, and how many of its changes THIS session can
        // see: an event's `seq`, so no gap in a commit's numbering says that
        // a change it may not see landed there (the review of #28).
        let mut shown: Option<(u64, u64)> = None;
        // Only what the store has published: a commit whose records were
        // appended and not made visible — one in flight, or one a failed log
        // write stopped before it published — is no change (the review of
        // #28). A commit published before its log write failed is still
        // reported, until the process stops on the latched log (the review of
        // #29; R3).
        let visible = self.store.now_ts();
        let mut at = start;
        let mut below = PriorScan::new(start, earliest);
        // One run of opens for the whole read, before the start and after
        // it: the key ring is asked once for each key the run meets.
        let mut run = LogOpener::default();
        // The event found last, its id not yet sealed: the position after
        // it, while a later change of its commit that this session sees
        // follows it, and marked as after the last of them it sees when none
        // does ([`LAST_SEEN`]). The walk reads on until it knows which — to
        // the commit's next change the session sees, or the commit's end —
        // past `limit` too, so an id is the same however a read is paged.
        let mut held: Option<Held> = None;
        'scan: while at < end && (out.len() < limit || held.is_some()) {
            // This graph's entries alone: the scan never reads another
            // tenant's, so its cost follows this graph's changes.
            //
            // A release of the log in memory can land between two chunks —
            // at every storage pass the window `--cdc-retain` keeps trailing
            // the head, at a checkpoint, at a history purge — and the next
            // chunk is then read from past what it took: changes not yet read
            // that went with it would never be reported, and the read would
            // answer short, its last event's id past them. Only a release
            // that passed `at` can have taken one, and it took one only if it
            // took a record of this graph's committed after the point the
            // walk reached: the log keeps that by tenant, and releases whole
            // commits. Such a read is refused as one before the window, as
            // its position read again would be. The store looks in the latch
            // hold that copies the chunk, so a release after the copy takes
            // nothing the walk does not hold.
            let Some(entries) =
                self.store
                    .log_range_of_unreleased(&self.nodes, at, end, CDC_SCAN_CHUNK as usize, reached)
            else {
                counted!("graph.cdc reads a release overtook refused");
                return Err(below_the_window());
            };
            between_chunks();
            if entries.is_empty() {
                break;
            }
            counted!("graph.cdc log entries read after the position", entries.len() as u64);
            // Keys first seen in this chunk need their value from before `start`.
            let unseen: BTreeSet<(bool, Vec<u8>)> = entries
                .iter()
                .filter_map(|e| {
                    let is_rel = self.entity_kind(&entry_prefix!(e))?;
                    let (body, _) = Store::log_entry_parts(e)?;
                    let key = (is_rel, body.to_vec());
                    (!last.contains_key(&key)).then_some(key)
                })
                .collect();
            let prior = below.resolve(self, &unseen, &mut run)?;
            // The keys of this chunk a view that withholds a property may need
            // read from a log kept whole past the scan's bound: first seen
            // here, not answered by the scan, written from the position on and
            // where a compaction may have taken their before-images. Worked
            // out once the first of them needs it, so one pass past the bound
            // looks for all of them.
            let mut deep_wanted: Option<BTreeSet<(bool, Vec<u8>)>> = None;
            let wanted_past_the_bound = || {
                let retired = self.store.before_images_retired_below(self.realm(), self.namespace());
                entries
                    .iter()
                    .filter(|e| e.header.commit_ts >= from_ts && e.header.commit_ts <= retired)
                    .filter_map(|e| {
                        let is_rel = self.entity_kind(&entry_prefix!(e))?;
                        let (body, _) = Store::log_entry_parts(e)?;
                        let key = (is_rel, body.to_vec());
                        (unseen.contains(&key) && !prior.contains_key(&key)).then_some(key)
                    })
                    .collect::<BTreeSet<_>>()
            };
            for e in &entries {
                at = e.seq + 1;
                let ts = e.header.commit_ts;
                // A record of a later commit: the event held was the last
                // change of its commit the session sees.
                if held.as_ref().is_some_and(|(t, _, _)| *t != ts) {
                    self.hand_out(held.take(), true, view, &mut out)?;
                    if out.len() >= limit {
                        break 'scan;
                    }
                }
                if ts > visible {
                    break 'scan;
                }
                // Read: the walk is past it, and past its commit too when no
                // more of the commit follows it. Never back before `from`.
                let whole = !e.header.continues;
                if (ts, whole) > (reached.0, reached.1 == u64::MAX) {
                    reached = (ts, if whole { u64::MAX } else { 0 });
                }
                'record: {
                    let Some(is_rel) = self.entity_kind(&entry_prefix!(e)) else {
                        break 'record;
                    };
                    // Counted before anything is judged of it: a position
                    // counts the commit's records, not what they change.
                    let seen = match tx {
                        Some((t, n)) if t == ts => n + 1,
                        _ => 1,
                    };
                    tx = Some((ts, seen));
                    // Opened through the statement's key view: on a store that
                    // seals at rest the log holds the tenant's envelope.
                    let Some((body, after)) = self.store.log_entry_opened_in(e, &mut run).map_err(GraphError::Store)?
                    else {
                        break 'record;
                    };
                    let key = (is_rel, body.clone());
                    let (before, from_kind) = match last.get(&key) {
                        Some(v) => (v.clone(), BeforeFrom::Log),
                        None => match prior.get(&key) {
                            Some(v) => (v.clone(), BeforeFrom::Log),
                            None => {
                                let prefix = if is_rel { &self.rels } else { &self.nodes };
                                let v = self.store.get_at(prefix, &body, ts.saturating_sub(1));
                                // A before-image the store may no longer hold —
                                // a compaction at or past the write retired the
                                // version it superseded, and the log released
                                // its record — reads as absent, or as an older
                                // version: the write as a creation, or as a
                                // change it did not make. To a view that
                                // withholds a property, a write to that
                                // property alone then read as a change it
                                // sees, naming the entity and the commit of a
                                // write it may not see (ledger L-1864): such a
                                // read is refused as one below the window,
                                // never answered with it. Judged for every
                                // record of the commits it reports from, as a
                                // change before the position in its commit
                                // moves the numbering of those after it; read
                                // after the before-image, as a compaction
                                // records its watermark before it retires.
                                // Below every record the log holds, while it
                                // keeps them, nothing is retired.
                                // A log kept whole still holds the key's
                                // previous write, further back than the scan
                                // looked: it is read there instead, within
                                // the query's budget, and the read refused
                                // only where the log cannot say, or says only
                                // past the budget.
                                if ts >= from_ts
                                    && !withheld.is_empty()
                                    && ts <= self.store.before_images_retired_below(self.realm(), self.namespace())
                                {
                                    let wanted = deep_wanted.get_or_insert_with(&wanted_past_the_bound);
                                    let Some(v) = below.resolve_from_a_whole_log(self, &key, wanted, &mut run)? else {
                                        counted!("graph.cdc reads refused: a before-image a withheld view needs may be gone");
                                        return Err(below_the_window());
                                    };
                                    (v, BeforeFrom::Log)
                                } else {
                                    (v, BeforeFrom::Store)
                                }
                            }
                        },
                    };
                    last.insert(key, after.clone());
                    if before == after {
                        break 'record; // the same value written again: no change
                    }
                    let Ok(id_bytes) = <[u8; 8]>::try_from(body.as_slice()) else {
                        break 'record;
                    };
                    let id = u64::from_be_bytes(id_bytes);
                    let Some(change) = self.cdc_change(&hide, is_rel, id, before.as_deref(), after.as_deref()) else {
                        break 'record;
                    };
                    // An update the session sees nothing of — a write to a
                    // property withheld from it (encrypted, and no DECRYPT) and
                    // nothing else — is no change to it (the rev 275 review).
                    // The position still counts it, so a cursor means one
                    // place to every session; the event's `seq` does not, and
                    // nor does which change is the last of its commit the
                    // session sees, so neither an event, a gap in a commit's
                    // numbering, an id nor a release's refusal says when, or
                    // between which entities, the property changed (the
                    // review of #28, ledger L-1803).
                    let invisible = change.operation == 'u' && change.before == change.after;
                    if !invisible {
                        // A later change of its commit the session sees: the
                        // event held was not the last.
                        if held.is_some() {
                            self.hand_out(held.take(), false, view, &mut out)?;
                            if out.len() >= limit {
                                break 'scan;
                            }
                        }
                        let n = match shown {
                            Some((t, n)) if t == ts => n + 1,
                            _ => 1,
                        };
                        shown = Some((ts, n));
                    }
                    // Already delivered: before the position, or within its
                    // commit up to the record it names.
                    if ts < from_ts || (ts == from_ts && seen <= from_seen) {
                        break 'record;
                    }
                    if invisible {
                        counted!("graph.cdc update invisible to the session skipped");
                        break 'record;
                    }
                    if !selectors.is_empty() && !selectors.iter().any(|s| s.matches(&change)) {
                        break 'record;
                    }
                    held = Some((
                        ts,
                        seen,
                        ChangeEvent {
                            id: String::new(),
                            // The commit, as a bookmark of it: opaque as every
                            // position is, and one a point-in-time read can open.
                            tx_id: positions.seal_point(ts).map_err(GraphError::Unavailable)?,
                            seq: shown.map_or(0, |(_, n)| n - 1),
                            metadata: map([(
                                "beforeImage",
                                Value::Str(
                                    match from_kind {
                                        BeforeFrom::Log => "log",
                                        BeforeFrom::Store => "store",
                                    }
                                    .into(),
                                ),
                            )]),
                            event: change.to_value(include_values),
                        },
                    ));
                }
                // The commit's last record: the event held was the last change
                // of it the session sees.
                if whole && held.is_some() {
                    self.hand_out(held.take(), true, view, &mut out)?;
                    if out.len() >= limit {
                        break 'scan;
                    }
                }
            }
            // The chunk's keys are the walk's own from here on: what a pass
            // past the bound found for them is held no longer.
            below.deep.clear();
        }
        // Where the walk ends — the log's end when it began, or a commit not
        // yet published — none of the held event's commit is still to come:
        // a commit's records are appended together, under the latch the
        // log's length is read in.
        self.hand_out(held.take(), true, view, &mut out)?;
        // Answered only while the session's view still stands: an
        // `ENCRYPT`, a `DECRYPT FORCE` or a shred that changed which
        // properties are withheld from it while it read would hand out what
        // the session may no longer read, or withhold what it now may. One
        // that leaves the same properties withheld is answered: what else it
        // moved is which column key generations the catalogue names, and the
        // walk opened each property under exactly those its catalogue named
        // (checked before the walk). One named since seals nothing the walk
        // read. One taken out since — by a `DECRYPT FORCE` of a property the
        // session holds `DECRYPT` on, or a reseal's end — the walk may have
        // opened values under, as a statement begun when it began would: so
        // it saw every change of a commit that a statement of its view begun
        // since sees, and perhaps more. An id it handed out as its commit's
        // last then follows every change such a statement sees there, and any
        // other id is judged by its count. A statement that began before such
        // a move and reads after it would see more than one begun since and
        // be answered short from that one's ids: it is refused before its
        // walk (above).
        if self.withheld().tokens() != withheld {
            return Ok(None);
        }
        Ok(Some(out))
    }

    /// Whether a log entry is one of this graph's relationship (`Some(true)`)
    /// or node (`Some(false)`) records.
    fn entity_kind(&self, p: &KeyPrefix) -> Option<bool> {
        if *p == self.nodes {
            Some(false)
        } else if *p == self.rels {
            Some(true)
        } else {
            None
        }
    }


    /// A change from the record bytes before and after it, or `None` when
    /// neither decodes (a record this build cannot read is not reported as
    /// a change it does not understand), withholding what `hide` says.
    fn cdc_change(
        &self,
        hide: &Withheld,
        is_rel: bool,
        id: u64,
        before: Option<&[u8]>,
        after: Option<&[u8]>,
    ) -> Option<Change> {
        let decode = |bytes: Option<&[u8]>| -> Option<Option<EntityState>> {
            match bytes {
                None => Some(None),
                Some(b) => self.cdc_state(hide, is_rel, id, b).map(Some),
            }
        };
        let (before, after) = (decode(before)?, decode(after)?);
        let operation = match (&before, &after) {
            (None, Some(_)) => 'c',
            (Some(_), Some(_)) => 'u',
            (_, None) => 'd',
        };
        if before.is_none() && after.is_none() {
            return None;
        }
        let empty = BTreeMap::new();
        let b = before.as_ref().map_or(&empty, |s| &s.props);
        let a = after.as_ref().map_or(&empty, |s| &s.props);
        let mut changed: BTreeSet<String> = b
            .keys()
            .chain(a.keys())
            .filter(|k| b.get(*k) != a.get(*k))
            .cloned()
            .collect();
        // One that is no value to this version is named by its bytes.
        let none = BTreeMap::new();
        let b = before.as_ref().map_or(&none, |s| &s.unreadable);
        let a = after.as_ref().map_or(&none, |s| &s.unreadable);
        changed.extend(b.keys().chain(a.keys()).filter(|k| b.get(*k) != a.get(*k)).cloned());
        Some(Change {
            is_rel,
            element_id: if is_rel { self.own_element_id('r', id) } else { self.cdc_node_element_id(id) },
            operation,
            before,
            after,
            changed,
        })
    }

    /// Entity `id`'s node or relationship record as the feed reports it,
    /// withholding what `hide` says.
    /// A node's element id in a change: its imported identity where it has
    /// one (ledger L-2348), else `n:<id>`. A read that fails answers the
    /// native form rather than drop the change.
    fn cdc_node_element_id(&self, id: u64) -> String {
        self.imported_identity_stored(id).ok().flatten().unwrap_or_else(|| self.own_element_id('n', id))
    }

    /// Count a value of property `name` that is none to this version, and log
    /// it: a line in ten seconds for a name of a graph, with how many it left
    /// out.
    fn note_unreadable(&self, name: &str, why: crate::NoValue) {
        crate::counters::CHANGE_FEED_VALUES_UNREADABLE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let of = (self.realm().0, self.namespace().0, name.to_string());
        let told = UNREADABLE_TOLD.lock().unwrap_or_else(|e| e.into_inner()).tell(of, self.wall_ms().unwrap_or(0));
        if let Some(left_out) = told {
            engram_observe::log_warn!(
                "[engram-graph] the change feed gave a change with property `{name}` of realm {} namespace {} as \
                 unreadable{why} ({left_out} more since the last such line)",
                self.realm().0,
                self.namespace().0
            );
        }
    }

    fn cdc_state(&self, hide: &Withheld, is_rel: bool, id: u64, bytes: &[u8]) -> Option<EntityState> {
        let rec = Record::decode(bytes).ok()?;
        // A PROPERTY WHOSE BYTES ARE NO VALUE HERE, a newer version's or
        // damaged, takes neither the change nor the feed with it: the change
        // is given with the property named as unreadable.
        let mut unreadable = BTreeMap::new();
        let mut unread = |name: &str, tagged: &[u8], why: crate::NoValue| {
            self.note_unreadable(name, why);
            unreadable.insert(name.to_string(), tagged.to_vec());
            Ok(())
        };
        if is_rel {
            let int = |p| match rec.get(p).and_then(crate::decode_prop_opt) {
                Some(Value::Int(v)) if v >= 0 => Some(v as u64),
                _ => None,
            };
            let (src, dst, ty) = (int(crate::P_SRC)?, int(crate::P_DST)?, int(crate::P_TYPE)?);
            let rel_type = self.token_name("typ:", ty as u32).ok()?;
            let props = self
                .decode_props_or(
                    hide,
                    crate::columns::Row::rel(id),
                    &rec,
                    &[crate::P_SRC, crate::P_DST, crate::P_TYPE],
                    &mut unread,
                )
                .ok()?;
            Some(EntityState {
                labels: Vec::new(),
                props,
                unreadable,
                ends: Some((self.cdc_node_element_id(src), self.cdc_node_element_id(dst))),
                rel: Some((rel_type, src, dst)),
            })
        } else {
            let mut labels = Vec::new();
            for t in crate::decode_label_set(rec.get(crate::P_LABELS)).ok()? {
                labels.push(self.token_name("lbl:", t).ok()?);
            }
            labels.sort();
            let props = self
                .decode_props_or(hide, crate::columns::Row::node(id), &rec, &[crate::P_LABELS], &mut unread)
                .ok()?;
            Some(EntityState {
                labels,
                props,
                unreadable,
                rel: None,
                ends: None,
            })
        }
    }
}

impl Change {
    fn to_value(&self, include_values: bool) -> Value {
        let state = |s: &Option<EntityState>| -> Value {
            let Some(s) = s else { return Value::Null };
            let mut m = BTreeMap::new();
            if !self.is_rel {
                m.insert("labels".to_string(), strings(&s.labels));
            }
            if include_values {
                m.insert("properties".to_string(), Value::Map(s.props.clone()));
            }
            if !s.unreadable.is_empty() {
                let names: Vec<String> = s.unreadable.keys().cloned().collect();
                m.insert("unreadable".to_string(), strings(&names));
            }
            Value::Map(m)
        };
        let now = self.state();
        let mut e = BTreeMap::new();
        e.insert("elementId".to_string(), Value::Str(self.element_id.clone()));
        e.insert(
            "eventType".to_string(),
            Value::Str(if self.is_rel { "r" } else { "n" }.into()),
        );
        e.insert("operation".to_string(), Value::Str(self.operation.to_string()));
        match &now.rel {
            Some((ty, src, dst)) => {
                e.insert("type".to_string(), Value::Str(ty.clone()));
                let (start, end) = now
                    .ends
                    .clone()
                    .unwrap_or_else(|| (format!("n:{src}"), format!("n:{dst}")));
                e.insert("start".to_string(), map([("elementId", Value::Str(start))]));
                e.insert("end".to_string(), map([("elementId", Value::Str(end))]));
            }
            None => {
                e.insert("labels".to_string(), strings(&now.labels));
            }
        }
        e.insert(
            "changed".to_string(),
            Value::List(self.changed.iter().cloned().map(Value::Str).collect::<Vec<_>>().into()),
        );
        e.insert(
            "state".to_string(),
            map([("before", state(&self.before)), ("after", state(&self.after))]),
        );
        Value::Map(e)
    }
}

fn strings(v: &[String]) -> Value {
    Value::List(v.iter().cloned().map(Value::Str).collect::<Vec<_>>().into())
}

fn map<const N: usize>(entries: [(&str, Value); N]) -> Value {
    Value::Map(entries.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

#[cfg(test)]
mod unreadable_tests {
    use super::*;
    use engram_key::{Namespace, Realm};
    use engram_store::record::PropertyId;
    use engram_store::StoredValue;

    /// The names under `unreadable` of a change's state `which`, `None` where it has none.
    fn unreadable(e: &ChangeEvent, which: &str) -> Option<Vec<String>> {
        let Value::Map(event) = &e.event else { panic!("{:?}", e.event) };
        let Value::Map(states) = &event["state"] else { panic!("{event:?}") };
        let Value::Map(state) = &states[which] else { panic!("{states:?}") };
        let Value::List(names) = state.get("unreadable")? else { panic!("{state:?}") };
        Some(names.iter().map(|n| if let Value::Str(s) = n { s.clone() } else { panic!("{n:?}") }).collect())
    }

    /// A CHANGE THIS VERSION CANNOT READ WHOLE IS GIVEN ALL THE SAME, with the property it cannot
    /// read named and its others as they are, and the feed goes on past it.
    #[test]
    fn a_change_with_a_value_a_newer_version_wrote_is_given_and_names_it() {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        let start = g.cdc_current().expect("a position");
        let place = ["Place".to_string()];
        let props = BTreeMap::from([("at".to_string(), Value::Int(1)), ("k".to_string(), Value::Int(1))]);
        let id = g.create_node(&place, &props).expect("a node");
        let token = |name: &str| PropertyId(g.prop_token_peek(name).expect("a token"));
        // As a newer version leaves it: a list of nothing with a mark behind it.
        let marked = |mark: u8| vec![0x08, 5, 0, 0, 0, 0, 0, 0, 0, mark];
        let nodes = g.nodes_prefix();
        let write = |name: &str, bytes: Vec<u8>| {
            let (txn, ()) = g.with_txn(g.open_txn(), || {
                let was = g.shared_store().get_at(&nodes, &id.to_be_bytes(), u64::MAX).expect("the record");
                let mut rec = Record::decode(&was).expect("decodes");
                rec.set(token(name), bytes);
                g.store_put(&nodes, &id.to_be_bytes(), StoredValue::Plain(rec.encode())).expect("put");
            });
            g.commit_owned(txn).expect("committed");
        };
        let before = crate::counters::CHANGE_FEED_VALUES_UNREADABLE.load(std::sync::atomic::Ordering::Relaxed);
        write("at", marked(0x90));
        write("at", marked(0x91));
        write("k", crate::encode_prop(&Value::Int(2)).expect("encoded"));
        write("at", crate::encode_prop(&Value::Int(3)).expect("encoded"));
        g.create_node(&place, &props).expect("another");
        let events = g.cdc_query(&start, &[], true, 100).expect("the feed goes on");
        let said: Vec<(String, Vec<String>)> = events
            .iter()
            .map(|e| {
                let Value::Map(m) = &e.event else { panic!("{:?}", e.event) };
                let (Value::Str(op), Value::List(changed)) = (&m["operation"], &m["changed"]) else { panic!("{m:?}") };
                (op.clone(), changed.iter().map(|c| if let Value::Str(s) = c { s.clone() } else { panic!("{c:?}") }).collect())
            })
            .collect();
        let named = |op: &str, names: &[&str]| (op.to_string(), names.iter().map(|n| n.to_string()).collect::<Vec<_>>());
        let is = [named("c", &["at", "k"]), named("u", &["at"]), named("u", &["at"]), named("u", &["k"]), named("u", &["at"]), named("c", &["at", "k"])];
        assert_eq!(said, is, "a change with a value this version can't read is lost");
        let at = || Some(vec!["at".to_string()]);
        assert_eq!((unreadable(&events[1], "before"), unreadable(&events[1], "after")), (None, at()));
        assert_eq!((unreadable(&events[2], "before"), unreadable(&events[2], "after")), (at(), at()));
        assert_eq!((unreadable(&events[4], "before"), unreadable(&events[4], "after")), (at(), None));
        let after = crate::counters::CHANGE_FEED_VALUES_UNREADABLE.load(std::sync::atomic::Ordering::Relaxed);
        assert!(after >= before + 3, "counted: {before} to {after}");
    }

    #[test]
    fn one_property_is_told_of_once_in_ten_seconds() {
        let mut told = Told { last: BTreeMap::new() };
        let of = |ns: u32, name: &str| (1, ns, name.to_string());
        assert_eq!(told.tell(of(1, "at"), 1_000), Some(0));
        assert_eq!([told.tell(of(1, "at"), 1_000), told.tell(of(1, "at"), 10_999)], [None, None]);
        assert_eq!((told.tell(of(1, "to"), 1_001), told.tell(of(2, "at"), 1_002)), (Some(0), Some(0)), "each by itself");
        assert_eq!(told.tell(of(1, "at"), 11_000), Some(2));
        assert_eq!(told.tell(of(1, "at"), 500), Some(0), "a clock set back");
        for i in 0..1_000 {
            told.tell(of(3, &i.to_string()), 20_000 + i);
        }
        assert_eq!(told.last.len(), TOLD_NAMES);
        assert_eq!(told.tell(of(3, "999"), 21_000), None, "the one told last is forgotten");
    }
}
