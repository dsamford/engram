//! Column encryption in the engine (security milestone §6.5).
//!
//! An operator names a property of a graph, and from then on its values are
//! encrypted under a key of their own — a column key from the key ring, not
//! the tenant key, so whoever holds only the tenant key (a replica, a backup,
//! a change-data-capture consumer) reads the column as noise. Encryption at
//! rest still seals the record around it: a column-encrypted value is
//! encrypted twice, under two keys.
//!
//! # Where the plaintext is, and where it never is
//!
//! A value is encrypted where it is encoded into its record, and stored under
//! a value tag of its own ([`ENCRYPTED_TAG`]), in the extension block every
//! reader steps over by its length. Its envelope's associated data binds it
//! to its row — the record's key: realm, namespace, entity family, partition
//! and the entity's id — and its property (remediation plan L16). So a value
//! moved to another property, another row of the same property, another
//! entity's record of the same id, or another graph does not open: whoever
//! can write the records without the column key (a holder of the tenant key
//! alone) cannot hand one entity's value to a reader as another's. The commit
//! timestamp is not bound, so a value opens at every point a snapshot reads it
//! and after compaction re-seals its record. So every read path that does not
//! understand it — every decoder, every index builder, every cache filler —
//! sees the property as ABSENT, by the skip rule and not by a check anyone
//! could forget. The one place that understands it is the property decoder,
//! and it opens a value only for a statement whose session holds `DECRYPT` on
//! the property, through the reader [`Graph::with_columns`] installs for that
//! statement (and carries onto its morsel workers).
//!
//! The tag is not what withholds a value, though: a property encrypted over
//! data already there has plaintext values on disk until its backfill
//! reaches them, and they carry no tag. So whole-node and whole-relationship
//! materialisation, and the column reads, ask the catalogue first
//! (`Withheld`, remediation plan H13): a property it names is left out for
//! a statement whose session holds no `DECRYPT` on it, whatever its stored
//! form, in every state of its life ([`ColumnPhase`]).
//!
//! What must never hold the plaintext of an encrypted column is enforced
//! where each thing is filled: the property-column cache and the relationship
//! property memo refuse an encrypted property, the index change log records
//! it with no key, no range index is built over one on demand, and no index
//! or constraint may be declared over one. What remains is the statement's own
//! rows — the two moments the design allows: the write that encrypts, and the
//! read that returns the value to a session entitled to it.
//!
//! # What a query may do with an encrypted property
//!
//! Before a statement runs, every use of an encrypted property is classified
//! into a [`Shape`] and checked twice:
//!
//! - against the column's MODE — order and substructure (`<`, `ORDER BY`,
//!   `STARTS WITH`, `=~`, `MIN`/`MAX` …) are refused under both modes by name,
//!   and equality, `IN`, `DISTINCT` and grouping need `SEARCHABLE`;
//! - against the session — anything that uses the value needs `DECRYPT`;
//!   `SEARCH` answers only equality against a value the statement names.
//!
//! The check follows the value, not the spelling (remediation plan M24): a
//! value computed from an encrypted property — by a function, under a `WITH`
//! alias, as an element `UNWIND`, a comprehension or `FOREACH` takes, as a
//! column a `CALL` subquery returns, in what a procedure yields, in the rows
//! of a statement `engram.snapshot.run` runs — carries the property as its
//! taint, and each use of it is checked as a use of the property. So an order
//! over `toLower(n.email)` is refused under every mode, to every session, as
//! an order over `n.email` is; and a `RANDOMIZED` column's value, however it
//! got there, answers a projection and `IS NULL` and nothing that compares
//! it. A property an equality holds equal to such a value, or the statement
//! writes one into, carries its taint after it; and a call that orders by what
//! it is handed — an algorithm weighted by, or a search ranked by, a value
//! computed from an encrypted property — is refused as an order over it. The
//! analysis is the statement's, before it runs: nothing per row.
//!
//! A statement never silently reads an encrypted property as missing where
//! that would change its answer: a predicate the session cannot evaluate is
//! refused, not evaluated over nulls. A property read off a value the checker
//! cannot show holds no node or relationship is a read of the graph's, and
//! checked as one. Whole-node materialisation — `RETURN n`, `properties(n)`
//! — leaves the property out for a session without `DECRYPT`, which is the
//! weaker disclosure and the §4.5 rule.
//!
//! # The blind index
//!
//! A `SEARCHABLE` value carries a 16-byte tag, a keyed hash of the value under
//! the column key's MAC key, and each such value has a row under the
//! protected [`Kind::PROTECTED_INDEX_ENTRY`] keyed by `(property, entity
//! family, tag, id)`. A session holding `SEARCH` but not `DECRYPT` has its
//! `n.email = 'x'` rewritten, before the statement runs, to a membership test
//! against the ids the blind index returns for the tag of `'x'` under every
//! live generation of the column key. A tag says which rows share a value and
//! nothing about its order: see `engram_key::BlindTag`. One statement looks up
//! at most 64 values this way, the statements it nests included: each is a
//! membership test against the column.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use engram_crypto::column::{self, Mode, Shape};
use engram_crypto::{Dek, KeyEpoch, KeyError, KeyId, KeyRing, Sealer};
use engram_cypher::Value;
use engram_cypher::ast::{BinOp, Expr, MapProjectionItem};
use engram_cypher::stmt::{
    Clause, MatchPaths, NodePattern, PathMatch, PathPattern, PathSelector, PathStep, Pattern, Query, RelDir, RelPattern,
    RemoveItem, SetItem, SingleQuery,
};
use engram_key::{Kind, KeyPrefix, Namespace, Realm};
use engram_observe::{Canary, Gate, Registration, Subsystem, counted, sometimes};
use engram_store::StoredValue;

use crate::{Graph, GraphError, RunError};

/// The value tag of an encrypted property: `0xD0 | u32 LE length | token u32
/// LE | column envelope`. The first extension-block tag, so a reader that does
/// not know it skips it by its length and reads the property as absent.
pub const ENCRYPTED_TAG: u8 = 0xD0;

/// How many rows of a column a `SEARCHABLE` backfill counts distinct values
/// over exactly, before it samples.
const CARDINALITY_EXACT: usize = 100_000;

/// Rows one backfill transaction rewrites: few enough that a batch which
/// loses to a concurrent write costs little to run again, and that its
/// entities' latches are held briefly; many enough that the commits do not
/// dominate.
const BACKFILL_BATCH: usize = 256;

/// How much of the id space one part of a column read spans
/// ([`Graph::column_ids`]): the reads between which a count of a property's
/// values, or a rewrite's look for what it has left, reads its flag. Small
/// enough that a part of a dense column is read in milliseconds, large
/// enough that the parts' seeks into the tail and each segment are few
/// beside the rows they read.
const COLUMN_PART_SPAN: u64 = 16_384;

/// How many times one row of a rewrite, a batch of its own, may lose to
/// concurrent writes in a row before it is left to the next pass — a pass
/// that rewrites nothing else stops the rewrite, leaving the property as it
/// is for the next run — and a shred's deletion of blind-index rows before it
/// is refused as a conflict.
const BACKFILL_ATTEMPTS: usize = 64;

/// How many times a batch of more than one row may lose to concurrent
/// writes in a row before it is split in two, each half run on its own (the
/// NEW-7 follow-up): a few rows written without pause — a hot set of nodes —
/// made every attempt of a whole batch lose, and the rewrite stopped; split,
/// the rows around them commit, and each hot row is rewritten alone, in a
/// transaction a write meets for a moment only.
const BACKFILL_SPLIT_AFTER: usize = 4;

/// How many times `Graph::settle_column_writers` looks before it gives up.
const SETTLE_SPINS: usize = 10_000_000;

/// The hook [`Graph::set_column_rewrite_hook_for_test`] installs, and
/// [`Graph::set_schema_declare_hook_for_test`]. Only in a build with the
/// `race-hooks-for-test` feature, as the hooks are.
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub type ColumnRewriteHook = Arc<dyn Fn(&Graph) + Send + Sync>;

/// What a test runs between two parts of a column read — a count of a
/// property's values, or a rewrite's look for what it has left — once, after
/// its first part: where a stop, a timeout or a `RESET` lands in production
/// while a large column is read. Only in a build with the
/// `race-hooks-for-test` feature.
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub type ColumnPartHook = Box<dyn FnOnce()>;

#[cfg(any(test, feature = "race-hooks-for-test"))]
std::thread_local! {
    static COLUMN_PART_HOOK: std::cell::RefCell<Option<ColumnPartHook>> = const { std::cell::RefCell::new(None) };
}

/// Run `hook` once, on this thread, between the first two parts of the next
/// column read that has more than one. Only in a build with the
/// `race-hooks-for-test` feature: a build that serves has no hook to set.
#[doc(hidden)]
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub fn set_column_part_hook_for_test(hook: Option<ColumnPartHook>) {
    COLUMN_PART_HOOK.with(|h| *h.borrow_mut() = hook);
}

/// Where a column read stands between two parts: an armed
/// [`set_column_part_hook_for_test`] runs here, once.
#[cfg(any(test, feature = "race-hooks-for-test"))]
fn between_column_parts() {
    if let Some(hook) = COLUMN_PART_HOOK.with(|h| h.borrow_mut().take()) {
        hook();
    }
}

/// None: a build that serves has no hook.
#[cfg(not(any(test, feature = "race-hooks-for-test")))]
fn between_column_parts() {}

/// What a test runs inside a term, trigram or range index's build, or a
/// property column's keeping, at the first point it passes where an
/// `ENCRYPT` lands unseen in production: see `Graph::index_build_seam`.
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub type IndexBuildRaceHook = RaceHook;

/// A test's step, run once where a race lands (none in a build that serves).
type RaceHook = Box<dyn FnOnce(&Graph)>;

#[cfg(any(test, feature = "race-hooks-for-test"))]
std::thread_local! {
    static INDEX_BUILD_RACE_HOOK: std::cell::RefCell<Option<IndexBuildRaceHook>> = const { std::cell::RefCell::new(None) };
}

/// Run `hook` once, on this thread, at the next point a term, trigram or
/// range index build or a property column's keeping passes where an
/// `ENCRYPT` lands unseen: between its look at its properties and its slot
/// or lock, or, for a range index served from disk, once the store has
/// handed the index over. The hook may set the next one, for the point
/// after it. Only in a build with the `race-hooks-for-test` feature — this
/// crate's tests and the simulation: a build that serves has no hook to set.
#[doc(hidden)]
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub fn set_index_build_race_hook_for_test(hook: Option<IndexBuildRaceHook>) {
    INDEX_BUILD_RACE_HOOK.with(|h| *h.borrow_mut() = hook);
}

/// The hook a test set, once.
#[cfg(any(test, feature = "race-hooks-for-test"))]
fn take_index_build_race_hook() -> Option<RaceHook> {
    INDEX_BUILD_RACE_HOOK.with(|h| h.borrow_mut().take())
}

/// None: a build that serves has no hook.
#[cfg(not(any(test, feature = "race-hooks-for-test")))]
fn take_index_build_race_hook() -> Option<RaceHook> {
    None
}

/// What a test runs inside a statement's read of a property, at the first
/// point it passes between its look at whether the property is withheld and
/// its read of the store: see `Graph::statement_read_seam`.
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub type StatementReadRaceHook = RaceHook;

#[cfg(any(test, feature = "race-hooks-for-test"))]
std::thread_local! {
    static STATEMENT_READ_RACE_HOOK: std::cell::RefCell<Option<StatementReadRaceHook>> = const { std::cell::RefCell::new(None) };
}

/// Run `hook` once, on this thread, at the next point a statement's read
/// passes between its look at the catalogue of encrypted properties and its
/// read of the store, where an `ENCRYPT`'s install, its backfill or a writer
/// sealing under it lands unseen by the look: a column scan's or gather's
/// one look before every row it reads, and a projected node's or
/// relationship's before its record. Only in a build with the
/// `race-hooks-for-test` feature: a build that serves has no hook to set.
#[doc(hidden)]
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub fn set_statement_read_race_hook_for_test(hook: Option<StatementReadRaceHook>) {
    STATEMENT_READ_RACE_HOOK.with(|h| *h.borrow_mut() = hook);
}

/// The hook a test set, once.
#[cfg(any(test, feature = "race-hooks-for-test"))]
fn take_statement_read_race_hook() -> Option<RaceHook> {
    STATEMENT_READ_RACE_HOOK.with(|h| h.borrow_mut().take())
}

/// None: a build that serves has no hook.
#[cfg(not(any(test, feature = "race-hooks-for-test")))]
fn take_statement_read_race_hook() -> Option<RaceHook> {
    None
}

/// One encrypted property of a graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColumnDef {
    /// Its mode.
    pub mode: Mode,
    /// The column key's generations in the key ring, oldest first: the last
    /// seals new values, every one opens what it sealed.
    pub keys: Vec<KeyId>,
    /// Each statement that returns it decrypted is on the audit trail.
    pub audit_reads: bool,
    /// Where it is in its life.
    pub state: ColumnPhase,
}

/// Where an encrypted property is in its life, as the security catalogue
/// says (remediation plan H13).
///
/// Every state withholds the property from a statement whose session holds
/// no `DECRYPT` on it, whatever form a stored value is in: a value the
/// backfill has not reached yet is plaintext on disk, and it is the state,
/// not the value's tag, that says it may not be read. The tag says only how
/// to open a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColumnPhase {
    /// Installed, and its backfill ([`Graph::encrypt_existing`]) not yet
    /// finished: every new value is encrypted, older ones may still be
    /// plaintext on disk, and `SEARCH` is refused by name, because the blind
    /// index does not yet hold every value.
    Pending,
    /// Every stored value is encrypted.
    Active,
    /// Its column key was destroyed: its values open for no one, and a write
    /// to it is refused by name, since it would be stored in the clear.
    Shredded,
}

/// The encrypted properties of one graph, by name — what the security
/// catalogue says, installed by the server with [`Graph::set_columns`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ColumnCatalog {
    /// Each encrypted property.
    pub columns: BTreeMap<String, ColumnDef>,
}

/// What one statement's session may do with the graph's encrypted properties.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ColumnGrants {
    /// Properties whose values are returned.
    pub decrypt: BTreeSet<String>,
    /// Properties an equality may be looked up on without returning them.
    pub search: BTreeSet<String>,
}

impl ColumnGrants {
    /// Every property decrypted — a server with authentication off, where
    /// there is no one to withhold it from.
    pub fn all(catalog: &ColumnCatalog) -> ColumnGrants {
        let names: BTreeSet<String> = catalog.columns.keys().cloned().collect();
        ColumnGrants {
            decrypt: names.clone(),
            search: names,
        }
    }
}

/// What a statement did with encrypted properties: how many values of each
/// it decrypted — for `AUDIT READS`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ColumnReport {
    /// Values decrypted, by property.
    pub decrypted: BTreeMap<String, u64>,
    /// The properties under `AUDIT READS` as the statement began, whatever
    /// the catalogue says once it is done.
    pub audited: BTreeSet<String>,
}

impl ColumnReport {
    /// Adds what another part of the statement decrypted.
    pub fn add(&mut self, other: ColumnReport) {
        for (property, n) in other.decrypted {
            *self.decrypted.entry(property).or_default() += n;
        }
        self.audited.extend(other.audited);
    }
}

/// A graph's installed catalogue, resolved to its dictionary's tokens.
#[derive(Debug, Default)]
pub(crate) struct ColumnState {
    pub(crate) catalog: ColumnCatalog,
    pub(crate) by_token: BTreeMap<u32, (String, ColumnDef)>,
    /// The encrypted properties' names, for the per-statement pre-scan.
    pub(crate) names: BTreeSet<String>,
}

impl ColumnState {
    pub(crate) fn is_empty(&self) -> bool {
        self.by_token.is_empty()
    }
}

/// How each encrypted property is written, by token: refused (shredded) or
/// encrypted, in which mode, and under which generation — what a transaction
/// open across an install may have encoded under the rule before
/// (`Graph::set_columns`). A rotation moves it: a reseal must not miss a
/// value a transaction open across the new generation's start sealed under
/// the one before (remediation plan NEW-7).
fn write_rules(by_token: &BTreeMap<u32, (String, ColumnDef)>) -> BTreeMap<u32, (bool, Mode, Option<KeyId>)> {
    by_token
        .iter()
        .map(|(t, (_, d))| (*t, (d.state == ColumnPhase::Shredded, d.mode, d.keys.last().copied())))
        .collect()
}

/// The encrypted properties the statement on this thread may not read
/// (remediation plan H13): every one the graph's catalogue names, less those
/// its session holds `DECRYPT` on — and a shredded one from everyone.
///
/// Decided by the catalogue, never by a stored value's tag: a value the
/// backfill has not reached yet is plaintext on disk, and reading it as an
/// unencrypted property would hand it to exactly the session the column was
/// encrypted against. The tag says only how to open a value.
pub(crate) struct Withheld {
    state: Option<Arc<ColumnState>>,
    reader: Option<Arc<ColumnReader>>,
    /// Whether a property withheld because it was encrypted since the
    /// statement's reader was made refuses the statement as one to run again
    /// (ledger L-1899): every read's, but the change feed's, which decodes a
    /// walk under one catalogue and marks every id it hands out with the view
    /// that catalogue gives, and is read again when the view moves
    /// ([`Withheld::for_the_change_feed`]).
    outdates: bool,
}

impl Withheld {
    /// Whether property token `t` is withheld, as a value of it is read.
    ///
    /// A property the statement's catalogue did not encrypt, encrypted since
    /// it began, is withheld from it — its session was never asked whether
    /// it holds `DECRYPT` on it — and the statement is refused as one to run
    /// again (ledger L-1899): a session that holds `DECRYPT` reads a pending
    /// property in full, and one run again under a reader made now does. One
    /// encrypted after this look, whose values a read then meets sealed, is
    /// refused as each such value is opened (`ColumnReader::open`): a column
    /// scan looks here once, before every row it reads.
    pub(crate) fn hides(&self, t: u32) -> bool {
        let hidden = self.hidden(t);
        if hidden {
            note_unopened();
            sometimes!("columns.an encrypted property was withheld by the catalogue whatever its stored form", true);
            if let Some(reader) = self.reader.as_ref().filter(|_| self.outdates) {
                if !reader.state.by_token.contains_key(&t) {
                    reader.outdate();
                }
            }
        }
        hidden
    }

    /// This view, for a change-feed read: a property encrypted since the
    /// statement began is withheld from it, and refuses nothing — the read's
    /// ids name the view it read with, and it is read again when that view
    /// moves under it (`Graph::cdc_query`).
    pub(crate) fn for_the_change_feed(mut self) -> Withheld {
        self.outdates = false;
        self
    }

    fn hidden(&self, t: u32) -> bool {
        let Some(state) = &self.state else {
            return false;
        };
        let Some((_, def)) = state.by_token.get(&t) else {
            return false;
        };
        def.state == ColumnPhase::Shredded || !self.reader.as_ref().is_some_and(|r| r.decrypt.contains(&t))
    }

    /// The withheld properties' tokens, in order: which of a commit's
    /// changes the statement sees, to its change feed (`Graph::view_mark`).
    pub(crate) fn tokens(&self) -> Vec<u32> {
        let Some(state) = &self.state else {
            return Vec::new();
        };
        state.by_token.keys().copied().filter(|t| self.hidden(*t)).collect()
    }

    /// The encrypted properties this view reads decrypted, in token order,
    /// each with the first column key generation the catalogue names for it:
    /// what decides, beside what is withheld, which of the log's sealed
    /// values open for the view (ledger L-1900). A `DECRYPT FORCE` takes a
    /// property out, and an `ENCRYPT` puts it back — under the same column
    /// key, its old generation opens the log's old values again; a reseal's
    /// end takes the old generations out, and the first generation named
    /// moves. A rotation names a newer generation after the first, and
    /// changes nothing the log's past values open under.
    pub(crate) fn read_under(&self) -> Vec<(u32, u32)> {
        let Some(state) = &self.state else {
            return Vec::new();
        };
        state
            .by_token
            .iter()
            .filter(|(t, _)| !self.hidden(**t))
            .map(|(t, (_, def))| (*t, def.keys.first().map_or(0, |k| k.epoch.0)))
            .collect()
    }

    /// Whether `reader`, the statement's, opens of each encrypted property
    /// this view does not withhold the values a reader made now under this
    /// catalogue would (ledger L-1803): of every property it decrypts, the
    /// column key generations it still opens under are those the catalogue
    /// names, no fewer and no more. A reader fetches, as its statement
    /// begins, the keys of the generations its catalogue names then, and
    /// opens a value sealed under any of them while it holds the key.
    ///
    /// - Fewer: a `ROTATE COLUMN KEY` since — or the property encrypted
    ///   again under another key — withholds nothing more, so
    ///   [`Withheld::tokens`] does not move, yet a change written under the
    ///   new generation reads to the statement as no change.
    /// - More: a `DECRYPT FORCE` takes the property out of the catalogue as
    ///   it begins, and a reseal's end takes its key's old generations out
    ///   before it destroys them. Neither moves the tokens of a session that
    ///   holds `DECRYPT` on the property, yet until they are destroyed the
    ///   statement opens what the log holds sealed under them, which a
    ///   reader made since reads as absent.
    ///
    /// Either way the statement and one of its view begun now see other
    /// changes of a commit, and an id one hands out as the commit's last can
    /// skip a change the other sees. A generation destroyed, or lost with a
    /// restored key table, opens for no reader, so it is neither one the
    /// reader lacks nor one it holds more of: each generation the catalogue
    /// names is looked for among those the reader was made under, and each
    /// the reader still opens under among the catalogue's.
    fn reader_opens_as_named(&self, reader: &ColumnReader) -> bool {
        reader.decrypt.iter().all(|t| {
            let named = self.state.as_ref().and_then(|s| s.by_token.get(t)).map(|(_, def)| def);
            // Shredded: withheld, so the read opens none of it.
            if named.is_some_and(|def| def.state == ColumnPhase::Shredded) {
                return true;
            }
            // In no catalogue now — a `DECRYPT FORCE` began — no generation.
            let named = named.map_or(&[][..], |def| def.keys.as_slice());
            let made_under = reader.state.by_token.get(t).map_or(&[][..], |(_, def)| def.keys.as_slice());
            named.iter().all(|k| made_under.contains(k))
                && made_under
                    .iter()
                    .filter(|k| reader.keys.contains_key(*k) && reader.still_held(**k))
                    .all(|k| named.contains(k))
        })
    }

    /// The withheld properties by name, each with whether it is shredded.
    fn names(&self) -> BTreeMap<String, bool> {
        let Some(state) = &self.state else {
            return BTreeMap::new();
        };
        state
            .by_token
            .iter()
            .filter(|(t, _)| self.hidden(**t))
            .map(|(_, (name, def))| (name.clone(), def.state == ColumnPhase::Shredded))
            .collect()
    }
}

/// What a rewrite of an encrypted property's stored values needs the
/// installed rule to still be, checked in each batch's own transaction
/// (remediation plan H13).
#[derive(Debug, Clone, Copy)]
enum Expect {
    /// Encrypted in this mode under the column key whose first generation
    /// this is — however rotated since — and not shredded: `ENCRYPT`'s
    /// backfill.
    Encrypted(Mode, Option<KeyId>),
    /// In no catalogue: `DECRYPT FORCE`'s rewrite.
    Plain,
    /// Shredded: the removal of the values its backfill never reached.
    Shredded,
    /// Active in this mode, sealing new values under this generation: a
    /// reseal's rewrite (remediation plan NEW-7). A rotation since moves it.
    Resealed(Mode, KeyId),
}

impl Expect {
    /// Refuse a batch whose property's rule moved: a backfill still sealing
    /// after `DECRYPT FORCE` would seal values under a column that is gone,
    /// which then open for no one, and a forced decrypt still writing
    /// plaintext after `ENCRYPT` would leave an active column in the clear.
    /// Whatever moved the rule rewrites the values its own way. A rotation
    /// moves nothing: the batch seals under the newest generation.
    fn admits(self, property: &str, rule: Option<&ColumnDef>) -> Result<(), GraphError> {
        let holds = match (self, rule) {
            (Expect::Encrypted(mode, key), Some(d)) => {
                d.state != ColumnPhase::Shredded && d.mode == mode && d.keys.first() == key.as_ref()
            }
            (Expect::Plain, None) => true,
            (Expect::Shredded, Some(d)) => d.state == ColumnPhase::Shredded,
            (Expect::Resealed(mode, to), Some(d)) => {
                d.state == ColumnPhase::Active && d.mode == mode && d.keys.last() == Some(&to)
            }
            _ => false,
        };
        if holds {
            return Ok(());
        }
        counted!("columns.rewrites stopped by a change of their property");
        if let Expect::Resealed(..) = self {
            return Err(GraphError::SchemaConflict(format!(
                "`{property}` was decrypted, shredded or its key rotated again while its values were being resealed, so the reseal stopped"
            )));
        }
        Err(GraphError::SchemaConflict(format!(
            "`{property}` was encrypted, decrypted or shredded while its stored values were being rewritten, so the rewrite stopped: the change that moved it rewrites them its own way"
        )))
    }
}

/// What a backfill did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Backfill {
    /// Values rewritten.
    pub rewritten: u64,
    /// Distinct values among them — exact, or estimated from a sample.
    pub distinct: u64,
    /// Whether `distinct` is a sample's estimate.
    pub sampled: bool,
}

// ─── The statement's reader ─────────────────────────────────────────────────

/// One statement's view of the graph's encrypted properties: which it may
/// open, the keys to open them with — resolved once, before the statement, so
/// no read waits on a custodian — and what it opened.
pub(crate) struct ColumnReader {
    realm: Realm,
    /// The graph's node and relationship record prefixes: a value is opened
    /// bound to the record it was read from (see [`binding`]).
    nodes: KeyPrefix,
    rels: KeyPrefix,
    decrypt: BTreeSet<u32>,
    search: BTreeSet<u32>,
    keys: BTreeMap<KeyId, Arc<Dek>>,
    /// The ring `keys` came from, and its key-change count when they were
    /// last checked against it (the R4 review's F228): once the count moves —
    /// a key made or destroyed anywhere in the ring — each is asked again
    /// whether its destruction was recorded, and one that was opens nothing
    /// more in this statement. While the count stands still and nothing was
    /// withdrawn, a value opened costs three atomic loads for it.
    ring: Arc<KeyRing>,
    checked: AtomicU64,
    /// Of `keys`, those destroyed since the statement began, and whether
    /// there are any.
    withdrawn: std::sync::Mutex<BTreeSet<KeyId>>,
    any_withdrawn: std::sync::atomic::AtomicBool,
    /// Values opened, per decryptable property token — a statement's audit
    /// report; named only when it is read.
    opened: Vec<(u32, AtomicU64)>,
    /// Values its `SEARCH` looked up through the blind index, the statements
    /// it nests included (remediation plan M24).
    searched: AtomicU64,
    state: Arc<ColumnState>,
    /// The graph's catalogue as it stands, which `state` was taken from as
    /// the statement began: what says whether a generation `state` does not
    /// name was named since ([`ColumnReader::open`]).
    live: Arc<arc_swap::ArcSwap<ColumnState>>,
    /// Set once the statement met what the catalogue it began under cannot
    /// answer for, and read it as absent: a value sealed under a column key
    /// generation named for its property since — a rotation, a reseal's
    /// rewrite — or a property encrypted since, whose `DECRYPT` its session
    /// was never asked about (ledger L-1899). Its answer is then not one: the
    /// statement is refused as one to run again
    /// ([`GraphError::ColumnsChanged`]), and run again under a reader made
    /// now it reads every value.
    outdated: std::sync::atomic::AtomicBool,
}

thread_local! {
    static READER: RefCell<Option<Arc<ColumnReader>>> = const { RefCell::new(None) };
    /// How often a read on this thread took an encrypted value as absent ([`unopened`]).
    static UNOPENED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// How often a read on this thread left out an encrypted value, or a property withheld whole. For
/// a caller to whom an absent value means something: a count that moved over its reads says that
/// one of them was there and not opened.
pub(crate) fn unopened() -> u64 {
    UNOPENED.with(std::cell::Cell::get)
}

/// An encrypted value is taken as absent.
pub(crate) fn note_unopened() {
    UNOPENED.with(|n| n.set(n.get().wrapping_add(1)));
}

/// The reader installed on this thread, if a statement runs under one.
pub(crate) fn current_reader() -> Option<Arc<ColumnReader>> {
    READER.with(|r| r.borrow().clone())
}

/// Whether the statement on this thread, on whichever graph its reader was
/// made for, met what the catalogue it began under cannot answer for
/// ([`ColumnReader::is_outdated`]).
pub(crate) fn statement_on_this_thread_outdated() -> bool {
    READER.with(|r| r.borrow().as_ref().is_some_and(|r| r.is_outdated()))
}

/// Puts back the reader that was installed before, however the statement
/// ends — a panic included.
struct Restore(Option<Arc<ColumnReader>>);

impl Drop for Restore {
    fn drop(&mut self) {
        let prev = self.0.take();
        READER.with(|r| *r.borrow_mut() = prev);
    }
}

/// A value of property `token` read in the clear by this thread's statement:
/// counted as a read of the column when `token` is an encrypted column the
/// statement may decrypt (the rev 275 review). History from before a
/// property was encrypted holds it in the clear — the versions a
/// point-in-time view reads, the log entries the change feed opens — and a
/// read counted only where a sealed value is opened left an AUDIT READS
/// column's values there off the record. A sealed value is counted where it
/// is opened, not here.
pub(crate) fn note_plain_read(token: u32, tagged: &[u8]) {
    if tagged.first() == Some(&ENCRYPTED_TAG) {
        return;
    }
    READER.with(|r| {
        if let Some(reader) = r.borrow().as_ref() {
            if reader.decrypt.contains(&token) && reader.state.by_token.contains_key(&token) {
                if let Some((_, n)) = reader.opened.iter().find(|(t, _)| *t == token) {
                    n.fetch_add(1, Ordering::Relaxed);
                    counted!("columns.plaintext values of an encrypted column read");
                }
            }
        }
    });
}

/// Run `f` with `reader` installed on this thread.
pub(crate) fn with_reader<R>(reader: Option<Arc<ColumnReader>>, f: impl FnOnce() -> R) -> R {
    let prev = READER.with(|r| r.replace(reader));
    let _restore = Restore(prev);
    f()
}

thread_local! {
    /// Whether the statement on this thread is decoding a change-feed read
    /// ([`reading_the_change_feed`]).
    static READING_THE_FEED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Run `f`, a change-feed read's walk, on this thread: a value of a property
/// encrypted since the statement began, which its reader cannot open, is
/// read as absent and refuses nothing, as [`Withheld::for_the_change_feed`]
/// withholds such a property. The feed decodes a walk under one catalogue,
/// marks every id it hands out with the view that catalogue gives, and reads
/// again when that view moves (`Graph::cdc_query`).
pub(crate) fn reading_the_change_feed<R>(f: impl FnOnce() -> R) -> R {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            let was = self.0;
            READING_THE_FEED.with(|r| r.set(was));
        }
    }
    let _restore = Restore(READING_THE_FEED.with(|r| r.replace(true)));
    f()
}

impl ColumnReader {
    fn open(&self, token: u32, row: Row, payload: &[u8]) -> Option<Vec<u8>> {
        if !self.decrypt.contains(&token) {
            // A property the statement's catalogue did not encrypt, which the
            // graph's does now: encrypted since the statement began, and its
            // value sealed under it — by the `ENCRYPT`'s backfill or a writer
            // — after the read looked at whether the property is withheld. A
            // column scan looks once, before every row it reads, and a
            // projected node before its record, so no later look refuses the
            // statement: the value is one it cannot read, and must not read as
            // absent (ledger L-1899): the rule `Withheld::hides` applies, asked
            // of each value. Not of a change-feed read's, which is read again
            // when its view moves.
            if self.encrypted_since(token) {
                self.outdate();
                return None;
            }
            sometimes!("columns.an encrypted value was withheld from a session without DECRYPT", true);
            return None;
        }
        let header = column::column_header(payload)?;
        // Opened only under a generation the statement's catalogue names for
        // THIS property (ledger L-1900): the reader holds the keys of every
        // property it may read or search, and a value of one property found
        // under another's generation — this property's old values, sealed
        // under a key it was encrypted with before and another property still
        // names — opened for a session that could search that other property,
        // and for no other session of the same view.
        let named = self.state.by_token.get(&token).map_or(&[][..], |(_, def)| def.keys.as_slice());
        let Some(id) = named.iter().find(|k| k.epoch == header.epoch).copied() else {
            // A generation the graph's catalogue names for the property now,
            // and the statement's did not, was named since the statement
            // began — a rotation, a reseal's rewrite, or the property
            // encrypted again under any key — and a value sealed under it is
            // one the statement cannot read and must not read as absent
            // (ledger L-1899). Told by what the catalogue names, never by the
            // generations' order: they are numbered realm-wide as keys are
            // made, and a property may be encrypted again under a key made
            // long before, which another property shares. A generation the
            // catalogue does not name either — destroyed by a shred, taken
            // out by a reseal's end, a key the property was encrypted with
            // before — opens for no statement, and reads as absent.
            if self.named_since(token, header.epoch) {
                self.outdate();
            }
            return None;
        };
        let Some(key) = self.keys.get(&id).filter(|_| self.still_held(id)) else {
            // Its generation was destroyed — before the statement, or while
            // it ran: the column's shred, or its realm's.
            sometimes!("columns.a value under a destroyed column key read as absent", true);
            return None;
        };
        let records = if row.node { &self.nodes } else { &self.rels };
        match column::open_column(key, payload, &binding(records, row.id, token)) {
            Ok(plain) => {
                if let Some((_, n)) = self.opened.iter().find(|(t, _)| *t == token) {
                    n.fetch_add(1, Ordering::Relaxed);
                }
                counted!("columns.values decrypted");
                Some(plain.expose().to_vec())
            }
            Err(_) => {
                counted!("columns.encrypted values refused");
                None
            }
        }
    }

    /// Whether the graph's catalogue, as it stands, names generation `epoch`
    /// for property `token`, which the statement's did not: one named since
    /// the statement began. A shredded property's generations open for no
    /// statement, so none of them is.
    fn named_since(&self, token: u32, epoch: KeyEpoch) -> bool {
        self.live
            .load()
            .by_token
            .get(&token)
            .is_some_and(|(_, def)| def.state != ColumnPhase::Shredded && def.keys.iter().any(|k| k.epoch == epoch))
    }

    /// Whether property `token`, which the statement's catalogue did not
    /// encrypt, is encrypted by the graph's catalogue as it stands — and not
    /// shredded, whose values open for no statement: encrypted since the
    /// statement began, whose `DECRYPT` its session was never asked about.
    /// Never for a change-feed read ([`reading_the_change_feed`]).
    fn encrypted_since(&self, token: u32) -> bool {
        !self.state.by_token.contains_key(&token)
            && !READING_THE_FEED.with(std::cell::Cell::get)
            && self
                .live
                .load()
                .by_token
                .get(&token)
                .is_some_and(|(_, def)| def.state != ColumnPhase::Shredded)
    }

    /// The statement met what the catalogue it began under cannot answer for
    /// ([`ColumnReader::outdated`]): it is refused as one to run again.
    fn outdate(&self) {
        if !self.outdated.swap(true, Ordering::AcqRel) {
            counted!("columns.statements refused: their encrypted properties moved since they began");
        }
    }

    /// Whether the statement met what its catalogue cannot answer for.
    pub(crate) fn is_outdated(&self) -> bool {
        self.outdated.load(Ordering::Acquire)
    }

    /// Whether key `id`, which the statement fetched as it started, still
    /// opens: not destroyed since — by a `DROP COLUMN KEY … CASCADE`, or a
    /// `DESTROY KEYS` of its realm, recorded while the statement runs. Once
    /// the ring's key-change count has moved past the one the keys were last
    /// checked at, every key the reader holds is asked again, and the count
    /// it was asked at is kept: the next value pays one atomic load again.
    fn still_held(&self, id: KeyId) -> bool {
        let now = self.ring.key_changes();
        if now != self.checked.load(Ordering::Acquire) {
            let mut w = self.withdrawn.lock().unwrap_or_else(|e| e.into_inner());
            w.extend(self.keys.keys().copied().filter(|k| self.ring.destruction_recorded(*k)));
            if !w.is_empty() {
                self.any_withdrawn.store(true, Ordering::Release);
            }
            // The count read before the keys were asked: a change landing
            // meanwhile makes the next value ask again.
            self.checked.store(now, Ordering::Release);
        }
        !self.any_withdrawn.load(Ordering::Acquire)
            || !self.withdrawn.lock().unwrap_or_else(|e| e.into_inner()).contains(&id)
    }

    fn report(&self) -> ColumnReport {
        let audited = |(_, def): &&(String, ColumnDef)| def.audit_reads;
        ColumnReport {
            decrypted: self
                .opened
                .iter()
                .map(|(t, n)| (*t, n.load(Ordering::Relaxed)))
                .filter(|(_, n)| *n > 0)
                .filter_map(|(t, n)| Some((self.state.by_token.get(&t)?.0.clone(), n)))
                .collect(),
            audited: self.state.by_token.values().filter(audited).map(|(name, _)| name.clone()).collect(),
        }
    }
}

/// Carries the statement's reader onto every morsel worker, so a parallel
/// stage decrypts exactly what the serial one would.
pub(crate) struct CarryReader {
    pub(crate) inner: Arc<dyn crate::ScopedExec>,
    pub(crate) reader: Arc<ColumnReader>,
}

impl crate::ScopedExec for CarryReader {
    fn width(&self) -> usize {
        self.inner.width()
    }

    fn for_each(&self, n: usize, f: &(dyn Fn(usize) + Sync)) {
        let reader = &self.reader;
        self.inner
            .for_each(n, &|i| with_reader(Some(Arc::clone(reader)), || f(i)));
    }
}

// ─── The stored form ────────────────────────────────────────────────────────

/// The row an encrypted value is stored in: a node's record or a
/// relationship's, by the entity's id — what, with its property, the value's
/// associated data binds it to ([`binding`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Row {
    /// A node's record (`true`), or a relationship's.
    pub(crate) node: bool,
    /// The entity's id: the record key's body.
    pub(crate) id: u64,
}

impl Row {
    /// Node `id`'s record.
    pub(crate) fn node(id: u64) -> Row {
        Row { node: true, id }
    }

    /// Relationship `id`'s record.
    pub(crate) fn rel(id: u64) -> Row {
        Row { node: false, id }
    }

    /// The record of `id` in the family `node` says.
    pub(crate) fn of(node: bool, id: u64) -> Row {
        Row { node, id }
    }
}

/// The domain an encrypted value's binding starts with.
const COLUMN_VALUE_DOMAIN: &[u8] = b"engram-column-value-v2\0";

/// What an encrypted value is bound to (remediation plan L16): its row key —
/// `records`, the record prefix of its entity's family (realm, namespace,
/// kind, partition), and the entity's id, as the record's store key spells
/// them — and its property. Never the commit timestamp, which a value is
/// sealed before it has, and which a snapshot read and a compaction's re-seal
/// must not need.
///
/// The first binding named the realm, namespace and property alone, so a
/// value moved to another row of the same property opened there.
fn binding(records: &KeyPrefix, id: u64, token: u32) -> Vec<u8> {
    let mut b = Vec::with_capacity(COLUMN_VALUE_DOMAIN.len() + engram_key::PREFIX_LEN + 8 + 4);
    b.extend_from_slice(COLUMN_VALUE_DOMAIN);
    records.encode_into(&mut b);
    b.extend_from_slice(&id.to_be_bytes());
    b.extend_from_slice(&token.to_be_bytes());
    b
}

/// Column key generation `epoch` of the graph in namespace `ns` of `realm`,
/// among `keys`, with the id it is held under: its namespace's
/// ([`KeyId::column`], remediation plan L-864), as the server's catalogue
/// names a graph's column keys, or the realm's, as a catalogue an earlier
/// build wrote, or one made by hand, names them.
fn generation_key<V>(keys: &BTreeMap<KeyId, V>, realm: Realm, ns: Namespace, epoch: KeyEpoch) -> Option<(KeyId, &V)> {
    keys.get_key_value(&KeyId::column(realm, ns, epoch))
        .or_else(|| keys.get_key_value(&KeyId::new(realm, epoch)))
        .map(|(id, v)| (*id, v))
}

/// The column's name for its blind tags.
fn column_name(ns: Namespace, token: u32) -> [u8; 8] {
    let mut b = [0u8; 8];
    b[..4].copy_from_slice(&ns.0.to_be_bytes());
    b[4..].copy_from_slice(&token.to_be_bytes());
    b
}

fn wrap(token: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(9 + payload.len());
    out.push(ENCRYPTED_TAG);
    out.extend_from_slice(&((4 + payload.len()) as u32).to_le_bytes());
    out.extend_from_slice(&token.to_le_bytes());
    out.extend_from_slice(payload);
    out
}

/// An encrypted stored value's token and column payload.
fn unwrap(tagged: &[u8]) -> Option<(u32, &[u8])> {
    if tagged.first() != Some(&ENCRYPTED_TAG) {
        return None;
    }
    let len = u32::from_le_bytes(tagged.get(1..5)?.try_into().ok()?) as usize;
    let body = tagged.get(5..5 + len)?;
    let token = u32::from_le_bytes(body.get(..4)?.try_into().ok()?);
    Some((token, &body[4..]))
}

/// Whether a stored value is encrypted.
pub(crate) fn is_encrypted(tagged: &[u8]) -> bool {
    tagged.first() == Some(&ENCRYPTED_TAG)
}

/// Open a stored encrypted value, read from `row`'s record, for the
/// statement on this thread: the plaintext's own tagged encoding, or `None` —
/// absent — when the statement may not, or cannot, open it. A value moved
/// there from another row does not open.
pub(crate) fn open_stored(row: Row, tagged: &[u8]) -> Option<Vec<u8>> {
    let (token, payload) = unwrap(tagged)?;
    READER.with(|r| r.borrow().as_ref()?.open(token, row, payload))
}

/// The blind tag an encrypted stored value carries, if it is `SEARCHABLE`.
fn stored_tag(tagged: &[u8]) -> Option<engram_key::BlindTag> {
    column::column_header(unwrap(tagged)?.1)?.tag
}

/// The column key generation an encrypted stored value was sealed under.
fn sealed_generation(tagged: &[u8]) -> Option<engram_crypto::KeyEpoch> {
    column::column_header(unwrap(tagged)?.1).map(|h| h.epoch)
}

/// The blind-index row body: `property ‖ family ‖ tag ‖ id`.
fn blind_body(token: u32, family: u8, tag: &engram_key::BlindTag, id: u64) -> Vec<u8> {
    let mut b = Vec::with_capacity(29);
    b.extend_from_slice(&token.to_be_bytes());
    b.push(family);
    b.extend_from_slice(&tag.0);
    b.extend_from_slice(&id.to_be_bytes());
    b
}

/// The domain a blind-index row's marker is bound under.
const BLIND_MARKER_DOMAIN: &[u8] = b"engram-blind-marker-v2\0";

/// What a blind-index row's marker is bound to: the row itself — its graph
/// and its body, the entity id among it (remediation plan NEW-4, from
/// NEW-2). A marker bound to a constant, as the first was, opened for any
/// row, so one of a graph's own rows copied under another node's id was a
/// row a lookup took: a `SEARCH` for the value found that node.
fn blind_binding(realm: engram_key::Realm, ns: engram_key::Namespace, body: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(BLIND_MARKER_DOMAIN.len() + 8 + body.len());
    b.extend_from_slice(BLIND_MARKER_DOMAIN);
    b.extend_from_slice(&realm.0.to_be_bytes());
    b.extend_from_slice(&ns.0.to_be_bytes());
    b.extend_from_slice(body);
    b
}

/// A column key the graph in namespace `ns` could not have, as a graph error.
///
/// - A key of a realm the statement's key view does not name — a federated
///   read's column key of a realm it was not handed — is refused by name, as
///   any read outside the view is (remediation plan NEW-1): it is a routing
///   fault, not a key a retry would bring back.
/// - A key the ring could not produce now — its custodian or its key table
///   did not answer, or it is remote and fetched only at a statement's
///   start — is [`GraphError::Unavailable`], and only such a key is. Its
///   text is the custodian's answer, the operator's to read; the client is
///   told to retry.
/// - A key no retry produces — destroyed, never provisioned, not a column
///   key, or one whose stored row the custodian's answer did not
///   authenticate (a row tampered with, or wrapped under another root) — is
///   refused by name. A write that seals under a destroyed one is refused as
///   a write to a shredded property is ([`Graph::sealing_key_error`]).
fn key_error(e: KeyError, ns: Namespace) -> GraphError {
    match e {
        KeyError::OutsideView(id) => GraphError::Store(engram_store::StoreError::OutsideView {
            realm: id.realm,
            namespace: id.ns.unwrap_or(ns),
            write: false,
        }),
        KeyError::Unavailable { .. } | KeyError::Pending(_) => GraphError::Unavailable(format!("a column key: {e}")),
        // Neither made nor lost by a restore of the key table — a lost one
        // is passed over where it is asked for (`lost_generation`): the
        // catalogue that names it was altered or damaged (remediation plan
        // L-1406, L-097's check).
        KeyError::Unprovisioned(id) => GraphError::SchemaConflict(format!(
            "a column key was never made: the catalogue names {id}, which the key table never held and no restore of \
             it lost, so the catalogue was altered or damaged"
        )),
        KeyError::Destroyed(_) | KeyError::Unsupported { .. } | KeyError::Refused => {
            GraphError::SchemaConflict(format!("a column key: {e}"))
        }
    }
}

/// The refusal of a write to a shredded property, by name.
fn shredded_write(name: &str) -> String {
    format!(
        "writing `{name}` is refused: its column key was destroyed (DROP COLUMN KEY … CASCADE), so a value written to it now would be stored in the clear"
    )
}

/// The refusal of a write into property `name` of a value computed from
/// encrypted property `from` (the owner's answer to the security review's
/// F199): stored there, the value would be `name`'s own, read by every
/// session that reads `name` with no `DECRYPT` on `from` — in the clear, or,
/// `encrypted`, under another column's grants and mode. `whose` says where
/// `from` is another namespace's.
fn declassifying_write(name: &str, encrypted: bool, from: &str, whose: &str) -> String {
    let there = if encrypted {
        format!(
            "`{name}` is another encrypted property, so the value would open for every session that may decrypt \
             `{name}`, under its grants and its mode"
        )
    } else {
        format!("`{name}` is not encrypted, so the value would be stored in the clear for every session that reads `{name}`")
    };
    format!(
        "writing `{name}` is refused: the value is computed from the encrypted property `{from}`, and {there}. A value \
         computed from an encrypted property is written only back into that property.{whose}"
    )
}

/// The refusal of a write to `name` under a column key a restored key table
/// closed (remediation plan M19), by name and with what opens it.
fn closed_write(name: &str) -> String {
    format!(
        "writing `{name}` is refused: its column key seals nothing more, because its nonce streams were closed when the key table was found restored from an older copy. ROTATE COLUMN KEY on its graph gives the key a new generation that seals again (SHOW ENCRYPTED PROPERTIES names the key and the statement); every value sealed before keeps opening"
    )
}

/// The refusal of a write to `name` under a column generation a restored key
/// table does not hold at all — made after the copy it was put back from
/// (remediation plan M19) — by name and with what opens the key.
fn lost_write(name: &str) -> String {
    format!(
        "writing `{name}` is refused: its column key's newest generation is lost, because the key table was restored from a copy taken before that generation was made, and what was sealed under it does not open. ROTATE COLUMN KEY on its graph gives the key a new generation that seals again (SHOW ENCRYPTED PROPERTIES names the key and the statement)"
    )
}

/// Whether `e`, asked of `ring` for a column generation, says the key table
/// LOST it in a restore: made after the copy a restored table was put back
/// from (remediation plan M19), as the table records it (L-1406). Nothing
/// under it opens, as nothing under a destroyed one does, and a retry finds
/// it lost again. A generation the table never held and no restore lost was
/// never made: [`key_error`] refuses it by name.
fn lost_generation(ring: &KeyRing, e: &KeyError) -> bool {
    matches!(e, KeyError::Unprovisioned(id) if ring.lost_in_restore(*id).unwrap_or(false))
}

// ─── The graph's side ───────────────────────────────────────────────────────

impl Graph {
    /// The blind index's prefix: the protected KIND, so its rows are
    /// admitted only as sealed values.
    pub(crate) fn blind_prefix(&self) -> KeyPrefix {
        KeyPrefix {
            kind: Kind::PROTECTED_INDEX_ENTRY,
            ..self.nodes
        }
    }

    fn key_ring(&self) -> Result<Arc<KeyRing>, GraphError> {
        self.store
            .at_rest()
            .map(|a| Arc::clone(a.ring()))
            .ok_or_else(|| GraphError::SchemaConflict("column encryption needs the key ring: this store is not encrypted at rest".into()))
    }

    /// Install the graph's encrypted properties. Every property named gets
    /// its dictionary token now, so a value written later is recognised by
    /// token alone. Refused when the store has no key ring. Caches that may
    /// hold a newly encrypted property's plaintext are dropped.
    ///
    /// An install that changes how some property is written — encrypted, in
    /// the clear, or refused — moves the graph's column epoch, under the lock
    /// every commit registers under: a transaction that opened before it and
    /// wrote is refused at commit, since a value it buffered may be encoded
    /// under the rule before (remediation plan H13), and its retry encodes
    /// under this one.
    pub fn set_columns(&self, catalog: ColumnCatalog) -> Result<(), GraphError> {
        if catalog.columns.values().any(|d| d.state != ColumnPhase::Shredded) {
            self.key_ring()?;
        }
        let mut by_token = BTreeMap::new();
        for (name, def) in &catalog.columns {
            let t = self.token("prop:", &self.props, name)?;
            by_token.insert(t, (name.clone(), def.clone()));
        }
        let was = self.columns.load_full();
        // Newly encrypted — and newly shredded, whose files an earlier build
        // may have left — lose what is cached and persisted of them.
        let fresh: Vec<u32> = by_token
            .iter()
            .filter(|(t, (_, d))| match was.by_token.get(t) {
                None => true,
                Some((_, before)) => d.state == ColumnPhase::Shredded && before.state != ColumnPhase::Shredded,
            })
            .map(|(t, _)| *t)
            .collect();
        let moved = write_rules(&was.by_token) != write_rules(&by_token);
        let names = catalog.columns.keys().cloned().collect();
        let next = Arc::new(ColumnState { catalog, by_token, names });
        if moved {
            let _g = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
            self.columns.store(next);
            self.column_epoch.fetch_add(1, Ordering::SeqCst);
            self.column_rules_at.store(self.store.now_ts(), Ordering::SeqCst);
            counted!("columns.column rules moved");
        } else {
            self.columns.store(next);
        }
        // After the install, so a cache filled meanwhile is either dropped
        // here or was filled by a reader that already saw the property
        // encrypted, and refused to keep it.
        for t in fresh {
            self.forget_property(t);
        }
        self.column_sealers.lock().unwrap_or_else(|e| e.into_inner()).clear();
        Ok(())
    }

    /// [`Graph::set_columns`] of a graph that is being opened, before it serves a
    /// statement: what is named was encrypted before. A kept algorithm result
    /// whose file can't be read now is left for the next opening, where an
    /// `ENCRYPT` deletes it.
    pub fn set_columns_at_opening(&self, catalog: ColumnCatalog) -> Result<(), GraphError> {
        self.kept_results_while_opening(true);
        let installed = self.set_columns(catalog);
        self.kept_results_while_opening(false);
        installed
    }

    /// Drop every cache that outlives a statement and may hold values of
    /// property `t`: it has just been encrypted, and what was cached of it
    /// is plaintext.
    pub(crate) fn forget_property(&self, t: u32) {
        {
            let mut c = self.columns_lock();
            let gone: Vec<(u32, u32, bool)> = c.entries.keys().filter(|k| k.1 == t).copied().collect();
            for k in gone {
                if let Some(e) = c.entries.remove(&k) {
                    c.bytes = c.bytes.saturating_sub(e.bytes);
                    c.free_later(e);
                }
            }
            // A column of it still being gathered keeps no note either: a
            // note carries what a commit wrote of the property (ledger
            // L-2340), and the gather, out of step, is not kept.
            c.forget_gathers_of(t);
        }
        let gone = self.rel_prop_memo.lock().unwrap_or_else(|e| e.into_inner()).emptied();
        self.free_rel_props(gone);
        self.end_set_memo.borrow_mut().clear();
        self.range_cache.rcu(|old| {
            let mut n = (**old).clone();
            n.retain(|k, _| (*k & 0xFFFF_FFFF) as u32 != t);
            Arc::new(n)
        });
        // And a range fold in flight over it, which holds the index it took,
        // the property's values in sorted order, and the base it is merging,
        // and pins the property log for it. Its publish would find no slot
        // and be abandoned, but only at its last step: dropped here, with its
        // pin. After the slots above go, so no fold can start over it since.
        {
            let mut job = self.range_fold_job.lock().unwrap_or_else(|e| e.into_inner());
            if job.as_ref().is_some_and(|j| j.token == t) {
                job.take();
            }
        }
        // And its change log, while it is encrypted: an entry logged before
        // the install carries the property's value before and after the write,
        // in the clear, and once no index over it is built again nothing
        // prunes the log, so a rarely written property kept them for the
        // graph's life. Every consumer of the log goes in this call, and a
        // property with no log reads as not covered, so whatever is built of
        // it later makes a log of its own first. At a `DECRYPT FORCE` (the
        // property out of the catalogue) the log stays: what it carries is in
        // the clear on disk already, and a column cached meanwhile is judged
        // current by it.
        if self.is_encrypted_token(t) {
            self.prop_log.borrow_mut().remove(&t);
            // Said before the sketches below go: a sketch whose build made
            // the log just removed, and that is kept after that drop, would
            // have no log to be judged stale by (`Graph::property_stats`).
            self.prop_logs_forgotten.fetch_add(1, Ordering::SeqCst);
            // The pins taken before it, which the live `snapshots` holds, and
            // the patterns the threads compiled, one of which may be a value
            // of it.
            self.end_the_pins();
            engram_cypher::regex::outdate_patterns();
        }
        self.trigram_cache.rcu(|old| {
            let mut n = (**old).clone();
            n.retain(|k, _| (*k & 0xFFFF_FFFF) as u32 != t);
            Arc::new(n)
        });
        self.composite_cache.rcu(|old| {
            let mut n = (**old).clone();
            n.retain(|k, _| !k.iter().skip(1).any(|x| *x == t));
            Arc::new(n)
        });
        *self.creator_msgs.borrow_mut() = None;
        // Its sketches, which held sampled values (the rev 275 review), and
        // every retrieval structure, which may hold it as the indexed
        // property or a filter column.
        self.stats_cache.rcu(|old| {
            let mut n = (**old).clone();
            n.retain(|(_, pt), _| *pt != t);
            n
        });
        let name = self.columns.load().by_token.get(&t).map(|(n, _)| n.clone());
        if let Some(name) = name {
            self.forget_what_goes_by_name(&name);
        }
        // And its range index persisted beside the segments, on disk and as
        // the store holds it in memory: its values in sorted order, which an
        // encrypted property must not leave anywhere (the #28 review, major 4).
        self.remove_range_sidecar(t);
        sometimes!("columns.caches of a newly encrypted property were dropped", true);
    }

    /// [`Graph::forget_property`]'s part that goes by the property's NAME: its
    /// retrieval structures, and what was computed from it. A property the
    /// catalogue names no more is told by its caller.
    fn forget_what_goes_by_name(&self, name: &str) {
        self.forget_retrieval_structures(name);
        // And the algorithm results computed from its values — weighted
        // by it, or built from rows by a statement that could read it —
        // and the projections kept weighted by it: each holds its
        // plaintext, or an order over it, which no session is served
        // once it is encrypted (`access::hold_result` would hand such a
        // result to a session holding DECRYPT, which may no longer run
        // the algorithm that computed it).
        // A result that was kept goes from the disk with them.
        self.forget_results_of(name);
        crate::algo::graph::forget_kept_projections_weighted_by(self.graph_id, name);
    }

    /// Drop every cache this graph keeps between statements that may hold
    /// its values or their order — its realm was shredded (remediation plan
    /// L10). The graph is let go of by the server, but a session still
    /// holding it keeps it until that session ends, and the realm's
    /// plaintext must not stay in memory meanwhile: the session's next
    /// statement is refused, and nothing here is built again for it.
    pub fn forget_all_cached(&self) {
        {
            let mut c = self.columns_lock();
            for e in std::mem::take(&mut c.entries).into_values() {
                c.free_later(e);
            }
            c.bytes = 0;
            // With what the commits since noted for a column being gathered.
            c.forget_gathers(|_| true);
        }
        // The pins, each a view with caches of its own, and the keys the
        // graph seals a column under.
        let pins = {
            let mut pins = self.snapshots.lock().unwrap_or_else(|e| e.into_inner());
            self.note_pins(std::iter::empty());
            std::mem::take(&mut *pins)
        };
        drop(pins);
        self.column_sealers.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.dict.let_go();
        self.marker_keys.let_go();
        let gone = self.rel_prop_memo.lock().unwrap_or_else(|e| e.into_inner()).emptied();
        self.free_rel_props(gone);
        self.end_set_memo.borrow_mut().clear();
        self.range_cache.store(Arc::new(BTreeMap::new()));
        // And a range fold in flight, which holds the index it took — values
        // and all — and the base it is merging, and pins the property log
        // for it. Its publish would find no slot in the emptied cache and be
        // abandoned, but only at its last step, and on a graph no pass visits
        // again that step never comes: dropped here, with its pin.
        self.range_fold_job.lock().unwrap_or_else(|e| e.into_inner()).take();
        // And the property logs, whose entries carry each logged write's
        // values before and after it. Every structure they feed goes in this
        // call, and a property with no log reads as not covered. The other
        // logs hold ids and label sets only.
        self.prop_log.borrow_mut().clear();
        // Before the sketches go, as at an ENCRYPT (`forget_property`): a
        // sketch built across this keeps nothing.
        self.prop_logs_forgotten.fetch_add(1, Ordering::SeqCst);
        self.trigram_cache.store(Arc::new(BTreeMap::new()));
        self.composite_cache.store(Arc::new(BTreeMap::new()));
        *self.creator_msgs.borrow_mut() = None;
        self.stats_cache.store(Arc::new(BTreeMap::new()));
        self.vector_cache.store(Arc::new(BTreeMap::new()));
        self.rel_vector_cache.store(Arc::new(BTreeMap::new()));
        // With the slot of one being made: what its build publishes into then is
        // in no cache, and goes with the build.
        self.rel_index_cache.store(Arc::new(BTreeMap::new()));
        self.point_index_cache.store(Arc::new(BTreeMap::new()));
        self.sparse_cache.store(Arc::new(BTreeMap::new()));
        // What reads have paid for an index, by the names of its label and property.
        self.walk_rents.forget();
        self.term_cache.borrow_mut().clear();
        self.rel_term_cache.borrow_mut().clear();
        self.algo_cache.borrow_mut().forget_all(crate::interp::statement_seq_now());
        // And the projections it keeps between statements, held outside the
        // graph and keyed by it (`algo::graph::KEPT`): a weighted one's
        // weights are its values, opened, and its graph is otherwise let go
        // of only when its last session ends (the R3 review of NEW-8+L10).
        crate::algo::graph::forget_kept_projections(self.graph_id);
        // And the imported identities the resolver cache holds of its
        // coordinate, outside it (ledger L-2362): sealed at rest under the key
        // the shred destroyed, plaintext in memory. Its forget epoch moves
        // first, so a read that read a row before the key went puts nothing
        // after; its next put registers it again; then one scan, where any
        // graph of the coordinate put an entry, this one or one dropped.
        self.identity_forgets.fetch_add(1, Ordering::SeqCst);
        self.identities_cached.store(false, Ordering::SeqCst);
        crate::identity_cache::forget_coordinate(self.realm(), Some(self.namespace()));
        self.retrieval_persisted
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        counted!("columns.caches of a shredded realm's graph dropped");
    }

    /// Arm a one-shot hook that runs before the next batch a rewrite of an
    /// encrypted property's values opens (`encrypt_existing`,
    /// `decrypt_existing`, `remove_plaintext`), as if an administrator's
    /// change landed there. Consumed on first use, so a hook that itself
    /// rewrites a column cannot recurse. Only in a build with the
    /// `race-hooks-for-test` feature — this crate's tests, the server's and
    /// the simulation: a build that serves has no hook to set.
    #[doc(hidden)]
    #[cfg(any(test, feature = "race-hooks-for-test"))]
    pub fn set_column_rewrite_hook_for_test(&self, hook: Option<ColumnRewriteHook>) {
        *self.column_rewrite_hook.write().unwrap_or_else(|e| e.into_inner()) = hook;
    }

    /// Where a rewrite stands before its next batch: an armed
    /// `Graph::set_column_rewrite_hook_for_test` runs here, once.
    #[cfg(any(test, feature = "race-hooks-for-test"))]
    fn column_rewrite_seam(&self) {
        let hook = self.column_rewrite_hook.write().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(hook) = hook {
            hook(self);
        }
    }

    /// None: a build that serves has no hook.
    #[cfg(not(any(test, feature = "race-hooks-for-test")))]
    fn column_rewrite_seam(&self) {}

    /// The encrypted properties this graph holds.
    pub fn column_catalog(&self) -> ColumnCatalog {
        self.columns.load().catalog.clone()
    }

    /// Whether property token `t` is encrypted.
    pub(crate) fn is_encrypted_token(&self, t: u32) -> bool {
        let s = self.columns.load();
        !s.is_empty() && s.by_token.contains_key(&t)
    }

    /// Whether the property called `name` is encrypted.
    pub fn is_encrypted_property(&self, name: &str) -> bool {
        self.columns.load().catalog.columns.contains_key(name)
    }

    /// Whether this graph encrypts any property.
    pub fn encrypts_any(&self) -> bool {
        !self.columns.load().is_empty()
    }

    /// Whether a structure built over property tokens `tokens` — a retrieval
    /// structure, a term, trigram, range or composite index, or a property
    /// column — may be kept in a cache every later statement answers from:
    /// none of them is encrypted now (the library review's #16, and the R3
    /// review of NEW-7). A build that made its look before an `ENCRYPT` of
    /// one of them and finished after it read that property under the rule
    /// before — in the clear — and may have reached the cache through a slot
    /// the `ENCRYPT` never saw: it serves its own statement, and is not kept.
    ///
    /// Asked once the build's slot is in its cache, before the publish (for
    /// a property column, under the lock it is filed under, before the
    /// insert): an `ENCRYPT` installed before the question is seen by it,
    /// and one installed after it drops every cache over the property
    /// ([`Graph::set_columns`]) once the slot is there, the slot with them.
    /// A catch-up does not ask: it carries a snapshot forward, and no build
    /// across an `ENCRYPT` leaves a snapshot in a slot the `ENCRYPT` did not
    /// see.
    pub(crate) fn may_keep_build_over(&self, tokens: impl IntoIterator<Item = u32>) -> bool {
        // Nor anything of a graph that goes, whatever its properties: the
        // mark is set before its caches are dropped.
        if self.mark().goes() {
            counted!("columns.a structure of a graph that goes was not kept");
            return false;
        }
        let state = self.columns.load();
        if state.is_empty() || !tokens.into_iter().any(|t| state.by_token.contains_key(&t)) {
            return true;
        }
        counted!("columns.retrieval structures built across an ENCRYPT of a property they hold not kept");
        false
    }

    /// Run the step a test set with `set_index_build_race_hook_for_test`,
    /// once. Called where an `ENCRYPT` can land unseen by a build's look at
    /// whether the properties it covers are encrypted: in a term, trigram or
    /// range index's build, between the look and the slot it takes in its
    /// cache; in a range index's, again once the store has handed it the
    /// index persisted on disk, which the `ENCRYPT`'s drop of its slots ran
    /// before and its forget of that index after; and in a property
    /// column's keeping, between the look and the lock it files the column
    /// under. Nothing, in a build that serves.
    pub(crate) fn index_build_seam(&self) {
        if let Some(hook) = take_index_build_race_hook() {
            hook(self);
        }
    }

    /// Run the step a test set with `set_statement_read_race_hook_for_test`,
    /// once. Called where a statement's read has looked at whether a property
    /// is withheld and not yet read the store: what it reads after this point
    /// may be sealed under an `ENCRYPT` the look did not see, which the
    /// statement's reader answers for as it opens each value (ledger L-1899).
    /// Nothing, in a build that serves.
    pub(crate) fn statement_read_seam(&self) {
        if let Some(hook) = take_statement_read_race_hook() {
            hook(self);
        }
    }

    /// How many term, trigram, range and composite index slots over property
    /// `prop` hold a snapshot, range index slots over relationships' (the first
    /// of an index's properties) and the point index: what later statements would answer from. For
    /// the tests of a build an `ENCRYPT` lands in.
    #[doc(hidden)]
    #[cfg(any(test, feature = "race-hooks-for-test"))]
    pub fn index_snapshots_over_for_test(&self, prop: &str) -> usize {
        let Some(t) = self.token_peek("prop:", &self.props, prop) else {
            return 0;
        };
        let over_prop = |cache: &crate::TermCache| {
            cache
                .iter()
                .filter(|((_, _, props), slot)| props.iter().any(|p| p == prop) && slot.load().is_some())
                .count()
        };
        let terms = over_prop(&self.term_cache.borrow()) + over_prop(&self.rel_term_cache.borrow());
        let over_t = |k: &u64| (*k & 0xFFFF_FFFF) as u32 == t;
        let trigrams = self.trigram_cache.load().iter().filter(|(k, slot)| over_t(k) && slot.load().is_some()).count();
        let ranges = self.range_cache.load().iter().filter(|(k, slot)| over_t(k) && slot.load().is_some()).count();
        let composites = self
            .composite_cache
            .load()
            .iter()
            .filter(|(k, slot)| k.iter().skip(1).any(|x| *x == t) && slot.load().is_some())
            .count();
        let of_relationships = self.rel_index_cache.load().iter().filter(|((_, p), slot)| *p == t && slot.load().is_some()).count();
        let points = usize::from(self.point_index_cache.load().get(&t).is_some_and(|slot| slot.load().is_some()));
        terms + trigrams + ranges + composites + of_relationships + points
    }

    /// The encrypted properties the statement on this thread may not read —
    /// see [`Withheld`]. Nothing, at the cost of one load, on a graph that
    /// encrypts nothing. A statement's reader counts only on the graph it
    /// was built for; with none, every encrypted property is withheld.
    pub(crate) fn withheld(&self) -> Withheld {
        let state = self.columns.load();
        if state.is_empty() {
            return Withheld {
                state: None,
                reader: None,
                outdates: true,
            };
        }
        Withheld {
            state: Some(arc_swap::Guard::into_inner(state)),
            reader: self.statement_reader(),
            outdates: true,
        }
    }

    /// The reader of the statement on this thread, when it was built for
    /// this graph: one built for another opens nothing of this graph's, its
    /// keys and its binding being the other graph's.
    fn statement_reader(&self) -> Option<Arc<ColumnReader>> {
        current_reader().filter(|r| r.realm == self.nodes.realm && r.nodes.namespace == self.nodes.namespace)
    }

    /// Whether the statement on this thread opens this graph's encrypted
    /// properties as a statement begun now, with its grants, would under
    /// `hide`'s catalogue — [`Withheld::reader_opens_as_named`] (ledger
    /// L-1803). Asked of the statement's reader even where `hide` names no
    /// catalogue: a value is opened through the reader on the thread, not
    /// through `hide`, and a `DECRYPT FORCE` of the graph's last encrypted
    /// property leaves a reader made before it that still opens the
    /// property's sealed values. A statement with no reader opens none.
    pub(crate) fn reader_opens_as_named(&self, hide: &Withheld) -> bool {
        self.statement_reader().is_none_or(|reader| hide.reader_opens_as_named(&reader))
    }

    /// The encrypted properties the statement on this thread may not read,
    /// by name, each with whether it is shredded: see [`Withheld`]. For what
    /// a procedure names rather than spells as an expression — an
    /// algorithm's weight — and for what a cached result was computed from
    /// (`access::hold_call`, `access::hold_result`).
    pub(crate) fn withheld_names(&self) -> BTreeMap<String, bool> {
        self.withheld().names()
    }

    /// Whether the statement on this thread began before property `name`, which
    /// is encrypted now, was: its session was never asked about `DECRYPT` on it,
    /// so that it holds none is not to be said of it.
    pub(crate) fn encrypted_since_the_statement_began(&self, name: &str) -> bool {
        self.statement_reader().is_some_and(|r| !r.state.catalog.columns.contains_key(name))
    }

    /// A commit refused because the column rules moved while its
    /// transaction was open — counted where it is decided, in
    /// `commit_owned_reporting`, the commit `commit_txn` hands over to.
    pub(crate) fn refuse_across_column_change(&self) {
        sometimes!("columns.a transaction open across a change of the column rules was refused at commit", true);
        counted!("columns.commits refused across a change of the column rules");
    }

    /// Wait until every writer that registered before the column rules last
    /// moved has published or gone. Such a writer may hold a value encoded
    /// under the rule before: a transaction's commit is refused if it sees
    /// the move (see `Graph::commit_fence`), but one that read the epoch
    /// before it, or a direct write, lands — and a backfill must look only
    /// after it has. Writers register for microseconds; the bound is against
    /// a fence that is never released, and leaves the column as it is.
    pub fn settle_column_writers(&self) -> Result<(), GraphError> {
        let at = self.column_rules_at.load(Ordering::SeqCst);
        for _ in 0..SETTLE_SPINS {
            let low = self.inflight.lock().unwrap_or_else(|e| e.into_inner()).keys().next().copied();
            match low {
                Some(l) if l <= at => std::thread::yield_now(),
                _ => return Ok(()),
            }
        }
        Err(GraphError::Unsettled(
            "a write that began before the encrypted properties last changed has not finished, so their stored values cannot yet be rewritten; running the statement again finishes it".into(),
        ))
    }

    /// Run `f` — one statement — as a session holding `grants`, and report
    /// what it decrypted. The keys every decryptable property needs are
    /// resolved first: a key that cannot be produced refuses the statement
    /// rather than reading its column as absent.
    pub fn with_columns<R>(
        &self,
        grants: &ColumnGrants,
        f: impl FnOnce() -> R,
    ) -> Result<(R, ColumnReport), GraphError> {
        let mut report = ColumnReport::default();
        let out = self.with_columns_in(grants, None, &mut report, f)?;
        Ok((out, report))
    }

    /// [`with_columns`](Self::with_columns), what the statement decrypted
    /// added to `kept` whatever comes of it: one refused as to be run again
    /// ([`GraphError::ColumnsChanged`]) has read what it read, and may have
    /// sent it on. For a read of this graph from another namespace's
    /// statement, its view names `realms`: a column key of any other realm is
    /// refused rather than opened (`KeyRing::key_for`, security milestone §7).
    pub fn with_columns_in<R>(
        &self,
        grants: &ColumnGrants,
        realms: Option<&[Realm]>,
        kept: &mut ColumnReport,
        f: impl FnOnce() -> R,
    ) -> Result<R, GraphError> {
        let state = self.columns.load_full();
        if state.is_empty() {
            // Nothing encrypted as the statement begins: it holds no key, but
            // carries the catalogue it began under, so a property an
            // `ENCRYPT` installs while it runs is told from one it may not
            // read (ledger L-1899). A store that does not seal encrypts
            // nothing, ever.
            let Some(ring) = self.store.at_rest().map(|a| Arc::clone(a.ring())) else {
                return Ok(with_reader(None, f));
            };
            let reader = Arc::new(self.column_reader(ring, state));
            let out = with_reader(Some(Arc::clone(&reader)), f);
            if reader.is_outdated() {
                return Err(GraphError::ColumnsChanged);
            }
            return Ok(out);
        }
        let ring = self.key_ring()?;
        // Work with no key view, once the store requires one, opens no column
        // key (remediation plan NEW-1's follow-up): refused before any is
        // unwrapped, as a key the store opens is.
        self.store.admit_key_open().map_err(GraphError::Store)?;
        let mut reader = self.column_reader(Arc::clone(&ring), Arc::clone(&state));
        for (t, (name, def)) in &state.by_token {
            let decrypt = grants.decrypt.contains(name);
            if decrypt {
                reader.decrypt.insert(*t);
                reader.opened.push((*t, AtomicU64::new(0)));
            }
            if decrypt || grants.search.contains(name) {
                reader.search.insert(*t);
            }
            if decrypt || grants.search.contains(name) {
                for id in &def.keys {
                    // Through the statement's key view when it has one
                    // (remediation plan NEW-1): a column key of a realm or
                    // namespace it does not name is never fetched. A read of
                    // another namespace holds it to that read's realms too.
                    let key = match (engram_store::current_key_view(), realms) {
                        (Some(view), rs) => view
                            .key_for(&ring, self.nodes.realm, self.nodes.namespace, *id)
                            .and_then(|k| match rs {
                                Some(rs) if !rs.contains(&id.realm) => Err(KeyError::OutsideView(*id)),
                                _ => Ok(k),
                            }),
                        (None, Some(rs)) => ring.key_for(rs, *id),
                        (None, None) => ring.key(*id),
                    };
                    match key {
                        Ok(k) => {
                            reader.keys.insert(*id, k);
                        }
                        Err(KeyError::Destroyed(_)) => {}
                        // A generation a restored key table lost opens
                        // nothing, as a destroyed one does: the values under
                        // every other generation still open.
                        Err(e) if lost_generation(&ring, &e) => {}
                        Err(e) => return Err(key_error(e, self.nodes.namespace)),
                    }
                }
            }
        }
        let reader = Arc::new(reader);
        let out = with_reader(Some(Arc::clone(&reader)), f);
        kept.add(reader.report());
        // A value it read as absent that its catalogue could not answer for:
        // what it answered is not the answer (ledger L-1899).
        if reader.is_outdated() {
            return Err(GraphError::ColumnsChanged);
        }
        Ok(out)
    }

    /// A statement's reader under `state`, the catalogue as it begins, its
    /// keys and grants still to be filled in.
    fn column_reader(&self, ring: Arc<KeyRing>, state: Arc<ColumnState>) -> ColumnReader {
        ColumnReader {
            realm: self.nodes.realm,
            nodes: self.nodes,
            rels: self.rels,
            decrypt: BTreeSet::new(),
            search: BTreeSet::new(),
            keys: BTreeMap::new(),
            // Read before any key is fetched: a destruction recorded after
            // a key's fetch moves the count past this one, and the ring moves
            // the count only once it has forgotten the keys it dooms, so a
            // destruction this count covers refuses the fetch below.
            checked: AtomicU64::new(ring.key_changes()),
            ring,
            withdrawn: std::sync::Mutex::new(BTreeSet::new()),
            any_withdrawn: std::sync::atomic::AtomicBool::new(false),
            opened: Vec::new(),
            searched: AtomicU64::new(0),
            state,
            live: Arc::clone(&self.columns),
            outdated: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Whether the statement on this thread met, on this graph, what the
    /// catalogue it began under cannot answer for, and read it as absent
    /// (ledger L-1899): its answer is refused as one to run again.
    pub(crate) fn statement_outdated(&self) -> bool {
        self.statement_reader().is_some_and(|r| r.is_outdated())
    }

    /// Encode `v` for property `t` of `row`'s record: encrypted under the
    /// column's current key, bound to that row, when `t` is an encrypted
    /// property, else plainly.
    pub(crate) fn encode_prop_at(&self, row: Row, t: u32, v: &Value) -> Result<Vec<u8>, GraphError> {
        // Counted by its tag as it is written (`VALUES_WRITTEN_BY_TAG`), in
        // the clear, before any column seals it.
        let plain = crate::encode_written(v)?;
        let state = self.columns.load();
        if state.is_empty() {
            return Ok(plain);
        }
        let Some((name, def)) = state.by_token.get(&t) else {
            return Ok(plain);
        };
        if def.state == ColumnPhase::Shredded {
            sometimes!("columns.a write to a shredded property was refused by name", true);
            return Err(GraphError::Forbidden(shredded_write(name)));
        }
        // A key a drop destroyed before it recorded the property shredded —
        // a `DROP COLUMN KEY … CASCADE` a stop interrupted, until the next
        // start finishes it — is that shred already: the seal refuses it by
        // name, as above (`sealing_key_error`), not as keys being
        // unavailable, which a client would retry and an operator chase for
        // a key gone for good.
        self.seal_column(row, t, def, &plain)
    }

    /// [`key_error`] for the column key a value of property `t` is sealed
    /// under as it is written. A destroyed key refuses the write as a write
    /// to a shredded property is refused, by name: the key is gone whether
    /// or not the catalogue says so yet — `DROP COLUMN KEY … CASCADE`
    /// destroys it before it records the shred — and with it the only way
    /// the property is written sealed. Told to retry, its client would be
    /// told it for ever.
    fn sealing_key_error(&self, e: KeyError, t: u32) -> GraphError {
        if !matches!(e, KeyError::Destroyed(_)) {
            return key_error(e, self.nodes.namespace);
        }
        let name = match self.columns.load().by_token.get(&t) {
            Some((name, _)) => name.clone(),
            None => self.token_name("prop:", t).unwrap_or_else(|_| format!("property {t}")),
        };
        sometimes!("columns.a write to a shredded property was refused by name", true);
        GraphError::Forbidden(shredded_write(&name))
    }

    /// A sealer for column key `key`, which property token `t` is sealed
    /// under, or the refusal of it. A generation a restored key table closed
    /// (remediation plan M19) seals nothing until its column key is rotated,
    /// nor does one it lost — made after the copy the table was put back
    /// from — and a retry finds either as it was: each is refused by name,
    /// not as a key that is unavailable for now, which a driver would retry.
    /// Any other refusal is [`Graph::sealing_key_error`]'s.
    fn new_column_sealer(&self, key: KeyId, t: u32) -> Result<Sealer, GraphError> {
        let ring = self.key_ring()?;
        ring.column_sealer(key).map_err(|e| {
            let closed = matches!(e, KeyError::Unavailable { .. }) && ring.fence_closed(key).unwrap_or(false);
            if closed || lost_generation(&ring, &e) {
                counted!("columns.writes refused under a column key a restored key table closed");
                let state = self.columns.load();
                let name = state.by_token.get(&t).map_or("an encrypted property", |(n, _)| n.as_str());
                GraphError::SchemaConflict(if closed { closed_write(name) } else { lost_write(name) })
            } else {
                self.sealing_key_error(e, t)
            }
        })
    }

    fn seal_column(&self, row: Row, t: u32, def: &ColumnDef, plain: &[u8]) -> Result<Vec<u8>, GraphError> {
        let key = *def
            .keys
            .last()
            .ok_or_else(|| GraphError::SchemaConflict("an encrypted property has no column key".into()))?;
        let mut sealers = self.column_sealers.lock().unwrap_or_else(|e| e.into_inner());
        let sealer = match sealers.entry(key) {
            std::collections::btree_map::Entry::Occupied(o) => o.into_mut(),
            std::collections::btree_map::Entry::Vacant(v) => {
                // The column key is opened here, once: not for work with no
                // key view, as `with_columns_in`.
                self.store.admit_key_open().map_err(GraphError::Store)?;
                v.insert(self.new_column_sealer(key, t)?)
            }
        };
        let payload = column::seal_column(
            sealer,
            def.mode,
            &column_name(self.nodes.namespace, t),
            &binding(if row.node { &self.nodes } else { &self.rels }, row.id, t),
            plain,
        );
        counted!("columns.values encrypted");
        Ok(wrap(t, &payload))
    }

    /// The sealed, empty marker of the blind-index row `body`, under `key` —
    /// the only kind of value the protected blind-index KIND admits. The
    /// row's KEY is the fact, and the marker holds nothing; it is bound to
    /// that key ([`blind_binding`]), so a lookup that opens it knows the row
    /// is the one the column key's holder wrote, at the node it names. One
    /// seal per row written: the cost of making a copied row answer nothing.
    fn blind_marker(&self, t: u32, key: KeyId, body: &[u8]) -> Result<StoredValue, GraphError> {
        let mut sealers = self.column_sealers.lock().unwrap_or_else(|e| e.into_inner());
        let sealer: &mut Sealer = match sealers.entry(key) {
            std::collections::btree_map::Entry::Occupied(o) => o.into_mut(),
            std::collections::btree_map::Entry::Vacant(v) => {
                // The column key is opened here, once: not for work with no
                // key view, as `with_columns_in`.
                self.store.admit_key_open().map_err(GraphError::Store)?;
                v.insert(self.key_ring()?.column_sealer(key).map_err(|e| self.sealing_key_error(e, t))?)
            }
        };
        let marker = sealer.seal_slice_bound(&[], &blind_binding(self.nodes.realm, self.nodes.namespace, body));
        counted!("columns.blind markers sealed");
        Ok(StoredValue::Sealed(marker))
    }

    /// Keep the blind index in step with property `t` of entity `id` moving
    /// from `old` to `new` (stored forms; `None` — absent). Only `SEARCHABLE`
    /// values have rows, and a tag is read from the stored header, so no
    /// value is decrypted to maintain it.
    pub(crate) fn blind_update(
        &self,
        is_node: bool,
        id: u64,
        t: u32,
        old: Option<&[u8]>,
        new: Option<&[u8]>,
    ) -> Result<(), GraphError> {
        let old_tag = old.and_then(stored_tag);
        let new_tag = new.and_then(stored_tag);
        if old_tag == new_tag {
            return Ok(());
        }
        let family = if is_node { b'N' } else { b'R' };
        let prefix = self.blind_prefix();
        if let Some(tag) = old_tag {
            self.store_delete_w(&prefix, &blind_body(t, family, &tag, id));
        }
        if let (Some(tag), Some(bytes)) = (new_tag, new) {
            let body = blind_body(t, family, &tag, id);
            let epoch = column::column_header(unwrap(bytes).map(|(_, p)| p).unwrap_or(&[]))
                .map(|h| h.epoch)
                .ok_or_else(|| GraphError::Corrupt("an encrypted value without a header".into()))?;
            // Under the id the catalogue names the generation by: the one
            // the value was sealed under, whose sealer the graph holds.
            let key = self
                .columns
                .load()
                .by_token
                .get(&t)
                .and_then(|(_, d)| d.keys.iter().copied().find(|k| k.epoch == epoch))
                .unwrap_or_else(|| KeyId::column(self.nodes.realm, self.nodes.namespace, epoch));
            let marker = self.blind_marker(t, key, &body)?;
            self.store_put(&prefix, &body, marker).map_err(GraphError::Store)?;
        }
        counted!("columns.blind index rows changed");
        Ok(())
    }

    /// Every blind-index row an entity's record holds, removed — the entity
    /// was deleted.
    pub(crate) fn blind_forget(&self, is_node: bool, id: u64, record: &engram_store::record::Record) -> Result<(), GraphError> {
        if self.columns.load().is_empty() {
            return Ok(());
        }
        for (pid, bytes) in record.iter() {
            if is_encrypted(bytes) {
                self.blind_update(is_node, id, pid.0, Some(bytes), None)?;
            }
        }
        Ok(())
    }

    /// The ids whose property `t` equals one of `values`, from the blind
    /// index: each value's tag under every live generation of the column key.
    fn blind_ids(&self, t: u32, is_node: bool, def: &ColumnDef, values: &[Value]) -> Result<Vec<u64>, RunError> {
        let ring = self.key_ring()?;
        // As `with_columns_in`: no column key for work with no key view.
        self.store.admit_key_open().map_err(|e| RunError::Graph(GraphError::Store(e)))?;
        let family = if is_node { b'N' } else { b'R' };
        let prefix = self.blind_prefix();
        let mut ids = BTreeSet::new();
        for id in &def.keys {
            let key = match ring.key(*id) {
                Ok(k) => k,
                Err(KeyError::Destroyed(_)) => continue,
                Err(e) if lost_generation(&ring, &e) => continue,
                Err(e) => return Err(RunError::Graph(key_error(e, self.nodes.namespace))),
            };
            for v in values {
                if matches!(v, Value::Null) {
                    continue;
                }
                let plain = crate::encode_prop(v)?;
                let tag = column::blind_tag(&key, &column_name(self.nodes.namespace, t), &plain);
                let mut head = Vec::with_capacity(21);
                head.extend_from_slice(&t.to_be_bytes());
                head.push(family);
                head.extend_from_slice(&tag.0);
                for body in self.blind_rows(&prefix, &head, &key) {
                    if let Some(tail) = body.get(21..29) {
                        ids.insert(u64::from_be_bytes(tail.try_into().expect("8 bytes")));
                    }
                }
            }
        }
        counted!("columns.blind index lookups");
        Ok(ids.into_iter().collect())
    }

    /// The blind-index rows under `head` whose marker opens under `key`,
    /// bound to the row it was found at ([`blind_binding`]), with this
    /// thread's transaction laid over them. A committed row whose marker does
    /// not open was not written there by the column key's holder — a row of
    /// the graph's own, copied under another node's id, is the case — and
    /// answers nothing: it is counted and passed over. A row the transaction
    /// itself buffered is its own write, and is taken as it is.
    fn blind_rows(&self, prefix: &KeyPrefix, head: &[u8], key: &engram_crypto::Dek) -> Vec<Vec<u8>> {
        let mut out: Vec<Vec<u8>> = Vec::new();
        for (body, marker) in self.store.scan_body_prefix(prefix, head) {
            let binding = blind_binding(self.nodes.realm, self.nodes.namespace, &body);
            if engram_crypto::open_bound(key, &marker, &binding).is_ok() {
                out.push(body);
            } else {
                counted!("columns.blind rows whose marker did not open passed over");
            }
        }
        if let Some(pending) = self.txn_pending(prefix, head) {
            for (body, is_put) in pending {
                match (is_put, out.binary_search(&body)) {
                    (true, Err(at)) => out.insert(at, body),
                    (false, Ok(at)) => {
                        out.remove(at);
                    }
                    _ => {}
                }
            }
        }
        out
    }

    /// The bodies under `prefix` starting with `head`, with this thread's
    /// transaction laid over them — the same resolution the membership scan
    /// makes.
    fn bodies_with_overlay(&self, prefix: &KeyPrefix, head: &[u8]) -> Vec<Vec<u8>> {
        let mut out = self.store.scan_bodies_prefix(prefix, head);
        if let Some(pending) = self.txn_pending(prefix, head) {
            for (body, is_put) in pending {
                match (is_put, out.binary_search(&body)) {
                    (true, Err(at)) => out.insert(at, body),
                    (false, Ok(at)) => {
                        out.remove(at);
                    }
                    _ => {}
                }
            }
        }
        out
    }

    /// Rewrite every existing value of `property` into its encrypted form —
    /// the backfill when a populated property is encrypted — and count the
    /// distinct values among them, for the low-cardinality warning. Values
    /// already encrypted are left. Idempotent: an interrupted backfill is
    /// finished by running it again, and a boot runs it for every property
    /// the catalogue still says is [`ColumnPhase::Pending`].
    ///
    /// No write that races it is lost, and none leaves a value in the clear
    /// (remediation plan H13):
    ///
    /// - it looks only once every writer that could hold a value encoded
    ///   before the property was installed has landed
    ///   ([`Graph::settle_column_writers`]); a transaction that opened before
    ///   and commits after is refused, and its retry encrypts;
    /// - it rewrites in batches, each ONE transaction that reads every record
    ///   it rewrites, so a concurrent write to one makes the batch lose at
    ///   commit and run again over what that write left — the old backfill
    ///   put back the record as it had read it, and the write was gone;
    /// - each batch seals under the rule installed when its transaction
    ///   opened — the newest generation, if the key was rotated meanwhile —
    ///   and stops the backfill if the property is no longer this column —
    ///   decrypted, shredded, or encrypted afresh under another key — rather
    ///   than seal values under a column that is gone;
    /// - it passes over the column until a pass finds nothing to rewrite.
    ///
    /// Then the installed property is [`ColumnPhase::Active`], if it is still
    /// the column this backfill rewrote: its blind index holds every value,
    /// and `SEARCH` answers from it. The catalogue's row is the caller's to
    /// change.
    pub fn encrypt_existing(&self, property: &str) -> Result<Backfill, GraphError> {
        let def = match self.columns.load().catalog.columns.get(property) {
            Some(d) if d.state != ColumnPhase::Shredded => d.clone(),
            Some(_) => {
                return Err(GraphError::SchemaConflict(format!(
                    "`{property}` is shredded: its column key was destroyed, and nothing can encrypt it again"
                )));
            }
            None => return Err(GraphError::SchemaConflict(format!("`{property}` is not an encrypted property"))),
        };
        let Some(t) = self.token_peek("prop:", &self.props, property) else {
            // Nothing ever wrote it: there is nothing to rewrite.
            self.mark_active(property, &def);
            return Ok(Backfill::default());
        };
        let mut distinct: BTreeSet<[u8; 32]> = BTreeSet::new();
        let mut seen = 0usize;
        let mut sampled = false;
        // The property has been written: its values from before it was
        // installed encrypted are history, kept in the segments until a
        // compaction and in a data directory's log for good, whether this
        // backfill rewrites them or a write sealed over them first while it
        // was pending. A history purge takes them out (remediation plan
        // L-817, the owner's "always"). Recorded owed beside the log before
        // any batch commits, so a stop after one leaves the purge for the
        // next start to ask again; and asked on every way out, a backfill
        // cancelled or refused between batches included — what those
        // batches replaced needs it as surely (ledger L-1863).
        let owed = self.store.owe_history_purge_of(self.realm(), self.namespace());
        let rewritten = self.rewrite_column(
            property,
            t,
            Expect::Encrypted(def.mode, def.keys.first().copied()),
            &|v| !is_encrypted(v),
            &mut |row, old, rule| {
                if is_encrypted(old) {
                    return Ok(Rewrite::Keep);
                }
                // The rule the batch checked, whose newest generation a
                // rotation may have moved on from `def`'s.
                let rule = rule.ok_or_else(|| GraphError::SchemaConflict(format!("`{property}` is not an encrypted property")))?;
                Ok(Rewrite::To(self.seal_column(row, t, rule, old)?))
            },
            &mut |olds| {
                for old in olds {
                    seen += 1;
                    if distinct.len() < CARDINALITY_EXACT {
                        distinct.insert(*blake3::hash(old).as_bytes());
                    } else {
                        sampled = true;
                    }
                }
                // A crash between batches leaves some values encrypted and
                // some not: legal — the catalogue withholds the property
                // either way — and finished by running the backfill again,
                // which a boot does.
                engram_observe::crash_point("columns.between_backfilled_rows");
            },
            &mut |_, _| Ok(()),
        )?;
        let out = Backfill {
            rewritten,
            distinct: if sampled && !distinct.is_empty() {
                // The sample's distinct share, scaled to everything seen.
                ((distinct.len() as u64) * (seen as u64)) / (CARDINALITY_EXACT as u64).max(1)
            } else {
                distinct.len() as u64
            },
            sampled,
        };
        self.forget_property(t);
        self.mark_active(property, &def);
        // One a value, as a reseal counts the values it rewrites.
        counted!("columns.values backfilled", out.rewritten);
        // The old values' plaintext versions are purged from the segments
        // and the log, as a shred's are, at the cost of the point-in-time
        // reads of every graph in the directory from before this moment
        // (remediation plan L-817) — whatever this pass rewrote: a write
        // that sealed over a value while the property was pending left its
        // plaintext version behind as surely. A property never written asked
        // nothing, above.
        counted!("columns.history purges an ENCRYPT asked for");
        owed.ask();
        Ok(out)
    }

    /// Rewrite every encrypted value of `property` back to plaintext, and
    /// drop its blind-index rows — `DECRYPT FORCE`, approved. `def` is the
    /// column as it was: the caller removes the property from the catalogue
    /// first, so a write meanwhile is plaintext, then calls this for what was
    /// written before — in the same batched, retried transactions as
    /// [`Graph::encrypt_existing`], so no racing write is lost, each stopping
    /// the rewrite if the property is encrypted again meanwhile rather than
    /// put plaintext into a column that is back. A value whose key was
    /// destroyed stays as it is, unreadable. Returns how many were rewritten.
    pub fn decrypt_existing(&self, property: &str, def: &ColumnDef) -> Result<u64, GraphError> {
        let Some(t) = self.token_peek("prop:", &self.props, property) else {
            return Ok(0);
        };
        let ring = self.key_ring()?;
        // As `with_columns_in`: no column key for work with no key view.
        self.store.admit_key_open().map_err(GraphError::Store)?;
        let mut keys = BTreeMap::new();
        for id in &def.keys {
            match ring.key(*id) {
                Ok(k) => {
                    keys.insert(*id, k);
                }
                Err(KeyError::Destroyed(_)) => {}
                Err(e) if lost_generation(&ring, &e) => {}
                Err(e) => return Err(key_error(e, self.nodes.namespace)),
            }
        }
        let (realm, ns) = (self.nodes.realm, self.nodes.namespace);
        let n = self.rewrite_column(
            property,
            t,
            Expect::Plain,
            &is_encrypted,
            &mut |row, old, _| {
                let Some((_, payload)) = unwrap(old) else {
                    return Ok(Rewrite::Keep);
                };
                let Some((_, key)) = column::column_header(payload).and_then(|h| generation_key(&keys, realm, ns, h.epoch))
                else {
                    return Ok(Rewrite::Keep);
                };
                let bound = binding(if row.node { &self.nodes } else { &self.rels }, row.id, t);
                let plain = column::open_column(key, payload, &bound)
                    .map_err(|_| GraphError::Corrupt(format!("an encrypted value of `{property}` did not open")))?;
                Ok(Rewrite::To(plain.expose().to_vec()))
            },
            &mut |_| {},
            &mut |_, _| Ok(()),
        )?;
        // A cache built over the property while its values were still
        // encrypted read them as absent. Each rewrite told the property's
        // log, which brings an index forward; whatever else was built is
        // dropped, by the name given here: the catalogue has it no more.
        self.forget_property(t);
        self.forget_what_goes_by_name(property);
        Ok(n)
    }

    /// Delete every value of `property` still in the clear — a shredded
    /// property's values its backfill never reached (remediation plan H13).
    /// Its key is gone, so nothing can encrypt them now; left on disk, a
    /// later `ENCRYPT` under another key would seal them for its `DECRYPT`
    /// holders, and a `DECRYPT FORCE` would hand them to every session. In
    /// the same batched, retried transactions as [`Graph::encrypt_existing`],
    /// each stopping if the property is no longer shredded. Returns how many
    /// were deleted.
    pub fn remove_plaintext(&self, property: &str) -> Result<u64, GraphError> {
        let Some(t) = self.token_peek("prop:", &self.props, property) else {
            return Ok(0);
        };
        // Owed before the first batch's delete commits, and recorded again
        // before each after it: once one has, nothing a start finds asks for
        // the purge again (the follow-up L-844). Asked on every way out, a
        // run cancelled or refused part way included: what its batches
        // deleted needs it as surely (ledger L-1863).
        let mut owed: Option<engram_store::OwedPurge> = None;
        let n = self.rewrite_column(
            property,
            t,
            Expect::Shredded,
            &|v| !is_encrypted(v),
            &mut |_, old, _| Ok(if is_encrypted(old) { Rewrite::Keep } else { Rewrite::Remove }),
            &mut |_| {},
            &mut |_, _| {
                owed.get_or_insert_with(|| self.store.owe_history_purge_of(self.realm(), self.namespace()))
                    .record_again();
                Ok(())
            },
        )?;
        counted!("columns.shredded values deleted from the clear", n);
        // Their earlier versions are still in the segments and the log, in
        // the clear under the namespace's key: purged with the history.
        if let Some(owed) = owed {
            owed.ask();
        }
        Ok(n)
    }

    /// How many values of `property` are still plaintext: the rows a
    /// backfill has yet to reach. Read from the property's column alone, a
    /// part of the id space at a time: [`GraphError::Cancelled`] once the
    /// flag of the work it runs for is set ([`crate::with_cancel`]) — a count
    /// refused is not "none left".
    pub fn plaintext_count(&self, property: &str) -> Result<u64, GraphError> {
        self.column_count(property, &|v| !is_encrypted(v))
    }

    /// How many values of `property` are sealed under one of the column
    /// key's generations `from`: the rows a reseal has yet to reach
    /// (remediation plan NEW-7). Read from the property's column alone, as
    /// [`Graph::plaintext_count`] reads it.
    pub fn sealed_count_under(&self, property: &str, from: &[KeyId]) -> Result<u64, GraphError> {
        let under = |v: &[u8]| sealed_generation(v).is_some_and(|e| from.iter().any(|k| k.epoch == e));
        self.column_count(property, &under)
    }

    /// How many values of `property` are sealed: the rows a `DECRYPT FORCE`
    /// has yet to return to plaintext (the library review's #15). Read as
    /// [`Graph::plaintext_count`] reads it.
    pub fn sealed_count(&self, property: &str) -> Result<u64, GraphError> {
        self.column_count(property, &is_encrypted)
    }

    /// How many stored values of `property`, nodes' and relationships',
    /// `wanted` picks out ([`Graph::column_ids`]). A count refused is not
    /// "none": a caller deciding from it that nothing is left would retire a
    /// generation, or let a column go, over values still there.
    fn column_count(&self, property: &str, wanted: &dyn Fn(&[u8]) -> bool) -> Result<u64, GraphError> {
        let Some(t) = self.token_peek("prop:", &self.props, property) else {
            return Ok(0);
        };
        let mut n = 0u64;
        for is_node in [true, false] {
            n += self.column_ids(is_node, t, wanted)?.len() as u64;
        }
        Ok(n)
    }

    /// Rewrite every value of `property` sealed under one of its column
    /// key's older generations `from` under its newest —
    /// `ROTATE COLUMN KEY … RESEAL` (remediation plan NEW-7) — with its
    /// blind-index row, in the batched, retried transactions of
    /// [`Graph::encrypt_existing`]:
    ///
    /// - no write that races it is lost, since each batch reads every record
    ///   it rewrites and loses to a concurrent write at commit;
    /// - it looks only once every writer that could hold a value sealed under
    ///   a generation before the newest has landed — the install of the
    ///   newest moved the column rules, so a transaction open across it that
    ///   wrote is refused at commit, and its retry seals under the newest;
    /// - each batch stops it if the property is no longer active in this
    ///   mode, sealing under that generation — decrypted, shredded, or its key
    ///   rotated again;
    /// - it passes over the column until a pass finds nothing left under
    ///   `from`, so a value it returns over is under the newest generation.
    ///
    /// Every value opens meanwhile, under whichever generation holds it.
    /// `progress` writes into each batch's transaction — the caller's record
    /// of how far the reseal has got, which lands with the batch or not at
    /// all. Returns how many values it rewrote.
    pub fn reseal_existing(&self, property: &str, from: &[KeyId], progress: &mut BatchWrites<'_>) -> Result<u64, GraphError> {
        let def = match self.columns.load().catalog.columns.get(property) {
            Some(d) if d.state == ColumnPhase::Active => d.clone(),
            Some(d) if d.state == ColumnPhase::Pending => {
                return Err(GraphError::SchemaConflict(format!(
                    "`{property}` is still PENDING: its backfill finishes before its key is resealed"
                )));
            }
            Some(_) => {
                return Err(GraphError::SchemaConflict(format!(
                    "`{property}` is shredded: its column key was destroyed, and nothing of it can be resealed"
                )));
            }
            None => return Err(GraphError::SchemaConflict(format!("`{property}` is not an encrypted property"))),
        };
        let to = *def
            .keys
            .last()
            .ok_or_else(|| GraphError::SchemaConflict("an encrypted property has no column key".into()))?;
        if from.contains(&to) {
            return Err(GraphError::SchemaConflict(format!(
                "`{property}` seals under generation {}, which its reseal retires",
                to.epoch.0
            )));
        }
        let Some(t) = self.token_peek("prop:", &self.props, property) else {
            // Nothing ever wrote it: there is nothing to reseal.
            return Ok(0);
        };
        let ring = self.key_ring()?;
        // As `with_columns_in`: no column key for work with no key view.
        self.store.admit_key_open().map_err(GraphError::Store)?;
        let mut keys = BTreeMap::new();
        for id in from {
            // A generation that opens nothing cannot be resealed from: its
            // values would stay behind it, and it could never be retired.
            let key = ring.key(*id).map_err(|e| match e {
                KeyError::Destroyed(_) => GraphError::SchemaConflict(format!(
                    "`{property}`'s values under generation {} cannot be resealed: that generation is destroyed",
                    id.epoch.0
                )),
                e if lost_generation(&ring, &e) => GraphError::SchemaConflict(format!(
                    "`{property}`'s values under generation {} cannot be resealed: that generation is lost, because the key table was restored from a copy taken before it was made",
                    id.epoch.0
                )),
                e => key_error(e, self.nodes.namespace),
            })?;
            keys.insert(*id, key);
        }
        let (realm, ns) = (self.nodes.realm, self.nodes.namespace);
        let under = |v: &[u8]| sealed_generation(v).is_some_and(|e| from.iter().any(|k| k.epoch == e));
        let n = self.rewrite_column(
            property,
            t,
            Expect::Resealed(def.mode, to),
            &under,
            &mut |row, old, rule| {
                let Some((_, payload)) = unwrap(old) else {
                    return Ok(Rewrite::Keep);
                };
                let Some((_, key)) = column::column_header(payload).and_then(|h| generation_key(&keys, realm, ns, h.epoch)) else {
                    return Ok(Rewrite::Keep);
                };
                let bound = binding(if row.node { &self.nodes } else { &self.rels }, row.id, t);
                // A value that does not open where it lies was not sealed
                // there: it is not moved under the new generation, and the
                // reseal stops rather than retire the one it claims.
                let plain = column::open_column(key, payload, &bound).map_err(|_| {
                    GraphError::Corrupt(format!("an encrypted value of `{property}` did not open, so it cannot be resealed"))
                })?;
                // The rule the batch checked: sealing under `to`.
                let rule = rule.ok_or_else(|| GraphError::SchemaConflict(format!("`{property}` is not an encrypted property")))?;
                Ok(Rewrite::To(self.seal_column(row, t, rule, plain.expose())?))
            },
            &mut |_| {
                // A crash between batches leaves some values under the new
                // generation and some under the old: legal — every one opens
                // — and finished by running the reseal again, which a boot
                // does from the caller's record.
                engram_observe::crash_point("columns.between_resealed_rows");
            },
            progress,
        )?;
        sometimes!("columns.a value under a retiring generation was resealed under the newest", n > 0);
        counted!("columns.values resealed", n);
        Ok(n)
    }

    /// The ids of one family whose stored value of `t` satisfies `wanted`,
    /// committed, in id order, read from the property's column a part of the
    /// id space at a time ([`COLUMN_PART_SPAN`] ids): the flag of the work it
    /// runs for ([`crate::with_cancel`]) is read before each part, and once
    /// it is set the read stops there, [`GraphError::Cancelled`] (ledger
    /// L-1682). Read whole, a count before a shred's record, a reseal's last
    /// count, or a rewrite's look for what each pass has left read a large
    /// graph's whole column before a stop of the database could end it, and
    /// the close waited it out.
    ///
    /// The last part runs to the end of the family, past the last id the
    /// graph has minted of it ([`Graph::minted_end`]): an id put past the
    /// counter is read all the same, and a column of fewer ids than a part
    /// is read in one, as it was read whole.
    fn column_ids(&self, is_node: bool, t: u32, wanted: &dyn Fn(&[u8]) -> bool) -> Result<Vec<u64>, GraphError> {
        let prefix = if is_node { self.nodes } else { self.rels };
        let minted = self.minted_end(if is_node { "node" } else { "rel" });
        let mut ids = Vec::new();
        let mut from = 0u64;
        loop {
            if crate::cancel::cancel_requested() {
                counted!("columns.column reads stopped between parts by their flag");
                return Err(GraphError::Cancelled);
            }
            let to = Some(from.saturating_add(COLUMN_PART_SPAN)).filter(|end| *end < minted);
            let hi = to.map(u64::to_be_bytes);
            // No budget: a column read here is never declined.
            let part = self
                .store
                .scan_column_range_at(&prefix, &from.to_be_bytes(), hi.as_ref().map(|h| &h[..]), t, u64::MAX, usize::MAX)
                .unwrap_or_default();
            ids.extend(
                part.into_iter()
                    .filter(|(_, v)| wanted(v))
                    .filter_map(|(body, _)| body.get(..8).and_then(|b| b.try_into().ok()).map(u64::from_be_bytes)),
            );
            match to {
                Some(end) => {
                    from = end;
                    between_column_parts();
                }
                None => return Ok(ids),
            }
        }
    }

    /// Rewrite the stored values of property `t` that `wanted` picks out, as
    /// `step` says, in batches ([`Graph::rewrite_batch`]), pass after pass
    /// until one rewrites nothing. Each pass looks only once every writer
    /// that could hold a value encoded under the rule before has landed.
    /// `also` writes into each batch's transaction; `after` is handed each
    /// batch's old values once it has committed. Returns how many were
    /// rewritten.
    ///
    /// The flag of the statement it runs for ([`crate::with_cancel`]) is
    /// read before each batch, and once it is set the rewrite stops there,
    /// [`GraphError::Cancelled`]: an administrative statement past its
    /// timeout, reset, left or revoked does not run on to its end.
    ///
    /// A single row that loses every attempt to concurrent writes is left
    /// to the next pass, and the rows after it are rewritten (the NEW-7
    /// follow-up, reviewed): it holds up only itself. A pass that rewrote
    /// nothing while it left a row behind is refused as a conflict — that
    /// row never landed — and the next run finishes it.
    #[allow(clippy::too_many_arguments)]
    fn rewrite_column(
        &self,
        property: &str,
        t: u32,
        expect: Expect,
        wanted: &dyn Fn(&[u8]) -> bool,
        step: &mut RewriteStep<'_>,
        after: &mut dyn FnMut(&[Vec<u8>]),
        also: &mut BatchWrites<'_>,
    ) -> Result<u64, GraphError> {
        let mut total = 0u64;
        loop {
            self.settle_column_writers()?;
            let mut pass = 0u64;
            let mut left = false;
            for is_node in [true, false] {
                let ids = self.column_ids(is_node, t, wanted)?;
                // In order, a batch that keeps losing split in two in its
                // place: the first half next, then the second.
                let mut batches: Vec<&[u64]> = ids.chunks(BACKFILL_BATCH).rev().collect();
                while let Some(batch) = batches.pop() {
                    // The statement this runs for may have been told to stop
                    // — its timeout, its client's RESET or disconnect, its
                    // session's revocation — and stops here, between two
                    // batches: what the batches before committed stands, and
                    // its caller says what is left and what finishes it.
                    if crate::cancel::cancel_requested() {
                        return Err(GraphError::Cancelled);
                    }
                    let done = total + pass;
                    let attempts = if batch.len() > 1 { BACKFILL_SPLIT_AFTER } else { BACKFILL_ATTEMPTS };
                    match self.rewrite_batch(is_node, t, property, batch, expect, step, attempts, &mut |txn, n| also(txn, done + n)) {
                        Ok(olds) => {
                            pass += olds.len() as u64;
                            after(&olds);
                        }
                        Err(GraphError::TxnConflict) if batch.len() > 1 => {
                            counted!("columns.rewrite batches split after losing to writes");
                            let (first, second) = batch.split_at(batch.len() / 2);
                            batches.push(second);
                            batches.push(first);
                        }
                        // The next pass reads the column afresh, and meets
                        // it again if it is still to be rewritten.
                        Err(GraphError::TxnConflict) => {
                            counted!("columns.rewrite rows left to the next pass after losing to writes");
                            left = true;
                        }
                        Err(e) => return Err(e),
                    }
                }
            }
            total += pass;
            if pass == 0 {
                if left {
                    return Err(GraphError::TxnConflict);
                }
                return Ok(total);
            }
            counted!("columns.backfill passes that rewrote values");
        }
    }

    /// Rewrite property `t` of the entities `ids` as `step` says, as ONE
    /// transaction. Each record is read in it, so a write to one that lands
    /// before the commit makes the batch lose, and it runs again over what
    /// that write left — up to `attempts` times, and then refused as a
    /// conflict; the entities' latches are held across the commit, so a
    /// direct write's read-modify-write cannot straddle it and put back a
    /// record as it was before. Returns the old stored values it rewrote.
    ///
    /// The property's rule is read once the transaction has recorded the
    /// column epoch, and must still be what `expect` says: any change after
    /// that moves the epoch and refuses the commit, so a batch that commits
    /// did so under the rule it checked, and `step` is handed that rule.
    /// `also` writes into the transaction before it commits, so what it
    /// writes lands with the batch or not at all.
    #[allow(clippy::too_many_arguments)]
    fn rewrite_batch(
        &self,
        is_node: bool,
        t: u32,
        property: &str,
        ids: &[u64],
        expect: Expect,
        step: &mut RewriteStep<'_>,
        attempts: usize,
        also: &mut BatchWrites<'_>,
    ) -> Result<Vec<Vec<u8>>, GraphError> {
        if self.in_txn() {
            return Err(GraphError::Txn("an encrypted property's values are rewritten outside any transaction".into()));
        }
        let prefix = if is_node { self.nodes } else { self.rels };
        for _ in 0..attempts {
            self.column_rewrite_seam();
            let txn = self.open_txn();
            let rule = self.columns.load().by_token.get(&t).map(|(_, d)| d.clone());
            if let Err(e) = expect.admits(property, rule.as_ref()) {
                self.rollback_owned(txn);
                return Err(e);
            }
            let (mut txn, done) = self.with_txn(txn, || -> Result<Vec<Vec<u8>>, GraphError> {
                let mut olds = Vec::new();
                for id in ids {
                    let body = id.to_be_bytes();
                    let Some((bytes, replaced)) = self.store_get_w_versioned(&prefix, &body) else {
                        continue; // deleted meanwhile
                    };
                    let mut rec = engram_store::record::Record::decode(&bytes)
                        .map_err(|e| GraphError::Corrupt(format!("{e:?}")))?;
                    let Some(old) = rec.get(engram_store::record::PropertyId(t)).map(<[u8]>::to_vec) else {
                        continue; // removed meanwhile
                    };
                    let new = match step(Row::of(is_node, *id), &old, rule.as_ref())? {
                        Rewrite::Keep => continue,
                        Rewrite::To(v) => {
                            rec.set(engram_store::record::PropertyId(t), v.clone());
                            Some(v)
                        }
                        Rewrite::Remove => {
                            rec.remove(engram_store::record::PropertyId(t));
                            None
                        }
                    };
                    self.store_put(&prefix, &body, StoredValue::Plain(rec.encode()))
                        .map_err(GraphError::Store)?;
                    self.blind_update(is_node, *id, t, Some(&old), new.as_deref())?;
                    if is_node {
                        // The row moved, as a SET's does, and the commit
                        // replays it into the property's log: an index or
                        // column built over the property meanwhile — as one
                        // may be once DECRYPT FORCE took it out of the
                        // catalogue — is brought forward, not judged current
                        // over values it read as absent. Neither key is ever
                        // read off a sealed value, and the log drops both
                        // while the property is in the catalogue
                        // (`Graph::note_prop_change`): no plaintext of an
                        // encrypted property enters it.
                        let old_key = Some(old.as_slice())
                            .filter(|v| !is_encrypted(v))
                            .and_then(engram_store::IndexKey::from_tagged);
                        let key = new
                            .as_deref()
                            .filter(|v| !is_encrypted(v))
                            .and_then(engram_store::IndexKey::from_tagged);
                        let labels = crate::decode_label_set(rec.get(crate::P_LABELS))
                            .map_or(crate::LABEL_SET_UNKNOWN, |l| self.label_sets.id(&l));
                        self.note_prop_change(
                            t,
                            crate::PropChange {
                                id: *id,
                                old: old_key,
                                unordered: key.is_none() && new.is_some(),
                                new: key,
                                ts: 0,
                                replaced,
                                labels_before: labels,
                                labels_after: labels,
                            },
                        );
                    } else {
                        // And a relationship's into its property's log, which
                        // its indexes are carried on from: its id alone, no
                        // value.
                        self.note_rel_prop_change(t, *id, 0);
                    }
                    olds.push(old);
                }
                Ok(olds)
            });
            let olds = match done {
                Ok(o) => o,
                Err(e) => {
                    self.rollback_owned(txn);
                    return Err(e);
                }
            };
            if olds.is_empty() {
                self.rollback_owned(txn);
                return Ok(olds);
            }
            if let Err(e) = also(&mut txn.inner, olds.len() as u64) {
                self.rollback_owned(txn);
                return Err(e);
            }
            let _latches = self.entity_latches_for(is_node, ids);
            match self.commit_owned(txn) {
                Ok(()) => return Ok(olds),
                Err(GraphError::TxnConflict) => {
                    counted!("columns.backfill batches run again after losing to a write");
                }
                Err(e) => return Err(e),
            }
        }
        // The column is left as it is — still withheld by the catalogue —
        // for the next run to finish.
        Err(GraphError::TxnConflict)
    }

    /// The backfill found nothing left to rewrite: `property`'s installed
    /// state is [`ColumnPhase::Active`] from here, so `SEARCH` answers from
    /// its blind index — if the column installed is still `seen`, the one
    /// the backfill rewrote: the same mode, under the same column key
    /// however rotated. One installed meanwhile under another key, after a
    /// shred, has a backfill of its own to finish first. The same write
    /// rules, so no epoch moves; a concurrent install wins, and installs the
    /// catalogue's own word.
    fn mark_active(&self, property: &str, seen: &ColumnDef) {
        let same = |d: &ColumnDef| {
            d.state == ColumnPhase::Pending && d.mode == seen.mode && d.keys.first() == seen.keys.first()
        };
        self.columns.rcu(|old| {
            let mut catalog = old.catalog.clone();
            let mut by_token = old.by_token.clone();
            for d in catalog.columns.get_mut(property).into_iter().chain(
                by_token.values_mut().filter(|(n, _)| n == property).map(|(_, d)| d),
            ) {
                if same(d) {
                    d.state = ColumnPhase::Active;
                }
            }
            Arc::new(ColumnState {
                catalog,
                by_token,
                names: old.names.clone(),
            })
        });
    }

    /// Delete every blind-index row of `properties` — shredded: their column
    /// key is destroyed, and the rows would still say which entities share a
    /// value — and commit that with `also`, the caller's own writes into the
    /// same store transaction (the security catalogue's), so both land or
    /// neither does (remediation plan H13). Run once the shredded state is
    /// installed and [`Graph::settle_column_writers`] has returned, so no
    /// write can add a row after the scan. Returns the rows deleted.
    pub fn shred_blind_rows_with(
        &self,
        properties: &[String],
        also: &mut dyn FnMut(&mut engram_store::Transaction) -> Result<(), GraphError>,
    ) -> Result<u64, GraphError> {
        if self.in_txn() {
            return Err(GraphError::Txn("a shred commits outside any transaction".into()));
        }
        let prefix = self.blind_prefix();
        // Asked on every way out once owed, a shred whose commit failed or
        // lost every attempt included: an attempt's delete may have landed
        // as its commit failed, and what lands needs the purge (ledger
        // L-1863).
        let mut owed: Option<engram_store::OwedPurge> = None;
        for _ in 0..BACKFILL_ATTEMPTS {
            let txn = self.open_txn();
            let (mut txn, n) = self.with_txn(txn, || {
                let mut n = 0u64;
                for p in properties {
                    let Some(t) = self.token_peek("prop:", &self.props, p) else {
                        continue;
                    };
                    for body in self.bodies_with_overlay(&prefix, &t.to_be_bytes()) {
                        self.store_delete_w(&prefix, &body);
                        n += 1;
                    }
                }
                n
            });
            if let Err(e) = also(&mut txn.inner) {
                self.rollback_owned(txn);
                return Err(e);
            }
            // Owed before the delete commits: once it has, a start finds no
            // blind row left to delete, and nothing asks for the purge again
            // (the follow-up L-844).
            if n > 0 {
                owed.get_or_insert_with(|| self.store.owe_history_purge_of(self.realm(), self.namespace()))
                    .record_again();
            }
            match self.commit_owned(txn) {
                Ok(()) => {
                    sometimes!("columns.a shredded property's blind rows were deleted with its catalogue row", n > 0);
                    counted!("columns.blind index rows shredded");
                    // A blind row's tag is in its key, which is never
                    // sealed: until a compaction retires the deleted rows'
                    // versions, the equality classes the destroyed key drew
                    // stay readable in the files. Purged with the history.
                    match owed.take() {
                        Some(owed) => owed.ask(),
                        None => self.store.request_history_purge_of(self.realm(), self.namespace()),
                    }
                    return Ok(n);
                }
                Err(GraphError::TxnConflict) => {}
                Err(e) => return Err(e),
            }
        }
        Err(GraphError::TxnConflict)
    }
}

/// How a rewrite turns one stored value into its new form, handed the rule
/// its batch checked (`Graph::rewrite_batch`).
type RewriteStep<'a> = dyn FnMut(Row, &[u8], Option<&ColumnDef>) -> Result<Rewrite, GraphError> + 'a;

/// What a caller commits with each batch of a rewrite, in the batch's own
/// store transaction: handed it, and how many values the rewrite will have
/// rewritten once the batch commits ([`Graph::reseal_existing`]). Called once
/// per attempt, so it writes what that count says rather than counting.
pub type BatchWrites<'a> = dyn FnMut(&mut engram_store::Transaction, u64) -> Result<(), GraphError> + 'a;

/// What a backfill does to one stored value.
enum Rewrite {
    /// Nothing: it is already as wanted, or cannot be opened.
    Keep,
    /// This stored form instead.
    To(Vec<u8>),
    /// Deleted: a shredded property's value in the clear.
    Remove,
}

// ─── Before a statement runs: shapes, rights, taint, and the SEARCH rewrite ─

/// How many values a session's `SEARCH` may look up through the blind index
/// in one statement, the statements it nests and the other namespaces it
/// reads included (remediation plan M24). Each value is a membership test
/// against the column — which rows hold it — so an unbounded list would test
/// a dictionary in one statement. A session holding `DECRYPT` compares values
/// it may read, and is not held to it.
const SEARCH_VALUES_PER_STATEMENT: u64 = 64;

/// An encrypted property a value is computed from (remediation plan M24):
/// the namespace of the graph that holds it — the statement's own, or one the
/// statement reads — and its token in that graph's dictionary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Col {
    ns: u32,
    token: u32,
}

/// Another graph's encrypted properties, as the statement's session holds
/// them there: a namespace the statement reads, or — while a body read from
/// one is looked at — the statement's own graph, whose values the body was
/// handed.
#[derive(Clone)]
struct Space {
    /// The graph, for a namespace whose body the check looks at.
    graph: Option<Arc<Graph>>,
    state: Arc<ColumnState>,
    decrypt: BTreeSet<u32>,
    search: BTreeSet<u32>,
}

impl Space {
    /// `graph`'s columns under `grants`, as its column reader takes them
    /// (`Graph::with_columns_in`): `DECRYPT` implies `SEARCH`.
    fn of(graph: Arc<Graph>, grants: &ColumnGrants) -> Space {
        let state = graph.columns.load_full();
        let held = |pick: &dyn Fn(&String) -> bool| -> BTreeSet<u32> {
            state.by_token.iter().filter(|(_, (n, _))| pick(n)).map(|(t, _)| *t).collect()
        };
        let decrypt = held(&|n| grants.decrypt.contains(n));
        let search = held(&|n| grants.decrypt.contains(n) || grants.search.contains(n));
        Space {
            graph: Some(graph),
            state,
            decrypt,
            search,
        }
    }

    /// The token of `key`, when it is one of these encrypted properties.
    fn token(&self, key: &str) -> Option<u32> {
        self.state.by_token.iter().find(|(_, (n, _))| n == key).map(|(t, _)| *t)
    }
}

/// Whether the column check holds a federated statement to every namespace
/// of its view, and copies their spaces for each body read from one, as it
/// did before it held one to the namespaces it reads: the arm a same-binary
/// A/B measures the change by (`federation_read_cost`). Off but in that
/// measurement.
static EVERY_SOURCE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Hold every federated statement's column check to every namespace of its
/// view, copying them for each body read from one (`true`), or to the
/// namespaces it reads, shared (`false`, the default). For a measurement's
/// arms only: it is process-wide.
#[doc(hidden)]
pub fn set_federated_check_holds_every_source(on: bool) {
    EVERY_SOURCE.store(on, Ordering::Relaxed);
}

/// See [`set_federated_check_holds_every_source`].
pub(crate) fn federated_check_holds_every_source() -> bool {
    EVERY_SOURCE.load(Ordering::Relaxed)
}

/// The other graphs a check resolves a value's encrypted properties against:
/// the namespaces the statement reads, shared by every check of the
/// statement; and, while a body read from one of them is looked at, that
/// namespace left out and the statement's own graph put in, as a layer over
/// the shared map. Each body's look copied the whole map to make that
/// change, so a statement's checks grew with its view's width once per body
/// (the R3 close's RP11 measurement).
#[derive(Clone)]
struct Spaces {
    shared: Arc<BTreeMap<u32, Space>>,
    /// `(left out, put in, its space)`.
    layer: Option<(u32, u32, Arc<Space>)>,
}

impl Spaces {
    fn of(spaces: BTreeMap<u32, Space>) -> Spaces {
        Spaces { shared: Arc::new(spaces), layer: None }
    }

    fn get(&self, ns: u32) -> Option<&Space> {
        if let Some((gone, own, sp)) = &self.layer {
            if ns == *own {
                return Some(sp);
            }
            if ns == *gone {
                return None;
            }
        }
        self.shared.get(&ns)
    }

    fn iter(&self) -> impl Iterator<Item = (u32, &Space)> {
        let (gone, own) = match &self.layer {
            Some((gone, own, sp)) => (Some(*gone), Some((*own, &**sp))),
            None => (None, None),
        };
        self.shared
            .iter()
            .filter(move |(ns, _)| Some(**ns) != gone && own.is_none_or(|(o, _)| o != **ns))
            .map(|(ns, sp)| (*ns, sp))
            .chain(own)
    }

    /// These, as a body read from namespace `from` sees them: `from` left
    /// out, and the statement's own graph `here` put in as `own`.
    fn reading(&self, from: u32, here: u32, own: Space) -> Spaces {
        if self.layer.is_none() && !federated_check_holds_every_source() {
            return Spaces { shared: Arc::clone(&self.shared), layer: Some((from, here, Arc::new(own))) };
        }
        let mut all: BTreeMap<u32, Space> = self.iter().map(|(ns, sp)| (ns, sp.clone())).collect();
        all.remove(&from);
        all.insert(here, own);
        Spaces::of(all)
    }
}

/// What the checker knows a value may hold (remediation plan M24).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Holds {
    /// A node: a pattern's variable, or one carried on by name.
    Node,
    /// A relationship, likewise: one, not a variable-length hop's list.
    Rel,
    /// No node or relationship at any depth: a literal, a property's value,
    /// a parameter that holds none. A property read off it is the value's
    /// own entry, never the graph's.
    Value,
    /// Anything else. It may hold a node or relationship, so a property read
    /// off it is a read of the graph's: the checker cannot tell it is not,
    /// and refuses where it would otherwise be read as missing.
    Unknown,
}

impl Holds {
    /// What a value that is one of two kinds is.
    fn or(self, other: Holds) -> Holds {
        if self == other { self } else { Holds::Unknown }
    }

    /// What an element of a list of this kind is.
    fn element(self) -> Holds {
        if self == Holds::Value { Holds::Value } else { Holds::Unknown }
    }

    /// What a property or entry read off a value of this kind is: a node's
    /// property holds no entity, and nor does a value's entry.
    fn entry(self) -> Holds {
        if self == Holds::Unknown { Holds::Unknown } else { Holds::Value }
    }
}

/// What the checker knows of an expression's value (remediation plan M24):
/// its kind; its taint — the encrypted properties it is computed from, so
/// that a use of it is checked as a use of each of them; for a map whose
/// entries it knows, each entry's own, every entry it does not list holding a
/// plain value; whether it is a property's value as stored; and, for a node
/// or relationship, the properties of it an equality holds equal to a value
/// computed from an encrypted property.
#[derive(Debug, Clone)]
struct Flow {
    kind: Holds,
    taint: BTreeSet<Col>,
    /// Shared, not copied, with every value that is this one: a map that holds
    /// one value twice holds one description of it.
    entries: Option<Arc<BTreeMap<String, Flow>>>,
    /// The value is a property's stored value as read, nothing computed from
    /// it: whether it is null says only whether its row has the property —
    /// record structure, which both modes answer. Whether a value computed
    /// from one is null says something of the value.
    stored: bool,
    /// The properties of the node or relationship it may be that an equality
    /// holds equal to a value computed from an encrypted property, by name,
    /// each with what that value is computed from (C2.1, after the R3 review
    /// of M24): after `WHERE m.copy = n.score`, `m.copy` IS the score, so a
    /// read of it is computed from the score. They follow the entity wherever
    /// the statement takes it — an alias, a list, a map — not the property's
    /// name, so `copy` read off another node is its own.
    pins: BTreeMap<String, BTreeSet<Col>>,
    /// The properties, by name, of a node or relationship that it is the
    /// value of, or is computed from (the review of M24/after): `m.copy`
    /// under an alias, as an entry of a map, an element of a list. A
    /// comparison that holds it equal to a value computed from an encrypted
    /// property holds each of them equal to that value on every node and
    /// relationship in scope: which one it was read off is not followed, so
    /// this fails closed.
    read_as: BTreeSet<String>,
}

impl Flow {
    fn of(kind: Holds) -> Flow {
        Flow { kind, taint: BTreeSet::new(), entries: None, stored: false, pins: BTreeMap::new(), read_as: BTreeSet::new() }
    }

    /// A property's stored value, read from encrypted property `taint`.
    fn stored(taint: BTreeSet<Col>) -> Flow {
        Flow { taint, stored: true, ..Flow::of(Holds::Value) }
    }

    /// An element of a list `self` describes: it may be any entity the list
    /// holds, with what is held of each.
    fn element(&self) -> Flow {
        Flow {
            kind: self.kind.element(),
            taint: self.taint.clone(),
            entries: None,
            stored: false,
            pins: self.pins.clone(),
            read_as: self.read_as.clone(),
        }
    }

    /// A value computed from all of `parts`: tainted by each, and a value
    /// only if each is one. A list of entities holds each, with what is held
    /// of it.
    fn of_parts<'f>(parts: impl IntoIterator<Item = &'f Flow>) -> Flow {
        let mut out = Flow::of(Holds::Value);
        for p in parts {
            if p.kind != Holds::Value {
                out.kind = Holds::Unknown;
            }
            out.taint.extend(&p.taint);
            out.pin_all(&p.pins);
            out.read_as.extend(p.read_as.iter().cloned());
        }
        out
    }

    /// A map of `entries`: computed from all of them, each known.
    fn map(entries: BTreeMap<String, Flow>) -> Flow {
        let of = Flow::of_parts(entries.values());
        Flow { entries: Some(Arc::new(entries)), ..of }
    }

    /// Hold `pins` of it as well as its own.
    fn pin_all(&mut self, pins: &BTreeMap<String, BTreeSet<Col>>) {
        for (k, t) in pins {
            self.pins.entry(k.clone()).or_default().extend(t);
        }
    }

    /// A scalar computed from `parts`: tainted by each, and never an entity.
    fn scalar<'f>(parts: impl IntoIterator<Item = &'f Flow>) -> Flow {
        Flow { kind: Holds::Value, ..Flow::of_parts(parts) }
    }

    /// A value that is one of `self` and `other`.
    fn or(mut self, other: Flow) -> Flow {
        self.kind = self.kind.or(other.kind);
        self.taint.extend(other.taint);
        self.entries = None;
        self.stored = self.stored && other.stored;
        self.pin_all(&other.pins);
        self.read_as.extend(other.read_as);
        self
    }

    /// `self`, chosen or kept by a value computed from `by` — a filter, a
    /// `WHEN`, the rows a subquery made: what it is says something of what
    /// chose it, so it is computed from that too.
    fn decided_by(mut self, by: impl IntoIterator<Item = Col>) -> Flow {
        let mut by = by.into_iter().peekable();
        if by.peek().is_some() {
            self.taint.extend(by);
            self.entries = None;
            self.stored = false;
        }
        self
    }

    /// Whether a test of it for null asks only whether a row has a
    /// property.
    fn presence(&self) -> bool {
        self.stored || self.taint.is_empty()
    }
}

/// `f` as a column of an arm read from another namespace: a node or
/// relationship it holds is that namespace's, a peer here, never one of this
/// graph's.
///
/// Each entry is a step ([`Steps`]): a description shared by two entries is
/// walked for each. Past the bound no entry is known, and the statement is
/// refused where its check ends.
fn peer(f: Flow, steps: &Steps) -> Flow {
    let known = |m: &BTreeMap<String, Flow>| -> Option<Arc<BTreeMap<String, Flow>>> {
        let mut out = BTreeMap::new();
        for (k, e) in m {
            steps.step().ok()?;
            out.insert(k.clone(), peer(e.clone(), steps));
        }
        Some(Arc::new(out))
    };
    Flow {
        kind: if f.kind == Holds::Value { Holds::Value } else { Holds::Unknown },
        entries: f.entries.as_deref().and_then(known),
        ..f
    }
}

/// The steps a statement's check may take beside one for each byte the
/// parsed statement holds ([`Steps`]).
const STEPS_AT_LEAST: u64 = 4_000_000;

/// How many steps pass between two looks at the statement's flag.
const STEPS_A_LOOK: u64 = 1024;

/// How far the check of one statement has gone, and may go: a step for each
/// expression it describes, and as many as it copies for what it copies.
///
/// What a filter holds equal is learned by walking it before it is checked,
/// and what a `reduce` carries by walking its step twice, so a statement that
/// nests them is walked more than once a level. The work is held to a
/// multiple of the statement's own size and a floor no ordinary statement
/// comes near. FAIL CLOSED: past the bound every description fails, one that
/// a look ahead would pass over too, and [`Steps::ended`] refuses the
/// statement whatever the walk made of it. Nothing under the bound is
/// answered or refused otherwise than without one.
struct Steps {
    most: u64,
    used: std::cell::Cell<u64>,
    /// The count at the last look at the statement's flag, and whether it was
    /// set: carried to the end, past the looks ahead that pass over it.
    looked: std::cell::Cell<u64>,
    stopped: std::cell::Cell<bool>,
}

impl Steps {
    fn of(query: &Query) -> std::rc::Rc<Steps> {
        let bytes = engram_cypher::StatementCache::query_bytes(query) as u64;
        #[cfg(test)]
        let most = STEPS_MOST_FOR_TEST.with(std::cell::Cell::get).unwrap_or(STEPS_AT_LEAST.saturating_add(bytes));
        #[cfg(not(test))]
        let most = STEPS_AT_LEAST.saturating_add(bytes);
        std::rc::Rc::new(Steps {
            most,
            used: std::cell::Cell::new(0),
            looked: std::cell::Cell::new(0),
            stopped: std::cell::Cell::new(false),
        })
    }

    /// Count `n` steps. The next [`Steps::step`] says whether they were too
    /// many.
    fn spend(&self, n: usize) {
        self.used.set(self.used.get().saturating_add(n as u64));
    }

    /// Count the copying of `bytes`, a step for each 64.
    fn spend_a_copy(&self, bytes: usize) {
        self.spend(bytes / 64);
    }

    /// One step more, or why there is none.
    fn step(&self) -> Result<(), RunError> {
        self.spend(1);
        #[cfg(test)]
        if self.used.get() >= STOP_AT_FOR_TEST.with(std::cell::Cell::get) {
            if let Some(flag) = crate::cancel::current() {
                flag.store(true, Ordering::Release);
            }
        }
        if self.used.get() - self.looked.get() >= STEPS_A_LOOK {
            self.looked.set(self.used.get());
            if crate::cancel::cancel_requested() {
                self.stopped.set(true);
            }
        }
        self.ended()
    }

    /// Whether the check went as far as the statement asked.
    fn ended(&self) -> Result<(), RunError> {
        if self.stopped.get() {
            return Err(RunError::Cancelled);
        }
        if self.used.get() > self.most {
            counted!("columns.steps asked past the bound of a statement's check");
            return Err(RunError::Semantic(
                "the statement is refused: this graph holds encrypted properties, and the subqueries, filters or \
                 reduces the statement nests in one another take more steps to check for them than one statement may. \
                 Nest fewer of them."
                    .into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
thread_local! {
    /// The bound a test puts in the place of a statement's own.
    static STEPS_MOST_FOR_TEST: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
    /// The step from which a test has the statement's flag set.
    static STOP_AT_FOR_TEST: std::cell::Cell<u64> = const { std::cell::Cell::new(u64::MAX) };
    /// The steps the last check on this thread took.
    static STEPS_USED_FOR_TEST: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Functions whose result holds no node or relationship, whatever they are
/// handed. A function named in neither list may return one.
const ENTITY_FREE_FNS: &[&str] = &[
    "abs", "acos", "apoc.coll.avg", "apoc.coll.contains", "apoc.coll.indexof", "apoc.coll.sum", "apoc.convert.fromjsonlist", "apoc.convert.fromjsonmap", "apoc.convert.tojson", "apoc.date.format", "apoc.date.parse", "apoc.number.format", "apoc.text.capitalize", "apoc.text.clean", "apoc.text.join",
    "apoc.text.regexgroups", "apoc.text.replace", "apoc.text.split", "apoc.util.sha256", "asin", "atan", "atan2",
    "avg", "ceil", "cos", "cot", "count", "date", "datetime", "degrees", "duration", "e", "elementid", "exists", "exp",
    "floor", "haversin", "id", "isempty", "keys", "labels", "left", "length", "localdatetime", "localtime", "log", "log10",
    "ltrim", "percentilecont", "percentiledisc", "pi", "point", "point.distance", "point.withinbbox", "radians", "rand", "randomuuid",
    "range", "replace", "right", "round", "rtrim",
    "sign", "sin", "size", "split", "sqrt", "stdev", "stdevp", "substring", "sum", "tan", "time", "timestamp",
    "toboolean", "tobooleanornull", "tofloat", "tofloatornull", "tointeger", "tointegerornull", "tolower", "tostring",
    "tostringornull", "toupper", "trim", "type", "valuetype",
    "btrim", "char_length", "character_length", "cosh", "coth", "engram.Trim", "isnan", "sinh", "tanh", "tobooleanlist",
    "tostringlist",
    // A type predicate, `x IS :: T` (ledger L-2359): a boolean.
    "__type_predicate",
    "normalize",
    // `x IS NORMALIZED`: a boolean too.
    "__is_normalized",
];

/// Functions whose result holds an entity only where what they are handed
/// does: an element, a sublist, the first non-null.
const CARRYING_FNS: &[&str] = &[
    // `apoc.any.properties(x, keys)`: entries of a map.
    "__only_entries",
    "engram.Concat", "apoc.coll.flatten", "apoc.coll.frequencies", "apoc.coll.intersection", "apoc.coll.max", "apoc.coll.min",
    "apoc.coll.pairs", "apoc.coll.sort", "apoc.coll.subtract", "apoc.coll.toset", "apoc.coll.union", "apoc.coll.zip",
    "apoc.map.fromlists", "apoc.map.frompairs", "apoc.map.groupby", "apoc.map.merge", "apoc.map.mergelist", "apoc.map.removekey",
    "apoc.map.removekeys", "apoc.map.setkey", "apoc.map.submap", "apoc.map.values", "coalesce", "collect", "head", "last",
    "max", "min", "reverse", "tail",
];

/// Functions that order their argument's values: `MIN`, `MAX`, a
/// percentile, and the list forms of them.
const ORDERING_FNS: &[&str] = &["apoc.coll.max", "apoc.coll.min", "apoc.coll.sort", "max", "min", "percentilecont", "percentiledisc"];

/// Functions that tell their first argument's values apart, keeping one of
/// each, as `DISTINCT` does: a map keeps one entry of a name.
const DEDUPLICATING_FNS: &[&str] = &["apoc.coll.toset", "apoc.map.fromlists"];

/// Functions that tell the values of EVERY argument apart, one argument's
/// from another's among them: a set of two lists, a search for a value in a
/// list, and a map whose entries are named by a value beside it.
const COMPARING_FNS: &[&str] = &[
    "apoc.coll.contains", "apoc.coll.frequencies", "apoc.coll.indexof", "apoc.coll.intersection", "apoc.coll.subtract",
    "apoc.coll.union", "apoc.map.frompairs", "apoc.map.groupby",
];

/// Functions whose SECOND argument is a pattern searched for in the first: a
/// use of it as `=~` makes of its right side, which no mode answers. So no
/// encrypted value is compiled, or told in the refusal of one that does not
/// compile.
const PATTERN_FNS: &[&str] = &["apoc.text.regexgroups", "apoc.text.replace", "apoc.text.split"];

/// The configuration keys that name a property a call WRITES its answer
/// into, not one it reads: an algorithm's `writeProperty`. Every other key a
/// [`engram_proc::PropertyReads::ConfigKeys`] entry declares names a property
/// the call reads and computes over — an algorithm's weight, a rerank's token
/// matrices.
const WRITTEN_CONFIG_KEYS: &[&str] = &["writeProperty"];

/// Whether a call reads the property its configuration names as `key`, and
/// does not only write it.
pub(crate) fn config_key_reads(key: &str) -> bool {
    !WRITTEN_CONFIG_KEYS.contains(&key)
}

/// The argument a search is asked for, and ranks what it answers by: a query
/// vector, a query text, a hybrid search's specification.
const QUERY_ARGS: &[&str] = &["query", "queryString", "spec"];

/// The procedures whose `options` hold an in-index filter: `filter` (a list
/// of `[property, operator, value]`, or a map of property to value) and, for
/// a vector search, `anyOf` (a list of such filters).
const SEARCH_FILTER_PROCEDURES: &[&str] = &["engram.sparse.search", "engram.vector.search"];

/// The refusal of a call whose configuration names encrypted property `p`,
/// as `key`, for it to read (remediation plan M24; the security review's
/// F198): it orders and compares what it computes from the property's values
/// — a shortest path sorts sums of its weights, a rerank keeps the best of its
/// scores — so what it answers is an order over the property, which no mode
/// answers, to any session.
fn config_read_refusal(display: &str, key: &str, p: &str, def: &ColumnDef) -> RunError {
    sometimes!("columns.a shape the column's mode does not answer was refused", true);
    let why = def.mode.permits(Shape::OrderBy).err().map(|r| r.explain(p)).unwrap_or_default();
    RunError::Semantic(format!(
        "`{display}` names the encrypted property `{p}` in its configuration, as `{key}`, and is refused to every \
         session: it orders and compares what it computes from the property's values, so what it answers is an order \
         over the property. {why}"
    ))
}

/// The refusal of a call whose configuration names encrypted property `p`,
/// as `key`, to a session that may not open it: it holds no `DECRYPT` on it,
/// or — `shredded` — its column key was destroyed (remediation plan H13).
pub(crate) fn config_read_withheld(display: &str, key: &str, p: &str, shredded: bool) -> RunError {
    let why = if shredded {
        "its column key was destroyed, so its values open for no one"
    } else {
        "this session holds no DECRYPT on it"
    };
    RunError::Forbidden(format!(
        "`{display}` names the encrypted property `{p}` in its configuration, as `{key}`, and is refused: {why}"
    ))
}

/// [`config_read_refusal`] for a call about to run, if its configuration
/// names `p` as `key` for it to read and `p` is encrypted (`access::hold_call`).
/// The statement's check refused every configuration it could read before
/// the statement ran; this is the one the statement computed as it ran.
pub(crate) fn config_read_refused(graph: &Graph, display: &str, key: &str, p: &str) -> Option<RunError> {
    if WRITTEN_CONFIG_KEYS.contains(&key) {
        return None;
    }
    let state = graph.columns.load();
    let def = state.catalog.columns.get(p)?;
    (def.state != ColumnPhase::Shredded).then(|| config_read_refusal(display, key, p, def))
}

/// The variables a `CALL` subquery imports from the clauses before it, of
/// those `outer` binds: its scope's list, every one under `*`, or — with no
/// list — the bare variables each arm's leading `WITH` names.
fn imported(q: &Query, imports: &[String], outer: &BTreeMap<String, Flow>) -> Vec<String> {
    if imports.iter().any(|n| n == "*") {
        return outer.keys().cloned().collect();
    }
    if !imports.is_empty() {
        return imports.iter().filter(|n| outer.contains_key(*n)).cloned().collect();
    }
    let arms: Vec<&SingleQuery> = match q {
        Query::Single(s) => vec![s],
        Query::Union { arms, .. } => arms.iter().collect(),
    };
    arms.iter()
        .filter_map(|a| match a.clauses.first() {
            Some(Clause::With { proj, .. }) => Some(proj),
            _ => None,
        })
        .flat_map(|proj| {
            proj.items.iter().filter_map(|it| match (&it.expr, &it.alias) {
                (Expr::Var(v), None) => Some(v.clone()),
                (Expr::Var(v), Some(a)) if a == v => Some(v.clone()),
                _ => None,
            })
        })
        .filter(|n| outer.contains_key(n))
        .collect()
}

/// Whether procedure `name` reads the graph's properties itself, whatever it
/// is handed — an export, a change feed — and so yields them decrypted to a
/// session holding `DECRYPT`.
fn reads_every_property(name: &str) -> bool {
    engram_proc::lookup(name).is_some_and(|s| {
        matches!(s.properties, engram_proc::PropertyReads::WholeGraph | engram_proc::PropertyReads::AsReturned)
    })
}

/// Whether column `column` of procedure `name` yields a map, or a value of
/// any kind.
fn yields_a_map(name: &str, column: &str) -> bool {
    engram_proc::lookup(name).is_some_and(|s| {
        s.outputs
            .iter()
            .any(|c| c.name == column && matches!(c.ty, engram_proc::ProcType::Map | engram_proc::ProcType::Any))
    })
}

/// What an arm of a query hands on: the names its last `RETURN` binds, and
/// the encrypted properties which rows it made, and how many, is computed
/// from.
type Handed = (BTreeMap<String, Flow>, BTreeSet<Col>);

struct Checker<'a> {
    graph: &'a Graph,
    state: &'a Arc<ColumnState>,
    by_name: BTreeMap<&'a str, (u32, &'a ColumnDef)>,
    decrypt: BTreeSet<u32>,
    search: BTreeSet<u32>,
    /// This graph's namespace: the taint of its own columns.
    here: u32,
    /// Every other graph whose columns a value here may be computed from:
    /// the namespaces the statement reads, and — while a body read from one
    /// is looked at — the statement's own graph.
    spaces: Spaces,
    /// Whether a value the checker cannot type may be a node or relationship
    /// one of `spaces` returned: in the statement's own graph, yes; inside a
    /// body read from another namespace, which reads no third, never.
    peers: bool,
    params: &'a mut BTreeMap<String, Value>,
    /// What each parameter is, when the statement around this one says: a
    /// nested statement's parameters, as the statement that runs it computes
    /// them. A parameter it does not name is `param_rest`, when the statement
    /// around hands a map the checker cannot see into; otherwise it is read
    /// off its value.
    param_flows: BTreeMap<String, Flow>,
    param_rest: Option<Flow>,
    /// What each parameter's value holds, read once.
    param_kinds: BTreeMap<String, Holds>,
    vars: BTreeMap<String, Flow>,
    rewrites: usize,
    /// The statement's reader, which counts the values its `SEARCH` looks up
    /// (nested statements share it).
    reader: Option<Arc<ColumnReader>>,
    /// A look ahead, made while checking the statement around: at a
    /// statement `engram.snapshot.run` will run, or at a body read from
    /// another namespace. It rewrites nothing and looks nothing up, since
    /// what it looks at is checked again, in full, when it runs.
    dry: bool,
    /// Looking ahead at a statement `engram.snapshot.run` runs, which may not
    /// call it again.
    in_run: bool,
    /// The encrypted properties which rows the clauses so far keep, and how
    /// many, is computed from: a filter's, the list an `UNWIND` takes apart,
    /// a procedure's arguments, the keys a `DISTINCT` or a grouping tells
    /// apart. An aggregate over the rows, and a subquery's answer about them,
    /// is computed from these too.
    rows: BTreeSet<Col>,
    /// The properties the statement has written so far a value computed from
    /// an encrypted property into — `SET`, a `CREATE` or `MERGE` map — by
    /// name, each with what the value was computed from (C2.1). Read later in
    /// the statement off any node or relationship, the property may be that
    /// value: the entity written, or another variable bound to it.
    written: BTreeMap<String, BTreeSet<Col>>,
    /// What each variable name has been held equal to anywhere in the
    /// statement — its own value, and properties of it — so that a `CALL`
    /// subquery's equalities hold the variables it imports after it: its
    /// rows are the ones they kept.
    pinned: BTreeMap<String, Flow>,
    /// How many times a comparison has held something new equal: the look
    /// ahead ([`Checker::pin_ahead`]) walks a clause's filters again until a
    /// walk adds nothing.
    learned: usize,
    /// Walking a filter that keeps rows — a `WHERE` and every filter inside
    /// it — whose comparisons hold equal what they compare in the clauses
    /// after it. One that only computes a value, a `CASE` in a `RETURN`,
    /// holds nothing.
    keeping: bool,
    /// How far the whole check has gone: one count for the statement, the
    /// looks ahead at what it runs or reads elsewhere among it.
    steps: std::rc::Rc<Steps>,
}

/// The `WHERE` parts of a conjunction, taken apart in order. A list of
/// work, not a recursion: a chain is as long as the statement wrote it.
fn flatten_and(e: Expr, out: &mut Vec<Expr>) {
    let mut pending = vec![e];
    while let Some(e) = pending.pop() {
        match e {
            Expr::And(a, b) => {
                pending.push(*b);
                pending.push(*a);
            }
            other => out.push(other),
        }
    }
}

/// The conjuncts put back together as the parser joins a chain — shallow
/// however many there are (`Expr::join`).
fn join_and(parts: Vec<Expr>) -> Option<Expr> {
    Expr::join(parts, Expr::And)
}

/// What an equality can hold equal to a value: a variable — `x`, or the
/// entity `id(x)` and `elementId(x)` name — or a property of one, `x.p` or
/// `x['p']`.
fn held(e: &Expr) -> Option<(&str, Option<&str>)> {
    match e {
        Expr::Var(v) => Some((v, None)),
        Expr::Prop(base, k) => match base.as_ref() {
            Expr::Var(v) => Some((v, Some(k))),
            _ => None,
        },
        Expr::Index(base, k) => match (base.as_ref(), k.as_ref()) {
            (Expr::Var(v), Expr::Str(k)) => Some((v, Some(k))),
            _ => None,
        },
        Expr::Call { name, args, distinct: false, star: false } if matches!(name.as_str(), "id" | "elementid") => {
            match args.as_slice() {
                [Expr::Var(v)] => Some((v, None)),
                _ => None,
            }
        }
        _ => None,
    }
}

/// The variable names `e` mentions anywhere, the patterns and subqueries
/// inside it included — over-approximately: a name a comprehension or a
/// pattern binds for itself is listed too. `false` when it holds a subquery
/// written as a whole query, whose names this does not read.
fn names_in(e: &Expr, out: &mut BTreeSet<String>) -> bool {
    match e {
        Expr::Var(v) => {
            out.insert(v.clone());
            true
        }
        Expr::PatternPredicate(p) => path_names(p, out),
        Expr::PatternComp { path, filter, map } => {
            path_names(path, out) && filter.as_ref().is_none_or(|f| names_in(f, out)) && names_in(map, out)
        }
        Expr::ExistsSub(body) | Expr::CountSub(body) => match body.as_ref() {
            engram_cypher::stmt::SubqueryBody::Pattern { pattern, where_, bare: _ } => {
                pattern.paths.iter().all(|p| path_names(p, out)) && where_.as_ref().is_none_or(|w| names_in(w, out))
            }
            engram_cypher::stmt::SubqueryBody::Query(_) => false,
        },
        Expr::RowsSub(_) => false,
        Expr::ListPredicate { source, filter, .. } => names_in(source, out) && names_in(filter, out),
        Expr::HasLabels { of, .. } => names_in(of, out),
        Expr::MapProjection { of, items } => {
            let mut all = names_in(of, out);
            for it in items {
                match it {
                    MapProjectionItem::Entry(_, x) => all &= names_in(x, out),
                    MapProjectionItem::Variable(v) => {
                        out.insert(v.clone());
                    }
                    MapProjectionItem::Property(_) | MapProjectionItem::AllProperties => {}
                }
            }
            all
        }
        _ => {
            let mut all = true;
            crate::interp::for_each_child(e, &mut |c| all &= names_in(c, out));
            all
        }
    }
}

/// [`names_in`] of a path pattern: its variables, and what its property
/// maps name.
fn path_names(p: &PathPattern, out: &mut BTreeSet<String>) -> bool {
    out.extend(p.var.iter().cloned());
    let mut all = true;
    let elements = std::iter::once((&p.start.var, &p.start.props))
        .chain(p.hops.iter().flat_map(|(r, n)| [(&r.var, &r.props), (&n.var, &n.props)]));
    for (var, props) in elements {
        out.extend(var.iter().cloned());
        if let Some(m) = props {
            all &= names_in(m, out);
        }
    }
    all
}

/// The names a query's last `RETURN` binds, each as `flow` says: what an arm
/// read from a namespace no source here describes hands the clauses after
/// it. That arm is refused when it runs (`federation::run_arm`), and here its
/// columns are values the checker cannot type.
fn returned_names(arm: &SingleQuery, flow: Flow) -> BTreeMap<String, Flow> {
    let Some(Clause::Return { proj }) = arm.clauses.last() else {
        return BTreeMap::new();
    };
    proj.items.iter().enumerate().map(|(i, it)| (crate::federation::item_name(it, i), flow.clone())).collect()
}

/// Two arms' bindings, as a UNION hands them on: each name either arm's.
fn either(a: BTreeMap<String, Flow>, b: BTreeMap<String, Flow>) -> BTreeMap<String, Flow> {
    let mut out = a;
    for (k, f) in b {
        let joined = match out.remove(&k) {
            Some(o) => o.or(f),
            None => f,
        };
        out.insert(k, joined);
    }
    out
}

impl Checker<'_> {
    fn encrypted(&self, key: &str) -> Option<(u32, &ColumnDef)> {
        self.by_name.get(key).copied()
    }

    /// This graph's encrypted property `t`.
    fn col(&self, t: u32) -> Col {
        Col { ns: self.here, token: t }
    }

    /// Encrypted property `c`: its name, its rule, and whether this session
    /// may decrypt and search it where it is.
    fn column(&self, c: Col) -> Option<(&str, &ColumnDef, bool, bool)> {
        let (state, decrypt, search) = if c.ns == self.here {
            (self.state, &self.decrypt, &self.search)
        } else {
            let sp = self.spaces.get(c.ns)?;
            (&sp.state, &sp.decrypt, &sp.search)
        };
        let (name, def) = state.by_token.get(&c.token)?;
        Some((name.as_str(), def, decrypt.contains(&c.token), search.contains(&c.token)))
    }

    /// The graphs whose node or relationship a value of `kind` may be, each
    /// with its columns as this session holds them: this graph, for one that
    /// may hold an entity, and the namespaces the statement reads, for one
    /// the checker cannot type.
    fn graphs_of(&self, kind: Holds) -> Vec<(u32, &ColumnState, &BTreeSet<u32>)> {
        let mut out = Vec::new();
        if kind == Holds::Value {
            return out;
        }
        out.push((self.here, &**self.state, &self.decrypt));
        if kind == Holds::Unknown && self.peers {
            out.extend(self.spaces.iter().map(|(ns, sp)| (ns, &*sp.state, &sp.decrypt)));
        }
        out
    }

    /// The encrypted properties this session may open on what a value of
    /// `kind` may be: what a whole node or relationship turned into a value
    /// carries.
    fn openable(&self, kind: Holds) -> BTreeSet<Col> {
        let mut out = BTreeSet::new();
        for (ns, state, decrypt) in self.graphs_of(kind) {
            out.extend(
                state
                    .by_token
                    .iter()
                    .filter(|(t, (_, d))| decrypt.contains(t) && d.state != ColumnPhase::Shredded)
                    .map(|(t, _)| Col { ns, token: *t }),
            );
        }
        out
    }

    /// The map a whole node or relationship becomes (`properties(n)`,
    /// `n {.*}`): each encrypted property this session may open is an entry
    /// of its own, and every other entry is plain. Its kind stays unknown, so
    /// that one it may not open is still refused by name rather than read as
    /// missing.
    ///
    /// Of a value the checker cannot type, which may be a map rather than a
    /// node, an entry may be a node itself, listed or not. Of a value
    /// computed from an encrypted property — a map that holds one,
    /// `coalesce({copy: n.salary}, n)`, or a node one chose, `CASE WHEN
    /// n.score = 9 THEN n ELSE m END` — no entry is plain: each is computed
    /// from what the value is, so its entries are not known (the review of
    /// M24/after). Written whole, it is refused as a map whose entries
    /// cannot be followed, and an entry read off it carries what chose it.
    fn whole(&self, of: &Flow) -> Flow {
        // A value the checker cannot type may be this graph's entity or one
        // another namespace returned.
        let kind = if of.kind == Holds::Value { Holds::Node } else { of.kind };
        let open = self.openable(kind);
        let mut entries: BTreeMap<String, Flow> = BTreeMap::new();
        for c in &open {
            if let Some((name, ..)) = self.column(*c) {
                entries
                    .entry(name.to_string())
                    .or_insert_with(|| Flow { kind: kind.entry(), ..Flow::stored(BTreeSet::new()) })
                    .taint
                    .insert(*c);
            }
        }
        // And each property held equal to, or written with, a value computed
        // from one (C2.1).
        let held = self.held_of(of);
        let mut taint = of.taint.clone();
        taint.extend(open);
        taint.extend(held.values().flatten());
        for (name, t) in held {
            let e = entries.entry(name).or_insert_with(|| Flow::of(kind.entry()));
            e.taint.extend(t);
            e.stored = false;
        }
        // A shredded property opens for no one, so a value computed from it
        // was computed from nothing it held.
        let chosen = of.taint.iter().any(|c| self.column(*c).is_none_or(|(_, d, ..)| d.state != ColumnPhase::Shredded));
        let entries = (!chosen).then(|| Arc::new(entries));
        Flow { kind: Holds::Unknown, taint, entries, ..Flow::of(Holds::Unknown) }
    }

    /// The properties of what `of` may be — a node or relationship — that
    /// are held equal to a value computed from an encrypted property, or
    /// were written with one earlier in the statement (C2.1), each with what
    /// that value is computed from. Nothing written, of a value that holds
    /// no entity.
    fn held_of(&self, of: &Flow) -> BTreeMap<String, BTreeSet<Col>> {
        let mut out = of.pins.clone();
        if of.kind != Holds::Value {
            for (k, t) in &self.written {
                out.entry(k.clone()).or_default().extend(t);
            }
        }
        out
    }

    /// What parameter `p` is.
    fn param(&mut self, p: &str) -> Flow {
        if let Some(f) = self.param_flows.get(p).or(self.param_rest.as_ref()) {
            return f.clone();
        }
        let params = &*self.params;
        let kind = *self.param_kinds.entry(p.to_string()).or_insert_with(|| match params.get(p) {
            Some(v) if crate::access::entity_in(v).is_some() => Holds::Unknown,
            _ => Holds::Value,
        });
        Flow::of(kind)
    }

    /// A parameter's value, if the statement's caller handed it. In a look
    /// ahead, a parameter the statement around computed has no value yet:
    /// one computed from nothing encrypted stands in as `null` — the nested
    /// statement looks it up for real when it runs — and one computed from
    /// an encrypted property is no value the statement names.
    fn param_value(&self, p: &str) -> Option<Value> {
        if let Some(v) = self.params.get(p) {
            return Some(v.clone());
        }
        if !self.dry {
            return None;
        }
        match self.param_flows.get(p).or(self.param_rest.as_ref()) {
            Some(f) if !f.taint.is_empty() || f.kind != Holds::Value => None,
            _ => Some(Value::Null),
        }
    }

    /// A value the statement spells: a literal, a parameter, or a list of
    /// them.
    fn literal(&self, e: &Expr) -> Option<Value> {
        Some(match e {
            Expr::Null => Value::Null,
            Expr::Bool(b) => Value::Bool(*b),
            Expr::Int(i) => Value::Int(*i),
            Expr::Float(f) => Value::Float(*f),
            Expr::Str(s) => Value::Str(s.clone()),
            Expr::Param(p) => self.param_value(p)?,
            Expr::List(items) => Value::List(items.iter().map(|i| self.literal(i)).collect::<Option<Vec<_>>>()?.into()),
            _ => return None,
        })
    }

    /// The values `e` names for a lookup as `shape`: for `=`, one value — a
    /// list is one value, never a membership of its items; for `IN`, a list
    /// of them, literal or a parameter, or the one value a parameter holds
    /// that is no list, as `IN` takes it (ledger L-2644): `x.p IN $v` with
    /// `$v` 5 looks 5 up, never nothing. A null keeps no row. `None`: not
    /// values the statement names, so the blind index cannot answer.
    fn constant(&self, e: &Expr, shape: Shape) -> Option<Vec<Value>> {
        match (shape, e) {
            (Shape::In, Expr::List(items)) => items.iter().map(|i| self.literal(i)).collect(),
            (Shape::In, Expr::Param(p)) => match self.param_value(p)? {
                Value::List(l) => Some(l.to_vec()),
                Value::Null => Some(Vec::new()),
                one => Some(vec![one]),
            },
            (Shape::In, _) => None,
            _ => self.literal(e).map(|v| vec![v]),
        }
    }

    /// Check one use of this graph's encrypted property `key`.
    fn use_of(&self, key: &str, shape: Shape) -> Result<(), RunError> {
        let (t, _) = self.encrypted(key).expect("an encrypted property");
        self.use_col(self.col(t), shape)
    }

    /// Check one use of encrypted property `c`, of this graph or of a
    /// namespace the statement reads, against its rule and this session's
    /// grants where it is.
    fn use_col(&self, c: Col, shape: Shape) -> Result<(), RunError> {
        let Some((key, def, decrypt, search)) = self.column(c) else {
            // Never a column the check was not handed: refused, not passed.
            return Err(RunError::Forbidden(format!(
                "a value computed from an encrypted property of namespace {} is refused: this statement does not read that namespace",
                c.ns
            )));
        };
        // A property of another namespace says whose it is.
        let whose = if c.ns == self.here { String::new() } else { format!(" `{key}` is a property of namespace {}.", c.ns) };
        if def.state == ColumnPhase::Shredded {
            // Its values open for no one, so a read of it reads nothing, for
            // every session alike; a write would be stored in the clear.
            if matches!(shape, Shape::Set) {
                sometimes!("columns.a write to a shredded property was refused by name", true);
                return Err(RunError::Forbidden(shredded_write(key)));
            }
            return Ok(());
        }
        def.mode.permits(shape).map_err(|r| {
            sometimes!("columns.a shape the column's mode does not answer was refused", true);
            RunError::Semantic(format!("{}{whose}", r.explain(key)))
        })?;
        if matches!(shape, Shape::Set | Shape::Remove) || decrypt {
            return Ok(());
        }
        sometimes!("columns.a use of an encrypted property without DECRYPT was refused", true);
        let hint = if c.ns != self.here {
            ""
        } else if def.mode == Mode::Searchable && search && def.state == ColumnPhase::Pending {
            " SEARCH on it answers once its backfill finishes: until then its blind index does not hold every value."
        } else if def.mode == Mode::Searchable && search {
            " SEARCH answers only `n.p = value` or `n.p IN [values]` in a MATCH or WHERE, against values the statement names, for a named node or relationship."
        } else {
            ""
        };
        Err(RunError::Forbidden(format!(
            "{} on `{key}` is refused: the property is encrypted, and this session holds no DECRYPT on it.{hint}{whose}",
            shape.as_str()
        )))
    }

    /// A value `flow` describes, used as `shape`: a use of each encrypted
    /// property it is computed from (remediation plan M24). An order over
    /// `toLower(n.email)`, over an alias of it, an element of a list of it or
    /// a column a subquery returned of it, is an order over the property.
    fn used(&self, flow: &Flow, shape: Shape) -> Result<(), RunError> {
        if shape == Shape::Return {
            return Ok(());
        }
        for c in &flow.taint {
            if let Err(e) = self.use_col(*c, shape) {
                sometimes!("columns.a use of a value computed from an encrypted property was refused", true);
                return Err(e);
            }
        }
        Ok(())
    }

    /// A value `flow` describes, which `what` orders what it answers by: an
    /// order over each encrypted property it is computed from, refused to
    /// every session as an `ORDER BY` over it is, the refusal saying what
    /// ordered it.
    fn ordered_by(&self, flow: &Flow, what: &str) -> Result<(), RunError> {
        self.used(flow, Shape::OrderBy).map_err(|e| match e {
            RunError::Semantic(m) => RunError::Semantic(format!("{what}: an order over that property, refused to every session. {m}")),
            RunError::Forbidden(m) => RunError::Forbidden(format!("{what}. {m}")),
            other => other,
        })
    }

    /// A search procedure's `options` ([`SEARCH_FILTER_PROCEDURES`]): its
    /// in-index filter compares each operand with a filter column as the
    /// operator compares, so each operand is checked as that comparison of
    /// what it is computed from, as a SEARCH clause's in-index filter is (the
    /// M24/after review). They were only an argument, whose value taints what
    /// the call yields, so a filter `[['year', '>', m.salary]]` answered a
    /// range over the salary. Options the statement computes, whose filters
    /// this cannot read, are checked as a range. The flow is the one
    /// [`Checker::expr`] gives the same expression.
    fn search_options(&mut self, e: &mut Expr) -> Result<Flow, RunError> {
        let Expr::Map(kv) = e else {
            return self.unread_filter(e);
        };
        let mut entries = BTreeMap::new();
        for (k, x) in kv.iter_mut() {
            let f = match (k.as_str(), &mut *x) {
                ("filter", x) => self.search_filter(x)?,
                ("anyOf", Expr::List(items)) => {
                    let mut flows = Vec::with_capacity(items.len());
                    for item in items.iter_mut() {
                        flows.push(self.search_filter(item)?);
                    }
                    Flow::of_parts(&flows)
                }
                ("anyOf", x) => self.unread_filter(x)?,
                (_, x) => self.expr(x)?,
            };
            entries.insert(k.clone(), f);
        }
        Ok(Flow::map(entries))
    }

    /// One in-index filter of [`Checker::search_options`]: a map of property
    /// to value compares each value by equality; a list of `[property,
    /// operator, value]` compares each value as its operator does, as a range
    /// when the check cannot read the operator.
    fn search_filter(&mut self, e: &mut Expr) -> Result<Flow, RunError> {
        match e {
            Expr::Map(eqs) => {
                let mut entries = BTreeMap::new();
                for (k, x) in eqs.iter_mut() {
                    entries.insert(k.clone(), self.operand(x, Shape::Equality)?);
                }
                Ok(Flow::map(entries))
            }
            Expr::List(items) => {
                let mut flows = Vec::with_capacity(items.len());
                for item in items.iter_mut() {
                    let Expr::List(triple) = item else {
                        flows.push(self.unread_filter(item)?);
                        continue;
                    };
                    let shape = match triple.get(1) {
                        Some(Expr::Str(op)) if triple.len() == 3 => match engram_cypher::stmt::FilterOp::parse(op) {
                            Some(engram_cypher::stmt::FilterOp::Eq) => Shape::Equality,
                            Some(engram_cypher::stmt::FilterOp::In) => Shape::In,
                            _ => Shape::Range,
                        },
                        _ => Shape::Range,
                    };
                    let mut parts = Vec::with_capacity(triple.len());
                    for (j, x) in triple.iter_mut().enumerate() {
                        parts.push(if j == 2 { self.operand(x, shape)? } else { self.unread_filter(x)? });
                    }
                    flows.push(Flow::of_parts(&parts));
                }
                Ok(Flow::of_parts(&flows))
            }
            other => self.unread_filter(other),
        }
    }

    /// Part of a search's in-index filter the check cannot read as a filter:
    /// whatever it is computed from may be compared with a filter column by
    /// any operator, so it is checked as a range.
    fn unread_filter(&mut self, e: &mut Expr) -> Result<Flow, RunError> {
        let f = self.expr(e)?;
        self.used(&f, Shape::Range)?;
        Ok(f)
    }

    /// A call that orders by what it is handed (remediation plan M24; the
    /// security review's F198). A search ranks what it answers by a score
    /// computed from its query and keeps the best `k`: one whose query is
    /// computed from an encrypted property orders by the property. An
    /// algorithm orders and compares what it computes over — a projection
    /// built from rows, a source node — and may keep what it computed for a
    /// later statement, which no taint follows: one handed a value computed
    /// from an encrypted property is refused it as an order over it.
    fn ranks(&self, sig: &engram_proc::ProcedureSignature, flows: &[Flow]) -> Result<(), RunError> {
        if sig.name.starts_with("engram.algo.") {
            return self.ordered_by(
                &Flow::of_parts(flows),
                &format!(
                    "`{}` is handed a value computed from an encrypted property, and an algorithm orders and compares \
                     what it computes over",
                    sig.display
                ),
            );
        }
        use engram_proc::PropertyReads as R;
        if !matches!(sig.properties, R::IndexArg(_) | R::NamedIndexes | R::ConfigKeys(_)) {
            return Ok(());
        }
        for (arg, f) in sig.args.iter().zip(flows) {
            // The analyzer a full-text question names says which words are
            // scored, so the ranking is computed from it too.
            let analyzer = (arg.name == "options" && sig.name.contains("fulltext"))
                .then(|| f.entries.as_ref().map_or(Some(f), |known| known.get("analyzer")))
                .flatten();
            if let Some(analyzer) = analyzer {
                self.ordered_by(
                    analyzer,
                    &format!(
                        "`{}` ranks what it answers by a score computed from the `analyzer` of its `options`, which is \
                         computed from an encrypted property, and keeps the best",
                        sig.display
                    ),
                )?;
            }
            if QUERY_ARGS.contains(&arg.name) {
                self.ordered_by(
                    f,
                    &format!(
                        "`{}` ranks what it answers by a score computed from its `{}`, which is computed from an \
                         encrypted property, and keeps the best",
                        sig.display, arg.name
                    ),
                )?;
            }
        }
        Ok(())
    }

    /// The encrypted properties a call's configuration names for it to read
    /// ([`engram_proc::PropertyReads::ConfigKeys`]): an algorithm's
    /// `relationshipWeightProperty`, a rerank's `property`, as a literal or a
    /// parameter. Each is refused here: to a session holding `DECRYPT` on it,
    /// as an order over it ([`config_read_refusal`]); to one without, by name,
    /// as a read of a property it may not open ([`config_read_withheld`]).
    /// One that names a shredded property, which opens for no one, is refused
    /// where the call runs (`access::hold_call`), as is a configuration the
    /// statement computes as it runs; what the call would yield is computed
    /// from what it names.
    ///
    /// A property the statement wrote a value computed from an encrypted one
    /// into earlier holds that value, and the call reads it through the
    /// statement's own writes (the review of M24/after): one named is refused
    /// as the encrypted property it was computed from would be. Where the
    /// statement has written such a value, a configuration it computes as it
    /// runs is refused here, since the check where the call runs knows
    /// nothing of the statement's writes.
    fn config_reads(&self, sig: &engram_proc::ProcedureSignature, args: &[Expr]) -> Result<BTreeSet<Col>, RunError> {
        let mut config = crate::config_names::of_call(sig, args, &|p| self.param_value(p));
        config.keys.retain(|(key, _)| config_key_reads(key));
        // A configuration this check cannot read: what stands under a key the
        // call reads by, or the whole of it, the statement computes.
        if config.unread || config.keys.iter().any(|(_, named)| named.unread) {
            if let Some(c) = self.written.values().flatten().next() {
                return Err(self.written_config_refusal(sig.display, None, *c));
            }
        }
        let mut out = BTreeSet::new();
        for (key, named) in &config.keys {
            for p in &named.names {
                if let Some(c) = self.written.get(p).and_then(|from| from.iter().next()) {
                    return Err(self.written_config_refusal(sig.display, Some((key, p)), *c));
                }
                let Some((t, def)) = self.encrypted(p) else {
                    continue;
                };
                out.insert(self.col(t));
                if def.state == ColumnPhase::Shredded {
                    continue;
                }
                if !self.decrypt.contains(&t) {
                    sometimes!("columns.a use of an encrypted property without DECRYPT was refused", true);
                    return Err(config_read_withheld(sig.display, key, p, false));
                }
                return Err(config_read_refusal(sig.display, key, p, def));
            }
        }
        Ok(out)
    }

    /// The refusal of a call whose configuration names, as `key`, property
    /// `p` the statement wrote a value computed from encrypted property `c`
    /// into — or, `named` `None`, that the statement computes, after it
    /// wrote one: to a session holding `DECRYPT` on `c`, as an order over
    /// `c` ([`config_read_refusal`]); to one without, by name.
    fn written_config_refusal(&self, display: &str, named: Option<(&str, &str)>, c: Col) -> RunError {
        let Some((name, def, decrypt, _)) = self.column(c) else {
            return RunError::Forbidden(format!(
                "`{display}` reads a property this statement wrote a value of another namespace's encrypted property into"
            ));
        };
        let what = match named {
            Some((key, p)) => format!(
                "`{display}` names `{p}` in its configuration, as `{key}`, and this statement wrote a value computed \
                 from the encrypted property `{name}` into `{p}`"
            ),
            None => format!(
                "`{display}` is handed a configuration this statement computes, after the statement wrote a value \
                 computed from the encrypted property `{name}`, so which property it reads cannot be checked: name \
                 it as a string or a parameter"
            ),
        };
        if !decrypt {
            sometimes!("columns.a use of an encrypted property without DECRYPT was refused", true);
            return RunError::Forbidden(format!("{what}, and is refused: this session holds no DECRYPT on `{name}`"));
        }
        sometimes!("columns.a shape the column's mode does not answer was refused", true);
        let why = def.mode.permits(Shape::OrderBy).err().map(|r| r.explain(name)).unwrap_or_default();
        RunError::Semantic(format!(
            "{what}. It is refused to every session: the call orders and compares what it computes from the values it \
             reads, so what it answers is an order over `{name}`. {why}"
        ))
    }

    /// Property `key` read off a value `base` describes, as `shape`. Off a
    /// value that may be a node or relationship, an encrypted property is
    /// read from the graph, and checked: this graph's, and — off one the
    /// checker cannot type — each namespace's the statement reads, whose
    /// node it may be, against that namespace's columns and this session's
    /// grants there. Off one that provably holds none, it is the value's own
    /// entry.
    fn read(&self, base: Flow, key: &str, shape: Shape) -> Result<Flow, RunError> {
        // A property an equality holds equal to a value computed from an
        // encrypted property, or the statement wrote one into, is that value
        // (C2.1): computed from what it is computed from, and its use is
        // checked as that where it is used. So is an entry of a map whose
        // entries are known, which a filter after the map held equal to one.
        let held = self.held_of(&base).remove(key).unwrap_or_default();
        let mut out = self.read_as_stored(base, key, shape)?;
        if !held.is_empty() {
            out.taint.extend(held);
            out.entries = None;
            out.stored = false;
        }
        Ok(out)
    }

    /// [`Checker::read`] of the property as the graph stores it. Read off a
    /// node or relationship, it carries what is held of that one: an
    /// equality that holds another's property equal to it may make the other
    /// the same node or relationship (the review of M24/after). Read off a
    /// value the checker cannot type, which may be a map, it may be a node
    /// itself, whatever its name, so a property read off it is checked as
    /// the graph's.
    fn read_as_stored(&self, base: Flow, key: &str, shape: Shape) -> Result<Flow, RunError> {
        let listed = base.entries.as_ref().map(|m| m.get(key).cloned());
        let mut cols = BTreeSet::new();
        if base.kind != Holds::Value {
            if let Some((t, _)) = self.encrypted(key) {
                cols.insert(self.col(t));
            }
            if base.kind == Holds::Unknown && self.peers {
                cols.extend(self.spaces.iter().filter_map(|(ns, sp)| sp.token(key).map(|t| Col { ns, token: t })));
            }
        }
        if !cols.is_empty() {
            for c in &cols {
                self.use_col(*c, shape).inspect_err(|_| {
                    if base.kind == Holds::Unknown {
                        sometimes!("columns.a property read off a value the checker cannot type was refused", true);
                    }
                })?;
            }
            return Ok(match listed {
                // The entity's own property, as the map it became lists it.
                Some(Some(entry)) => entry,
                Some(None) => Flow { kind: base.kind.entry(), ..Flow::stored(cols) },
                None => {
                    // Off a value chosen by one computed from an encrypted
                    // property, it is no longer the property as stored.
                    let stored = base.taint.is_empty();
                    let mut taint = base.taint;
                    taint.extend(cols);
                    let read_as = BTreeSet::from([key.to_string()]);
                    Flow { kind: base.kind.entry(), taint, entries: None, stored, pins: base.pins, read_as }
                }
            });
        }
        Ok(match listed {
            Some(Some(entry)) => entry,
            // An entry the map does not list: of a value that may be a map
            // rather than a node, it may be a node itself.
            Some(None) => Flow::of(base.kind.entry()),
            None => {
                let mut read_as = base.read_as;
                if base.kind != Holds::Value {
                    read_as.insert(key.to_string());
                }
                Flow { kind: base.kind.entry(), taint: base.taint, entries: None, stored: false, pins: base.pins, read_as }
            }
        })
    }

    /// Bind `binds` for `f`, and put back what the names held before.
    fn scoped<R>(&mut self, binds: Vec<(String, Flow)>, f: impl FnOnce(&mut Self) -> Result<R, RunError>) -> Result<R, RunError> {
        let saved: Vec<(String, Option<Flow>)> = binds
            .into_iter()
            .map(|(k, v)| {
                let old = self.vars.insert(k.clone(), v);
                (k, old)
            })
            .collect();
        let out = f(self);
        for (k, old) in saved.into_iter().rev() {
            match old {
                Some(o) => {
                    self.vars.insert(k, o);
                }
                None => {
                    self.vars.remove(&k);
                }
            }
        }
        out
    }

    /// Whether an equality with `values` on `key` of variable `var` is
    /// answered from the blind index: `SEARCH` without `DECRYPT`, on a
    /// `SEARCHABLE` column whose backfill is finished — before then the index
    /// does not hold every value, and would answer short — for a known node
    /// or relationship.
    fn searchable(&self, key: &str, var: Option<&str>) -> Option<(u32, bool)> {
        let (t, def) = self.encrypted(key)?;
        if self.decrypt.contains(&t)
            || !self.search.contains(&t)
            || def.mode != Mode::Searchable
            || def.state != ColumnPhase::Active
        {
            return None;
        }
        match self.vars.get(var?)?.kind {
            Holds::Node => Some((t, true)),
            Holds::Rel => Some((t, false)),
            Holds::Value | Holds::Unknown => None,
        }
    }

    /// Count `n` more values this statement's `SEARCH` looks up, and refuse
    /// past the bound. A statement that reads another namespace counts them
    /// on its federation, across every graph it reads: each body read from
    /// one is checked, and each statement nested in one run, under a column
    /// reader of its own (the R3 review of M24). One that reads only its own
    /// graph counts them on its reader, which the statements it nests share.
    fn count_search(&self, t: u32, n: usize) -> Result<(), RunError> {
        let n = n as u64;
        let total = match (crate::federation::count_searched(n), &self.reader) {
            (Some(total), _) => total,
            (None, Some(r)) => r.searched.fetch_add(n, Ordering::Relaxed).saturating_add(n),
            (None, None) => n,
        };
        if total <= SEARCH_VALUES_PER_STATEMENT {
            return Ok(());
        }
        sometimes!("columns.a SEARCH past its bound of values per statement was refused", true);
        Err(RunError::Forbidden(format!(
            "a SEARCH on the encrypted property `{}` is refused: one statement may look up at most \
             {SEARCH_VALUES_PER_STATEMENT} values through its blind index, and this one asks for {total}. Each value \
             is a membership test against the column, and the bound keeps one statement from testing a dictionary of them.",
            self.state.by_token[&t].0
        )))
    }

    /// `id(var) IN $ids`, the ids the blind index gives for `values`.
    fn membership(&mut self, t: u32, is_node: bool, var: &str, values: &[Value]) -> Result<Expr, RunError> {
        if self.dry {
            // The nested statement is looked up when it runs.
            return Ok(Expr::Bool(true));
        }
        self.count_search(t, values.len())?;
        let def = &self.state.by_token[&t].1;
        let ids = self.graph.blind_ids(t, is_node, def, values)?;
        let name = format!("\u{0}blind{}", self.rewrites);
        self.rewrites += 1;
        self.params
            .insert(name.clone(), Value::List(ids.into_iter().map(|i| Value::Int(i as i64)).collect::<Vec<_>>().into()));
        sometimes!("columns.an equality was answered from the blind index", true);
        Ok(Expr::In(
            Box::new(Expr::Call {
                name: "id".into(),
                distinct: false,
                args: vec![Expr::Var(var.to_string())],
                star: false,
            }),
            Box::new(Expr::Param(name)),
        ))
    }

    /// A predicate at the top of a `WHERE`: its positive conjuncts may be
    /// answered from the blind index, and every other is a filter. What its
    /// comparisons hold equal is learned first, so a conjunct written before
    /// the comparison is checked with it.
    fn predicate(&mut self, e: &mut Option<Expr>) -> Result<(), RunError> {
        self.pin_ahead(&[], e.as_ref());
        self.filter_rows(e)
    }

    /// [`Checker::predicate`]'s walk, once what it holds equal is known.
    fn filter_rows(&mut self, e: &mut Option<Expr>) -> Result<(), RunError> {
        let Some(whole) = e.take() else {
            return Ok(());
        };
        let mut parts = Vec::new();
        flatten_and(whole, &mut parts);
        for part in parts.iter_mut() {
            if let Some(rewritten) = self.conjunct(part)? {
                *part = rewritten;
            } else {
                self.keep_by(part)?;
            }
        }
        *e = join_and(parts);
        Ok(())
    }

    /// `e`, used to decide which rows or elements are kept. A filter computed
    /// from an encrypted property compares its value, as an equality does: a
    /// RANDOMIZED column answers none. What it kept is computed from it.
    fn filter(&mut self, e: &mut Expr) -> Result<Flow, RunError> {
        let f = self.holding(e)?;
        self.used(&f, Shape::Equality)?;
        Ok(f)
    }

    /// A conjunct of a `WHERE`, keeping the rows it holds for: a filter, and
    /// what the rows kept are computed from — unless it is an equality the
    /// blind index could answer, whose answer is a `SEARCH`'s, for either
    /// session (the R3 review of M24). What it compares is held equal in the
    /// clauses after it ([`Checker::holding`]).
    fn keep_by(&mut self, part: &mut Expr) -> Result<(), RunError> {
        let blind = self.blind_shaped(part);
        let keeping = std::mem::replace(&mut self.keeping, true);
        let f = self.holding(part);
        self.keeping = keeping;
        let f = f?;
        self.used(&f, Shape::Equality)?;
        if !blind {
            self.rows.extend(f.taint.iter().copied());
        }
        Ok(())
    }

    /// `e`, a filter — a `WHERE`'s conjunct, a comprehension's or a list
    /// predicate's `WHERE`, a `CASE`'s `WHEN` — described as [`Checker::expr`]
    /// describes it. Inside a filter that keeps rows ([`Checker::keeping`]),
    /// what it compares is held equal in the clauses after it (C2.1; after
    /// the review of M24/after, at any depth): each variable, or
    /// property of one, inside either side of an `=`, a `<>` or an `IN` is
    /// held to be what the comparison is computed from, so `WITH n, i WHERE
    /// i = n.score` binds `i` to the score, and `WHERE m.copy = n.score`,
    /// `WHERE NOT m.copy <> n.score` and `WHERE m.copy - n.score = 0` each
    /// make `m.copy` the score. It fails closed: `<>` holds as `=` does, and
    /// each side of an `OR` as if it alone held. Any other part of the
    /// filter computed from an encrypted property holds everything inside it
    /// to that property too.
    fn holding(&mut self, e: &mut Expr) -> Result<Flow, RunError> {
        self.steps.step()?;
        Ok(match e {
            Expr::And(a, b) | Expr::Or(a, b) | Expr::Xor(a, b) => {
                let (fa, fb) = (self.holding(a)?, self.holding(b)?);
                Flow::scalar([&fa, &fb])
            }
            Expr::Not(a) => {
                let f = self.holding(a)?;
                Flow::scalar([&f])
            }
            // As `expr` describes a comparison, with what both operands are
            // held of every variable and property either names, and what the
            // other side is of each a subquery inside one names.
            Expr::Bin(BinOp::Eq | BinOp::Neq, a, b) => {
                let (fa, fb) = (self.operand(a, Shape::Equality)?, self.operand(b, Shape::Equality)?);
                let f = Flow::scalar([&fa, &fb]);
                if self.keeping {
                    self.pin(a, &f, &fb);
                    self.pin(b, &f, &fa);
                }
                f
            }
            Expr::In(a, b) => {
                let (fa, fb) = (self.operand(a, Shape::In)?, self.operand(b, Shape::In)?);
                let f = Flow::scalar([&fa, &fb]);
                if self.keeping {
                    self.pin(a, &f, &fb);
                    self.pin(b, &f, &fa);
                }
                f
            }
            // A subquery or a pattern predicate holds equal what its own
            // filters and maps compare (`own_rows`), and no more.
            Expr::ExistsSub(_) | Expr::CountSub(_) | Expr::PatternPredicate(_) => self.expr(e)?,
            _ => {
                let f = self.expr(e)?;
                if self.keeping && (!f.taint.is_empty() || !f.pins.is_empty()) {
                    self.pin(e, &f, &f);
                }
                f
            }
        })
    }

    /// Every variable, and property of one, inside `e`, held by a filter
    /// equal to a value `to` describes: a variable is that value in the
    /// clauses after it — and may be the node or relationship `to` is read
    /// off, with what is held of it — and a property of one is computed from
    /// what `to` is. One a pattern or a subquery inside `e` names is held
    /// whole to `other`, what `e` is compared with: the subquery's own answer
    /// is computed from what it reads already, and its filters hold their own
    /// (`own_rows`). One inside a subquery written as a whole query, which
    /// this does not read, is every variable bound. Whether it held anything
    /// new.
    fn pin(&mut self, e: &Expr, to: &Flow, other: &Flow) -> bool {
        if let Some((v, key)) = held(e) {
            return self.pin_to(v, key, to);
        }
        let mut new = false;
        match e {
            Expr::MapProjection { of, items } => match of.as_ref() {
                Expr::Var(v) => {
                    for it in items {
                        new |= match it {
                            MapProjectionItem::Property(k) => self.pin_to(v, Some(k), to),
                            MapProjectionItem::AllProperties => self.pin_to(v, None, to),
                            MapProjectionItem::Entry(_, x) => self.pin(x, to, other),
                            MapProjectionItem::Variable(w) => self.pin_to(w, None, to),
                        };
                    }
                }
                of => {
                    new |= self.pin(of, to, other);
                    for it in items {
                        if let MapProjectionItem::Entry(_, x) = it {
                            new |= self.pin(x, to, other);
                        }
                    }
                }
            },
            Expr::HasLabels { of, .. } => new |= self.pin(of, to, other),
            Expr::ListPredicate { source, filter, .. } => {
                new |= self.pin(source, to, other);
                new |= self.pin(filter, to, other);
            }
            Expr::PatternPredicate(_)
            | Expr::PatternComp { .. }
            | Expr::ExistsSub(_)
            | Expr::CountSub(_)
            | Expr::RowsSub(_) => {
                if other.taint.is_empty() {
                    return false;
                }
                let mut names = BTreeSet::new();
                let names: Vec<String> =
                    if names_in(e, &mut names) { names.into_iter().collect() } else { self.vars.keys().cloned().collect() };
                let whole = Flow { taint: other.taint.clone(), ..Flow::of(Holds::Value) };
                for n in names {
                    new |= self.pin_to(&n, None, &whole);
                }
            }
            _ => crate::interp::for_each_child(e, &mut |c| new |= self.pin(c, to, other)),
        }
        new
    }

    /// [`Checker::pin`] of variable `v`, or of its property `key`. A
    /// property held equal to a value read off another node or relationship
    /// may make the two the same, so it holds what is held of that one; held
    /// equal to its own column, it is nothing new. A value read as a property
    /// of some node or relationship ([`Flow::read_as`]), held equal to one
    /// computed from an encrypted property, holds that property of each one in
    /// scope equal to it too.
    fn pin_to(&mut self, v: &str, key: Option<&str>, to: &Flow) -> bool {
        let read_as: Vec<String> = match (self.vars.get(v), key) {
            (Some(f), None) => f.read_as.iter().cloned().collect(),
            (Some(f), Some(k)) => match &f.entries {
                Some(entries) => entries.get(k).map(|e| e.read_as.iter().cloned().collect()).unwrap_or_default(),
                // An entry of a map it cannot see into: any it holds.
                None if f.kind == Holds::Value => f.read_as.iter().cloned().collect(),
                None => Vec::new(),
            },
            (None, _) => Vec::new(),
        };
        let mut new = self.pin_one(v, key, to);
        if !to.taint.is_empty() && !read_as.is_empty() {
            let by = Flow { taint: to.taint.clone(), ..Flow::of(Holds::Value) };
            let entities: Vec<String> =
                self.vars.iter().filter(|(_, f)| f.kind != Holds::Value).map(|(n, _)| n.clone()).collect();
            self.steps.spend(entities.len().saturating_mul(read_as.len()));
            for w in &entities {
                for p in &read_as {
                    new |= self.pin_one(w, Some(p), &by);
                }
            }
        }
        new
    }

    /// [`Checker::pin_to`] of variable `v`, or of its property `key`, alone.
    fn pin_one(&mut self, v: &str, key: Option<&str>, to: &Flow) -> bool {
        let own = key.and_then(|k| self.encrypted(k)).map(|(t, _)| self.col(t));
        let Some(f) = self.vars.get_mut(v) else {
            return false;
        };
        let size = |f: &Flow| (f.taint.len(), f.pins.values().map(BTreeSet::len).sum::<usize>(), f.pins.len());
        let before = size(f);
        match key {
            None => {
                if !to.taint.is_empty() {
                    f.taint.extend(to.taint.iter().copied());
                    f.entries = None;
                    f.stored = false;
                }
            }
            Some(k) => {
                let from: Vec<Col> = to.taint.iter().copied().filter(|c| Some(*c) != own).collect();
                if !from.is_empty() {
                    f.pins.entry(k.to_string()).or_default().extend(from);
                }
            }
        }
        f.pin_all(&to.pins);
        let new = size(f) != before;
        if new {
            self.learned += 1;
            // Kept by name too, for a CALL subquery that imports it.
            let f = f.clone();
            let kept = self.pinned.entry(v.to_string()).or_insert_with(|| Flow::of(Holds::Unknown));
            kept.taint.extend(f.taint.iter().copied());
            kept.pin_all(&f.pins);
        }
        new
    }

    /// What a pattern element's property map entry `key: value`, matched,
    /// holds equal (C2.1): the element's property is what the value `f`
    /// describes is, and each variable and property inside the value is the
    /// element's property — of a named element or an anonymous one (the
    /// review of M24/after). Whether it held anything new.
    fn hold_entry(&mut self, var: Option<&str>, key: &str, value: &Expr, f: &Flow) -> bool {
        let mut new = false;
        let mut prop = Flow::of(Holds::Value);
        if let Some((t, _)) = self.encrypted(key) {
            prop.taint.insert(self.col(t));
        }
        match var.and_then(|v| self.vars.get(v)) {
            Some(of) => {
                prop.taint.extend(of.taint.iter().copied());
                prop.taint.extend(self.held_of(of).remove(key).unwrap_or_default());
                prop.pin_all(&of.pins);
            }
            None => prop.taint.extend(self.written.get(key).into_iter().flatten().copied()),
        }
        if let Some(v) = var {
            new |= self.pin_to(v, Some(key), f);
        }
        if !prop.taint.is_empty() || !prop.pins.is_empty() {
            new |= self.pin(value, &prop, &prop);
        }
        new
    }

    /// Learn what a clause's property maps, `paths`', and its `WHERE` hold
    /// equal before any of them is checked (C2.1): a range written before
    /// the comparison that holds its operand equal to an encrypted value is a
    /// range over that value, and a comparison holds equal what another holds
    /// equal to it. So each map entry and each conjunct is described, without
    /// rewriting or looking anything up, until a walk holds nothing new; a
    /// description that fails is checked, and refused, where the clause is.
    fn pin_ahead(&mut self, paths: &[PathPattern], where_: Option<&Expr>) {
        let mut entries: Vec<(Option<String>, String, Expr)> = Vec::new();
        for path in paths {
            let elements = std::iter::once((&path.start.var, &path.start.props))
                .chain(path.hops.iter().flat_map(|(r, n)| [(&r.var, &r.props), (&n.var, &n.props)]));
            for (var, props) in elements {
                if let Some(Expr::Map(kv)) = props {
                    entries.extend(kv.iter().map(|(k, v)| (var.clone(), k.clone(), v.clone())));
                }
            }
        }
        let mut parts = Vec::new();
        if let Some(w) = where_ {
            flatten_and(w.clone(), &mut parts);
        }
        if entries.is_empty() && parts.is_empty() {
            return;
        }
        // What a walk copies: every entry and conjunct, whole.
        let bytes_of = engram_cypher::expr_bytes;
        let bytes: usize =
            entries.iter().map(|(_, _, v)| bytes_of(v)).sum::<usize>() + parts.iter().map(bytes_of).sum::<usize>();
        // Copied above, and walked to be sized.
        self.steps.spend_a_copy(bytes.saturating_mul(2));
        let dry = std::mem::replace(&mut self.dry, true);
        let keeping = std::mem::replace(&mut self.keeping, true);
        let rows = self.rows.clone();
        // What one side holds reaches every side equal to it through a chain
        // of comparisons, one link a walk at the least: no more walks than
        // there are links, and one that holds nothing new ends it.
        for _ in 0..=(entries.len() + parts.len()) {
            let before = self.learned;
            self.steps.spend_a_copy(bytes);
            for (var, k, v) in &entries {
                if let Ok(f) = self.expr(&mut v.clone()) {
                    self.hold_entry(var.as_deref(), k, v, &f);
                }
            }
            for p in &parts {
                let _ = self.holding(&mut p.clone());
            }
            if self.learned == before {
                break;
            }
        }
        self.rows = rows;
        self.keeping = keeping;
        self.dry = dry;
    }

    /// Bind pattern variable `v` as `kind`. One already bound is the same
    /// node or relationship, and keeps what is held of it: what chose it,
    /// and the properties an equality holds equal (C2.1). Which rows the
    /// pattern matches from it is computed from what chose it (the review of
    /// M24/after): `COUNT { (m)--() }` of a node a value computed from an
    /// encrypted property chose is computed from that value.
    fn bind(&mut self, v: &str, kind: Holds) {
        match self.vars.get_mut(v) {
            Some(f) => {
                f.kind = kind;
                f.entries = None;
                f.stored = false;
                self.rows.extend(f.taint.iter().copied());
            }
            None => {
                self.vars.insert(v.to_string(), Flow::of(kind));
            }
        }
    }

    /// A property written with a value `f` describes, by `SET` or a
    /// pattern's map: what a read of it later in the statement is computed
    /// from (C2.1).
    fn wrote(&mut self, key: &str, f: &Flow) {
        if !f.taint.is_empty() {
            self.written.entry(key.to_string()).or_default().extend(f.taint.iter().copied());
        }
    }

    /// A value `f` describes, written into this graph's property `key` — by
    /// `SET`, a `CREATE` or `MERGE` map, or a procedure that sets one (the
    /// owner's answer to the security review's F199): refused by name unless
    /// every encrypted property it is computed from is `key` itself. Written
    /// anywhere else, it would be that property's own, read by every session
    /// that reads it without `DECRYPT` on the property it came from; written
    /// back into its own property, it stays sealed under that column's key,
    /// and a key holder reads it there. A shredded property opens for no one,
    /// so a value computed from it was computed from nothing it held.
    fn writes(&self, key: &str, f: &Flow) -> Result<(), RunError> {
        let own = self.encrypted(key).map(|(t, _)| self.col(t));
        for c in f.taint.iter().filter(|c| Some(**c) != own) {
            let Some((from, def, ..)) = self.column(*c) else {
                return Err(RunError::Forbidden(format!(
                    "writing `{key}` is refused: the value is computed from an encrypted property of namespace {}, which \
                     this statement does not read. A value computed from an encrypted property is written only back \
                     into that property.",
                    c.ns
                )));
            };
            if def.state == ColumnPhase::Shredded {
                continue;
            }
            let whose = if c.ns == self.here { String::new() } else { format!(" `{from}` is a property of namespace {}.", c.ns) };
            sometimes!("columns.a use of a value computed from an encrypted property was refused", true);
            return Err(RunError::Forbidden(declassifying_write(key, own.is_some(), from, &whose)));
        }
        Ok(())
    }

    /// Properties of `var` written with the map `f` describes (`SET n = m`,
    /// `SET n += m`, a `CREATE` or `MERGE` from a map), each entry it knows
    /// as [`Checker::writes`] holds it. A node or relationship copied whole
    /// writes each of its properties into the property of the same name —
    /// an encrypted one into its own column — and each one an equality holds
    /// equal to a value computed from an encrypted property as that value
    /// (C2.1). A map whose entries are not known writes what it is computed
    /// from into properties the statement does not name, so one computed
    /// from an encrypted property is refused.
    fn writes_map(&self, var: Option<&str>, f: &Flow) -> Result<(), RunError> {
        if let Some(entries) = &f.entries {
            return entries.iter().try_for_each(|(k, e)| self.writes(k, e));
        }
        for (k, taint) in self.held_of(f) {
            self.writes(&k, &Flow { taint, ..Flow::of(Holds::Value) })?;
        }
        let opens = |c: &Col| self.column(*c).is_none_or(|(_, d, ..)| d.state != ColumnPhase::Shredded);
        let Some(c) = f.taint.iter().find(|c| opens(c)) else {
            return Ok(());
        };
        let from = self.column(*c).map_or_else(
            || format!("an encrypted property of namespace {}", c.ns),
            |(n, ..)| format!("the encrypted property `{n}`"),
        );
        let target = var.map_or_else(|| "the element it creates".to_string(), |v| format!("`{v}`"));
        sometimes!("columns.a use of a value computed from an encrypted property was refused", true);
        Err(RunError::Forbidden(format!(
            "writing the properties of {target} from a map is refused: the map is computed from {from}, and which \
             property each of its values goes into cannot be checked, so one could be stored in the clear. A value \
             computed from an encrypted property is written only back into that property: set each property by name."
        )))
    }

    /// Properties written with the map `f` describes (`SET n = m`, `SET n +=
    /// m`, a `CREATE` from a map): each entry it knows, and — where it knows
    /// none — every property of `var`.
    fn wrote_map(&mut self, var: &str, f: &Flow) {
        match &f.entries {
            Some(entries) => {
                for (k, e) in entries.iter() {
                    self.wrote(k, e);
                }
            }
            None => {
                self.pin_to(var, None, f);
            }
        }
    }

    /// Whether `e` is an equality the blind index could answer: `x.p = c`,
    /// `c = x.p` or `x.p IN c`, for a SEARCHABLE `p`, a node or relationship
    /// `x` the checker knows, and values `c` the statement names. Which rows
    /// it keeps is what a `SEARCH` answers.
    fn blind_shaped(&self, e: &Expr) -> bool {
        let (prop, other, shape) = match e {
            Expr::Bin(BinOp::Eq, a, b) if self.search_target(a).is_some() => (a.as_ref(), b.as_ref(), Shape::Equality),
            Expr::Bin(BinOp::Eq, a, b) if self.search_target(b).is_some() => (b.as_ref(), a.as_ref(), Shape::Equality),
            Expr::In(a, b) if self.search_target(a).is_some() => (a.as_ref(), b.as_ref(), Shape::In),
            _ => return false,
        };
        let Some((key, var)) = self.search_target(prop) else {
            return false;
        };
        self.encrypted(key).is_some_and(|(_, d)| d.mode == Mode::Searchable)
            && matches!(self.vars.get(var).map(|f| f.kind), Some(Holds::Node | Holds::Rel))
            && self.constant(other, shape).is_some()
    }

    /// The answer of a test of `f` for null — `IS NULL`, `exists()`,
    /// `count()`: whether a row has a property, when `f` is the property as
    /// stored, which both modes answer. Of a value computed from one it is a
    /// filter computed from the value (`range(0, n.salary)[200] IS NULL`):
    /// used as an equality, and computed from it.
    fn presence_of(&self, f: &Flow) -> Result<Flow, RunError> {
        if f.presence() {
            return Ok(Flow::of(Holds::Value));
        }
        self.used(f, Shape::Equality)?;
        Ok(Flow::scalar([f]))
    }

    /// Walk `f` — a pattern or a subquery inside an expression — over rows
    /// of its own, and answer what the rows it kept were computed from; the
    /// variables and rows around it are left as they were, but for what its
    /// filters and maps held equal of a variable of the same name, inside a
    /// filter that keeps rows (C2.1, the review of M24/after): `WHERE EXISTS
    /// { MATCH (m) WHERE m.copy = n.score }` keeps the row only where
    /// `m.copy` is the score.
    fn own_rows<R>(&mut self, f: impl FnOnce(&mut Self) -> Result<R, RunError>) -> Result<(R, BTreeSet<Col>), RunError> {
        self.steps.spend(self.vars.len());
        let outer_vars = self.vars.clone();
        let outer_rows = std::mem::take(&mut self.rows);
        let outer_pinned = std::mem::take(&mut self.pinned);
        let keeping = self.keeping;
        let r = f(self);
        self.keeping = keeping;
        self.vars = outer_vars;
        let rows = std::mem::replace(&mut self.rows, outer_rows);
        let learned = std::mem::replace(&mut self.pinned, outer_pinned);
        for (name, held) in learned {
            if keeping {
                self.pin_to(&name, None, &held);
            }
            let kept = self.pinned.entry(name).or_insert_with(|| Flow::of(Holds::Unknown));
            kept.taint.extend(held.taint);
            kept.pin_all(&held.pins);
        }
        r.map(|r| (r, rows))
    }

    /// `x.p` where `x` is a variable and `p` encrypted: what a blind-index
    /// lookup could answer.
    fn search_target<'e>(&self, e: &'e Expr) -> Option<(&'e str, &'e str)> {
        match e {
            Expr::Prop(base, key) if self.encrypted(key).is_some() => match base.as_ref() {
                Expr::Var(v) => Some((key.as_str(), v.as_str())),
                _ => None,
            },
            _ => None,
        }
    }

    /// A positive conjunct `x.p = c`, `c = x.p` or `x.p IN c`, rewritten to a
    /// blind-index membership where the session may only search.
    fn conjunct(&mut self, e: &Expr) -> Result<Option<Expr>, RunError> {
        let (prop, other, shape) = match e {
            Expr::Bin(BinOp::Eq, a, b) => {
                if self.search_target(a).is_some() {
                    (a.as_ref(), b.as_ref(), Shape::Equality)
                } else if self.search_target(b).is_some() {
                    (b.as_ref(), a.as_ref(), Shape::Equality)
                } else {
                    return Ok(None);
                }
            }
            Expr::In(a, b) if self.search_target(a).is_some() => (a.as_ref(), b.as_ref(), Shape::In),
            _ => return Ok(None),
        };
        let Some((key, var)) = self.search_target(prop) else {
            return Ok(None);
        };
        let Some((t, is_node)) = self.searchable(key, Some(var)) else {
            return Ok(None);
        };
        let Some(values) = self.constant(other, shape) else {
            return Ok(None);
        };
        let def = self.state.by_token[&t].1.clone();
        def.mode.permits(shape).map_err(|r| RunError::Semantic(r.explain(key)))?;
        let var = var.to_string();
        Ok(Some(self.membership(t, is_node, &var, &values)?))
    }

    /// `e`, used as `shape` — an operator's operand, a key to sort, group or
    /// tell apart by: checked, with every encrypted property it is computed
    /// from, and described. A property read directly is checked as `shape`
    /// before its session's rights, so its refusal names what was asked.
    fn operand(&mut self, e: &mut Expr, shape: Shape) -> Result<Flow, RunError> {
        let flow = match e {
            Expr::Prop(base, key) => {
                let b = self.expr(base)?;
                self.read(b, key, shape)?
            }
            Expr::Index(base, key) if matches!(key.as_ref(), Expr::Str(k) if self.encrypted(k).is_some()) => {
                let Expr::Str(k) = key.as_ref() else {
                    unreachable!("matched as a string")
                };
                let k = k.clone();
                let b = self.expr(base)?;
                self.read(b, &k, shape)?
            }
            _ => self.expr(e)?,
        };
        self.used(&flow, shape)?;
        Ok(flow)
    }

    fn expr(&mut self, e: &mut Expr) -> Result<Flow, RunError> {
        self.steps.step()?;
        let shape_of_bin = |op: &BinOp| match op {
            BinOp::Eq | BinOp::Neq => Some(Shape::Equality),
            BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => Some(Shape::Range),
            BinOp::StartsWith => Some(Shape::StartsWith),
            BinOp::EndsWith => Some(Shape::EndsWith),
            BinOp::Contains => Some(Shape::Contains),
            BinOp::Regex => Some(Shape::Regex),
            _ => None,
        };
        Ok(match e {
            Expr::Null | Expr::Bool(_) | Expr::Int(_) | Expr::Float(_) | Expr::Str(_) => Flow::of(Holds::Value),
            Expr::Param(p) => {
                let p = p.clone();
                self.param(&p)
            }
            Expr::Var(v) => self.vars.get(v).cloned().unwrap_or_else(|| Flow::of(Holds::Unknown)),
            Expr::Prop(..) => return self.operand(e, Shape::Return),
            Expr::Index(_, key) if matches!(key.as_ref(), Expr::Str(k) if self.encrypted(k).is_some()) => {
                return self.operand(e, Shape::Return);
            }
            Expr::Index(base, key) => {
                let b = self.expr(base)?;
                let k = self.expr(key)?;
                match key.as_ref() {
                    // An element of a list.
                    Expr::Int(_) => Flow { kind: b.kind.element(), ..Flow::scalar([&b, &k]) },
                    Expr::Str(name) => self.read(b, name, Shape::Return)?,
                    // `n[$k]` could be any property, so it is refused to a
                    // session that cannot open every encrypted one, and
                    // carries every one it can.
                    _ if b.kind != Holds::Value => {
                        for (ns, state, decrypt) in self.graphs_of(b.kind) {
                            if let Some((_, (name, _))) = state.by_token.iter().find(|(t, _)| !decrypt.contains(t)) {
                                let whose = if ns == self.here { String::new() } else { format!(" of namespace {ns}") };
                                return Err(RunError::Forbidden(format!(
                                    "a property looked up by a computed name is refused: it could be the encrypted property `{name}`{whose}, which this session holds no DECRYPT on"
                                )));
                            }
                        }
                        let mut f = Flow { kind: b.kind.entry(), ..Flow::scalar([&b, &k]) };
                        f.taint.extend(self.openable(b.kind));
                        f.taint.extend(self.held_of(&b).into_values().flatten());
                        f
                    }
                    _ => Flow { kind: b.kind.element(), ..Flow::scalar([&b, &k]) },
                }
            }
            Expr::Bin(op, a, b) => match shape_of_bin(op) {
                // A comparison's operands are each used as it uses them, and
                // what it answers is computed from both: `n.score = 9`, kept
                // as a value and sorted on, sorts on the score.
                Some(shape) => {
                    let (fa, fb) = (self.operand(a, shape)?, self.operand(b, shape)?);
                    Flow::scalar([&fa, &fb])
                }
                None => {
                    let (fa, fb) = (self.expr(a)?, self.expr(b)?);
                    // `+` concatenates lists, which may hold entities.
                    if matches!(op, BinOp::Add) { Flow::of_parts([&fa, &fb]) } else { Flow::scalar([&fa, &fb]) }
                }
            },
            Expr::In(a, b) => {
                let (fa, fb) = (self.operand(a, Shape::In)?, self.operand(b, Shape::In)?);
                Flow::scalar([&fa, &fb])
            }
            Expr::IsNull { of, .. } => {
                // Whether the row HAS the value: presence, which both modes
                // answer — of the property itself.
                let f = self.operand(of, Shape::IsNull)?;
                self.presence_of(&f)?
            }
            Expr::And(a, b) | Expr::Or(a, b) | Expr::Xor(a, b) => {
                let (fa, fb) = (self.expr(a)?, self.expr(b)?);
                Flow::scalar([&fa, &fb])
            }
            Expr::Not(a) | Expr::Neg(a) => {
                let f = self.expr(a)?;
                Flow::scalar([&f])
            }
            Expr::HasLabels { of, .. } => {
                // Of a node a value computed from one chose, it says
                // something of that value.
                let f = self.expr(of)?;
                Flow::scalar([&f])
            }
            Expr::Call { name, distinct, args, star } => {
                let orders = ORDERING_FNS.contains(&name.as_str());
                let tells_apart = *distinct || DEDUPLICATING_FNS.contains(&name.as_str());
                let present = matches!(name.as_str(), "count" | "exists");
                let compares = COMPARING_FNS.contains(&name.as_str());
                let patterned = PATTERN_FNS.contains(&name.as_str());
                let mut flows = Vec::with_capacity(args.len());
                for (i, a) in args.iter_mut().enumerate() {
                    if compares {
                        flows.push(self.operand(a, Shape::Distinct)?);
                        continue;
                    }
                    if patterned && i == 1 {
                        flows.push(self.operand(a, Shape::Regex)?);
                        continue;
                    }
                    flows.push(match (i, orders, tells_apart, present) {
                        (0, true, _, _) => self.operand(a, Shape::MinMax)?,
                        (0, false, true, _) => self.operand(a, Shape::Distinct)?,
                        (0, false, false, true) => self.operand(a, Shape::IsNull)?,
                        _ => self.expr(a)?,
                    });
                }
                let out = match name.as_str() {
                    // How many there are, or whether there is one: presence,
                    // which both modes answer, of the property itself
                    // (DISTINCT was a use of its own, above, and how many
                    // values it told apart is computed from them).
                    "count" | "exists" => match flows.first() {
                        Some(f) if *distinct => Flow::scalar([f]),
                        Some(f) => self.presence_of(f)?,
                        None => Flow::of(Holds::Value),
                    },
                    // A node or relationship turned into a map of its
                    // properties, or into their JSON.
                    "properties" => match flows.first() {
                        Some(f) if f.kind == Holds::Value => f.clone(),
                        Some(f) => self.whole(f),
                        None => Flow::of(Holds::Value),
                    },
                    "apoc.convert.tojson" => {
                        let mut f = Flow::scalar(&flows);
                        for a in flows.iter().filter(|a| a.kind != Holds::Value) {
                            f.taint.extend(self.openable(a.kind));
                            f.taint.extend(self.held_of(a).into_values().flatten());
                        }
                        f
                    }
                    n if ENTITY_FREE_FNS.contains(&n) => Flow::scalar(&flows),
                    n if CARRYING_FNS.contains(&n) => Flow::of_parts(&flows),
                    _ => Flow { kind: Holds::Unknown, ..Flow::of_parts(&flows) },
                };
                // An aggregate is computed from the rows it aggregates too:
                // which there are, and how many.
                if *star || crate::interp::is_aggregate_name(name) {
                    out.decided_by(self.rows.iter().copied())
                } else {
                    out
                }
            }
            Expr::MapProjection { of, items } => {
                let base = self.expr(of)?;
                let mut out = Flow::map(BTreeMap::new());
                let mut listed = Vec::with_capacity(items.len());
                for it in items.iter_mut() {
                    match it {
                        MapProjectionItem::Property(k) => listed.push((k.clone(), self.read(base.clone(), k, Shape::Return)?)),
                        MapProjectionItem::AllProperties => {
                            out = if base.kind == Holds::Value { base.clone() } else { self.whole(&base) };
                        }
                        MapProjectionItem::Entry(k, x) => listed.push((k.clone(), self.expr(x)?)),
                        MapProjectionItem::Variable(v) => {
                            listed.push((v.clone(), self.vars.get(v).cloned().unwrap_or_else(|| Flow::of(Holds::Unknown))));
                        }
                    }
                }
                for (k, f) in listed {
                    if f.kind != Holds::Value {
                        out.kind = Holds::Unknown;
                    }
                    out.taint.extend(&f.taint);
                    out.read_as.extend(f.read_as.iter().cloned());
                    if let Some(m) = out.entries.as_mut() {
                        Arc::make_mut(m).insert(k, f);
                    }
                }
                out
            }
            Expr::List(xs) => {
                let mut flows = Vec::with_capacity(xs.len());
                for x in xs.iter_mut() {
                    flows.push(self.expr(x)?);
                }
                Flow::of_parts(&flows)
            }
            Expr::Map(kv) => {
                let mut entries = BTreeMap::new();
                for (k, x) in kv.iter_mut() {
                    entries.insert(k.clone(), self.expr(x)?);
                }
                Flow::map(entries)
            }
            Expr::Slice { of, from, to } => {
                let mut f = self.expr(of)?;
                f.entries = None;
                f.stored = false;
                for x in [from, to].into_iter().flatten() {
                    let g = self.expr(x)?;
                    f.taint.extend(g.taint);
                }
                f
            }
            Expr::Case { subject, arms, otherwise } => {
                // A simple CASE compares its subject with each WHEN; a
                // searched one filters on each WHEN. What it answers is one
                // of its THENs, chosen by them: computed from each, so
                // `CASE WHEN i = n.score THEN i END` is the score.
                let mut chosen = BTreeSet::new();
                let simple = match subject {
                    Some(s) => {
                        chosen.extend(self.operand(s, Shape::Equality)?.taint);
                        true
                    }
                    None => false,
                };
                let mut out: Option<Flow> = None;
                for (w, t) in arms.iter_mut() {
                    let by = if simple { self.operand(w, Shape::Equality)? } else { self.filter(w)? };
                    chosen.extend(by.taint);
                    let f = self.expr(t)?;
                    out = Some(match out {
                        Some(o) => o.or(f),
                        None => f,
                    });
                }
                let o = match otherwise {
                    Some(o) => self.expr(o)?,
                    None => Flow::of(Holds::Value),
                };
                match out {
                    Some(f) => f.or(o),
                    None => o,
                }
                .decided_by(chosen)
            }
            Expr::ListComp { source, filter, map, var } => {
                let src = self.expr(source)?;
                let (kept, mapped) = self.scoped(vec![(var.clone(), src.element())], |c| {
                    let kept = filter.as_mut().map(|f| c.filter(f)).transpose()?;
                    Ok((kept, map.as_mut().map(|m| c.expr(m)).transpose()?))
                })?;
                let out = match mapped {
                    Some(m) => Flow { kind: m.kind.element(), ..Flow::of_parts([&src, &m]) },
                    None => Flow { entries: None, stored: false, ..src },
                };
                // Which elements it keeps is its filter's answer, computed
                // from whatever the filter is.
                out.decided_by(kept.map(|k| k.taint).unwrap_or_default())
            }
            Expr::Reduce { init, source, step, acc, var } => {
                let i = self.expr(init)?;
                let src = self.expr(source)?;
                let element = src.element();
                let mut acc_flow = Flow { kind: Holds::Unknown, ..Flow::of_parts([&i, &src]) };
                // The accumulator carries what every step computed: walked
                // once to learn it, then again with it.
                for _ in 0..2 {
                    let binds = vec![(acc.clone(), acc_flow.clone()), (var.clone(), element.clone())];
                    let stepped = self.scoped(binds, |c| c.expr(step))?;
                    acc_flow.taint.extend(stepped.taint);
                }
                acc_flow
            }
            Expr::ListPredicate { source, filter, var, .. } => {
                let src = self.expr(source)?;
                let kept = self.scoped(vec![(var.clone(), src.element())], |c| c.filter(filter))?;
                // Whether any, all, none or one element passes is computed
                // from the filter, and from how many elements there are.
                Flow::scalar([&src, &kept])
            }
            Expr::PatternPredicate(p) => {
                // Whether a match exists is computed from what its property
                // maps compare.
                let ((), compared) = self.own_rows(|c| {
                    c.pin_ahead(std::slice::from_ref(&*p), None);
                    c.path(p, Shape::Equality, false)
                })?;
                Flow::of(Holds::Value).decided_by(compared)
            }
            Expr::PatternComp { path, filter, map } => {
                let ((kept, m), compared) = self.own_rows(|c| {
                    c.pin_ahead(std::slice::from_ref(&*path), filter.as_deref());
                    c.path(path, Shape::Equality, false)?;
                    let kept = filter.as_mut().map(|f| c.filter(f)).transpose()?;
                    Ok((kept, c.expr(map)?))
                })?;
                Flow { kind: m.kind.element(), entries: None, stored: false, ..m }
                    .decided_by(compared.into_iter().chain(kept.map(|k| k.taint).unwrap_or_default()))
            }
            Expr::ExistsSub(body) | Expr::CountSub(body) => {
                // Whether its body keeps a row, or how many, is computed from
                // what kept them: `COUNT { UNWIND range(1, n.score) AS i
                // RETURN i }` is the score.
                let ((), kept) = self.own_rows(|c| match body.as_mut() {
                    engram_cypher::stmt::SubqueryBody::Pattern { pattern, where_, bare: _ } => {
                        c.pin_ahead(&pattern.paths, where_.as_ref());
                        c.pattern(pattern, Shape::Equality).and_then(|()| c.filter_rows(where_))
                    }
                    engram_cypher::stmt::SubqueryBody::Query(q) => c.single(q).map(|(_, rows)| c.rows.extend(rows)),
                })?;
                Flow::of(Holds::Value).decided_by(kept)
            }
            Expr::RowsSub(body) => {
                // A UNION tells its rows apart by their column, a use of it
                // (`Checker::query`).
                let (returned, kept) = self.own_rows(|c| {
                    let (returned, rows) = c.query(&mut body.query, None)?;
                    c.rows.extend(rows);
                    Ok(returned)
                })?;
                match body.gives {
                    engram_cypher::Gives::Count => Flow::of(Holds::Value).decided_by(kept),
                    // The list of the one column's values, and which are in it
                    // is computed from what kept the rows.
                    engram_cypher::Gives::List => {
                        let value = returned.into_values().reduce(Flow::or).unwrap_or_else(|| Flow::of(Holds::Unknown));
                        Flow { kind: value.kind.element(), entries: None, stored: false, ..value }.decided_by(kept)
                    }
                }
            }
        })
    }

    /// A pattern's inline property maps: an equality in a `MATCH`, a write in
    /// a `CREATE`.
    fn pattern(&mut self, p: &mut Pattern, shape: Shape) -> Result<(), RunError> {
        for path in p.paths.iter_mut() {
            self.path(path, shape, shape == Shape::Set)?;
        }
        Ok(())
    }

    /// A path's inline property maps, as `shape` uses them; `writes`, when
    /// what they name is written too — a `CREATE`'s, a `MERGE`'s.
    fn path(&mut self, p: &mut PathPattern, shape: Shape, writes: bool) -> Result<(), RunError> {
        if let Some(v) = &p.var {
            self.bind(v, Holds::Unknown);
        }
        self.node(&mut p.start, shape, writes)?;
        for (rel, node) in p.hops.iter_mut() {
            self.rel(rel, shape, writes)?;
            self.node(node, shape, writes)?;
        }
        Ok(())
    }

    fn node(&mut self, n: &mut NodePattern, shape: Shape, writes: bool) -> Result<(), RunError> {
        if let Some(v) = &n.var {
            self.bind(v, Holds::Node);
        }
        self.props(n.var.as_deref(), &mut n.props, shape, writes)
    }

    /// What a relationship pattern binds: one relationship, or — over a
    /// variable length — a list of them.
    fn rel_kind(r: &RelPattern) -> Holds {
        if r.length.is_some() { Holds::Unknown } else { Holds::Rel }
    }

    fn rel(&mut self, r: &mut RelPattern, shape: Shape, writes: bool) -> Result<(), RunError> {
        if let Some(v) = &r.var {
            self.bind(v, Self::rel_kind(r));
        }
        self.props(r.var.as_deref(), &mut r.props, shape, writes)
    }

    /// The property map of the pattern element bound to `var`, as `shape`
    /// uses it; `writes`, when what it names is written too. A property it
    /// matches and its value are held equal in the clauses after it
    /// ([`Checker::hold_entry`]), and one it writes holds its value (C2.1).
    fn props(&mut self, var: Option<&str>, props: &mut Option<Expr>, shape: Shape, writes: bool) -> Result<(), RunError> {
        match props {
            Some(Expr::Map(entries)) => {
                for (k, v) in entries.iter_mut() {
                    let encrypted = self.encrypted(k).map(|(t, d)| (self.col(t), d.mode));
                    if encrypted.is_some() {
                        let k = k.clone();
                        self.use_of(&k, shape)?;
                    }
                    // A value matched against a property is compared with it;
                    // one written is a write.
                    if shape == Shape::Set {
                        let f = self.expr(v)?;
                        self.writes(k, &f)?;
                        self.wrote(k, &f);
                        continue;
                    }
                    // Which rows match is computed from both — unless it is an
                    // equality the blind index could answer, against a value
                    // the statement names.
                    let blind = matches!(encrypted, Some((_, Mode::Searchable))) && self.constant(v, Shape::Equality).is_some();
                    let f = self.operand(v, shape)?;
                    if writes {
                        self.writes(k, &f)?;
                    }
                    self.hold_entry(var, k, v, &f);
                    if writes {
                        self.wrote(k, &f);
                    }
                    if !blind {
                        self.rows.extend(encrypted.map(|(c, _)| c).into_iter().chain(f.taint));
                    }
                }
                Ok(())
            }
            Some(Expr::Param(p)) => {
                let keys: Vec<String> = match self.params.get(p) {
                    Some(Value::Map(m)) => m.keys().filter(|k| self.encrypted(k).is_some()).cloned().collect(),
                    _ => Vec::new(),
                };
                keys.iter().try_for_each(|k| self.use_of(k, shape))?;
                // A parameter the statement around computed — a nested
                // statement's — is written as it computed it.
                if writes {
                    let f = self.param(p);
                    self.writes_map(var, &f)?;
                }
                Ok(())
            }
            Some(other) => {
                let f = self.expr(other)?;
                if writes {
                    self.writes_map(var, &f)?;
                }
                match var {
                    Some(var) if writes => self.wrote_map(var, &f),
                    Some(var) => {
                        for (k, e) in f.entries.iter().flat_map(|m| m.iter()) {
                            self.pin_to(var, Some(k.as_str()), e);
                        }
                    }
                    None => {}
                }
                if shape != Shape::Set {
                    self.rows.extend(f.taint);
                }
                Ok(())
            }
            None => Ok(()),
        }
    }

    /// A `MATCH`'s inline equalities on encrypted properties a session may
    /// only search, moved into its `WHERE` as blind-index memberships.
    fn match_clause(&mut self, pattern: &mut Pattern, where_: &mut Option<Expr>) -> Result<(), RunError> {
        let mut moved = Vec::new();
        for path in pattern.paths.iter_mut() {
            if let Some(v) = &path.var {
                self.bind(v, Holds::Unknown);
            }
            let mut elements: Vec<(&mut Option<Expr>, Option<String>)> = Vec::new();
            if let Some(v) = &path.start.var {
                self.bind(v, Holds::Node);
            }
            elements.push((&mut path.start.props, path.start.var.clone()));
            for (rel, node) in path.hops.iter_mut() {
                if let Some(v) = &rel.var {
                    self.bind(v, Self::rel_kind(rel));
                }
                if let Some(v) = &node.var {
                    self.bind(v, Holds::Node);
                }
                elements.push((&mut rel.props, rel.var.clone()));
                elements.push((&mut node.props, node.var.clone()));
            }
            moved.extend(self.blind_maps(elements)?);
        }
        // What its maps and its WHERE hold equal, learned before either is
        // checked (C2.1).
        self.pin_ahead(&pattern.paths, where_.as_ref());
        self.pattern(pattern, Shape::Equality)?;
        self.filter_rows(where_)?;
        if !moved.is_empty() {
            let mut parts = moved;
            if let Some(w) = where_.take() {
                parts.push(w);
            }
            *where_ = join_and(parts);
        }
        Ok(())
    }

    /// The inline equalities of `elements`, each a map and the name of what it stands
    /// on, that a session may only search: taken out of their maps, as blind-index
    /// memberships for the `WHERE` asked over the same names.
    fn blind_maps(&mut self, elements: Vec<(&mut Option<Expr>, Option<String>)>) -> Result<Vec<Expr>, RunError> {
        let mut moved = Vec::new();
        for (props, var) in elements {
            if let Some(Expr::Map(entries)) = props {
                let mut kept = Vec::new();
                for (k, v) in std::mem::take(entries) {
                    let answer = match (&var, self.encrypted(&k).is_some()) {
                        (Some(var), true) => match (self.searchable(&k, Some(var)), self.constant(&v, Shape::Equality)) {
                            (Some((t, is_node)), Some(values)) => Some(self.membership(t, is_node, var, &values)?),
                            _ => None,
                        },
                        _ => None,
                    };
                    match answer {
                        Some(m) => moved.push(m),
                        None => kept.push((k, v)),
                    }
                }
                *entries = kept;
            }
        }
        Ok(moved)
    }

    /// A MATCH of repeated paths, as [`Checker::match_clause`] checks a `MATCH`: a
    /// repeated part's names are one node or relationship each in what the part itself
    /// asks, and lists in what is asked of the paths. What either holds equal is learned
    /// of both before either is checked (C2.1).
    fn match_paths(&mut self, m: &mut MatchPaths) -> Result<(), RunError> {
        let mut inner: Vec<(String, Holds)> = Vec::new();
        for p in &m.paths {
            if let Some(v) = &p.var {
                self.bind(v, Holds::Unknown);
            }
            for n in std::iter::once(&p.start).chain(p.steps.iter().map(|(_, n)| n)) {
                if let Some(v) = &n.var {
                    self.bind(v, Holds::Node);
                }
            }
            for (step, _) in &p.steps {
                match step {
                    PathStep::Hop(r) => {
                        if let Some(v) = &r.var {
                            self.bind(v, Self::rel_kind(r));
                        }
                    }
                    PathStep::Group(g) => {
                        let nodes = std::iter::once(&g.start).chain(g.hops.iter().map(|(_, n)| n));
                        inner.extend(nodes.filter_map(|n| n.var.clone()).map(|v| (v, Holds::Node)));
                        inner.extend(g.hops.iter().filter_map(|(r, _)| r.var.clone().map(|v| (v, Self::rel_kind(r)))));
                    }
                }
            }
        }
        // Names of their own: one the clause met before is hidden by them.
        for (v, kind) in &inner {
            self.vars.insert(v.clone(), Flow::of(*kind));
        }
        for p in m.paths.iter_mut() {
            let mut own: Vec<(&mut Option<Expr>, Option<String>)> = vec![(&mut p.start.props, p.start.var.clone())];
            for (step, node) in p.steps.iter_mut() {
                match step {
                    PathStep::Hop(r) => own.push((&mut r.props, r.var.clone())),
                    PathStep::Group(g) => {
                        let g = g.as_mut();
                        let mut inside = vec![(&mut g.start.props, g.start.var.clone())];
                        for (r, n) in g.hops.iter_mut() {
                            inside.push((&mut r.props, r.var.clone()));
                            inside.push((&mut n.props, n.var.clone()));
                        }
                        let moved = self.blind_maps(inside)?;
                        g.where_ = join_and(moved.into_iter().chain(g.where_.take()).collect());
                    }
                }
                own.push((&mut node.props, node.var.clone()));
            }
            let moved = self.blind_maps(own)?;
            p.where_ = join_and(moved.into_iter().chain(p.where_.take()).collect());
        }
        let plain = |start: &NodePattern, hops: Vec<(RelPattern, NodePattern)>| PathPattern {
            var: None,
            shortest: None,
            start: start.clone(),
            hops,
        };
        let none = RelPattern {
            var: None,
            types: Vec::new(),
            dir: RelDir::Undirected,
            props: None,
            length: None,
            each: None,
        };
        let groups = || m.paths.iter().flat_map(PathMatch::groups);
        let inside: Vec<PathPattern> = groups().map(|g| plain(&g.start, g.hops.clone())).collect();
        let outside: Vec<PathPattern> = m
            .paths
            .iter()
            .map(|p| {
                let hops = p.steps.iter().map(|(step, node)| match step {
                    PathStep::Hop(r) => (r.clone(), node.clone()),
                    PathStep::Group(_) => (none.clone(), node.clone()),
                });
                plain(&p.start, hops.collect())
            })
            .collect();
        let asked_inside = join_and(groups().filter_map(|g| g.where_.clone()).collect());
        let asked_outside = join_and(m.paths.iter().filter_map(|p| p.where_.clone()).chain(m.where_.clone()).collect());
        loop {
            let before = self.learned;
            self.pin_ahead(&inside, asked_inside.as_ref());
            self.lists(&inner, true);
            self.pin_ahead(&outside, asked_outside.as_ref());
            self.lists(&inner, false);
            if self.learned == before {
                break;
            }
        }
        for p in m.paths.iter_mut() {
            for (step, _) in p.steps.iter_mut() {
                if let PathStep::Group(g) = step {
                    let g = g.as_mut();
                    self.node(&mut g.start, Shape::Equality, false)?;
                    for (r, n) in g.hops.iter_mut() {
                        self.rel(r, Shape::Equality, false)?;
                        self.node(n, Shape::Equality, false)?;
                        if let Some((_, e)) = &mut r.each {
                            self.expr(e)?;
                        }
                    }
                    self.filter_rows(&mut g.where_)?;
                }
            }
        }
        self.lists(&inner, true);
        for p in m.paths.iter_mut() {
            self.node(&mut p.start, Shape::Equality, false)?;
            for (step, node) in p.steps.iter_mut() {
                if let PathStep::Hop(r) = step {
                    self.rel(r, Shape::Equality, false)?;
                    if let Some((_, e)) = &mut r.each {
                        self.expr(e)?;
                    }
                }
                self.node(node, Shape::Equality, false)?;
            }
            // How many paths it takes decides which rows there are.
            if let Some(PathSelector::Paths(k) | PathSelector::Lengths(k)) = &mut p.selector {
                let f = self.expr(k)?;
                self.rows.extend(f.taint);
            }
            self.filter_rows(&mut p.where_)?;
        }
        self.filter_rows(&mut m.where_)
    }

    /// The names of repeated parts as lists of what they are, or as one of it again. What
    /// is held of one is held of each in the list.
    fn lists(&mut self, inner: &[(String, Holds)], as_lists: bool) {
        for (v, kind) in inner {
            if let Some(f) = self.vars.get_mut(v) {
                f.kind = if as_lists { Holds::Unknown } else { *kind };
                f.entries = None;
                f.stored = false;
            }
        }
    }

    fn projection(&mut self, proj: &mut engram_cypher::stmt::Projection) -> Result<(), RunError> {
        let aggregating = proj.items.iter().any(|it| crate::interp::contains_aggregate(&it.expr));
        // What it tells its rows apart by — a DISTINCT's items, a grouping's
        // keys — decides which rows come out, and how many.
        let mut keys = BTreeSet::new();
        // Every value it carries on under `*` is told apart, or grouped by,
        // as an item is.
        if proj.star && (proj.distinct || aggregating) {
            let shape = if proj.distinct { Shape::Distinct } else { Shape::GroupBy };
            for f in self.vars.values() {
                self.used(f, shape)?;
                keys.extend(f.taint.iter().copied());
            }
        }
        // The name each item's column has, one written without `AS` too: taken
        // before its expression is rewritten.
        let names: Vec<String> = proj.items.iter().enumerate().map(|(i, it)| crate::federation::item_name(it, i)).collect();
        let mut flows = Vec::with_capacity(proj.items.len());
        for it in proj.items.iter_mut() {
            // A name the parser hands on beside an aggregate is held as one that a statement hands on there: as a key.
            let key = proj.distinct
                || (aggregating && (it.hands_on().is_some() || !crate::interp::contains_aggregate(&it.expr)));
            let f = if proj.distinct {
                self.operand(it.reads_mut(), Shape::Distinct)?
            } else if key {
                self.operand(it.reads_mut(), Shape::GroupBy)?
            } else {
                self.expr(&mut it.expr)?
            };
            if key {
                keys.extend(f.taint.iter().copied());
            }
            flows.push(f);
        }
        // What the projection binds: each item's value under its name.
        let mut next = if proj.star { self.vars.clone() } else { BTreeMap::new() };
        // One with no name of its own is bound by its column's: a COLLECT
        // hands it on, a UNION tells it apart and a map of the row holds it,
        // as they do a named one. Two items of one name are either's, and so
        // is an unnamed one and a variable `*` carries under that name; a
        // name given with `AS` stands in the place of such a variable.
        let mut bound: BTreeMap<String, Flow> = BTreeMap::new();
        for ((it, name), f) in proj.items.iter().zip(names).zip(flows) {
            let named = it.alias.is_some() || matches!(it.expr, Expr::Var(_));
            let before = bound.remove(&name).or_else(|| if named { None } else { next.get(&name).cloned() });
            let f = match before {
                Some(other) => other.or(f),
                None => f,
            };
            bound.insert(name, f);
        }
        next.extend(bound);
        // ORDER BY sees the projection's names over the clause's own: an
        // order by an alias is an order by what it names.
        let mut scope = self.vars.clone();
        scope.extend(next.iter().map(|(k, f)| (k.clone(), f.clone())));
        self.vars = scope;
        for o in proj.order.iter_mut() {
            self.operand(&mut o.expr, Shape::OrderBy)?;
        }
        for e in [&mut proj.skip, &mut proj.limit].into_iter().flatten() {
            keys.extend(self.expr(e)?.taint);
        }
        self.vars = next;
        self.rows.extend(keys);
        Ok(())
    }

    fn set_items(&mut self, items: &mut [SetItem]) -> Result<(), RunError> {
        for it in items.iter_mut() {
            match it {
                SetItem::Prop { base, key, value } => {
                    self.expr(base)?;
                    if self.encrypted(key).is_some() {
                        let k = key.clone();
                        self.use_of(&k, Shape::Set)?;
                    }
                    let f = self.expr(value)?;
                    self.writes(key, &f)?;
                    self.wrote(key, &f);
                }
                SetItem::Replace { var, value } => {
                    // Replacing every property removes the encrypted ones
                    // too — which a session that cannot see them must not do
                    // unknowingly.
                    let hidden: Vec<&str> = self
                        .by_name
                        .iter()
                        .filter(|(_, (t, d))| !self.decrypt.contains(t) && d.state != ColumnPhase::Shredded)
                        .map(|(k, _)| *k)
                        .collect();
                    if let Some(k) = hidden.first() {
                        return Err(RunError::Forbidden(format!(
                            "SET n = … is refused: it would remove the encrypted property `{k}`, which this session holds no DECRYPT on. Set the properties by name."
                        )));
                    }
                    let f = self.expr(value)?;
                    self.writes_map(Some(var), &f)?;
                    self.wrote_map(var, &f);
                }
                SetItem::Merge { var, value } => {
                    if let Expr::Map(entries) = value {
                        for (k, v) in entries.iter_mut() {
                            if self.encrypted(k).is_some() {
                                let k = k.clone();
                                self.use_of(&k, Shape::Set)?;
                            }
                            let f = self.expr(v)?;
                            self.writes(k, &f)?;
                            self.wrote(k, &f);
                        }
                    } else {
                        let f = self.expr(value)?;
                        self.writes_map(Some(var), &f)?;
                        self.wrote_map(var, &f);
                    }
                }
                SetItem::Labels { .. } => {}
            }
        }
        Ok(())
    }

    /// What `engram.snapshot.run` hands back, and how what it is handed is
    /// used (remediation plan M24). The statement it runs is a statement of
    /// its own, checked when it runs; but its parameters are values this one
    /// computed, and its rows are values this one goes on to use. So it is
    /// looked at now, against these columns, with each parameter as this
    /// statement computes it: an order inside it over a value this one
    /// decrypted is refused here, and its rows carry what it read. With them,
    /// what its rows were kept by.
    fn nested(&mut self, args: &[Expr], flows: &[Flow]) -> Result<(Flow, BTreeSet<Col>), RunError> {
        let nested_refused = || {
            RunError::Semantic("engram.snapshot.run: the statement it runs may not itself call engram.snapshot.run".into())
        };
        if self.in_run {
            return Err(nested_refused());
        }
        let handed = flows.get(2).cloned().unwrap_or_else(|| Flow::of(Holds::Value));
        let text = match args.get(1) {
            Some(Expr::Str(s)) => Some(s.clone()),
            Some(Expr::Param(p)) => match self.params.get(p) {
                Some(Value::Str(s)) => Some(s.clone()),
                _ => None,
            },
            _ => None,
        };
        let Some(text) = text else {
            // A statement computed as this one runs: what it does with what
            // it is handed — its parameters, or the text it is spelled from —
            // cannot be seen now, and what it returns may be any column this
            // session opens.
            if let Some(c) = flows.iter().flat_map(|f| f.taint.iter()).next() {
                sometimes!("columns.a use of a value computed from an encrypted property was refused", true);
                let name = self.column(*c).map_or("?", |(n, ..)| n);
                return Err(RunError::Forbidden(format!(
                    "engram.snapshot.run is handed a value computed from the encrypted property `{name}`, and runs a \
                     statement this one does not spell, so what it does with the value cannot be checked: name the \
                     statement as a string or a parameter"
                )));
            }
            return Ok((Flow { taint: self.openable(Holds::Unknown), ..Flow::of(Holds::Unknown) }, BTreeSet::new()));
        };
        let Ok(engram_cypher::Stmt::Query(mut q)) = engram_cypher::parse_any(&text) else {
            // Not a query, or none that parses: it reads no column's value,
            // and running it says why.
            return Ok((Flow::of(Holds::Unknown), BTreeSet::new()));
        };
        if q.effects().procedures.contains("engram.snapshot.run") {
            return Err(nested_refused());
        }
        // Its parameters, as this statement computes them.
        let (param_flows, param_rest, mut values) = match args.get(2) {
            None | Some(Expr::Null) => (BTreeMap::new(), None, BTreeMap::new()),
            Some(Expr::Map(kv)) => {
                let values = kv.iter().filter_map(|(k, v)| self.literal(v).map(|x| (k.clone(), x))).collect();
                (handed.entries.as_deref().cloned().unwrap_or_default(), None, values)
            }
            Some(Expr::Param(p)) => {
                let values = match self.params.get(p) {
                    Some(Value::Map(m)) => m.clone(),
                    _ => BTreeMap::new(),
                };
                (BTreeMap::new(), Some(Flow::of(handed.kind.entry())), values)
            }
            Some(_) => (BTreeMap::new(), Some(Flow { kind: handed.kind.entry(), entries: None, stored: false, ..handed.clone() }), BTreeMap::new()),
        };
        let mut ahead = Checker {
            graph: self.graph,
            state: self.state,
            by_name: self.by_name.clone(),
            decrypt: self.decrypt.clone(),
            search: self.search.clone(),
            here: self.here,
            spaces: self.spaces.clone(),
            peers: self.peers,
            params: &mut values,
            param_flows,
            param_rest,
            param_kinds: BTreeMap::new(),
            vars: BTreeMap::new(),
            rewrites: 0,
            reader: None,
            dry: true,
            in_run: true,
            rows: BTreeSet::new(),
            written: BTreeMap::new(),
            pinned: BTreeMap::new(),
            learned: 0,
            keeping: false,
            steps: std::rc::Rc::clone(&self.steps),
        };
        // One row per row it returns: a map of its columns.
        let (columns, rows) = ahead.query(&mut q, None)?;
        Ok((Flow::map(columns), rows))
    }

    /// What an arm read from another namespace hands the clauses after it,
    /// and what the rows it made were kept by (the R3 review of M24). Its
    /// body is looked at now, against that namespace's columns and the grants
    /// this session holds there, with what it imports from here as this
    /// statement computes it: so an order inside it over a value this
    /// statement decrypted is refused here, and its columns carry what they
    /// were computed from, there or here. It is checked again, against the
    /// same columns, when it runs (`federation::run_arm`), and looked up from
    /// its blind index then. One whose namespace no source here describes is
    /// refused when it runs.
    fn remote(&mut self, arm: &SingleQuery, ns: u32, imports: Option<&[String]>) -> Result<Handed, RunError> {
        let spaces = self.spaces.clone();
        let Some((sp, src)) = spaces.get(ns).filter(|_| self.peers).and_then(|sp| Some((sp, sp.graph.as_ref()?))) else {
            return Ok((returned_names(arm, Flow::of(Holds::Unknown)), BTreeSet::new()));
        };
        // What it imports: the scoped list, every variable under `*`, or the
        // bare variables its leading WITH names — what `federation::call`
        // seeds it with. A node or relationship of this graph never crosses
        // (the seed refuses one), so none is typed as one there.
        let names: Vec<String> = match imports {
            None => Vec::new(),
            Some(i) if i.iter().any(|n| n == "*") => self.vars.keys().cloned().collect(),
            Some(i) if !i.is_empty() => i.to_vec(),
            Some(_) => match arm.clauses.get(1) {
                Some(Clause::With { proj, .. }) => proj
                    .items
                    .iter()
                    .filter_map(|it| match &it.expr {
                        Expr::Var(v) => Some(v.clone()),
                        _ => None,
                    })
                    .collect(),
                _ => Vec::new(),
            },
        };
        let vars = names
            .into_iter()
            .filter_map(|n| {
                let f = self.vars.get(&n)?.clone();
                let kind = if f.kind == Holds::Value { Holds::Value } else { Holds::Unknown };
                Some((n, Flow { kind, ..f }))
            })
            .collect();
        // What it computes from a value of this graph, or of another
        // namespace this statement read, is resolved there as here.
        let resolve = spaces.reading(
            ns,
            self.here,
            Space {
                graph: None,
                state: Arc::clone(self.state),
                decrypt: self.decrypt.clone(),
                search: self.search.clone(),
            },
        );
        let mut params = self.params.clone();
        let mut body = SingleQuery { clauses: arm.clauses.iter().skip(1).cloned().collect() };
        let mut ahead = Checker {
            graph: src,
            state: &sp.state,
            by_name: sp.state.by_token.iter().map(|(t, (n, d))| (n.as_str(), (*t, d))).collect(),
            decrypt: sp.decrypt.clone(),
            search: sp.search.clone(),
            here: ns,
            spaces: resolve,
            peers: false,
            params: &mut params,
            param_flows: self.param_flows.clone(),
            param_rest: self.param_rest.clone(),
            param_kinds: BTreeMap::new(),
            vars,
            rewrites: 0,
            reader: None,
            dry: true,
            in_run: self.in_run,
            rows: BTreeSet::new(),
            written: BTreeMap::new(),
            pinned: BTreeMap::new(),
            learned: 0,
            keeping: false,
            steps: std::rc::Rc::clone(&self.steps),
        };
        let (returned, rows) = ahead.single(&mut body)?;
        Ok((returned.into_iter().map(|(k, f)| (k, peer(f, &self.steps))).collect(), rows))
    }

    fn clauses(&mut self, clauses: &mut [Clause]) -> Result<(), RunError> {
        for c in clauses.iter_mut() {
            match c {
                Clause::Match { pattern, where_, .. } => self.match_clause(pattern, where_)?,
                Clause::MatchPaths(m) => self.match_paths(m)?,
                Clause::Named(n) => {
                    for p in &mut n.places {
                        // A name is stored in the open, for good, and asking
                        // for one tells whether it is there.
                        let f = self.expr(&mut p.name)?;
                        if let Some(c) = f.taint.iter().next() {
                            let from = self.column(*c).map_or_else(
                                || format!("an encrypted property of namespace {}", c.ns),
                                |(k, ..)| format!("the encrypted property `{k}`"),
                            );
                            return Err(RunError::Forbidden(format!(
                                "{} chosen by an expression is refused: it is computed from {from}, and a name is stored \
                                 in the clear",
                                p.at.what()
                            )));
                        }
                        // As a map a statement does not spell out: it may take
                        // away an encrypted property unknowingly.
                        if matches!(p.at, engram_cypher::NameAt::RemoveKey(_)) {
                            let hidden = self
                                .by_name
                                .iter()
                                .find(|(_, (t, d))| !self.decrypt.contains(t) && d.state != ColumnPhase::Shredded)
                                .map(|(k, _)| k.to_string());
                            if let Some(k) = hidden {
                                return Err(RunError::Forbidden(format!(
                                    "REMOVE of a property named by a row is refused: it could remove the encrypted property \
                                     `{k}`, which this session holds no DECRYPT on. Name the property."
                                )));
                            }
                        }
                    }
                    // The property such a SET writes is named nowhere: what it
                    // is given is held to an ordinary one, which no value
                    // computed from an encrypted property may go into.
                    self.clauses(std::slice::from_mut(&mut n.clause))?;
                }
                Clause::Unwind { expr, alias } => {
                    // Its rows are its list's elements: how many is computed
                    // from the list.
                    let f = self.expr(expr)?;
                    self.rows.extend(f.taint.iter().copied());
                    self.vars.insert(alias.clone(), f.element());
                }
                Clause::With { proj, where_ } => {
                    self.projection(proj)?;
                    self.predicate(where_)?;
                }
                Clause::Return { proj } => self.projection(proj)?,
                Clause::Create { pattern } => self.pattern(pattern, Shape::Set)?,
                Clause::Merge { path, on_create, on_match } => {
                    // A MERGE matches by equality and then may write: it
                    // needs whatever both need.
                    self.pin_ahead(std::slice::from_ref(&*path), None);
                    self.path(path, Shape::Equality, true)?;
                    self.set_items(on_create)?;
                    self.set_items(on_match)?;
                }
                Clause::Set { items } => self.set_items(items)?,
                Clause::Remove { items } => {
                    for it in items.iter_mut() {
                        if let RemoveItem::Prop { base, key } = it {
                            self.expr(base)?;
                            if self.encrypted(key).is_some() {
                                let k = key.clone();
                                self.use_of(&k, Shape::Remove)?;
                            }
                        }
                    }
                }
                Clause::Delete { exprs, .. } => {
                    for e in exprs.iter_mut() {
                        self.expr(e)?;
                    }
                }
                Clause::Foreach { var, source, updates } => {
                    // Its variable is an element of its list, inside it only,
                    // and its updates keep no row.
                    let f = self.expr(source)?;
                    let (outer, rows) = (self.vars.clone(), self.rows.clone());
                    self.vars.insert(var.clone(), f.element());
                    let r = self.clauses(updates);
                    self.vars = outer;
                    self.rows = rows;
                    r?;
                }
                Clause::CallSubquery { query, imports, batches, optional } => {
                    for e in batches.iter_mut().flat_map(|b| b.exprs_mut()) {
                        self.expr(e)?;
                    }
                    // What its RETURN binds is the clauses' after it, and the
                    // rows it makes for each row are theirs.
                    let (returned, rows) = self.query(query, Some(imports))?;
                    // So is what its equalities held equal of a variable it
                    // imports: the rows after it are the ones they kept (C2.1).
                    for name in imported(query, imports, &self.vars) {
                        if let (Some(held), Some(f)) = (self.pinned.get(&name).cloned(), self.vars.get_mut(&name)) {
                            if !held.taint.is_empty() {
                                f.taint.extend(held.taint);
                                f.entries = None;
                                f.stored = false;
                            }
                            f.pin_all(&held.pins);
                        }
                    }
                    // Of an OPTIONAL CALL, a null says that its body gave no
                    // row: computed from what kept them.
                    let keeps: Vec<Col> = if *optional { rows.iter().copied().collect() } else { Vec::new() };
                    self.vars.extend(returned.into_iter().map(|(name, f)| (name, f.decided_by(keeps.iter().copied()))));
                    self.rows.extend(rows);
                    // Its batches' status holds no value of theirs: on a graph
                    // with an encrypted property an error is told by its kind
                    // alone (`interp::told_of`).
                    if let Some(status) = batches.as_ref().and_then(|b| b.status.as_ref()) {
                        self.vars.insert(status.clone(), Flow::of(Holds::Value));
                    }
                }
                Clause::Use { .. } | Clause::Finish => {}
                Clause::Search(s) => {
                    for f in s.filters.iter_mut() {
                        if self.encrypted(&f.prop).is_some() {
                            sometimes!("columns.a SEARCH filter on an encrypted property was refused", true);
                            return Err(RunError::Semantic(format!(
                                "`{}` is encrypted, and SEARCH cannot filter on it: an in-index filter holds \
                                 its values in the clear",
                                f.prop
                            )));
                        }
                        // Its operand is compared with the property as its
                        // operator compares (the R3 review of M24).
                        let shape = match f.op {
                            engram_cypher::stmt::FilterOp::Eq => Shape::Equality,
                            engram_cypher::stmt::FilterOp::In => Shape::In,
                            _ => Shape::Range,
                        };
                        let kept = self.operand(&mut f.operand, shape)?;
                        self.rows.extend(kept.taint);
                    }
                    let query = self.expr(&mut s.query)?;
                    // It ranks what it answers by a score computed from its
                    // query, and keeps the best (remediation plan M24; the
                    // security review's F198).
                    self.ordered_by(
                        &query,
                        "SEARCH ranks what it answers by a score computed from its query, which is computed from an \
                         encrypted property, and keeps the best",
                    )?;
                    self.rows.extend(query.taint.iter().copied());
                    for e in s.skip.iter_mut().chain(std::iter::once(&mut s.limit)) {
                        let f = self.expr(e)?;
                        self.rows.extend(f.taint);
                    }
                    // A blind index answers an equality on it by ids, a node's
                    // or a relationship's.
                    let holds = if s.on_relationships { Holds::Rel } else { Holds::Node };
                    self.vars.insert(s.var.clone(), Flow::of(holds));
                    // A score is computed from the query it was asked for.
                    if let Some(alias) = &s.score {
                        self.vars.insert(alias.clone(), Flow { taint: query.taint, ..Flow::of(Holds::Value) });
                    }
                    self.predicate(&mut s.post)?;
                }
                Clause::CallProcedure { name, args, where_, yields } => {
                    let sig = engram_proc::lookup(name);
                    let mut flows = Vec::with_capacity(args.len());
                    for (i, a) in args.iter_mut().enumerate() {
                        // A search's in-index filter compares each operand
                        // with its filter column, as a SEARCH clause's does.
                        let filters = sig.is_some_and(|s| {
                            SEARCH_FILTER_PROCEDURES.contains(&s.name) && s.args.get(i).is_some_and(|x| x.name == "options")
                        });
                        flows.push(if filters { self.search_options(a)? } else { self.expr(a)? });
                    }
                    // What its configuration names for it to read, and what
                    // it orders by, are uses of an encrypted property too.
                    let reads = match sig {
                        Some(sig) => {
                            self.ranks(sig, &flows)?;
                            self.config_reads(sig, args)?
                        }
                        None => BTreeSet::new(),
                    };
                    // What it yields is computed from what it was handed, and
                    // from what its configuration named for it to read, and
                    // may be any node or relationship; how many rows, too. A
                    // nested statement's rows carry what it read, column by
                    // column, and were kept by what kept its own.
                    // A procedure that writes a property is held to what `SET`
                    // is: a value computed from an encrypted property is
                    // written only back into that property (F199), and is
                    // what a read of it later in the statement is computed
                    // from (C2.1, the review of M24/after).
                    if matches!(name.as_str(), "db.create.setnodevectorproperty" | "db.create.setrelationshipvectorproperty") {
                        if let Some(f) = flows.get(2).filter(|f| !f.taint.is_empty()) {
                            match args.get(1).and_then(|k| self.literal(k)) {
                                Some(Value::Str(k)) => {
                                    let display = sig.map_or(name.as_str(), |s| s.display);
                                    self.writes(&k, f).map_err(|e| match e {
                                        RunError::Forbidden(m) => RunError::Forbidden(format!("`{display}`: {m}")),
                                        other => other,
                                    })?;
                                    self.wrote(&k, f);
                                }
                                Some(_) => {}
                                None => {
                                    sometimes!("columns.a use of a value computed from an encrypted property was refused", true);
                                    let c = f.taint.iter().next().and_then(|c| self.column(*c)).map_or("?", |(n, ..)| n);
                                    let display = sig.map_or(name.as_str(), |s| s.display);
                                    return Err(RunError::Forbidden(format!(
                                        "`{display}` writes a value computed from the encrypted property `{c}` into a \
                                         property this statement computes the name of, so what reads it later in the \
                                         statement cannot be checked: name the property as a string or a parameter"
                                    )));
                                }
                            }
                        }
                    }
                    let mut handed = Flow { kind: Holds::Unknown, ..Flow::of_parts(&flows) };
                    handed.taint.extend(reads);
                    self.rows.extend(handed.taint.iter().copied());
                    let rows = if name.as_str() == "engram.snapshot.run" {
                        let (r, kept) = self.nested(args, &flows)?;
                        self.rows.extend(kept);
                        Some(r)
                    } else {
                        None
                    };
                    // A procedure that reads the graph's properties itself —
                    // an export, a change feed — yields them decrypted to a
                    // session holding DECRYPT, whatever it was handed: a node's
                    // property map as `properties(n)` is, and any other map
                    // computed from every column the session opens.
                    let reads_all = rows.is_none() && reads_every_property(name);
                    for (column, alias) in yields.iter() {
                        let bound = match &rows {
                            Some(r) if column.as_str() == "value" && flows.iter().take(2).all(|f| f.taint.is_empty()) => r.clone(),
                            Some(r) => r.clone().or(handed.clone()),
                            None if reads_all && column.as_str() == "properties" => self.whole(&handed),
                            None if reads_all && yields_a_map(name, column) => {
                                let mut f = handed.clone();
                                f.taint.extend(self.openable(Holds::Unknown));
                                f
                            }
                            None => handed.clone(),
                        };
                        self.vars.insert(alias.clone().unwrap_or_else(|| column.clone()), bound);
                    }
                    self.predicate(where_)?;
                }
            }
        }
        Ok(())
    }

    /// Walk one query's clauses in the current scope, over rows of its own,
    /// put the scope back, and return what its last `RETURN` binds — what a
    /// `CALL` subquery hands the clauses after it — and what the rows it
    /// made were kept by.
    fn single(&mut self, q: &mut SingleQuery) -> Result<Handed, RunError> {
        self.steps.spend(self.vars.len());
        let outer = self.vars.clone();
        let outer_rows = std::mem::take(&mut self.rows);
        let r = self.clauses(&mut q.clauses);
        let returned = if matches!(q.clauses.last(), Some(Clause::Return { .. })) {
            std::mem::take(&mut self.vars)
        } else {
            BTreeMap::new()
        };
        self.vars = outer;
        let rows = std::mem::replace(&mut self.rows, outer_rows);
        r.map(|()| (returned, rows))
    }

    /// A query, or a `CALL` body importing `imports`: what it hands on.
    fn query(&mut self, q: &mut Query, imports: Option<&[String]>) -> Result<Handed, RunError> {
        // An arm that reads another namespace is looked at against that
        // namespace's columns, and checked by its source when it runs
        // (`federation::run_arm`).
        let graph = self.graph;
        match q {
            Query::Single(s) => match crate::federation::elsewhere(graph, s) {
                Some(ns) => self.remote(s, ns, imports),
                None => self.single(s),
            },
            Query::Union { arms, all } => {
                let tells_apart = !*all;
                let mut out: Option<BTreeMap<String, Flow>> = None;
                let mut rows = BTreeSet::new();
                for a in arms.iter_mut() {
                    let (r, kept) = match crate::federation::elsewhere(graph, a) {
                        Some(ns) => self.remote(a, ns, imports)?,
                        None => self.single(a)?,
                    };
                    rows.extend(kept);
                    // A UNION without ALL tells its rows apart by every
                    // column, as DISTINCT does (the R3 review of M24).
                    if tells_apart {
                        for f in r.values() {
                            self.used(f, Shape::Distinct)?;
                            rows.extend(f.taint.iter().copied());
                        }
                    }
                    out = Some(match out {
                        Some(o) => either(o, r),
                        None => r,
                    });
                }
                Ok((out.unwrap_or_default(), rows))
            }
        }
    }
}

/// Whether a query could touch one of `names` — conservatively: anything the
/// cheap walk cannot see inside (a subquery, a pattern predicate, a map
/// projection, a property looked up by name, a whole entity turned into a
/// map, a statement run nested) counts, and so does replacing a whole
/// property map.
struct Mentions<'a> {
    names: &'a BTreeSet<String>,
    params: &'a BTreeMap<String, Value>,
}

impl Mentions<'_> {
    fn expr(&self, e: &Expr) -> bool {
        match e {
            Expr::Prop(_, k) if self.names.contains(k.as_str()) => true,
            Expr::Map(kv) if kv.iter().any(|(k, _)| self.names.contains(k.as_str())) => true,
            Expr::ExistsSub(_)
            | Expr::CountSub(_)
            | Expr::RowsSub(_)
            | Expr::PatternPredicate(_)
            | Expr::PatternComp { .. }
            | Expr::MapProjection { .. }
            | Expr::ListPredicate { .. } => true,
            // A whole node or relationship turned into a value holds every
            // property it may open.
            Expr::Call { name, .. } if matches!(name.as_str(), "properties" | "apoc.convert.tojson") => true,
            Expr::HasLabels { of, .. } => self.expr(of),
            // A dynamic property lookup may name any property.
            Expr::Index(_, key) if !matches!(key.as_ref(), Expr::Int(_)) => true,
            _ => {
                let mut hit = false;
                crate::interp::for_each_child(e, &mut |c| hit = hit || self.expr(c));
                hit
            }
        }
    }

    fn opt(&self, e: &Option<Expr>) -> bool {
        e.as_ref().is_some_and(|e| self.expr(e))
    }

    /// Whether a call of procedure `name` names one of these properties in
    /// its configuration, for it to read or write
    /// ([`engram_proc::PropertyReads::ConfigKeys`]): an algorithm's weight
    /// names no property in an expression. One the statement computes as it
    /// runs may name any.
    fn config(&self, name: &str, args: &[Expr]) -> bool {
        let Some(sig) = engram_proc::lookup(name) else {
            return false;
        };
        let config = crate::config_names::of_call(sig, args, &|p| self.params.get(p).cloned());
        config.unread
            || config.keys.iter().any(|(_, named)| named.unread || named.names.iter().any(|p| self.names.contains(p)))
    }

    fn props(&self, p: &Option<Expr>) -> bool {
        match p {
            Some(Expr::Param(name)) => {
                matches!(self.params.get(name), Some(Value::Map(m)) if m.keys().any(|k| self.names.contains(k.as_str())))
            }
            other => self.opt(other),
        }
    }

    fn path(&self, p: &PathPattern) -> bool {
        self.props(&p.start.props) || p.hops.iter().any(|(r, n)| self.props(&r.props) || self.props(&n.props))
    }

    fn projection(&self, p: &engram_cypher::stmt::Projection) -> bool {
        p.items.iter().any(|i| self.expr(&i.expr))
            || p.order.iter().any(|o| self.expr(&o.expr))
            || self.opt(&p.skip)
            || self.opt(&p.limit)
    }

    fn set(&self, items: &[SetItem]) -> bool {
        items.iter().any(|i| match i {
            SetItem::Prop { base, key, value } => {
                self.names.contains(key.as_str()) || self.expr(base) || self.expr(value)
            }
            SetItem::Replace { .. } => true,
            SetItem::Merge { value, .. } => self.expr(value) || matches!(value, Expr::Param(_)),
            SetItem::Labels { .. } => false,
        })
    }

    fn clauses(&self, cs: &[Clause]) -> bool {
        cs.iter().any(|c| match c {
            Clause::Match { pattern, where_, .. } => pattern.paths.iter().any(|p| self.path(p)) || self.opt(where_),
            Clause::Unwind { expr, .. } => self.expr(expr),
            Clause::With { proj, where_ } => self.projection(proj) || self.opt(where_),
            Clause::Return { proj } => self.projection(proj),
            Clause::Create { pattern } => pattern.paths.iter().any(|p| self.path(p)),
            Clause::Merge { path, on_create, on_match } => self.path(path) || self.set(on_create) || self.set(on_match),
            Clause::Set { items } => self.set(items),
            Clause::Remove { items } => items.iter().any(|i| match i {
                RemoveItem::Prop { base, key } => self.names.contains(key.as_str()) || self.expr(base),
                RemoveItem::Labels { .. } => false,
            }),
            Clause::Delete { exprs, .. } => exprs.iter().any(|e| self.expr(e)),
            Clause::Foreach { source, updates, .. } => self.expr(source) || self.clauses(updates),
            Clause::MatchPaths(m) => m.exprs().into_iter().any(|(e, _)| match e {
                Expr::Param(_) => self.props(&Some(e.clone())),
                e => self.expr(e),
            }),
            Clause::CallSubquery { .. } | Clause::Named(_) => true,
            Clause::Use { .. } | Clause::Finish => false,
            Clause::Search(s) => {
                s.filters.iter().any(|f| self.names.contains(f.prop.as_str()) || self.expr(&f.operand))
                    || self.expr(&s.query)
                    || self.expr(&s.limit)
                    || s.skip.as_ref().is_some_and(|e| self.expr(e))
                    || self.opt(&s.post)
            }
            // A statement it runs may read one, and hand it back; a
            // procedure that reads every property yields them.
            Clause::CallProcedure { name, .. } if name == "engram.snapshot.run" || reads_every_property(name) => true,
            // A configuration that names one for the call to read or write.
            Clause::CallProcedure { name, args, .. } if self.config(name, args) => true,
            Clause::CallProcedure { args, where_, .. } => args.iter().any(|a| self.expr(a)) || self.opt(where_),
        })
    }

    fn query(&self, q: &Query) -> bool {
        match q {
            Query::Single(s) => self.clauses(&s.clauses),
            Query::Union { arms, .. } => arms.iter().any(|a| self.clauses(&a.clauses)),
        }
    }
}

/// Check a query's every use of an encrypted property before it runs, and
/// rewrite the equalities a searching session is answered through the blind
/// index. `None` — the query runs as written.
pub(crate) fn check_query(
    graph: &Graph,
    query: &Query,
    params: &mut BTreeMap<String, Value>,
) -> Result<Option<Query>, RunError> {
    let state = graph.columns.load_full();
    // The other namespaces of the statement's view it reads, when one is
    // installed: what one returns is held to that namespace's columns (the R3
    // review of M24). Those its `USE` clauses name — the server's view holds
    // no others — or every source of the view, for a statement that runs one
    // `engram.snapshot.run` hands it. None on the single-namespace path,
    // which allocates nothing here.
    let read = crate::federation::namespaces_read(graph, query);
    if state.is_empty() && !crate::federation::reads_encrypted_sources(graph, &read) {
        return Ok(None);
    }
    let sources = crate::federation::sources_of(graph, &read);
    if !sources.is_empty() {
        counted!("columns.statements checked against the columns of every namespace in their view");
    }
    check_with(graph, &state, sources, query, params)
}

/// [`check_query`] for one arm — a body read from another namespace, checked
/// against that namespace's columns when it runs (`federation.rs`). It reads
/// no third namespace.
pub(crate) fn check_single(
    graph: &Graph,
    arm: &SingleQuery,
    params: &mut BTreeMap<String, Value>,
) -> Result<Option<SingleQuery>, RunError> {
    let state = graph.columns.load_full();
    if state.is_empty() {
        return Ok(None);
    }
    let q = Query::Single(arm.clone());
    Ok(check_with(graph, &state, Vec::new(), &q, params)?.map(|q| match q {
        Query::Single(s) => s,
        Query::Union { .. } => unreachable!("a single arm stays single"),
    }))
}

fn check_with(
    graph: &Graph,
    state: &Arc<ColumnState>,
    sources: Vec<(u32, Arc<Graph>, ColumnGrants)>,
    query: &Query,
    params: &mut BTreeMap<String, Value>,
) -> Result<Option<Query>, RunError> {
    let spaces: BTreeMap<u32, Space> = sources.into_iter().map(|(ns, g, grants)| (ns, Space::of(g, &grants))).collect();
    // A body a USE reads is looked at against its source's columns, and its
    // source checks it again when it runs (`federation::run_arm`). A body of
    // THIS graph's own namespace is checked here like any other.
    // The common case, even on a graph with encrypted columns: a statement
    // that names none of them — nor any column of a namespace it reads — is
    // not copied or walked again.
    let names: std::borrow::Cow<'_, BTreeSet<String>> = if spaces.is_empty() {
        std::borrow::Cow::Borrowed(&state.names)
    } else {
        let mut all = state.names.clone();
        for sp in spaces.values() {
            all.extend(sp.state.names.iter().cloned());
        }
        std::borrow::Cow::Owned(all)
    };
    if !(Mentions {
        names: &names,
        params,
    })
    .query(query)
    {
        return Ok(None);
    }
    // A property the statement's reader was made without — encrypted since
    // the statement began — is one whose `DECRYPT` its session was never
    // asked about: a statement that names it is refused as one to run again,
    // not as one whose session may not read it, which a session that holds
    // `DECRYPT` on it was told before (ledger L-1899).
    if let Some(r) = graph.statement_reader().filter(|r| !Arc::ptr_eq(&r.state, state)) {
        let since: BTreeSet<String> = state
            .by_token
            .iter()
            .filter(|(t, _)| !r.state.by_token.contains_key(t))
            .map(|(_, (name, _))| name.clone())
            .collect();
        if !since.is_empty()
            && (Mentions {
                names: &since,
                params,
            })
            .query(query)
        {
            r.outdate();
            return Err(RunError::Graph(GraphError::ColumnsChanged));
        }
    }
    let reader = current_reader();
    let (decrypt, search) = match &reader {
        Some(r) => (r.decrypt.clone(), r.search.clone()),
        None => (BTreeSet::new(), BTreeSet::new()),
    };
    let by_name = state
        .by_token
        .iter()
        .map(|(t, (name, def))| (name.as_str(), (*t, def)))
        .collect();
    let mut q = query.clone();
    let mut c = Checker {
        graph,
        state,
        by_name,
        decrypt,
        search,
        here: graph.namespace().0,
        spaces: Spaces::of(spaces),
        peers: true,
        params,
        param_flows: BTreeMap::new(),
        param_rest: None,
        param_kinds: BTreeMap::new(),
        vars: BTreeMap::new(),
        rewrites: 0,
        reader,
        dry: false,
        in_run: false,
        rows: BTreeSet::new(),
        written: BTreeMap::new(),
        pinned: BTreeMap::new(),
        learned: 0,
        keeping: false,
        steps: Steps::of(query),
    };
    let checked = c.query(&mut q, None);
    #[cfg(test)]
    STEPS_USED_FOR_TEST.with(|used| used.set(c.steps.used.get()));
    // Before anything the walk says: a look ahead passes over what fails in
    // it, the bound and the statement's stop among it.
    c.steps.ended()?;
    checked?;
    Ok((c.rewrites > 0).then_some(q))
}

/// Refuse a schema command that would index or constrain an encrypted
/// property: every such structure is keyed by the value, and would hold the
/// column's plaintext — or, built over ciphertext, answer nothing.
pub(crate) fn check_schema(graph: &Graph, props: &[String]) -> Result<(), GraphError> {
    for p in props {
        if graph.is_encrypted_property(p) {
            sometimes!("columns.an index or constraint on an encrypted property was refused", true);
            return Err(GraphError::SchemaConflict(format!(
                "`{p}` is encrypted: an index or constraint over it would hold its values in the clear, so none may be declared. Decrypt the property first, or look it up by equality on a SEARCHABLE column."
            )));
        }
    }
    Ok(())
}

// ─── D3 registration ────────────────────────────────────────────────────────

/// Column encryption in the engine, as a registered subsystem.
pub struct ColumnCrypto;

impl Subsystem for ColumnCrypto {
    const NAME: &'static str = "column_crypto";

    fn register() -> Registration {
        Registration::new()
            .crash_point("columns.between_backfilled_rows")
            .crash_point("columns.between_resealed_rows")
            .sometimes("columns.an encrypted value was withheld from a session without DECRYPT")
            .sometimes("columns.a value under a destroyed column key read as absent")
            .sometimes("columns.a shape the column's mode does not answer was refused")
            .sometimes("columns.a use of an encrypted property without DECRYPT was refused")
            .sometimes("columns.a use of a value computed from an encrypted property was refused")
            .sometimes("columns.a property read off a value the checker cannot type was refused")
            .sometimes("columns.a SEARCH past its bound of values per statement was refused")
            .sometimes("columns.a SEARCH filter on an encrypted property was refused")
            .sometimes("columns.an equality was answered from the blind index")
            .sometimes("columns.an index or constraint on an encrypted property was refused")
            .sometimes("columns.an encrypted property's column was not cached")
            .sometimes("columns.caches of a newly encrypted property were dropped")
            .sometimes("columns.an encrypted property was withheld by the catalogue whatever its stored form")
            .sometimes("columns.a transaction open across a change of the column rules was refused at commit")
            .sometimes("columns.a write to a shredded property was refused by name")
            .sometimes("columns.a shredded property's blind rows were deleted with its catalogue row")
            .sometimes("columns.a value under a retiring generation was resealed under the newest")
            .counter("columns.values encrypted")
            .counter("columns.steps asked past the bound of a statement's check")
            .counter("columns.caches of a shredded realm's graph dropped")
            .counter("columns.values decrypted")
            .counter("columns.encrypted values refused")
            .counter("columns.blind index rows changed")
            .counter("columns.blind index lookups")
            .counter("columns.blind markers sealed")
            .counter("columns.blind rows whose marker did not open passed over")
            .counter("columns.values backfilled")
            .counter("columns.history purges an ENCRYPT asked for")
            .counter("columns.rewrite batches split after losing to writes")
            .counter("columns.rewrite rows left to the next pass after losing to writes")
            .counter("columns.column reads stopped between parts by their flag")
            .counter("columns.column rules moved")
            .counter("columns.commits refused across a change of the column rules")
            .counter("columns.backfill passes that rewrote values")
            .counter("columns.backfill batches run again after losing to a write")
            .counter("columns.blind index rows shredded")
            .counter("columns.rewrites stopped by a change of their property")
            .counter("columns.shredded values deleted from the clear")
            .counter("columns.values resealed")
            .counter("columns.retrieval structures built across an ENCRYPT of a property they hold not kept")
            .counter("columns.a structure of a graph that goes was not kept")
            .counter("columns.statements checked against the columns of every namespace in their view")
            .counter("columns.writes refused under a column key a restored key table closed")
            .counter("columns.plaintext values of an encrypted column read")
            .counter("columns.statements refused: their encrypted properties moved since they began")
            .gate(
                Gate::new(
                    "an encrypted value is opened only for a statement whose session holds DECRYPT on it",
                    Canary::new("g2-every-encrypted-value-opens-whatever-the-grants"),
                ),
            )
            .gate(
                Gate::new(
                    "no cache that outlives a statement holds an encrypted property",
                    Canary::new("g2-the-property-column-cache-keeps-an-encrypted-column"),
                ),
            )
            .gate(
                Gate::new(
                    "an order-dependent use of an encrypted property is refused by name under every mode",
                    Canary::new("d3-a-searchable-column-answers-a-range"),
                ),
            )
            .gate(
                Gate::new(
                    "a value computed from an encrypted property is used only as the property may be",
                    Canary::new("d3-an-alias-carries-no-taint"),
                ),
            )
            .gate(
                Gate::new(
                    "a property read off a value the checker cannot type is refused, never read as missing",
                    Canary::new("d3-an-unwound-variable-is-typed-as-a-value"),
                ),
            )
            .gate(
                Gate::new(
                    "a SEARCH looks up at most its bound of values in one statement",
                    Canary::new("d3-a-nested-statements-lookups-are-not-counted"),
                ),
            )
            .gate(
                Gate::new(
                    "the bound on a statement's SEARCH spans every namespace it reads",
                    Canary::new("d3-each-source-counts-its-own-lookups"),
                ),
            )
            .gate(
                Gate::new(
                    "what a value computed from an encrypted property decides is computed from it",
                    Canary::new("d3-a-comprehensions-filter-taints-nothing"),
                ),
            )
            .gate(Gate::new(
                "a transaction that wrote across a column key's new generation is refused at its commit",
                Canary::new("d3-a-write-across-a-column-keys-new-generation-commits"),
            ))
            .gate(
                Gate::new(
                    "an algorithm handed, or a search ranked by, a value computed from an encrypted property is \
                     refused to every session",
                    Canary::new("d3-a-calls-arguments-order-nothing"),
                )
                .and_canary(Canary::new("d3-a-full-text-questions-analyzer-orders-nothing")),
            )
            .gate(
                Gate::new(
                    "a property an equality holds equal to a value computed from an encrypted property is that value \
                     after it",
                    Canary::new("d3-an-equality-holds-no-property-equal"),
                ),
            )
            .gate(
                Gate::new(
                    "a value computed from an encrypted property is written only back into that property",
                    Canary::new("d3-a-write-checks-nothing-of-its-value"),
                ),
            )
            .gate(
                Gate::new(
                    "what another namespace returns is held to that namespace's columns",
                    Canary::new("d3-another-namespaces-arm-returns-values-of-no-source"),
                ),
            )
            .gate(
                Gate::new(
                    "a parallel stage decrypts exactly what the serial one does",
                    Canary::new("d3-a-parallel-stage-runs-without-the-statements-reader"),
                ),
            )
            .gate(
                Gate::new(
                    "a search is answered from the blind index, and an entity deleted leaves it",
                    Canary::new("d3-a-deleted-entity-stays-in-the-blind-index"),
                ),
            )
            .gate(
                Gate::new(
                    "the catalogue, not a stored value's tag, withholds an encrypted property from a session without DECRYPT",
                    Canary::new("g2-a-value-is-withheld-by-its-tag-alone"),
                ),
            )
            .gate(
                Gate::new(
                    "a backfill loses no write that races it and leaves no value in the clear",
                    Canary::new("d3-a-backfill-writes-outside-its-transaction"),
                ),
            )
            .gate(
                Gate::new(
                    "a statement opens no column value under a key whose destruction was recorded after it fetched \
                     the key",
                    Canary::new("d3-a-column-value-opens-under-a-key-dropped-mid-statement"),
                ),
            )
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    /// Morsels on real threads — the server pool's shape.
    struct Threads;

    impl crate::ScopedExec for Threads {
        fn width(&self) -> usize {
            3
        }
        fn for_each(&self, n: usize, f: &(dyn Fn(usize) + Sync)) {
            std::thread::scope(|sc| {
                for w in 0..3 {
                    sc.spawn(move || {
                        let mut i = w;
                        while i < n {
                            f(i);
                            i += 3;
                        }
                    });
                }
            });
        }
    }

    fn records(kind: Kind) -> KeyPrefix {
        KeyPrefix {
            realm: Realm(7),
            namespace: Namespace(1),
            kind,
            partition: engram_key::Partition(0),
        }
    }

    fn reader() -> Arc<ColumnReader> {
        let rng = Arc::new(engram_crypto::SystemKeyRng::new());
        let ring = Arc::new(KeyRing::new(
            Arc::new(engram_crypto::LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
            Arc::new(engram_crypto::MemoryKeyTable::new()),
            rng,
            engram_crypto::KeyRingConfig::default(),
        ));
        Arc::new(ColumnReader {
            realm: Realm(7),
            nodes: records(Kind::NODE),
            rels: records(Kind::EDGE),
            decrypt: BTreeSet::new(),
            search: BTreeSet::new(),
            keys: BTreeMap::new(),
            checked: AtomicU64::new(ring.key_changes()),
            ring,
            withdrawn: std::sync::Mutex::new(BTreeSet::new()),
            any_withdrawn: std::sync::atomic::AtomicBool::new(false),
            opened: Vec::new(),
            searched: AtomicU64::new(0),
            state: Arc::new(ColumnState::default()),
            live: Arc::new(arc_swap::ArcSwap::from_pointee(ColumnState::default())),
            outdated: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// An encrypted value's binding names its row and its property, each
    /// part on its own: another entity, another family's record of the same
    /// id, another property, another namespace — each binds differently
    /// (remediation plan L16).
    #[test]
    fn a_column_values_binding_names_its_row_and_its_property() {
        let (nodes, rels) = (records(Kind::NODE), records(Kind::EDGE));
        let mine = binding(&nodes, 1, 5);
        let sibling = KeyPrefix {
            namespace: Namespace(2),
            ..nodes
        };
        for (what, other) in [
            ("another entity", binding(&nodes, 2, 5)),
            ("a relationship of the same id", binding(&rels, 1, 5)),
            ("another property", binding(&nodes, 1, 6)),
            ("another namespace", binding(&sibling, 1, 5)),
        ] {
            assert_ne!(mine, other, "{what} binds as this row");
        }
        assert_eq!(mine, binding(&nodes, 1, 5), "deterministic: the binding holds no commit timestamp");
    }

    #[test]
    fn every_morsel_runs_under_the_statements_reader() {
        use crate::ScopedExec as _;
        let under = AtomicUsize::new(0);
        with_reader(Some(reader()), || {
            let carry = CarryReader {
                inner: Arc::new(Threads),
                reader: current_reader().expect("installed"),
            };
            carry.for_each(12, &|_| {
                if current_reader().is_some() {
                    under.fetch_add(1, Ordering::Relaxed);
                }
            });
        });
        assert_eq!(under.load(Ordering::Relaxed), 12, "every worker had the reader");
        // The control: the bare pool's workers do not — which is why it is
        // wrapped.
        let bare = AtomicUsize::new(0);
        with_reader(Some(reader()), || {
            Threads.for_each(12, &|_| {
                if current_reader().is_some() {
                    bare.fetch_add(1, Ordering::Relaxed);
                }
            });
        });
        assert_eq!(bare.load(Ordering::Relaxed), 0, "the control: a thread-local does not cross threads");
        assert!(current_reader().is_none(), "and none is left behind");
    }

    /// Every statement of the vendored openCypher TCK that parses as a query.
    pub(super) fn tck_corpus() -> Vec<Query> {
        fn files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for e in std::fs::read_dir(dir).expect("the TCK's features").flatten() {
                let p = e.path();
                if p.is_dir() {
                    files(&p, out);
                } else if p.extension().is_some_and(|x| x == "feature") {
                    out.push(p);
                }
            }
        }
        let mut paths = Vec::new();
        files(&std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../engram-tck/features"), &mut paths);
        paths.sort();
        let mut out = Vec::new();
        for p in paths {
            let text = std::fs::read_to_string(&p).expect("a feature file");
            let (mut inside, mut cur) = (false, String::new());
            for line in text.lines() {
                if line.trim() == "\"\"\"" {
                    if inside {
                        if let Ok(q) = engram_cypher::parse_statement(&cur) {
                            out.push(q);
                        }
                        cur.clear();
                    }
                    inside = !inside;
                } else if inside {
                    cur.push_str(line);
                    cur.push('\n');
                }
            }
        }
        out
    }

    /// What the column check costs a statement at plan time (remediation plan
    /// M24, budget RP11: plan time only, nothing per row), over the TCK's
    /// statements, on a graph whose columns the corpus names (`name`, `num`,
    /// `id`, `age`, all `SEARCHABLE`, under `DECRYPT` so every walk runs to
    /// its end) and on one whose column it never names (the pre-scan alone).
    /// One binary, arms interleaved, medians of seven rounds with their range.
    /// Ignored by default — a measurement, not a gate:
    ///
    /// ```text
    /// cargo test --release -p engram-graph --lib -- --ignored --nocapture the_column_check_costs
    /// ```
    #[test]
    #[ignore]
    fn the_column_check_costs_plan_time_only_over_the_tck_corpus() {
        use engram_crypto::{KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
        use std::time::Instant;
        let corpus = tck_corpus();
        let graph = |names: &[&str]| -> Graph {
            let rng = Arc::new(SystemKeyRng::new());
            let ring = Arc::new(KeyRing::new(
                Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
                Arc::new(MemoryKeyTable::new()),
                rng,
                KeyRingConfig::default(),
            ));
            let store = engram_store::Store::with_at_rest(engram_store::AtRest::new(Arc::clone(&ring), Arc::new(|| 1)));
            let g = Graph::new(store, Realm(7), Namespace(1));
            ring.provision(Realm(7), 1).expect("tenant key");
            let mut cat = ColumnCatalog::default();
            for n in names {
                let k = ring.create_column_key(Realm(7), 1).expect("column key");
                cat.columns.insert(n.to_string(), ColumnDef { mode: Mode::Searchable, keys: vec![k], audit_reads: false, state: ColumnPhase::Active });
            }
            g.set_columns(cat).expect("columns");
            g
        };
        let named = graph(&["name", "num", "id", "age"]);
        let unnamed = graph(&["zz_never_named"]);
        let walked: Vec<Query> = {
            let state = named.columns.load_full();
            corpus.iter().filter(|q| Mentions { names: &state.names, params: &BTreeMap::new() }.query(q)).cloned().collect()
        };
        // One round: ns per statement of the check alone, and how many it refused.
        let round = |g: &Graph, qs: &[Query]| -> (f64, usize) {
            let all = ColumnGrants::all(&g.column_catalog());
            let (out, _) = g
                .with_columns(&all, || {
                    let mut refused = 0;
                    let t = Instant::now();
                    for q in qs {
                        let mut params = BTreeMap::new();
                        if check_query(g, q, &mut params).is_err() {
                            refused += 1;
                        }
                    }
                    (t.elapsed().as_nanos() as f64 / qs.len() as f64, refused)
                })
                .expect("keys");
            out
        };
        let (mut a, mut b, mut c) = (Vec::new(), Vec::new(), Vec::new());
        let mut refused = 0;
        for _ in 0..7 {
            a.push(round(&named, &corpus).0);
            let (ns, r) = round(&named, &walked);
            c.push(ns);
            refused = r;
            b.push(round(&unnamed, &corpus).0);
        }
        let med = |mut v: Vec<f64>| {
            v.sort_by(f64::total_cmp);
            (v[v.len() / 2], v[0], v[v.len() - 1])
        };
        let ((am, alo, ahi), (bm, blo, bhi), (cm, clo, chi)) = (med(a), med(b), med(c));
        println!(
            "TCK corpus: {} statements, {} name an encrypted column ({refused} of those refused)\n\
             columns named, whole corpus:  {am:>8.0} ns per statement [{alo:.0}-{ahi:.0}]\n\
             columns named, those walked:  {cm:>8.0} ns per statement [{clo:.0}-{chi:.0}]\n\
             columns never named:          {bm:>8.0} ns per statement [{blo:.0}-{bhi:.0}]",
            corpus.len(),
            walked.len()
        );
        // What tells a build of M24 before its fix stage from one after it,
        // which name and refuse the same TCK statements: two of the fix
        // stage's failing-first shapes, refused by its checker and answered
        // by the one before. Asked after the rounds, so nothing timed changes.
        let probes = [
            ("rows", "MATCH (n) UNWIND range(1, n.num) AS i WITH n.name AS name, count(*) AS c RETURN name ORDER BY c"),
            ("presence", "MATCH (n) RETURN n.name ORDER BY size([i IN range(0, 20) WHERE range(0, n.num)[i] IS NULL])"),
        ];
        let all = ColumnGrants::all(&named.column_catalog());
        let (outcomes, _) = named
            .with_columns(&all, || {
                probes
                    .iter()
                    .map(|(what, s)| {
                        let q = engram_cypher::parse_statement(s).expect("a probe parses");
                        let refused = check_query(&named, &q, &mut BTreeMap::new()).is_err();
                        format!("{what} {}", if refused { "refused" } else { "answered" })
                    })
                    .collect::<Vec<_>>()
            })
            .expect("keys");
        println!("the fix stage's probes: {}", outcomes.join(", "));
    }
}

#[cfg(test)]
#[path = "column_check_steps_tests.rs"]
pub(crate) mod step_tests;
