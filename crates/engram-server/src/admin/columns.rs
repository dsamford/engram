//! Column encryption's statements (security milestone §6.5): column keys,
//! encrypted properties, and what reading them costs on the record.
//!
//! | statement | needs |
//! |---|---|
//! | `CREATE`/`ROTATE COLUMN KEY`, `ALTER PROPERTY … ENCRYPT` | `TenantSchema(r)`, or `ManageKeys` |
//! | `DROP COLUMN KEY … CASCADE`, `ALTER PROPERTY … DECRYPT FORCE`, `ROTATE COLUMN KEY … RESEAL` | the same, and a second principal holding it |
//! | `ALTER PROPERTY … AUDIT READS` | `TenantSchema(r)`, or `ManageGrants` |
//! | `ALTER PROPERTY … NO AUDIT READS` | `ManageGrants`, and a second principal holding it |
//! | `SHOW ENCRYPTED PROPERTIES` | a tenant right for its realm's share; `ShowPrivileges`, `ReadAudit` or `ManageKeys` for every graph |
//!
//! A column key is the key ring's: random, wrapped by the realm's custodian
//! and not by the tenant key, recorded in the key table. The catalogue holds
//! only its name and generations, and which properties it encrypts in which
//! mode — policy, not secrets. Every change is written to the catalogue, then
//! installed on the live graph, so a restart installs the same thing from the
//! same rows.
//!
//! An encrypted property has a state in the catalogue (remediation plan H13):
//! `PENDING` from `ENCRYPT` until its backfill has rewritten every value in
//! the clear, then `ACTIVE`; `SHREDDED` once `DROP COLUMN KEY … CASCADE`
//! destroyed its key. The state, not a stored value's form, withholds the
//! property from a session without `DECRYPT`, so a value the backfill has not
//! reached yet is never read as an unencrypted one; a boot finishes every
//! backfill still `PENDING`; and a shredded property refuses writes by name
//! rather than storing them in the clear, and keeps no value in the clear: a
//! drop deletes what a `PENDING` column's backfill never reached once the
//! shred is recorded, and a boot finishes a drop, or that deletion, a stop
//! interrupted. An `ENCRYPT` asks again, where it commits, whether its key
//! is still held: nothing orders it against a drop of the key. A
//! `DECRYPT FORCE` records the property `DECRYPTING` before it rewrites a
//! value, so a stop part of the way leaves a row a boot finishes it from
//! (the library review's #15).
//!
//! `ROTATE COLUMN KEY … RESEAL` (remediation plan NEW-7) rewrites every
//! value of a key's properties under a new generation and then destroys the
//! older ones, on a second principal's word. The new generation and a
//! `RESEALING` row are recorded in one commit; each batch the rewrite commits
//! carries the row forward; a commit that records no value left under the
//! old generations takes them out of the key; and only then are they
//! destroyed. A boot finishes a reseal from whichever of those it finds. The
//! old generations leave the key's row before they are destroyed, so a boot
//! never takes a reseal for a drop it should finish.
//!
//! Every install of a graph's columns reads the policy and stores it on the
//! graph under the lock every publication takes, so installs land in the
//! order the catalogues were published.
//!
//! **The record of reads is not the auditor's to change** (security
//! milestone §4.4, remediation plan M12). The auditor reads the trail and
//! changes nothing; switching a column's reads off the record hides what it
//! exists to see, so that is a security administrator's, on a second one's
//! word. A tenant's administrator may put its own columns' reads on the
//! record, and a security administrator may too.

use engram_audit::AuditEvent;
use engram_authz::{
    AdminRight, CatalogueRow, ColumnPhase, ColumnReseal, EncryptedColumn, GraphColumns, PolicySnapshot, RequestOp,
    ResealPhase, SessionPolicy,
};
use engram_bolt::{AdminContext, AdminRefusal};
use engram_crypto::column::Mode;
use engram_crypto::{KeyEpoch, KeyId};
use engram_cypher::Value;
use engram_graph::{Backfill, ColumnCatalog, ColumnDef, QueryResult};
use engram_key::{Namespace, Realm};
use engram_observe::{counted, sometimes};

use super::{
    AUTHZ_NS, Administration, CustodianAnswer, catalogue_write_in_graph, ddl_on, deny, done, failed, failed_over,
    failed_saying, invalid, listed, record, refusal_in_graph, reserved_realm, table, text,
};

/// A `SEARCHABLE` column whose values repeat this much — fewer distinct values
/// than a tenth of its rows, over at least this many rows — is warned about:
/// counting each tag's occurrences is enough to guess what it is.
const LOW_CARDINALITY_ROWS: u64 = 100;

/// What a statement on column key `name` of graph `(realm, ns)` acted on,
/// for its DDL record (the remediation plan's audit follow-ups).
fn column_key_of(realm: Realm, ns: Namespace, name: &str) -> engram_audit::DdlTarget {
    engram_audit::DdlTarget::graph(realm, ns).column_key(name)
}

/// The graph catalogue a policy snapshot says `(realm, ns)` has.
///
/// A property whose column key the catalogue no longer holds is shredded,
/// whatever its row says: the key is gone, so nothing can open or encrypt a
/// value of it, and reading it as unencrypted would store the next write in
/// the clear.
pub fn catalog_for(snap: &PolicySnapshot, realm: Realm, ns: Namespace) -> ColumnCatalog {
    let mut cat = ColumnCatalog::default();
    let Some(g) = snap.columns_of(realm, ns) else {
        return cat;
    };
    for (property, c) in &g.props {
        // A property being returned to plaintext is encrypted no more: it is
        // written in the clear, and what of it is still sealed opens for no
        // one until its rewrite reaches it (the library review's #15).
        if c.state == ColumnPhase::Decrypting {
            continue;
        }
        cat.columns.insert(property.clone(), column_def(g, realm, ns, c));
    }
    cat
}

/// Column key generation `generation` of graph `(realm, ns)`, as the key ring
/// holds it: a key of the graph's namespace ([`KeyId::column`]; remediation
/// plan L-864), wrapped under the namespace's identity, so the namespace's
/// drop takes it from a key-table backup too where its custodian keeps a key
/// per namespace.
pub(super) fn column_key(realm: Realm, ns: Namespace, generation: u32) -> KeyId {
    KeyId::column(realm, ns, KeyEpoch(generation))
}

/// Move every column key generation `snap`'s catalogue names that the key
/// ring holds as a key of the realm as a whole — the only shape an earlier
/// build made — to its graph's namespace
/// ([`engram_crypto::KeyRing::move_column_key`]; remediation plan L-864): at
/// boot, before any graph is served, so a key table an earlier build wrote
/// has every column key rewrapped under its namespace's identity once, and,
/// under OpenBao, under the namespace's own Transit key, which the
/// namespace's drop deletes. A dropped namespace's and a shredded realm's
/// generations are destroyed, not moved. One that could not be moved — its
/// custodian did not answer — is said, and is moved by the server as soon as
/// its custodian answers ([`Administration::move_column_keys_left`];
/// L-1565): meanwhile a statement opens its values under the id it was made
/// with, and nothing is sealed under it. What to say, and how many are left
/// to move.
pub(super) fn move_column_keys(ring: &engram_crypto::KeyRing, snap: &PolicySnapshot, now_ms: u64) -> (Vec<String>, usize) {
    let mut said = Vec::new();
    let mut moved = 0u64;
    let mut left = 0usize;
    for ((realm, ns), g) in snap.column_graphs() {
        if snap.is_dropped(*realm, *ns) || snap.is_shredded(*realm) {
            continue;
        }
        for generation in every_generation(g) {
            match ring.move_column_key(*realm, *ns, KeyEpoch(generation), now_ms) {
                Ok(true) => moved += 1,
                Ok(false) => {}
                Err(e) => {
                    left += 1;
                    said.push(format!(
                        "generation {generation} of a column key of graph {}/{} could not be moved under its namespace's own key: {e}; its values are read meanwhile, writes to its properties are refused until it is moved, and the server moves it once its key manager answers",
                        realm.0, ns.0
                    ));
                }
            }
        }
    }
    if moved > 0 {
        counted!("admin.column key generations moved under their namespace's key at boot", moved);
        said.push(format!(
            "{moved} column key generation(s) an earlier build made as keys of their realm were moved under their graphs' namespaces' own keys, once; a key-table backup taken before this start keeps their earlier wrapping until it expires"
        ));
    }
    (said, left)
}

/// Column `c` of graph `g` of `(realm, ns)`, as its graph installs it: under
/// its key's generations, or under none — shredded — once the catalogue no
/// longer holds the key.
fn column_def(g: &GraphColumns, realm: Realm, ns: Namespace, c: &EncryptedColumn) -> ColumnDef {
    let generations = match (c.state, g.keys.get(&c.key)) {
        (ColumnPhase::Shredded, _) | (_, None) => None,
        (_, Some(generations)) => Some(generations),
    };
    let state = match (c.state, generations) {
        (_, None) => engram_graph::ColumnPhase::Shredded,
        (ColumnPhase::Pending, _) => engram_graph::ColumnPhase::Pending,
        _ => engram_graph::ColumnPhase::Active,
    };
    ColumnDef {
        mode: if c.searchable { Mode::Searchable } else { Mode::Randomized },
        keys: generations
            .into_iter()
            .flatten()
            .map(|e| column_key(realm, ns, *e))
            .collect(),
        audit_reads: c.audit_reads,
        state,
    }
}

/// The reseal of column key `name` of `(realm, ns)`, if one is recorded.
fn reseal_of(snap: &PolicySnapshot, realm: Realm, ns: Namespace, name: &str) -> Option<ColumnReseal> {
    snap.columns_of(realm, ns).and_then(|g| g.reseals.get(name).cloned())
}

/// Every generation of column key `name` in graph `g`, ascending, each once:
/// the ones the key holds, and the ones a reseal of it names. A reseal's
/// commit takes its old generations out of the key before it destroys them,
/// so a stop or a key table that fails between the two leaves them live and
/// named by the reseal alone: whatever destroys the key destroys them with it
/// (the R3 review of NEW-3).
fn generations_of(g: &GraphColumns, name: &str) -> Vec<u32> {
    let mut all: std::collections::BTreeSet<u32> = g.keys.get(name).into_iter().flatten().copied().collect();
    if let Some(r) = g.reseals.get(name) {
        all.extend(r.from.iter().copied());
        all.insert(r.to);
    }
    all.into_iter().collect()
}

/// Whether a drop of column key `name` shreds property column `c`, and
/// deletes what of it is in the clear: one the key encrypts, unless it is
/// being returned to plaintext, which is written in the clear and stays so.
fn shreds(c: &EncryptedColumn, name: &str) -> bool {
    c.key == name && c.state != ColumnPhase::Decrypting
}

/// Every generation of every column key of graph `g` ([`generations_of`]),
/// ascending, each once: what a drop of its namespace destroys.
pub(super) fn every_generation(g: &GraphColumns) -> Vec<u32> {
    let names: std::collections::BTreeSet<&String> = g.keys.keys().chain(g.reseals.keys()).collect();
    let all: std::collections::BTreeSet<u32> = names.into_iter().flat_map(|n| generations_of(g, n)).collect();
    all.into_iter().collect()
}

/// Every catalogue row of graph `g` of `(realm, ns)` — its column keys, its
/// encrypted properties and its keys' reseals: what the drop of its
/// namespace, or of its realm, deletes.
pub(super) fn column_rows(realm: Realm, ns: Namespace, g: &GraphColumns) -> Vec<CatalogueRow> {
    let keys = g.keys.iter().map(|(name, generations)| CatalogueRow::ColumnKey {
        realm,
        ns,
        name: name.clone(),
        generations: generations.clone(),
    });
    let props = g.props.iter().map(|(p, c)| property_row(realm, ns, p, c));
    let reseals = g.reseals.iter().map(|(name, r)| reseal_row(realm, ns, name, r));
    keys.chain(props).chain(reseals).collect()
}

/// Whether `ring` holds destroyed every generation `rows` name — a column
/// key's, a reseal's. One the ring does not answer for is not taken for
/// destroyed: the rows that name it are what a later start destroys it by.
fn named_generations_destroyed(ring: &engram_crypto::KeyRing, realm: Realm, rows: &[CatalogueRow]) -> bool {
    rows.iter()
        .flat_map(|row| match row {
            CatalogueRow::ColumnKey { ns, generations, .. } => generations.iter().map(|g| (*ns, *g)).collect(),
            CatalogueRow::ColumnReseal { ns, from, to, .. } => from.iter().copied().chain([*to]).map(|g| (*ns, g)).collect(),
            _ => Vec::new(),
        })
        .all(|(ns, g)| matches!(ring.is_destroyed(column_key(realm, ns, g)), Ok(true)))
}

/// Whether the work on this thread was told to stop: the flag it runs under
/// ([`engram_graph::with_cancel`]), which on the `backfill-resume` thread is
/// the database's stop (L-1542). Asked between the jobs a start resumes, so
/// none is begun once it is set; a column rewrite under way asks it between
/// its batches. The flag is read here, not through the engine's checkpoint,
/// which a measurement build compiles out: a stop ends a start's jobs in
/// every build.
fn told_to_stop() -> bool {
    engram_cypher::cancel::current().is_some_and(|f| f.load(std::sync::atomic::Ordering::Acquire))
}

thread_local! {
    /// Whether this thread is resuming what an earlier stop left, while a
    /// [`Resuming`] lives.
    static RESUMING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// While this lives, this thread resumes what an earlier stop left — the
/// jobs of [`Administration::resume_shreds`],
/// [`Administration::resume_backfills`] and
/// [`Administration::resume_reseals`] — whose cancel flag is the database's
/// stop ([`told_to_stop`]), and runs no statement: a rewrite that flag ended
/// was ended by the stop, and is said so ([`Cause`]). Dropped, the thread
/// says what it said before.
struct Resuming(bool);

impl Resuming {
    fn enter() -> Resuming {
        Resuming(RESUMING.with(|r| r.replace(true)))
    }
}

impl Drop for Resuming {
    fn drop(&mut self) {
        RESUMING.with(|r| r.set(self.0));
    }
}

/// A column rewrite's error, as the refusal or the line that names it says
/// its cause. A rewrite its cancel flag ended
/// ([`engram_graph::GraphError::Cancelled`]) is a statement told to stop —
/// its timeout, its client's RESET — and the error says so; but a start
/// [`Resuming`] what a stop left runs no statement, and its flag is the
/// database's stop, so there it is said as the database stopping. Said as a
/// statement cancelled, the line a start wrote of the job the stop ended
/// named a statement that never ran (L-1683).
struct Cause<'a>(&'a engram_graph::GraphError);

impl std::fmt::Display for Cause<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            engram_graph::GraphError::Cancelled if RESUMING.with(std::cell::Cell::get) => {
                f.write_str("the database is stopping")
            }
            e => std::fmt::Display::fmt(e, f),
        }
    }
}

impl CustodianAnswer for Cause<'_> {
    fn custodian_answer(&self) -> Option<String> {
        self.0.custodian_answer()
    }
}

/// What a start says of the `n` jobs of one kind, `what`, it did not begin
/// because the database is stopping: each is left as an earlier stop left
/// it, for the next start.
fn left_for_the_next_start(n: usize, what: &str) -> String {
    format!("the database is stopping: {n} {what} left by an earlier stop were not begun, and the next start finishes them")
}

/// What a start says of the `n` things of one kind, `what`, it did not look
/// at because the database is stopping, and what the next start does with
/// each, `then`. Whether one holds a job at all is learnt only by looking —
/// a shredded property's values counted in the clear, a dropped graph's
/// generations asked of the key ring — so they are said as not looked at:
/// said as jobs left, a property with nothing in the clear was reported as
/// values of it left there (L-1542).
fn not_looked_at(n: usize, what: &str, then: &str) -> String {
    format!("the database is stopping: {n} {what} were not looked at, and the next start {then}")
}

/// The catalogue row of column key `name`'s reseal `r`.
fn reseal_row(realm: Realm, ns: Namespace, name: &str, r: &ColumnReseal) -> CatalogueRow {
    CatalogueRow::ColumnReseal {
        realm,
        ns,
        name: name.into(),
        from: r.from.clone(),
        to: r.to,
        cursor: r.cursor,
        state: r.state,
    }
}

/// Whether this thread's reseal skips its last count of the values left
/// under the old generations: never, outside the test build. The reseal-rate
/// measurement times a reseal without it, to learn what the count costs
/// where the reseal makes it (V12, F192.a).
#[cfg(not(test))]
const fn last_count_skipped() -> bool {
    false
}

#[cfg(test)]
fn last_count_skipped() -> bool {
    SKIP_LAST_COUNT.with(std::cell::Cell::get)
}

#[cfg(test)]
thread_local! {
    /// Test only: what [`last_count_skipped`] answers on this thread.
    pub(super) static SKIP_LAST_COUNT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Refuse `word` — `what`, to column key `key` of `(realm, ns)` — while the
/// key is being resealed (remediation plan NEW-7): another rotation would
/// move the generation the reseal writes under, a property encrypted under
/// it would be backfilled under a first generation the reseal retires, and
/// one decrypted would need the generations it destroys. The refusal says
/// what finishes the reseal: its statement run again, or the next start —
/// but for a reseal whose new generation a restored key table shut, which
/// only its statement does, beginning it again under a fresh generation; a
/// start says so, and finishes nothing (the M18+M19 review's follow-up).
fn refuse_while_resealing(
    ring: Option<&engram_crypto::KeyRing>,
    snap: &PolicySnapshot,
    realm: Realm,
    ns: Namespace,
    key: &str,
    word: &str,
    what: &str,
) -> Result<(), AdminRefusal> {
    let Some(reseal) = reseal_of(snap, realm, ns, key) else {
        return Ok(());
    };
    sometimes!("admin.a change to a column key being resealed was refused by name", true);
    let statement = format!("ROTATE COLUMN KEY {key} ON GRAPH {}/{} RESEAL", realm.0, ns.0);
    let finishes = match ring
        .filter(|_| reseal.state == ResealPhase::Resealing)
        .and_then(|ring| shut(ring, realm, ns, reseal.to))
    {
        Some(how) => format!(
            "the reseal cannot finish under its new generation — {} — and {statement} begins it again under a fresh one",
            shut_said(reseal.to, how)
        ),
        None => format!("running {statement} again, or the next start, finishes it"),
    };
    Err(invalid(format!(
        "{word} is refused: column key {key} of graph {}/{} is being resealed, and {what} waits until the reseal finishes. SHOW ENCRYPTED PROPERTIES says how many values remain; {finishes}",
        realm.0, ns.0
    )))
}

/// The catalogue row of `property`, encrypted as `c` says.
fn property_row(realm: Realm, ns: Namespace, property: &str, c: &EncryptedColumn) -> CatalogueRow {
    CatalogueRow::EncryptedProperty {
        realm,
        ns,
        property: property.into(),
        searchable: c.searchable,
        key: c.key.clone(),
        audit_reads: c.audit_reads,
        state: c.state,
    }
}

fn may_columns(p: &SessionPolicy, realm: Realm) -> bool {
    p.has_right(AdminRight::TenantSchema(realm)) || p.has_right(AdminRight::ManageKeys)
}

/// Whether `p` lists the encrypted properties of every graph.
fn lists_encrypted_everywhere(p: &SessionPolicy) -> bool {
    p.has_right(AdminRight::ShowPrivileges) || p.has_right(AdminRight::ReadAudit) || p.has_right(AdminRight::ManageKeys)
}

/// Whether any generation of `generations`, of graph `(realm, ns)`'s column
/// key, is destroyed in the key ring.
fn any_destroyed(ring: &engram_crypto::KeyRing, realm: Realm, ns: Namespace, generations: &[u32]) -> bool {
    generations
        .iter()
        .any(|e| ring.is_destroyed(column_key(realm, ns, *e)).unwrap_or(false))
}

/// How a restored key table left a column generation (remediation plan M19),
/// or that the table never held it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Shut {
    /// Its nonce-stream fence closed: what was sealed under it opens, and
    /// nothing more is sealed under it.
    Closed,
    /// Not in the table at all — made after the copy the table was put back
    /// from: nothing is sealed under it, and nothing sealed under it opens.
    Lost,
    /// Not in the table, and no restore of it lost it (L-1567, after L-1406):
    /// never made, so the catalogue that names it was altered or damaged,
    /// and a statement that needs it is refused by name.
    NeverMade,
}

/// How a restored key table shut column generation `generation` of graph
/// `(realm, ns)`, if it did, or whether the table never held it. A table that
/// does not answer is taken to hold the generation open: a write under it
/// then fails, and says why, as itself.
fn shut(ring: &engram_crypto::KeyRing, realm: Realm, ns: Namespace, generation: u32) -> Option<Shut> {
    let id = column_key(realm, ns, generation);
    if !ring.in_table(id).unwrap_or(true) {
        // One the table cannot say it lost was never made: refused by name
        // where it is needed, as the column reader refuses it.
        return Some(if ring.lost_in_restore(id).unwrap_or(true) { Shut::Lost } else { Shut::NeverMade });
    }
    ring.fence_closed(id).unwrap_or(false).then_some(Shut::Closed)
}

/// The generation column key `name` of graph `g` seals under — its newest,
/// as its graph installs it — and how, when a restored key table shut it
/// (remediation plan M19): a write to one of its properties is refused until
/// the key is rotated.
fn closed_generation(ring: &engram_crypto::KeyRing, g: &GraphColumns, realm: Realm, ns: Namespace, name: &str) -> Option<(u32, Shut)> {
    let newest = *g.keys.get(name)?.last()?;
    shut(ring, realm, ns, newest).map(|how| (newest, how))
}

/// Generation `generation`, shut as `how`, said.
fn shut_said(generation: u32, how: Shut) -> String {
    match how {
        Shut::Closed => format!(
            "the nonce streams of its generation {generation} were closed when the key table was found restored from an older copy"
        ),
        Shut::Lost => format!(
            "its generation {generation} is lost, because the key table was restored from a copy taken before that generation was made"
        ),
        Shut::NeverMade => format!(
            "its generation {generation} was never made: the key table never held it and no restore of the table lost it, so the catalogue that names it was altered or damaged"
        ),
    }
}

/// The generations of `generations` that column key `name` of graph `g`
/// names and the key table never held, no restore of it having lost them:
/// never made (L-1567).
fn never_made(ring: &engram_crypto::KeyRing, g: &GraphColumns, realm: Realm, ns: Namespace, name: &str) -> Vec<u32> {
    g.keys
        .get(name)
        .into_iter()
        .flatten()
        .copied()
        .filter(|e| shut(ring, realm, ns, *e) == Some(Shut::NeverMade))
        .collect()
}

/// What a column key of graph `g` a restored key table shut is opened by: a
/// rotation, whose new generation's streams no one has used — or, while a
/// reseal of the key is recorded, which refuses another rotation, the
/// reseal's own statement, which begins it again under a new generation.
/// Every value sealed under a generation the table holds keeps opening.
fn reopened_by(g: &GraphColumns, realm: Realm, ns: Namespace, name: &str) -> String {
    let reseal = if g.reseals.contains_key(name) { " RESEAL" } else { "" };
    format!("ROTATE COLUMN KEY {name} ON GRAPH {}/{}{reseal}", realm.0, ns.0)
}

/// The generations of `generations` a reseal moves values from: every one but
/// those a restored table lost. One of those opens nothing, so its values
/// cannot move and would keep the reseal from ever finishing; the reseal
/// retires it with the generations it moves from, and destroys it with them
/// (L-1531), its tombstone keeping it from being made again under the id its
/// values carry (remediation plan M19). One never made is moved from, so the
/// rewrite that needs it refuses it by name.
fn resealable(ring: &engram_crypto::KeyRing, realm: Realm, ns: Namespace, generations: &[u32]) -> Vec<u32> {
    generations
        .iter()
        .copied()
        .filter(|e| shut(ring, realm, ns, *e) != Some(Shut::Lost))
        .collect()
}

/// The newest column generation any graph of `realm` names, in a key or a
/// reseal: what a new generation is made past
/// ([`engram_crypto::KeyRing::create_column_key_past`]), so one a restored key
/// table lost is never made again under the id its values carry.
fn newest_named(snap: &PolicySnapshot, realm: Realm) -> Option<KeyEpoch> {
    snap.column_graphs()
        .filter(|((r, _), _)| *r == realm)
        .flat_map(|(_, g)| every_generation(g))
        .max()
        .map(KeyEpoch)
}

/// Which of `made`, column key generations of `realm` that statements of
/// this directory made and recorded made for it (L-1795), a column key of
/// `snap`'s catalogue names, or a reseal of one ([`every_generation`]):
/// `(named, unnamed)`. Each was made for its namespace's graph, and is named
/// there or nowhere.
fn named_or_not(snap: &PolicySnapshot, realm: Realm, made: Vec<KeyId>) -> (Vec<KeyId>, Vec<KeyId>) {
    let named: std::collections::BTreeSet<(Namespace, u32)> = snap
        .column_graphs_of(realm)
        .flat_map(|((_, ns), g)| every_generation(g).into_iter().map(move |e| (*ns, e)))
        .collect();
    made.into_iter().partition(|id| id.ns.is_some_and(|ns| named.contains(&(ns, id.epoch.0))))
}

/// A new generation of a column key of the graph in namespace `ns` of
/// `realm`, past `past` — the newest generation the catalogue named in the
/// realm when the statement checked it ([`newest_named`]) — made for a column
/// statement outside administration's `lock` (L-1709). Under a realm whose
/// keys its tenant holds, the making is a round trip to the tenant's key
/// manager, bounded only by its timeout: made under `lock`, it held up every
/// other tenant's administration while that key manager answered. The
/// statement holds its realm's column statements from its checks to its
/// commit, asks again under `lock` what it checked, and destroys a key it
/// does not commit there ([`unmade`], [`refused_after_making`]). `what` names
/// the key in a refusal.
///
/// Made for a catalogue kept in the data directory `directory`, the key
/// table records, in the write that makes the generation, that this
/// directory made it (L-1795): a commit that fails may have landed, so the
/// statement leaves such a generation live, and the record is what tells
/// the next start of this directory — and no other served with the same
/// keys, nor the start of the process that made it — to destroy it where
/// its catalogue does not name it. The statement settles the record once
/// its commit lands ([`landed`]).
fn made_outside_the_lock(
    ring: &engram_crypto::KeyRing,
    directory: Option<&str>,
    realm: Realm,
    ns: Namespace,
    past: Option<KeyEpoch>,
    now_ms: u64,
    what: &str,
) -> Result<KeyId, AdminRefusal> {
    match directory {
        Some(dir) => ring.create_column_key_for(realm, ns, past, now_ms, dir),
        None => ring.create_column_key_in(realm, ns, past, now_ms),
    }
    .map_err(|e| failed_over(realm, what, &e))
}

/// The catalogue commit that names `id`, a generation a column statement
/// made outside `lock` ([`made_outside_the_lock`]), landed: the key table's
/// record that this directory made it and does not name it yet is settled
/// (L-1795). One that cannot be settled now stays recorded, and the next
/// start, whose catalogue names the generation, keeps it and settles it
/// then: counted, and the statement, whose change is made, is not refused.
///
/// Called once the statement has let `lock` go, and while it still holds
/// its realm's column statements: the settlement is a durable key-table
/// change — under OpenBao, a round trip for the anchor — that held up every
/// other tenant's administration under `lock` (L-1709), and the realm's hold
/// keeps it ordered against a start's sweep of the records
/// ([`Administration::destroy_unnamed_column_keys`]).
fn landed(ring: &engram_crypto::KeyRing, id: KeyId) {
    if ring.settle_column_keys_made(&[id]).is_err() {
        counted!("admin.column key generations left recorded as made after their commit landed");
    }
}

/// Destroy `id`, the generation a column statement made outside `lock`
/// ([`made_outside_the_lock`]) and does not commit: named by no column key,
/// it would be destroyed by no drop of the key or of its namespace. Its
/// destruction is recorded before anything of it is destroyed, and one that
/// stops after the record is finished by the next start; one left live is
/// destroyed by the next start of this directory, which its record names
/// ([`Administration::destroy_unnamed_column_keys`]). `Err` says what became
/// of it.
fn unmade(ring: &engram_crypto::KeyRing, id: KeyId, now_ms: u64) -> Result<(), String> {
    ring.destroy_ids(&[id], now_ms).map_err(|d| {
        let left = if ring.destruction_recorded(id) {
            "its destruction is recorded, and the next start finishes it"
        } else {
            "it is left live, named by no column key, and the next start of the data directory it was made for destroys it"
        };
        format!("destroying the generation made for it ({id}) failed: {d} — {left}")
    })
}

/// `e`, the refusal of a column statement where it commits, with the
/// generation `id` it made outside `lock` destroyed ([`unmade`]), and said
/// if that failed.
fn refused_after_making(ring: &engram_crypto::KeyRing, id: KeyId, now_ms: u64, mut e: AdminRefusal) -> AdminRefusal {
    if let Err(why) = unmade(ring, id, now_ms) {
        e.message.push_str(&format!("; {why}"));
    }
    e
}

/// Whether a column key of `realm` with generations `generations` is due its
/// scheduled rotation at `now_ms` (`[keys] column_rotation_days`): its newest
/// generation is `period_ms` old, as the key table records it. One the table
/// holds no live row of has no age, and is left: a generation a drop
/// destroyed seals nothing again, and one a restored table lost is named at
/// every start with the rotation that opens it.
fn overdue(
    ring: &engram_crypto::KeyRing,
    realm: Realm,
    ns: Namespace,
    generations: &[u32],
    now_ms: u64,
    period_ms: u64,
) -> bool {
    let Some(newest) = generations.last() else {
        return false;
    };
    matches!(
        ring.created_at(column_key(realm, ns, *newest)),
        Ok(Some(at)) if now_ms.saturating_sub(at) >= period_ms
    )
}

/// Refuse `ENCRYPT` of `property` while its `DECRYPT FORCE` has values still
/// to return to plaintext (the library review's #15): encrypted again under
/// another key, those still sealed under the old one would open under
/// neither column, and the decrypt that finishes them would find its
/// property encrypted.
fn refuse_decrypting(property: &str, now: Option<&EncryptedColumn>, realm: Realm, ns: Namespace) -> Result<(), AdminRefusal> {
    if now.is_some_and(|c| c.state == ColumnPhase::Decrypting) {
        return Err(invalid(format!(
            "ENCRYPT of `{property}` is refused: its DECRYPT FORCE on graph {}/{} has values still sealed to return to plaintext. Running DECRYPT FORCE again, or the next start, finishes it",
            realm.0, ns.0
        )));
    }
    Ok(())
}

/// The column `ENCRYPT` of `property` under `key` records over `now`, the
/// property's row as it stands, or the refusal of it by name. `PENDING`
/// until its backfill finishes; running the statement again over a column
/// already `ACTIVE` only looks again. A shredded property may be encrypted
/// afresh, under any key: nothing of it opens.
fn column_to_encrypt(
    property: &str,
    now: Option<&EncryptedColumn>,
    key: &str,
    searchable: bool,
) -> Result<EncryptedColumn, AdminRefusal> {
    let existing = now.filter(|c| !matches!(c.state, ColumnPhase::Shredded | ColumnPhase::Decrypting));
    if let Some(existing) = existing {
        if existing.key != key || existing.searchable != searchable {
            return Err(invalid(format!(
                "`{property}` is already encrypted, {} under {}: decrypt it first to change either",
                if existing.searchable { "SEARCHABLE" } else { "RANDOMIZED" },
                existing.key
            )));
        }
    }
    Ok(EncryptedColumn {
        searchable,
        key: key.into(),
        audit_reads: now.is_some_and(|c| c.audit_reads),
        state: match existing {
            Some(c) if c.state == ColumnPhase::Active => ColumnPhase::Active,
            _ => ColumnPhase::Pending,
        },
    })
}

/// A column key's drop, recorded and published: what is left is to delete
/// the values its `PENDING` properties' backfills never reached
/// (`Administration::finish_column_shred`).
pub(super) struct ColumnShred {
    graph: std::sync::Arc<engram_graph::Graph>,
    name: String,
    generations: usize,
    /// The properties the drop recorded shredded.
    properties: Vec<String>,
    blind_rows: u64,
}

/// The values a column key's drop deletes from the clear, counted before the
/// drop is made for the record of the key's destruction to carry
/// (`Administration::values_left_in_the_clear`), and the properties counted:
/// the shred compares them with the properties it takes, under its lock.
pub(super) struct LeftInTheClear {
    /// How many values of `properties` are in the clear.
    pub(super) values: u64,
    /// The properties counted, by name, ascending.
    pub(super) properties: Vec<String>,
}

/// A reseal approved and begun: what the approval finishes once it has let go
/// of its locks (`Administration::finish_reseal`).
pub(super) struct ResealBegun {
    realm: Realm,
    ns: Namespace,
    name: String,
}

impl Administration {
    /// Install `(realm, ns)`'s column catalogue on its graph, as the live
    /// policy says it is — under the lock every publication of the policy
    /// takes, so installs land in the order their catalogues were published.
    /// Outside it, an install that read the policy before a newer one was
    /// published could store its older catalogue after the newer one's
    /// install: a boot's resumed backfill finishing while an administrator's
    /// `ENCRYPT` publishes would uninstall the new column, and hand its
    /// values not yet backfilled to every session.
    fn install_columns(&self, realm: Realm, ns: Namespace) -> Result<(), AdminRefusal> {
        let graph = self.graph(realm, ns)?;
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        graph
            .set_columns(catalog_for(&self.live.load(), realm, ns))
            .map_err(|e| failed_saying(realm, &e, |e| format!("installing graph {}/{}'s columns: {e}", realm.0, ns.0)))?;
        self.let_go_of_texts(realm, ns);
        Ok(())
    }

    /// The column keys of `(realm, ns)` the catalogue still holds but the
    /// key ring holds destroyed: a `DROP COLUMN KEY … CASCADE` a stop
    /// interrupted after it destroyed them, before it recorded the shred.
    fn dropped_keys(&self, snap: &PolicySnapshot, realm: Realm, ns: Namespace) -> Vec<String> {
        let (Some(ar), Some(g)) = (self.store.at_rest(), snap.columns_of(realm, ns)) else {
            return Vec::new();
        };
        g.keys
            .iter()
            .filter(|(_, generations)| any_destroyed(ar.ring(), realm, ns, generations))
            .map(|(name, _)| name.clone())
            .collect()
    }

    /// Whether `(realm, ns)`'s catalogue holds column key `name` and the key
    /// ring none of its generations destroyed: a key a drop destroyed,
    /// whether the drop is recorded yet or not, encrypts nothing again.
    pub(super) fn holds_key(&self, snap: &PolicySnapshot, realm: Realm, ns: Namespace, name: &str) -> bool {
        match (self.store.at_rest(), snap.columns_of(realm, ns).and_then(|g| g.keys.get(name))) {
            (Some(ar), Some(generations)) => !any_destroyed(ar.ring(), realm, ns, generations),
            _ => false,
        }
    }

    /// Whether `property` of `(realm, ns)` is shredded: so recorded, its key
    /// gone from the catalogue, or its key destroyed by a drop not yet
    /// recorded.
    fn is_shredded_now(&self, snap: &PolicySnapshot, realm: Realm, ns: Namespace, property: &str) -> bool {
        // Being returned to plaintext, it is written in the clear: what is
        // in the clear of it is its own, not values a drop left behind.
        if snap
            .columns_of(realm, ns)
            .and_then(|g| g.props.get(property))
            .is_some_and(|c| c.state == ColumnPhase::Decrypting)
        {
            return false;
        }
        let recorded = catalog_for(snap, realm, ns)
            .columns
            .get(property)
            .is_some_and(|d| d.state == engram_graph::ColumnPhase::Shredded);
        recorded
            || snap
                .columns_of(realm, ns)
                .and_then(|g| g.props.get(property))
                .is_some_and(|c| self.dropped_keys(snap, realm, ns).contains(&c.key))
    }

    /// Refuse `word` — `ENCRYPT` or `DECRYPT FORCE` — of a shredded property
    /// while any of its values still waits in the clear to be deleted
    /// (remediation plan H13): `ENCRYPT` would seal them under its new key
    /// for every `DECRYPT` holder, and `DECRYPT FORCE` would hand them to
    /// every session. The drop deletes them, and the next start finishes a
    /// drop that did not.
    fn refuse_shredded_in_the_clear(
        &self,
        graph: &engram_graph::Graph,
        realm: Realm,
        ns: Namespace,
        property: &str,
        word: &str,
    ) -> Result<(), AdminRefusal> {
        if !self.is_shredded_now(&self.live.load(), realm, ns, property) {
            return Ok(());
        }
        // A count refused — the statement past its timeout, say — is not
        // "none left": the statement is refused with it.
        let left = graph.plaintext_count(property).map_err(|e| {
            failed_saying(realm, &Cause(&e), |e| {
                format!("{word} of `{property}`: counting its values still in the clear: {e}")
            })
        })?;
        if left == 0 {
            return Ok(());
        }
        sometimes!("admin.a shredded property with values in the clear refused to be stored again", true);
        Err(invalid(format!(
            "{word} of `{property}` is refused: the property was shredded, and {left} of its values that its backfill never reached are still in the clear, waiting to be deleted, which {word} would make readable again. The next start of the server deletes them"
        )))
    }

    pub(super) fn graph(&self, realm: Realm, ns: Namespace) -> Result<std::sync::Arc<engram_graph::Graph>, AdminRefusal> {
        let resolve = self
            .graphs
            .get()
            .ok_or_else(|| failed("the server's graphs are not reachable yet".into()))?;
        resolve(realm, ns).map_err(|e| match e {
            engram_bolt::ResolveError::NotServed => invalid(format!("graph {}/{} is not declared on this server", realm.0, ns.0)),
            engram_bolt::ResolveError::Unavailable => failed(format!(
                "graph {}/{} cannot be served now: its encrypted properties could not be installed, or its unique-constraint markers moved under keyed digests, and the server's log says which and why",
                realm.0, ns.0
            )),
        })
    }

    /// The common refusals for a column statement on `(realm, ns)`: those of
    /// [`Administration::column_rights`], and its being served. Asked before
    /// the graph's keys are touched ([`Administration::column_statement`]).
    fn column_preamble(
        &self,
        cx: &mut AdminContext<'_>,
        word: &'static str,
        realm: Realm,
        ns: Namespace,
    ) -> Result<std::sync::Arc<engram_crypto::KeyRing>, AdminRefusal> {
        let ring = self.column_rights(cx, word, realm, ns)?;
        self.graph(realm, ns)?;
        Ok(ring)
    }

    /// What a column statement on `(realm, ns)` meets before anything is
    /// said of the graph: its session's right, and the graph's realm.
    pub(super) fn column_rights(
        &self,
        cx: &mut AdminContext<'_>,
        word: &'static str,
        realm: Realm,
        ns: Namespace,
    ) -> Result<std::sync::Arc<engram_crypto::KeyRing>, AdminRefusal> {
        if !may_columns(cx.caller.policy, realm) {
            return Err(deny(
                cx,
                word,
                format!("graph {}/{}", realm.0, ns.0),
                "this session may not manage this graph's encrypted columns".into(),
            ));
        }
        if reserved_realm(realm) {
            return Err(invalid(format!("realm {} holds the server's own data, which has no columns to encrypt", realm.0)));
        }
        if self.live.load().is_shredded(realm) {
            return Err(invalid(engram_authz::PolicyError::Shredded(realm)));
        }
        let Some(ar) = self.store.at_rest() else {
            return Err(invalid("column encryption needs the key ring, and this server does not encrypt at rest"));
        };
        Ok(std::sync::Arc::clone(ar.ring()))
    }

    /// Refuse `word` — a statement that makes a generation of one of graph
    /// `(realm, ns)`'s column keys — once the namespace is dropped, or its
    /// realm shredded. Asked under the lock the drop publishes under (the R3
    /// review of NEW-3): a generation made after the drop read the graph's
    /// catalogue is in no record of it, so from the drop's publication on
    /// none is made, and one that committed before is destroyed by the drop
    /// itself. A drop the key ring has recorded and the policy does not hold
    /// yet is refused the same way.
    fn refuse_dropped(
        &self,
        snap: &PolicySnapshot,
        ring: &engram_crypto::KeyRing,
        realm: Realm,
        ns: Namespace,
        word: &str,
    ) -> Result<(), AdminRefusal> {
        if snap.is_shredded(realm) {
            return Err(invalid(engram_authz::PolicyError::Shredded(realm)));
        }
        let dropped = snap.is_dropped(realm, ns)
            || ring
                .is_namespace_dropped(realm, ns)
                .map_err(|e| failed_over(realm, format!("namespace {} of realm {}'s key", ns.0, realm.0), &e))?;
        if !dropped {
            return Ok(());
        }
        sometimes!("admin.a column key statement on a dropped namespace was refused by name", true);
        Err(invalid(format!(
            "{word} is refused: namespace {} of realm {} was dropped, and the column keys of graph {}/{} were destroyed with it; nothing was changed",
            ns.0, realm.0, realm.0, ns.0
        )))
    }

    /// Run `f`, the column statement `word` on the graph `(realm, ns)` made
    /// by `cx`'s caller, with the key ring: once its common refusals pass
    /// ([`Administration::column_preamble`]), and then under the graph's
    /// administration ([`Administration::administering`]). In that order:
    /// administering resolves the graph's keys first — makes and unwraps
    /// them at the graph's tenant's key manager — so a statement its session
    /// may not make, or one naming a graph this server does not serve, is
    /// refused, and on the record as denied, before any key of it is asked
    /// for (remediation plan NEW-1's follow-up).
    pub(super) fn column_statement<R>(
        &self,
        cx: &mut AdminContext<'_>,
        word: &'static str,
        realm: Realm,
        ns: Namespace,
        f: impl FnOnce(&mut AdminContext<'_>, &engram_crypto::KeyRing) -> Result<R, AdminRefusal>,
    ) -> Result<R, AdminRefusal> {
        let ring = self.column_preamble(cx, word, realm, ns)?;
        self.administering(realm, ns, || f(cx, &ring))
    }

    /// Make column key `name` of `(realm, ns)`, run by
    /// [`Administration::column_statement`].
    pub(super) fn create_column_key(
        &self,
        cx: &mut AdminContext<'_>,
        word: &'static str,
        ring: &engram_crypto::KeyRing,
        name: &str,
        realm: Realm,
        ns: Namespace,
    ) -> Result<QueryResult, AdminRefusal> {
        if self.live.load().columns_of(realm, ns).is_some_and(|g| g.keys.contains_key(name)) {
            return Err(invalid(format!("graph {}/{} already has a column key named {name}", realm.0, ns.0)));
        }
        ddl_on(cx, word, column_key_of(realm, ns, name))?;
        // A drop of the name still listed names a key that is gone: approved
        // after this, it would destroy this one. Withdrawn in this write,
        // with any approval of it already begun run first
        // ([`Administration::listed`]).
        let dropping = RequestOp::DropColumnKey {
            realm,
            ns,
            name: name.into(),
        };
        let _approving = self.listed(&dropping).then(|| self.approving.hold(realm));
        // The realm's column statements one at a time, from their checks to
        // their commit; the key is made between, outside `lock` (L-1709).
        let _columns = self.columns.hold(realm);
        // Asked again where it commits: another CREATE of the name may have
        // committed since. Let through, this key's generation would replace
        // that one's in the catalogue, leaving it live and named nowhere, so
        // no drop of the key or of its namespace would destroy it.
        let check = |snap: &PolicySnapshot| -> Result<(), AdminRefusal> {
            self.refuse_dropped(snap, ring, realm, ns, word)?;
            if snap.columns_of(realm, ns).is_some_and(|g| g.keys.contains_key(name)) {
                return Err(invalid(format!("graph {}/{} already has a column key named {name}", realm.0, ns.0)));
            }
            Ok(())
        };
        let past = {
            let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
            let snap = self.live.load();
            check(&snap)?;
            newest_named(&snap, realm)
        };
        let now_ms = cx.caller.now_ms;
        ring.provision(realm, now_ms)
            .map_err(|e| failed_over(realm, "the realm's key", &e))?;
        let id = made_outside_the_lock(ring, self.options.directory.as_deref(), realm, ns, past, now_ms, "the column key")?;
        let g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let staged = check(&self.live.load()).and_then(|()| {
            let withdrawn = self.withdrawing(cx, &dropping, "withdraw DROP COLUMN KEY")?;
            let row = CatalogueRow::ColumnKey {
                realm,
                ns,
                name: name.into(),
                generations: vec![id.epoch.0],
            };
            let mut writes = vec![self.put(&row)?];
            for r in &withdrawn {
                writes.push(self.delete(&CatalogueRow::Request(r.clone()))?);
            }
            Ok((withdrawn, writes))
        });
        let (withdrawn, writes) = match staged {
            Ok(staged) => staged,
            Err(e) => {
                drop(g);
                return Err(refused_after_making(ring, id, now_ms, e));
            }
        };
        let _ = cx.record_for_reply(AuditEvent::column_key("create column key", realm, ns, name, id.epoch.0));
        let mut next = PolicySnapshot::clone(&self.live.load());
        next.set_column_key(realm, ns, name, vec![id.epoch.0]);
        self.commit(writes, next)?;
        self.forget_withdrawn(&withdrawn);
        drop(g);
        landed(ring, id);
        counted!("admin.column keys created");
        Ok(table(&["key", "generation"], vec![vec![text(name), Value::Int(i64::from(id.epoch.0))]]))
    }

    /// Rotate column key `name` of `(realm, ns)`, run by
    /// [`Administration::column_statement`].
    #[allow(clippy::too_many_arguments)]
    pub(super) fn rotate_column_key(
        &self,
        cx: &mut AdminContext<'_>,
        word: &'static str,
        ring: &engram_crypto::KeyRing,
        name: &str,
        realm: Realm,
        ns: Namespace,
        reseal: bool,
    ) -> Result<QueryResult, AdminRefusal> {
        let snap = self.live.load();
        let Some(generations) = snap.columns_of(realm, ns).and_then(|g| g.keys.get(name).cloned()) else {
            return Err(invalid(format!("graph {}/{} has no column key named {name}", realm.0, ns.0)));
        };
        if reseal && reseal_of(&snap, realm, ns, name).is_some() {
            // A reseal already recorded — approved, then stopped part of the
            // way — is finished, not begun again: what it destroys was asked
            // for and approved. Unless a restored key table shut the
            // generation it reseals under: then it is begun again under a
            // fresh one, moving the same values and destroying the same
            // generations, the shut one with them.
            drop(snap);
            ddl_on(cx, word, column_key_of(realm, ns, name))?;
            record(cx, AuditEvent::column_key("reseal column key", realm, ns, name, 0))?;
            self.restart_shut_reseal(ring, realm, ns, name, cx.caller.now_ms)?;
            return self.finish_reseal(realm, ns, name, cx.caller.now_ms);
        }
        self.refuse_rotation(&snap, realm, ns, name, &generations, reseal)?;
        drop(snap);
        if reseal {
            if self.options.dual_control {
                let op = RequestOp::ResealColumnKey {
                    realm,
                    ns,
                    name: name.into(),
                };
                return self.request(cx, op, "request ROTATE COLUMN KEY RESEAL");
            }
            // The statement, then what it destroys, as `DROP COLUMN KEY` run
            // alone records them.
            ddl_on(cx, word, column_key_of(realm, ns, name))?;
            record(cx, AuditEvent::column_key("reseal column key", realm, ns, name, 0))?;
            let begun = self.begin_reseal(realm, ns, name, cx.caller.now_ms, None)?;
            return self.finish_reseal(begun.realm, begun.ns, &begun.name, cx.caller.now_ms);
        }
        ddl_on(cx, word, column_key_of(realm, ns, name))?;
        // The realm's column statements one at a time, from their checks to
        // their commit; the generation is made between, outside `lock`
        // (L-1709).
        let _columns = self.columns.hold(realm);
        // Asked again where the rotation commits: a drop, or a reseal, may
        // have landed since.
        let check = |fresh: &PolicySnapshot| -> Result<Vec<u32>, AdminRefusal> {
            self.refuse_dropped(fresh, ring, realm, ns, word)?;
            let Some(generations) = fresh.columns_of(realm, ns).and_then(|g| g.keys.get(name).cloned()) else {
                return Err(invalid(format!("graph {}/{} has no column key named {name}", realm.0, ns.0)));
            };
            self.refuse_rotation(fresh, realm, ns, name, &generations, false)?;
            Ok(generations)
        };
        let past = {
            let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
            let fresh = self.live.load();
            check(&fresh)?;
            newest_named(&fresh, realm)
        };
        let now_ms = cx.caller.now_ms;
        let id = made_outside_the_lock(ring, self.options.directory.as_deref(), realm, ns, past, now_ms, "the new generation")?;
        let g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut generations = match check(&self.live.load()) {
            Ok(generations) => generations,
            Err(e) => {
                drop(g);
                return Err(refused_after_making(ring, id, now_ms, e));
            }
        };
        let _ = cx.record_for_reply(AuditEvent::column_key("rotate column key", realm, ns, name, id.epoch.0));
        generations.push(id.epoch.0);
        let mut next = PolicySnapshot::clone(&self.live.load());
        next.set_column_key(realm, ns, name, generations.clone());
        let row = CatalogueRow::ColumnKey {
            realm,
            ns,
            name: name.into(),
            generations,
        };
        self.commit(vec![self.put(&row)?], next)?;
        drop(g);
        landed(ring, id);
        self.install_columns(realm, ns)?;
        Ok(table(&["key", "generation"], vec![vec![text(name), Value::Int(i64::from(id.epoch.0))]]))
    }

    /// The refusals a rotation of column key `name`, whose generations are
    /// `generations`, meets — asked where it is made and again where it
    /// commits.
    #[allow(clippy::too_many_arguments)]
    fn refuse_rotation(
        &self,
        snap: &PolicySnapshot,
        realm: Realm,
        ns: Namespace,
        name: &str,
        generations: &[u32],
        reseal: bool,
    ) -> Result<(), AdminRefusal> {
        let word = if reseal { "ROTATE COLUMN KEY … RESEAL" } else { "ROTATE COLUMN KEY" };
        // A key a drop destroyed, whether the drop is recorded yet or not, is
        // rotated by nothing: the drop the next start finishes would destroy
        // the new generation again, after this said it was made.
        if !self.holds_key(snap, realm, ns, name) {
            sometimes!("admin.a rotation of a column key a drop destroyed was refused", true);
            return Err(invalid(format!(
                "column key {name} of graph {}/{} is destroyed: a DROP COLUMN KEY that did not finish destroyed it, and running it again, or the next start, finishes it",
                realm.0, ns.0
            )));
        }
        refuse_while_resealing(self.store.at_rest().map(|a| a.ring().as_ref()), snap, realm, ns, name, word, "another rotation")?;
        // Every generation is asked at each lookup. A plain rotation stops
        // one short of the most a key keeps. A reseal adds its generation to
        // a key a rotation left there, so the key holds the most while it
        // runs, and brings it back to one; it may begin at the most too,
        // which nothing in this build reaches.
        let most = if reseal {
            engram_authz::MAX_COLUMN_GENERATIONS + 1
        } else {
            engram_authz::MAX_COLUMN_GENERATIONS - 1
        };
        if generations.len() >= most {
            return Err(invalid(if reseal {
                format!(
                    "column key {name} has {} generations, more than the {} a reseal adds one to",
                    generations.len(),
                    engram_authz::MAX_COLUMN_GENERATIONS
                )
            } else {
                format!(
                    "column key {name} has {} generations, the most a rotation leaves: every one is asked at each lookup. ROTATE COLUMN KEY {name} ON GRAPH {}/{} RESEAL moves every value to a new generation and destroys the rest",
                    generations.len(),
                    realm.0,
                    ns.0
                )
            }));
        }
        if reseal {
            // A rewrite already running over one of its properties would
            // race the reseal's: a backfill seals under a first generation
            // the reseal retires, and a decrypt needs the generations it
            // destroys.
            let busy = snap.columns_of(realm, ns).and_then(|g| {
                g.props
                    .iter()
                    .find(|(_, c)| c.key == name && matches!(c.state, ColumnPhase::Pending | ColumnPhase::Decrypting))
            });
            if let Some((p, c)) = busy {
                return Err(invalid(format!(
                    "{word} is refused: `{p}` under column key {name} is {}, and its rewrite finishes first — running its statement again, or the next start, finishes it — then the key can be resealed",
                    c.state.word()
                )));
            }
        }
        Ok(())
    }

    /// Begin column key `name`'s reseal (remediation plan NEW-7): a new
    /// generation, recorded in the key with the reseal itself in one commit
    /// — what a boot resumes from — and installed, so every value written
    /// from here is sealed under it, and a transaction open across it that
    /// wrote is refused at commit and sealed under it on its retry. The
    /// request an approval `settles` is deleted in that commit: the reseal
    /// recorded and its request settled together, or neither, so no second
    /// approval of it — after a restart, which finishes the reseal and does
    /// not know that it ran — reseals the key again.
    pub(super) fn begin_reseal(
        &self,
        realm: Realm,
        ns: Namespace,
        name: &str,
        now_ms: u64,
        settles: Option<&engram_authz::PendingRequest>,
    ) -> Result<ResealBegun, AdminRefusal> {
        let ring = self
            .store
            .at_rest()
            .map(|a| std::sync::Arc::clone(a.ring()))
            .ok_or_else(|| invalid("this server does not encrypt at rest"))?;
        self.graph(realm, ns)?;
        // The realm's column statements one at a time, from the checks to
        // the commit; the new generation is made between, outside `lock`
        // (L-1709).
        let _columns = self.columns.hold(realm);
        let check = |snap: &PolicySnapshot| -> Result<Vec<u32>, AdminRefusal> {
            self.refuse_dropped(snap, &ring, realm, ns, "ROTATE COLUMN KEY … RESEAL")?;
            let Some(generations) = snap.columns_of(realm, ns).and_then(|g| g.keys.get(name).cloned()) else {
                return Err(invalid(format!("graph {}/{} has no column key named {name}", realm.0, ns.0)));
            };
            self.refuse_rotation(snap, realm, ns, name, &generations, true)?;
            Ok(generations)
        };
        let past = {
            let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
            let snap = self.live.load();
            check(&snap)?;
            newest_named(&snap, realm)
        };
        let id = made_outside_the_lock(&ring, self.options.directory.as_deref(), realm, ns, past, now_ms, "the new generation")?;
        {
            let g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
            let snap = self.live.load();
            // Asked again where it commits: a drop of the key or its
            // namespace, or a rewrite begun over one of its properties, may
            // have landed while the generation was made.
            let generations = match check(&snap) {
                Ok(generations) => generations,
                Err(e) => {
                    drop(snap);
                    drop(g);
                    return Err(refused_after_making(&ring, id, now_ms, e));
                }
            };
            let mut keeps = generations.clone();
            keeps.push(id.epoch.0);
            // Every generation the key holds is retired, one a restored key
            // table lost among them (L-1531); values move from the others.
            let reseal = ColumnReseal {
                from: generations,
                to: id.epoch.0,
                cursor: 0,
                state: ResealPhase::Resealing,
            };
            let mut next = PolicySnapshot::clone(&snap);
            drop(snap);
            next.set_column_key(realm, ns, name, keeps.clone());
            next.set_column_reseal(realm, ns, name, Some(reseal.clone()));
            let key = CatalogueRow::ColumnKey {
                realm,
                ns,
                name: name.into(),
                generations: keeps,
            };
            let mut writes = vec![self.put(&key)?, self.put(&reseal_row(realm, ns, name, &reseal))?];
            if let Some(req) = settles {
                writes.push(self.delete(&CatalogueRow::Request(req.clone()))?);
            }
            self.commit(writes, next)?;
            if let Some(req) = settles {
                self.requests.lock().unwrap_or_else(|e| e.into_inner()).remove(&req.id);
            }
        }
        landed(&ring, id);
        sometimes!("admin.a reseal was recorded with its new generation before any value was rewritten", true);
        self.install_columns(realm, ns)?;
        Ok(ResealBegun {
            realm,
            ns,
            name: name.into(),
        })
    }

    /// Begin column key `name`'s recorded reseal again under a fresh
    /// generation when a restored key table shut the one it reseals under
    /// (remediation plan M19): every value it moves would be sealed under
    /// that one, so it could never finish, and a rotation is refused while it
    /// is recorded. The fresh reseal moves the values of every generation of
    /// the key the table holds — the shut one's among them — and destroys
    /// those generations, as the reseal asked for and approved does. A
    /// generation the table lost holds nothing that opens: it leaves the key
    /// here, so lookups ask it no more and it counts toward no bound of the
    /// key's, and the reseal still names it, to destroy with the rest when it
    /// finishes (L-1532). Nothing is done for a reseal whose generation seals,
    /// nor for one past its rewrite, which seals nothing more.
    fn restart_shut_reseal(
        &self,
        ring: &engram_crypto::KeyRing,
        realm: Realm,
        ns: Namespace,
        name: &str,
        now_ms: u64,
    ) -> Result<(), AdminRefusal> {
        // The realm's column statements one at a time, from the checks to
        // the commit; the fresh generation is made between, outside `lock`
        // (L-1709).
        let _columns = self.columns.hold(realm);
        // What the reseal begins again with — what the key keeps, and what it
        // retires — or `None` for one with nothing to do: asked before the
        // fresh generation is made, and again where it commits.
        type Plan = Option<(Vec<u32>, std::collections::BTreeSet<u32>)>;
        let plan = |snap: &PolicySnapshot| -> Result<Plan, AdminRefusal> {
            self.refuse_dropped(snap, ring, realm, ns, "ROTATE COLUMN KEY … RESEAL")?;
            let Some(old) = reseal_of(snap, realm, ns, name) else {
                return Ok(None);
            };
            // A key a drop destroyed is finish_reseal's to refuse by name.
            if old.state != ResealPhase::Resealing || shut(ring, realm, ns, old.to).is_none() || !self.holds_key(snap, realm, ns, name) {
                return Ok(None);
            }
            let Some(generations) = snap.columns_of(realm, ns).and_then(|g| g.keys.get(name).cloned()) else {
                return Ok(None);
            };
            // What the key keeps while the reseal runs again: every generation
            // it held but those a restore lost, and the fresh one. A reseal
            // holds one past the most a key keeps, as `begin_reseal` lets it,
            // and one more for each restore that closed its generation before
            // it finished. A lost one leaves the key, so a restore taken from
            // before the reseal began adds none. Past the most a key holds
            // while a reseal runs it is refused by name, which a key resealed
            // from one short of the most reaches only after as many restores
            // as a key keeps generations, each closing the generation the
            // reseal moved values to before it finished (the M18+M19 review's
            // follow-up; L-1532). It was refused after two, and the key then
            // sealed nothing until it was dropped, a plain rotation being
            // refused while the reseal is recorded.
            let keeps: Vec<u32> =
                generations.iter().copied().filter(|e| shut(ring, realm, ns, *e) != Some(Shut::Lost)).collect();
            // Every generation the reseal retires: the key's, the shut one
            // and those a restore lost among them — and those an earlier
            // beginning took out of the key as lost, which the reseal
            // destroys when it finishes.
            let from: std::collections::BTreeSet<u32> = generations.iter().chain(&old.from).copied().collect();
            if keeps.len() + 1 > engram_authz::MAX_RESEAL_GENERATIONS || from.len() > engram_authz::MAX_RESEAL_GENERATIONS {
                return Err(invalid(format!(
                    "column key {name}'s reseal cannot begin again under a new generation: the key has {} generations, and a reseal holds no more than {}, beside the {} one key keeps. DROP COLUMN KEY {name} ON GRAPH {}/{} CASCADE ends it",
                    keeps.len().max(from.len()),
                    engram_authz::MAX_RESEAL_GENERATIONS,
                    engram_authz::MAX_COLUMN_GENERATIONS,
                    realm.0,
                    ns.0
                )));
            }
            Ok(Some((keeps, from)))
        };
        let past = {
            let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
            let snap = self.live.load();
            if plan(&snap)?.is_none() {
                return Ok(());
            }
            newest_named(&snap, realm)
        };
        let id = made_outside_the_lock(ring, self.options.directory.as_deref(), realm, ns, past, now_ms, "the new generation")?;
        {
            let g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
            let snap = self.live.load();
            let (mut keeps, from) = match plan(&snap) {
                Ok(Some(planned)) => planned,
                // Finished, or begun again, while the generation was made:
                // it is not needed.
                Ok(None) => {
                    drop(snap);
                    drop(g);
                    return unmade(ring, id, now_ms).map_err(failed);
                }
                Err(e) => {
                    drop(snap);
                    drop(g);
                    return Err(refused_after_making(ring, id, now_ms, e));
                }
            };
            keeps.push(id.epoch.0);
            let reseal = ColumnReseal {
                from: from.into_iter().collect(),
                to: id.epoch.0,
                cursor: 0,
                state: ResealPhase::Resealing,
            };
            let mut next = PolicySnapshot::clone(&snap);
            drop(snap);
            next.set_column_key(realm, ns, name, keeps.clone());
            next.set_column_reseal(realm, ns, name, Some(reseal.clone()));
            let key = CatalogueRow::ColumnKey {
                realm,
                ns,
                name: name.into(),
                generations: keeps,
            };
            self.commit(vec![self.put(&key)?, self.put(&reseal_row(realm, ns, name, &reseal))?], next)?;
        }
        landed(ring, id);
        counted!("admin.reseals begun again under a fresh generation after a restore shut theirs");
        self.install_columns(realm, ns)
    }

    /// Finish column key `name`'s reseal from what the catalogue records of
    /// it (remediation plan NEW-7):
    ///
    /// 1. every value its old generations sealed is rewritten under the new
    ///    one, with its blind-index row, each batch committing how far the
    ///    reseal has got in its own transaction;
    /// 2. a commit that records no value left under the old generations
    ///    takes them out of the key, so lookups ask the new one alone and a
    ///    boot never takes them, destroyed, for a drop it should finish;
    /// 3. they are destroyed — recorded in one write before any is, as a drop
    ///    destroys a key's generations;
    /// 4. the reseal is forgotten, and the history that held the old
    ///    generations' copies purged.
    ///
    /// Run outside every lock administration takes: it rewrites as many rows
    /// as the key's properties hold. Each step is idempotent, so a stop
    /// anywhere leaves the rest to running the statement again, or to the
    /// next start ([`Administration::resume_reseals`]).
    pub(super) fn finish_reseal(&self, realm: Realm, ns: Namespace, name: &str, now_ms: u64) -> Result<QueryResult, AdminRefusal> {
        let ring = self
            .store
            .at_rest()
            .map(|a| std::sync::Arc::clone(a.ring()))
            .ok_or_else(|| invalid("this server does not encrypt at rest"))?;
        let graph = self.graph(realm, ns)?;
        let snap = self.live.load();
        let Some(reseal) = reseal_of(&snap, realm, ns, name) else {
            return Err(invalid(format!("column key {name} of graph {}/{} has no reseal to finish", realm.0, ns.0)));
        };
        if !self.holds_key(&snap, realm, ns, name) {
            return Err(invalid(format!(
                "column key {name} of graph {}/{} is destroyed: the drop that destroyed it ends the reseal, and running it again, or the next start, finishes it",
                realm.0, ns.0
            )));
        }
        // A reseal whose new generation a restored key table shut
        // (remediation plan M19) can never finish under it: every value it
        // moves would be sealed there. Its statement begins it again under a
        // fresh one; a start only says so.
        if let Some(how) = shut(&ring, realm, ns, reseal.to).filter(|_| reseal.state == ResealPhase::Resealing) {
            return Err(invalid(format!(
                "column key {name}'s reseal cannot finish: {}, and every value it moves would be sealed under that generation. ROTATE COLUMN KEY {name} ON GRAPH {}/{} RESEAL begins it again under a fresh generation",
                shut_said(reseal.to, how),
                realm.0,
                ns.0
            )));
        }
        let properties: Vec<String> = snap
            .columns_of(realm, ns)
            .map(|g| {
                g.props
                    .iter()
                    .filter(|(_, c)| c.key == name && c.state == ColumnPhase::Active)
                    .map(|(p, _)| p.clone())
                    .collect()
            })
            .unwrap_or_default();
        drop(snap);
        // What values move from: every generation the reseal retires but one
        // a restored key table lost, which holds nothing that opens (L-1531).
        let from: Vec<KeyId> =
            resealable(&ring, realm, ns, &reseal.from).into_iter().map(|e| column_key(realm, ns, e)).collect();
        // How far the reseal has got, as the last batch that committed
        // recorded it: a batch writes the catalogue's row and publishes no
        // policy, so the policy's copy is the count the reseal began with, or
        // the one the boot read, and a run that went on from it would count
        // short.
        // Every generation the reseal retires and destroys: those it names,
        // and — once it takes them out of the key — any lost generation the
        // key held that it does not name, which the row it is retired with
        // names too, so a start that finishes it from that row destroys
        // them as well (the review of L-1531).
        let mut retiring: Vec<u32> = reseal.from.clone();
        let mut cursor = match self.stored(&reseal_row(realm, ns, name, &reseal))? {
            Some(CatalogueRow::ColumnReseal { cursor, .. }) => cursor,
            _ => reseal.cursor,
        };
        if reseal.state == ResealPhase::Resealing {
            let registry = self.registry.load();
            for p in &properties {
                let base = cursor;
                let n = graph
                    .reseal_existing(p, &from, &mut |txn, n| {
                        let at = ColumnReseal {
                            cursor: base + n,
                            ..reseal.clone()
                        };
                        let write = self.put(&reseal_row(realm, ns, name, &at)).map_err(refusal_in_graph)?;
                        engram_store::system_writes_in(txn, &registry, &self.cap, AUTHZ_NS, vec![write])
                            .map_err(catalogue_write_in_graph)
                    })
                    .map_err(|e| {
                        failed_saying(realm, &Cause(&e), |e| {
                            format!(
                                "resealing `{p}` under column key {name}: {e}; the key stays RESEALING — every value opens under either generation meanwhile — and running ROTATE COLUMN KEY {name} ON GRAPH {}/{} RESEAL again, or the next start, finishes it",
                                realm.0, ns.0
                            )
                        })
                    })?;
                cursor += n;
            }
            // Asked of the columns themselves: only a pass that finds none
            // left lets the old generations go.
            // A count refused is not "none left": the old generations stay.
            let left: u64 = if last_count_skipped() {
                0
            } else {
                properties
                    .iter()
                    .map(|p| graph.sealed_count_under(p, &from))
                    .sum::<Result<u64, _>>()
                    .map_err(|e| {
                        failed_saying(realm, &Cause(&e), |e| {
                            format!(
                                "counting what is left under column key {name}'s old generations: {e}; the key stays RESEALING, and running ROTATE COLUMN KEY {name} ON GRAPH {}/{} RESEAL again, or the next start, finishes it",
                                realm.0, ns.0
                            )
                        })
                    })?
            };
            if left > 0 {
                return Err(failed(format!(
                    "{left} value(s) under column key {name}'s old generations were not resealed; the key stays RESEALING, and running ROTATE COLUMN KEY {name} ON GRAPH {}/{} RESEAL again, or the next start, finishes it",
                    realm.0, ns.0
                )));
            }
            {
                let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
                let snap = self.live.load();
                // A drop meanwhile ended the reseal: the key, and every
                // generation of it, is gone.
                if reseal_of(&snap, realm, ns, name).is_none_or(|r| r.from != reseal.from || r.to != reseal.to) {
                    return Err(invalid(format!(
                        "column key {name} of graph {}/{} was dropped while it was being resealed: nothing was retired",
                        realm.0, ns.0
                    )));
                }
                // The generations retired leave the key, and so does any a
                // restored key table lost that the reseal does not name — one
                // it lost after the reseal began, or one a reseal an earlier
                // build began kept (L-1531): each is destroyed with them.
                let keeps: Vec<u32> = snap
                    .columns_of(realm, ns)
                    .and_then(|g| g.keys.get(name))
                    .map(|g| {
                        g.iter()
                            .copied()
                            .filter(|e| !reseal.from.contains(e) && (*e == reseal.to || shut(&ring, realm, ns, *e) != Some(Shut::Lost)))
                            .collect()
                    })
                    .unwrap_or_default();
                retiring.extend(
                    snap.columns_of(realm, ns)
                        .and_then(|g| g.keys.get(name))
                        .into_iter()
                        .flatten()
                        .copied()
                        .filter(|e| !reseal.from.contains(e) && !keeps.contains(e)),
                );
                retiring.sort_unstable();
                retiring.dedup();
                // Within what a reseal's row holds: the key's generations at
                // its beginning are among those it names, so only a row a
                // crafted catalogue holds could reach past it here.
                if retiring.len() > engram_authz::MAX_RESEAL_GENERATIONS {
                    return Err(invalid(format!(
                        "column key {name}'s reseal retires {} generations, and a reseal holds no more than {}: nothing was retired. DROP COLUMN KEY {name} ON GRAPH {}/{} CASCADE ends it",
                        retiring.len(),
                        engram_authz::MAX_RESEAL_GENERATIONS,
                        realm.0,
                        ns.0
                    )));
                }
                let retired = ColumnReseal {
                    from: retiring.clone(),
                    cursor,
                    state: ResealPhase::Retired,
                    ..reseal.clone()
                };
                let mut next = PolicySnapshot::clone(&snap);
                drop(snap);
                next.set_column_key(realm, ns, name, keeps.clone());
                next.set_column_reseal(realm, ns, name, Some(retired.clone()));
                let key = CatalogueRow::ColumnKey {
                    realm,
                    ns,
                    name: name.into(),
                    generations: keeps,
                };
                self.commit(vec![self.put(&key)?, self.put(&reseal_row(realm, ns, name, &retired))?], next)?;
            }
            sometimes!("admin.a reseal recorded no value left under its old generations before they were destroyed", true);
            self.install_columns(realm, ns)?;
        }
        // Where a stop leaves the old generations out of the key and live:
        // the next start destroys them, from the reseal's row.
        engram_observe::crash_point("admin.between_retiring_a_reseals_old_generations_and_destroying_them");
        let retired: Vec<KeyId> = retiring.iter().map(|e| column_key(realm, ns, *e)).collect();
        ring.destroy_ids(&retired, now_ms).map_err(|e| {
            failed_saying(realm, &e, |e| {
                format!(
                    "column key {name}'s values are all under its new generation and its old ones are out of it, but destroying them stopped: {e}; nothing reads under them, and running ROTATE COLUMN KEY {name} ON GRAPH {}/{} RESEAL again, or the next start, destroys them",
                    realm.0, ns.0
                )
            })
        })?;
        // The old generations' copies — the values and blind rows the
        // reseal replaced — go with the history: owed before the reseal's
        // record goes, since a start that finds no reseal to finish asks for
        // no purge (the follow-up L-844); and asked on every way out, a
        // record whose delete failed included — the values the reseal
        // rewrote need it all the same (ledger L-1863).
        let owed = self.store.owe_history_purge_of(realm, ns);
        {
            let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
            let snap = self.live.load();
            if let Some(r) = reseal_of(&snap, realm, ns, name).filter(|r| r.from == retiring && r.to == reseal.to) {
                let mut next = PolicySnapshot::clone(&snap);
                drop(snap);
                next.set_column_reseal(realm, ns, name, None);
                self.commit(vec![self.delete(&reseal_row(realm, ns, name, &r))?], next)?;
            }
        }
        // Where a stop leaves the reseal's record gone and its purge owed:
        // the next start runs the purge from what is recorded beside the log.
        engram_observe::crash_point("admin.between_a_reseals_end_and_its_purge");
        owed.ask();
        sometimes!("admin.a column key was resealed and its old generations destroyed", true);
        counted!("admin.column keys resealed");
        Ok(table(
            &["key", "generation", "values_resealed", "generations_destroyed"],
            vec![vec![
                text(name),
                Value::Int(i64::from(reseal.to)),
                Value::Int(cursor as i64),
                Value::Int(retiring.len() as i64),
            ]],
        ))
    }

    /// [`Administration::finish_reseal`] of a reseal an approval began.
    pub(super) fn finish_begun_reseal(&self, r: ResealBegun, now_ms: u64) -> Result<QueryResult, AdminRefusal> {
        self.administering(r.realm, r.ns, || self.finish_reseal(r.realm, r.ns, &r.name, now_ms))
    }

    /// Finish every reseal a stop interrupted (remediation plan NEW-7), from
    /// the row each batch carried forward. Run once at boot, after the
    /// drops a stop interrupted are finished — a drop ends a reseal — and
    /// off the boot's path: every value opens under either generation
    /// meanwhile. What became of each, to be said.
    ///
    /// Each is put on the audit trail through `record` before it goes on,
    /// as [`Administration::resume_shreds`] puts a drop it goes on with: a
    /// reseal destroys its key's old generations as it ends, and nothing
    /// else records that the start did (the remediation plan's audit
    /// follow-ups). Not taken, the reseal waits for the next start.
    ///
    /// Told to stop ([`engram_graph::with_cancel`]: the database's stop, on
    /// the `backfill-resume` thread), it begins no reseal more, and the one
    /// under way stops at its next batch (L-1542).
    pub fn resume_reseals(&self, now_ms: u64, record: &dyn Fn(Realm, AuditEvent) -> Result<(), String>) -> Vec<String> {
        let _resuming = Resuming::enter();
        let reseals: Vec<(Realm, Namespace, String)> = {
            let snap = self.live.load();
            snap.column_graphs()
                .filter(|((r, n), _)| !snap.is_dropped(*r, *n))
                .flat_map(|((r, n), g)| g.reseals.keys().map(move |k| (*r, *n, k.clone())))
                .collect()
        };
        let mut said = Vec::new();
        let total = reseals.len();
        for (i, (r, n, name)) in reseals.into_iter().enumerate() {
            if told_to_stop() {
                said.push(left_for_the_next_start(total - i, "reseal(s) of a column key"));
                break;
            }
            if let Err(e) = record(r, AuditEvent::column_key("reseal column key resumed at boot", r, n, &name, 0)) {
                said.push(format!(
                    "the reseal of column key {name} on graph {}/{} did not go on: the audit trail did not take its record ({e}); every value opens under either generation meanwhile, and the next start tries again",
                    r.0, n.0
                ));
                continue;
            }
            said.push(self.resumed_reseal(r, n, &name, now_ms));
        }
        said
    }

    /// [`Administration::resume_reseals`]'s finish of one reseal, on the
    /// record: what became of it, to be said.
    fn resumed_reseal(&self, r: Realm, n: Namespace, name: &str, now_ms: u64) -> String {
        match self.administering(r, n, || self.finish_reseal(r, n, name, now_ms)) {
            Ok(_) => {
                counted!("admin.reseals finished at boot");
                format!(
                    "finished the reseal of column key {name} on graph {}/{}, which a stop interrupted: every value is under its new generation, and the old ones are destroyed",
                    r.0, n.0
                )
            }
            Err(e) => format!("the reseal of column key {name} on graph {}/{} did not finish: {}", r.0, n.0, e.operator_message()),
        }
    }

    /// How many column key generations an earlier build made as keys of
    /// their realm are still to be moved under their graphs' namespaces' own
    /// keys: those the boot, or a later try, could not move because their
    /// key manager did not answer (L-1565).
    pub fn column_keys_left_unmoved(&self) -> usize {
        self.column_keys_unmoved.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Move again the column key generations the boot could not move, as the
    /// boot moves them (L-1565): run by the server off every
    /// statement's path, where a key manager may be waited on, until none is
    /// left — so a column whose key's move found its key manager down seals
    /// again once it answers, not only at the next start. Meanwhile a
    /// statement reads its values under the id the key was made with
    /// ([`engram_crypto::KeyRing::key`]). What to say.
    pub fn move_column_keys_left(&self, now_ms: u64) -> Vec<String> {
        if self.column_keys_left_unmoved() == 0 {
            return Vec::new();
        }
        let Some(ar) = self.store.at_rest() else {
            return Vec::new();
        };
        let (said, left) = move_column_keys(ar.ring(), &self.live.load(), now_ms);
        self.column_keys_unmoved.store(left, std::sync::atomic::Ordering::Release);
        said
    }

    /// Every column key a restored key table left closed (remediation plan
    /// M19), as the boot says it. A key table found restored from an older
    /// copy closes the nonce-stream fence of every key it holds; the boot
    /// moves each realm's data to a fresh generation, but a column key is
    /// the catalogue's, rotated by its administrator, and stays closed until
    /// it is. A generation made after the copy was taken is not in the table
    /// at all — lost: nothing sealed under it opens either. Meanwhile a write
    /// to one of the key's properties is refused, so each such key is named
    /// here with the statement that opens it — the reseal's own, while one is
    /// recorded — at every start until it is rotated. A key a drop destroyed,
    /// or of a graph dropped or a realm shredded, seals nothing anyway and is
    /// not named.
    pub fn closed_column_keys(&self) -> Vec<String> {
        let Some(ring) = self.store.at_rest().map(|a| std::sync::Arc::clone(a.ring())) else {
            return Vec::new();
        };
        let snap = self.live.load();
        let mut said = Vec::new();
        for ((realm, ns), g) in snap.column_graphs() {
            if snap.is_dropped(*realm, *ns) || snap.is_shredded(*realm) {
                continue;
            }
            for name in g.keys.keys() {
                if !self.holds_key(&snap, *realm, *ns, name) {
                    continue;
                }
                // A newest generation never made is said below, with every
                // other the key names (L-1567).
                let Some((generation, how)) =
                    closed_generation(&ring, g, *realm, *ns, name).filter(|(_, how)| *how != Shut::NeverMade)
                else {
                    continue;
                };
                let written: Vec<String> = g
                    .props
                    .iter()
                    .filter(|(_, c)| c.key == *name && matches!(c.state, ColumnPhase::Pending | ColumnPhase::Active))
                    .map(|(p, _)| format!("`{p}`"))
                    .collect();
                // The clause whole in one literal, `so` with it, as the book
                // quotes it: `cargo xtask docs` holds a quote's runs to runs
                // of one literal.
                let refused = if written.is_empty() {
                    "so a property encrypted under it is refused its writes".to_string()
                } else {
                    format!("so writes to {} are refused", written.join(", "))
                };
                counted!("admin.column keys a restored key table left closed");
                let statement = reopened_by(g, *realm, *ns, name);
                let remedy = if g.reseals.contains_key(name) {
                    format!("its reseal cannot finish under that generation, and {statement} begins it again under a new one, which seals again")
                } else {
                    format!("{statement} gives it a new generation that seals again")
                };
                let opens = match how {
                    Shut::Closed => "every value sealed before keeps opening".to_string(),
                    Shut::Lost | Shut::NeverMade => format!(
                        "what was sealed under generation {generation} does not open, and every value sealed under the generations the table holds keeps opening"
                    ),
                };
                said.push(format!(
                    "column key {name} of graph {}/{} seals nothing more: {}, {refused}. {remedy}; {opens}",
                    realm.0,
                    ns.0,
                    shut_said(generation, how)
                ));
            }
            // A generation the catalogue names and the key table never held,
            // no restore of it having lost it (L-1567): the catalogue was
            // altered or damaged, and a statement that needs the key is
            // refused by name. It was told lost to a restore, which sends an
            // operator to a backup of the keys for a key that never existed.
            for name in g.keys.keys() {
                if !self.holds_key(&snap, *realm, *ns, name) {
                    continue;
                }
                let never = never_made(&ring, g, *realm, *ns, name);
                if never.is_empty() {
                    continue;
                }
                counted!("admin.column keys naming a generation never made");
                let which = match never.as_slice() {
                    [one] => format!("generation {one}, which was never made"),
                    many => format!(
                        "generations {}, which were never made",
                        many.iter().map(u32::to_string).collect::<Vec<_>>().join(", ")
                    ),
                };
                said.push(format!(
                    "column key {name} of graph {}/{} names {which}: the key table never held it and no restore of the table lost it, so the catalogue that names it was altered or damaged. A statement that needs the key is refused by name, and nothing is sealed under a generation never made; restore the data directory's catalogue from a backup, or DROP COLUMN KEY {name} ON GRAPH {}/{} CASCADE ends the key",
                    realm.0, ns.0, realm.0, ns.0
                ));
            }
        }
        said
    }

    /// Rotate every column key whose newest generation is `period_ms` old at
    /// `now_ms` (`[keys] column_rotation_days`), as `ROTATE COLUMN KEY` does:
    /// a new generation new values seal under, and the older ones kept, so
    /// every value keeps opening. Nothing is rewritten and no generation is
    /// destroyed: a reseal does that, on a second principal's word, so a key
    /// at the most generations a rotation leaves is refused as the statement
    /// is, and named at every check until it is resealed. A key being
    /// resealed is left to its reseal, which makes its own generation; one a
    /// drop destroyed, or of a graph dropped or a realm shredded, seals
    /// nothing again. Each rotation is recorded in `audit` as the server's
    /// own act, after it is made, and waited for, as the keystore root's
    /// scheduled rotation is. What became of each key that was due, to be
    /// said: `Err` for one that was not rotated, not installed, or not
    /// recorded. A period of `0` rotates nothing.
    ///
    /// `stopping` says the database is to stop: it cuts a record's wait
    /// short, and no rotation is begun once it does, since each would hold
    /// the stop for as long again — across thousands of tenants' keys, past
    /// any bound on a stop. A key left unrotated is due at the next start's
    /// first check.
    pub fn rotate_column_keys_due(
        &self,
        now_ms: u64,
        period_ms: u64,
        audit: Option<&crate::audit::AuditHandle>,
        stopping: &dyn Fn() -> bool,
    ) -> Vec<Result<String, String>> {
        let Some(ring) = self.store.at_rest().map(|a| std::sync::Arc::clone(a.ring())) else {
            return Vec::new();
        };
        if period_ms == 0 {
            return Vec::new();
        }
        let mut due = Vec::new();
        {
            let snap = self.live.load();
            for ((realm, ns), g) in snap.column_graphs() {
                if snap.is_dropped(*realm, *ns) || snap.is_shredded(*realm) {
                    continue;
                }
                for (name, generations) in &g.keys {
                    if !g.reseals.contains_key(name) && overdue(&ring, *realm, *ns, generations, now_ms, period_ms) {
                        due.push((*realm, *ns, name.clone()));
                    }
                }
            }
        }
        let mut said = Vec::new();
        for (realm, ns, name) in due {
            if stopping() {
                break;
            }
            let generation = match self.rotate_on_schedule(&ring, realm, ns, &name, now_ms, period_ms) {
                Ok(Some(generation)) => generation,
                // Rotated by a statement since, or being resealed now.
                Ok(None) => continue,
                Err(e) => {
                    said.push(Err(format!(
                        "column key {name} of graph {}/{} is due its scheduled rotation and was not rotated: {}",
                        realm.0,
                        ns.0,
                        e.operator_message()
                    )));
                    continue;
                }
            };
            counted!("admin.column keys rotated on their schedule");
            // Waited for, on this thread of the schedule's own, where no
            // session waits behind it: a record offered and not waited for is
            // dropped by a trail too full to take it at once. Not through a
            // stop, which cuts the wait short.
            let recorded = audit.map(|a| {
                a.durable_unless(
                    realm,
                    None,
                    None,
                    AuditEvent::key("rotate column key", realm, generation),
                    std::time::Duration::from_secs(10),
                    stopping,
                )
            });
            said.push(Ok(format!(
                "rotated column key {name} of graph {}/{} to generation {generation} on its schedule: new values of its properties seal under it, and older ones keep opening",
                realm.0, ns.0
            )));
            if let Some(Err(e)) = recorded {
                said.push(Err(format!(
                    "column key {name} of graph {}/{} rotated to generation {generation} on its schedule, and the audit trail did not take its record: {e}",
                    realm.0, ns.0
                )));
            }
            // Committed: a graph that does not take it now takes it from the
            // catalogue at the next start.
            if let Err(e) = self.install_columns(realm, ns) {
                said.push(Err(format!(
                    "column key {name} of graph {}/{} rotated to generation {generation} on its schedule, and installing it on its graph failed: {}. The next start installs it",
                    realm.0,
                    ns.0,
                    e.operator_message()
                )));
            }
        }
        // A database is named in words a statement takes.
        said.into_iter().map(|s| s.map(|s| self.in_words(&s)).map_err(|s| self.in_words(&s))).collect()
    }

    /// Column key `name` of `(realm, ns)` given a new generation on its
    /// schedule and committed, as `ROTATE COLUMN KEY` gives one: the
    /// generation, or `None` when, asked again under the lock, the key is no
    /// longer due — a statement rotated it since, or a reseal of it began.
    /// Refused as the statement is where it commits.
    fn rotate_on_schedule(
        &self,
        ring: &engram_crypto::KeyRing,
        realm: Realm,
        ns: Namespace,
        name: &str,
        now_ms: u64,
        period_ms: u64,
    ) -> Result<Option<u32>, AdminRefusal> {
        const WORD: &str = "ROTATE COLUMN KEY";
        // The graph its new generation is installed on.
        self.graph(realm, ns)?;
        // The realm's column statements one at a time, from the checks to
        // the commit; the new generation is made between, outside `lock`
        // (L-1709), so a tenant's key manager slow to make it holds up no
        // other tenant's administration — the schedule's next key included,
        // which waits on this thread alone.
        let _columns = self.columns.hold(realm);
        // The key's generations, if it is still due: asked before the new
        // generation is made, and again where it commits.
        let due = |fresh: &PolicySnapshot| -> Result<Option<Vec<u32>>, AdminRefusal> {
            self.refuse_dropped(fresh, ring, realm, ns, WORD)?;
            let Some(generations) = fresh.columns_of(realm, ns).and_then(|g| g.keys.get(name).cloned()) else {
                return Ok(None);
            };
            if reseal_of(fresh, realm, ns, name).is_some() || !overdue(ring, realm, ns, &generations, now_ms, period_ms) {
                return Ok(None);
            }
            self.refuse_rotation(fresh, realm, ns, name, &generations, false)?;
            Ok(Some(generations))
        };
        let past = {
            let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
            let fresh = self.live.load();
            if due(&fresh)?.is_none() {
                return Ok(None);
            }
            newest_named(&fresh, realm)
        };
        let id = made_outside_the_lock(ring, self.options.directory.as_deref(), realm, ns, past, now_ms, "the new generation")?;
        let g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut generations = match due(&self.live.load()) {
            Ok(Some(generations)) => generations,
            // Its key dropped meanwhile: the generation is not needed.
            Ok(None) => {
                drop(g);
                return unmade(ring, id, now_ms).map(|()| None).map_err(failed);
            }
            Err(e) => {
                drop(g);
                return Err(refused_after_making(ring, id, now_ms, e));
            }
        };
        generations.push(id.epoch.0);
        let mut next = PolicySnapshot::clone(&self.live.load());
        next.set_column_key(realm, ns, name, generations.clone());
        let row = CatalogueRow::ColumnKey {
            realm,
            ns,
            name: name.into(),
            generations,
        };
        self.commit(vec![self.put(&row)?], next)?;
        drop(g);
        landed(ring, id);
        Ok(Some(id.epoch.0))
    }

    pub(super) fn drop_column_key(
        &self,
        cx: &mut AdminContext<'_>,
        word: &'static str,
        name: &str,
        realm: Realm,
        ns: Namespace,
    ) -> Result<QueryResult, AdminRefusal> {
        // Its common refusals passed in `column_statement`, before its
        // graph's keys were touched.
        if !self.live.load().columns_of(realm, ns).is_some_and(|g| g.keys.contains_key(name)) {
            return Err(invalid(format!("graph {}/{} has no column key named {name}", realm.0, ns.0)));
        }
        let op = RequestOp::DropColumnKey {
            realm,
            ns,
            name: name.into(),
        };
        if !self.options.dual_control {
            // Counted before anything is recorded: the destruction's record
            // carries the count, and a count refused leaves nothing done.
            let in_the_clear = self.values_left_in_the_clear(realm, ns, name)?;
            // The statement, then the destruction, as `DROP NAMESPACE` run
            // alone records them.
            ddl_on(cx, word, column_key_of(realm, ns, name))?;
            record(cx, AuditEvent::column_key_deleting("destroy column key", realm, ns, name, in_the_clear.values))?;
            return self.execute_drop_column_key(realm, ns, name, cx.caller.now_ms, Some(&in_the_clear.properties));
        }
        self.request(cx, op, "request DROP COLUMN KEY")
    }

    /// How many values of the properties column key `name` of graph
    /// `(realm, ns)` encrypts are still in the clear — a `PENDING`
    /// property's that its backfill never reached, which the key's drop
    /// deletes ([`Administration::finish_column_shred`]). Counted before the
    /// drop is made, for the record of the key's destruction to carry as
    /// `values_deleted` (the owner's decision of 2026-10-17), as the record
    /// of a drop the next start goes on with carries it
    /// ([`Administration::resume_shreds`]). Nothing writes a counted
    /// property's values in the clear meanwhile — a write to it seals — and
    /// a property encrypted under the key after the count, whose values the
    /// drop would delete too, refuses the drop before anything is destroyed:
    /// the shred compares the properties counted, returned with the count,
    /// with those it takes, under its lock
    /// ([`Administration::shred_column_key`]). So the drop deletes no more
    /// than this. Under the graph's own view, as the deletion reads them: a
    /// count refused is not "none", and refuses the drop.
    pub(super) fn values_left_in_the_clear(&self, realm: Realm, ns: Namespace, name: &str) -> Result<LeftInTheClear, AdminRefusal> {
        let graph = self.graph(realm, ns)?;
        let props: Vec<String> = self
            .live
            .load()
            .columns_of(realm, ns)
            .map(|g| g.props.iter().filter(|(_, c)| shreds(c, name)).map(|(p, _)| p.clone()).collect())
            .unwrap_or_default();
        let values = graph
            .under_maintenance_view(|| props.iter().map(|p| graph.plaintext_count(p)).sum::<Result<u64, _>>())
            .and_then(|counted| counted)
            .map_err(|e| {
                failed_saying(realm, &e, |e| {
                    format!("counting the values of column key {name}'s properties still in the clear, which its drop deletes: {e}")
                })
            })?;
        Ok(LeftInTheClear { values, properties: props })
    }

    /// Drop a column key: [`Administration::shred_column_key`], then
    /// [`Administration::finish_column_shred`]. `counted`, the properties
    /// whose values in the clear the drop's record counted.
    pub(super) fn execute_drop_column_key(
        &self,
        realm: Realm,
        ns: Namespace,
        name: &str,
        now_ms: u64,
        counted: Option<&[String]>,
    ) -> Result<QueryResult, AdminRefusal> {
        let shred = self.shred_column_key(realm, ns, name, now_ms, counted)?;
        self.finish_column_shred(shred)
    }

    /// Destroy every generation of a column key, and shred the properties it
    /// encrypted: their values open for no one, in any copy, from here on.
    ///
    /// Each property stays in the catalogue, `SHREDDED`, so a later write to
    /// it is refused by name instead of being stored in the clear, and its
    /// blind-index rows — which would still say which entities share a value
    /// — are deleted in the same commit as the catalogue's rows (remediation
    /// plan H13). The graph refuses the writes first, and every writer that
    /// began before has landed, so no row is added after the deletion looks.
    /// The keys are destroyed first of all, so a stop before the record
    /// leaves a key the ring holds destroyed, and the next boot runs this
    /// again ([`Administration::resume_shreds`]). A property still `PENDING`
    /// has values its backfill never reached, in the clear, which no key can
    /// encrypt now: what this returns deletes them, once the shred is
    /// recorded and outside the lock ([`Administration::finish_column_shred`]).
    ///
    /// `counted` names the properties whose values in the clear the record
    /// of the key's destruction counted, before this took the lock
    /// ([`Administration::values_left_in_the_clear`]). Other properties to
    /// shred here — one encrypted under the key since, or returned to
    /// plaintext — refuse the drop by name before anything is destroyed: the
    /// record would count other values than the drop deletes.
    pub(super) fn shred_column_key(
        &self,
        realm: Realm,
        ns: Namespace,
        name: &str,
        now_ms: u64,
        counted: Option<&[String]>,
    ) -> Result<ColumnShred, AdminRefusal> {
        let ring = self
            .store
            .at_rest()
            .map(|a| std::sync::Arc::clone(a.ring()))
            .ok_or_else(|| invalid("this server does not encrypt at rest"))?;
        let graph = self.graph(realm, ns)?;
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let snap = self.live.load();
        let Some(g) = snap.columns_of(realm, ns) else {
            return Err(invalid(format!("graph {}/{} has no column key named {name}", realm.0, ns.0)));
        };
        let Some(generations) = g.keys.get(name).cloned() else {
            return Err(invalid(format!("graph {}/{} has no column key named {name}", realm.0, ns.0)));
        };
        // A property being returned to plaintext is written in the clear and
        // stays so; what of it is still sealed opens for no one from here.
        // Its blind rows go with the others'.
        let props: Vec<(String, EncryptedColumn)> = g
            .props
            .iter()
            .filter(|(_, c)| shreds(c, name))
            .map(|(p, c)| (p.clone(), c.clone()))
            .collect();
        // Asked under the lock no `ENCRYPT` commits without: from here to the
        // catalogue's write, the properties shredded are these.
        if let Some(counted) = counted {
            let taken: Vec<&str> = props.iter().map(|(p, _)| p.as_str()).collect();
            if taken != counted {
                let said = |names: Vec<&str>| {
                    if names.is_empty() {
                        return "none".to_string();
                    }
                    names.iter().map(|p| format!("`{p}`")).collect::<Vec<_>>().join(", ")
                };
                return Err(invalid(format!(
                    "the properties column key {name} of graph {}/{} encrypts changed after the values its drop deletes from the clear were counted for its record (counted: {}; now: {}): nothing was destroyed. Run the drop again, or approve it again, and it counts them afresh",
                    realm.0,
                    ns.0,
                    said(counted.iter().map(String::as_str).collect()),
                    said(taken)
                )));
            }
        }
        let blind: Vec<String> = g.props.iter().filter(|(_, c)| c.key == name).map(|(p, _)| p.clone()).collect();
        let reseal = g.reseals.get(name).cloned();
        // Every generation's destruction recorded in one write before any is
        // destroyed (remediation plan NEW-8): a stop between two generations
        // leaves none of them opening, and the next start finishes them. A
        // reseal's old generations among them, which the drop ends: taken
        // out of the key, they may not be destroyed yet.
        let ids: Vec<KeyId> = generations_of(g, name).into_iter().map(|e| column_key(realm, ns, e)).collect();
        ring.destroy_ids(&ids, now_ms)
            .map_err(|e| failed_saying(realm, &e, |e| format!("destroying the column key: {e}")))?;
        let mut next = PolicySnapshot::clone(&snap);
        next.drop_column_key(realm, ns, name);
        drop(snap);
        // The keys are gone: the graph refuses the properties' writes from
        // here, whatever the commit below does, and every write that began
        // under the rule before has landed before the blind rows are read.
        graph
            .set_columns(catalog_for(&next, realm, ns))
            .map_err(|e| failed_saying(realm, &e, |e| format!("installing graph {}/{}'s columns: {e}", realm.0, ns.0)))?;
        graph
            .settle_column_writers()
            .map_err(|e| failed_saying(realm, &e, |e| format!("shredding the column key's properties: {e}")))?;
        let names: Vec<String> = props.iter().map(|(p, _)| p.clone()).collect();
        let registry = self.registry.load();
        let blind_rows = graph
            .shred_blind_rows_with(&blind, &mut |txn| {
                let refused = refusal_in_graph;
                let mut writes = vec![self
                    .delete(&CatalogueRow::ColumnKey {
                        realm,
                        ns,
                        name: name.into(),
                        generations: generations.clone(),
                    })
                    .map_err(refused)?];
                for (property, c) in &props {
                    let shredded = EncryptedColumn {
                        state: ColumnPhase::Shredded,
                        ..c.clone()
                    };
                    writes.push(self.put(&property_row(realm, ns, property, &shredded)).map_err(refused)?);
                }
                // A reseal of the key ends with it.
                if let Some(r) = &reseal {
                    writes.push(self.delete(&reseal_row(realm, ns, name, r)).map_err(refused)?);
                }
                engram_store::system_writes_in(txn, &registry, &self.cap, AUTHZ_NS, writes).map_err(catalogue_write_in_graph)
            })
            .map_err(|e| failed_saying(realm, &e, |e| format!("shredding the column key's properties: {e}")))?;
        self.live.store(std::sync::Arc::new(next));
        counted!("admin.catalogue changes published");
        drop(_g);
        sometimes!("admin.a column key was destroyed", true);
        counted!("admin.column keys destroyed");
        Ok(ColumnShred {
            graph,
            name: name.into(),
            generations: ids.len(),
            properties: names,
            blind_rows,
        })
    }

    /// Delete the values a dropped key's properties still hold in the clear
    /// — a `PENDING` property's that its backfill never reached. Left on
    /// disk, one would open again: sealed under a new key by a later
    /// `ENCRYPT`, or handed to every session by a `DECRYPT FORCE`.
    ///
    /// Run once the shred is recorded and published, and outside every lock
    /// administration takes: it rewrites as many rows as there are such
    /// values, and held under one it would stop every other tenant's
    /// administrative statements, and every approval, for as long. Meanwhile
    /// every install reads the property `SHREDDED`, as the deletion expects;
    /// a write to it is refused; and so are `ENCRYPT` and `DECRYPT FORCE` of
    /// it while any value is left. A stop or a failure before the end leaves
    /// the rest to the next start ([`Administration::resume_shreds`]).
    pub(super) fn finish_column_shred(&self, s: ColumnShred) -> Result<QueryResult, AdminRefusal> {
        let mut deleted = 0u64;
        let mut stopped = Vec::new();
        // The first custodian's answer among the failures: kept from the
        // client, which is told the keys were unavailable instead.
        let mut custodian = None;
        for p in &s.properties {
            // Under the graph's own view: the deletion reads and writes its
            // rows alone, outside the approval's administration.
            match s.graph.under_maintenance_view(|| s.graph.remove_plaintext(p)).and_then(|r| r) {
                Ok(k) => deleted += k,
                Err(e) => match e.custodian_answer() {
                    Some(cause) => {
                        custodian.get_or_insert(cause);
                        stopped.push(format!("`{p}`: {}", engram_bolt::KEYS_UNAVAILABLE));
                    }
                    None => stopped.push(format!("`{p}`: {}", Cause(&e))),
                },
            }
        }
        if !stopped.is_empty() {
            let refusal = failed(format!(
                "column key {} is destroyed and its properties are recorded SHREDDED, but deleting their values still in the clear stopped ({}); they open for no one and refuse writes, ENCRYPT and DECRYPT FORCE of them are refused while any value is left, and the next start deletes them",
                s.name,
                stopped.join("; ")
            ));
            return Err(match custodian {
                Some(cause) => refusal.with_keys_unavailable(s.graph.realm(), cause),
                None => refusal,
            });
        }
        Ok(table(
            &["key", "generations_destroyed", "properties", "blind_rows_deleted", "values_deleted"],
            vec![vec![
                text(s.name),
                Value::Int(s.generations as i64),
                Value::List(s.properties.into_iter().map(text).collect::<Vec<_>>().into()),
                Value::Int(s.blind_rows as i64),
                Value::Int(deleted as i64),
            ]],
        ))
    }

    /// Destroy every generation of a dropped namespace's column keys that
    /// the key ring still holds live: the generations its catalogue names,
    /// a reseal's among them ([`every_generation`]). A drop dooms all of them
    /// in the record that dooms the namespace's own key, so this finds none
    /// — unless that record left one out: a generation a column statement
    /// made while the drop ran, or the old generations of a stopped reseal,
    /// which a drop by a build before the R3 review of NEW-3 did not name.
    /// Left live, every older copy of the graph's encrypted values under them
    /// opens. Run at boot, before anything else it finishes; what was
    /// destroyed, to be said.
    ///
    /// Each graph's destruction is put on the audit trail through `record`
    /// first, the server's own record under the graph's realm, naming the
    /// graph: nothing else records it (the remediation plan's audit
    /// follow-ups). Not taken, the generations stay live, and the catalogue
    /// naming them with them, for the next start.
    fn destroy_dropped_graphs_generations(&self, now_ms: u64, record: &dyn Fn(Realm, AuditEvent) -> Result<(), String>) -> Vec<String> {
        let Some(ring) = self.store.at_rest().map(|a| std::sync::Arc::clone(a.ring())) else {
            return Vec::new();
        };
        let left: Vec<(Realm, Namespace, Vec<KeyEpoch>)> = {
            let snap = self.live.load();
            snap.column_graphs()
                .filter(|((r, n), _)| snap.is_dropped(*r, *n) && !snap.is_shredded(*r))
                .map(|((r, n), g)| {
                    let live: Vec<KeyEpoch> = every_generation(g)
                        .into_iter()
                        .map(KeyEpoch)
                        .filter(|e| matches!(ring.is_destroyed(column_key(*r, *n, e.0)), Ok(false)))
                        .collect();
                    (*r, *n, live)
                })
                .filter(|(_, _, live)| !live.is_empty())
                .collect()
        };
        let mut said = Vec::new();
        let total = left.len();
        for (i, (r, n, epochs)) in left.into_iter().enumerate() {
            if told_to_stop() {
                said.push(left_for_the_next_start(total - i, "destruction(s) of a dropped graph's live column key generations"));
                break;
            }
            let op = "destroy column key generations of a dropped namespace at boot";
            if let Err(e) = record(r, AuditEvent::namespace_key(op, r, n, 0)) {
                said.push(format!(
                    "destroying {} generation(s) of the column keys of the dropped graph {}/{} did not go on: the audit trail did not take its record ({e}); the next start tries again",
                    epochs.len(),
                    r.0,
                    n.0
                ));
                continue;
            }
            said.push(self.destroyed_at_boot(&ring, r, n, &epochs, now_ms));
        }
        said
    }

    /// Destroy every column key generation a column statement of this data
    /// directory made whose catalogue commit did not land (L-1795). A column
    /// statement makes its key's generation before its catalogue commit,
    /// outside `lock` (L-1709), and destroys it where the commit refuses it;
    /// but a commit that fails may have landed, so the statement leaves that
    /// generation live. Not landed, nothing names it: no drop of a column key
    /// or of its namespace destroys it, and it stays live in the key table and
    /// every copy of it for good.
    ///
    /// So the key table records, in the write that makes the generation,
    /// that this directory made it, and the statement settles the record
    /// once its commit lands. A start acts on those records alone: each one
    /// its catalogue names — a key's or a reseal's generation, a dropped
    /// graph's among them, which its own destruction at boot takes
    /// ([`Administration::resume_shreds`]) — landed, and its record is
    /// settled; each one it does not is destroyed. A generation that is
    /// missing from this catalogue and that no statement of this directory
    /// recorded is left live, whatever made it: one key table serves every
    /// directory booted with the same keys — a copy restored from a backup,
    /// whose catalogue is the one as of the backup, among them — and a
    /// generation one of them does not name may be one another names, with
    /// values sealed under it. A key table found restored let go of every
    /// record, the catalogue then perhaps as old as the copy
    /// (`engram_keystore::table`). A server whose catalogue is kept in
    /// memory records none, and destroys none here.
    ///
    /// It acts only on the records an earlier process left, listed when the
    /// catalogue was opened, before anything of this process could make a
    /// key, and still recorded now. This runs once the boot has completed,
    /// while sessions are served: a record of this process's own statement
    /// may be one whose commit landed on disk and then failed, before the
    /// policy took it, and is left to the next start, whose catalogue shows
    /// whether it landed. Each realm's are looked at under its column
    /// statements' hold, which a statement takes from its checks to its
    /// settlement, and the catalogue read under `lock`. Each is put on the
    /// audit trail through `record` first, the server's own record under its
    /// realm naming its generation; one not taken stays live, and recorded,
    /// for the next start. What was destroyed, to be said.
    pub fn destroy_unnamed_column_keys(&self, now_ms: u64, record: &dyn Fn(Realm, AuditEvent) -> Result<(), String>) -> Vec<String> {
        const OP: &str = "destroy a column key generation whose catalogue commit did not land, at boot";
        let (Some(ring), Some(directory)) = (
            self.store.at_rest().map(|a| std::sync::Arc::clone(a.ring())),
            self.options.directory.as_deref(),
        ) else {
            return Vec::new();
        };
        let cannot_list = |e: &dyn std::fmt::Display| {
            vec![format!(
                "the key table could not list the column key generations this directory's statements made, to \
                 destroy those whose catalogue commit did not land: {e}; the next start looks again"
            )]
        };
        let earlier = match &self.made_before_start {
            Ok(earlier) if earlier.is_empty() => return Vec::new(),
            Ok(earlier) => earlier,
            Err(e) => return cannot_list(e),
        };
        let _resuming = Resuming::enter();
        // Those still recorded: settled or destroyed since, by a statement
        // of this process, a record is not acted on again.
        let made: Vec<KeyId> = match ring.column_keys_made_for(directory) {
            Ok(ids) => ids.into_iter().filter(|id| earlier.contains(id)).collect(),
            Err(e) => return cannot_list(&e),
        };
        let realms: std::collections::BTreeSet<Realm> = made.iter().map(|id| id.realm).collect();
        let mut said = Vec::new();
        let total = realms.len();
        for (i, realm) in realms.into_iter().enumerate() {
            if told_to_stop() {
                said.push(not_looked_at(
                    total - i,
                    "realm(s) holding column key generations a statement made",
                    "destroys those whose catalogue commit did not land",
                ));
                break;
            }
            let _columns = self.columns.hold(realm);
            let (named, unnamed) = {
                let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
                let snap = self.live.load();
                // A shredded realm's keys are its shred's, whose tombstones
                // end every record.
                if snap.is_shredded(realm) {
                    continue;
                }
                named_or_not(&snap, realm, made.iter().filter(|id| id.realm == realm).copied().collect())
            };
            if !named.is_empty() {
                match ring.settle_column_keys_made(&named) {
                    Ok(()) => counted!("admin.column key generations recorded as made settled at boot", named.len() as u64),
                    Err(e) => said.push(format!(
                        "{} column key generation(s) of realm {} that the catalogue names are still recorded as made \
                         and not named ({e}); they are kept, and the next start settles them",
                        named.len(),
                        realm.0
                    )),
                }
            }
            if unnamed.is_empty() {
                continue;
            }
            let mut recorded = Vec::with_capacity(unnamed.len());
            for id in &unnamed {
                if let Err(e) = record(realm, AuditEvent::key(OP, realm, id.epoch.0)) {
                    said.push(format!(
                        "destroying generation {} of realm {}, whose catalogue commit did not land, did not go on: the \
                         audit trail did not take its record ({e}); the next start tries again",
                        id.epoch.0, realm.0
                    ));
                    break;
                }
                recorded.push(*id);
            }
            if recorded.is_empty() {
                continue;
            }
            let generations = recorded.iter().map(|id| id.epoch.0.to_string()).collect::<Vec<_>>().join(", ");
            said.push(match ring.destroy_ids(&recorded, now_ms) {
                Ok(()) => {
                    counted!("admin.column key generations whose commit did not land destroyed at boot", recorded.len() as u64);
                    format!(
                        "destroyed {} column key generation(s) of realm {} ({generations}): a column statement of this \
                         directory made each, and its catalogue commit did not land",
                        recorded.len(),
                        realm.0
                    )
                }
                Err(e) => format!(
                    "destroying {} column key generation(s) of realm {} whose catalogue commit did not land \
                     ({generations}) did not finish: {e} — {}",
                    recorded.len(),
                    realm.0,
                    if recorded.iter().all(|id| ring.destruction_recorded(*id)) {
                        "their destruction is recorded, and the next start finishes it"
                    } else {
                        "they are left live, and the next start tries again"
                    }
                ),
            });
        }
        said
    }

    /// [`Administration::destroy_dropped_graphs_generations`]'s destruction
    /// of `epochs` of graph `(r, n)`, on the record: what became of it, to
    /// be said.
    fn destroyed_at_boot(&self, ring: &engram_crypto::KeyRing, r: Realm, n: Namespace, epochs: &[KeyEpoch], now_ms: u64) -> String {
        let ids: Vec<KeyId> = epochs.iter().map(|e| column_key(r, n, e.0)).collect();
        match ring.destroy_ids(&ids, now_ms) {
            Ok(()) => {
                counted!("admin.column key generations of a dropped namespace destroyed at boot", epochs.len() as u64);
                sometimes!("admin.a boot destroyed a dropped namespace's column key generation its drop left live", true);
                format!(
                    "destroyed {} generation(s) of the column keys of graph {}/{}, which was dropped and whose drop left them live",
                    epochs.len(),
                    r.0,
                    n.0
                )
            }
            Err(e) => format!(
                "destroying {} generation(s) of the column keys of the dropped graph {}/{} did not finish: {e}; the next start tries again",
                epochs.len(),
                r.0,
                n.0
            ),
        }
    }

    /// Delete `rows` — the column catalogue of graph `(realm, ns)`, whose
    /// namespace was dropped, as [`column_rows`] lists it — and forget the
    /// graph's columns, once the key ring holds destroyed every generation
    /// the rows name. Kept, they would list the graph's properties
    /// `SHREDDED` for good, though the graph is never served again; deleted
    /// while a generation they name is live, nothing would be left to name
    /// it to the start that destroys it
    /// ([`Administration::resume_shreds`]). `Ok(false)` — one is live, or
    /// the ring cannot say, and the rows stay. Run under the lock every
    /// change to the catalogue commits under.
    pub(super) fn forget_dropped_columns(&self, realm: Realm, ns: Namespace, rows: &[CatalogueRow]) -> Result<bool, AdminRefusal> {
        let Some(ar) = self.store.at_rest() else {
            return Ok(false);
        };
        if !named_generations_destroyed(ar.ring(), realm, rows) {
            return Ok(false);
        }
        let writes = rows.iter().map(|row| self.delete(row)).collect::<Result<Vec<_>, _>>()?;
        let mut next = PolicySnapshot::clone(&self.live.load());
        next.forget_columns(realm, ns);
        self.commit(writes, next)?;
        counted!("admin.column catalogue rows of dropped namespaces deleted", rows.len() as u64);
        Ok(true)
    }

    /// Delete the column catalogue of every dropped graph whose column keys
    /// the key ring holds destroyed at every generation
    /// ([`Administration::forget_dropped_columns`]): what a drop left of it —
    /// a drop by a build that kept it, or one whose deletion of it stopped.
    /// Run at boot, once the generations a drop left live are destroyed;
    /// what was deleted, to be said.
    fn forget_dropped_graphs_columns(&self) -> Vec<String> {
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let dropped: Vec<(Realm, Namespace, Vec<CatalogueRow>)> = {
            let snap = self.live.load();
            snap.column_graphs()
                .filter(|((r, n), _)| snap.is_dropped(*r, *n) && !snap.is_shredded(*r))
                .map(|((r, n), g)| (*r, *n, column_rows(*r, *n, g)))
                .collect()
        };
        let mut said = Vec::new();
        let total = dropped.len();
        for (i, (r, n, rows)) in dropped.into_iter().enumerate() {
            if told_to_stop() {
                said.push(not_looked_at(
                    total - i,
                    "column catalogue(s) of a dropped graph",
                    "deletes each whose column key generations are all destroyed",
                ));
                break;
            }
            match self.forget_dropped_columns(r, n, &rows) {
                Ok(true) => {
                    sometimes!("admin.a boot deleted the column catalogue a namespace's drop left", true);
                    said.push(format!(
                        "deleted the column catalogue of graph {}/{}, whose namespace was dropped: {} row(s)",
                        r.0,
                        n.0,
                        rows.len()
                    ));
                }
                // A generation still live: the destruction above said so, and
                // the next start tries again.
                Ok(false) => {}
                Err(e) => said.push(format!(
                    "the column catalogue of graph {}/{}, whose namespace was dropped, was not deleted: {}; the next start tries again",
                    r.0,
                    n.0,
                    e.operator_message()
                )),
            }
        }
        said
    }

    /// Finish every column shred a stop interrupted (remediation plan H13).
    /// `DROP COLUMN KEY … CASCADE` destroys the key's generations before it
    /// records its properties shredded, so a stop between leaves the
    /// catalogue naming a key the ring holds destroyed: that drop is run
    /// again, and finishes. A property already recorded shredded whose
    /// values its backfill never reached are still in the clear — as a drop
    /// whose deletion of them a stop or a failure cut short, or a release
    /// before this one, left them — has those deleted. Run once at
    /// boot, before the backfills resume; meanwhile the key opens nothing,
    /// SHOW reports its properties shredded, and a write to one is refused
    /// as a shredded property's is. What became of each, to be said.
    ///
    /// A drop run again here is put on the audit trail through `record` —
    /// the server's own record, filed under the key's realm, no session's,
    /// counting the values left in the clear that it deletes — before it
    /// goes on: the statement that began it recorded that the key was to be
    /// destroyed, and nothing else records the rest (the remediation plan's
    /// audit follow-ups). So are the generations of a dropped namespace's
    /// column keys destroyed here, and a shredded property's values deleted
    /// from the clear, counted. `record` returns once the record is durable,
    /// or why the trail did not take it; not taken, what it was to record
    /// waits for the next start, which finds it again.
    ///
    /// Told to stop ([`engram_graph::with_cancel`]: the database's stop, on
    /// the `backfill-resume` thread), it begins nothing more — no count of
    /// values in the clear, no record, no deletion — and a deletion under way
    /// stops at its next batch (L-1542).
    pub fn resume_shreds(&self, now_ms: u64, record: &dyn Fn(Realm, AuditEvent) -> Result<(), String>) -> Vec<String> {
        let _resuming = Resuming::enter();
        // A dropped namespace's column keys went with it (remediation plan
        // NEW-3): its graph is not served, its rows go at compaction, and
        // there is nothing of its columns left to finish — but a generation
        // of them its drop left live, which is destroyed here, and then the
        // catalogue its drop left, which goes.
        let mut said = self.destroy_dropped_graphs_generations(now_ms, record);
        said.extend(self.forget_dropped_graphs_columns());
        let dropped: Vec<(Realm, Namespace, String)> = {
            let snap = self.live.load();
            snap.column_graphs()
                .filter(|((r, n), _)| !snap.is_dropped(*r, *n))
                .flat_map(|((r, n), _)| self.dropped_keys(&snap, *r, *n).into_iter().map(move |k| (*r, *n, k)))
                .collect()
        };
        let total = dropped.len();
        for (i, (r, n, name)) in dropped.into_iter().enumerate() {
            if told_to_stop() {
                said.push(left_for_the_next_start(total - i, "drop(s) of a column key"));
                break;
            }
            let unfinished = |e: AdminRefusal| {
                format!(
                    "the drop of column key {name} on graph {}/{} did not finish: {}; its key is destroyed, so its properties open for no one, and the next start tries again",
                    r.0, n.0, e.operator_message()
                )
            };
            // On the record before the drop goes on, and counting what it
            // deletes: once its shred commits the catalogue names the key no
            // more, so a record made after — lost to a stop, to a deletion
            // that fails, or to a trail that does not take it — would be lost
            // for good. Nothing writes those values in the clear meanwhile:
            // a write to the key's properties is refused by name.
            let graph = match self.graph(r, n) {
                Ok(g) => g,
                Err(e) => {
                    said.push(unfinished(e));
                    continue;
                }
            };
            // Counted under the graph's own view, as every access is once
            // the store's boot has completed: this runs beside the serving
            // server, and counted with none the read was refused by a panic
            // that ended the thread. A count it was refused is not "none":
            // the drop waits for the next start.
            let props: Vec<String> = self
                .live
                .load()
                .columns_of(r, n)
                .map(|g| g.props.iter().filter(|(_, c)| shreds(c, &name)).map(|(p, _)| p.clone()).collect())
                .unwrap_or_default();
            let in_the_clear: u64 = match graph
                .under_maintenance_view(|| props.iter().map(|p| graph.plaintext_count(p)).sum::<Result<u64, _>>())
                .and_then(|counted| counted)
            {
                Ok(count) => count,
                Err(e) => {
                    said.push(format!(
                        "the drop of column key {name} on graph {}/{} did not go on: its values still in the clear could not be counted ({}); its key is destroyed, so its properties open for no one, and the next start tries again",
                        r.0,
                        n.0,
                        // A count the stop ended is said as the stop (L-1683).
                        Cause(&e)
                    ));
                    continue;
                }
            };
            if let Err(e) = record(r, AuditEvent::column_key_deleting("destroy column key resumed at boot", r, n, &name, in_the_clear)) {
                said.push(format!(
                    "the drop of column key {name} on graph {}/{} did not go on: the audit trail did not take its record ({e}); its key is destroyed, so its properties open for no one, and the next start tries again",
                    r.0, n.0
                ));
                continue;
            }
            said.push(match self.administering(r, n, || self.execute_drop_column_key(r, n, &name, now_ms, Some(&props))) {
                Ok(done) => {
                    counted!("admin.column shreds finished at boot");
                    // What the deletion counted, in the drop's own result.
                    let deleted = done
                        .columns
                        .iter()
                        .position(|c| c == "values_deleted")
                        .and_then(|i| match done.rows.first()?.get(i)? {
                            Value::Int(k) => Some(*k),
                            _ => None,
                        })
                        .unwrap_or(0);
                    format!(
                        "finished the drop of column key {name} on graph {}/{}, which a stop interrupted after its key was destroyed: its properties are SHREDDED, and {deleted} of their values left in the clear were deleted",
                        r.0, n.0
                    )
                }
                Err(e) => unfinished(e),
            });
        }
        let shredded: Vec<(Realm, Namespace, String)> = {
            let snap = self.live.load();
            snap.column_graphs()
                .filter(|((r, n), _)| !snap.is_dropped(*r, *n))
                .flat_map(|((r, n), _)| {
                    catalog_for(&snap, *r, *n)
                        .columns
                        .into_iter()
                        .filter(|(_, d)| d.state == engram_graph::ColumnPhase::Shredded)
                        .map(move |(p, _)| (*r, *n, p))
                })
                .collect()
        };
        let total = shredded.len();
        for (i, (r, n, p)) in shredded.into_iter().enumerate() {
            if told_to_stop() {
                said.push(not_looked_at(
                    total - i,
                    "shredded propert(ies)",
                    "deletes any of their values it finds in the clear",
                ));
                break;
            }
            let Ok(graph) = self.graph(r, n) else {
                continue;
            };
            // Under the graph's own view: a count it was refused is not
            // "none left", and the deletion is not made without one.
            let left = match graph.under_maintenance_view(|| graph.plaintext_count(&p)).and_then(|counted| counted) {
                Ok(0) => continue,
                Ok(left) => left,
                Err(e) => {
                    said.push(format!(
                        "values of the shredded property `{p}` on graph {}/{} could not be counted: {}; ENCRYPT and DECRYPT FORCE of it are refused until the next start deletes them",
                        r.0,
                        n.0,
                        Cause(&e)
                    ));
                    continue;
                }
            };
            // On the record before they go, counted, as a drop the start goes
            // on with is: nothing else records the deletion (the remediation
            // plan's audit follow-ups). Named by the property's column key.
            let key = self
                .live
                .load()
                .columns_of(r, n)
                .and_then(|g| g.props.get(&p))
                .map(|c| c.key.clone())
                .unwrap_or_default();
            if let Err(e) = record(r, AuditEvent::column_key_deleting("delete shredded values at boot", r, n, &key, left)) {
                said.push(format!(
                    "values of the shredded property `{p}` on graph {}/{} are still in the clear: the audit trail did not take the record of their deletion ({e}); ENCRYPT and DECRYPT FORCE of it are refused until the next start deletes them",
                    r.0, n.0
                ));
                continue;
            }
            said.push(match graph.under_maintenance_view(|| graph.remove_plaintext(&p)).and_then(|r| r) {
                Ok(k) => {
                    counted!("admin.shredded values deleted from the clear at boot", k);
                    format!(
                        "deleted {k} value(s) of the shredded property `{p}` on graph {}/{} that its backfill never reached and were still in the clear",
                        r.0, n.0
                    )
                }
                Err(e) => format!(
                    "values of the shredded property `{p}` on graph {}/{} are still in the clear: {}; ENCRYPT and DECRYPT FORCE of it are refused until the next start deletes them",
                    r.0,
                    n.0,
                    Cause(&e)
                ),
            });
        }
        said
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn encrypt_property(
        &self,
        cx: &mut AdminContext<'_>,
        word: &'static str,
        property: &str,
        realm: Realm,
        ns: Namespace,
        key: &str,
        searchable: bool,
    ) -> Result<QueryResult, AdminRefusal> {
        // Its common refusals passed in `column_statement`, before its
        // graph's keys were touched.
        let snap = self.live.load();
        let Some(g) = snap.columns_of(realm, ns).filter(|g| g.keys.contains_key(key)) else {
            return Err(invalid(format!("graph {}/{} has no column key named {key}", realm.0, ns.0)));
        };
        if !self.holds_key(&snap, realm, ns, key) {
            return Err(invalid(format!(
                "column key {key} of graph {}/{} is destroyed: a DROP COLUMN KEY that did not finish destroyed it, and running it again, or the next start, finishes it",
                realm.0, ns.0
            )));
        }
        refuse_while_resealing(
            self.store.at_rest().map(|a| a.ring().as_ref()),
            &snap,
            realm,
            ns,
            key,
            "ENCRYPT",
            &format!("encrypting `{property}` under it"),
        )?;
        // The row the checks below read, asked again where the change is made.
        let checked = g.props.get(property).cloned();
        refuse_decrypting(property, checked.as_ref(), realm, ns)?;
        column_to_encrypt(property, checked.as_ref(), key, searchable)?;
        drop(snap);
        let graph = self.graph(realm, ns)?;
        self.refuse_shredded_in_the_clear(&graph, realm, ns, property, "ENCRYPT")?;
        let blocking = graph
            .schema_on_property(property)
            .map_err(|e| failed_over(graph.realm(), "reading the graph's schema", &e))?;
        if !blocking.is_empty() {
            return Err(invalid(format!(
                "`{property}` is indexed or constrained by {}: each would hold its values in the clear, so drop them before encrypting it",
                blocking.join(", ")
            )));
        }
        ddl_on(cx, word, column_key_of(realm, ns, key).property(property))?;
        // A `DECRYPT FORCE` of the property still listed may be withdrawn
        // where the change is made (`commit_encrypt`): any approval of it
        // already begun runs first ([`Administration::listed`]).
        let decrypt = RequestOp::DecryptProperty {
            realm,
            ns,
            property: property.into(),
        };
        let approving = self.listed(&decrypt).then(|| self.approving.hold(realm));
        // From the look for what covers the property to its install, no
        // index or constraint is declared on the graph (the library review's
        // #16): one declared after the look above is found here, and one
        // after the install is refused for the property it would hold.
        graph.with_schema_fenced(|| self.commit_encrypt(cx, &graph, property, realm, ns, key, searchable, checked.as_ref()))?;
        drop(approving);
        // Existing values: rewritten now, and counted, so a SEARCHABLE column
        // whose values repeat is said to be one.
        let b = self.complete_backfill(realm, ns, property)?;
        let warning = if searchable && b.rewritten >= LOW_CARDINALITY_ROWS && b.distinct * 10 < b.rewritten {
            sometimes!("admin.a low-cardinality SEARCHABLE column was warned about", true);
            format!(
                "`{property}` has {} distinct values among {} rows{}: SEARCHABLE reveals which rows share a value, and a column with few values can be guessed from how often each occurs. RANDOMIZED suits categorical values.",
                b.distinct,
                b.rewritten,
                if b.sampled { " (estimated from a sample)" } else { "" }
            )
        } else {
            String::new()
        };
        counted!("admin.properties encrypted");
        Ok(table(
            &["property", "mode", "key", "values_encrypted", "distinct_values", "warning"],
            vec![vec![
                text(property),
                text(if searchable { "SEARCHABLE" } else { "RANDOMIZED" }),
                text(key),
                Value::Int(b.rewritten as i64),
                Value::Int(b.distinct as i64),
                text(warning),
            ]],
        ))
    }

    /// Record `property` encrypted under `key`, and install it — inside the
    /// graph's schema fence, so what covers the property is asked once more
    /// where nothing can be declared over it until the install has landed.
    /// `checked` is the property's row as the statement's checks read it.
    #[allow(clippy::too_many_arguments)]
    fn commit_encrypt(
        &self,
        cx: &mut AdminContext<'_>,
        graph: &engram_graph::Graph,
        property: &str,
        realm: Realm,
        ns: Namespace,
        key: &str,
        searchable: bool,
        checked: Option<&EncryptedColumn>,
    ) -> Result<(), AdminRefusal> {
        // Declared since the look: a uniqueness constraint would keep
        // markers that answer an equality to whoever writes a value, and an
        // index would hold the values in the clear.
        let blocking = graph
            .schema_on_property(property)
            .map_err(|e| failed_over(graph.realm(), "reading the graph's schema", &e))?;
        if !blocking.is_empty() {
            sometimes!("admin.an ENCRYPT over a property an index or constraint was declared on meanwhile was refused", true);
            return Err(invalid(format!(
                "`{property}` is indexed or constrained by {}: each would hold its values in the clear, so drop them before encrypting it. Nothing was changed",
                blocking.join(", ")
            )));
        }
        self.test_point("commit_encrypt: looked again, inside the fence");
        {
            let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
            let fresh = self.live.load();
            // Nothing serialises the checks above against a drop of the key
            // approved meanwhile. Committed over one, the property would be
            // recorded under a key the catalogue no longer holds: SHREDDED,
            // with every value still in the clear, which the next start
            // deletes though the drop shredded no property.
            if !self.holds_key(&fresh, realm, ns, key) {
                sometimes!("admin.an ENCRYPT whose column key was dropped before it committed was refused", true);
                return Err(invalid(format!(
                    "column key {key} of graph {}/{} was dropped while `{property}` was being encrypted: nothing was changed",
                    realm.0, ns.0
                )));
            }
            refuse_while_resealing(
                self.store.at_rest().map(|a| a.ring().as_ref()),
                &fresh,
                realm,
                ns,
                key,
                "ENCRYPT",
                &format!("encrypting `{property}` under it"),
            )?;
            // Shredded since, under another key: whether its values are
            // still in the clear was asked of it as it was.
            let now = fresh.columns_of(realm, ns).and_then(|g| g.props.get(property));
            refuse_decrypting(property, now, realm, ns)?;
            let shredded = |c: Option<&EncryptedColumn>| c.is_some_and(|c| c.state == ColumnPhase::Shredded);
            if shredded(now) && !shredded(checked) {
                return Err(invalid(format!(
                    "`{property}` of graph {}/{} was shredded while it was being encrypted: nothing was changed",
                    realm.0, ns.0
                )));
            }
            // From the row as it is now, so what a change since recorded —
            // a SHREDDED state, reads put on the record — is never written
            // over with what the checks read.
            let column = column_to_encrypt(property, now, key, searchable)?;
            // Encrypted afresh — not encrypted, or shredded — it is a column
            // no `DECRYPT FORCE` of it still listed was asked of: approved
            // after this, one would return this column to plaintext.
            // Withdrawn in this write. A column this statement only looks at
            // again, or finishes, keeps the requests made of it.
            let afresh = !now.is_some_and(|c| matches!(c.state, ColumnPhase::Pending | ColumnPhase::Active));
            let decrypt = RequestOp::DecryptProperty {
                realm,
                ns,
                property: property.into(),
            };
            let withdrawn = if afresh {
                self.withdrawing(cx, &decrypt, "withdraw DECRYPT FORCE")?
            } else {
                Vec::new()
            };
            let mut next = PolicySnapshot::clone(&fresh);
            drop(fresh);
            next.encrypt_property(realm, ns, property, column.clone())
                .map_err(invalid)?;
            let mut writes = vec![self.put(&property_row(realm, ns, property, &column))?];
            for r in &withdrawn {
                writes.push(self.delete(&CatalogueRow::Request(r.clone()))?);
            }
            self.commit(writes, next)?;
            self.forget_withdrawn(&withdrawn);
        }
        self.install_columns(realm, ns)
    }

    /// Run `property`'s backfill on its graph and, once it finds nothing
    /// left in the clear, record the column `ACTIVE` and install that. On any
    /// failure it stays `PENDING` — withheld from every session without
    /// `DECRYPT` all the same — and the statement run again, or the next
    /// boot, finishes it.
    fn complete_backfill(&self, realm: Realm, ns: Namespace, property: &str) -> Result<Backfill, AdminRefusal> {
        let graph = self.graph(realm, ns)?;
        let (backfilled, under) = {
            let snap = self.live.load();
            let under = snap
                .columns_of(realm, ns)
                .and_then(|g| g.props.get(property))
                .map(|c| c.key.clone());
            (catalog_for(&snap, realm, ns).columns.remove(property), under)
        };
        let b = graph.encrypt_existing(property).map_err(|e| {
            failed_saying(realm, &Cause(&e), |e| {
                format!(
                    "encrypting `{property}`'s existing values: {e}; unless it changed meanwhile it stays PENDING, withheld from every session without DECRYPT, and running the statement again or the next boot finishes it"
                )
            })
        })?;
        self.test_point("complete_backfill: rewritten, not yet recorded");
        {
            let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
            let snap = self.live.load();
            // Changed meanwhile — decrypted, shredded, or encrypted afresh
            // under another key, whose own backfill has yet to finish — and
            // then not ours to mark: the column's key is compared, by its
            // name and by its first generation, which a key made afresh under
            // the old name does not share. A rotation keeps both, and no
            // reseal runs while a property of its key is PENDING.
            let same = catalog_for(&snap, realm, ns)
                .columns
                .get(property)
                .zip(backfilled.as_ref())
                .is_some_and(|(now, then)| now.mode == then.mode && now.keys.first() == then.keys.first());
            if let Some(c) = snap
                .columns_of(realm, ns)
                .and_then(|g| g.props.get(property).cloned())
                .filter(|c| same && Some(&c.key) == under.as_ref() && c.state == ColumnPhase::Pending)
            {
                let active = EncryptedColumn {
                    state: ColumnPhase::Active,
                    ..c
                };
                let mut next = PolicySnapshot::clone(&snap);
                next.encrypt_property(realm, ns, property, active.clone()).map_err(invalid)?;
                drop(snap);
                self.commit(vec![self.put(&property_row(realm, ns, property, &active))?], next)?;
                sometimes!("admin.a column's backfill finished and it was recorded active", true);
            }
        }
        self.install_columns(realm, ns)?;
        Ok(b)
    }

    /// Finish every backfill the catalogue still says is `PENDING`, and
    /// every return to plaintext it says is `DECRYPTING` — one a crash, a
    /// failure or a stop interrupted (remediation plan H13, the library
    /// review's #15). Run once at boot, when the graphs are reachable; reads
    /// of a pending column are withheld meanwhile, as they were before, and
    /// a decrypting one's values not yet rewritten open for no one. What
    /// became of each, to be said.
    ///
    /// Told to stop ([`engram_graph::with_cancel`]: the database's stop, on
    /// the `backfill-resume` thread), it begins no rewrite more, and the one
    /// under way stops at its next batch (L-1542).
    ///
    /// A `PENDING` column of a key a drop destroyed is no backfill: no key
    /// seals its values now, and the drop, which a start finishes first
    /// ([`Administration::resume_shreds`]), shreds it and deletes them. One
    /// whose drop did not go on is said with the drop. Taken for a backfill,
    /// it was begun under the destroyed key, refused, and said as a backfill
    /// the next start finishes — and counted among those a stop left (L-1684).
    pub fn resume_backfills(&self) -> Vec<String> {
        let _resuming = Resuming::enter();
        let unfinished: Vec<(Realm, Namespace, String, ColumnPhase)> = {
            let snap = self.live.load();
            snap.column_graphs()
                .filter(|((r, n), _)| !snap.is_dropped(*r, *n))
                .flat_map(|((r, n), g)| {
                    let dropped = self.dropped_keys(&snap, *r, *n);
                    g.props
                        .iter()
                        .filter(move |(_, c)| match c.state {
                            ColumnPhase::Pending => !dropped.contains(&c.key),
                            ColumnPhase::Decrypting => true,
                            _ => false,
                        })
                        .map(move |(p, c)| (*r, *n, p.clone(), c.state))
                })
                .collect()
        };
        let mut said = Vec::new();
        let total = unfinished.len();
        for (i, (r, n, p, state)) in unfinished.into_iter().enumerate() {
            if told_to_stop() {
                said.push(left_for_the_next_start(total - i, "backfill(s) or return(s) to plaintext"));
                break;
            }
            if state == ColumnPhase::Decrypting {
                said.push(match self.administering(r, n, || self.execute_decrypt_property(r, n, &p)) {
                    Ok(q) => {
                        counted!("admin.decrypts resumed at boot");
                        let done = q.rows.first().and_then(|row| row.get(1)).cloned().unwrap_or(Value::Null);
                        format!(
                            "finished returning `{p}` on graph {}/{} to plaintext, which a stop interrupted: {done:?} value(s) decrypted",
                            r.0, n.0
                        )
                    }
                    Err(e) => format!(
                        "returning `{p}` on graph {}/{} to plaintext did not finish: {}",
                        r.0, n.0, e.operator_message()
                    ),
                });
                continue;
            }
            said.push(match self.administering(r, n, || self.complete_backfill(r, n, &p)) {
                Ok(b) => {
                    counted!("admin.backfills resumed at boot");
                    format!(
                        "finished the backfill of `{p}` on graph {}/{}, which a stop interrupted: {} value(s) encrypted; it is ACTIVE",
                        r.0, n.0, b.rewritten
                    )
                }
                Err(e) => format!(
                    "the backfill of `{p}` on graph {}/{} did not finish: {}",
                    r.0, n.0, e.operator_message()
                ),
            });
        }
        said
    }

    pub(super) fn decrypt_property(
        &self,
        cx: &mut AdminContext<'_>,
        property: &str,
        realm: Realm,
        ns: Namespace,
        force: bool,
    ) -> Result<QueryResult, AdminRefusal> {
        // Its common refusals passed in `column_statement`, before its
        // graph's keys were touched.
        let snap = self.live.load();
        let Some(c) = snap.columns_of(realm, ns).and_then(|g| g.props.get(property)) else {
            return Err(invalid(format!("`{property}` is not encrypted in graph {}/{}", realm.0, ns.0)));
        };
        refuse_while_resealing(
            self.store.at_rest().map(|a| a.ring().as_ref()),
            &snap,
            realm,
            ns,
            &c.key,
            "DECRYPT FORCE",
            &format!("returning `{property}` to plaintext"),
        )?;
        let key = c.key.clone();
        drop(snap);
        if !force {
            return Err(invalid(format!(
                "ALTER PROPERTY {property} … DECRYPT returns every value of the column to plaintext, which is a disclosure: it runs only as DECRYPT FORCE, under dual control"
            )));
        }
        let graph = self.graph(realm, ns)?;
        self.refuse_shredded_in_the_clear(&graph, realm, ns, property, "DECRYPT FORCE")?;
        let op = RequestOp::DecryptProperty {
            realm,
            ns,
            property: property.into(),
        };
        if !self.options.dual_control {
            ddl_on(cx, "DECRYPT FORCE", column_key_of(realm, ns, &key).property(property))?;
            return self.execute_decrypt_property(realm, ns, property);
        }
        self.request(cx, op, "request DECRYPT FORCE")
    }

    /// Return a property to plaintext (the library review's #15): recorded
    /// `DECRYPTING` first, which takes it out of the graph's columns, so a
    /// write meanwhile is plaintext; then every stored value rewritten; then
    /// the row deleted. A stop or a failure between leaves the row, from
    /// which running this again — the statement, or the next start
    /// ([`Administration::resume_backfills`]) — finishes it: the row keeps
    /// the key's name, so the key's generations still open what is left.
    pub(super) fn execute_decrypt_property(
        &self,
        realm: Realm,
        ns: Namespace,
        property: &str,
    ) -> Result<QueryResult, AdminRefusal> {
        let graph = self.graph(realm, ns)?;
        // Asked again where it takes effect: the request may have waited for
        // its approval across a drop.
        self.refuse_shredded_in_the_clear(&graph, realm, ns, property, "DECRYPT FORCE")?;
        let def = {
            let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
            let snap = self.live.load();
            let (Some(g), Some(c)) = (
                snap.columns_of(realm, ns),
                snap.columns_of(realm, ns).and_then(|g| g.props.get(property).cloned()),
            ) else {
                return Err(invalid(format!("`{property}` is not encrypted in graph {}/{}", realm.0, ns.0)));
            };
            refuse_while_resealing(
                self.store.at_rest().map(|a| a.ring().as_ref()),
                &snap,
                realm,
                ns,
                &c.key,
                "DECRYPT FORCE",
                &format!("returning `{property}` to plaintext"),
            )?;
            // The column as it was encrypted: its key's generations open the
            // values the rewrite meets.
            let def = column_def(g, realm, ns, &c);
            if c.state != ColumnPhase::Decrypting {
                let decrypting = EncryptedColumn {
                    state: ColumnPhase::Decrypting,
                    ..c
                };
                let mut next = PolicySnapshot::clone(&snap);
                drop(snap);
                next.encrypt_property(realm, ns, property, decrypting.clone()).map_err(invalid)?;
                self.commit(vec![self.put(&property_row(realm, ns, property, &decrypting))?], next)?;
            }
            def
        };
        self.install_columns(realm, ns)?;
        // Every write that began while the property was encrypted has landed
        // (`decrypt_existing` waits for them), so none is left sealed.
        let n = graph.decrypt_existing(property, &def).map_err(|e| {
            failed_saying(realm, &Cause(&e), |e| {
                format!(
                    "decrypting `{property}`'s values: {e}; it stays DECRYPTING — written in the clear, the values not yet rewritten opening for no one — and running DECRYPT FORCE again, or the next start, finishes it"
                )
            })
        })?;
        {
            let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
            let snap = self.live.load();
            // Encrypted again, or shredded, since: not ours to delete.
            if let Some(c) = snap
                .columns_of(realm, ns)
                .and_then(|g| g.props.get(property).cloned())
                .filter(|c| c.state == ColumnPhase::Decrypting)
            {
                let mut next = PolicySnapshot::clone(&snap);
                drop(snap);
                next.decrypt_property(realm, ns, property);
                self.commit(vec![self.delete(&property_row(realm, ns, property, &c))?], next)?;
            }
        }
        sometimes!("admin.a property was returned to plaintext", true);
        Ok(table(&["property", "values_decrypted"], vec![vec![text(property), Value::Int(n as i64)]]))
    }

    /// The right `AUDIT READS` (`on`) or `NO AUDIT READS` of a property of
    /// `(realm, ns)` asks of its session: asked before the graph's keys are
    /// touched, as a column statement's are ([`Administration::column_statement`]).
    pub(super) fn may_audit_reads(
        &self,
        cx: &mut AdminContext<'_>,
        word: &'static str,
        realm: Realm,
        ns: Namespace,
        on: bool,
    ) -> Result<(), AdminRefusal> {
        let p = cx.caller.policy;
        let may = if on {
            p.has_right(AdminRight::TenantSchema(realm)) || p.has_right(AdminRight::ManageGrants)
        } else {
            p.has_right(AdminRight::ManageGrants)
        };
        if !may {
            let message = if on {
                "this session may not change what this graph's reads put on the record"
            } else {
                "this session may not take this graph's reads off the record: a security administrator does, and a second approves"
            };
            return Err(deny(cx, word, format!("graph {}/{}", realm.0, ns.0), message.into()));
        }
        Ok(())
    }

    /// `AUDIT READS` or `NO AUDIT READS` of `property`, once its right
    /// passed ([`Administration::may_audit_reads`]).
    pub(super) fn audit_reads(
        &self,
        cx: &mut AdminContext<'_>,
        word: &'static str,
        property: &str,
        realm: Realm,
        ns: Namespace,
        on: bool,
    ) -> Result<QueryResult, AdminRefusal> {
        let Some(c) = self.live.load().columns_of(realm, ns).and_then(|g| g.props.get(property).cloned()) else {
            return Err(invalid(format!(
                "`{property}` is not encrypted in graph {}/{}: AUDIT READS applies to an encrypted property",
                realm.0, ns.0
            )));
        };
        if c.audit_reads == on {
            return Ok(done());
        }
        if !on && self.options.dual_control {
            return self.request(
                cx,
                RequestOp::NoAuditReads {
                    realm,
                    ns,
                    property: property.into(),
                },
                "request NO AUDIT READS",
            );
        }
        ddl_on(cx, word, column_key_of(realm, ns, &c.key).property(property))?;
        self.execute_audit_reads(realm, ns, property, on, None)
    }

    /// `AUDIT READS` (`on`) or `NO AUDIT READS` of `property`, on the
    /// record already. The request an approval `settles` is deleted in the
    /// same commit: the reads taken off the record and the request settled
    /// together, or neither, so no second approval of it takes them off
    /// again after a later `AUDIT READS`.
    pub(super) fn execute_audit_reads(
        &self,
        realm: Realm,
        ns: Namespace,
        property: &str,
        on: bool,
        settles: Option<&engram_authz::PendingRequest>,
    ) -> Result<QueryResult, AdminRefusal> {
        {
            let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
            let Some(mut c) = self.live.load().columns_of(realm, ns).and_then(|g| g.props.get(property).cloned()) else {
                return Err(invalid(format!("`{property}` is not encrypted in graph {}/{}", realm.0, ns.0)));
            };
            c.audit_reads = on;
            let mut next = PolicySnapshot::clone(&self.live.load());
            next.encrypt_property(realm, ns, property, c.clone()).map_err(invalid)?;
            let mut writes = vec![self.put(&property_row(realm, ns, property, &c))?];
            if let Some(req) = settles {
                writes.push(self.delete(&CatalogueRow::Request(req.clone()))?);
            }
            self.commit(writes, next)?;
            if let Some(req) = settles {
                self.requests.lock().unwrap_or_else(|e| e.into_inner()).remove(&req.id);
            }
        }
        self.install_columns(realm, ns)?;
        if !on {
            sometimes!("admin.a column's reads were taken off the record", true);
        }
        Ok(done())
    }

    /// Whether this session may list encrypted properties, and those of
    /// `realm` where one is named.
    pub(super) fn may_list_encrypted(
        &self,
        cx: &mut AdminContext<'_>,
        word: &'static str,
        realm: Option<Realm>,
    ) -> Result<(), AdminRefusal> {
        let p = cx.caller.policy;
        let everywhere = lists_encrypted_everywhere(p);
        if let Some(r) = realm.filter(|r| !everywhere && !p.has_right(AdminRight::TenantSchema(*r))) {
            let on = format!("realm {}", r.0);
            return Err(deny(cx, word, on, "this session may not list this graph's encrypted properties".into()));
        }
        // Refused by name, as the other listings are, to a session that may
        // list no graph's: an empty answer would say "none" where the truth
        // is "not yours to see".
        if !everywhere && !p.rights().iter().any(|r| matches!(r, AdminRight::TenantSchema(_))) {
            return Err(deny(cx, word, "encrypted properties".into(), "this session may not list encrypted properties".into()));
        }
        Ok(())
    }

    pub(super) fn show_encrypted(
        &self,
        cx: &mut AdminContext<'_>,
        word: &'static str,
        graph: Option<(u32, u32)>,
    ) -> Result<QueryResult, AdminRefusal> {
        self.may_list_encrypted(cx, word, graph.map(|(r, _)| Realm(r)))?;
        let p = cx.caller.policy;
        let everywhere = lists_encrypted_everywhere(p);
        let visible = |r: Realm| everywhere || p.has_right(AdminRight::TenantSchema(r));
        listed(cx, word)?;
        let snap = self.live.load();
        let ring = self.store.at_rest().map(|a| std::sync::Arc::clone(a.ring()));
        let mut rows = Vec::new();
        for ((realm, ns), g) in snap.column_graphs() {
            if graph.is_some_and(|(r, n)| (Realm(r), Namespace(n)) != (*realm, *ns)) || !visible(*realm) {
                continue;
            }
            let live = self.graph(*realm, *ns).ok();
            for (property, c) in &g.props {
                // Shredded too while a drop its stop interrupted waits for
                // the next boot to finish it: its key is destroyed.
                let state = if self.is_shredded_now(&snap, *realm, *ns, property) { ColumnPhase::Shredded } else { c.state };
                let generations = if state == ColumnPhase::Shredded { 0 } else { g.keys.get(&c.key).map_or(0, Vec::len) };
                // An active column whose key is resealed (remediation plan
                // NEW-7): its values under the generations being retired.
                let reseal = g.reseals.get(&c.key).filter(|_| state == ColumnPhase::Active);
                let word = if reseal.is_some() { "RESEALING" } else { state.word() };
                // A key a restored key table closed or lost (remediation plan
                // M19): the property's writes are refused until the key is
                // rotated, and the listing says what reopens it.
                let closed = ring
                    .as_ref()
                    .filter(|_| matches!(state, ColumnPhase::Pending | ColumnPhase::Active))
                    .and_then(|ring| closed_generation(ring, g, *realm, *ns, &c.key));
                // Every generation of the key a restored key table lost
                // (remediation plan M19, and the M18+M19 review's
                // follow-up): kept in the key, so its id is never made
                // again, and named here once a rotation has the key seal
                // again, when `key_closed` no longer says it.
                let lost: Vec<String> = match ring.as_ref() {
                    Some(ring) if matches!(state, ColumnPhase::Pending | ColumnPhase::Active) => g
                        .keys
                        .get(&c.key)
                        .into_iter()
                        .flatten()
                        .filter(|e| shut(ring, *realm, *ns, **e) == Some(Shut::Lost))
                        .map(u32::to_string)
                        .collect(),
                    _ => Vec::new(),
                };
                // Every generation the key names that was never made (L-1567):
                // a catalogue altered or damaged, which a statement needing the
                // key is refused over, by name.
                let never: Vec<String> = match ring.as_ref() {
                    Some(ring) if matches!(state, ColumnPhase::Pending | ColumnPhase::Active) => {
                        never_made(ring, g, *realm, *ns, &c.key).iter().map(u32::to_string).collect()
                    }
                    _ => Vec::new(),
                };
                rows.push(vec![
                    text(self.graph_told(cx, *realm, *ns)),
                    text(property.clone()),
                    text(if c.searchable { "SEARCHABLE" } else { "RANDOMIZED" }),
                    text(c.key.clone()),
                    Value::Int(generations as i64),
                    Value::Bool(c.audit_reads),
                    // What the property's rewrite has yet to reach: a PENDING
                    // column's values still in the clear, and a shredded
                    // one's that its backfill never reached; a DECRYPTING
                    // one's values still sealed.
                    // Each count under its graph's own view; one it was
                    // refused is not known, and said so.
                    live.as_ref().map_or(Value::Null, |gr| {
                        gr.under_maintenance_view(|| {
                            if state == ColumnPhase::Decrypting {
                                gr.sealed_count(property)
                            } else {
                                gr.plaintext_count(property)
                            }
                        })
                        .and_then(|counted| counted)
                        .map_or(Value::Null, |n| Value::Int(n as i64))
                    }),
                    text(word),
                    live.as_ref().map_or(Value::Null, |gr| {
                        // What the reseal moves values from: none from a
                        // generation a restore lost (L-1531).
                        let from: Vec<KeyId> = match (reseal, ring.as_ref()) {
                            (Some(r), Some(ring)) => {
                                resealable(ring, *realm, *ns, &r.from).into_iter().map(|e| column_key(*realm, *ns, e)).collect()
                            }
                            _ => Vec::new(),
                        };
                        if from.is_empty() {
                            return Value::Int(0);
                        }
                        gr.under_maintenance_view(|| gr.sealed_count_under(property, &from))
                            .and_then(|counted| counted)
                            .map_or(Value::Null, |n| Value::Int(n as i64))
                    }),
                    closed.map_or(Value::Null, |(generation, how)| {
                        let statement = reopened_by(g, *realm, *ns, &c.key);
                        text(match how {
                            Shut::Closed => format!("generation {generation} closed by a restored key table: {statement} opens it"),
                            Shut::Lost => format!(
                                "generation {generation} lost by a restored key table copied before it was made, so nothing sealed under it opens: {statement} opens the key"
                            ),
                            Shut::NeverMade => format!(
                                "generation {generation} was never made: the key table never held it and no restore of it lost it, so the catalogue was altered or damaged, and nothing is sealed under the key"
                            ),
                        })
                    }),
                    match lost.as_slice() {
                        [] => Value::Null,
                        [one] => text(format!(
                            "generation {one} lost by a restored key table copied before it was made: what was sealed under it reads as absent"
                        )),
                        many => text(format!(
                            "generations {} lost by a restored key table copied before they were made: what was sealed under them reads as absent",
                            many.join(", ")
                        )),
                    },
                    match never.as_slice() {
                        [] => Value::Null,
                        [one] => text(format!(
                            "generation {one} was never made: the key table never held it and no restore of it lost it, so the catalogue was altered or damaged, and a statement that needs the key is refused by name"
                        )),
                        many => text(format!(
                            "generations {} were never made: the key table never held them and no restore of it lost them, so the catalogue was altered or damaged, and a statement that needs the key is refused by name",
                            many.join(", ")
                        )),
                    },
                ]);
            }
        }
        Ok(table(
            &[
                "graph",
                "property",
                "mode",
                "key",
                "key_generations",
                "audit_reads",
                "awaiting_backfill",
                "state",
                "awaiting_reseal",
                "key_closed",
                "generations_lost",
                "generations_never_made",
            ],
            rows,
        ))
    }
}
