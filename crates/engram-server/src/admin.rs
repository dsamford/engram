//! Administration (security milestone §4.6–§4.7): the executor behind every
//! administrative statement, and the catalogue it keeps.
//!
//! **The catalogue.** Roles, grants, subject bindings, organisation bindings,
//! session revocations and pending dual-control requests are rows under the
//! system realm in [`AUTHZ_NS`], written only through the one system-write
//! capability this server mints, keyed by a keyed hash of the fact (so no key
//! names a role or a subject) and sealed at rest like every other value. No
//! session is ever routed to that namespace. The effective policy is the
//! configuration file's with every row applied, and a change is applied to a
//! copy that replaces the live snapshot whole — every session sees it at its
//! next statement, and none sees half of one. What the configuration file
//! declares is changed there, not here: a statement that would change it is
//! refused by name, because the next boot would put it back.
//!
//! **One key per fact.** A plaintext directory keys a row by an unkeyed hash
//! of the fact, and one that seals at rest by a keyed hash, so an opt-in to
//! encryption at rest would leave every fact written before it under a key
//! no `REVOKE`, `REVOKE ROLE`, `DROP ROLE` or `UNBIND ORG` computes — out of
//! the live policy, and applied again by the next boot (H12). Every boot that
//! administers the catalogue, and every boot of a directory that seals at
//! rest whatever its `[auth] mode`, therefore settles each row under the key
//! a statement computes for it, in one commit, before anything is served;
//! two rows of one fact refuse the boot, by name.
//!
//! **Who may do what** — the rights are the built-in roles' (§4.4), and no
//! grant can confer one:
//!
//! | statement | needs |
//! |---|---|
//! | `CREATE`/`DROP ROLE` | `ManageRoles`, or `TenantRoles(r)` for a role of realm `r` |
//! | `GRANT`/`REVOKE ROLE` | the same, for the role bound; never to oneself |
//! | `GRANT`/`DENY`/`REVOKE` on tenant data | `TenantGrants(r)`, to a role of realm `r` only |
//! | … on the server or a procedure | `ManageGrants` |
//! | `SHOW ROLES`/`PRIVILEGES` | `ShowPrivileges`, or a tenant right for its realm's share |
//! | `REVOKE SESSIONS` | `RevokeSubjects` |
//! | `BIND`/`UNBIND ORG` | `ManageOrgBindings`; a `BIND`, and an `UNBIND` that moves the organisation to another realm, waits for a second holder |
//! | `ROTATE`/`DESTROY KEYS` | `ManageKeys` |
//! | `SHOW REQUESTS` | `ManageKeys`, `ManageGrants` or `ReadAudit` |
//! | `BIND`/`UNBIND REALM … KEYS` | `BindCustodian`, and a customer-held key declared for that realm |
//! | `SET`/`RELEASE LEGAL HOLD` | `ManageLegalHolds`; a `RELEASE` waits for a second holder |
//! | `SHOW LEGAL HOLDS` | `ManageLegalHolds` or `ReadAudit` |
//! | `ERASE SUBJECT` | `EraseSubjects`, waiting for a second holder; never of oneself, nor while a legal hold keeps records naming the subject |
//! | `APPROVE REQUEST` | a right the request's operation needs, held by a second principal |
//! | column keys and encrypted properties | see the `columns` module |
//!
//! **Rights before existence.** A statement naming a role is refused for
//! want of a right before the role is looked up, and a role is looked up
//! only among those the session administers, so what another realm has
//! declared is answered as nothing at all (remediation plan M15). Role names
//! are their realm's ([`engram_authz::RoleKey`]): two realms may each have
//! `reader`, and a statement whose session administers both says which, with
//! `FOR REALM n`.
//!
//! Tenant data is granted by that tenant's administrator and nobody else: a
//! security administrator who could grant a realm's data to a role it can
//! bind would be the skeleton key the separation exists to prevent.
//!
//! **Only what is enforced is taken.** A `GRANT` or `DENY` of an action on a
//! kind of resource that nothing enforces ([`engram_authz::ENFORCEMENT`]) is
//! refused by name when it is made, whoever makes it: a deny that is stored,
//! listed and never consulted forbids nothing. A row of one that the
//! catalogue already holds is kept, reported at boot as a weakened default,
//! and listed by `SHOW PRIVILEGES` as not enforced until it is revoked.
//!
//! **Dual control.** What cannot be undone, or opens a realm to a whole
//! organisation, becomes a pending request that a SECOND principal holding
//! the same right approves within the request window; the same subject under
//! another issuer is not a second principal. That is `DESTROY KEYS` — the
//! tenant shred, which no backup undoes — `DROP NAMESPACE` and `DROP REALM`;
//! `UNBIND REALM … KEYS` and moving a realm from one of its tenant's keys to
//! another, each of which ends a tenant's power over its own keys; `BIND ORG`
//! and an `UNBIND ORG` that moves an organisation to another realm, which
//! decide what a whole organisation reads; `ALTER PROPERTY … NO AUDIT READS`,
//! which takes a column's reads off the record; `DROP COLUMN KEY … CASCADE`,
//! `ALTER PROPERTY … DECRYPT FORCE` and `ROTATE COLUMN KEY … RESEAL`;
//! `RELEASE LEGAL HOLD`, after which the trail's next rotation drops what the
//! hold kept; and `ERASE SUBJECT`, which unlinks a subject from its records
//! for good (the book's configuration reference, `dual_control`).
//! An approval is checked and run under a lock of its own, so two approvals
//! of one request arriving together run it once. With `[auth] dual_control =
//! false`, a weakened default, they run at once.
//!
//! **Customer-held keys.** `BIND REALM r KEYS TO 'name'` puts realm `r` under
//! a Transit key the tenant holds, named under `[[keys.tenant]]` for realm `r`
//! and for no other: every row of the realm is rewrapped by it, and from then
//! on the tenant can take its realm offline by revoking this server's access.
//! The binding lives in the key table — each row records the custodian that
//! wrapped it — so a restart recovers it before anything is read.
//!
//! **The shred.** An approved destroy destroys every generation of the
//! realm's key, records the realm as shredded in the policy — every session's
//! next statement in it is refused, and no grant or binding can name it again
//! — and evicts its graphs. A restart learns the shred from the key ring.
//!
//! **Legal holds.** `SET LEGAL HOLD ON REALM r` keeps realm `r`'s audit
//! records past their retention: the trail's rotation stops at the realm's
//! oldest retained record. A hold is a catalogue row, read at every boot that
//! keeps a trail and handed to the trail before its first rotation
//! ([`stored_legal_holds`], remediation plan M35). A hold set while its
//! realm's release waits for approval withdraws the release; a server that
//! keeps no trail neither places a hold nor releases one.
//!
//! **Erasure.** `ERASE SUBJECT 'sub@iss'` unlinks a subject from the audit
//! trail: its pseudonyms, and the claims failed logins made in its name, stop
//! resolving in every realm, and its records stay, verifiable (remediation
//! plan M35). Not while a legal hold keeps records that name the subject:
//! the statement and its approval are refused by name until the hold is
//! released. The trail does it on its own thread and answers once the
//! subject table on disk holds it, so no restart links the subject again; a
//! later act of the subject's is recorded under a fresh pseudonym. Its
//! records name no subject — only the pseudonyms it unlinked — since a record
//! keeps what it names for good. A server that keeps no trail refuses it.
//!
//! **Everything is on the record first.** Each statement's audit record is
//! durable on disk before the change it describes is made (remediation plan
//! M29), so a crash between the two leaves the record; a record the trail
//! refuses, or cannot make durable in time, stops the change. A refusal's
//! record is waited for by its reply alone. Records are filed under the realm
//! a statement names — the realm of the keys, graph, grant or role it acts
//! on — and otherwise under the session's (M32).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

mod columns;
pub use columns::catalog_for;

use arc_swap::ArcSwap;
use engram_audit::{AuditEvent, DdlTarget, Party, SchemaName, StatementDigest};
use engram_authz::{
    AUTHZ_NS, Action, AdminRight, AttrPredicate, BuiltinRole, CATALOGUE_KINDS, CatalogueRow, Effect, Grant,
    PendingRequest, PolicyError, PolicySnapshot, RequestOp, Resource, RoleKey,
};
use engram_bolt::{AdminContext, AdminExecutor, AdminRefusal};
use engram_cypher::{AdminCmd, AdminResource, AdminUser, Value};
use engram_graph::QueryResult;
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_observe::{Canary, Gate, Registration, Subsystem, counted, sometimes};
use engram_store::{
    NamespaceRegistry, NamespaceRole, OverlayError, SYSTEM_REALM, Store, StoredValue, SystemWrite,
    SystemWriteCap, system_commit,
};

// The policy's shared realm is the store's system realm: a read of a system
// corpus is decided by grants only because the two are one number.
const _: () = assert!(engram_authz::SYSTEM_REALM.0 == SYSTEM_REALM.0);

/// Every catalogue row is in one partition: the catalogue is small, and read
/// whole at boot.
const PARTITION: Partition = Partition(0);

/// The domain row keys are hashed under.
const KEY_DOMAIN: &str = "engram-catalogue-v1";

/// The body of the row a sealed catalogue's first settle writes, under
/// [`Kind::KV`] in the catalogue's namespace, to record that it ran
/// (remediation plan M20): no catalogue KIND, so no scan of the catalogue
/// reads it as a fact. Its value is sealed at rest like any other.
const SETTLED_BODY: &[u8] = b"engram-catalogue-settled";
/// That row's value: what it records, in words.
const SETTLED_VALUE: &[u8] = b"the catalogue was settled under its sealed keys";

/// A realm the server keeps for itself — the system realm, where the
/// catalogue lives, and the server's own key realms at the top of the range.
/// Its keys are never destroyed by a statement.
pub fn reserved_realm(r: Realm) -> bool {
    r == SYSTEM_REALM || r.0 >= 0xFFFF_FF00
}

/// How administration behaves.
#[derive(Debug, Clone)]
pub struct AdminOptions {
    /// Irreversible operations wait for a second principal.
    pub dual_control: bool,
    /// How long a request waits.
    pub request_window_ms: u64,
    /// Each customer-held key `[[keys.tenant]]` declares, by name, and the
    /// one realm it holds (remediation plan M11).
    pub tenant_keys: BTreeMap<String, Realm>,
    /// What confers roles besides a binding, for the access review.
    pub conferrers: Conferrers,
    /// The wall clock, in Unix milliseconds, a start judges each stored
    /// request's expiry by: one that lapsed unapproved leaves the catalogue
    /// then.
    pub clock: fn() -> u64,
    /// The data directory this catalogue is kept in, by the name the key
    /// table records a directory under — its canonical path — or `None` for
    /// a store kept in memory. A column statement records each column key
    /// generation it makes as made for this directory, in the key table, and
    /// a start destroys only a generation an earlier process recorded for
    /// its own directory that its catalogue does not name (L-1795): one key
    /// table serves every
    /// directory booted with the same keys, a copy restored from a backup
    /// among them, and a generation one of them does not name may be one
    /// another names. With none, a generation whose commit did not land is
    /// left live.
    pub directory: Option<String>,
    /// The paged store `BACKUP STORE` backs up, or `None` for a server that
    /// keeps none, where the statement is refused by name (ledger L-2180).
    pub backup: Option<BackupSource>,
}

/// What `BACKUP STORE` backs up and how fast it reads (ledger L-2180).
#[derive(Debug, Clone)]
pub struct BackupSource {
    /// The store's paged directory.
    pub paged_dir: std::path::PathBuf,
    /// The rate a backup reads the store at, bytes a second: the server's
    /// background write rate, so a backup is felt no more than a compaction.
    pub read_bytes_per_sec: u64,
    /// The database's control: a backup's thread is started through it, so a
    /// close joins it, and a stop ends the copy at its next run of blocks,
    /// the backup left marked incomplete.
    pub control: Arc<crate::control::Control>,
}

/// The backup running, and the last one and how it ended.
#[derive(Debug, Default)]
struct BackupState {
    running: Option<BackupRun>,
    last: Option<(BackupRun, u64, Result<BackupDone, String>)>,
}

#[derive(Debug, Clone)]
struct BackupRun {
    to: String,
    started_ms: u64,
    sealed: bool,
    /// The backup schedule's, not a statement's (ledger L-2377): its records
    /// on the audit trail say so.
    scheduled: bool,
}

#[derive(Debug, Clone)]
struct BackupDone {
    segments: usize,
    bytes: u64,
    records: u64,
}

/// The backup schedule a server keeps (ledger L-2377, `--backup-dir`): a
/// backup of its paged store every `every`, each into a directory of its own
/// under `dir`, and the newest `keep` complete ones kept.
#[derive(Debug, Clone)]
pub struct BackupSchedule {
    /// Where each scheduled backup is made, as `engram-<UTC moment>`
    /// (`engram-20261130T044000Z`): absolute, and neither inside the store's
    /// directory nor beside its log (`crate::backup_schedule_admitted`).
    pub dir: std::path::PathBuf,
    /// From one round to the next.
    pub every: std::time::Duration,
    /// The complete backups kept, newest first: at least one.
    pub keep: u32,
    /// The bytes `dir`'s volume keeps free after a round's copy
    /// (`--backup-reserve-mb`), or `None` for the larger of a twentieth of
    /// the volume and 20 GiB, judged at each round: a round is not begun
    /// without room for its copy and this beside it.
    pub reserve_bytes: Option<u64>,
}

/// The least a backup schedule keeps free on its directory's volume when no
/// reserve is given (ledger L-2377): 20 GiB, or a twentieth of the volume
/// where that is more. The directory may share the write-ahead log's volume,
/// and a full log volume stops the server.
const BACKUP_RESERVE_FLOOR_BYTES: u64 = 20 << 30;

/// Why a backup was not begun ([`Administration::begin_backup`]).
enum NotBegun {
    /// Another is running: this one.
    Running(BackupRun),
    /// Its start could not be put on the audit trail.
    Refused(AdminRefusal),
}

/// What one round of the backup schedule did
/// ([`Administration::scheduled_backup_round`]).
#[derive(Debug, Clone, PartialEq, Eq)]
enum ScheduledRound {
    /// A backup was running, so none was begun.
    Skipped,
    /// The round's backup finished, and the directory was pruned.
    Finished,
    /// The round's backup failed, or was never begun, for this reason: no
    /// backup was deleted but the partial copy the round itself made.
    Failed(String),
}

/// What a backup's run holds of the server: the parts of [`Administration`]
/// it reads and writes, owned, so the run can be the thread a `BACKUP STORE`
/// starts, which outlives the statement, as well as the schedule's own
/// ([`run_backup`]).
struct BackupJob {
    store: Store,
    trail: Option<crate::audit::AuditHandle>,
    backups: Arc<Mutex<BackupState>>,
    clock: fn() -> u64,
    source: BackupSource,
    run: BackupRun,
}

/// Run the backup `job` holds from its cut to its end, on the calling
/// thread, and say how it ended: on the audit trail as the system's record,
/// in the log, in the metrics, and in the state `SHOW BACKUP` reads, whose
/// place for a running backup it gives back. The one body of a backup
/// (ledger L-2377): the thread a `BACKUP STORE` starts runs it, and so does
/// the schedule's, so a backup behaves alike whichever began it. A stop ends
/// the copy at its next run of blocks, the backup left marked incomplete.
fn run_backup(job: BackupJob) -> Result<BackupDone, String> {
    let BackupJob {
        store,
        trail,
        backups,
        clock,
        source,
        run,
    } = job;
    let dest = std::path::PathBuf::from(&run.to);
    let stop = source.control.stop_flag();
    let result = engram_log::wal_path(&source.paged_dir)
        .map_err(|e| format!("the store's log cannot be found: {e}"))
        .and_then(|wal| {
            let opts = crate::paged_backup::PagedBackupOptions {
                paged_dir: &source.paged_dir,
                wal_path: &wal,
                at_rest: store.at_rest().cloned(),
                read_bytes_per_sec: source.read_bytes_per_sec,
                after_cut: None,
                stop: Some(&stop),
            };
            crate::paged_backup::backup_paged(&store, &dest, &opts).map_err(|e| e.to_string())
        })
        .map(|m| BackupDone {
            segments: m.segments.len(),
            bytes: m.segments.iter().map(|s| s.bytes).fold(0u64, u64::saturating_add),
            records: m.wal_entries,
        });
    let (finished, failed) = if run.scheduled {
        ("scheduled backup finished", "scheduled backup failed")
    } else {
        ("backup finished", "backup failed")
    };
    let event = match &result {
        Ok(_) => AuditEvent::privileged_on(finished, SchemaName(run.to.clone())),
        Err(e) => AuditEvent::privileged_on(
            failed,
            SchemaName(format!("{}: {}", run.to, e.chars().take(200).collect::<String>())),
        ),
    };
    if let Some(trail) = trail {
        if trail.durable(SYSTEM_REALM, None, None, event, std::time::Duration::from_secs(30)).is_err() {
            engram_observe::log_warn!(
                "[engram-server] the end of the backup to '{}' could not be put on the audit trail",
                run.to
            );
        }
    }
    match &result {
        Ok(d) => {
            crate::counters::BACKUP_LAST_SUCCESS_SECONDS
                .store(run.started_ms / 1000, std::sync::atomic::Ordering::Relaxed);
            engram_observe::log_line!(
                "[engram-server] backup to '{}' finished: {} segment(s), {} MB, {} log record(s){}",
                run.to,
                d.segments,
                d.bytes >> 20,
                d.records,
                if run.sealed { "" } else { ", in the clear" }
            );
        }
        Err(e) => {
            crate::counters::BACKUPS_FAILED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            engram_observe::log_warn!("[engram-server] backup to '{}' FAILED: {e}", run.to);
        }
    }
    let mut state = backups.lock().unwrap_or_else(|e| e.into_inner());
    state.running = None;
    state.last = Some((run, clock(), result.clone()));
    result
}

/// The name of the directory a scheduled backup begun at `ms` is made in:
/// `engram-` and the UTC moment to the second, `engram-20261130T044000Z`, so
/// the names sort as the moments do.
fn scheduled_backup_name(ms: u64) -> String {
    format!("engram-{}", format_rfc3339(ms).replace(['-', ':'], ""))
}

/// The moment, in Unix milliseconds, a directory named `name` says its
/// scheduled backup was begun at, or `None` for a name the schedule never
/// gives: what decides that the schedule may touch a directory at all.
fn scheduled_backup_stamp(name: &str) -> Option<u64> {
    let s = name.strip_prefix("engram-")?;
    let b = s.as_bytes();
    // YYYYMMDDTHHMMSSZ, and nothing else: ASCII, so the slices below are
    // on character boundaries.
    if b.len() != 16 || !s.is_ascii() || b[8] != b'T' || b[15] != b'Z' {
        return None;
    }
    parse_rfc3339(&format!(
        "{}-{}-{}T{}:{}:{}Z",
        &s[0..4],
        &s[4..6],
        &s[6..8],
        &s[9..11],
        &s[11..13],
        &s[13..15]
    ))
}

/// One directory of a backup schedule's: its moment, its path, and whether
/// it is a complete backup — its manifest in place and no `INCOMPLETE`
/// beside it.
struct ScheduledBackup {
    at_ms: u64,
    path: std::path::PathBuf,
    complete: bool,
}

/// The directories in `dir` named as the schedule names its backups, oldest
/// first. A file, a link, and a directory of any other name are left out,
/// so nothing the schedule did not make is ever looked at again. None when
/// `dir` cannot be read: there is then nothing to prune.
fn scheduled_backups(dir: &std::path::Path) -> Vec<ScheduledBackup> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut found: Vec<ScheduledBackup> = rd
        .filter_map(Result::ok)
        // The entry's own type, a link not followed: a link named as a
        // backup is not one, and nothing is deleted through it.
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter_map(|e| {
            let at_ms = scheduled_backup_stamp(e.file_name().to_str()?)?;
            let path = e.path();
            let complete = path.join(crate::paged_backup::MANIFEST).is_file()
                && !path.join(crate::paged_backup::INCOMPLETE).exists();
            Some(ScheduledBackup { at_ms, path, complete })
        })
        .collect();
    found.sort_by_key(|b| b.at_ms);
    found
}

/// The moment the newest complete backup in `dir` was begun at, as its name
/// says, or `None` when it holds none.
fn newest_complete_backup(dir: &std::path::Path) -> Option<u64> {
    scheduled_backups(dir).iter().filter(|b| b.complete).map(|b| b.at_ms).max()
}

/// What a schedule starting sets the gauge of the last backup that finished
/// to, in Unix seconds: the moment the newest complete backup `newest` was
/// begun at, by its name, but never later than `now_ms` by the server's
/// clock — a backup named ahead of a clock set back would put the gauge in
/// the future, and an alert on its age would never fire. `None` with none.
fn seeded_last_success(newest: Option<u64>, now_ms: u64) -> Option<u64> {
    newest.map(|at| at.min(now_ms) / 1000)
}

/// Prune a backup schedule's directory, `dir`, once a round's backup
/// finished: keep the newest `keep` complete backups and delete the older
/// complete ones, and delete every incomplete one older than the newest
/// complete — a backup a stop or a crash left, which a restore refuses. Only
/// a directory named as the schedule names its backups is touched, and
/// never one of `spare`: the round's own backup, which a clock set back
/// names below those already there, and a backup running into `dir` now.
/// Each deletion is logged, and so is one that failed, which is left for the
/// next round.
fn prune_scheduled_backups(dir: &std::path::Path, keep: u32, spare: &[&std::path::Path]) {
    let found = scheduled_backups(dir);
    let Some(newest) = found.iter().filter(|b| b.complete).map(|b| b.at_ms).max() else {
        return;
    };
    let keep = usize::try_from(keep.max(1)).unwrap_or(usize::MAX);
    let complete_kept: Vec<u64> = found.iter().rev().filter(|b| b.complete).take(keep).map(|b| b.at_ms).collect();
    for b in &found {
        let gone = if b.complete {
            !complete_kept.contains(&b.at_ms)
        } else {
            b.at_ms < newest
        };
        if !gone || spare.contains(&b.path.as_path()) {
            continue;
        }
        let what = if b.complete { "complete" } else { "incomplete" };
        match std::fs::remove_dir_all(&b.path) {
            Ok(()) => engram_observe::log_line!(
                "[engram-server] the backup schedule deleted the {what} backup '{}': it keeps the newest {keep} \
                 complete backup(s)",
                b.path.display()
            ),
            Err(e) => engram_observe::log_warn!(
                "[engram-server] the backup schedule could not delete the {what} backup '{}': {e}; the next round \
                 tries again",
                b.path.display()
            ),
        }
    }
}

impl Default for AdminOptions {
    /// Dual control on, a day's window, no customer-held key, nothing that
    /// confers a role but a binding, the wall clock, no data directory, and
    /// no paged store to back up.
    fn default() -> Self {
        AdminOptions {
            dual_control: true,
            request_window_ms: 24 * 3_600_000,
            tenant_keys: BTreeMap::new(),
            conferrers: Conferrers::default(),
            clock: crate::unix_ms,
            directory: None,
            backup: None,
        }
    }
}

/// An identity the configuration gives roles by name: a local account, or
/// the subject a certificate binding gives.
#[derive(Debug, Clone, Default)]
pub struct Holder {
    /// The subject.
    pub subject: String,
    /// Its realms.
    pub realms: BTreeSet<Realm>,
    /// The role names it holds.
    pub roles: BTreeSet<String>,
}

/// What confers a role on an identity besides the catalogue's and the
/// configuration's bindings, which `SHOW PRIVILEGES` lists beside them so the
/// access review is whole (remediation plan M14): the configuration's local
/// accounts and certificate bindings, and the single sign-on issuers whose
/// tokens' role keys become roles.
#[derive(Debug, Clone, Default)]
pub struct Conferrers {
    /// Local accounts.
    pub accounts: Vec<Holder>,
    /// Certificate bindings.
    pub certificates: Vec<Holder>,
    /// Each trusted issuer, and the organisations whose tokens it may carry
    /// the server's own roles for.
    pub issuers: Vec<(String, BTreeSet<String>)>,
}

/// The built-in roles that administer the server, which a token carries only
/// for an organisation the operator lists.
fn server_role(name: &str) -> bool {
    matches!(
        BuiltinRole::parse(name),
        Some(BuiltinRole::ServerAdmin | BuiltinRole::SecurityAdmin | BuiltinRole::KeyAdmin | BuiltinRole::Auditor)
    )
}

/// The keys of the roles a holder's names give it: the server's role of each
/// name, and the role of it of each of its realms — as its session's policy
/// resolves them.
fn holder_keys(snap: &PolicySnapshot, h: &Holder) -> BTreeSet<RoleKey> {
    let mut keys = BTreeSet::new();
    for name in &h.roles {
        if let Some(b) = BuiltinRole::parse(name) {
            keys.insert((b.realm(), name.clone()));
            continue;
        }
        for def in snap.roles_named(name) {
            if def.realm().is_none_or(|r| h.realms.contains(&r)) {
                keys.insert((def.realm(), name.clone()));
            }
        }
    }
    keys
}

/// What confers the role `key` besides a binding, each entry marked with its
/// source (remediation plan M14): an `account` or a `certificate` binding
/// holding its name in one of the role's realms, and a `token` — of each
/// organisation bound to the role's realm, from each trusted issuer, whose
/// tokens carry the role key it comes from (`reader` for `reader:7`), or of
/// each organisation listed as one whose tokens carry the server's roles.
///
/// For a grant of realm `within`'s data, only what reaches that realm is
/// named — an identity of the realm, a token of an organisation bound to it
/// — because a grant reaches no principal outside its realm, and another
/// realm's identities are not its administrator's to read. `None` is a grant
/// every holder reaches: one on the server, or a read of a shared corpus.
pub fn conferrals(snap: &PolicySnapshot, c: &Conferrers, key: &RoleKey, within: Option<Realm>) -> Vec<String> {
    let mut out = Vec::new();
    for (source, issuer, holders) in [("account", "local", &c.accounts), ("certificate", "cert", &c.certificates)] {
        let confers = |h: &&Holder| holder_keys(snap, h).contains(key) && within.is_none_or(|r| h.realms.contains(&r));
        for h in holders.iter().filter(confers) {
            out.push(format!("{source} {issuer}/{}", h.subject));
        }
    }
    let (realm, name) = key;
    // A token belongs to the realm its organisation is bound to.
    let reaches = |issuer: &str, org: &str| within.is_none_or(|r| snap.org_realm(issuer, org) == Some(r));
    if server_role(name) {
        for (issuer, orgs) in &c.issuers {
            for org in orgs.iter().filter(|org| reaches(issuer, org)) {
                out.push(format!("token {issuer} organisation {org} role key {name}"));
            }
        }
        return out;
    }
    // A role key `k` from an organisation bound to realm `r` is the role
    // `k:r`, which the principal holds by name in realm `r`.
    let Some((role_key, of)) = name
        .rsplit_once(':')
        .and_then(|(k, r)| r.parse::<u32>().ok().map(|r| (k, Realm(r))))
    else {
        return out;
    };
    if realm.is_some_and(|r| r != of) || within.is_some_and(|r| r != of) {
        return out;
    }
    let orgs: BTreeSet<&str> = snap.orgs().map(|((_, org), _)| org.as_str()).collect();
    for (issuer, _) in &c.issuers {
        for org in &orgs {
            if snap.org_realm(issuer, org) == Some(of) {
                out.push(format!("token {issuer} organisation {org} role key {role_key}"));
            }
        }
    }
    out
}

/// The realm a principal must belong to for the grant `g` to reach it: its
/// resource's, or `None` for a grant on the server and for a read of a
/// shared corpus, which its grants alone decide.
fn member_realm(g: &Grant) -> Option<Realm> {
    g.resource()
        .realm()
        .filter(|r| !engram_authz::shared_read(g.action(), *r))
}

/// Whether grants `a` and `b` are one fact: one catalogue row, whoever
/// granted each ([`CatalogueRow::identity`] leaves the provenance out) —
/// their role, effect, action, resource, condition and expiry. Compared
/// field by field, so a `GRANT` looking for its repeat among every grant
/// the catalogue holds allocates and encodes none of them.
fn same_grant(a: &Grant, b: &Grant) -> bool {
    a.role() == b.role()
        && a.resource() == b.resource()
        && a.action() == b.action()
        && a.effect() == b.effect()
        && a.condition() == b.condition()
        && a.valid_until_ms() == b.valid_until_ms()
}

/// Whether the identity `issuer`/`subject` can belong to `realm`: an
/// account's or a certificate binding's realms, as the configuration gives
/// them, and for a token, whether an organisation its issuer vouches for is
/// bound to the realm — a token's realm is its organisation's binding.
fn may_belong(snap: &PolicySnapshot, c: &Conferrers, issuer: &str, subject: &str, realm: Realm) -> bool {
    let holders = match issuer {
        "local" => &c.accounts,
        "cert" => &c.certificates,
        _ => return snap.orgs().any(|((_, org), _)| snap.org_realm(issuer, org) == Some(realm)),
    };
    holders.iter().any(|h| h.subject == subject && h.realms.contains(&realm))
}

/// The realm an unbinding moves `org`'s tokens from `issuer` to — `before`
/// the policy with its binding for `issuer`, `after` the policy without it —
/// when that is another realm: the binding made for every issuer, which an
/// issuer's own binding wins over. `None` when they belong to no realm after
/// it, or to the one they were in.
fn moved_by_unbinding(before: &PolicySnapshot, after: &PolicySnapshot, issuer: &str, org: &str) -> Option<Realm> {
    after
        .org_realm(issuer, org)
        .filter(|to| before.org_realm(issuer, org) != Some(*to))
}

/// The executor. One per server.
pub struct Administration {
    store: Store,
    registry: Arc<crate::Served>,
    cap: SystemWriteCap,
    /// The configuration's policy: what a statement may not change.
    base: PolicySnapshot,
    /// The effective policy every session reads.
    live: Arc<ArcSwap<PolicySnapshot>>,
    requests: Mutex<BTreeMap<String, PendingRequest>>,
    options: AdminOptions,
    evict: Box<dyn Fn(Gone) + Send + Sync>,
    /// The server's graphs, reached through its resolver — set once the
    /// resolver exists, which is after this. Column statements install a
    /// graph's encrypted properties on it and rewrite its values.
    graphs: std::sync::OnceLock<Arc<engram_bolt::GraphResolver>>,
    /// Serialises changes: each is read, applied to a copy, persisted and
    /// published under it.
    lock: Mutex<()>,
    /// Serialises approvals for each realm a request acts in
    /// ([`RequestOp::realm`]), from reading the request to removing it
    /// (remediation plan L5): two approvals of one request arriving together
    /// would otherwise each find it pending and each run it. Per realm
    /// (L-1710), so an approval waiting on one tenant's key manager — a
    /// change of its keys' rewrap, a shred — holds up no other tenant's. The
    /// operations an approval runs take `lock` themselves, so this is taken
    /// before it and released after.
    approving: RealmHolds,
    /// The realms whose keys are changing hands, each held by one change at
    /// a time ([`Administration::changing_custody`]): taken after
    /// `approving` and before `lock`, which a change takes only for its
    /// catalogue write, so its rewrap — a round trip to the customer's key
    /// manager for each of the realm's keys — holds up no other realm's
    /// administration.
    custody: RealmHolds,
    /// The realms a column key is being made for, each held by one column
    /// statement at a time (L-1709): taken after `approving` and before
    /// `lock`, which the statement takes only to check what it changes and
    /// to commit, so the making — a round trip to the tenant's key manager —
    /// holds up no other tenant's administration.
    columns: RealmHolds,
    /// One-shot hooks a test armed at a named point of a statement
    /// ([`Administration::arm_for_test`]), each standing in for another
    /// administrator's statement landing there.
    #[cfg(test)]
    test_points: Mutex<BTreeMap<&'static str, TestPoint>>,
    /// The audit trail a legal hold is placed in — set once the trail is
    /// started, which is after this (remediation plan M35). Unset, the
    /// server keeps no trail, and a hold is refused.
    trail: std::sync::OnceLock<crate::audit::AuditHandle>,
    /// `BACKUP STORE`'s run, one at a time (ledger L-2180).
    backups: Arc<Mutex<BackupState>>,
    /// The realms under a legal hold, each with when its hold was placed.
    holds: Mutex<BTreeMap<Realm, u64>>,
    /// The approved requests whose operation ran and whose row could not
    /// then be deleted (`executed_but_listed`): approved again, each has its
    /// row deleted and runs nothing again.
    ran: Mutex<BTreeSet<String>>,
    /// The `ERASE SUBJECT` requests the catalogue held when the server
    /// started: approved, each may have been made before the start, which
    /// its approval asks the trail ([`Administration::erasure_made_before`]).
    erasures_restored: BTreeSet<String>,
    /// The `ERASE SUBJECT` requests approved since the start whose erasure
    /// the trail took and did not confirm in time (L-1797): each stays
    /// listed, and its next approval asks the trail whether the erasure was
    /// made, as one the catalogue held at the start is asked.
    erasures_unconfirmed: Mutex<BTreeSet<String>>,
    /// Column key generations the boot could not move under their graphs'
    /// namespaces' own keys, their key manager not answering (L-1565):
    /// moved by [`Administration::move_column_keys_left`].
    column_keys_unmoved: std::sync::atomic::AtomicUsize,
    /// The column key generations an earlier process recorded as made for
    /// this data directory and did not settle (L-1795), listed as the
    /// catalogue is opened, before anything of this process can make one:
    /// the records a start's sweep acts on
    /// ([`Administration::destroy_unnamed_column_keys`]). One a statement of
    /// this process made is not among them, since its commit may land on
    /// disk and then fail while the sweep runs. `Err` says why the key table
    /// could not list them.
    made_before_start: Result<BTreeSet<engram_crypto::KeyId>, String>,
}

/// A hook a test arms at a named point of a statement
/// ([`Administration::arm_for_test`]).
#[cfg(test)]
type TestPoint = Box<dyn FnOnce() + Send>;

/// Realms each held by one piece of administration's work at a time — an
/// approval, a change of who holds the realm's keys, a column key's making —
/// the next waiting until it is let go: so work waiting on one tenant's key
/// manager holds up no other tenant's. Only the realms held are kept, so it
/// is as small as the work under way, however many tenants the server has.
#[derive(Default)]
struct RealmHolds {
    held: Mutex<BTreeSet<Realm>>,
    /// Woken as a realm is let go.
    freed: std::sync::Condvar,
}

impl RealmHolds {
    /// Hold `realm`, waiting while other work holds it.
    fn hold(&self, realm: Realm) -> RealmHeld<'_> {
        let mut held = self.held.lock().unwrap_or_else(|e| e.into_inner());
        while held.contains(&realm) {
            held = self.freed.wait(held).unwrap_or_else(|e| e.into_inner());
        }
        held.insert(realm);
        RealmHeld { holds: self, realm }
    }
}

/// A realm held ([`RealmHolds::hold`]), let go when dropped.
struct RealmHeld<'a> {
    holds: &'a RealmHolds,
    realm: Realm,
}

impl Drop for RealmHeld<'_> {
    fn drop(&mut self) {
        self.holds.held.lock().unwrap_or_else(|e| e.into_inner()).remove(&self.realm);
        self.holds.freed.notify_all();
    }
}

/// What a shred took, for the server to let go of: every graph of a realm,
/// or one graph — its caches in memory, its sidecars on disk — and to queue
/// its rows to be dropped (remediation plan L10, NEW-3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gone {
    /// A realm shredded (`DESTROY KEYS`): every graph of it.
    Realm(Realm),
    /// A namespace dropped (`DROP NAMESPACE`): its graph alone.
    Namespace(Realm, Namespace),
}

/// What a boot learned from the catalogue.
pub struct Loaded {
    /// The executor.
    pub admin: Arc<Administration>,
    /// Rows the policy would not take — a role the configuration now also
    /// declares, a grant to a role since removed from it — each skipped and
    /// said at boot; and a catalogue an earlier build keyed apart across an
    /// opt-in to encryption at rest, said once, when this boot settles it.
    pub notices: Vec<String>,
    /// Grants the effective policy holds and this release does not enforce —
    /// rows written before it refused them — each a weakened default: said at
    /// boot, on the configuration's audit record, and listed as not enforced
    /// by `SHOW PRIVILEGES` until it is revoked.
    pub weakened: Vec<String>,
}

impl Administration {
    /// Open the catalogue over `store` and build the effective policy: the
    /// configuration's `base`, every catalogue row applied to it, and every
    /// realm the key ring knows as shredded, and every namespace it knows as
    /// dropped, marked so. `evict` forgets a realm's graphs, or one graph's. Every row is first settled under the key a statement
    /// computes for it (`settle`). A row that does not decode refuses the
    /// boot — a policy with a fact missing is not served — and so do two rows
    /// of one fact, since the policy would be whichever was read last.
    pub fn open(
        store: Store,
        registry: Arc<crate::Served>,
        cap: SystemWriteCap,
        base: PolicySnapshot,
        options: AdminOptions,
        evict: Box<dyn Fn(Gone) + Send + Sync>,
    ) -> Result<Loaded, String> {
        let mut snap = base.clone();
        let mut notices = Vec::new();
        let mut requests = BTreeMap::new();
        let mut holds = BTreeMap::new();
        let rows = settle(&store, &registry.load(), &cap, &mut notices)?;
        // Each binding a release before role names were scoped to realms
        // wrote, and the binding it is: rewritten below, naming its realm.
        let mut upgraded = Vec::new();
        for row in rows {
            if let CatalogueRow::Request(r) = &row {
                requests.insert(r.id.clone(), r.clone());
                continue;
            }
            if let CatalogueRow::LegalHold { realm, since_ms } = &row {
                holds.insert(*realm, *since_ms);
                continue;
            }
            // Its name was unique when it was written, and every role is
            // declared before any binding is read, so the role it names is
            // the one its name resolves to now; a name that two realms hold
            // since does not say which, and the binding is not applied.
            if let CatalogueRow::LegacyBinding { issuer, subject, role } = &row {
                match snap.resolve_role(role).and_then(|(realm, _)| {
                    snap.bind_in(issuer, subject, realm, role)?;
                    Ok(realm)
                }) {
                    Ok(realm) => upgraded.push((
                        row.clone(),
                        CatalogueRow::Binding {
                            issuer: issuer.clone(),
                            subject: subject.clone(),
                            role: role.clone(),
                            realm,
                        },
                    )),
                    Err(e) => {
                        counted!("admin.catalogue rows skipped at boot");
                        notices.push(format!("a catalogue row was not applied: {e}"));
                    }
                }
                continue;
            }
            // A namespace declared by statement is the registry's, not the
            // policy's: replayed into it, after the file's own.
            if let CatalogueRow::Namespace { ns, owner } = &row {
                let role = owner.map_or(NamespaceRole::System, NamespaceRole::TenantOverlay);
                match registry.load().extended(*ns, role) {
                    Ok(next) => registry.store(Arc::new(next)),
                    Err(OverlayError::AlreadyDeclared(_)) => {}
                    Err(e) => notices.push(format!("namespace {} was not declared again: {e}", ns.0)),
                }
                continue;
            }
            if let Err(e) = snap.apply(&row) {
                counted!("admin.catalogue rows skipped at boot");
                notices.push(format!("a catalogue row was not applied: {e}"));
            }
        }
        if !upgraded.is_empty() {
            // One commit, deletes before puts: a binding of a role of the
            // whole server keeps its key, and the put is the write that
            // stands.
            let mut writes = Vec::with_capacity(upgraded.len() * 2);
            for (old, _) in &upgraded {
                writes.push(SystemWrite::Delete {
                    kind: old.kind(),
                    partition: PARTITION,
                    body: key_for(&store, old)?,
                });
            }
            for (_, new) in &upgraded {
                writes.push(SystemWrite::Put {
                    kind: new.kind(),
                    partition: PARTITION,
                    body: key_for(&store, new)?,
                    value: StoredValue::Plain(new.encode()),
                });
            }
            in_catalogue(&store, || system_commit(&store, &registry.load(), &cap, AUTHZ_NS, writes))
                .map_err(OverlayError::Store)
                .and_then(|written| written)
                .map_err(|e| format!("the security catalogue's bindings could not be rewritten: {e}"))?;
            sometimes!("admin.a boot rewrote bindings to name their role's realm", true);
            notices.push(format!(
                "{} role binding(s) written before role names were scoped to realms now name their role's realm",
                upgraded.len()
            ));
        }
        // A request that lapsed unapproved is approved by nobody and listed
        // by nobody: kept, every one never approved would stay in the
        // catalogue for good. Deleted in one commit; one that cannot be is
        // said, kept as lapsed, and deleted with the next request made.
        let now_ms = (options.clock)();
        let lapsed: Vec<CatalogueRow> = requests
            .values()
            .filter(|r| r.expired(now_ms))
            .map(|r| CatalogueRow::Request(r.clone()))
            .collect();
        if !lapsed.is_empty() {
            let mut writes = Vec::with_capacity(lapsed.len());
            for row in &lapsed {
                writes.push(SystemWrite::Delete {
                    kind: row.kind(),
                    partition: PARTITION,
                    body: key_for(&store, row)?,
                });
            }
            match in_catalogue(&store, || system_commit(&store, &registry.load(), &cap, AUTHZ_NS, writes))
                .map_err(OverlayError::Store)
                .and_then(|written| written)
            {
                Ok(_) => {
                    for row in &lapsed {
                        if let CatalogueRow::Request(r) = row {
                            requests.remove(&r.id);
                        }
                    }
                    counted!("admin.lapsed requests removed from the catalogue", lapsed.len() as u64);
                }
                Err(e) => notices.push(format!(
                    "{} request(s) that lapsed unapproved could not be removed from the security catalogue: {e}; \
                     the next request made removes them",
                    lapsed.len()
                )),
            }
        }
        let mut unmoved = 0usize;
        if let Some(ar) = store.at_rest() {
            let shredded = ar
                .ring()
                .shredded_realms()
                .map_err(|e| format!("the key ring's shredded realms: {e}"))?;
            for r in shredded {
                snap.shred(r);
            }
            // A dropped namespace's key is destroyed, which is how a restart
            // learns of the drop: from the keys themselves (NEW-3).
            let dropped = ar
                .ring()
                .dropped_namespaces()
                .map_err(|e| format!("the key ring's dropped namespaces: {e}"))?;
            for (r, n) in dropped {
                snap.drop_namespace(r, n);
            }
            // Column keys an earlier build made as keys of the realm as a
            // whole move to their graphs' namespaces, once, before any graph
            // is served (remediation plan L-864); those whose key manager did
            // not answer, as soon as it does (L-1565).
            let (said, left) = columns::move_column_keys(ar.ring(), &snap, crate::unix_ms());
            notices.extend(said);
            unmoved = left;
        }
        // Before anything of this process can make a column key: what the
        // boot's sweep may destroy is what an earlier process left (L-1795).
        let made_before_start = match (store.at_rest(), options.directory.as_deref()) {
            (Some(ar), Some(dir)) => ar
                .ring()
                .column_keys_made_for(dir)
                .map(|ids| ids.into_iter().collect())
                .map_err(|e| e.to_string()),
            _ => Ok(BTreeSet::new()),
        };
        // What the key ring holds retired is served no more: left out of the
        // tenants the server divides itself between from the start.
        registry.retire(&snap);
        let erasures_restored = requests
            .values()
            .filter(|r| matches!(r.op, RequestOp::EraseSubject { .. }))
            .map(|r| r.id.clone())
            .collect();
        // Kept, not dropped: dropping a stored row silently would change a
        // policy nobody changed, and hide from the access review what an
        // administrator once meant to forbid. The review is told instead.
        let mut weakened: Vec<String> = snap
            .grants()
            .iter()
            .filter_map(|g| {
                let why = g.unenforced()?;
                counted!("admin.stored grants not enforced");
                // The file refuses one when it is parsed; a policy built in
                // code can still hand one over.
                let (held_by, remedy) = if base.grants().contains(g) {
                    ("the configuration", "remove it there")
                } else {
                    ("the security catalogue", "REVOKE it")
                };
                Some(format!(
                    "{held_by} holds {} {} on {} to role {:?}: {why} — {remedy}",
                    g.effect().word(),
                    g.action().word(),
                    describe(g.resource()),
                    g.role()
                ))
            })
            .collect();
        // So is a binding for every issuer, written by a release from before
        // `BIND ORG` had to name its issuer (remediation plan L2): the
        // statement now refuses one, and such a row still lets any
        // configured issuer put members of its own in the realm.
        weakened.extend(snap.orgs().filter(|((issuer, _), _)| issuer.is_empty()).map(|((_, org), realm)| {
            format!(
                "the security catalogue binds organisation {org:?} to realm {} for every issuer: every \
                 configured issuer's tokens naming {org:?} join realm {} — BIND ORG {org:?} ISSUER '...' TO \
                 REALM {} for the issuer that vouches for it, then UNBIND ORG {org:?}",
                realm.0, realm.0, realm.0
            )
        }));
        Ok(Loaded {
            admin: Arc::new(Administration {
                store,
                registry,
                cap,
                base,
                live: Arc::new(ArcSwap::from_pointee(snap)),
                requests: Mutex::new(requests),
                options,
                evict,
                graphs: std::sync::OnceLock::new(),
                lock: Mutex::new(()),
                approving: RealmHolds::default(),
                custody: RealmHolds::default(),
                columns: RealmHolds::default(),
                #[cfg(test)]
                test_points: Mutex::new(BTreeMap::new()),
                trail: std::sync::OnceLock::new(),
                backups: Arc::new(Mutex::new(BackupState::default())),
                holds: Mutex::new(holds),
                ran: Mutex::new(BTreeSet::new()),
                erasures_restored,
                erasures_unconfirmed: Mutex::new(BTreeSet::new()),
                column_keys_unmoved: std::sync::atomic::AtomicUsize::new(unmoved),
                made_before_start,
            }),
            notices,
            weakened,
        })
    }

    /// Hand administration the server's graphs. Once; later calls are
    /// ignored.
    pub fn set_graphs(&self, resolver: Arc<engram_bolt::GraphResolver>) {
        let _ = self.graphs.set(resolver);
    }

    /// Hand administration the audit trail, which a legal hold is placed in
    /// (remediation plan M35). Once; later calls are ignored.
    pub fn set_trail(&self, trail: crate::audit::AuditHandle) {
        let _ = self.trail.set(trail);
    }

    /// The effective policy, as every session reads it.
    pub fn policy(&self) -> Arc<ArcSwap<PolicySnapshot>> {
        Arc::clone(&self.live)
    }

    /// Whether the server has no security administrator anywhere — no
    /// binding in the catalogue or the configuration — which is when a
    /// bootstrap token is minted. `configured` is whether the configuration
    /// names one itself: an identity that carries the role, or a single
    /// sign-on issuer whose `admin_orgs` confer it.
    pub fn has_security_admin(&self, configured: bool) -> bool {
        let role = BuiltinRole::SecurityAdmin.name();
        configured
            || self
                .live
                .load()
                .bindings()
                .any(|(_, roles)| roles.iter().any(|(_, name)| *name == role))
    }

    /// The one key `row`'s fact is stored under. The boot settled every row
    /// under the key this computes ([`settle`]), so a delete here reaches
    /// every row the fact has, and a put replaces it rather than adding a
    /// second.
    fn row_key(&self, row: &CatalogueRow) -> Result<Vec<u8>, AdminRefusal> {
        catalogue_key(&self.store, row).map_err(|e| failed_over(SYSTEM_REALM, "the catalogue's key", &e))
    }

    fn put(&self, row: &CatalogueRow) -> Result<SystemWrite, AdminRefusal> {
        let value = row.encode();
        // Never a row the catalogue could not read back (the M31 review's
        // follow-up): stored, it would refuse the next boot, every tenant's
        // with it. A grant past the bounds is refused as itself before it
        // gets here; this holds every other row to the same reader. The row
        // is not described: what is past the bounds is a name a statement
        // chose, perhaps thousands of bytes of it.
        if let Err(e) = CatalogueRow::decode(row.kind(), &value) {
            return Err(invalid(format!(
                "the change is refused: the security catalogue could not read its row back ({e}) — a name or a \
                 list past the {} bytes or {} values a row holds — and a boot refuses a catalogue it cannot read; \
                 nothing was changed",
                engram_authz::MAX_POLICY_STRING,
                engram_authz::MAX_CONDITION_VALUES
            )));
        }
        Ok(SystemWrite::Put {
            kind: row.kind(),
            partition: PARTITION,
            body: self.row_key(row)?,
            value: StoredValue::Plain(value),
        })
    }

    fn delete(&self, row: &CatalogueRow) -> Result<SystemWrite, AdminRefusal> {
        Ok(SystemWrite::Delete {
            kind: row.kind(),
            partition: PARTITION,
            body: self.row_key(row)?,
        })
    }

    /// The row the catalogue stores for `row`'s fact, as it is now: a write
    /// made inside a graph's transaction (`system_writes_in`) publishes no
    /// policy, so the policy's copy of such a row may be older.
    fn stored(&self, row: &CatalogueRow) -> Result<Option<CatalogueRow>, AdminRefusal> {
        let prefix = KeyPrefix {
            realm: SYSTEM_REALM,
            namespace: AUTHZ_NS,
            kind: row.kind(),
            partition: PARTITION,
        };
        self.store
            .get(&prefix, &self.row_key(row)?)
            .map(|v| CatalogueRow::decode(row.kind(), &v))
            .transpose()
            .map_err(|e| failed(format!("the security catalogue: {e}")))
    }

    /// Arm `hook` to run once, the next time a statement passes test point
    /// `at` ([`Administration::test_point`]).
    #[cfg(test)]
    fn arm_for_test(&self, at: &'static str, hook: impl FnOnce() + Send + 'static) {
        self.test_points.lock().unwrap_or_else(|e| e.into_inner()).insert(at, Box::new(hook));
    }

    /// Run the hook a test armed at `at`, once.
    #[cfg(test)]
    fn test_point(&self, at: &'static str) {
        let hook = self.test_points.lock().unwrap_or_else(|e| e.into_inner()).remove(at);
        if let Some(hook) = hook {
            hook();
        }
    }

    /// Outside a test, no hook is armed.
    #[cfg(not(test))]
    fn test_point(&self, _at: &'static str) {}

    /// Persist `writes` as one commit, then publish `next` — and count the
    /// tenants served again, leaving out what it retires: a namespace
    /// dropped, a realm shredded ([`crate::Served::retire`]).
    fn commit(&self, writes: Vec<SystemWrite>, next: PolicySnapshot) -> Result<(), AdminRefusal> {
        if !writes.is_empty() {
            in_catalogue(&self.store, || system_commit(&self.store, &self.registry.load(), &self.cap, AUTHZ_NS, writes))
                .map_err(OverlayError::Store)
                .and_then(|written| written)
                .map_err(|e| failed_over(SYSTEM_REALM, "the security catalogue could not be written", &e))
                .inspect_err(|_| {
                    // A change on the record that this commit was to make is
                    // not made (L-2035).
                    UNMADE.with(|u| {
                        let was = u.get();
                        u.set(Unmade { failed: was.failed || was.changes > 0, ..was });
                    });
                })?;
        }
        UNMADE.with(|u| u.set(Unmade { changes: 0, ..u.get() }));
        self.registry.retire(&next);
        self.live.store(Arc::new(next));
        counted!("admin.catalogue changes published");
        Ok(())
    }
}

// ─── The keys rows are stored under ─────────────────────────────────────────

/// The key `row`'s fact is stored under in `store`: a hash of its identity,
/// keyed by the system realm's stable key once the directory seals at rest.
fn key_for(store: &Store, row: &CatalogueRow) -> Result<Vec<u8>, String> {
    catalogue_key(store, row).map_err(|e| format!("the catalogue's key: {e}"))
}

/// [`key_for`], with the key ring's refusal as it came.
fn catalogue_key(store: &Store, row: &CatalogueRow) -> Result<Vec<u8>, engram_store::AtRestError> {
    let id = row.identity();
    match store.at_rest() {
        Some(ar) => in_catalogue(store, || ar.name_hasher(SYSTEM_REALM, AUTHZ_NS))
            .map_err(|e| match e {
                engram_store::StoreError::ReadRefused(e) | engram_store::StoreError::AtRest(e) => e,
                other => engram_store::AtRestError::Unavailable(other.to_string()),
            })?
            .map(|h| h.hash_bytes(KEY_DOMAIN, &id).to_vec()),
        None => Ok(unkeyed_key(&id)),
    }
}

/// The catalogue's key view (remediation plan NEW-1's follow-up): the
/// system realm's catalogue namespace and nothing else, its keys resolved
/// first as a statement's are — the ones its first write needs made then.
/// Once the boot completes the store refuses work with no view, so every
/// read and write of the catalogue after it — an administrative statement's
/// commit, a resumed backfill's record, the key a row is stored under — runs
/// under this one. Nested in a graph's
/// view, it is the catalogue's alone for as long as it is installed.
fn catalogue_view(store: &Store) -> Arc<engram_store::KeyView> {
    let view = engram_store::MaintenanceView::catalogue(AUTHZ_NS);
    if let Some(ar) = store.at_rest() {
        // Refused, the view holds the refusal, and what runs under it is
        // refused with it.
        let _ = ar.resolve(&view);
    }
    view
}

/// Run `f`, work on the catalogue, under [`catalogue_view`]. `Err`: the view
/// refused something, so what `f` answered was built across a read answered
/// as absent, or its keys could not be had.
fn in_catalogue<R>(store: &Store, f: impl FnOnce() -> R) -> Result<R, engram_store::StoreError> {
    // Inside work whose own view refused something — a graph's
    // administration that met a read it was refused — nothing of it is
    // recorded: a fresh view of its own would not know.
    if let Some(e) = engram_store::current_key_view().and_then(|v| v.refusal()) {
        return Err(e);
    }
    let view = catalogue_view(store);
    // Its keys could not be had: nothing runs, rather than work whose every
    // read is refused.
    if let Some(e) = view.refusal() {
        return Err(e);
    }
    let r = engram_store::with_key_view(Arc::clone(&view), f);
    match view.refusal() {
        Some(e) => Err(e),
        None => Ok(r),
    }
}

/// A catalogue's rows of one kind, each as it is stored: its key's body and
/// its value.
type StoredRows = Vec<(Vec<u8>, Vec<u8>)>;

/// Every row of kind `kind` the catalogue holds, as each is stored, read
/// under [`catalogue_view`]: once the boot completes the store refuses a read
/// with no view, and a statement's own view holds no row of the catalogue. A
/// read the view refused is refused here, never answered as no rows.
fn stored_catalogue_rows(store: &Store, kind: Kind) -> Result<StoredRows, AdminRefusal> {
    let prefix = KeyPrefix {
        realm: SYSTEM_REALM,
        namespace: AUTHZ_NS,
        kind,
        partition: PARTITION,
    };
    in_catalogue(store, || store.scan(&prefix))
        .map_err(|e| failed_over(SYSTEM_REALM, "the security catalogue could not be read", &e))
}

/// A fact's key in a directory that does not seal at rest: an unkeyed hash
/// of its identity.
fn unkeyed_key(id: &[u8]) -> Vec<u8> {
    let mut h = blake3::Hasher::new();
    h.update(KEY_DOMAIN.as_bytes());
    h.update(&[0]);
    h.update(id);
    h.finalize().as_bytes()[..16].to_vec()
}

/// The catalogue, read whole and decoded, in the order a boot applies it —
/// each row first settled under the one key a statement computes for it
/// (H12).
///
/// A row is stored under a hash of its identity: an unkeyed one while the
/// directory is plaintext, one keyed by the system realm's stable key once it
/// seals at rest. A statement addresses a fact by the key it computes, so a
/// row left under the other form is one no `REVOKE`, `REVOKE ROLE`, `DROP
/// ROLE`, `UNBIND ORG` or approval reaches: taken out of the live policy, and
/// applied again by the next boot, which reads by KIND. So the boot that opts
/// a directory in — and every boot of one that seals, whether it administers
/// the catalogue or serves with authentication off ([`settle_catalogue`]) —
/// moves each row under the key it computes and deletes the old, in one
/// commit, before anything is served. After it, each fact is under exactly
/// the key a statement computes, which is why a statement need not look
/// further.
///
/// Two rows of one fact refuse the boot, by name: the policy would be
/// whichever the scan met last. One pair is not ambiguous — a plaintext row
/// beside a sealed row of the same fact, which only a directory opted in by a
/// build that did not move its rows can hold. A role may be under either form
/// of the key its name alone had before role names were scoped to realms, and
/// the roles of one name under those two keys are one fact as that build
/// wrote them, whichever realms they name. Every write after the opt-in is
/// sealed, so the sealed row is the later: it is kept, and the plaintext one
/// deleted. Such a directory is told so, because a take-back made there after
/// the opt-in may have missed a fact written before it.
///
/// **Once.** The boot that settles a sealed catalogue records, in the same
/// commit, that it has (a sealed row of its own in the catalogue's namespace,
/// remediation plan M20). The opt-in boot cannot tell a row a writer without
/// the keys planted from one written before the opt-in — both are in the
/// clear, under the unkeyed key — so it moves both; but every boot after it
/// can: nothing this server writes into a settled catalogue is under any key
/// but the one a statement computes. A row under another key there — either
/// unkeyed form, a role's name-alone form — is not moved and applied: the
/// boot is refused, naming it.
///
/// Under the catalogue's view, as every read and write of it is: a boot over
/// a store a boot before it already served — a restart over the same store
/// in one process — finds it refusing work with no view.
fn settle(
    store: &Store,
    registry: &NamespaceRegistry,
    cap: &SystemWriteCap,
    notices: &mut Vec<String>,
) -> Result<Vec<CatalogueRow>, String> {
    in_catalogue(store, || settle_in_view(store, registry, cap, notices))
        .map_err(|e| format!("the security catalogue: {e}"))?
}

/// [`settle`], under the catalogue's view.
fn settle_in_view(
    store: &Store,
    registry: &NamespaceRegistry,
    cap: &SystemWriteCap,
    notices: &mut Vec<String>,
) -> Result<Vec<CatalogueRow>, String> {
    let mut found = Vec::new();
    for kind in CATALOGUE_KINDS {
        let prefix = KeyPrefix {
            realm: SYSTEM_REALM,
            namespace: AUTHZ_NS,
            kind,
            partition: PARTITION,
        };
        for (body, value) in store.scan(&prefix) {
            let row = CatalogueRow::decode(kind, &value).map_err(|e| format!("the security catalogue: {e}"))?;
            found.push((kind, body, row));
        }
    }
    // Asked only of a catalogue that holds something: the stable key is
    // created on first use, and an empty catalogue needs none.
    let hasher = match store.at_rest() {
        Some(ar) if !found.is_empty() => Some(
            ar.name_hasher(SYSTEM_REALM, AUTHZ_NS)
                .map_err(|e| format!("the security catalogue's key: {e}"))?,
        ),
        _ => None,
    };
    let sealed = store.at_rest().is_some();
    let settled_prefix = KeyPrefix {
        realm: SYSTEM_REALM,
        namespace: AUTHZ_NS,
        kind: Kind::KV,
        partition: PARTITION,
    };
    let was_settled = sealed && store.get(&settled_prefix, SETTLED_BODY).is_some();
    let key_of = |id: &[u8]| match &hasher {
        Some(h) => h.hash_bytes(KEY_DOMAIN, id).to_vec(),
        None => unkeyed_key(id),
    };
    // Each fact and every row stored for it, in the order a boot applies
    // the KINDs.
    let rank_of = |kind| CATALOGUE_KINDS.iter().position(|k| *k == kind).unwrap_or(usize::MAX);
    let mut facts = BTreeMap::new();
    for (kind, body, row) in found {
        facts.entry((rank_of(kind), row.identity())).or_insert_with(Vec::new).push((body, row));
    }
    // A role's identity before role names were scoped to realms: its name
    // alone, which a role of the whole server's still is.
    let name_alone = |row: &CatalogueRow| match row {
        CatalogueRow::Role { name, .. } => Some(
            CatalogueRow::Role {
                name: name.clone(),
                realm: None,
            }
            .identity(),
        ),
        _ => None,
    };
    // Every key an earlier build could have filed a row under — the hash of
    // its identity and, for a role, of its name alone — unkeyed, as written
    // before the opt-in, and keyed, as written after it.
    let forms = |row: &CatalogueRow| {
        let ids: Vec<Vec<u8>> = std::iter::once(row.identity()).chain(name_alone(row)).collect();
        let before: Vec<Vec<u8>> = ids.iter().map(|id| unkeyed_key(id)).collect();
        let after: Vec<Vec<u8>> = ids.iter().map(|id| key_of(id)).collect();
        (before, after)
    };
    if sealed {
        // Roles whose rows are under a key of one name alone were one fact
        // as the build that wrote them saw it, whatever realms they name
        // now: a role dropped after an opt-in by a build that missed its
        // plaintext row, and made again for another realm, is a row of each
        // under the two forms of that key. They are settled as one fact, so
        // the later stands and the drop is not undone.
        let mut by_name: BTreeMap<Vec<u8>, Vec<(usize, Vec<u8>)>> = BTreeMap::new();
        for (fact, stored) in &facts {
            let Some(name) = name_alone(&stored[0].1) else {
                continue;
            };
            let under_it = [unkeyed_key(&name), key_of(&name)];
            if stored.iter().any(|(b, _)| under_it.contains(b)) {
                by_name.entry(name).or_default().push(fact.clone());
            }
        }
        for of in by_name.into_values() {
            if let [first, rest @ ..] = &of[..] {
                let rows: Vec<_> = rest.iter().flat_map(|f| facts.remove(f).unwrap_or_default()).collect();
                facts.entry(first.clone()).or_default().extend(rows);
            }
        }
    }
    // Deletes before puts: one commit's later write to a key is the one that
    // stands, and a move must never be undone by another row's delete.
    let (mut deletes, mut puts) = (Vec::new(), Vec::new());
    let (mut before_opt_in, mut after_opt_in) = (0usize, 0usize);
    let mut settled = Vec::with_capacity(facts.len());
    // A tenant's overlay namespace that a build before this one keyed by its
    // number alone, under the key that build computed: that build's own row,
    // moved below under the key that names its realm too, in a settled
    // catalogue as in any other — one number declared for two realms was one
    // row, so the second declaration replaced the first's.
    let keyed_by_number_alone = |b: &Vec<u8>, row: &CatalogueRow| {
        matches!(row, CatalogueRow::Namespace { owner: Some(_), .. })
            && row.legacy_identity().is_some_and(|id| *b == key_of(&id))
    };
    for ((rank, _), mut stored) in facts {
        if was_settled {
            if let Some((_, row)) =
                stored.iter().find(|(b, row)| *b != key_of(&row.identity()) && !keyed_by_number_alone(b, row))
            {
                counted!("admin.catalogue rows under another key refused in a settled catalogue");
                return Err(format!(
                    "the security catalogue holds a row of {} not under the key a statement computes \
                     for it, and this directory's catalogue was settled under its sealed keys at an \
                     earlier boot: this server writes a fact under no other key, so it did not write \
                     that row — refusing to serve a policy with it",
                    describe_fact(row)
                ));
            }
        }
        if sealed {
            let before = |(b, row): &(Vec<u8>, CatalogueRow)| forms(row).0.contains(b);
            let after = |(b, row): &(Vec<u8>, CatalogueRow)| forms(row).1.contains(b);
            before_opt_in += stored.iter().filter(|r| before(r)).count();
            after_opt_in += stored.iter().filter(|r| after(r)).count();
            let superseded = match &stored[..] {
                [a, b] if after(a) && before(b) => Some(1),
                [a, b] if before(a) && after(b) => Some(0),
                _ => None,
            };
            if let Some(i) = superseded {
                let (old, row) = stored.remove(i);
                deletes.push(SystemWrite::Delete {
                    kind: row.kind(),
                    partition: PARTITION,
                    body: old,
                });
                counted!("admin.catalogue rows superseded by their sealed successor at boot");
            }
        }
        let (body, row) = match <[_; 1]>::try_from(stored) {
            Ok([one]) => one,
            Err(stored) => {
                sometimes!("admin.a boot was refused two rows of one catalogue fact", true);
                return Err(format!(
                    "the security catalogue holds {} rows of one fact — {} — under different keys; \
                     this server writes a fact under one key, so the rest were not written by it, \
                     and a policy built from them would be whichever the boot read last: refusing \
                     to serve it",
                    stored.len(),
                    describe_fact(&stored[0].1)
                ));
            }
        };
        let key = key_of(&row.identity());
        if body != key {
            deletes.push(SystemWrite::Delete {
                kind: row.kind(),
                partition: PARTITION,
                body,
            });
            puts.push(SystemWrite::Put {
                kind: row.kind(),
                partition: PARTITION,
                body: key.clone(),
                value: StoredValue::Plain(row.encode()),
            });
            counted!("admin.catalogue rows moved under their key at boot");
        }
        settled.push(((rank, key), row));
    }
    if before_opt_in > 0 && after_opt_in > 0 {
        counted!("admin.catalogues found keyed apart by an earlier build");
        notices.push(format!(
            "the security catalogue held {before_opt_in} row(s) written before this directory was \
             encrypted at rest beside {after_opt_in} written after it, which an earlier build kept \
             apart: a REVOKE, DROP ROLE, REVOKE ROLE or UNBIND ORG made since the opt-in may have \
             left a fact written before it in place, and every fact left is applied — review SHOW \
             ROLES and SHOW PRIVILEGES, and take back again what should not be there"
        ));
    }
    // The first settle of a sealed catalogue records that it ran, in the
    // commit that moves its rows — an empty catalogue's too, since the rows
    // statements write next are under their sealed keys from the first:
    // every later boot refuses a row under another key instead of moving it.
    let record = sealed && !was_settled;
    if record {
        puts.push(SystemWrite::Put {
            kind: Kind::KV,
            partition: PARTITION,
            body: SETTLED_BODY.to_vec(),
            value: StoredValue::Plain(SETTLED_VALUE.to_vec()),
        });
    }
    if !puts.is_empty() || !deletes.is_empty() {
        let moved = puts.len() > usize::from(record) || !deletes.is_empty();
        deletes.append(&mut puts);
        system_commit(store, registry, cap, AUTHZ_NS, deletes)
            .map_err(|e| format!("the security catalogue's rows could not be settled under their keys: {e}"))?;
        if moved {
            sometimes!("admin.a boot settled catalogue rows under the key a statement computes", true);
        }
        if record {
            counted!("admin.catalogues recorded as settled under their sealed keys");
        }
    }
    // In the order every later boot's scan meets them.
    settled.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(settled.into_iter().map(|(_, row)| row).collect())
}

/// Settle the catalogue of a directory that seals at rest and boots with
/// authentication off, which nothing administers (`settle`): the rows move
/// at the boot that opts the directory in whatever its `[auth] mode`, not at
/// the first that authenticates, because a row left under its unkeyed key is
/// filed under a plain hash of the role and subject it names, which anyone
/// who guesses them can compute. What the boot should say is returned; a
/// catalogue that cannot be settled — a row that does not decode, two rows of
/// one fact — refuses the boot, as it does with authentication on.
pub fn settle_catalogue(store: &Store, registry: &NamespaceRegistry, cap: &SystemWriteCap) -> Result<Vec<String>, String> {
    let mut notices = Vec::new();
    settle(store, registry, cap, &mut notices)?;
    Ok(notices)
}

/// A catalogue fact as a boot refusal names it. Names a statement chose are
/// quoted, so a control character in one is escaped, not printed.
fn describe_fact(row: &CatalogueRow) -> String {
    match row {
        CatalogueRow::Role { name, realm: None } => format!("role {name:?}"),
        CatalogueRow::Role { name, realm: Some(r) } => format!("role {name:?} of realm {}", r.0),
        CatalogueRow::Grant(g) => format!(
            "{} {} on {} to role {:?}",
            g.effect().word(),
            g.action().word(),
            describe(g.resource()),
            g.role()
        ),
        CatalogueRow::Binding {
            issuer,
            subject,
            role,
            realm,
        } => format!(
            "role {role:?}{} bound to {:?}",
            realm.map_or(String::new(), |r| format!(" of realm {}", r.0)),
            format!("{issuer}/{subject}")
        ),
        CatalogueRow::LegacyBinding { issuer, subject, role } => {
            format!("role {role:?} bound to {:?}", format!("{issuer}/{subject}"))
        }
        CatalogueRow::Org { issuer, org, .. } => format!("organisation {org:?} of issuer {issuer:?}"),
        CatalogueRow::Revocation { issuer, subject, .. } => {
            format!("the revocation of {:?}'s sessions", format!("{issuer}/{subject}"))
        }
        CatalogueRow::Request(r) => format!("request {:?}", r.id),
        CatalogueRow::Namespace { ns, owner: None } => format!("namespace {}", ns.0),
        CatalogueRow::Namespace { ns, owner: Some(r) } => format!("namespace {} of realm {}", ns.0, r.0),
        CatalogueRow::ColumnKey { realm, ns, name, .. } => {
            format!("column key {name:?} of graph {}/{}", realm.0, ns.0)
        }
        CatalogueRow::EncryptedProperty {
            realm, ns, property, ..
        } => format!("encrypted property {property:?} of graph {}/{}", realm.0, ns.0),
        CatalogueRow::ColumnReseal { realm, ns, name, .. } => {
            format!("the reseal of column key {name:?} of graph {}/{}", realm.0, ns.0)
        }
        CatalogueRow::LegalHold { realm, .. } => format!("the legal hold on realm {}", realm.0),
    }
}

/// The realms under a legal hold, as the security catalogue keeps them
/// (remediation plan M35). Read at every boot that keeps an audit trail,
/// whatever its `[auth] mode`, and handed to the trail before its first
/// rotation: a boot that did not read them would rotate away what they hold.
/// A row that does not decode refuses the boot, as every catalogue row does.
pub fn stored_legal_holds(store: &Store) -> Result<BTreeSet<Realm>, String> {
    // Under the catalogue's own view, as every read of the catalogue is: a
    // boot over a store a server already serves from finds the store
    // refusing a read with no view, and a read the view refused is refused
    // here, never answered as no hold.
    let rows = stored_catalogue_rows(store, Kind::LEGAL_HOLD)
        .map_err(|e| format!("the security catalogue's legal holds: {}", e.message))?;
    let mut holds = BTreeSet::new();
    for (_, value) in rows {
        let row = CatalogueRow::decode(Kind::LEGAL_HOLD, &value)
            .map_err(|e| format!("the security catalogue's legal holds: {e}"))?;
        if let CatalogueRow::LegalHold { realm, .. } = row {
            holds.insert(realm);
        }
    }
    Ok(holds)
}

// ─── Helpers ────────────────────────────────────────────────────────────────

fn failed(message: String) -> AdminRefusal {
    AdminRefusal::new("Neo.DatabaseError.General.UnknownError", message)
}

/// What a key custodian answered, when that is why an operation failed: a
/// key that could not be produced because its custodian refused or did not
/// answer. The answer — OpenBao's method, path, status and errors — names the
/// custodian's layout and its keys, so it is the operator's: a refusal built
/// from it tells its client "keys unavailable" and the reference the
/// operator's log line carries it under, as a statement that meets such a
/// key is told (remediation plan M36).
pub(crate) trait CustodianAnswer: std::fmt::Display {
    /// The answer, or `None` for a failure that names no custodian.
    fn custodian_answer(&self) -> Option<String>;
}

impl CustodianAnswer for engram_crypto::KeyError {
    fn custodian_answer(&self) -> Option<String> {
        matches!(self, engram_crypto::KeyError::Unavailable { .. }).then(|| self.to_string())
    }
}

impl CustodianAnswer for engram_store::AtRestError {
    fn custodian_answer(&self) -> Option<String> {
        matches!(self, engram_store::AtRestError::Unavailable(_)).then(|| self.to_string())
    }
}

impl CustodianAnswer for engram_store::StoreError {
    fn custodian_answer(&self) -> Option<String> {
        match self {
            engram_store::StoreError::AtRest(e) | engram_store::StoreError::ReadRefused(e) => e.custodian_answer(),
            _ => None,
        }
    }
}

impl CustodianAnswer for OverlayError {
    fn custodian_answer(&self) -> Option<String> {
        match self {
            OverlayError::Store(e) => e.custodian_answer(),
            _ => None,
        }
    }
}

impl CustodianAnswer for engram_graph::GraphError {
    fn custodian_answer(&self) -> Option<String> {
        match self {
            // The one variant a key the graph could not produce now is: a
            // destroyed column key, or one never made, is refused by name,
            // and a write still settling is `Unsettled`; each names no
            // custodian, and the administrator is told it as it is.
            engram_graph::GraphError::Unavailable(_) => Some(self.to_string()),
            engram_graph::GraphError::Store(e) => e.custodian_answer(),
            _ => None,
        }
    }
}

/// `what`, for a key of `realm`, failed with `e`: refused with `e`'s text —
/// or, when `e` is a custodian's answer, as keys unavailable, the answer kept
/// from the client and handed to the operator's log.
fn failed_over(realm: Realm, what: impl std::fmt::Display, e: &impl CustodianAnswer) -> AdminRefusal {
    match e.custodian_answer() {
        Some(cause) => AdminRefusal::keys_unavailable(what, realm, cause),
        None => failed(format!("{what}: {e}")),
    }
}

/// What the refusal of `change`, a failed change of `realm`'s keys, adds
/// when the key ring left the realm refused until it is run again
/// ([`engram_crypto::KeyRing::refused_after_a_failed_move`]; L-1793): its
/// current key generation could not be moved back, and is under `went`, the
/// key the change was moving it to, where a restart binds the realm
/// meanwhile. The change back, to the key the realm is bound to, moves its
/// keys back and so ends the refusal too. Nothing for any other failure.
///
/// `approved` is the request whose approval ran the change: still pending,
/// so the change is run again by approving it again, and the change back
/// withdraws it: asked for under `dual_control`, a request
/// ([`Administration::request`]); without it, run at once
/// ([`Administration::custody_withdrawn`]), as the change run again at once
/// withdraws it too (L-1945).
fn refused_until_run_again(
    ring: &engram_crypto::KeyRing,
    realm: Realm,
    change: &str,
    went: &str,
    approved: Option<&str>,
    dual_control: bool,
) -> String {
    if ring.refused_after_a_failed_move(realm).is_none() {
        return String::new();
    }
    let r = realm.0;
    let back = match ring.custodian_name(realm).strip_prefix(crate::bao::tenant_custodian("").as_str()) {
        Some(name) => format!("BIND REALM {r} KEYS TO {name:?}"),
        None => format!("UNBIND REALM {r} KEYS"),
    };
    let left = format!(
        ". Realm {r}'s current key generation could not be moved back: it is under {went} while the realm is bound \
         where it was"
    );
    match approved {
        None => format!(
            "{left}, so the realm is refused until {change} is run again, which finishes it, or {back} moves its keys \
             back, and a restart meanwhile binds the realm to {went}"
        ),
        Some(id) if dual_control => format!(
            "{left}, so the realm is refused until request {id} is approved again, which finishes {change}, or {back} \
             moves its keys back — a request for it withdraws request {id} — and a restart meanwhile binds the realm \
             to {went}"
        ),
        // Run at once with dual control off, the change back withdraws the
        // request ([`Administration::custody_withdrawn`]; L-1897), and so
        // does the change run again (L-1945).
        Some(id) => format!(
            "{left}, so the realm is refused until request {id} is approved again, or {change} is run again, either \
             of which finishes it, or {back} moves its keys back — the change run again, or the change back, withdraws \
             request {id} — and a restart meanwhile binds the realm to {went}"
        ),
    }
}

/// What the refusal of `change`, a failed change of `realm`'s keys, adds
/// when the key ring moved the realm's current generation back and could
/// not move another key back (L-1898): that key is under another key than
/// the one the realm is bound to — the key the change was moving it to —
/// while the realm is bound where it was, served and not refused, and the
/// change back — a `BIND` to the key the realm is bound to, or an `UNBIND` of
/// a realm on the server's own keys — moves it back, as the change run again
/// moves the rest. Nothing for a realm the failure left refused, which
/// [`refused_until_run_again`] speaks for, or one whose every key is under
/// its binding. `approved` as there: the change back is refused while the
/// failed change's request is pending, since it is not the change back
/// after a refused realm ([`Administration::changes_back`]) — under dual
/// control, where it is a request ([`Administration::request`]), and run
/// at once with dual control off ([`Administration::no_custody_pending`];
/// L-1897). With dual control off the change run again at once finishes
/// it, and withdraws the request, as approving the request again finishes
/// it (L-1945).
fn left_off_its_binding(
    ring: &engram_crypto::KeyRing,
    realm: Realm,
    change: &str,
    approved: Option<&str>,
    dual_control: bool,
) -> String {
    if ring.refused_after_a_failed_move(realm).is_some() {
        return String::new();
    }
    let Ok(Some(off)) = ring.row_off_binding(realm) else {
        return String::new();
    };
    let r = realm.0;
    let tenant = crate::bao::tenant_custodian("");
    let under = match off.strip_prefix(tenant.as_str()) {
        Some(name) => format!("the customer-held key {name:?}"),
        None => "the server's own keys".to_string(),
    };
    let back = match ring.custodian_name(realm).strip_prefix(tenant.as_str()) {
        Some(name) => format!("BIND REALM {r} KEYS TO {name:?}"),
        None => format!("UNBIND REALM {r} KEYS"),
    };
    let left = format!("; a key of realm {r} could not be moved back: it is under {under} while the realm is bound where it was");
    match approved {
        None => format!("{left}, until {change} is run again, which finishes it, or {back} moves it back"),
        Some(id) if dual_control => format!(
            "{left}, until request {id} is approved again, which finishes {change}, or, once that request is no longer \
             pending, {back} moves it back"
        ),
        Some(id) => format!(
            "{left}, until request {id} is approved again or {change} is run again — either finishes it, and the \
             change run again withdraws the request — or, once that request is no longer pending, {back} moves it back"
        ),
    }
}

/// Whether every live key of `realm` is under the custodian the realm is
/// bound to ([`engram_crypto::KeyRing::row_off_binding`]; L-1898), so a
/// change of its keys to that custodian has nothing to move. A failed move
/// whose put-back took the realm's current generation back and then stopped
/// left a later key under the custodian the move was going to, the realm
/// served and not refused: the change to the custodian the realm is bound to
/// moves that key back. A key table that cannot be read refuses the change
/// by name.
fn all_under_binding(ring: &engram_crypto::KeyRing, realm: Realm) -> Result<bool, AdminRefusal> {
    ring.row_off_binding(realm)
        .map(|off| off.is_none())
        .map_err(|e| failed_over(realm, "the realm's keys", &e))
}

/// The refusal of `BIND REALM r KEYS TO 'name'`, which under dual control
/// runs at once only from the server's own keys, once the realm, held, is
/// found on `bound`, a customer-held key another change put it on after the
/// `BIND` read where it was (L-1930): moving it from that key, or its keys
/// back under it, waits for a second key administrator (remediation plan
/// M11), and asked again the `BIND` is filed as a request.
fn bound_meanwhile(realm: Realm, name: &str, bound: &str) -> AdminRefusal {
    counted!("admin.a BIND run at once was refused as its realm was bound to a customer-held key meanwhile");
    let r = realm.0;
    let held = bound.strip_prefix(crate::bao::tenant_custodian("").as_str()).unwrap_or(bound);
    let waits = if held == name {
        "a move of its keys back under the key it is bound to"
    } else {
        "a move from one customer-held key to another"
    };
    invalid(format!(
        "BIND REALM {r} KEYS TO {name:?} is refused: realm {r} was bound to the customer-held key {held:?} meanwhile, \
         and {waits} waits for a second key administrator — ask again, and it is filed as a request"
    ))
}

/// A customer-held key other than `custodian`, the one a `BIND` of `realm`
/// names, that a key of the realm is under while the realm is bound to the
/// server's own keys ([`engram_crypto::KeyRing::custodians_off_binding`];
/// L-1944). A failed move of the realm's keys leaves them so: every key, the
/// realm refused until a move of them runs to its end (L-1793), or a key its
/// put-back stopped at, the realm served (L-1898). The `BIND` moves such a
/// key from that customer-held key to `custodian`, which ends the first's
/// hold on it, so under dual control it waits for a second key
/// administrator, as a `BIND` of a realm bound to a customer-held key does;
/// the realm's binding alone, the server's keys, does not say so. A key
/// table that cannot be read refuses the `BIND` by name.
fn under_another_tenant_key(
    ring: &engram_crypto::KeyRing,
    realm: Realm,
    custodian: &str,
) -> Result<Option<String>, AdminRefusal> {
    let tenant = crate::bao::tenant_custodian("");
    let off = ring
        .custodians_off_binding(realm)
        .map_err(|e| failed_over(realm, "the realm's keys", &e))?;
    Ok(off.into_iter().find(|c| c.starts_with(tenant.as_str()) && c != custodian))
}

/// The refusal of `BIND REALM r KEYS TO 'name'`, which under dual control
/// runs at once only from the server's own keys, once the realm, held, is
/// found with a key under `held`, another customer-held key, where a change
/// of its keys that failed after the `BIND` read them left it (L-1944):
/// moving it from that key waits for a second key administrator, as
/// [`bound_meanwhile`] says of a realm bound to one, and asked again the
/// `BIND` is filed as a request.
fn left_under_another_meanwhile(realm: Realm, name: &str, held: &str) -> AdminRefusal {
    counted!("admin.a BIND run at once was refused as a key of its realm was left under another customer-held key meanwhile");
    let r = realm.0;
    let held = held.strip_prefix(crate::bao::tenant_custodian("").as_str()).unwrap_or(held);
    invalid(format!(
        "BIND REALM {r} KEYS TO {name:?} is refused: a change of realm {r}'s keys that failed meanwhile left a key of \
         it under the customer-held key {held:?}, and a move from one customer-held key to another waits for a second \
         key administrator — ask again, and it is filed as a request"
    ))
}

/// A refusal whose `message` says what is left, and how it is finished,
/// around `e` — given `e`'s text, or "keys unavailable" when `e` is a
/// custodian's answer for a key of `realm`, which is then kept from the
/// client as [`failed_over`] keeps it.
fn failed_saying(realm: Realm, e: &impl CustodianAnswer, message: impl FnOnce(&str) -> String) -> AdminRefusal {
    match e.custodian_answer() {
        Some(cause) => failed(message(engram_bolt::KEYS_UNAVAILABLE)).with_keys_unavailable(realm, cause),
        None => failed(message(&e.to_string())),
    }
}

/// `e` — a refusal of a catalogue row's write, inside a write the graph runs
/// for administration — as the graph's error: a custodian's answer stays one,
/// so the refusal the graph's error becomes keeps it from the client.
fn refusal_in_graph(e: AdminRefusal) -> engram_graph::GraphError {
    match e.custodian() {
        Some((_, cause)) => engram_graph::GraphError::Unavailable(cause.to_string()),
        None => engram_graph::GraphError::SchemaConflict(e.message),
    }
}

/// A catalogue write `e` refused, inside a write the graph runs for
/// administration, as the graph's error — a custodian's answer kept one, as
/// [`refusal_in_graph`] keeps it.
fn catalogue_write_in_graph(e: OverlayError) -> engram_graph::GraphError {
    match e.custodian_answer() {
        Some(cause) => engram_graph::GraphError::Unavailable(cause),
        None => engram_graph::GraphError::SchemaConflict(format!("the security catalogue could not be written: {e}")),
    }
}

/// What the statement running on this thread put on the record that the
/// catalogue's commit has not made yet (L-2035).
#[derive(Clone, Copy, Default)]
struct Unmade {
    /// Changes on the record since the last commit that took its writes.
    changes: u32,
    /// A commit failed after one: the change it named was not made.
    failed: bool,
}

thread_local! {
    static UNMADE: std::cell::Cell<Unmade> = const { std::cell::Cell::new(Unmade { changes: 0, failed: false }) };
}

/// The record that a statement's change, on the record before its catalogue
/// commit, was not made: the commit failed (L-2035).
const CHANGE_NOT_MADE: &str = "change not made";

/// The approval running on this thread puts its own outcome on the record:
/// its operation ran, or failed past the step it cannot take back, so what
/// it changed is in place and no `change not made` follows it (L-2035).
fn outcome_on_record() {
    UNMADE.with(|u| u.set(Unmade::default()));
}

/// Whether `event` is the record of a change a commit follows: a privileged
/// record that is no failure's, or a DDL record that is no listing's.
fn is_change(event: &AuditEvent) -> bool {
    match event {
        AuditEvent::Privileged { op, .. } => !op.ends_with(", failed") && *op != CHANGE_NOT_MADE,
        AuditEvent::Ddl { command, .. } => !command.starts_with("SHOW "),
        _ => false,
    }
}

/// Record `event`, durable before this returns (remediation plan M29): the
/// record a change follows.
fn record(cx: &mut AdminContext<'_>, event: AuditEvent) -> Result<(), AdminRefusal> {
    let change = is_change(&event);
    cx.record(event).map_err(|_| AdminRefusal::audit_unavailable())?;
    if change {
        UNMADE.with(|u| {
            let was = u.get();
            u.set(Unmade { changes: was.changes + 1, ..was });
        });
    }
    Ok(())
}

/// Put on the record that the statement `word` did not make the change it
/// put on the record before its catalogue commit, which failed with `e`
/// (L-2035): the change's record stood alone on the trail as one made. As a
/// settlement's failure follows an approval, this follows it, naming the
/// statement and the refusal's status, not its message. What the refusal adds
/// when the trail does not take it.
fn change_not_made(cx: &mut AdminContext<'_>, word: &'static str, e: &AdminRefusal) -> &'static str {
    let failed = AuditEvent::privileged_on(CHANGE_NOT_MADE, SchemaName(format!("{word}: {}", e.code)));
    if record(cx, failed).is_err() {
        "; the audit trail did not take the record that the change was not made"
    } else {
        ""
    }
}

fn ddl(cx: &mut AdminContext<'_>, command: &'static str) -> Result<(), AdminRefusal> {
    let digest = StatementDigest(cx.caller.statement);
    record(cx, AuditEvent::ddl(command, digest))
}

/// [`ddl`], naming what the statement acts on (remediation plan L13): the
/// role, what a grant gives or a revoke takes away and on what, and the
/// subject a role is bound to — which the trail pseudonymises as that
/// subject — so who granted what to whom is on the record.
fn ddl_on(cx: &mut AdminContext<'_>, command: &'static str, target: DdlTarget) -> Result<(), AdminRefusal> {
    let digest = StatementDigest(cx.caller.statement);
    record(cx, AuditEvent::ddl_on(command, digest, target))
}

/// Record a listing, which the reply waits for, as a read's does: no
/// change follows it that could outrun its record, so the engine worker is
/// not held on the trail's fsync — a flood of listings, which a session
/// with few rights may send, would otherwise stall every session pinned to
/// the worker.
fn listed(cx: &mut AdminContext<'_>, command: &'static str) -> Result<(), AdminRefusal> {
    let digest = StatementDigest(cx.caller.statement);
    cx.record_for_reply(AuditEvent::ddl(command, digest))
        .map_err(|_| AdminRefusal::audit_unavailable())
}

/// Refuse for want of a right, on the record — which the reply waits for,
/// and nothing else does: no change follows a refusal. A refusal the caller
/// can repeat at wire speed, so the trail may count its repetitions into one
/// record (remediation plan M28), charged to the caller's own share of the
/// trail whichever realm it is filed under.
fn deny(cx: &mut AdminContext<'_>, command: &'static str, on: String, message: String) -> AdminRefusal {
    sometimes!("admin.a statement was refused for want of a right", true);
    let digest = StatementDigest(cx.caller.statement);
    match cx.record_refusal(AuditEvent::denied(command, SchemaName(on), digest)) {
        Ok(()) => AdminRefusal::forbidden(message),
        Err(_) => AdminRefusal::audit_unavailable(),
    }
}

/// The record of approved request `req`, settled by its operation's failure
/// `e`: the operation as its request's record named it
/// ([`RequestOp::recorded`]: an erasure's names no subject, which the chain
/// would keep for good), and the refusal's status. Its status and not its
/// message, which can carry a graph's error text: what a record says comes
/// from code, never from data (see `engram_audit::record`).
fn settlement(req: &PendingRequest, e: &AdminRefusal) -> AuditEvent {
    AuditEvent::privileged_on("approved, failed", SchemaName(format!("{}: {}", req.op.recorded(), e.code)))
}

/// `e`, saying that it settled request `req`.
fn told_settled(req: &PendingRequest, mut e: AdminRefusal) -> AdminRefusal {
    e.message = format!(
        "request {} ({}) is settled, not pending: it was approved, and its operation failed after a step that \
         cannot be taken back — {}",
        req.id,
        req.op.describe(),
        e.message
    );
    e
}

/// `e`, saying that request `req` is still pending, and `why`, when its
/// settlement could not be made.
fn still_pending(req: &PendingRequest, mut e: AdminRefusal, why: &str) -> AdminRefusal {
    e.message = format!("{}; request {} is still pending, as {why}", e.message, req.id);
    e
}

/// `e`, a failure of the work approved request `req` leaves until its locks
/// are let go, or of an operation whose own write deleted `req`'s row, once
/// the request is settled: on the record, as a failure before that would be
/// (`Administration::settled_if_past`), and naming it.
fn failure_settled(cx: &mut AdminContext<'_>, req: &PendingRequest, e: AdminRefusal) -> AdminRefusal {
    outcome_on_record();
    let unrecorded = record(cx, settlement(req, &e)).is_err();
    let mut e = told_settled(req, e);
    if unrecorded {
        e.message.push_str("; the audit trail did not take the record of its failure");
    }
    e
}

/// The record of approved request `req`, whose operation ran and whose row
/// could not then be deleted, for `f`: the operation as its request's record
/// named it, as a settlement's names it, and the deletion's status, from
/// code — an erasure's naming no subject.
fn executed(req: &PendingRequest, f: &AdminRefusal) -> AuditEvent {
    AuditEvent::privileged_on("approved, executed", SchemaName(format!("{}: {}", req.op.recorded(), f.code)))
}

/// `f`, the failure to delete approved request `req`'s row once its
/// operation ran, on the record and naming the request: it is still listed
/// until its row is deleted, and approved again it runs nothing again
/// (`Administration::ran_but_listed`) — after a restart too, which finds its
/// effect in place, or its undoing withdrew it, or the trail recorded the
/// erasure made for it. `unfinished` when the operation leaves work the
/// approval does once the row is deleted — a dropped key's values in the
/// clear, a reseal's rewrite — which the next start does instead.
fn executed_but_listed(cx: &mut AdminContext<'_>, req: &PendingRequest, mut f: AdminRefusal, unfinished: bool) -> AdminRefusal {
    outcome_on_record();
    let unrecorded = record(cx, executed(req, &f)).is_err();
    let left = if unfinished { " — what it leaves to finish, the next start finishes —" } else { "," };
    // Approved after a restart, it runs nothing either: what it did is in
    // place (`Administration::in_place`) — the shreds' included (L-1707) —
    // or its undoing withdrew it (`Administration::withdrawing`,
    // `Administration::custody_withdrawn`), or for an erasure the trail
    // recorded that it was made for this request
    // (`Administration::erasure_made_before`, L-1706). A `BIND ORG`, a `NO
    // AUDIT READS` and a reseal delete their request in their own write.
    f.message = format!(
        "request {} ({}) was approved and its operation carried out{left} but deleting the request failed: {}; it is \
         still listed until its row is deleted, which approving it again does, running nothing again, as does the \
         next request made",
        req.id,
        req.op.describe(),
        f.message
    );
    if unrecorded {
        f.message.push_str("; the audit trail did not take the record that it ran");
    }
    f
}

/// The realm whose keys `op` hands to another custodian, when it does: an
/// unbind, or a move to another customer-held key.
fn key_custody(op: &RequestOp) -> Option<Realm> {
    match op {
        RequestOp::UnbindKeys(realm) | RequestOp::RebindKeys { realm, .. } => Some(*realm),
        _ => None,
    }
}

/// The record of `op`'s withdrawal, `op` a change of who holds a realm's
/// keys ([`key_custody`]).
fn custody_withdrawal(op: &RequestOp) -> &'static str {
    match op {
        RequestOp::UnbindKeys(_) => "withdraw UNBIND REALM KEYS",
        _ => "withdraw BIND REALM KEYS",
    }
}

/// The record that the withdrawal [`custody_withdrawal`] names of `op` was
/// not made: its write failed.
fn custody_withdrawal_failed(op: &RequestOp) -> &'static str {
    match op {
        RequestOp::UnbindKeys(_) => "withdraw UNBIND REALM KEYS, failed",
        _ => "withdraw BIND REALM KEYS, failed",
    }
}

/// Put on the record that the withdrawal of each of `withdrawn`, requests
/// to change who holds a realm's keys, was not made: a step after its
/// record — the catalogue's write of it, or a record the trail did not take
/// — failed with `e`, and each is still listed (L-1946). Each one's
/// withdrawal went on the record before the write, as every privileged
/// record goes before its change (remediation plan M29), and stood alone on
/// the trail as a withdrawal made. This one follows it, as a settlement's
/// failure follows an approval ([`settlement`]): the operation as its
/// request's record named it, and the refusal's status, not its message.
/// What the refusal adds when the trail does not take it.
fn withdrawals_not_made(cx: &mut AdminContext<'_>, withdrawn: &[PendingRequest], e: &AdminRefusal) -> &'static str {
    let mut unrecorded = false;
    for r in withdrawn {
        let failed = AuditEvent::privileged_on(custody_withdrawal_failed(&r.op), SchemaName(format!("{}: {}", r.op.recorded(), e.code)));
        unrecorded |= record(cx, failed).is_err();
    }
    if unrecorded {
        "; the audit trail did not take the record that the withdrawal was not made"
    } else {
        ""
    }
}

fn invalid(e: impl std::fmt::Display) -> AdminRefusal {
    AdminRefusal::invalid(e.to_string())
}

/// Why a `BIND ORG` of `org` that names no issuer is refused.
fn issuer_required(org: &str) -> String {
    format!(
        "BIND ORG {org:?} names no ISSUER: the binding would hold for that organisation id from every \
         issuer the server trusts. Name the issuer whose tokens carry it: BIND ORG {org:?} ISSUER '...' TO REALM n"
    )
}

fn done() -> QueryResult {
    QueryResult {
        columns: Vec::new(),
        rows: Vec::new(),
    }
}

fn table(columns: &[&str], rows: Vec<Vec<Value>>) -> QueryResult {
    QueryResult {
        columns: columns.iter().map(|c| c.to_string()).collect(),
        rows,
    }
}

fn text(s: impl Into<String>) -> Value {
    Value::Str(s.into())
}

/// How long a legal hold's statement waits for the trail's record of the
/// hold to be durable: as long as an administrative statement waits for its
/// own record (remediation plan M29).
const HOLD_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// How long an erasure's statement waits for the trail to confirm it: its
/// records durable and the subject table on disk holding it. As long as a
/// legal hold's.
const ERASURE_WAIT: std::time::Duration = HOLD_WAIT;

/// An erasure the trail took and did not confirm: it may be done, or yet be,
/// and erasing again is harmless.
fn unconfirmed_erasure() -> AdminRefusal {
    AdminRefusal::new(
        engram_bolt::AUDIT_UNAVAILABLE,
        "the erasure was handed to the audit trail, which did not confirm it in time: it may be done, or yet be. \
         Run ERASE SUBJECT again to be sure; what is erased stays erased",
    )
}

/// An approved erasure, of request `id`, the trail took and did not confirm
/// in time: it may be done, or yet be. The request stays pending (L-1797):
/// approved again, the approval asks the trail whether the erasure was made
/// for it, and is settled by that, erasing nothing twice.
fn unconfirmed_approval(id: &str) -> AdminRefusal {
    AdminRefusal::new(
        engram_bolt::AUDIT_UNAVAILABLE,
        format!(
            "the erasure was handed to the audit trail, which did not confirm it in time: it may be done, or yet be. \
             Request {id} is still pending: approve request {id} again, and the approval asks the trail whether the \
             erasure was made, erasing nothing twice"
        ),
    )
}

/// An erasure the trail refused, erasing nothing: for want of the note by
/// which the next start finishes an erasure a crash cut short, or because
/// the chain's file refuses every write. `why` names the note or the file,
/// and what the disk said. `request` is the request an approval leaves
/// pending.
fn refused_erasure(why: &str, request: Option<&str>) -> AdminRefusal {
    let again = match request {
        Some(id) => format!("approve request {id} again"),
        None => "run ERASE SUBJECT again".to_string(),
    };
    AdminRefusal::new(
        engram_bolt::AUDIT_UNAVAILABLE,
        format!("the audit trail refused the erasure, and erased nothing: {why}. Once the trail can write it, {again}"),
    )
}

/// An erasure the trail made and did not confirm, because the sync that was
/// to make its records durable failed before the chain's fsync (L-1736): it
/// may be done, or yet be. The subject table on disk links the subject until
/// the chain's fsync makes the records durable, and the next start finishes
/// the erasure from whatever of them reached the disk. `why` names the
/// failure. `request` is the request an approval leaves pending: approved
/// again, it erases what is left, or settles the request if the trail
/// records the erasure as made for it.
fn unsynced_erasure(why: &str, request: Option<&str>) -> AdminRefusal {
    let again = match request {
        Some(id) => format!("approve request {id} again"),
        None => "run ERASE SUBJECT again".to_string(),
    };
    AdminRefusal::new(
        engram_bolt::AUDIT_UNAVAILABLE,
        format!(
            "the audit trail made the erasure and did not confirm it: {why}. It may be done, or yet be: the subject \
             table on disk links the subject until the erasure's records are durable, and the next start finishes \
             the erasure from whatever of them reached the disk. Once the trail takes records again, {again}; what \
             is erased stays erased"
        ),
    )
}

/// An erasure the trail made and did not confirm, though its records are on
/// the disk and the subject table on disk holds it, because the beacon that
/// was to attest the records could not be published (L-1736): it is done,
/// and unattested, and the trail takes no record until a sync of it
/// succeeds. `why` names the failure. `request` is the request an approval
/// leaves pending: approved again, it erases what the subject was recorded
/// under since, if anything, and is settled.
fn unattested_erasure(why: &str, request: Option<&str>) -> AdminRefusal {
    let again = match request {
        Some(id) => format!("approve request {id} again to settle it"),
        None => "run ERASE SUBJECT again to have it confirmed".to_string(),
    };
    AdminRefusal::new(
        engram_bolt::AUDIT_UNAVAILABLE,
        format!(
            "the audit trail made the erasure and did not confirm it: {why}. It is done, its records not yet attested, \
             and the trail takes no record until a sync of it succeeds again. Once it does, {again}; what is erased \
             stays erased"
        ),
    )
}

/// The refusal of an erasure while a legal hold on each of `realms` keeps
/// records that name its subject — leaving `request` pending, for an
/// approval.
fn erasure_held(realms: &[Realm], request: Option<&str>) -> AdminRefusal {
    let named: Vec<String> = realms.iter().map(|r| r.0.to_string()).collect();
    let (on, release) = match named.as_slice() {
        [one] => (format!("a legal hold on realm {one} keeps"), format!("RELEASE LEGAL HOLD ON REALM {one}")),
        many => (format!("legal holds on realms {} keep", many.join(", ")), "RELEASE LEGAL HOLD for each".to_string()),
    };
    let pending = request.map_or(String::new(), |id| {
        format!("; request {id} stays pending, to be approved once the hold is released, before it expires")
    });
    invalid(format!(
        "ERASE SUBJECT is refused: {on} audit records that name the subject, and an erasure waits while a hold \
         keeps them (GDPR Art. 17(3)(e) lets it wait for a legal claim). Release the hold ({release}), then erase \
         the subject{pending}"
    ))
}

/// Why a server has no audit trail to place a legal hold in, or to record
/// its release (remediation plan M35): the trail is turned off, or has no
/// place to be kept.
const NO_TRAIL: &str = "this server keeps no audit trail ([audit] enabled = false, or no [audit] dir and no data \
                        directory to keep it beside)";

/// A legal hold's statement's answer: the realm, and whether it is held now
/// or its release waits.
fn hold_status(realm: Realm, status: &str) -> QueryResult {
    table(&["realm", "status"], vec![vec![Value::Int(i64::from(realm.0)), text(status)]])
}

/// The longest subject, and the longest issuer, `GRANT ROLE` binds a role to
/// (remediation plan L13): a token's subject is at most 255 characters
/// (OpenID Connect Core §2), and an issuer is a URL the configuration names.
/// The grantee's pseudonym is an entry the trail's subject table keeps for
/// good — a `REVOKE ROLE` does not remove it — and the table is written whole
/// whenever it changes, so a name past this is refused by name, never cut:
/// cut, it would be another identity.
pub const MAX_GRANTEE_BYTES: usize = 256;

fn issuer_of(u: &AdminUser) -> String {
    u.issuer.clone().unwrap_or_else(|| "local".into())
}

fn identity(p: &engram_authz::Principal) -> String {
    format!("{}/{}", p.issuer(), p.subject())
}

fn resource_of(r: &AdminResource) -> Resource {
    match r {
        AdminResource::Server => Resource::Server,
        AdminResource::Realm(r) => Resource::Realm(Realm(*r)),
        AdminResource::Graph { realm, ns } => Resource::Namespace(Realm(*realm), Namespace(*ns)),
        AdminResource::Label { realm, ns, label } => Resource::Label {
            realm: Realm(*realm),
            ns: Namespace(*ns),
            label: label.clone(),
        },
        AdminResource::RelType { realm, ns, reltype } => Resource::RelType {
            realm: Realm(*realm),
            ns: Namespace(*ns),
            rel_type: reltype.clone(),
        },
        AdminResource::Property {
            realm,
            ns,
            property,
        } => Resource::Property {
            realm: Realm(*realm),
            ns: Namespace(*ns),
            property: property.clone(),
        },
        // Resolved as a call resolves it, and as `Grant::new` stores it, so
        // a REVOKE and a SHOW PRIVILEGES written in the grant's own spelling
        // find the grant it made.
        AdminResource::Procedure(p) => Resource::Procedure(p.to_lowercase()),
    }
}

/// A resource as `SHOW PRIVILEGES` and the audit record name it.
pub fn describe(r: &Resource) -> String {
    match r {
        Resource::Server => "server".into(),
        Resource::Realm(r) => format!("realm {}", r.0),
        Resource::Namespace(r, n) => format!("graph {}/{}", r.0, n.0),
        Resource::Label { realm, ns, label } => format!("graph {}/{} nodes {label}", realm.0, ns.0),
        Resource::RelType {
            realm,
            ns,
            rel_type,
        } => format!("graph {}/{} relationships {rel_type}", realm.0, ns.0),
        Resource::Property {
            realm,
            ns,
            property,
        } => format!("graph {}/{} properties {property}", realm.0, ns.0),
        Resource::Procedure(p) => format!("procedure {p}"),
    }
}

/// Why a grant or deny on `r` names nothing, if it does: a procedure this
/// server does not have. A deny of one would be listed as enforced and forbid
/// nothing — a mistyped name the operator trusts to bar a call (H3).
pub fn no_such_procedure(r: &Resource) -> Option<String> {
    match r {
        Resource::Procedure(p) if engram_proc::lookup(&p.to_lowercase()).is_none() => Some(format!(
            "this server has no procedure `{p}`, so nothing would be granted or denied: name one the \
             procedure reference lists"
        )),
        _ => None,
    }
}

/// A grant's condition, as `GRANT … WHERE` wrote it.
pub fn describe_condition(terms: &[AttrPredicate]) -> String {
    let list = |vs: &std::collections::BTreeSet<String>| {
        vs.iter().map(|v| format!("'{}'", v.replace('\'', "\\'"))).collect::<Vec<_>>().join(", ")
    };
    terms
        .iter()
        .map(|t| match t {
            AttrPredicate::Eq(k, v) => format!("attr.{k} = '{}'", v.replace('\'', "\\'")),
            AttrPredicate::NotEq(k, v) => format!("attr.{k} <> '{}'", v.replace('\'', "\\'")),
            AttrPredicate::In(k, vs) => format!("attr.{k} IN [{}]", list(vs)),
            AttrPredicate::HasAll(k, vs) => format!("attr.{k} HAS ALL [{}]", list(vs)),
        })
        .collect::<Vec<_>>()
        .join(" AND ")
}

fn command_word(cmd: &AdminCmd) -> &'static str {
    match cmd {
        AdminCmd::CreateNamespace { .. } => "CREATE NAMESPACE",
        AdminCmd::ShowNamespaces => "SHOW NAMESPACES",
        AdminCmd::BackupStore { .. } => "BACKUP STORE",
        AdminCmd::ShowBackup => "SHOW BACKUP",
        AdminCmd::DropNamespace { .. } => "DROP NAMESPACE",
        AdminCmd::DropRealm { .. } => "DROP REALM",
        AdminCmd::CreateRole { .. } => "CREATE ROLE",
        AdminCmd::DropRole { .. } => "DROP ROLE",
        AdminCmd::GrantRole { .. } => "GRANT ROLE",
        AdminCmd::RevokeRole { .. } => "REVOKE ROLE",
        AdminCmd::Grant { deny: false, .. } => "GRANT",
        AdminCmd::Grant { deny: true, .. } => "DENY",
        AdminCmd::Revoke { .. } => "REVOKE",
        AdminCmd::ShowRoles => "SHOW ROLES",
        AdminCmd::ShowPrivileges { .. } => "SHOW PRIVILEGES",
        AdminCmd::RevokeSessions { .. } => "REVOKE SESSIONS",
        AdminCmd::BindOrg { .. } => "BIND ORG",
        AdminCmd::UnbindOrg { .. } => "UNBIND ORG",
        AdminCmd::BindRealmKeys { .. } => "BIND REALM KEYS",
        AdminCmd::UnbindRealmKeys { .. } => "UNBIND REALM KEYS",
        AdminCmd::RotateKeys { .. } => "ROTATE KEYS",
        AdminCmd::DestroyKeys { .. } => "DESTROY KEYS",
        AdminCmd::ApproveRequest { .. } => "APPROVE REQUEST",
        AdminCmd::ShowRequests => "SHOW REQUESTS",
        AdminCmd::CreateColumnKey { .. } => "CREATE COLUMN KEY",
        AdminCmd::RotateColumnKey { reseal: false, .. } => "ROTATE COLUMN KEY",
        AdminCmd::RotateColumnKey { reseal: true, .. } => "ROTATE COLUMN KEY RESEAL",
        AdminCmd::DropColumnKey { .. } => "DROP COLUMN KEY",
        AdminCmd::EncryptProperty { .. } => "ALTER PROPERTY ENCRYPT",
        AdminCmd::DecryptProperty { .. } => "ALTER PROPERTY DECRYPT",
        AdminCmd::AuditReads { .. } => "ALTER PROPERTY AUDIT READS",
        AdminCmd::EncryptLabelProperty { .. } => "ALTER LABEL ENCRYPT",
        AdminCmd::ShowEncrypted { .. } => "SHOW ENCRYPTED PROPERTIES",
        AdminCmd::SetLegalHold { .. } => "SET LEGAL HOLD",
        AdminCmd::ReleaseLegalHold { .. } => "RELEASE LEGAL HOLD",
        AdminCmd::ShowLegalHolds => "SHOW LEGAL HOLDS",
        AdminCmd::EraseSubject { .. } => "ERASE SUBJECT",
    }
}

/// Whether the caller administers the built-in role `b` — `ManageRoles` for
/// any, `TenantRoles(r)` for a tenant administrator's own `tenant_admin:r`.
fn administers_builtin(cx: &AdminContext<'_>, b: BuiltinRole) -> bool {
    let p = cx.caller.policy;
    p.has_right(AdminRight::ManageRoles)
        || matches!(b, BuiltinRole::TenantAdmin(r) if p.has_right(AdminRight::TenantRoles(r)))
}

/// The realms whose roles the caller administers, or `None` for every
/// realm's and the server's own.
fn role_realms(cx: &AdminContext<'_>) -> Option<BTreeSet<Realm>> {
    let p = cx.caller.policy;
    if p.has_right(AdminRight::ManageRoles) {
        return None;
    }
    Some(
        p.rights()
            .iter()
            .filter_map(|r| match r {
                AdminRight::TenantRoles(r) => Some(*r),
                _ => None,
            })
            .collect(),
    )
}

/// The realms whose tenant share of `SHOW` the caller may see, or `None` for
/// every realm.
fn visible_realms(cx: &AdminContext<'_>) -> Option<Vec<Realm>> {
    let p = cx.caller.policy;
    if p.has_right(AdminRight::ShowPrivileges) {
        return None;
    }
    Some(
        p.rights()
            .iter()
            .filter_map(|r| match r {
                AdminRight::TenantGrants(r) | AdminRight::TenantRoles(r) | AdminRight::TenantSchema(r) => Some(*r),
                _ => None,
            })
            .collect(),
    )
}

// ─── Time ───────────────────────────────────────────────────────────────────

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// Milliseconds since the epoch for an RFC 3339 timestamp,
/// `YYYY-MM-DDTHH:MM:SS[.fraction](Z|±HH:MM)`, or `None`.
pub fn parse_rfc3339(s: &str) -> Option<u64> {
    let digits = |from: usize, to: usize| -> Option<i64> {
        let part = s.get(from..to)?;
        if part.bytes().all(|c| c.is_ascii_digit()) {
            part.parse().ok()
        } else {
            None
        }
    };
    let at = |i: usize, c: &[u8]| s.as_bytes().get(i).is_some_and(|b| c.contains(b));
    let (y, mo, d) = (digits(0, 4)?, digits(5, 7)?, digits(8, 10)?);
    let (h, mi, se) = (digits(11, 13)?, digits(14, 16)?, digits(17, 19)?);
    if !(at(4, b"-") && at(7, b"-") && at(10, b"Tt ") && at(13, b":") && at(16, b":")) {
        return None;
    }
    let month_days = [31, if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if !(1..=12).contains(&mo) || d < 1 || d > month_days[(mo - 1) as usize] || h > 23 || mi > 59 || se > 59 {
        return None;
    }
    let mut rest = s.get(19..)?;
    let mut frac_ms = 0i64;
    if let Some(f) = rest.strip_prefix('.') {
        let n = f.bytes().take_while(u8::is_ascii_digit).count();
        if n == 0 {
            return None;
        }
        let ms: String = f[..n].chars().chain("000".chars()).take(3).collect();
        frac_ms = ms.parse().ok()?;
        rest = &f[n..];
    }
    let offset_min = match rest {
        "Z" | "z" => 0,
        _ => {
            let sign = match rest.as_bytes().first()? {
                b'+' => 1,
                b'-' => -1,
                _ => return None,
            };
            let hh: i64 = rest.get(1..3)?.parse().ok()?;
            let mm: i64 = rest.get(4..6)?.parse().ok()?;
            if rest.len() != 6 || rest.as_bytes()[3] != b':' || hh > 23 || mm > 59 {
                return None;
            }
            sign * (hh * 60 + mm)
        }
    };
    let secs = days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + se - offset_min * 60;
    u64::try_from(secs.checked_mul(1000)?.checked_add(frac_ms)?).ok()
}

/// `ms` since the epoch as RFC 3339, UTC, to the second.
pub fn format_rfc3339(ms: u64) -> String {
    let secs = (ms / 1000) as i64;
    let (y, m, d) = civil_from_days(secs.div_euclid(86_400));
    let t = secs.rem_euclid(86_400);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", t / 3600, t % 3600 / 60, t % 60)
}

// ─── The executor ───────────────────────────────────────────────────────────

/// The realm `cmd` names, which is the realm it acts in: its records are
/// filed there (remediation plan M32), so a tenant's retention and holds keep
/// what was done to it, whoever did it and from whichever session — and
/// what was refused, by the executor or by the session before it. A realm
/// the server keeps for itself is filed as the system realm. `None` — the
/// statement names no realm, and its records stay the session's: the
/// server's own acts, and a role named without `FOR REALM`, whose realm is
/// known once it is found.
fn named_realm(cmd: &AdminCmd) -> Option<Realm> {
    let named = match cmd {
        AdminCmd::CreateNamespace { owner, .. } => owner.map(Realm),
        AdminCmd::CreateRole { realm, .. }
        | AdminCmd::DropRole { realm, .. }
        | AdminCmd::GrantRole { realm, .. }
        | AdminCmd::RevokeRole { realm, .. } => realm.map(Realm),
        AdminCmd::Grant { resource, .. } | AdminCmd::Revoke { resource, .. } => resource_of(resource).realm(),
        AdminCmd::ShowPrivileges { on, .. } => on.as_ref().and_then(|r| resource_of(r).realm()),
        AdminCmd::BindOrg { realm, .. }
        | AdminCmd::BindRealmKeys { realm, .. }
        | AdminCmd::UnbindRealmKeys { realm }
        | AdminCmd::RotateKeys { realm }
        | AdminCmd::DestroyKeys { realm }
        | AdminCmd::DropNamespace { realm, .. }
        | AdminCmd::DropRealm { realm }
        | AdminCmd::CreateColumnKey { realm, .. }
        | AdminCmd::RotateColumnKey { realm, .. }
        | AdminCmd::DropColumnKey { realm, .. }
        | AdminCmd::EncryptProperty { realm, .. }
        | AdminCmd::DecryptProperty { realm, .. }
        | AdminCmd::AuditReads { realm, .. }
        | AdminCmd::SetLegalHold { realm }
        | AdminCmd::ReleaseLegalHold { realm } => Some(Realm(*realm)),
        AdminCmd::ShowEncrypted { graph } => graph.map(|(r, _)| Realm(r)),
        AdminCmd::ShowNamespaces
        | AdminCmd::BackupStore { .. }
        | AdminCmd::ShowBackup
        | AdminCmd::ShowRoles
        | AdminCmd::RevokeSessions { .. }
        | AdminCmd::UnbindOrg { .. }
        | AdminCmd::ApproveRequest { .. }
        | AdminCmd::ShowRequests
        | AdminCmd::ShowLegalHolds
        | AdminCmd::EncryptLabelProperty { .. }
        | AdminCmd::EraseSubject { .. } => None,
    };
    named.map(|r| if reserved_realm(r) { SYSTEM_REALM } else { r })
}

impl AdminExecutor for Administration {
    fn realm_named(&self, cmd: &AdminCmd) -> Option<Realm> {
        named_realm(cmd)
    }

    fn execute(&self, cx: &mut AdminContext<'_>, cmd: &AdminCmd) -> Result<QueryResult, AdminRefusal> {
        // A STATEMENT WHOSE CHANGE WENT ON THE RECORD AND WHOSE CATALOGUE
        // COMMIT THEN FAILED (L-2035): every record goes before its change
        // (remediation plan M29), and the record stood alone on the trail as
        // a change made. One record follows it.
        let before = UNMADE.with(|u| u.replace(Unmade::default()));
        let r = self.execute_statement(cx, cmd);
        let unmade = UNMADE.with(|u| u.replace(before));
        match r {
            Err(mut e) if unmade.failed => {
                let unrecorded = change_not_made(cx, command_word(cmd), &e);
                e.message.push_str(unrecorded);
                Err(e)
            }
            r => r,
        }
    }
}

impl Administration {
    /// [`AdminExecutor::execute`]'s statement, run.
    fn execute_statement(&self, cx: &mut AdminContext<'_>, cmd: &AdminCmd) -> Result<QueryResult, AdminRefusal> {
        counted!("admin.statements");
        if let Some(r) = named_realm(cmd) {
            cx.caller.realm = r;
        }
        let word = command_word(cmd);
        match cmd {
            AdminCmd::CreateNamespace { ns, owner } => self.create_namespace(cx, word, *ns, *owner),
            AdminCmd::ShowNamespaces => self.show_namespaces(cx, word),
            AdminCmd::BackupStore { to } => self.backup_store(cx, word, to),
            AdminCmd::ShowBackup => self.show_backup(cx, word),
            AdminCmd::DropNamespace { ns, realm } => self.drop_namespace(cx, word, Realm(*realm), Namespace(*ns)),
            AdminCmd::DropRealm { realm } => self.drop_realm(cx, word, Realm(*realm)),
            AdminCmd::CreateRole {
                name,
                realm,
                if_not_exists,
            } => self.create_role(cx, word, name, realm.map(Realm), *if_not_exists),
            AdminCmd::DropRole { name, if_exists, realm } => {
                self.drop_role(cx, word, name, *if_exists, realm.map(Realm))
            }
            AdminCmd::GrantRole { role, realm, user } => self.bind_role(cx, word, role, realm.map(Realm), user, true),
            AdminCmd::RevokeRole { role, realm, user } => self.bind_role(cx, word, role, realm.map(Realm), user, false),
            AdminCmd::Grant {
                deny,
                action,
                resource,
                role,
                condition,
                valid_until,
            } => self.grant(cx, word, *deny, action, resource, role, condition, valid_until.as_deref()),
            AdminCmd::Revoke {
                deny,
                action,
                resource,
                role,
            } => self.revoke(cx, word, *deny, action, resource, role),
            AdminCmd::ShowRoles => self.show_roles(cx, word),
            AdminCmd::ShowPrivileges { on, role, user } => {
                self.show_privileges(cx, word, on.as_ref(), role.as_deref(), user.as_ref())
            }
            AdminCmd::RevokeSessions { user } => self.revoke_sessions(cx, word, user),
            AdminCmd::BindOrg { org, issuer, realm } => {
                self.bind_org(cx, word, org, issuer.as_deref(), Some(Realm(*realm)))
            }
            AdminCmd::UnbindOrg { org, issuer } => self.bind_org(cx, word, org, issuer.as_deref(), None),
            AdminCmd::BindRealmKeys { realm, custodian } => self.bind_keys(cx, word, Realm(*realm), custodian),
            AdminCmd::UnbindRealmKeys { realm } => self.unbind_keys(cx, word, Realm(*realm)),
            AdminCmd::RotateKeys { realm } => self.rotate(cx, word, Realm(*realm)),
            AdminCmd::DestroyKeys { realm } => self.destroy(cx, word, Realm(*realm)),
            AdminCmd::ApproveRequest { id } => self.approve(cx, word, id),
            AdminCmd::ShowRequests => self.show_requests(cx, word),
            // A column statement's work on its graph runs under that graph's
            // administration (`administering`), whose keys are resolved at its
            // start, so its session's right to the graph is asked first
            // (`column_statement`, `may_audit_reads`).
            AdminCmd::CreateColumnKey { name, realm, ns } => {
                self.column_statement(cx, word, Realm(*realm), Namespace(*ns), |cx, ring| {
                    self.create_column_key(cx, word, ring, name, Realm(*realm), Namespace(*ns))
                })
            }
            AdminCmd::RotateColumnKey { name, realm, ns, reseal } => {
                self.column_statement(cx, word, Realm(*realm), Namespace(*ns), |cx, ring| {
                    self.rotate_column_key(cx, word, ring, name, Realm(*realm), Namespace(*ns), *reseal)
                })
            }
            AdminCmd::DropColumnKey { name, realm, ns } => {
                self.column_statement(cx, word, Realm(*realm), Namespace(*ns), |cx, _| {
                    self.drop_column_key(cx, word, name, Realm(*realm), Namespace(*ns))
                })
            }
            AdminCmd::EncryptProperty {
                property,
                realm,
                ns,
                key,
                searchable,
            } => self.column_statement(cx, word, Realm(*realm), Namespace(*ns), |cx, _| {
                self.encrypt_property(cx, word, property, Realm(*realm), Namespace(*ns), key, *searchable)
            }),
            AdminCmd::DecryptProperty {
                property,
                realm,
                ns,
                force,
            } => self.column_statement(cx, word, Realm(*realm), Namespace(*ns), |cx, _| {
                self.decrypt_property(cx, property, Realm(*realm), Namespace(*ns), *force)
            }),
            AdminCmd::AuditReads { property, realm, ns, on } => {
                self.may_audit_reads(cx, word, Realm(*realm), Namespace(*ns), *on)?;
                self.administering(Realm(*realm), Namespace(*ns), || {
                    self.audit_reads(cx, word, property, Realm(*realm), Namespace(*ns), *on)
                })
            }
            AdminCmd::EncryptLabelProperty { label, property } => {
                sometimes!("admin.a per-label column was refused by name", true);
                Err(invalid(format!(
                    "ALTER LABEL {label} ENCRYPT {property} is refused: a column encrypted for one label needs change streams scoped by label, which this release does not have. Encrypt the property across the graph with ALTER PROPERTY {property} ON GRAPH r/n ENCRYPT WITH KEY k."
                )))
            }
            AdminCmd::ShowEncrypted { graph } => self.show_encrypted(cx, word, *graph),
            AdminCmd::SetLegalHold { realm } => self.set_legal_hold(cx, word, Realm(*realm)),
            AdminCmd::ReleaseLegalHold { realm } => self.release_legal_hold(cx, word, Realm(*realm)),
            AdminCmd::ShowLegalHolds => self.show_legal_holds(cx, word),
            AdminCmd::EraseSubject { subject, issuer } => self.erase_subject(cx, word, issuer, subject),
        }
    }
}

impl Administration {
    /// Run `f`, administration's work on the graph `(realm, ns)` — a column
    /// statement, an approval of one, a backfill, reseal or shred a boot
    /// resumes — under that graph's administration view (remediation plan
    /// NEW-1's follow-up): its rows and the catalogue's, both read and
    /// written, its keys resolved first as a statement's are. The work
    /// rewrites the graph's values and records how far it got in the
    /// catalogue, a reseal and a shred in the graph's own transaction, and
    /// once the boot completes the store refuses work with no view. Whatever
    /// `f` answered, a refusal under the view refuses the statement: what it
    /// did was built across a read answered as absent, or its keys could not
    /// be had.
    ///
    /// Resolving the keys makes and unwraps them at the graph's tenant's key
    /// manager, so it is reached only by work known to be allowed: a column
    /// statement once its session's right passed (`column_statement`,
    /// `may_audit_reads`), an approval once its approver's did, a job a boot
    /// resumes. And only for a graph this server serves: asked here, before
    /// any key of it is made.
    fn administering<R>(
        &self,
        realm: Realm,
        ns: Namespace,
        f: impl FnOnce() -> Result<R, AdminRefusal>,
    ) -> Result<R, AdminRefusal> {
        if let Some(e) = engram_store::current_key_view().and_then(|v| v.refusal()) {
            return Err(failed_over(realm, format!("administering graph {}/{}", realm.0, ns.0), &e));
        }
        self.graph(realm, ns)?;
        let view = engram_store::MaintenanceView::administration(realm, ns, AUTHZ_NS);
        if let Some(ar) = self.store.at_rest() {
            if let Err(e) = ar.resolve(&view) {
                return Err(failed_over(realm, format!("graph {}/{}'s keys", realm.0, ns.0), &e));
            }
        }
        let r = engram_store::with_key_view(Arc::clone(&view), f);
        match view.refusal() {
            Some(e) => Err(failed_over(realm, format!("administering graph {}/{}", realm.0, ns.0), &e)),
            None => r,
        }
    }

    fn create_role(
        &self,
        cx: &mut AdminContext<'_>,
        word: &'static str,
        name: &str,
        realm: Option<Realm>,
        if_not_exists: bool,
    ) -> Result<QueryResult, AdminRefusal> {
        let p = cx.caller.policy;
        let allowed = p.has_right(AdminRight::ManageRoles) || realm.is_some_and(|r| p.has_right(AdminRight::TenantRoles(r)));
        if !allowed {
            let hint = if p.rights().iter().any(|r| matches!(r, AdminRight::TenantRoles(_))) {
                " — a tenant administrator's roles are confined to its realm: add FOR REALM"
            } else {
                ""
            };
            return Err(deny(cx, word, "roles".into(), format!("this session may not create role {name:?}{hint}")));
        }
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut next = PolicySnapshot::clone(&self.live.load());
        // Before a repeat is answered as done: a statement naming a shredded
        // realm is refused by name, whether or not it would change anything.
        if let Some(r) = realm.filter(|r| next.is_shredded(*r)) {
            return Err(invalid(PolicyError::Shredded(r)));
        }
        if next.role_in(realm, name).is_some() && if_not_exists {
            return Ok(done());
        }
        next.declare_role(name, realm).map_err(invalid)?;
        ddl_on(cx, word, DdlTarget::role(name, realm))?;
        let row = CatalogueRow::Role {
            name: name.into(),
            realm,
        };
        self.commit(vec![self.put(&row)?], next)?;
        Ok(done())
    }

    /// The declared role a statement names by `name` — realm `realm`'s,
    /// when it says `FOR REALM` — among the roles the caller administers;
    /// `None` when it administers none of that name.
    ///
    /// Rights come before existence (remediation plan M15). A session that
    /// administers no roles, or not those of the realm it names, is refused
    /// before anything is looked up; and one that does is answered from the
    /// roles it administers alone, so another realm's role of the name is no
    /// role at all to it, and a refusal says nothing of what that realm has.
    #[allow(clippy::too_many_arguments)]
    fn named_role(
        &self,
        cx: &mut AdminContext<'_>,
        word: &'static str,
        snap: &PolicySnapshot,
        name: &str,
        realm: Option<Realm>,
        verb: &str,
    ) -> Result<Option<RoleKey>, AdminRefusal> {
        let administered = role_realms(cx);
        let may = |r: Option<Realm>| administered.as_ref().is_none_or(|v| r.is_some_and(|r| v.contains(&r)));
        if administered.as_ref().is_some_and(BTreeSet::is_empty) || realm.is_some_and(|r| !may(Some(r))) {
            return Err(deny(cx, word, "roles".into(), format!("this session may not {verb} role {name:?}")));
        }
        let found: Vec<Option<Realm>> = snap
            .roles_named(name)
            .map(|d| d.realm())
            .filter(|r| may(*r) && realm.is_none_or(|want| *r == Some(want)))
            .collect();
        match found.as_slice() {
            [] => Ok(None),
            [one] => Ok(Some((*one, name.to_string()))),
            many => {
                let realms: Vec<String> = many.iter().flatten().map(|r| r.0.to_string()).collect();
                Err(invalid(format!(
                    "roles of realms {} are named {name:?}: say which, with FOR REALM n",
                    realms.join(" and ")
                )))
            }
        }
    }

    fn drop_role(
        &self,
        cx: &mut AdminContext<'_>,
        word: &'static str,
        name: &str,
        if_exists: bool,
        realm: Option<Realm>,
    ) -> Result<QueryResult, AdminRefusal> {
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let current = self.live.load_full();
        let key = self.named_role(cx, word, &current, name, realm, "drop")?;
        if BuiltinRole::parse(name).is_some() {
            return Err(invalid(PolicyError::ReservedName(name.into())));
        }
        let Some(key) = key else {
            return if if_exists {
                Ok(done())
            } else {
                Err(invalid(PolicyError::UnknownRole(name.into())))
            };
        };
        // Filed under the realm whose role it is (remediation plan M32).
        if let Some(r) = key.0 {
            cx.caller.realm = r;
        }
        if self.base.role_in(key.0, name).is_some() {
            return Err(invalid(format!(
                "role {name:?} is declared in the configuration file; remove it there"
            )));
        }
        let mut next = PolicySnapshot::clone(&current);
        next.drop_role_in(key.0, name).map_err(invalid)?;
        ddl_on(cx, word, DdlTarget::role(name, key.0))?;
        // Grants and bindings first, the role last: the catalogue is never
        // left naming a role whose definition went before its grants.
        let mut writes = Vec::new();
        for g in current.grants().iter().filter(|g| current.grant_role(g).ok().as_ref() == Some(&key)) {
            writes.push(self.delete(&CatalogueRow::Grant(g.clone()))?);
        }
        for ((issuer, subject), roles) in current.bindings() {
            if roles.contains(&key) {
                writes.push(self.delete(&CatalogueRow::Binding {
                    issuer: issuer.clone(),
                    subject: subject.clone(),
                    role: name.into(),
                    realm: key.0,
                })?);
            }
        }
        writes.push(self.delete(&CatalogueRow::Role {
            name: name.into(),
            realm: key.0,
        })?);
        self.commit(writes, next)?;
        Ok(done())
    }

    #[allow(clippy::too_many_arguments)]
    fn bind_role(
        &self,
        cx: &mut AdminContext<'_>,
        word: &'static str,
        role: &str,
        realm: Option<Realm>,
        user: &AdminUser,
        grant: bool,
    ) -> Result<QueryResult, AdminRefusal> {
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let current = self.live.load_full();
        let key = match BuiltinRole::parse(role) {
            // Conferred by an account's roles or a token's role key alone: a
            // statement that could make a subject the follower could have it
            // mark the platform's writes applied without applying them.
            Some(BuiltinRole::Follower(_)) => {
                return Err(invalid(format!(
                    "{role:?} is conferred by an account's roles or a token's role key, never by a statement"
                )));
            }
            Some(b) => {
                if !administers_builtin(cx, b) {
                    return Err(deny(cx, word, format!("role {role}"), format!("this session may not bind role {role:?}")));
                }
                let own = b.realm();
                if realm.is_some_and(|r| own != Some(r)) {
                    return Err(invalid(format!("{role:?} is a built-in role, and no realm's to name")));
                }
                (own, role.to_string())
            }
            None => match self.named_role(cx, word, &current, role, realm, "bind")? {
                Some(key) => key,
                None => return Err(invalid(PolicyError::UnknownRole(role.into()))),
            },
        };
        // Filed under the realm whose role it is (remediation plan M32).
        if let Some(r) = key.0 {
            cx.caller.realm = r;
        }
        let issuer = issuer_of(user);
        // Before anything is recorded: the record mints the grantee's entry
        // in the subject table. A revoke is not held to it, so a binding an
        // earlier build made can still be taken back.
        if grant {
            for (what, name) in [("subject", &user.subject), ("issuer", &issuer)] {
                if name.len() > MAX_GRANTEE_BYTES {
                    return Err(invalid(format!(
                        "a grantee's {what} is at most {MAX_GRANTEE_BYTES} bytes, and this one is {}: it is \
                         refused rather than cut, since a cut name is another identity",
                        name.len()
                    )));
                }
            }
        }
        if grant && user.subject.eq_ignore_ascii_case(cx.caller.principal.subject()) {
            sometimes!("admin.an administrator was refused a role for itself", true);
            return Err(deny(
                cx,
                word,
                format!("role {role}"),
                "an administrator does not grant a role to itself: a second administrator does".into(),
            ));
        }
        let row = CatalogueRow::Binding {
            issuer: issuer.clone(),
            subject: user.subject.clone(),
            role: role.into(),
            realm: key.0,
        };
        let mut next = PolicySnapshot::clone(&current);
        if grant {
            // Before a repeat is answered as done, as `bind_in` refuses the
            // binding: a realm shredded is named by no binding again.
            if let Some(r) = key.0.filter(|r| current.is_shredded(*r)) {
                return Err(invalid(PolicyError::Shredded(r)));
            }
            if next.is_bound_in(&issuer, &user.subject, &key) {
                return Ok(done());
            }
            next.bind_in(&issuer, &user.subject, key.0, role).map_err(invalid)?;
        } else {
            if self.base.is_bound_in(&issuer, &user.subject, &key) {
                return Err(invalid(format!(
                    "{issuer}/{} holds {role:?} by the configuration file; remove it there",
                    user.subject
                )));
            }
            if !next.unbind_in(&issuer, &user.subject, key.0, role) {
                return Err(invalid(format!("{issuer}/{} is not bound to {role:?}", user.subject)));
            }
        }
        // A grant to a new identity is refused by name once the realm its
        // record is filed under holds as many in the audit subject table as
        // it may (L-962): the record mints the grantee's entry, and each
        // grant to a fresh subject was an entry kept for good. A revoke names
        // a subject already bound, so an earlier build's binding can still be
        // taken back.
        if grant {
            cx.admits(cx.caller.realm, &issuer, &user.subject).map_err(invalid)?;
        }
        ddl_on(cx, word, DdlTarget::role(role, key.0).grantee(Party::subject(&issuer, &user.subject)))?;
        let write = if grant { self.put(&row)? } else { self.delete(&row)? };
        self.commit(vec![write], next)?;
        Ok(done())
    }

    #[allow(clippy::too_many_arguments)]
    fn grant(
        &self,
        cx: &mut AdminContext<'_>,
        word: &'static str,
        deny_it: bool,
        action: &str,
        resource: &AdminResource,
        role: &str,
        condition: &[engram_cypher::AdminCondition],
        valid_until: Option<&str>,
    ) -> Result<QueryResult, AdminRefusal> {
        let action = Action::from_word(action).ok_or_else(|| invalid(format!("{action:?} is not an action")))?;
        let resource = resource_of(resource);
        let effect = if deny_it { Effect::Deny } else { Effect::Allow };
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let current = self.live.load_full();
        // The right first, so a session without it is refused for want of it
        // and on the record, whatever it asked for.
        self.may_grant(cx, word, &current, action, &resource, role)?;
        // Then a grant this release would store, list and never consult is
        // refused before anything is written: no session could make it work,
        // and a deny nothing reads forbids nothing (H3).
        if let Some(why) = engram_authz::not_enforced(effect, action, resource.kind()) {
            sometimes!("admin.a grant this release does not enforce was refused by name", true);
            return Err(invalid(format!(
                "{} {} on {} is refused: {why}",
                effect.word(),
                action.word(),
                describe(&resource)
            )));
        }
        if let Some(why) = no_such_procedure(&resource) {
            return Err(invalid(format!("{} {} on {} is refused: {why}", effect.word(), action.word(), describe(&resource))));
        }
        // The condition, in the model's closed grammar (decision D16): each
        // session evaluates it against its principal's whole attributes.
        let terms = condition
            .iter()
            .map(|c| match c {
                engram_cypher::AdminCondition::Eq { key, value } => AttrPredicate::Eq(key.clone(), value.clone()),
                engram_cypher::AdminCondition::In { key, values } => {
                    AttrPredicate::In(key.clone(), values.iter().cloned().collect())
                }
            })
            .collect();
        let mut g = Grant::new(role, effect, action, resource)
            .map_err(invalid)?
            .when(terms)
            .map_err(invalid)?
            .granted_by(identity(cx.caller.principal));
        if let Some(until) = valid_until {
            let ms = parse_rfc3339(until)
                .ok_or_else(|| invalid(format!("VALID UNTIL {until:?} is not an RFC 3339 timestamp")))?;
            if ms <= cx.caller.now_ms {
                return Err(invalid(format!("VALID UNTIL {until:?} is not in the future")));
            }
            g = g.valid_until(ms);
        }
        let row = CatalogueRow::Grant(g.clone());
        // Before a repeat is answered as done, as `PolicySnapshot::grant`
        // refuses the grant: a statement naming a shredded realm is refused
        // by name, whether or not it would change anything.
        if let Some(r) = g.resource().realm().filter(|r| current.is_shredded(*r)) {
            return Err(invalid(PolicyError::Shredded(r)));
        }
        if current.grants().iter().any(|x| same_grant(x, &g)) {
            return Ok(done());
        }
        let mut next = PolicySnapshot::clone(&current);
        // Its condition and expiry too, which are as much the grant as its
        // resource: without them a conditioned or time-boxed grant would read
        // on the trail as one for everyone and for good.
        let condition = (!g.condition().is_empty()).then(|| describe_condition(g.condition()));
        let target = DdlTarget::role(role, next.grant_role(&g).ok().and_then(|k| k.0))
            .privilege(Some(effect.word()), action.word(), SchemaName(describe(g.resource())))
            .limited(condition, g.valid_until_ms());
        next.grant(g).map_err(invalid)?;
        ddl_on(cx, word, target)?;
        self.commit(vec![self.put(&row)?], next)?;
        Ok(done())
    }

    /// The right to grant (or revoke) `action` on `resource` to `role`: tenant
    /// data by that tenant's administrator only, to a role of that tenant
    /// only; the server and procedures by `ManageGrants`. A READ of a system
    /// corpus is granted like the server's own resources: the corpus is shared
    /// reference data, not a tenant's, and the grant is what lets a tenant's
    /// role read it (§7). Writing it stays with the system realm's own
    /// administrator.
    ///
    /// The right is asked before the role (remediation plan M15), and a
    /// tenant's data goes to that realm's own role of the name, which is the
    /// only one looked for: whether another realm declared one is not said.
    fn may_grant(
        &self,
        cx: &mut AdminContext<'_>,
        word: &'static str,
        snap: &PolicySnapshot,
        action: Action,
        resource: &Resource,
        role: &str,
    ) -> Result<(), AdminRefusal> {
        let p = cx.caller.policy;
        let shared_read = resource.realm() == Some(SYSTEM_REALM)
            && matches!(action, Action::Read | Action::Traverse | Action::Decrypt | Action::Search);
        match resource.realm() {
            Some(_) if shared_read => {
                if !p.has_right(AdminRight::ManageGrants) {
                    return Err(deny(
                        cx,
                        word,
                        describe(resource),
                        "a read of a shared corpus is granted by a security administrator".into(),
                    ));
                }
            }
            Some(r) => {
                if !p.has_right(AdminRight::TenantGrants(r)) {
                    return Err(deny(
                        cx,
                        word,
                        describe(resource),
                        format!(
                            "tenant data is granted by realm {}'s own administrator, and this session is not it",
                            r.0
                        ),
                    ));
                }
                if snap.role_in(Some(r), role).is_none() {
                    return Err(deny(
                        cx,
                        word,
                        describe(resource),
                        format!(
                            "tenant data is granted only to a role of that tenant: CREATE ROLE {role} FOR REALM {}",
                            r.0
                        ),
                    ));
                }
            }
            None => {
                if !p.has_right(AdminRight::ManageGrants) {
                    return Err(deny(cx, word, describe(resource), "this session may not grant on the server".into()));
                }
            }
        }
        Ok(())
    }

    fn revoke(
        &self,
        cx: &mut AdminContext<'_>,
        word: &'static str,
        deny_only: Option<bool>,
        action: &str,
        resource: &AdminResource,
        role: &str,
    ) -> Result<QueryResult, AdminRefusal> {
        let action = Action::from_word(action).ok_or_else(|| invalid(format!("{action:?} is not an action")))?;
        let resource = resource_of(resource);
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let current = self.live.load_full();
        self.may_grant(cx, word, &current, action, &resource, role)?;
        let effect = deny_only.map(|d| if d { Effect::Deny } else { Effect::Allow });
        let mut base = self.base.clone();
        if !base.revoke_matching(role, effect, action, &resource).is_empty() {
            return Err(invalid(format!(
                "{} {} to {role:?} is granted by the configuration file; remove it there",
                action.word(),
                describe(&resource)
            )));
        }
        let mut next = PolicySnapshot::clone(&current);
        let removed = next.revoke_matching(role, effect, action, &resource);
        if removed.is_empty() {
            return Err(invalid(format!(
                "nothing grants {} on {} to {role:?}",
                action.word(),
                describe(&resource)
            )));
        }
        let role_realm = removed.first().and_then(|g| current.grant_role(g).ok()).and_then(|k| k.0);
        let target = DdlTarget::role(role, role_realm).privilege(
            effect.map(Effect::word),
            action.word(),
            SchemaName(describe(&resource)),
        );
        ddl_on(cx, word, target)?;
        let writes = removed
            .into_iter()
            .map(|g| self.delete(&CatalogueRow::Grant(g)))
            .collect::<Result<Vec<_>, _>>()?;
        self.commit(writes, next)?;
        Ok(done())
    }

    fn show_roles(&self, cx: &mut AdminContext<'_>, word: &'static str) -> Result<QueryResult, AdminRefusal> {
        let visible = match visible_realms(cx) {
            Some(v) if v.is_empty() && !cx.caller.policy.has_right(AdminRight::ManageRoles) => {
                return Err(deny(cx, word, "roles".into(), "this session may not list roles".into()));
            }
            Some(_) if cx.caller.policy.has_right(AdminRight::ManageRoles) => None,
            v => v,
        };
        listed(cx, word)?;
        let snap = self.live.load();
        let mut rows = Vec::new();
        for b in [
            BuiltinRole::ServerAdmin,
            BuiltinRole::SecurityAdmin,
            BuiltinRole::KeyAdmin,
            BuiltinRole::Auditor,
        ] {
            rows.push(vec![text(b.name()), Value::Null, Value::Bool(true)]);
        }
        for def in snap.roles() {
            let shown = match (&visible, def.realm()) {
                (None, _) => true,
                (Some(v), Some(r)) => v.contains(&r),
                (Some(_), None) => false,
            };
            if shown {
                rows.push(vec![
                    text(def.name()),
                    def.realm().map_or(Value::Null, |r| Value::Int(i64::from(r.0))),
                    Value::Bool(false),
                ]);
            }
        }
        Ok(table(&["role", "realm", "builtin"], rows))
    }

    fn show_privileges(
        &self,
        cx: &mut AdminContext<'_>,
        word: &'static str,
        on: Option<&AdminResource>,
        role: Option<&str>,
        user: Option<&AdminUser>,
    ) -> Result<QueryResult, AdminRefusal> {
        let visible = visible_realms(cx);
        if visible.as_ref().is_some_and(Vec::is_empty) {
            return Err(deny(cx, word, "privileges".into(), "this session may not list privileges".into()));
        }
        let on = on.map(resource_of);
        if let (Some(v), Some(r)) = (&visible, on.as_ref().and_then(Resource::realm)) {
            if !v.contains(&r) {
                return Err(deny(
                    cx,
                    word,
                    on.as_ref().map(describe).unwrap_or_default(),
                    format!("this session may not review realm {}", r.0),
                ));
            }
        }
        listed(cx, word)?;
        let snap = self.live.load();
        // What the identity holds: its bindings, and what its account or its
        // certificate binding gives it by name.
        let conferrers = &self.options.conferrers;
        let roles_of_user = user.map(|u| {
            let issuer = issuer_of(u);
            let mut keys: BTreeSet<RoleKey> = snap
                .bindings()
                .filter(|((i, s), _)| *i == issuer && *s == u.subject)
                .flat_map(|(_, roles)| roles.iter().cloned())
                .collect();
            let holders = match issuer.as_str() {
                "local" => conferrers.accounts.as_slice(),
                "cert" => conferrers.certificates.as_slice(),
                _ => &[],
            };
            for h in holders.iter().filter(|h| h.subject == u.subject) {
                keys.extend(holder_keys(&snap, h));
            }
            keys
        });
        let mut rows = Vec::new();
        for g in snap.grants() {
            if let Some(v) = &visible {
                if !g.resource().realm().is_some_and(|r| v.contains(&r)) {
                    continue;
                }
            }
            if let Some(res) = &on {
                if !(g.resource().covers(res) || res.covers(g.resource())) {
                    continue;
                }
            }
            if role.is_some_and(|r| g.role() != r) {
                continue;
            }
            let key = snap.grant_role(g).ok();
            if roles_of_user.as_ref().is_some_and(|rs| !key.as_ref().is_some_and(|k| rs.contains(k))) {
                continue;
            }
            // Who the grant reaches (M14). A binding of a realm's role holds
            // only in that realm; one of a role of the whole server holds in
            // every realm, so of a grant of one realm's data it names only
            // the identities that can belong to that realm.
            let within = member_realm(g);
            let reached = |(i, s): &(String, String), k: &RoleKey| {
                k.0.is_some() || within.is_none_or(|r| may_belong(&snap, conferrers, i, s, r))
            };
            let subjects: Vec<Value> = snap
                .bindings()
                .filter(|(who, roles)| key.as_ref().is_some_and(|k| roles.contains(k) && reached(who, k)))
                .map(|((i, s), _)| text(format!("{i}/{s}")))
                .collect();
            let conferred: Vec<Value> = key
                .as_ref()
                .map(|k| conferrals(&snap, conferrers, k, within))
                .unwrap_or_default()
                .into_iter()
                .map(text)
                .collect();
            rows.push(vec![
                text(g.role()),
                text(match g.effect() {
                    Effect::Allow => "GRANTED",
                    Effect::Deny => "DENIED",
                }),
                text(g.action().word()),
                text(describe(g.resource())),
                g.valid_until_ms().map_or(Value::Null, |u| text(format_rfc3339(u))),
                text(g.provenance()),
                Value::List(subjects.into()),
                // A row the catalogue held before this release refused its
                // kind: listed, so the review sees it, and said to forbid or
                // grant nothing, so the review does not trust it — and no
                // check a session makes consults it, so that is so.
                text(if g.unenforced().is_some() { "not enforced" } else { "enforced" }),
                if g.condition().is_empty() { Value::Null } else { text(describe_condition(g.condition())) },
                // What else confers the role, each marked with its source: an
                // account, a certificate binding or a token (M14).
                Value::List(conferred.into()),
            ]);
        }
        Ok(table(
            &[
                "role",
                "access",
                "action",
                "resource",
                "valid_until",
                "granted_by",
                "subjects",
                "enforcement",
                "condition",
                "conferred_by",
            ],
            rows,
        ))
    }

    /// `CREATE NAMESPACE n AS SYSTEM | AS OVERLAY FOR REALM r`: the registry
    /// serves it from now on, and from every boot after — the row is written
    /// before the registry is extended, so a crash between the two leaves a
    /// row the next boot replays, never a namespace served and forgotten. An
    /// overlay for a realm not served before is a tenant more for the realm
    /// shares to divide the server between ([`crate::Served::store`]).
    fn create_namespace(
        &self,
        cx: &mut AdminContext<'_>,
        word: &'static str,
        ns: u32,
        owner: Option<u32>,
    ) -> Result<QueryResult, AdminRefusal> {
        let on = format!("{}/{ns}", owner.unwrap_or(SYSTEM_REALM.0));
        if !cx.caller.policy.has_right(AdminRight::ManageNamespaces) {
            return Err(deny(cx, word, on, "this session may not declare namespaces".into()));
        }
        let namespace = Namespace(ns);
        if namespace == AUTHZ_NS || namespace == engram_audit::AUDIT_NS || ns >= 0xFFFF_FF00 {
            return Err(invalid(format!("namespace {ns} is reserved for the server's own use")));
        }
        let role = match owner {
            None => NamespaceRole::System,
            Some(r) if reserved_realm(Realm(r)) => {
                return Err(invalid(format!(
                    "realm {r} is the server's own; an overlay belongs to a tenant's realm"
                )));
            }
            Some(r) => NamespaceRole::TenantOverlay(Realm(r)),
        };
        // The checks below read the policy under the lock this declaration
        // commits under: the one a namespace's drop and a realm's shred are
        // published under, and `DROP REALM` deletes the realm's declarations
        // under. Read before it, a drop landing between the read and the
        // commit would leave this declaration behind, declared at every start.
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        // A dropped namespace's number is retired (remediation plan NEW-3):
        // declared again it would be served with no key it could ever have.
        let realm = owner.map_or(SYSTEM_REALM, Realm);
        if self.live.load().is_dropped(realm, namespace) {
            return Err(invalid(format!(
                "namespace {ns} of realm {} was dropped, and its number is not used again",
                realm.0
            )));
        }
        // And so is a shredded realm's, by DESTROY KEYS or DROP REALM: no key
        // is ever made for it again, so a namespace declared for it could
        // hold nothing.
        if owner.is_some() && self.live.load().is_shredded(realm) {
            sometimes!("admin.a namespace declared for a shredded realm was refused", true);
            return Err(invalid(format!(
                "realm {} is shredded, and no namespace is declared for it again",
                realm.0
            )));
        }
        let next = self.registry.load().extended(namespace, role).map_err(|e| match e {
            OverlayError::AlreadyDeclared(n) => invalid(format!("namespace {n} is already declared")),
            other => invalid(other),
        })?;
        ddl_on(cx, word, DdlTarget::graph(realm, namespace))?;
        let row = CatalogueRow::Namespace {
            ns: namespace,
            owner: owner.map(Realm),
        };
        self.commit(vec![self.put(&row)?], PolicySnapshot::clone(&self.live.load()))?;
        self.registry.store(Arc::new(next));
        sometimes!("admin.a namespace was declared by statement", true);
        Ok(done())
    }

    /// `SHOW NAMESPACES`: every coordinate the server declares, its role,
    /// and its state. A declaration outlives its namespace's drop and its
    /// realm's shred — the number stays retired, and the registry only grows
    /// while the server runs — so a coordinate the server refuses is listed
    /// `dropped` or `shredded`, never as one it serves.
    fn show_namespaces(&self, cx: &mut AdminContext<'_>, word: &'static str) -> Result<QueryResult, AdminRefusal> {
        let p = &cx.caller.policy;
        if !(p.has_right(AdminRight::ManageNamespaces) || p.has_right(AdminRight::ShowPrivileges)) {
            return Err(deny(cx, word, "namespaces".into(), "this session may not list namespaces".into()));
        }
        listed(cx, word)?;
        let live = self.live.load();
        let rows = self
            .registry
            .load()
            .coordinates()
            .into_iter()
            .filter(|(_, n, _)| *n != AUTHZ_NS && *n != engram_audit::AUDIT_NS)
            .map(|(r, n, role)| {
                let state = if live.is_shredded(r) {
                    "shredded"
                } else if live.is_dropped(r, n) {
                    "dropped"
                } else {
                    "live"
                };
                vec![
                    Value::Int(i64::from(r.0)),
                    Value::Int(i64::from(n.0)),
                    Value::Str(match role {
                        NamespaceRole::System => "system".into(),
                        NamespaceRole::TenantOverlay(_) => "tenant".into(),
                    }),
                    text(state),
                ]
            })
            .collect();
        Ok(QueryResult {
            columns: vec!["realm".into(), "namespace".into(), "role".into(), "state".into()],
            rows,
        })
    }

    fn revoke_sessions(
        &self,
        cx: &mut AdminContext<'_>,
        word: &'static str,
        user: &AdminUser,
    ) -> Result<QueryResult, AdminRefusal> {
        if !cx.caller.policy.has_right(AdminRight::RevokeSubjects) {
            return Err(deny(cx, word, "sessions".into(), "this session may not revoke sessions".into()));
        }
        let issuer = issuer_of(user);
        let now = cx.caller.now_ms;
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut next = PolicySnapshot::clone(&self.live.load());
        next.revoke_sessions(&issuer, &user.subject, now);
        record(cx, AuditEvent::privileged("revoke sessions"))?;
        let row = CatalogueRow::Revocation {
            issuer,
            subject: user.subject.clone(),
            at_ms: now,
        };
        self.commit(vec![self.put(&row)?], next)?;
        sometimes!("admin.a subject's sessions were revoked", true);
        Ok(done())
    }

    /// `BIND ORG` and `UNBIND ORG`. A binding decides which realm every
    /// member of an organisation reads, and for an organisation the operator
    /// lists, where its server administrators' tokens land, so it waits for a
    /// second security administrator (remediation plan M13). So does an
    /// unbinding that moves the organisation: an issuer's own binding wins
    /// over the one for every issuer, and taking it away puts that issuer's
    /// tokens in the other's realm. An unbinding that leaves the organisation
    /// in no realm, or in the one it is in, only takes access away, and runs
    /// at once.
    fn bind_org(
        &self,
        cx: &mut AdminContext<'_>,
        word: &'static str,
        org: &str,
        issuer: Option<&str>,
        realm: Option<Realm>,
    ) -> Result<QueryResult, AdminRefusal> {
        if !cx.caller.policy.has_right(AdminRight::ManageOrgBindings) {
            return Err(deny(cx, word, "organisations".into(), "this session may not bind organisations".into()));
        }
        let issuer = issuer.unwrap_or("").to_string();
        let Some(r) = realm else {
            let current = self.live.load_full();
            let mut after = PolicySnapshot::clone(&current);
            if !after.unbind_org(&issuer, org) {
                return Err(invalid(format!("organisation {org:?} is not bound")));
            }
            match moved_by_unbinding(&current, &after, &issuer, org) {
                Some(to) if self.options.dual_control => {
                    return self.request(
                        cx,
                        RequestOp::UnbindOrg {
                            issuer,
                            org: org.into(),
                            realm: to,
                        },
                        "request UNBIND ORG",
                    );
                }
                to => {
                    ddl_on(cx, word, DdlTarget::organisation(org, &issuer, None))?;
                    self.execute_unbind_org(&issuer, org, to, None)?;
                    return Ok(done());
                }
            }
        };
        // A binding naming no issuer would hold for the organisation id from
        // every issuer the server trusts, so any of them could put members
        // of its own in the realm (remediation plan L2). Refused before any
        // request is made. An unbinding may still name none, to take away a
        // binding an earlier release made for every issuer.
        if issuer.is_empty() {
            return Err(invalid(issuer_required(org)));
        }
        if reserved_realm(r) {
            return Err(invalid(format!("realm {} is the server's own", r.0)));
        }
        let current = self.live.load_full();
        if current.is_shredded(r) {
            return Err(invalid(PolicyError::Shredded(r)));
        }
        let bound_already = current.orgs().any(|((i, o), at)| *i == issuer && o == org && *at == r);
        if bound_already {
            return Ok(done());
        }
        if !self.options.dual_control {
            ddl_on(cx, word, DdlTarget::organisation(org, &issuer, Some(r)))?;
            self.execute_bind_org(&issuer, org, r, None)?;
            return Ok(done());
        }
        self.request(
            cx,
            RequestOp::BindOrg {
                issuer,
                org: org.into(),
                realm: r,
            },
            "request BIND ORG",
        )
    }

    /// Bind `org` of `issuer` to `realm`, on the record already — and
    /// delete the request an approval `settles` in the same commit: bound and
    /// settled together, or neither, so no second approval of it binds the
    /// organisation again after a later `UNBIND ORG`.
    fn execute_bind_org(&self, issuer: &str, org: &str, realm: Realm, settles: Option<&PendingRequest>) -> Result<(), AdminRefusal> {
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut next = PolicySnapshot::clone(&self.live.load());
        next.bind_org(issuer, org, realm).map_err(invalid)?;
        let row = CatalogueRow::Org {
            issuer: issuer.into(),
            org: org.into(),
            realm,
        };
        let mut writes = vec![self.put(&row)?];
        if let Some(req) = settles {
            writes.push(self.delete(&CatalogueRow::Request(req.clone()))?);
        }
        self.commit(writes, next)?;
        if let Some(req) = settles {
            self.requests.lock().unwrap_or_else(|e| e.into_inner()).remove(&req.id);
        }
        sometimes!("admin.an organisation was bound to a realm", true);
        Ok(())
    }

    /// Take away `org`'s binding for `issuer`, on the record already, where
    /// it was decided that the unbinding moves the organisation to `moves_to`
    /// — or to no other realm. A binding made since that would move it
    /// elsewhere is not moved on that decision: it is refused, to be asked
    /// again. The request an approval `settles` is deleted in the same
    /// commit, as `BIND ORG`'s is.
    fn execute_unbind_org(
        &self,
        issuer: &str,
        org: &str,
        moves_to: Option<Realm>,
        settles: Option<&PendingRequest>,
    ) -> Result<(), AdminRefusal> {
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let current = self.live.load_full();
        let mut next = PolicySnapshot::clone(&current);
        if !next.unbind_org(issuer, org) {
            return Err(invalid(format!("organisation {org:?} is not bound")));
        }
        if let Some(to) = moved_by_unbinding(&current, &next, issuer, org).filter(|to| Some(*to) != moves_to) {
            if self.options.dual_control {
                return Err(invalid(format!(
                    "unbinding organisation {org:?} would now move its members to realm {}, which is not \
                     what was decided: run UNBIND ORG again",
                    to.0
                )));
            }
        }
        let row = CatalogueRow::Org {
            issuer: issuer.into(),
            org: org.into(),
            realm: Realm(0),
        };
        let mut writes = vec![self.delete(&row)?];
        if let Some(req) = settles {
            writes.push(self.delete(&CatalogueRow::Request(req.clone()))?);
        }
        self.commit(writes, next)?;
        if let Some(req) = settles {
            self.requests.lock().unwrap_or_else(|e| e.into_inner()).remove(&req.id);
        }
        Ok(())
    }

    fn rotate(&self, cx: &mut AdminContext<'_>, word: &'static str, realm: Realm) -> Result<QueryResult, AdminRefusal> {
        if !cx.caller.policy.has_right(AdminRight::ManageKeys) {
            return Err(deny(cx, word, format!("realm {}", realm.0), "this session may not rotate keys".into()));
        }
        let Some(ar) = self.store.at_rest() else {
            return Err(invalid("this server does not encrypt at rest, so it holds no tenant key to rotate"));
        };
        if self.live.load().is_shredded(realm) {
            return Err(invalid(PolicyError::Shredded(realm)));
        }
        ddl_on(cx, word, DdlTarget::realm(realm))?;
        let epoch = ar.rotate(realm).map_err(|e| failed_over(realm, "the rotation", &e))?;
        // The rotation is on the record already; this adds the generation
        // it reached, and the reply waits for it.
        let _ = cx.record_for_reply(AuditEvent::key("rotate", realm, epoch.0));
        counted!("admin.keys rotated by statement");
        Ok(table(&["realm", "epoch"], vec![vec![Value::Int(i64::from(realm.0)), Value::Int(i64::from(epoch.0))]]))
    }

    fn destroy(&self, cx: &mut AdminContext<'_>, word: &'static str, realm: Realm) -> Result<QueryResult, AdminRefusal> {
        if !cx.caller.policy.has_right(AdminRight::ManageKeys) {
            return Err(deny(cx, word, format!("realm {}", realm.0), "this session may not destroy keys".into()));
        }
        if reserved_realm(realm) {
            return Err(invalid(format!(
                "realm {} holds the server's own keys — the security catalogue, the audit trail, \
                 bookmarks — and is never shredded",
                realm.0
            )));
        }
        let Some(ar) = self.store.at_rest() else {
            return Err(invalid("this server does not encrypt at rest, so it holds no tenant key to destroy"));
        };
        if self.live.load().is_shredded(realm) {
            return Err(invalid(PolicyError::Shredded(realm)));
        }
        if ar.ring().current_epoch(realm).is_err() {
            return Err(invalid(format!("realm {} has no key to destroy", realm.0)));
        }
        if !self.options.dual_control {
            // The statement, then the destruction, as `DROP NAMESPACE` run
            // alone records them.
            ddl_on(cx, word, DdlTarget::realm(realm))?;
            record(cx, AuditEvent::key("destroy", realm, 0))?;
            let n = self.shred(realm)?;
            return Ok(table(
                &["realm", "keys_destroyed"],
                vec![vec![Value::Int(i64::from(realm.0)), Value::Int(n as i64)]],
            ));
        }
        self.request(cx, RequestOp::DestroyKeys(realm), "request DESTROY KEYS")
    }

    /// `DROP NAMESPACE n FOR REALM r` (remediation plan NEW-3): one
    /// namespace's crypto-shred, a key administrator's, and under dual
    /// control a request a second one approves, as `DESTROY KEYS` is.
    fn drop_namespace(
        &self,
        cx: &mut AdminContext<'_>,
        word: &'static str,
        realm: Realm,
        ns: Namespace,
    ) -> Result<QueryResult, AdminRefusal> {
        let graph = format!("namespace {} of realm {}", ns.0, realm.0);
        if !cx.caller.policy.has_right(AdminRight::ManageKeys) {
            return Err(deny(cx, word, graph, "this session may not drop a namespace".into()));
        }
        if reserved_realm(realm) {
            return Err(invalid(format!(
                "realm {} holds the server's own keys — the security catalogue, the audit trail, \
                 bookmarks, the shared corpora — and none of its namespaces is ever shredded",
                realm.0
            )));
        }
        let Some(ar) = self.store.at_rest() else {
            return Err(invalid(
                "this server does not encrypt at rest, so a namespace holds no key of its own to destroy",
            ));
        };
        let live = self.live.load();
        if live.is_shredded(realm) {
            return Err(invalid(PolicyError::Shredded(realm)));
        }
        if live.is_dropped(realm, ns) || ar.ring().is_namespace_dropped(realm, ns).unwrap_or(false) {
            return Err(invalid(format!("{graph} was dropped already")));
        }
        // Only a namespace the server serves or holds a key for: a namespace
        // dropped is retired for good, and a mistyped number must not retire
        // one nobody meant.
        let keyed = ar.ring().namespace_keyed(realm, ns).unwrap_or(false);
        if !self.registry.load().serves(realm, ns) && !keyed {
            return Err(invalid(format!("{graph} is not served by this server and holds no key")));
        }
        drop(live);
        if !self.options.dual_control {
            ddl_on(cx, word, DdlTarget::graph(realm, ns))?;
            record(cx, AuditEvent::namespace_key("drop namespace", realm, ns, 0))?;
            let n = self.shred_namespace(realm, ns, cx.caller.now_ms)?;
            return Ok(table(
                &["realm", "namespace", "keys_destroyed"],
                vec![vec![Value::Int(i64::from(realm.0)), Value::Int(i64::from(ns.0)), Value::Int(n as i64)]],
            ));
        }
        self.request(cx, RequestOp::DropNamespace { realm, ns }, "request DROP NAMESPACE")
    }

    /// Destroy namespace `ns` of `realm`'s keys — its own, and every
    /// generation of its graph's column keys in the same record — mark it
    /// dropped in the policy, and let go of its graph, its files and its
    /// rows. Returns how many keys were destroyed.
    ///
    /// A column key's generations are the ones the key holds and the ones a
    /// reseal of it names: a reseal that has taken its old generations out
    /// of the key and not yet destroyed them — a stop, or a key table that
    /// failed, between the two — leaves them live and named by the reseal
    /// alone, and the drop forgets the reseal. Left out of the record, they
    /// would never be destroyed, and every older copy of the graph's
    /// encrypted values under them would open (the R3 review of NEW-3).
    ///
    /// As [`Administration::shred`]: the key ring records the destruction
    /// before it destroys anything (remediation plan NEW-8), and from that
    /// record on the namespace opens nothing — so the policy takes the drop,
    /// and the graph goes, whenever the ring holds it recorded, and an error
    /// after the record says what is left and that the next start finishes
    /// it.
    ///
    /// The record names the generations the catalogue held when the drop
    /// read it, outside the lock every column statement commits under. A
    /// `CREATE` or `ROTATE COLUMN KEY`, or a reseal's new generation, that
    /// commits after that read and before the drop takes the lock is not in
    /// the record: so under the lock, where the drop is published, what the
    /// graph's catalogue names then and the record did not is destroyed too
    /// — and from there every such statement refuses the namespace by name.
    /// Left live until the next start, every older copy of the graph's
    /// values under it would open meanwhile (the R3 review of NEW-3).
    ///
    /// Then, under the same lock, the graph's column catalogue is deleted —
    /// its column keys, encrypted properties and reseals — once every
    /// generation it names is destroyed: the graph is never served again,
    /// and its properties would otherwise be listed `SHREDDED` for good. A
    /// generation the ring does not hold destroyed keeps the rows, which
    /// the next start destroys it by and then deletes.
    fn shred_namespace(&self, realm: Realm, ns: Namespace, now_ms: u64) -> Result<usize, AdminRefusal> {
        let ar = self
            .store
            .at_rest()
            .ok_or_else(|| invalid("this server does not encrypt at rest"))?;
        let (columns, generations) = self
            .live
            .load()
            .columns_of(realm, ns)
            .map(|g| {
                let names: BTreeSet<String> = g.keys.keys().chain(g.reseals.keys()).cloned().collect();
                (names, columns::every_generation(g))
            })
            .unwrap_or_default();
        let also: Vec<engram_crypto::KeyId> = generations.iter().map(|g| columns::column_key(realm, ns, *g)).collect();
        let outcome = ar.drop_namespace(realm, ns, &also);
        if let Err(e) = &outcome {
            if !ar.ring().is_namespace_dropped(realm, ns).unwrap_or(false) {
                return Err(failed_over(realm, format!("the drop of namespace {} of realm {}", ns.0, realm.0), e));
            }
        }
        let (late, destroyed, forgotten) = {
            let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
            let mut next = PolicySnapshot::clone(&self.live.load());
            // What the graph's catalogue names now: a column statement that
            // committed after the read above, and before this lock, is in it.
            let (now, named) = next
                .columns_of(realm, ns)
                .map(|g| {
                    let names: BTreeSet<String> = g.keys.keys().chain(g.reseals.keys()).cloned().collect();
                    (names, columns::every_generation(g))
                })
                .unwrap_or_default();
            // Its rows as they stand, before the drop marks them: what goes
            // once every generation they name is destroyed.
            let rows = next
                .columns_of(realm, ns)
                .map(|g| columns::column_rows(realm, ns, g))
                .unwrap_or_default();
            next.drop_namespace(realm, ns);
            for name in columns.union(&now) {
                next.drop_column_key(realm, ns, name);
            }
            // Served no more: not one of the tenants the server divides
            // itself between from here.
            self.registry.retire(&next);
            self.live.store(Arc::new(next));
            // Kept unless the table says it is destroyed: one the table does
            // not answer for is destroyed with the rest, and its failure is
            // the drop's, not a success that leaves it live.
            let late: Vec<engram_crypto::KeyEpoch> = named
                .into_iter()
                .filter(|g| !generations.contains(g))
                .map(engram_crypto::KeyEpoch)
                .filter(|e| !matches!(ar.ring().is_destroyed(columns::column_key(realm, ns, e.0)), Ok(true)))
                .collect();
            let destroyed = if late.is_empty() {
                Ok(())
            } else {
                sometimes!("admin.a column key generation made while its namespace was dropped was destroyed with it", true);
                counted!("admin.column key generations made while their namespace was dropped destroyed with it", late.len() as u64);
                let late: Vec<engram_crypto::KeyId> = late.iter().map(|e| columns::column_key(realm, ns, e.0)).collect();
                ar.ring().destroy_ids(&late, now_ms)
            };
            // The graph's column catalogue goes with it: kept, its properties
            // would list SHREDDED for good. It stays while a generation it
            // names is not destroyed, for the next start to destroy it by.
            let forgotten = if rows.is_empty() { Ok(true) } else { self.forget_dropped_columns(realm, ns, &rows) };
            (late.len(), destroyed, forgotten)
        };
        (self.evict)(Gone::Namespace(realm, ns));
        counted!("admin.namespaces dropped");
        let n = outcome.and(destroyed).map(|()| 1 + also.len() + late).map_err(|e| {
            failed_saying(realm, &e, |e| {
                format!(
                    "namespace {} of realm {} is dropped — its keys' destruction is recorded and nothing of it \
                     opens — but finishing it stopped: {e}. The next start finishes it",
                    ns.0, realm.0
                )
            })
        })?;
        forgotten.map(|_| n).map_err(|r| {
            let refusal = failed(format!(
                "namespace {} of realm {} is dropped and its keys are destroyed, but deleting its graph's column \
                 catalogue stopped: {}. The next start finishes it",
                ns.0, realm.0, r.message
            ));
            match r.custodian() {
                Some((at, cause)) => refusal.with_keys_unavailable(at, cause),
                None => refusal,
            }
        })
    }

    /// Record `op` as a pending request, on the record first — a record
    /// naming what it asks, as `SHOW REQUESTS` lists it.
    ///
    /// A request for the change back after a failed change of a realm's keys
    /// ([`Administration::changes_back`]; L-1793) withdraws the request of
    /// the change that failed, on the record and in the same commit. That
    /// request stays pending once its change fails — approved again, it runs
    /// the change again, which finishes it — and a realm's keys change hands
    /// one request at a time, so the change back, which the failure's refusal
    /// names, would otherwise be refused until it lapsed, the realm refused
    /// meanwhile. Withdrawn, it changes nothing: approving it again is the
    /// other way out, closed once the change back is asked for. Every write
    /// is built before anything goes on the record, and a step that fails
    /// once the withdrawal is on it — a record the trail does not take, this
    /// request's own included, or the commit — leaves the request listed,
    /// and puts that on the record after the withdrawal's
    /// ([`withdrawals_not_made`]; L-1946).
    fn request(&self, cx: &mut AdminContext<'_>, op: RequestOp, what: &'static str) -> Result<QueryResult, AdminRefusal> {
        // Taken before `lock`, as an approval takes it, when a request of the
        // realm's keys is listed that this one may withdraw: the approval of
        // that request runs wholly before the withdrawal, or not at all.
        let _approving = key_custody(&op)
            .filter(|realm| self.custody_listed(*realm))
            .map(|realm| self.approving.hold(realm));
        // A request to change who holds the realm's keys waits out a change
        // of them under way, taking the realm after `approving` and before
        // `lock` as a change does: so it is filed before a `BIND` run at
        // once checks that none is pending
        // ([`Administration::no_custody_pending`]), or once that `BIND` is
        // made, never while it rewraps the realm's keys outside `lock`, to
        // be left listed behind it, asked of the keys as they were.
        let _custody = key_custody(&op).map(|realm| self.changing_custody(realm));
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let now = cx.caller.now_ms;
        // Asked of the key ring under the hold: no approval moves the realm's
        // keys meanwhile.
        let changes_back = self.changes_back(&op);
        let mut withdrawn: Vec<PendingRequest> = Vec::new();
        {
            let pending = self.requests.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(r) = pending.values().find(|r| r.op == op && !r.expired(now)) {
                return Err(invalid(format!("{} is already requested, as {}", op.describe(), r.id)));
            }
            // One change of who holds a realm's keys at a time (remediation
            // plan M11): an unbind and a move to another key, both pending,
            // would each run when approved, and the last approved would win.
            // The change back takes the place of the one pending instead.
            if let Some(realm) = key_custody(&op) {
                let mut listed = pending
                    .values()
                    .filter(|r| key_custody(&r.op) == Some(realm) && !r.expired(now));
                if changes_back {
                    withdrawn = listed.cloned().collect();
                } else if let Some(r) = listed.next() {
                    counted!("admin.a second key-custody request for a realm was refused");
                    return Err(invalid(format!(
                        "{} is refused: {} is pending for realm {}, as {}, and a realm's keys change hands one \
                         request at a time — approve it, or let it expire, first",
                        op.describe(),
                        r.op.describe(),
                        realm.0,
                        r.id
                    )));
                }
            }
        }
        let mut raw = [0u8; 6];
        engram_crypto::KeyRng::fill(&engram_crypto::SystemKeyRng::new(), &mut raw)
            .map_err(|_| failed("the request id: the random generator is unavailable".into()))?;
        let id = raw.iter().fold(String::from("r-"), |mut s, b| {
            s.push_str(&format!("{b:02x}"));
            s
        });
        let req = PendingRequest {
            id: id.clone(),
            op,
            requester: (cx.caller.principal.issuer().into(), cx.caller.principal.subject().into()),
            created_ms: now,
            expires_ms: now.saturating_add(self.options.request_window_ms),
        };
        // Requests that lapsed unapproved, and approved ones whose operation
        // ran and whose row could not be deleted then, leave the catalogue in
        // this one's commit: approved by nobody and listed by nobody, or
        // settled already, each would otherwise stay for good.
        let gone: Vec<PendingRequest> = {
            let pending = self.requests.lock().unwrap_or_else(|e| e.into_inner());
            let ran = self.ran.lock().unwrap_or_else(|e| e.into_inner());
            pending
                .values()
                .filter(|r| r.expired(now) || ran.contains(&r.id))
                .cloned()
                .collect()
        };
        // One whose operation ran is settled with those, not withdrawn.
        withdrawn.retain(|w| !gone.iter().any(|g| g.id == w.id));
        // Every write is built before anything goes on the record: a row
        // whose key could not be made, refused once a withdrawal was on the
        // record, left it standing alone there as one made (L-1946).
        let row = CatalogueRow::Request(req.clone());
        let mut writes = Vec::with_capacity(gone.len() + withdrawn.len() + 1);
        for r in gone.iter().chain(&withdrawn) {
            writes.push(self.delete(&CatalogueRow::Request(r.clone()))?);
        }
        writes.push(self.put(&row)?);
        let next = PolicySnapshot::clone(&self.live.load());
        // Once a withdrawal is on the record, whatever fails — a record the
        // trail does not take, this request's own among them, or the commit
        // — leaves the failed change's request listed, and its withdrawal's
        // record stood as one made: that it was not made follows it.
        let mut recorded = 0;
        let made = withdrawn
            .iter()
            .try_for_each(|r| {
                record(cx, AuditEvent::privileged_on(custody_withdrawal(&r.op), SchemaName(r.op.recorded())))?;
                recorded += 1;
                Ok(())
            })
            .and_then(|()| record(cx, AuditEvent::privileged_on(what, SchemaName(req.op.recorded()))))
            .and_then(|()| self.commit(writes, next));
        if let Err(mut e) = made {
            let unrecorded = withdrawals_not_made(cx, &withdrawn[..recorded], &e);
            e.message.push_str(unrecorded);
            return Err(e);
        }
        {
            let mut pending = self.requests.lock().unwrap_or_else(|e| e.into_inner());
            let mut ran = self.ran.lock().unwrap_or_else(|e| e.into_inner());
            for r in gone.iter().chain(&withdrawn) {
                pending.remove(&r.id);
                ran.remove(&r.id);
            }
            pending.insert(id.clone(), req.clone());
        }
        let lapsed = gone.iter().filter(|r| r.expired(now)).count();
        if lapsed > 0 {
            counted!("admin.lapsed requests removed from the catalogue", lapsed as u64);
        }
        if !withdrawn.is_empty() {
            counted!(
                "admin.requests of a failed change of a realm's keys withdrawn by a request for the change back",
                withdrawn.len() as u64
            );
        }
        sometimes!("admin.an irreversible operation waited for a second principal", true);
        Ok(table(
            &["request", "status", "expires_at"],
            vec![vec![text(id), text("pending"), text(format_rfc3339(req.expires_ms))]],
        ))
    }

    fn approve(&self, cx: &mut AdminContext<'_>, word: &'static str, id: &str) -> Result<QueryResult, AdminRefusal> {
        let pending = || {
            self.requests
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(id)
                .cloned()
                .ok_or_else(|| invalid(format!("no request {id:?} is pending")))
        };
        // From reading the request to removing it, one approval at a time in
        // the realm it acts in (remediation plan L5; L-1710): two approvals
        // of one request arriving together would otherwise each find it
        // pending and each run it. Read again once held: an approval of it
        // that held the realm first may have settled it.
        let _approving = self.approving.hold(pending()?.op.realm());
        let req = pending()?;
        // Filed under the realm the request acts in (remediation plan M32).
        cx.caller.realm = req.op.realm();
        if !req.op.rights().into_iter().any(|r| cx.caller.policy.has_right(r)) {
            return Err(deny(cx, word, format!("request {id}"), format!("this session may not approve {}", req.op.recorded())));
        }
        if let Err(e) = req.check_approver(cx.caller.principal, cx.caller.now_ms) {
            if e == engram_authz::ApprovalError::SamePrincipal {
                sometimes!("admin.a requester's own approval was refused", true);
                return Err(deny(cx, word, format!("request {id}"), e.to_string()));
            }
            return Err(invalid(e));
        }
        // Its operation ran already, and its row could not be deleted then
        // (`Administration::ran_but_listed`) — or, after a restart, which
        // does not know that, its effect is in place
        // (`Administration::in_place`). This approval deletes the row and
        // runs nothing again: run again, an operation decided on once would
        // be carried out a second time on no second decision, or fail until
        // its request expired, its effect being in place already.
        let ran = self.ran.lock().unwrap_or_else(|e| e.into_inner()).contains(&req.id);
        if ran || self.in_place(&req.op) {
            record(cx, AuditEvent::privileged_on("approved, carried out already", SchemaName(req.op.recorded())))?;
            self.forget_request(&req).map_err(|f| self.ran_but_listed(cx, &req, f, false))?;
            counted!("admin.requests whose operation had run settled by their approval");
            return Ok(table(&["request", "status"], vec![vec![text(id), text("executed")]]));
        }
        // Whether an earlier approval took this operation's step already: a
        // `DECRYPT FORCE` filed again to finish one that stopped, a drop
        // filed again over a key the first one destroyed. Running it again is
        // how such a request finishes, so whatever this approval meets
        // leaves it pending (`settled_if_past`).
        let was_past = self.past_its_irreversible_step(&req.op);
        // A column key's drop, recorded, or its reseal, begun: what each
        // leaves to do runs below.
        let mut shred = None;
        let mut reseal = None;
        // A hold's release the catalogue took and the trail did not confirm:
        // reported once the request is used up, for it was handed over. An
        // erasure the trail took and did not confirm leaves its request
        // pending instead (L-1797).
        let mut untaken = None;
        // How many pseudonyms an approved erasure unlinked, for its answer.
        let mut erased = None;
        // An operation that deletes its request in its own commit: settled
        // with it, or not run at all.
        let mut settled = false;
        // What the approval runs, as the request's record named it: on the
        // approval's record too.
        let target = SchemaName(req.op.recorded());
        // An operation that fails past the step it cannot take back settles
        // its request; one that fails before it leaves the request pending
        // (`settled_if_past`).
        match &req.op {
            RequestOp::DestroyKeys(realm) => {
                record(cx, AuditEvent::privileged_on("approve DESTROY KEYS", target.clone()))?;
                record(cx, AuditEvent::key("destroy", *realm, 0))?;
                self.shred(*realm).map_err(|e| self.settled_if_past(cx, &req, was_past, e))?;
            }
            RequestOp::DropNamespace { realm, ns } => {
                record(cx, AuditEvent::privileged_on("approve DROP NAMESPACE", target.clone()))?;
                record(cx, AuditEvent::namespace_key("drop namespace", *realm, *ns, 0))?;
                self.shred_namespace(*realm, *ns, cx.caller.now_ms)
                    .map_err(|e| self.settled_if_past(cx, &req, was_past, e))?;
            }
            RequestOp::DropRealm(realm) => {
                record(cx, AuditEvent::privileged_on("approve DROP REALM", target.clone()))?;
                // Its keys, unless a DESTROY KEYS destroyed them before.
                if !self.live.load().is_shredded(*realm) {
                    record(cx, AuditEvent::key("destroy", *realm, 0))?;
                }
                // Not settled by a failure past its shred: approved again, it
                // deletes what this approval left and destroys nothing twice
                // (`execute_drop_realm`), so it stays pending to be finished.
                self.execute_drop_realm(*realm, Some(id))?;
            }
            RequestOp::UnbindKeys(realm) => {
                // Refused before anything is recorded as approved.
                self.held_by_a_declared_key(*realm, "approve the request")?;
                record(cx, AuditEvent::privileged_on("approve UNBIND REALM KEYS", target.clone()))?;
                record(cx, AuditEvent::key("unbind", *realm, 0))?;
                self.return_keys(cx, *realm, Some(id)).map_err(|e| self.settled_if_past(cx, &req, was_past, e))?;
            }
            RequestOp::DropColumnKey { realm, ns, name } => {
                // Counted before anything is recorded as approved: the
                // destruction's record carries the count.
                let in_the_clear = self
                    .values_left_in_the_clear(*realm, *ns, name)
                    .map_err(|e| self.settled_if_past(cx, &req, was_past, e))?;
                record(cx, AuditEvent::privileged_on("approve DROP COLUMN KEY", target.clone()))?;
                record(cx, AuditEvent::column_key_deleting("destroy column key", *realm, *ns, name, in_the_clear.values))?;
                let now_ms = cx.caller.now_ms;
                // Refused, and left pending, if the properties to shred are
                // no longer those counted.
                let counted = Some(in_the_clear.properties.as_slice());
                shred = Some(
                    self.administering(*realm, *ns, || self.shred_column_key(*realm, *ns, name, now_ms, counted))
                        .map_err(|e| self.settled_if_past(cx, &req, was_past, e))?,
                );
            }
            RequestOp::DecryptProperty { realm, ns, property } => {
                record(cx, AuditEvent::privileged_on("approve DECRYPT FORCE", target.clone()))?;
                self.administering(*realm, *ns, || self.execute_decrypt_property(*realm, *ns, property))
                    .map_err(|e| self.settled_if_past(cx, &req, was_past, e))?;
            }
            RequestOp::ResealColumnKey { realm, ns, name } => {
                record(cx, AuditEvent::privileged_on("approve ROTATE COLUMN KEY RESEAL", target.clone()))?;
                record(cx, AuditEvent::column_key("reseal column key", *realm, *ns, name, 0))?;
                let now_ms = cx.caller.now_ms;
                // Settled in the write that records the reseal: left listed,
                // approved again after a restart that finished the reseal,
                // it would reseal the key a second time.
                reseal = Some(
                    self.administering(*realm, *ns, || self.begin_reseal(*realm, *ns, name, now_ms, Some(&req)))
                        .map_err(|e| self.settled_if_past(cx, &req, was_past, e))?,
                );
                settled = true;
            }
            RequestOp::RebindKeys { realm, custodian } => {
                // Refused before anything is recorded as approved.
                self.declared_for(*realm, custodian)?;
                self.held_by_a_declared_key(*realm, "approve the request")?;
                record(cx, AuditEvent::privileged_on("approve BIND REALM KEYS", target.clone()))?;
                record(cx, AuditEvent::key("bind", *realm, 0))?;
                self.execute_bind_keys(cx, *realm, custodian, Some(id))
                    .map_err(|e| self.settled_if_past(cx, &req, was_past, e))?;
            }
            RequestOp::BindOrg { issuer, org, realm } => {
                // One asked for before a binding had to name its issuer is
                // refused as the statement now is, before anything is
                // recorded as approved.
                if issuer.is_empty() {
                    return Err(invalid(issuer_required(org)));
                }
                record(cx, AuditEvent::privileged_on("approve BIND ORG", target.clone()))?;
                self.execute_bind_org(issuer, org, *realm, Some(&req))
                    .map_err(|e| self.settled_if_past(cx, &req, was_past, e))?;
                settled = true;
            }
            RequestOp::UnbindOrg { issuer, org, realm } => {
                record(cx, AuditEvent::privileged_on("approve UNBIND ORG", target.clone()))?;
                self.execute_unbind_org(issuer, org, Some(*realm), Some(&req))
                    .map_err(|e| self.settled_if_past(cx, &req, was_past, e))?;
                settled = true;
            }
            RequestOp::NoAuditReads { realm, ns, property } => {
                record(cx, AuditEvent::privileged_on("approve NO AUDIT READS", target))?;
                self.administering(*realm, *ns, || self.execute_audit_reads(*realm, *ns, property, false, Some(&req)))
                    .map_err(|e| self.settled_if_past(cx, &req, was_past, e))?;
                settled = true;
            }
            RequestOp::ReleaseLegalHold(realm) => {
                // Refused before anything is recorded as approved.
                self.trail_for_a_release()?;
                record(cx, AuditEvent::privileged_on("approve RELEASE LEGAL HOLD", target))?;
                untaken = self.execute_release_legal_hold(*realm)?;
            }
            RequestOp::EraseSubject { issuer, subject } => {
                // Refused before anything is recorded as approved.
                self.erasure_trail()?;
                if subject.eq_ignore_ascii_case(cx.caller.principal.subject()) {
                    return Err(deny(
                        cx,
                        word,
                        format!("request {id}"),
                        "an administrator does not approve its own erasure: a second administrator does".into(),
                    ));
                }
                // Made already, by an approval before a restart that could
                // not then take the request out of the catalogue: settled,
                // erasing nothing again, which would unlink whatever the
                // subject has been recorded under since (L-1706).
                if self.erasure_made_before(&req)? {
                    record(cx, AuditEvent::privileged_on("approved, carried out already", SchemaName(req.op.recorded())))?;
                    self.erasure_requests_used_up(&req.op).map_err(|f| self.ran_but_listed(cx, &req, f, false))?;
                    counted!("admin.requests whose operation had run settled by their approval");
                    return Ok(table(&["request", "status"], vec![vec![text(id), text("executed")]]));
                }
                // Refused before it is recorded as approved, and left
                // pending, to be approved once the hold is released.
                self.refuse_erasure_under_a_hold(issuer, subject, Some(id), false)?;
                record(cx, AuditEvent::privileged_on("approve ERASE SUBJECT", target))?;
                // Listed until the trail has made the erasure, and recorded,
                // after its records, that it was made for this request: a
                // stop before that record is on the disk leaves the request
                // pending, to be approved again, erasing what is left — it
                // left the catalogue first, and a stop between the two left
                // neither it nor the erasure, though the approval was on the
                // record — and a stop after it leaves the record by which an
                // approval after the restart settles the request, and the
                // erasure's records, from which the start finishes it
                // (L-1706).
                // An erasure changes the trail and not the catalogue, so its
                // request leaves the catalogue in a write of its own once it
                // ran, below.
                self.test_point("approve: the erasure not yet handed to the trail");
                match self.execute_erase_subject(issuer, subject, Some(id)) {
                    Ok(Some(n)) => erased = Some(n),
                    // Taken and not confirmed: it may be done, or yet be, and
                    // the trail records that it was made for this request
                    // (L-1706). So the request stays listed, and its next
                    // approval asks the trail whether it was made (L-1797):
                    // used up, the approver had to ask for the erasure again,
                    // which under dual control waits for a second approval.
                    Ok(None) => {
                        self.erasures_unconfirmed.lock().unwrap_or_else(|e| e.into_inner()).insert(req.id.clone());
                        return Err(unconfirmed_approval(id));
                    }
                    // Nothing erased: still pending, to be approved once what
                    // refused it is put right. So too one made whose records
                    // the sync did not make durable, its record that it was
                    // made for this request with them: approved again, it
                    // erases what the next start did not finish, or is
                    // settled by that record (L-1736); and one whose records
                    // are on the disk and not attested, settled when approved
                    // again.
                    Err(e) => return Err(e),
                }
            }
        }
        // Carried out, the request is settled. A row that cannot be deleted
        // leaves it listed, kept as one that ran, so approved again it runs
        // nothing again (`Administration::ran_but_listed`): said, and on the
        // record, so neither the approver nor the trail takes it for an
        // operation that did not run.
        let unfinished = shred.is_some() || reseal.is_some();
        self.test_point("approve: carried out, its request not yet deleted");
        if !settled {
            let forgotten = match &req.op {
                // Every request for the erasure goes with it, each naming the
                // subject the erasure is to leave nowhere.
                RequestOp::EraseSubject { .. } => self.erasure_requests_used_up(&req.op),
                _ => self.forget_request(&req),
            };
            forgotten.map_err(|f| self.ran_but_listed(cx, &req, f, unfinished))?;
        }
        drop(_approving);
        // The values a dropped key's PENDING properties still hold in the
        // clear, deleted outside both locks: that takes as long as there are
        // values, and would otherwise hold up every other administrative
        // statement and approval. The drop is recorded already, and a
        // deletion that stops says so — and that the request is settled.
        if let Some(s) = shred {
            self.finish_column_shred(s).map_err(|e| failure_settled(cx, &req, e))?;
        }
        // And a reseal's rewrite, for the same reason. Begun, it is recorded:
        // a rewrite that stops says so, and the next start finishes it.
        if let Some(r) = reseal {
            let now_ms = cx.caller.now_ms;
            self.finish_begun_reseal(r, now_ms).map_err(|e| failure_settled(cx, &req, e))?;
        }
        if let Some(e) = untaken {
            return Err(e);
        }
        // An erasure says how many pseudonyms no longer resolve, as one run
        // at once does: none, for a subject the trail does not hold — a name
        // mistyped, or in another case — which the approver is told.
        if let Some(n) = erased {
            return Ok(table(
                &["request", "status", "pseudonyms_erased"],
                vec![vec![text(id), text("executed"), Value::Int(n as i64)]],
            ));
        }
        Ok(table(&["request", "status"], vec![vec![text(id), text("executed")]]))
    }

    /// `e`, the failure of approved request `req`'s operation, and what
    /// becomes of the request. Each operation checks and prepares — a prefix
    /// that changes nothing, or puts back what it changed when it fails —
    /// and then takes a step it cannot take back
    /// ([`Administration::past_its_irreversible_step`]). Failed in the
    /// prefix, the request stays pending, to be approved again once what
    /// failed is put right. Failed past the step, what the operation does is
    /// in place, or recorded and finished by the next start: left pending,
    /// the request would be listed as waiting on a decision already carried
    /// out, and approved again it would run what already ran. So it is
    /// settled — on the record first, then its row deleted — and `e` names
    /// it. A settlement the trail does not take, or a row the catalogue does
    /// not then delete, leaves the request pending, and `e` says so: approved
    /// again, it is settled as carried out already where its effect is in
    /// place ([`Administration::in_place`]), and otherwise runs again to
    /// finish. A reseal and a `NO AUDIT READS` delete their request in the
    /// write that takes their step: settled already, whatever the trail then
    /// takes, and `e` says that.
    ///
    /// Past the step is asked of this approval: `was_past`, the answer
    /// before the operation ran, says an earlier approval took the step — a
    /// request filed again to finish what a failed one began, as running
    /// `DECRYPT FORCE` or `DROP COLUMN KEY` again finishes it — and such a
    /// request stays pending whatever this approval meets: it took no step,
    /// and running it again is how it finishes.
    fn settled_if_past(&self, cx: &mut AdminContext<'_>, req: &PendingRequest, was_past: bool, e: AdminRefusal) -> AdminRefusal {
        if was_past || !self.past_its_irreversible_step(&req.op) {
            return e;
        }
        // Past its step, what the operation did is in place: its settlement
        // is its record, not `change not made` (L-2035).
        outcome_on_record();
        // Its row went in the write that took its step (a reseal recorded, a
        // column's reads taken off the record): said to be still pending, it
        // would send the approver to a request `SHOW REQUESTS` no longer
        // lists, whose approval is refused as of no pending request.
        if !self.requests.lock().unwrap_or_else(|e| e.into_inner()).contains_key(&req.id) {
            counted!("admin.requests settled by a failure past their irreversible step");
            return failure_settled(cx, req, e);
        }
        if record(cx, settlement(req, &e)).is_err() {
            return still_pending(req, e, "the audit trail did not take its settlement");
        }
        if let Err(f) = self.forget_request(req) {
            return still_pending(req, e, &format!("deleting it failed: {}", f.message));
        }
        counted!("admin.requests settled by a failure past their irreversible step");
        told_settled(req, e)
    }

    /// Whether the step request operation `op` cannot take back has been
    /// taken — asked before the operation runs and again once it fails, of
    /// what that step leaves in the catalogue and the key ring, which
    /// nothing else under dual control changes while the request waits:
    ///
    /// | operation | its irreversible step |
    /// |---|---|
    /// | `DESTROY KEYS` | the shred recorded in the key ring, which the policy then takes |
    /// | `DROP NAMESPACE` | the drop recorded, likewise |
    /// | `DROP REALM` | the realm's shred recorded; a failure after it is never settled, since approved again the request deletes the rest and destroys nothing twice |
    /// | `DROP COLUMN KEY` | a generation of the key destroyed, its shred recorded or not, or the key gone from the catalogue |
    /// | `DECRYPT FORCE` | the property recorded `DECRYPTING`: written in the clear from then on |
    /// | `ROTATE COLUMN KEY … RESEAL` | the reseal recorded with its new generation |
    /// | `NO AUDIT READS` | the column's reads recorded off the record |
    /// | `UNBIND` and `BIND REALM KEYS`, `BIND` and `UNBIND ORG` | one step, put back when it fails: never past it |
    /// | `RELEASE LEGAL HOLD` | used up by the approval itself once the trail is handed it, confirmed or not: never past it here |
    /// | `ERASE SUBJECT` | never past it here: an erasure the trail refused erased nothing, and one it took without confirming it, or whose records it did not make durable, stays pending; approved again it is settled through the trail's record that it was made, or erases what is left |
    fn past_its_irreversible_step(&self, op: &RequestOp) -> bool {
        let live = self.live.load();
        let column = |realm: Realm, ns: Namespace, property: &str| {
            live.columns_of(realm, ns).and_then(|g| g.props.get(property)).cloned()
        };
        match op {
            RequestOp::DestroyKeys(realm) => live.is_shredded(*realm),
            RequestOp::DropNamespace { realm, ns } => live.is_dropped(*realm, *ns),
            RequestOp::DropRealm(realm) => live.is_shredded(*realm),
            RequestOp::DropColumnKey { realm, ns, name } => !self.holds_key(&live, *realm, *ns, name),
            RequestOp::DecryptProperty { realm, ns, property } => {
                column(*realm, *ns, property).is_some_and(|c| c.state == engram_authz::ColumnPhase::Decrypting)
            }
            RequestOp::ResealColumnKey { realm, ns, name } => {
                live.columns_of(*realm, *ns).is_some_and(|g| g.reseals.contains_key(name))
            }
            RequestOp::NoAuditReads { realm, ns, property } => column(*realm, *ns, property).is_some_and(|c| !c.audit_reads),
            RequestOp::UnbindKeys(_) | RequestOp::RebindKeys { .. } | RequestOp::BindOrg { .. } | RequestOp::UnbindOrg { .. } => {
                false
            }
            // A release uses up its request once the trail has been handed it
            // (`untaken` in `approve`); a failure before that changed
            // nothing. An erasure the trail refused erased nothing, and one it
            // took and did not confirm stays pending, its next approval
            // asking the trail whether it was made (L-1797).
            RequestOp::ReleaseLegalHold(_) | RequestOp::EraseSubject { .. } => false,
        }
    }

    /// Delete request `req`'s row, and forget it: approved, it is settled.
    fn forget_request(&self, req: &PendingRequest) -> Result<(), AdminRefusal> {
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        // Its row went already, in the write that made its change (a reseal
        // recorded) or in a statement's that withdrew it since
        // ([`Administration::withdrawing`]): nothing is left to delete, and a
        // write that failed now would report a settled request as listed.
        if !self.requests.lock().unwrap_or_else(|e| e.into_inner()).contains_key(&req.id) {
            return Ok(());
        }
        let next = PolicySnapshot::clone(&self.live.load());
        self.commit(vec![self.delete(&CatalogueRow::Request(req.clone()))?], next)?;
        self.requests.lock().unwrap_or_else(|e| e.into_inner()).remove(&req.id);
        self.ran.lock().unwrap_or_else(|e| e.into_inner()).remove(&req.id);
        Ok(())
    }

    /// `f`, the failure to delete approved request `req`'s row once its
    /// operation ran ([`executed_but_listed`]), with the request kept as one
    /// that ran: approved again, or once another request is made, its row
    /// is deleted and nothing runs again.
    fn ran_but_listed(&self, cx: &mut AdminContext<'_>, req: &PendingRequest, f: AdminRefusal, unfinished: bool) -> AdminRefusal {
        self.ran.lock().unwrap_or_else(|e| e.into_inner()).insert(req.id.clone());
        executed_but_listed(cx, req, f, unfinished)
    }

    /// Whether what approving `op` does is in place already: after a
    /// restart, which does not know that an approval ran it and could not
    /// then delete its request. Asked of the operations that, run again
    /// with their effect in place, fail until their request expires — a
    /// column key no longer there to drop, a property no longer encrypted, a
    /// realm under no hold to release, an organisation its issuer no longer
    /// binds — and of the changes of who holds a realm's keys, which change
    /// the key table and not the catalogue, so cannot delete their request
    /// in their own write: a realm on the server's own keys, for an unbind,
    /// and on the customer-held key it was to move to, for a move, but never
    /// one a failed move left refused, whose keys are under another custodian
    /// until a move of them runs to its end (L-1793), nor one a failed move
    /// left a key of under another custodian, which the change moves back
    /// (L-1898). A change
    /// of the realm's keys withdraws such a request first
    /// ([`Administration::custody_withdrawn`]), since once the realm is off
    /// the keys it names, approved, it would run again. And of the shreds —
    /// `DESTROY KEYS`, `DROP NAMESPACE`, and a `DROP REALM` with nothing of
    /// the realm left to delete — whose effect the key ring holds at every
    /// start (L-1707). The rest are put back when they fail, or are how what
    /// stopped is finished; a `BIND ORG` and a `NO AUDIT READS` delete their
    /// request in their own commit, and an erasure that ran is known by the
    /// trail's record that it was made for its request, which an approval
    /// after a restart asks for ([`Administration::erasure_made_before`]).
    fn in_place(&self, op: &RequestOp) -> bool {
        let live = self.live.load();
        match op {
            RequestOp::DropColumnKey { realm, ns, name } => {
                !live.columns_of(*realm, *ns).is_some_and(|g| g.keys.contains_key(name))
            }
            RequestOp::DecryptProperty { realm, ns, property } => {
                !live.columns_of(*realm, *ns).is_some_and(|g| g.props.contains_key(property))
            }
            RequestOp::ReleaseLegalHold(realm) => {
                !self.holds.lock().unwrap_or_else(|e| e.into_inner()).contains_key(realm)
            }
            RequestOp::UnbindOrg { issuer, org, .. } => !live.orgs().any(|((i, o), _)| i == issuer && o == org),
            // On the server's own keys, and held by no customer-held key the
            // configuration no longer declares: such a realm is bound to
            // nothing, and still not the server's. Nor is one a failed move
            // left refused, its keys under the key the move was going to
            // while it is bound where the request names, until a move of
            // them runs to its end (L-1793); nor one bound there with a key
            // a failed move's put-back stopped at left under another
            // custodian (L-1898), nor one where its keys cannot be read:
            // settled as carried out, the request would move nothing, so it
            // is left to run.
            RequestOp::UnbindKeys(realm) => self.store.at_rest().is_some_and(|ar| {
                !ar.ring().custodian_name(*realm).starts_with("bao:")
                    && matches!(ar.ring().held_by_unregistered(*realm), Ok(None))
                    && ar.ring().refused_after_a_failed_move(*realm).is_none()
                    && matches!(ar.ring().row_off_binding(*realm), Ok(None))
            }),
            RequestOp::RebindKeys { realm, custodian } => self.store.at_rest().is_some_and(|ar| {
                ar.ring().custodian_name(*realm) == crate::bao::tenant_custodian(custodian)
                    && ar.ring().refused_after_a_failed_move(*realm).is_none()
                    && matches!(ar.ring().row_off_binding(*realm), Ok(None))
            }),
            // A realm shredded and a namespace dropped, as the key ring says
            // at every start (L-1707): what the shred destroyed is retired,
            // and the start finished what it left. Run again, it destroyed
            // nothing a second time, and put a second destruction on the
            // record.
            RequestOp::DestroyKeys(realm) => live.is_shredded(*realm),
            RequestOp::DropNamespace { realm, ns } => live.is_dropped(*realm, *ns),
            // A drop of a realm that stopped after its shred is finished by
            // approving it again (`execute_drop_realm`): in place once
            // nothing of the realm is left to delete — no namespace declared
            // for it by statement, and no row of its graphs' column catalogue.
            RequestOp::DropRealm(realm) => {
                live.is_shredded(*realm)
                    && self.declared_by_statement(*realm).is_ok_and(|d| d.is_empty())
                    && self.stored_columns_of(*realm).is_ok_and(|c| c.is_empty())
            }
            RequestOp::ResealColumnKey { .. }
            | RequestOp::BindOrg { .. }
            | RequestOp::NoAuditReads { .. }
            | RequestOp::EraseSubject { .. } => false,
        }
    }

    /// Hold `realm` for one change of who holds its keys, waiting while
    /// another change of them runs: from its checks to its rewrap, what a
    /// change reads of the realm's keys — who holds them, the requests whose
    /// move is in place ([`Administration::custody_withdrawn`]), the requests
    /// listed to change them, since a request to change them waits on it too
    /// ([`Administration::request`]) — stays so, and a `BIND` and an
    /// `UNBIND` of one realm never interleave. Per realm,
    /// so a change waiting on one tenant's key manager holds up no other
    /// tenant's. Taken after `approving` and before `lock`, which an
    /// approval of such a change holds first.
    fn changing_custody(&self, realm: Realm) -> RealmHeld<'_> {
        self.custody.hold(realm)
    }

    /// Whether a request to change who holds `realm`'s keys is listed.
    /// Asked before `lock` by a change of them run at once, which then takes
    /// `approving` first, as [`Administration::listed`] says: an approval of
    /// the request already reading it runs wholly before the withdrawal, or
    /// not at all.
    fn custody_listed(&self, realm: Realm) -> bool {
        self.requests
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .any(|r| key_custody(&r.op) == Some(realm))
    }

    /// Whether `op`, a change of who holds a realm's keys, is the change back
    /// after a failed change of them left the realm refused until a move of
    /// its keys runs to its end
    /// ([`engram_crypto::KeyRing::refused_after_a_failed_move`]; L-1793): a
    /// `BIND` to the customer-held key the realm is still bound to, or an
    /// `UNBIND` of a realm still bound to the server's own keys — what the
    /// failure's refusal names ([`refused_until_run_again`]). It moves every
    /// key of the realm back to the key it is bound to.
    fn changes_back(&self, op: &RequestOp) -> bool {
        let Some(ar) = self.store.at_rest() else {
            return false;
        };
        let ring = ar.ring();
        match op {
            RequestOp::RebindKeys { realm, custodian } => {
                ring.refused_after_a_failed_move(*realm).is_some()
                    && ring.custodian_name(*realm) == crate::bao::tenant_custodian(custodian)
            }
            RequestOp::UnbindKeys(realm) => {
                ring.refused_after_a_failed_move(*realm).is_some() && !ring.custodian_name(*realm).starts_with("bao:")
            }
            _ => false,
        }
    }

    /// Withdraw the unexpired requests to change who holds `realm`'s keys
    /// whose change is in place already ([`Administration::in_place`]) — but
    /// `approved`, the one an approval runs — each on the record, in one
    /// commit, before `change`, a change of the realm's keys, is made. Asked
    /// under `lock`, by a change holding the realm
    /// ([`Administration::changing_custody`]), so what is in place stays so.
    /// What such a request names is done: its operation ran and its row
    /// could not be deleted then, or the same change was made another way.
    /// Left listed, once this change takes the realm off the keys it names,
    /// it would be approved — after a restart, which no longer knows that
    /// it ran — and carried out again on no decision about this one: an
    /// `UNBIND REALM … KEYS` take the realm off the customer-held key a
    /// `BIND` put it back under, a move put it back on the key it was moved
    /// off. A change of keys is the key table's, not the catalogue's, so the
    /// withdrawal is a write of its own, ahead of the change: refused, it
    /// refuses the change by name, and nothing is changed.
    ///
    /// A change run at once (`approved` is `None`) is refused first, by
    /// name, while a request to change the realm's keys is listed whose
    /// change is not in place ([`Administration::no_custody_pending`]) —
    /// unless it is the change back after a failed change left the realm
    /// refused ([`Administration::changes_back`]), which withdraws every
    /// other request for the realm's keys instead, the failed change's among
    /// them, as a request for it does ([`Administration::request`]; L-1897).
    /// The change back runs at once only with `dual_control = false` — under
    /// dual control it is a request — and the failed change's request was
    /// then asked under dual control, before a restart, and approved after
    /// it.
    /// It stays pending once its change fails, since approved again it runs
    /// the change again; left listed behind the change back, it would be
    /// approved after it and carry out the failed change again, on a
    /// decision about the realm before the change back. With dual control
    /// off one key administrator may make that change anyway, so the change
    /// back sets the request aside, on the record.
    ///
    /// So, with dual control off, does a change run at once that is the very
    /// change such a request names, not yet carried out (L-1945): the change
    /// makes what the request asks, which one key administrator may then
    /// make at once, and the request is withdrawn with the others, on the
    /// record, rather than refuse the change until a second administrator
    /// approves it or it lapses. Any other change is still refused while it
    /// is pending.
    ///
    /// A withdrawal is on the record before its write, as every privileged
    /// record is (remediation plan M29), and every write is built before the
    /// first goes on it. A step that fails once one is on the record — a
    /// later record the trail does not take, or the write — is put on the
    /// record after those made, naming each request whose withdrawal was not
    /// made ([`withdrawals_not_made`]; L-1946): the change is refused and the
    /// requests stay listed, and the withdrawals' records alone stood on the
    /// trail as withdrawals made.
    fn custody_withdrawn(
        &self,
        cx: &mut AdminContext<'_>,
        realm: Realm,
        change: &RequestOp,
        approved: Option<&str>,
    ) -> Result<(), AdminRefusal> {
        let now = cx.caller.now_ms;
        // Asked of the key ring under the realm's hold: no other change moves
        // its keys meanwhile.
        let back = approved.is_none() && self.changes_back(change);
        // Run at once with dual control off, the very change a request names
        // is the request's change made (L-1945).
        let same = |op: &RequestOp| approved.is_none() && !self.options.dual_control && op == change;
        if approved.is_none() && !back {
            self.no_custody_pending(now, realm, change, &same)?;
        }
        let listed: Vec<PendingRequest> = self
            .requests
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|r| key_custody(&r.op) == Some(realm) && !r.expired(now) && Some(r.id.as_str()) != approved)
            .cloned()
            .collect();
        let done: Vec<PendingRequest> = if back {
            listed
        } else {
            listed.into_iter().filter(|r| self.in_place(&r.op) || same(&r.op)).collect()
        };
        if done.is_empty() {
            return Ok(());
        }
        let made_here = !back && done.iter().any(|r| same(&r.op));
        // Every write is built before anything goes on the record, and from
        // the first withdrawal on it whatever fails — a later one the trail
        // does not take, or the commit — is put on the record after those
        // made (L-1946): each stood alone there as a withdrawal made.
        let mut writes = Vec::with_capacity(done.len());
        for r in &done {
            writes.push(self.delete(&CatalogueRow::Request(r.clone()))?);
        }
        let mut recorded = 0;
        let made = done
            .iter()
            .try_for_each(|r| {
                record(cx, AuditEvent::privileged_on(custody_withdrawal(&r.op), SchemaName(r.op.recorded())))?;
                recorded += 1;
                Ok(())
            })
            .and_then(|()| self.commit(writes, PolicySnapshot::clone(&self.live.load())));
        if let Err(mut e) = made {
            let unrecorded = withdrawals_not_made(cx, &done[..recorded], &e);
            let ids: Vec<&str> = done.iter().map(|r| r.id.as_str()).collect();
            // The change back's requests are not in place: the change each
            // names failed, and approved after the change back it would run
            // again.
            let named = if back {
                format!(
                    "names a change of realm {}'s keys that failed, which this one moves back, and could not be \
                     withdrawn first: approved after it, it would run that change again",
                    realm.0
                )
            } else if made_here {
                format!(
                    "names {}, the very change this one makes, and could not be withdrawn first: left listed, it \
                     would stay pending once the change is made",
                    change.describe()
                )
            } else {
                format!(
                    "names a move of realm {}'s keys that is in place already, and could not be withdrawn first",
                    realm.0
                )
            };
            e.message.push_str(&format!(
                "; {} is refused, and nothing was changed: request {} {named}",
                change.describe(),
                ids.join(", "),
            ));
            if let Some(id) = approved {
                e.message.push_str(&format!("; request {id} is still pending"));
            }
            e.message.push_str(unrecorded);
            return Err(e);
        }
        self.forget_withdrawn(&done);
        if back {
            counted!(
                "admin.requests of a failed change of a realm's keys withdrawn by the change back run at once",
                done.len() as u64
            );
        }
        if made_here {
            counted!("admin.requests for the very change a change of a realm's keys run at once made withdrawn with it");
        }
        Ok(())
    }

    /// Refuse, by name, `change`, a change of `realm`'s keys run at once,
    /// while an unexpired request to change who holds the realm's keys is
    /// listed whose change is not in place ([`Administration::in_place`]) —
    /// as a second request is refused ([`Administration::request`]): a
    /// realm's keys change hands one change at a time. Under dual control
    /// the change run at once is a `BIND` from the server's own keys, no key
    /// of the realm under another of its tenant's keys (L-1944), and
    /// such a request an `UNBIND` asked after a failed `BIND` left a key of
    /// the realm, or all of them, under its tenant's key, which the
    /// failure's refusal names beside the `BIND` run again. Let through, the
    /// `BIND` puts the realm on its tenant's key and leaves the request
    /// listed, still not in place; approved after it, the request takes the
    /// realm off that key, out of reach of the tenant's revocation, on a
    /// decision to move a stray key back, not to undo the `BIND`. With
    /// `dual_control = false` every change of a realm's keys runs at once,
    /// and such a request was asked under dual control before a restart
    /// (L-1897): approved after the change, it would act on a decision about
    /// the realm before it — unless it names the very change made
    /// (`same`), which the change withdraws instead
    /// ([`Administration::custody_withdrawn`]; L-1945). Asked under `lock` by
    /// a change holding the realm
    /// ([`Administration::changing_custody`]), which a request to change the
    /// realm's keys waits for ([`Administration::request`]), and holding its
    /// approvals when one is listed: what it finds stays so until the change
    /// is made.
    fn no_custody_pending(
        &self,
        now: u64,
        realm: Realm,
        change: &RequestOp,
        same: &dyn Fn(&RequestOp) -> bool,
    ) -> Result<(), AdminRefusal> {
        let listed: Vec<PendingRequest> = self
            .requests
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|r| key_custody(&r.op) == Some(realm) && !r.expired(now))
            .cloned()
            .collect();
        let Some(r) = listed.into_iter().find(|r| !self.in_place(&r.op) && !same(&r.op)) else {
            return Ok(());
        };
        counted!("admin.a change of a realm's keys run at once was refused while a request to change them was pending");
        Err(invalid(format!(
            "{} is refused: {} is pending for realm {}, as {}, and a realm's keys change hands one change at a time — \
             approve it, or let it expire, first",
            change.describe(),
            r.op.describe(),
            realm.0,
            r.id
        )))
    }

    /// `BIND REALM r KEYS TO 'name'` (remediation plan M11). The key must be
    /// one `[[keys.tenant]]` declares for realm `r`: another tenant's key
    /// would give that tenant the power to take this realm offline, and put
    /// the realm under a key its own tenant does not hold. Binding a realm
    /// from the server's keys to its tenant's gives the tenant power and
    /// takes none, and runs at once; moving it from one customer-held key to
    /// another ends the first's power over it, as `UNBIND` does, and waits
    /// for a second key administrator. A realm a failed move of its keys left
    /// refused is moved by a `BIND` to the key it is bound to as well, its
    /// keys brought back from where the move left them (L-1793), and that
    /// too waits for a second key administrator when the key is a
    /// customer's; its request withdraws the failed move's, which a failure
    /// leaves pending ([`Administration::request`]). So is a realm bound to
    /// that key and served with a key of it a failed move left under another
    /// custodian (L-1898): only a realm whose every key is under the key it
    /// names is answered done. A realm bound to the server's own keys with a
    /// key under another of its tenant's keys — a failed `BIND` to that key
    /// left it there — is moved off that key too, and waits for a second key
    /// administrator as well (L-1944): where the realm's keys are, not only
    /// its binding, says whether a `BIND` takes a customer-held key's hold.
    /// A binding run at once is refused while a
    /// request to change who holds the realm's keys is pending and not
    /// carried out, naming it ([`Administration::no_custody_pending`]):
    /// approved after, it would take the realm off the key the binding put
    /// it under — but, with dual control off, a request for this very
    /// binding, which it makes, and withdraws (L-1945). Which way it runs is
    /// read here, before the realm is held,
    /// and asked again once it is ([`Administration::execute_bind_keys`];
    /// L-1930).
    fn bind_keys(
        &self,
        cx: &mut AdminContext<'_>,
        word: &'static str,
        realm: Realm,
        name: &str,
    ) -> Result<QueryResult, AdminRefusal> {
        if !cx.caller.policy.has_right(AdminRight::BindCustodian) {
            return Err(deny(cx, word, format!("realm {}", realm.0), "this session may not bind a realm's keys".into()));
        }
        if reserved_realm(realm) {
            return Err(invalid(format!("realm {} holds the server's own keys and stays with them", realm.0)));
        }
        let Some(ar) = self.store.at_rest() else {
            return Err(invalid("this server does not encrypt at rest, so a realm has no key to bind"));
        };
        if self.live.load().is_shredded(realm) {
            return Err(invalid(PolicyError::Shredded(realm)));
        }
        let ring = ar.ring();
        let custodian_name = crate::bao::tenant_custodian(name);
        if ring.custodian_by_name(&custodian_name).is_none() {
            return Err(invalid(format!(
                "no customer-held key named {name:?} is configured under [[keys.tenant]]"
            )));
        }
        self.declared_for(realm, name)?;
        self.held_by_a_declared_key(realm, "BIND")?;
        let bound = ring.custodian_name(realm);
        // Nothing to do on the key the realm is bound to while every key of
        // the realm is under it. A failed move of its keys can leave them
        // under another custodian while it is bound to this one: all of them
        // when it could not move the current generation back, the realm
        // refused until a move of its keys runs to its end (L-1793); or a key
        // its put-back stopped at once that generation was back, the realm
        // served (L-1898). This then is the move, bringing them back.
        // Reported done, it moved nothing: the refused realm stayed refused,
        // and a restart bound it where its keys were left; the served one
        // kept a key out of reach of its tenant's revocation.
        if bound == custodian_name
            && ring.refused_after_a_failed_move(realm).is_none()
            && all_under_binding(ring, realm)?
        {
            return Ok(done());
        }
        // Under dual control a `BIND` runs at once only when it takes no
        // customer-held key's hold: from the server's own keys, and with no
        // key of the realm under another of its tenant's keys (L-1944).
        if self.options.dual_control
            && (bound.starts_with("bao:") || under_another_tenant_key(ring, realm, &custodian_name)?.is_some())
        {
            return self.request(
                cx,
                RequestOp::RebindKeys {
                    realm,
                    custodian: name.into(),
                },
                "request BIND REALM KEYS",
            );
        }
        // A request it may withdraw is not approved meanwhile
        // ([`Administration::custody_withdrawn`]). On the record once
        // nothing refuses it, under the realm's hold (L-1929).
        let _approving = self.custody_listed(realm).then(|| self.approving.hold(realm));
        self.test_point("bind: run at once, its realm not yet held");
        self.execute_bind_keys(cx, realm, name, None)
    }

    /// Refuse, by name, a customer-held key `[[keys.tenant]]` does not
    /// declare for `realm`.
    fn declared_for(&self, realm: Realm, name: &str) -> Result<(), AdminRefusal> {
        match self.options.tenant_keys.get(name) {
            Some(r) if *r == realm => Ok(()),
            Some(r) => {
                sometimes!("admin.a customer-held key declared for another realm was refused", true);
                Err(invalid(format!(
                    "customer-held key {name:?} is declared for realm {}, and holds no other realm's keys",
                    r.0
                )))
            }
            None => Err(invalid(format!(
                "customer-held key {name:?} names no realm under [[keys.tenant]], so it holds none"
            ))),
        }
    }

    /// Refuse, by name, a change of who holds `realm`'s keys while a
    /// customer-held key the configuration no longer declares holds them
    /// (the R4 review's F184): nothing unwraps the realm's keys to rewrap
    /// them, and the key ring's rewrap leaves such a realm as it is, so the
    /// change would be reported done having moved nothing. Asked again where
    /// a request is approved, since a request outlives a restart, and so the
    /// configuration it was asked under. `then` is what to do once the key
    /// is declared again.
    fn held_by_a_declared_key(&self, realm: Realm, then: &str) -> Result<(), AdminRefusal> {
        let Some(ar) = self.store.at_rest() else {
            return Ok(());
        };
        let held = ar
            .ring()
            .held_by_unregistered(realm)
            .map_err(|e| failed_over(realm, "the realm's key", &e))?;
        let Some(custodian) = held else {
            return Ok(());
        };
        let r = realm.0;
        Err(invalid(match custodian.strip_prefix(crate::bao::tenant_custodian("").as_str()) {
            Some(name) => format!(
                "realm {r}'s keys are held by the customer-held key {name:?}, which the configuration no longer \
                 declares under [[keys.tenant]], so nothing unwraps them to move them: declare it for realm {r} \
                 again, then {then}"
            ),
            None => format!(
                "realm {r}'s keys are held by the key custodian {custodian:?}, which the configuration no longer \
                 declares, so nothing unwraps them to move them: configure it again, then {then}"
            ),
        }))
    }

    /// Put `realm` under the customer-held key `name`, on the record already
    /// when an approval runs it: every row is rewrapped by it, or the realm is left on the custodian
    /// it was on, after a restart too, the rows moved before a failure put
    /// back where both custodians answer, its current generation first. A
    /// failure that strikes both that generation's move and its move back
    /// leaves the realm refused until the change is run again, or the change
    /// back to the key it is bound to, which the refusal says
    /// ([`engram_crypto::KeyRing::move_realm`]; L-1793): its keys are under
    /// the key it was moving to while it is bound to the other, and a restart
    /// binds it where they are. The key is checked to be
    /// declared for the realm here too, because a request outlives a restart
    /// and the configuration may since have declared the key for another
    /// realm (remediation plan M11), or no longer declare the one holding it.
    /// The requests for the realm's keys that this would undo are withdrawn
    /// first ([`Administration::custody_withdrawn`]); `approved` is the one
    /// an approval runs.
    ///
    /// Run at once (`approved` is `None`), it is on the record here, once
    /// nothing refuses it (L-1929): a `BIND` refused — a request pending, a
    /// withdrawal not written — left a key record of the realm bound to its
    /// tenant's key, though nothing was bound. And `bind_keys` chose to run
    /// it at once on who held the realm's keys before the realm was held,
    /// so that is asked again here (L-1930): under dual control a `BIND`
    /// runs at once only from the server's own keys, and one that finds the
    /// realm on a customer-held key — another `BIND` put it there
    /// meanwhile — is refused by name, since moving it from that key waits
    /// for a second key administrator; and so is one that finds a key of the
    /// realm under another of its tenant's keys, the realm still bound to
    /// the server's — a `BIND` to that key failed meanwhile and left it
    /// there (L-1944).
    fn execute_bind_keys(
        &self,
        cx: &mut AdminContext<'_>,
        realm: Realm,
        name: &str,
        approved: Option<&str>,
    ) -> Result<QueryResult, AdminRefusal> {
        let now_ms = cx.caller.now_ms;
        // From the checks to the rewrap, no other change of the realm's keys.
        let _custody = self.changing_custody(realm);
        self.declared_for(realm, name)?;
        self.held_by_a_declared_key(realm, "BIND")?;
        let ar = self
            .store
            .at_rest()
            .ok_or_else(|| invalid("this server does not encrypt at rest"))?;
        let ring = ar.ring();
        let custodian_name = crate::bao::tenant_custodian(name);
        let Some(custodian) = ring.custodian_by_name(&custodian_name) else {
            return Err(invalid(format!(
                "no customer-held key named {name:?} is configured under [[keys.tenant]]"
            )));
        };
        if approved.is_none() {
            // What `bind_keys` read before the realm was held, asked again
            // now that no other change of its keys runs (L-1930).
            let bound = ring.custodian_name(realm);
            if bound == custodian_name
                && ring.refused_after_a_failed_move(realm).is_none()
                && all_under_binding(ring, realm)?
            {
                return Ok(done());
            }
            if self.options.dual_control {
                if bound.starts_with("bao:") {
                    return Err(bound_meanwhile(realm, name, &bound));
                }
                // And where its keys are: a `BIND` that failed meanwhile can
                // leave them under another of its tenant's keys while the
                // realm is still bound to the server's (L-1944).
                if let Some(held) = under_another_tenant_key(ring, realm, &custodian_name)? {
                    return Err(left_under_another_meanwhile(realm, name, &held));
                }
            }
        }
        ring.provision(realm, now_ms)
            .map_err(|e| failed_over(realm, "the realm's key", &e))?;
        {
            // Under `lock` for the requests' check and the withdrawal's write
            // alone.
            let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
            let change = RequestOp::RebindKeys {
                realm,
                custodian: name.into(),
            };
            self.custody_withdrawn(cx, realm, &change, approved)?;
        }
        // Run at once, on the record once nothing above refused it (L-1929).
        // An approval writes it before running this, after the approval's
        // own record.
        if approved.is_none() {
            record(cx, AuditEvent::key("bind", realm, 0))?;
        }
        // This realm's rows alone: another realm's row nothing unwraps — left
        // under a customer-held key the configuration no longer declares —
        // holds up no binding but its own realm's (the R4 review's F184, and
        // its follow-up). A root rotation rewraps every realm on its own.
        // Outside `lock`: the rewrap asks the customer's key manager once for
        // each of the realm's keys, and would otherwise hold up every other
        // tenant's administration while it answered. A realm the rewrap
        // fails on is put back where it was: under another tenant key, or the
        // server's own custodian — and refused until the change is run again
        // when its current generation could not be moved back (L-1793). A
        // key it could not move back once that generation was back is named
        // in the refusal, with the change that moves it (L-1898).
        if let Err(e) = ring.move_realm(realm, Some(custodian)) {
            let mut refused = failed_over(realm, format!("rewrapping realm {} under {name:?}", realm.0), &e);
            let (change, went) = (
                format!("BIND REALM {} KEYS TO {name:?}", realm.0),
                format!("the customer-held key {name:?}"),
            );
            let dual_control = self.options.dual_control;
            refused.message.push_str(&refused_until_run_again(ring, realm, &change, &went, approved, dual_control));
            refused.message.push_str(&left_off_its_binding(ring, realm, &change, approved, dual_control));
            return Err(refused);
        }
        // This realm's sealers alone: every other tenant's keys are as they
        // were (L-1579).
        ar.keys_changed_in(realm);
        let _ = ring.prepare(realm, now_ms);
        sometimes!("admin.a realm was bound to a customer-held key", true);
        Ok(table(
            &["realm", "custodian"],
            vec![vec![Value::Int(i64::from(realm.0)), text(custodian_name)]],
        ))
    }

    /// `UNBIND REALM r KEYS`: the realm back on the server's own keys, a
    /// request a second key administrator approves under dual control
    /// ([`Administration::return_keys`]). A realm on them already is refused
    /// as bound to no customer-held key, unless a failed `BIND` left it
    /// refused, its keys under the key the `BIND` was going to (L-1793), or
    /// left a key of it there, the realm served (L-1898): that key is moved
    /// back. Run at once, with dual control off, it waits for a request to
    /// change the realm's keys asked under dual control, as a binding run
    /// at once does ([`Administration::custody_withdrawn`]; L-1897), but for
    /// a request for an `UNBIND` of the realm, which it makes, and withdraws
    /// (L-1945).
    fn unbind_keys(&self, cx: &mut AdminContext<'_>, word: &'static str, realm: Realm) -> Result<QueryResult, AdminRefusal> {
        if !cx.caller.policy.has_right(AdminRight::BindCustodian) {
            return Err(deny(cx, word, format!("realm {}", realm.0), "this session may not unbind a realm's keys".into()));
        }
        let Some(ar) = self.store.at_rest() else {
            return Err(invalid("this server does not encrypt at rest, so a realm has no key to unbind"));
        };
        // A realm a key the configuration no longer declares holds is bound
        // to nothing, and is still not the server's: refused as what it is.
        self.held_by_a_declared_key(realm, "UNBIND")?;
        let bound = ar.ring().custodian_name(realm);
        // One a failed `BIND` left refused is bound to the server's own keys
        // and its keys are under the key the `BIND` was going to (L-1793),
        // and one it left served may have a key there, which its put-back
        // stopped at (L-1898): unbound all the same, which moves them back.
        if !bound.starts_with("bao:")
            && ar.ring().refused_after_a_failed_move(realm).is_none()
            && all_under_binding(ar.ring(), realm)?
        {
            return Err(invalid(format!("realm {} is not bound to a customer-held key", realm.0)));
        }
        if !self.options.dual_control {
            // A request it may withdraw is not approved meanwhile
            // ([`Administration::custody_withdrawn`]). On the record once
            // nothing refuses it, under the realm's hold (L-1929).
            let _approving = self.custody_listed(realm).then(|| self.approving.hold(realm));
            self.return_keys(cx, realm, None)?;
            return Ok(done());
        }
        self.request(cx, RequestOp::UnbindKeys(realm), "request UNBIND REALM KEYS")
    }

    /// Put `realm` back under the server's own custodian: every row is
    /// rewrapped, which the customer's key must still unwrap — so a realm
    /// whose key the configuration no longer declares is refused. The
    /// requests for the realm's keys that this would undo are withdrawn
    /// first ([`Administration::custody_withdrawn`]); `approved` is the one
    /// an approval runs. Run at once (`approved` is `None`), it is on the
    /// record here, once nothing refuses it (L-1929), as a binding is
    /// ([`Administration::execute_bind_keys`]).
    fn return_keys(&self, cx: &mut AdminContext<'_>, realm: Realm, approved: Option<&str>) -> Result<(), AdminRefusal> {
        let now_ms = cx.caller.now_ms;
        let ar = self
            .store
            .at_rest()
            .ok_or_else(|| invalid("this server does not encrypt at rest"))?;
        // From the check to the rewrap, no other change of the realm's keys.
        let _custody = self.changing_custody(realm);
        self.held_by_a_declared_key(realm, "UNBIND")?;
        let ring = ar.ring();
        {
            // Under `lock` for the requests' check and the withdrawal's write
            // alone, as a binding takes it.
            let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
            self.custody_withdrawn(cx, realm, &RequestOp::UnbindKeys(realm), approved)?;
        }
        if approved.is_none() {
            record(cx, AuditEvent::key("unbind", realm, 0))?;
        }
        // This realm's rows alone, as a binding rewraps them, and outside
        // `lock` as a binding's are: each asks the customer's key manager. A
        // rewrap that fails leaves the realm on its tenant's key — or, when
        // it could not move the realm's current generation back, refused
        // until it is run again, which its refusal says (L-1793); and a key
        // it could not move back once that generation was back, which its
        // refusal names (L-1898).
        if let Err(e) = ring.move_realm(realm, None) {
            let (change, went) = (format!("UNBIND REALM {} KEYS", realm.0), "the server's own keys");
            let dual_control = self.options.dual_control;
            let left = refused_until_run_again(ring, realm, &change, went, approved, dual_control)
                + &left_off_its_binding(ring, realm, &change, approved, dual_control);
            return Err(failed_saying(realm, &e, |e| {
                format!(
                    "rewrapping realm {} under the server's own custodian needs the customer's key to \
                     answer: {e}{left}",
                    realm.0
                )
            }));
        }
        ar.keys_changed_in(realm);
        let _ = ring.prepare(realm, now_ms);
        Ok(())
    }

    /// Destroy every generation of `realm`'s key, record the shred in the
    /// policy, and forget the realm's graphs.
    ///
    /// The key ring records the shred before it destroys anything
    /// (remediation plan NEW-8), and from that record on the realm is
    /// shredded: an error after it — a custodian that did not answer — leaves
    /// completion work, not a live realm. So the policy takes the shred and
    /// the realm's graphs and files go whenever the ring holds it recorded,
    /// and the error says what is left and who finishes it.
    fn shred(&self, realm: Realm) -> Result<usize, AdminRefusal> {
        let ar = self
            .store
            .at_rest()
            .ok_or_else(|| invalid("this server does not encrypt at rest"))?;
        let outcome = ar.shred(realm);
        if let Err(e) = &outcome {
            if !ar.ring().is_shredded(realm).unwrap_or(false) {
                return Err(failed_over(realm, "the shred", e));
            }
        }
        {
            let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
            let mut next = PolicySnapshot::clone(&self.live.load());
            next.shred(realm);
            // Served no more: not one of the tenants the server divides
            // itself between from here.
            self.registry.retire(&next);
            self.live.store(Arc::new(next));
        }
        (self.evict)(Gone::Realm(realm));
        sometimes!("admin.a realm was shredded", true);
        counted!("admin.realms shredded");
        outcome.map_err(|e| {
            failed_saying(realm, &e, |e| {
                format!(
                    "realm {} is shredded — its shred is recorded and nothing of it opens — but finishing it stopped: \
                     {e}. The next start finishes it",
                    realm.0
                )
            })
        })
    }

    /// `DROP REALM r`: a tenant retired whole, a key administrator's, and
    /// under dual control a request a second one approves, as `DESTROY KEYS`
    /// is. Its keys are destroyed as `DESTROY KEYS` destroys them, and what
    /// that leaves of the tenant in the catalogue — the namespaces declared
    /// for it by statement, its graphs' column catalogue — goes too
    /// ([`Administration::execute_drop_realm`]). A realm `DESTROY KEYS`
    /// shredded already is dropped the same way, its keys left as they are.
    fn drop_realm(&self, cx: &mut AdminContext<'_>, word: &'static str, realm: Realm) -> Result<QueryResult, AdminRefusal> {
        if !cx.caller.policy.has_right(AdminRight::ManageKeys) {
            return Err(deny(cx, word, format!("realm {}", realm.0), "this session may not drop a realm".into()));
        }
        if reserved_realm(realm) {
            return Err(invalid(format!(
                "realm {} holds the server's own keys — the security catalogue, the audit trail, \
                 bookmarks, the shared namespaces — and is never dropped",
                realm.0
            )));
        }
        let Some(ar) = self.store.at_rest() else {
            return Err(invalid("this server does not encrypt at rest, so a realm holds no key to destroy"));
        };
        let shredded = self.live.load().is_shredded(realm) || ar.ring().is_shredded(realm).unwrap_or(false);
        let declared = self.declared_by_statement(realm)?.len();
        let columns = self.live.load().column_graphs().any(|((r, _), _)| *r == realm);
        if shredded && declared == 0 && !columns {
            return Err(invalid(format!(
                "realm {} is shredded, and nothing of it is left to drop: no namespace is declared for it by \
                 statement, and its graphs hold no column catalogue. A namespace the configuration file declares \
                 for it stays declared until it is taken out of the file",
                realm.0
            )));
        }
        // Only a realm the server serves or holds a key for: a dropped realm
        // is retired for good, and a mistyped number must not retire one
        // nobody meant.
        let keyed = ar.ring().current_epoch(realm).is_ok();
        let served = self.registry.load().coordinates().iter().any(|(r, _, _)| *r == realm);
        if !shredded && !keyed && !served {
            return Err(invalid(format!("realm {} is not served by this server and holds no key", realm.0)));
        }
        if !self.options.dual_control {
            ddl_on(cx, word, DdlTarget::realm(realm))?;
            if !shredded {
                record(cx, AuditEvent::key("destroy", realm, 0))?;
            }
            let (keys, freed) = self.execute_drop_realm(realm, None)?;
            return Ok(table(
                &["realm", "keys_destroyed", "namespaces_freed"],
                vec![vec![Value::Int(i64::from(realm.0)), Value::Int(keys as i64), Value::Int(freed as i64)]],
            ));
        }
        self.request(cx, RequestOp::DropRealm(realm), "request DROP REALM")
    }

    /// The namespaces `CREATE NAMESPACE … AS OVERLAY FOR REALM r` declared
    /// for `realm`, each as its row is stored: under the key it was written
    /// under, read from the catalogue itself, and each by the realm its row
    /// names, so another realm's declaration of the number is not taken for
    /// this one's. Read under the catalogue's own view
    /// ([`stored_catalogue_rows`]).
    fn declared_by_statement(&self, realm: Realm) -> Result<Vec<(Vec<u8>, CatalogueRow)>, AdminRefusal> {
        let rows = stored_catalogue_rows(&self.store, Kind::NAMESPACE_DECL)?;
        Ok(rows
            .into_iter()
            .filter_map(|(body, value)| match CatalogueRow::decode(Kind::NAMESPACE_DECL, &value) {
                Ok(row @ CatalogueRow::Namespace { owner: Some(o), .. }) if o == realm => Some((body, row)),
                _ => None,
            })
            .collect())
    }

    /// The column catalogue of `realm`'s graphs — their column keys,
    /// encrypted properties and reseals — each as its row is stored, read
    /// from the catalogue itself rather than the policy: a namespace's drop
    /// takes its graph's column keys and reseals out of the policy at once,
    /// and keeps their rows while a generation they name is live
    /// ([`Administration::forget_dropped_columns`]). Read under the
    /// catalogue's own view ([`stored_catalogue_rows`]).
    fn stored_columns_of(&self, realm: Realm) -> Result<Vec<(Vec<u8>, CatalogueRow)>, AdminRefusal> {
        let rows = stored_catalogue_rows(&self.store, Kind::ENCRYPTED_PROPERTY)?;
        Ok(rows
            .into_iter()
            .filter_map(|(body, value)| {
                let row = CatalogueRow::decode(Kind::ENCRYPTED_PROPERTY, &value).ok()?;
                // The realm is read through a borrow before the row is taken:
                // rustc 1.89, the declared MSRV, refuses `row @ (A { realm: r,
                // .. } | B { realm: r, .. })` as a use of the moved row.
                let r = match &row {
                    CatalogueRow::ColumnKey { realm: r, .. }
                    | CatalogueRow::EncryptedProperty { realm: r, .. }
                    | CatalogueRow::ColumnReseal { realm: r, .. } => *r,
                    _ => return None,
                };
                (r == realm).then_some((body, row))
            })
            .collect())
    }

    /// Retire `realm` whole: [`Administration::shred`] its keys, unless they
    /// are shredded already, then delete in one commit the namespaces
    /// declared for it by statement and its graphs' column catalogue, each
    /// row as the catalogue stores it ([`Administration::stored_columns_of`]).
    /// A shredded realm's keys are destroyed whole by the ring, which needs
    /// no catalogue row to finish a shred, so its column catalogue goes at
    /// once — the rows a namespace's drop kept for a live generation too.
    ///
    /// The keys go first: a stop between the two leaves the realm shredded,
    /// as `DESTROY KEYS` leaves it, and the drop's `request` — the one
    /// approved, which stays pending — approved again deletes the rest, or
    /// with none, `DROP REALM` asked again. A declaration is deleted from the
    /// catalogue and stays in the registry, which only grows while the
    /// server runs — a session never sees a coordinate go: until the next
    /// start the realm's namespaces stay declared, each refused with its
    /// realm and listed shredded, and from the next start they are declared
    /// no more, nor counted among the tenants the server divides itself
    /// between. Returns how many keys were destroyed, and how many
    /// declarations deleted.
    fn execute_drop_realm(&self, realm: Realm, request: Option<&str>) -> Result<(usize, usize), AdminRefusal> {
        let ar = self
            .store
            .at_rest()
            .ok_or_else(|| invalid("this server does not encrypt at rest"))?;
        let shred = if ar.ring().is_shredded(realm).unwrap_or(false) && self.live.load().is_shredded(realm) {
            Ok(0)
        } else {
            self.shred(realm)
        };
        if shred.is_err() && !ar.ring().is_shredded(realm).unwrap_or(false) {
            // Not recorded: nothing of the realm was changed.
            return shred.map(|n| (n, 0));
        }
        let freed = {
            let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
            // The approved request stays pending, so the statement asked
            // again is refused as asked already.
            let stopped = |r: AdminRefusal| {
                let again = match request {
                    Some(id) => format!(
                        "Approving request {id} again deletes them — or, once it has expired, DROP REALM {} asked again",
                        realm.0
                    ),
                    None => format!("DROP REALM {} again deletes them", realm.0),
                };
                let refusal = failed(format!(
                    "realm {} is shredded — nothing of it opens — but deleting its namespaces' declarations and its \
                     graphs' column catalogue stopped: {}. {again}",
                    realm.0, r.message
                ));
                match r.custodian() {
                    Some((at, cause)) => refusal.with_keys_unavailable(at, cause),
                    None => refusal,
                }
            };
            let declared = self.declared_by_statement(realm).map_err(&stopped)?;
            let columns = self.stored_columns_of(realm).map_err(&stopped)?;
            let mut writes: Vec<SystemWrite> = declared
                .iter()
                .map(|(body, row)| SystemWrite::Delete {
                    kind: row.kind(),
                    partition: PARTITION,
                    body: body.clone(),
                })
                .collect();
            writes.extend(columns.into_iter().map(|(body, row)| SystemWrite::Delete {
                kind: row.kind(),
                partition: PARTITION,
                body,
            }));
            let mut next = PolicySnapshot::clone(&self.live.load());
            let graphs: Vec<Namespace> = next
                .column_graphs()
                .filter(|((r, _), _)| *r == realm)
                .map(|((_, n), _)| *n)
                .collect();
            for n in graphs {
                next.forget_columns(realm, n);
            }
            self.commit(writes, next).map_err(&stopped)?;
            declared.len()
        };
        sometimes!("admin.a realm was dropped", true);
        counted!("admin.realms dropped");
        Ok((shred?, freed))
    }

    /// `SET LEGAL HOLD ON REALM r` (remediation plan M35): the audit trail
    /// keeps realm `r`'s records past their retention — each rotation stops
    /// at the realm's oldest retained record — until a release of it is
    /// approved. A security administrator's, and at once: a hold only keeps
    /// records longer. On the record first, under the realm held; then the
    /// catalogue keeps the hold, so the next start holds the realm again
    /// before the trail's first rotation; then the trail holds the realm,
    /// with a record of its own. In that order a stop between the two errs
    /// toward keeping records: the next start holds what the catalogue kept.
    /// A trail that does not confirm the hold leaves it kept, and the
    /// statement is refused, saying so; run again, it hands the trail the
    /// hold again, as it does for a realm held already.
    ///
    /// A release of the realm that waits for its approval is withdrawn, on
    /// the record and in the same commit: a realm has one hold, so the
    /// approval would lift the hold this statement was just told stands.
    fn set_legal_hold(&self, cx: &mut AdminContext<'_>, word: &'static str, realm: Realm) -> Result<QueryResult, AdminRefusal> {
        if !cx.caller.policy.has_right(AdminRight::ManageLegalHolds) {
            return Err(deny(cx, word, format!("realm {}", realm.0), "this session may not place a legal hold".into()));
        }
        if reserved_realm(realm) && realm != SYSTEM_REALM {
            return Err(invalid(format!(
                "realm {} is the server's own, and no record is filed under it: the server's records are filed \
                 under realm {}, which a hold on realm {} keeps",
                realm.0, SYSTEM_REALM.0, SYSTEM_REALM.0
            )));
        }
        let Some(trail) = self.trail.get() else {
            return Err(invalid(format!("{NO_TRAIL}, so it holds no record to keep")));
        };
        // Taken before `lock`, as an approval takes them: the approval of a
        // release this withdraws — one of this realm's — runs wholly before
        // it, or not at all.
        let _approving = self.approving.hold(realm);
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let now = cx.caller.now_ms;
        let release = RequestOp::ReleaseLegalHold(realm);
        let waiting: Vec<PendingRequest> = self
            .requests
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|r| r.op == release && !r.expired(now))
            .cloned()
            .collect();
        let held = self.holds.lock().unwrap_or_else(|e| e.into_inner()).contains_key(&realm);
        ddl_on(cx, word, DdlTarget::realm(realm))?;
        let mut writes = Vec::with_capacity(waiting.len() + 1);
        for r in &waiting {
            record(cx, AuditEvent::privileged_on("withdraw RELEASE LEGAL HOLD", SchemaName(r.op.describe())))?;
            writes.push(self.delete(&CatalogueRow::Request(r.clone()))?);
        }
        if !held {
            writes.push(self.put(&CatalogueRow::LegalHold { realm, since_ms: now })?);
        }
        if !writes.is_empty() {
            let next = PolicySnapshot::clone(&self.live.load());
            self.commit(writes, next)?;
        }
        {
            let mut requests = self.requests.lock().unwrap_or_else(|e| e.into_inner());
            for r in &waiting {
                requests.remove(&r.id);
            }
        }
        // Placed again, it keeps when it was first placed, as its row does.
        self.holds.lock().unwrap_or_else(|e| e.into_inner()).entry(realm).or_insert(now);
        if !held {
            sometimes!("admin.a legal hold was placed by statement", true);
            counted!("admin.legal holds placed");
        }
        trail.legal_hold(realm, true, crate::audit::trail_wait(HOLD_WAIT)).map_err(|_| {
            AdminRefusal::new(
                engram_bolt::AUDIT_UNAVAILABLE,
                format!(
                    "the legal hold on realm {} is kept in the security catalogue, but the audit trail did not \
                     confirm it: until the trail takes it, a rotation may drop the realm's records past their \
                     retention. Run the statement again; from the next start the server holds the realm",
                    realm.0
                ),
            )
        })?;
        Ok(hold_status(realm, "held"))
    }

    /// `RELEASE LEGAL HOLD ON REALM r` (remediation plan M35): after it, the
    /// trail's next rotation drops what the hold kept past its retention,
    /// which nothing brings back. So it waits for a second security
    /// administrator, as every operation that cannot be undone does; with
    /// `[auth] dual_control = false`, a weakened default, it runs at once.
    /// A server that keeps no trail refuses it, by name, and so does its
    /// approval: the catalogue keeps the hold until a server whose trail
    /// records the release releases it.
    fn release_legal_hold(
        &self,
        cx: &mut AdminContext<'_>,
        word: &'static str,
        realm: Realm,
    ) -> Result<QueryResult, AdminRefusal> {
        if !cx.caller.policy.has_right(AdminRight::ManageLegalHolds) {
            return Err(deny(cx, word, format!("realm {}", realm.0), "this session may not release a legal hold".into()));
        }
        self.trail_for_a_release()?;
        if !self.holds.lock().unwrap_or_else(|e| e.into_inner()).contains_key(&realm) {
            return Err(invalid(format!("realm {} is under no legal hold", realm.0)));
        }
        if !self.options.dual_control {
            ddl_on(cx, word, DdlTarget::realm(realm))?;
            if let Some(untaken) = self.execute_release_legal_hold(realm)? {
                return Err(untaken);
            }
            return Ok(hold_status(realm, "released"));
        }
        self.request(cx, RequestOp::ReleaseLegalHold(realm), "request RELEASE LEGAL HOLD")
    }

    /// The trail a hold's release is recorded in, or the refusal of a
    /// release where none is kept: a release that nothing records would lift
    /// a hold placed while a trail was kept, and the next boot that keeps
    /// one would rotate away what it held.
    fn trail_for_a_release(&self) -> Result<&crate::audit::AuditHandle, AdminRefusal> {
        self.trail.get().ok_or_else(|| {
            invalid(format!(
                "{NO_TRAIL}, so nothing would record the release: the security catalogue keeps the hold until \
                 a server that keeps the trail releases it"
            ))
        })
    }

    /// Lift the legal hold on `realm`, on the record already: out of the
    /// catalogue first, then out of the trail, with the trail's record of
    /// it. In that order a failure between the two errs toward keeping
    /// records. `Err` is a release that did not happen; `Ok(Some)`, one the
    /// catalogue took and the trail did not confirm — reported by the caller
    /// once what the release consumes is consumed, for it happened: the
    /// trail keeps the realm's records until it takes the release, or until
    /// the server next starts.
    fn execute_release_legal_hold(&self, realm: Realm) -> Result<Option<AdminRefusal>, AdminRefusal> {
        let trail = self.trail_for_a_release()?;
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        if !self.holds.lock().unwrap_or_else(|e| e.into_inner()).contains_key(&realm) {
            return Err(invalid(format!("realm {} is under no legal hold", realm.0)));
        }
        let row = CatalogueRow::LegalHold { realm, since_ms: 0 };
        let next = PolicySnapshot::clone(&self.live.load());
        self.commit(vec![self.delete(&row)?], next)?;
        self.holds.lock().unwrap_or_else(|e| e.into_inner()).remove(&realm);
        sometimes!("admin.a legal hold was released", true);
        counted!("admin.legal holds released");
        Ok(trail.legal_hold(realm, false, crate::audit::trail_wait(HOLD_WAIT)).err().map(|_| {
            failed(format!(
                "the legal hold on realm {} is released in the security catalogue, but the audit trail did not \
                 confirm the release: the trail keeps the realm's records until it takes the release, or until \
                 the server next starts",
                realm.0
            ))
        }))
    }

    /// `SHOW LEGAL HOLDS`: the legal holds in force — each held realm, when
    /// its hold was placed, and the release of it that waits for approval,
    /// if one does — to a security administrator, who places and releases
    /// them, and to the auditor. From the holds the catalogue keeps, which a
    /// boot reads and every hold and release changes; on the record as a
    /// listing, as `SHOW REQUESTS` is. Only the audit export showed them,
    /// so an operator could place and release a hold and not see which
    /// stood.
    /// `BACKUP STORE TO '<dir>'` (ledger L-2180): an online backup of the
    /// paged store, taken on a thread of its own while the server serves
    /// ([`crate::paged_backup`]). One at a time. Started and ended on the
    /// audit trail as privileged events naming the directory; a store that
    /// does not seal at rest is backed up in the clear, which the answer and
    /// the record both say. No second principal: a backup destroys nothing,
    /// and a sealed store's backup holds no key.
    fn backup_store(&self, cx: &mut AdminContext<'_>, word: &'static str, to: &str) -> Result<QueryResult, AdminRefusal> {
        if !cx.caller.policy.has_right(AdminRight::BackupStore) {
            return Err(deny(cx, word, "the store".into(), "this session may not back up the store".into()));
        }
        let Some(source) = self.options.backup.clone() else {
            return Err(AdminRefusal::new(
                "Neo.ClientError.Statement.SemanticError",
                "BACKUP STORE backs up a paged store, and this server keeps none: a --data-dir is backed up with \
                 `engram-server backup --data-dir DIR --out FILE`",
            ));
        };
        let run = match self.begin_backup(to, cx.caller.now_ms, false, |event| record(cx, event)) {
            Ok(run) => run,
            Err(NotBegun::Running(run)) => {
                return Err(AdminRefusal::new(
                    "Neo.TransientError.General.DatabaseUnavailable",
                    format!(
                        "BACKUP STORE: a backup to '{}' is running, started {}: one backup at a time (SHOW BACKUP)",
                        run.to,
                        format_rfc3339(run.started_ms)
                    ),
                ));
            }
            Err(NotBegun::Refused(e)) => return Err(e),
        };
        let sealed = run.sealed;
        let control = Arc::clone(&source.control);
        let job = self.backup_job(source, run);
        // How the backup ended is in `SHOW BACKUP`, on the trail and in the
        // log, which the run itself sees to: nothing waits for its answer.
        let spawned = control.spawn("engram-backup", move || {
            let _ = run_backup(job);
        });
        if let Err(e) = spawned {
            self.backups.lock().unwrap_or_else(|e| e.into_inner()).running = None;
            return Err(AdminRefusal::new(
                "Neo.DatabaseError.General.UnknownError",
                format!("BACKUP STORE: the backup's thread could not be started: {e}"),
            ));
        }
        let note = if sealed {
            "sealed at rest: the backup holds no key, and opens only with the store's".to_string()
        } else {
            "THE STORE IS NOT SEALED AT REST: this backup is in the clear on disk".to_string()
        };
        Ok(QueryResult {
            columns: vec!["destination".into(), "state".into(), "sealed".into(), "note".into()],
            rows: vec![vec![text(to.to_string()), text("started".to_string()), Value::Bool(sealed), text(note)]],
        })
    }

    /// `SHOW BACKUP` (ledger L-2180): the backup running, or the last one and
    /// how it ended; no row when none has run since the server started.
    fn show_backup(&self, cx: &mut AdminContext<'_>, word: &'static str) -> Result<QueryResult, AdminRefusal> {
        if !cx.caller.policy.has_right(AdminRight::BackupStore) {
            return Err(deny(cx, word, "backups".into(), "this session may not see the store's backups".into()));
        }
        listed(cx, word)?;
        let state = self.backups.lock().unwrap_or_else(|e| e.into_inner());
        let row = |run: &BackupRun, state: &str, ended: Option<u64>, done: Option<&BackupDone>, error: Option<&str>| {
            vec![
                text(run.to.clone()),
                text(state.to_string()),
                text(format_rfc3339(run.started_ms)),
                ended.map_or(Value::Null, |t| text(format_rfc3339(t))),
                Value::Bool(run.sealed),
                done.map_or(Value::Null, |d| Value::Int(d.segments as i64)),
                done.map_or(Value::Null, |d| Value::Int(d.bytes as i64)),
                done.map_or(Value::Null, |d| Value::Int(d.records as i64)),
                error.map_or(Value::Null, |e| text(e.to_string())),
            ]
        };
        let rows = match (&state.running, &state.last) {
            (Some(run), _) => vec![row(run, "running", None, None, None)],
            (None, Some((run, ended, Ok(d)))) => vec![row(run, "finished", Some(*ended), Some(d), None)],
            (None, Some((run, ended, Err(e)))) => vec![row(run, "failed", Some(*ended), None, Some(e))],
            (None, None) => Vec::new(),
        };
        Ok(QueryResult {
            columns: ["destination", "state", "started", "ended", "sealed", "segments", "bytes", "records", "error"]
                .iter()
                .map(|c| (*c).to_string())
                .collect(),
            rows,
        })
    }

    /// Take the one place a backup runs in (ledger L-2180), for a backup to
    /// `to` begun at `started_ms`: under the lock that keeps a second backup
    /// from beginning between the look and the taking, with its start put on
    /// the audit trail first, by `record` — `backup started`, `scheduled
    /// backup started` for the schedule's, and `, in the clear` after either
    /// for a store that does not seal at rest. The statement's and the
    /// schedule's one way in (ledger L-2377), so neither begins while the
    /// other runs, and each is refused or skipped by the same look.
    fn begin_backup(
        &self,
        to: &str,
        started_ms: u64,
        scheduled: bool,
        record: impl FnOnce(AuditEvent) -> Result<(), AdminRefusal>,
    ) -> Result<BackupRun, NotBegun> {
        let sealed = self.store.at_rest().is_some();
        let mut state = self.backups.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(run) = &state.running {
            return Err(NotBegun::Running(run.clone()));
        }
        let what = match (scheduled, sealed) {
            (false, true) => "backup started",
            (false, false) => "backup started, in the clear",
            (true, true) => "scheduled backup started",
            (true, false) => "scheduled backup started, in the clear",
        };
        record(AuditEvent::privileged_on(what, SchemaName(to.to_string()))).map_err(NotBegun::Refused)?;
        let run = BackupRun {
            to: to.to_string(),
            started_ms,
            sealed,
            scheduled,
        };
        state.running = Some(run.clone());
        Ok(run)
    }

    /// What the backup `run`, begun ([`Administration::begin_backup`]), runs
    /// with: the store, the trail as it is now, the state `SHOW BACKUP`
    /// reads, the server's clock and `source`.
    fn backup_job(&self, source: BackupSource, run: BackupRun) -> BackupJob {
        BackupJob {
            store: self.store.clone(),
            trail: self.trail.get().cloned(),
            backups: Arc::clone(&self.backups),
            clock: self.options.clock,
            source,
            run,
        }
    }

    /// One round of the backup schedule (ledger L-2377), on the calling
    /// thread: a backup into `schedule.dir`, under a name made from the
    /// moment the server's own clock gives (`AdminOptions::clock`, as a
    /// statement's is, never the ambient time), begun as a `BACKUP STORE` is
    /// and run to its end by the same body ([`run_backup`]). A round that
    /// finds a backup running — a statement's: a round waits for its own —
    /// is skipped, and says so in the log. A round is not begun without room
    /// on its directory's volume for its copy and the reserve kept free
    /// beside it. Once its backup finished, the directory is pruned to the
    /// newest `schedule.keep` complete backups ([`prune_scheduled_backups`]),
    /// the round's own always kept; a round whose backup failed deletes the
    /// partial copy it made itself, and no backup. Its records are the
    /// system's, as a statement's end is: `scheduled backup started`, then
    /// `scheduled backup finished` or `scheduled backup failed`. A round that
    /// fails is counted (`engram_backup_failures_total`), whether it failed
    /// before its backup began or in it. The schedule's thread runs it once a
    /// period ([`Administration::start_backup_schedule`]); a test runs it in
    /// the period's place.
    fn scheduled_backup_round(&self, schedule: &BackupSchedule) -> ScheduledRound {
        // A round that fails before its backup begins is counted here; one
        // that fails in it, by the backup's own body.
        let not_begun = |why: String| {
            crate::counters::BACKUPS_FAILED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            ScheduledRound::Failed(why)
        };
        let Some(source) = self.options.backup.clone() else {
            return not_begun("this server keeps no paged store to back up".into());
        };
        let started_ms = (self.options.clock)();
        let to = schedule.dir.join(scheduled_backup_name(started_ms)).display().to_string();
        // Whether the round's directory was there before it began: one that
        // was is not the round's to delete, whatever it holds.
        let there_before = std::path::Path::new(&to).exists();
        // The directory itself, made readable by the server's user alone
        // where the schedule makes it (one already there keeps its mode),
        // so its volume can be asked for room.
        if let Err(e) = crate::paged_backup::private_dir(&schedule.dir) {
            return not_begun(format!(
                "the backup directory could not be made ({e}): the backup to '{to}' was not begun"
            ));
        }
        // ROOM on the backup's own volume, before anything is begun: the
        // copy takes the store's segments and its log, and a tenth of the
        // segments more for what is sealed while it runs; and the reserve
        // stays free beside it. The directory may be on the write-ahead
        // log's volume, and a log that cannot grow stops the server; a
        // schedule that ran out of room would fill the disk round after round
        // (a loaded server's store disk filled once, 2026-11-04, and took the
        // service down for hours). Refused below that, and nothing written.
        let segments = crate::paged_backup::store_bytes(&source.paged_dir);
        let log = engram_log::wal_path(&source.paged_dir)
            .ok()
            .and_then(|wal| std::fs::metadata(wal).ok())
            .map_or(0, |m| m.len());
        let copy = segments.saturating_add(log).saturating_add(segments / 10);
        let reserve = match schedule.reserve_bytes {
            Some(bytes) => bytes,
            None => match fs4::total_space(&schedule.dir) {
                Ok(total) => (total / 20).max(BACKUP_RESERVE_FLOOR_BYTES),
                Err(e) => {
                    return not_begun(format!(
                        "the backup directory's volume size could not be read ({e}), which the reserve kept free \
                         on it is judged by: the backup to '{to}' was not begun"
                    ));
                }
            },
        };
        match fs4::available_space(&schedule.dir) {
            Ok(free) if free < copy.saturating_add(reserve) => {
                return not_begun(format!(
                    "the backup directory's volume has {} MB free, under the {} MB the copy takes (the store's \
                     segments, {} MB, its log, {} MB, and a tenth of the segments more) and the {} MB reserve kept \
                     free beside it (--backup-reserve-mb): the backup to '{to}' was not begun",
                    free >> 20,
                    copy >> 20,
                    segments >> 20,
                    log >> 20,
                    reserve >> 20
                ));
            }
            Ok(_) => {}
            Err(e) => {
                return not_begun(format!(
                    "the backup directory's free space could not be read ({e}): the backup to '{to}' was not begun"
                ));
            }
        }
        let trail = self.trail.get().cloned();
        let control = Arc::clone(&source.control);
        let begun = self.begin_backup(&to, started_ms, true, |event| match &trail {
            // The system's record, filed as the end's is. A stop cuts its
            // wait short and refuses it, and no backup is begun off the
            // record: the round ends there.
            Some(t) => t
                .durable_unless(
                    SYSTEM_REALM,
                    None,
                    None,
                    event,
                    std::time::Duration::from_secs(30),
                    &|| control.stopping(),
                )
                .map(|_| ())
                .map_err(|_| AdminRefusal::audit_unavailable()),
            None => Ok(()),
        });
        let run = match begun {
            Ok(run) => run,
            Err(NotBegun::Running(other)) => {
                engram_observe::log_line!(
                    "[engram-server] the scheduled backup to '{to}' is skipped this round: a backup to '{}' is \
                     running, started {}; the next round is a period from now",
                    other.to,
                    format_rfc3339(other.started_ms)
                );
                return ScheduledRound::Skipped;
            }
            Err(NotBegun::Refused(_)) => {
                return not_begun(format!(
                    "the audit trail did not take the record of the start of the backup to '{to}', so it was not begun"
                ));
            }
        };
        match run_backup(self.backup_job(source, run)) {
            Ok(_) => {
                // Spared: the round's own backup, which a clock set back
                // names below the backups already there, so that keeping
                // the newest by name would delete it; and a statement's
                // backup begun since this one ended, which may be running
                // into the same directory under a name of the schedule's.
                let running = self
                    .backups
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .running
                    .as_ref()
                    .map(|r| std::path::PathBuf::from(&r.to));
                let own = std::path::Path::new(&to);
                let spare: Vec<&std::path::Path> = std::iter::once(own).chain(running.as_deref()).collect();
                prune_scheduled_backups(&schedule.dir, schedule.keep, &spare);
                ScheduledRound::Finished
            }
            Err(e) => {
                // The round's own partial copy goes: a schedule that fails
                // round after round must not leave a store's size behind each
                // time. Only a directory this round made — absent before the
                // round began — that holds the marker of a backup left
                // incomplete; a directory that was there before, and every
                // other backup, is kept.
                let partial = std::path::Path::new(&to);
                if !there_before && partial.join(crate::paged_backup::INCOMPLETE).is_file() {
                    match std::fs::remove_dir_all(partial) {
                        Ok(()) => engram_observe::log_line!(
                            "[engram-server] the backup schedule deleted its failed round's partial copy '{to}'"
                        ),
                        Err(rm) => engram_observe::log_warn!(
                            "[engram-server] the backup schedule could not delete its failed round's partial copy \
                             '{to}': {rm}"
                        ),
                    }
                }
                ScheduledRound::Failed(e)
            }
        }
    }

    /// Start the backup schedule (ledger L-2377, `--backup-dir`) on a thread
    /// of the control this administration's paged store was given for
    /// `BACKUP STORE`, so a server's stop wakes it out of its wait at once,
    /// ends a backup it runs at that backup's next run of blocks, and joins
    /// it. The first round is due a period after the newest complete backup
    /// the directory holds, by its name — at once when it holds none, or when
    /// that one is a period old already — and each round after a period
    /// after the one before: a server restarted more often than its period
    /// still backs up once a period. As it starts it sets the gauge of the
    /// last backup that finished to that newest one, never later than the
    /// server's clock, so a restart does not read as a store never backed up.
    /// Refused for a server that keeps no paged store, and when the thread
    /// cannot be started.
    pub fn start_backup_schedule(self: &Arc<Self>, schedule: BackupSchedule) -> std::io::Result<()> {
        let Some(source) = self.options.backup.as_ref() else {
            return Err(std::io::Error::other(format!(
                "the backup schedule into {} backs up a paged store, and this server keeps none",
                schedule.dir.display()
            )));
        };
        let control = Arc::clone(&source.control);
        let newest = newest_complete_backup(&schedule.dir);
        let every_ms = u64::try_from(schedule.every.as_millis()).unwrap_or(u64::MAX);
        let now = (self.options.clock)();
        if let Some(secs) = seeded_last_success(newest, now) {
            crate::counters::BACKUP_LAST_SUCCESS_SECONDS.store(secs, std::sync::atomic::Ordering::Relaxed);
        }
        // Never more than a period: a newest backup named ahead of the
        // clock, which a clock set back leaves, holds the schedule up no
        // longer than one.
        let mut wait = newest.map_or(std::time::Duration::ZERO, |at| {
            std::time::Duration::from_millis(at.saturating_add(every_ms).saturating_sub(now)).min(schedule.every)
        });
        engram_observe::log_line!(
            "[engram-server] backup schedule: the paged store every {} s into '{}', the newest {} complete \
             backup(s) kept; the first round in {} s",
            schedule.every.as_secs(),
            schedule.dir.display(),
            schedule.keep,
            wait.as_secs()
        );
        let admin = Arc::clone(self);
        let stop = Arc::clone(&control);
        control.spawn("engram-backup-schedule", move || {
            // The control's own wait, which a stop ends at once: a period
            // is a day by default, and a sleep would hold a close for it.
            while !stop.wait(wait) {
                if let ScheduledRound::Failed(why) = admin.scheduled_backup_round(&schedule) {
                    engram_observe::log_warn!(
                        "[engram-server] the backup schedule's round failed: {why}; no backup in '{}' is deleted \
                         until a round's backup finishes",
                        schedule.dir.display()
                    );
                }
                wait = schedule.every;
            }
        })
    }

    fn show_legal_holds(&self, cx: &mut AdminContext<'_>, word: &'static str) -> Result<QueryResult, AdminRefusal> {
        let p = cx.caller.policy;
        if ![AdminRight::ManageLegalHolds, AdminRight::ReadAudit].into_iter().any(|r| p.has_right(r)) {
            return Err(deny(cx, word, "legal holds".into(), "this session may not list legal holds".into()));
        }
        listed(cx, word)?;
        let now = cx.caller.now_ms;
        let releases: BTreeMap<Realm, String> = {
            let pending = self.requests.lock().unwrap_or_else(|e| e.into_inner());
            let ran = self.ran.lock().unwrap_or_else(|e| e.into_inner());
            pending
                .values()
                .filter(|r| !r.expired(now) && !ran.contains(&r.id))
                .filter_map(|r| match r.op {
                    RequestOp::ReleaseLegalHold(realm) => Some((realm, r.id.clone())),
                    _ => None,
                })
                .collect()
        };
        let rows = self
            .holds
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(realm, since_ms)| {
                vec![
                    Value::Int(i64::from(realm.0)),
                    text(format_rfc3339(*since_ms)),
                    releases.get(realm).map_or(Value::Null, |id| text(id.clone())),
                ]
            })
            .collect();
        Ok(table(&["realm", "held_since", "release_request"], rows))
    }

    /// `ERASE SUBJECT 'sub@iss'` (remediation plan M35): the subject's
    /// pseudonyms stop resolving in every realm of the audit trail, and the
    /// claims failed logins made in its name with them, which nothing undoes.
    /// So it waits for a second security administrator, as every operation
    /// that cannot be undone does; with `[auth] dual_control = false`, a
    /// weakened default, it runs at once. Nobody erases itself: its own acts
    /// would no longer name it. A server that keeps no trail refuses it, by
    /// name, and so does its approval.
    ///
    /// The statement's records name no subject: the request's names the
    /// operation, and the trail records each pseudonym the erasure unlinks.
    ///
    /// Not while a legal hold keeps records that name the subject
    /// ([`Administration::refuse_erasure_under_a_hold`]): refused by name,
    /// asked or approved, until the hold is released.
    fn erase_subject(
        &self,
        cx: &mut AdminContext<'_>,
        word: &'static str,
        issuer: &str,
        subject: &str,
    ) -> Result<QueryResult, AdminRefusal> {
        if !cx.caller.policy.has_right(AdminRight::EraseSubjects) {
            return Err(deny(cx, word, "subjects".into(), "this session may not erase a subject".into()));
        }
        // The request keeps both in the catalogue until it is approved, and
        // a row there holds no longer a string. An identity may be longer
        // than a grantee: a token's subject is bounded only by its
        // credential's, and a failed login's claim keeps the start of a
        // longer name, which the trail finds it by.
        let most = engram_authz::catalogue::MAX_ROW_STRING;
        for (what, name) in [("subject", subject), ("issuer", issuer)] {
            if name.len() > most {
                return Err(invalid(format!(
                    "a subject's {what} is at most {most} bytes, the longest name the security catalogue keeps \
                     a request for, and this one is {}",
                    name.len()
                )));
            }
        }
        if subject.eq_ignore_ascii_case(cx.caller.principal.subject()) {
            sometimes!("admin.an administrator was refused its own erasure", true);
            return Err(deny(
                cx,
                word,
                "subjects".into(),
                "an administrator does not erase itself: a second administrator asks".into(),
            ));
        }
        self.erasure_trail()?;
        self.refuse_erasure_under_a_hold(issuer, subject, None, self.options.dual_control)?;
        let op = RequestOp::EraseSubject {
            issuer: issuer.to_string(),
            subject: subject.to_string(),
        };
        if !self.options.dual_control {
            ddl(cx, word)?;
            // Before it is handed to the trail: a request for it made while
            // dual control was on names the subject too, and the trail's
            // record of this erasure names no request of it, so left listed
            // after the erasure, approved, it would unlink again whatever the
            // subject was recorded under since. Refused here, nothing is
            // erased, as the refusal says; taken out, such a request is not
            // put back if the trail erases nothing, since this statement asks
            // for what it asked, and run again it erases.
            self.erasure_requests_used_up(&op).map_err(|mut e| {
                e.message.push_str(
                    "; ERASE SUBJECT is refused, and nothing was erased: a request for the erasure made while dual \
                     control was on could not be taken out of the catalogue first",
                );
                e
            })?;
            return match self.execute_erase_subject(issuer, subject, None)? {
                Some(n) => Ok(table(&["pseudonyms_erased"], vec![vec![Value::Int(n as i64)]])),
                None => Err(unconfirmed_erasure()),
            };
        }
        self.request(cx, op, "request ERASE SUBJECT")
    }

    /// Take out of the catalogue, in one commit, every request for the
    /// erasure `op`, and forget them: each names the subject, which the
    /// erasure is to leave nowhere. An erasure changes the trail and not the
    /// catalogue, so no request for it goes in the erasure's own write. An
    /// approval takes its own out once the trail has made the erasure — the
    /// trail records, with it, that it was made for that request, so a write
    /// that fails here, or a stop before it, leaves a request an approval
    /// after the restart settles without erasing again
    /// ([`Administration::erasure_made_before`]) — and beside it the others
    /// are each lapsed unapproved, since a second is refused while one is
    /// pending. An erasure run at once takes out, before the trail is handed
    /// it, any made while dual control was on, which the trail's record of
    /// it names none of. `Err` is a write that failed, and every request is
    /// kept.
    fn erasure_requests_used_up(&self, op: &RequestOp) -> Result<(), AdminRefusal> {
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let listed: Vec<PendingRequest> = self
            .requests
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|r| r.op == *op)
            .cloned()
            .collect();
        if listed.is_empty() {
            return Ok(());
        }
        let writes = listed
            .iter()
            .map(|r| self.delete(&CatalogueRow::Request(r.clone())))
            .collect::<Result<Vec<_>, _>>()?;
        self.commit(writes, PolicySnapshot::clone(&self.live.load()))?;
        let mut requests = self.requests.lock().unwrap_or_else(|e| e.into_inner());
        let mut ran = self.ran.lock().unwrap_or_else(|e| e.into_inner());
        let mut unconfirmed = self.erasures_unconfirmed.lock().unwrap_or_else(|e| e.into_inner());
        for r in &listed {
            requests.remove(&r.id);
            ran.remove(&r.id);
            unconfirmed.remove(&r.id);
        }
        Ok(())
    }

    /// Whether the trail made approved erasure `req` already: an approval
    /// before a restart, which could not then take the request out of the
    /// catalogue (L-1706). The trail records, with the erasure, the request
    /// it was made for ([`engram_audit::ERASURE_MADE_FOR`]). Asked of a
    /// request the catalogue held when this server started
    /// (`erasures_restored`), and of one approved since whose erasure the
    /// trail took and did not confirm in time (`erasures_unconfirmed`,
    /// L-1797): any other made since was approved, if at all, here, and this
    /// server knows whether it ran (`ran`). `Err` when the trail does not
    /// answer — whether the erasure was made is not known — and the request
    /// stays pending.
    fn erasure_made_before(&self, req: &PendingRequest) -> Result<bool, AdminRefusal> {
        let unconfirmed = self.erasures_unconfirmed.lock().unwrap_or_else(|e| e.into_inner()).contains(&req.id);
        if !unconfirmed && !self.erasures_restored.contains(&req.id) {
            return Ok(false);
        }
        let trail = self.erasure_trail()?;
        trail.erasure_made_for(&req.id, req.created_ms, crate::audit::trail_wait(ERASURE_WAIT)).map_err(|_| {
            let why = "the audit trail did not answer whether its erasure was made before the server last started";
            still_pending(req, AdminRefusal::audit_unavailable(), why)
        })
    }

    /// Whether a request for `op` is listed. Asked before `lock` by a
    /// statement that may withdraw one ([`Administration::withdrawing`]),
    /// which then takes `approving` first, as `SET LEGAL HOLD` does: an
    /// approval of the request already reading it runs wholly before the
    /// withdrawal, or not at all — read, then made anew under it, what it
    /// names would be found in place no longer, and the approval would act
    /// on what the statement made. Only then: the rest of such statements
    /// wait on no other tenant's approval.
    fn listed(&self, op: &RequestOp) -> bool {
        self.requests.lock().unwrap_or_else(|e| e.into_inner()).values().any(|r| r.op == *op)
    }

    /// The unexpired requests for `op`, each put on the record withdrawn as
    /// `what` — asked under `lock` by a statement that makes anew what `op`
    /// removes, which deletes them in its own write and then forgets them
    /// ([`Administration::forget_withdrawn`]), as `SET LEGAL HOLD` withdraws
    /// a release. What such a request names is gone: its operation ran, and
    /// its row could not be deleted then, or what it names went some other
    /// way. Approved after the statement — after a restart, which no longer
    /// knows that it ran — it would act on what the statement made, on no
    /// decision about that: a `DROP COLUMN KEY` destroy a key made again
    /// under its name, a `DECRYPT FORCE` decrypt a property encrypted again.
    fn withdrawing(&self, cx: &mut AdminContext<'_>, op: &RequestOp, what: &'static str) -> Result<Vec<PendingRequest>, AdminRefusal> {
        let now = cx.caller.now_ms;
        let listed: Vec<PendingRequest> = self
            .requests
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|r| r.op == *op && !r.expired(now))
            .cloned()
            .collect();
        for r in &listed {
            record(cx, AuditEvent::privileged_on(what, SchemaName(r.op.recorded())))?;
        }
        Ok(listed)
    }

    /// Forget the requests [`Administration::withdrawing`] found, once the
    /// write that deleted their rows committed.
    fn forget_withdrawn(&self, withdrawn: &[PendingRequest]) {
        if withdrawn.is_empty() {
            return;
        }
        let mut requests = self.requests.lock().unwrap_or_else(|e| e.into_inner());
        let mut ran = self.ran.lock().unwrap_or_else(|e| e.into_inner());
        for r in withdrawn {
            requests.remove(&r.id);
            ran.remove(&r.id);
        }
        counted!("admin.requests withdrawn by a statement that made anew what they named", withdrawn.len() as u64);
    }

    /// The trail an erasure is made in, or the refusal of one where none is
    /// kept: with no trail there is no subject to erase.
    fn erasure_trail(&self) -> Result<&crate::audit::AuditHandle, AdminRefusal> {
        self.trail
            .get()
            .ok_or_else(|| invalid(format!("{NO_TRAIL}, so it holds no subject to erase")))
    }

    /// Erase `subject` of `issuer` from the trail, on the record already.
    /// `Err` is an erasure the trail did not take, so nothing was erased —
    /// among them one a legal hold keeps the subject's records from, which
    /// the trail asks again as it erases, of the holds the catalogue keeps
    /// and its own, one it refused for want of the note that finishes it
    /// after a crash, and one it refused because the chain's file refuses
    /// every write — or one it made whose records the sync did not make
    /// durable, which may be done or yet be, or did not attest, which is
    /// done, and whose approval's request is left pending as a refused one's
    /// is; `Ok(None)`, one it took and did
    /// not confirm in time;
    /// `Ok(Some)`, how many pseudonyms no longer resolve, the subject table
    /// on disk holding it. `request` is the request an approval runs, which
    /// the trail records the erasure was made for (L-1706).
    fn execute_erase_subject(&self, issuer: &str, subject: &str, request: Option<&str>) -> Result<Option<u64>, AdminRefusal> {
        let trail = self.erasure_trail()?;
        let held = self.held_realms();
        let erased = match request {
            Some(id) => trail.erase_subject_for(id, issuer, subject, &held, crate::audit::trail_wait(ERASURE_WAIT)),
            None => trail.erase_subject_unless_held(issuer, subject, &held, crate::audit::trail_wait(ERASURE_WAIT)),
        };
        match erased {
            Ok(n) => {
                sometimes!("admin.a subject was erased by statement", true);
                counted!("admin.subjects erased");
                Ok(Some(n))
            }
            Err(crate::audit::ErasureUnconfirmed::NotTaken) => Err(AdminRefusal::audit_unavailable()),
            Err(crate::audit::ErasureUnconfirmed::Unconfirmed) => Ok(None),
            Err(crate::audit::ErasureUnconfirmed::Held(realm)) => Err(erasure_held(&[realm], request)),
            Err(crate::audit::ErasureUnconfirmed::Unnoted(why) | crate::audit::ErasureUnconfirmed::Unwritable(why)) => {
                Err(refused_erasure(&why, request))
            }
            // Made, and not durable: an approval's request stays pending,
            // since the record that the erasure was made for it may not be
            // on the disk either (L-1706).
            Err(crate::audit::ErasureUnconfirmed::Unsynced(why)) => Err(unsynced_erasure(&why, request)),
            // Made and on the disk, unattested: not confirmed, as no record
            // the trail did not attest is, and an approval's request stays
            // pending, settled when approved again.
            Err(crate::audit::ErasureUnconfirmed::Unattested(why)) => Err(unattested_erasure(&why, request)),
        }
    }

    /// The realms the catalogue keeps under a legal hold.
    fn held_realms(&self) -> BTreeSet<Realm> {
        self.holds.lock().unwrap_or_else(|e| e.into_inner()).keys().copied().collect()
    }

    /// Refuse the erasure of `subject` of `issuer`, by name, while a legal
    /// hold keeps records that may name it: a hold the catalogue keeps or
    /// the trail does, on a realm whose records the trail's subject table
    /// links to the subject — its own pseudonym, a claim made in its name,
    /// or, for a source, its address — or on any realm, for a subject that
    /// acts under the server's own pseudonyms, which any realm's records may
    /// carry (`engram_audit::AuditLog::held_naming`; the owner's decision of
    /// 2026-10-17). A hold preserves records for a legal claim, and an
    /// erasure would take from them whom they are about, which GDPR Art.
    /// 17(3)(e) lets wait; released, the hold holds nothing back. `request`
    /// is the request an approval leaves pending.
    ///
    /// `strict` where nothing after this asks again — a request, which
    /// erases nothing — and a trail that does not answer in time refuses it
    /// then, since whether a hold keeps the subject's records is not known.
    /// An erasure handed to the trail is asked again as the trail makes it,
    /// so for one the question unanswered is left to that.
    fn refuse_erasure_under_a_hold(
        &self,
        issuer: &str,
        subject: &str,
        request: Option<&str>,
        strict: bool,
    ) -> Result<(), AdminRefusal> {
        let trail = self.erasure_trail()?;
        let naming = match trail.holds_naming(issuer, subject, &self.held_realms(), crate::audit::trail_wait(ERASURE_WAIT)) {
            Ok(naming) => naming,
            Err(_) if strict => return Err(AdminRefusal::audit_unavailable()),
            Err(_) => return Ok(()),
        };
        if naming.is_empty() {
            return Ok(());
        }
        sometimes!("admin.an erasure was refused while a legal hold keeps its subject's records", true);
        Err(erasure_held(&naming, request))
    }

    fn show_requests(&self, cx: &mut AdminContext<'_>, word: &'static str) -> Result<QueryResult, AdminRefusal> {
        let p = cx.caller.policy;
        // A security administrator's own requests — BIND ORG, NO AUDIT
        // READS — are listed to it, as a key administrator's are.
        let lists = [AdminRight::ManageKeys, AdminRight::ManageGrants, AdminRight::ReadAudit];
        if !lists.into_iter().any(|r| p.has_right(r)) {
            return Err(deny(cx, word, "requests".into(), "this session may not list requests".into()));
        }
        listed(cx, word)?;
        let now = cx.caller.now_ms;
        let rows = self
            .requests
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|r| !r.expired(now))
            .map(|r| {
                vec![
                    text(r.id.clone()),
                    text(r.op.describe()),
                    text(format!("{}/{}", r.requester.0, r.requester.1)),
                    text(format_rfc3339(r.created_ms)),
                    text(format_rfc3339(r.expires_ms)),
                ]
            })
            .collect();
        Ok(table(&["id", "operation", "requested_by", "requested_at", "expires_at"], rows))
    }
}

// ─── D3 registration ────────────────────────────────────────────────────────

/// Administration, as a registered subsystem: the executor, its catalogue,
/// the column statements, and the keystore's change of custodian. The
/// server's own paths — its connections and TLS, its at-rest checks, its
/// backups — are [`crate::server_seam::ServerSeam`]'s. Nothing the
/// simulation sweeps reaches it — `engram-sim` builds no server — so its
/// events are driven, every one, by
/// `every_administrative_event_is_declared_and_fires`, which also fails an
/// `admin.` event the source fires and this does not declare.
pub struct AdminSeam;

impl Subsystem for AdminSeam {
    const NAME: &'static str = "admin";

    fn register() -> Registration {
        Registration::new()
            .crash_point("admin.between_retiring_a_reseals_old_generations_and_destroying_them")
            .crash_point("admin.between_a_reseals_end_and_its_purge")
            // `keystore change-custodian`, in keystore.rs (P-custodian-migration).
            .crash_point("admin.custodian_change_between_anchoring_and_the_switch")
            .crash_point("admin.custodian_change_between_the_switch_and_its_record")
            .crash_point("admin.custodian_change_between_zeroing_a_file_and_removing_it")
            .crash_point("admin.custodian_change_between_retiring_the_keystore_and_its_unlock")
            // The catalogue at boot.
            .sometimes("admin.a boot rewrote bindings to name their role's realm")
            .sometimes("admin.a boot was refused two rows of one catalogue fact")
            .sometimes("admin.a boot settled catalogue rows under the key a statement computes")
            // Statements.
            .sometimes("admin.a statement was refused for want of a right")
            .sometimes("admin.a per-label column was refused by name")
            .sometimes("admin.an administrator was refused a role for itself")
            .sometimes("admin.a grant this release does not enforce was refused by name")
            .sometimes("admin.a namespace was declared by statement")
            .sometimes("admin.a subject's sessions were revoked")
            .sometimes("admin.an organisation was bound to a realm")
            .sometimes("admin.an irreversible operation waited for a second principal")
            .sometimes("admin.a requester's own approval was refused")
            .sometimes("admin.a customer-held key declared for another realm was refused")
            .sometimes("admin.a realm was bound to a customer-held key")
            .sometimes("admin.a realm was shredded")
            .sometimes("admin.a namespace declared for a shredded realm was refused")
            .sometimes("admin.a realm was dropped")
            // The audit trail's legal holds and erasures (remediation plan M35).
            .sometimes("admin.a legal hold was placed by statement")
            .sometimes("admin.a legal hold was released")
            .sometimes("admin.a subject was erased by statement")
            .sometimes("admin.an administrator was refused its own erasure")
            .sometimes("admin.an erasure was refused while a legal hold keeps its subject's records")
            // Column keys and encrypted properties.
            .sometimes("admin.a change to a column key being resealed was refused by name")
            .sometimes("admin.a shredded property with values in the clear refused to be stored again")
            .sometimes("admin.a rotation of a column key a drop destroyed was refused")
            .sometimes("admin.a reseal was recorded with its new generation before any value was rewritten")
            .sometimes("admin.a reseal recorded no value left under its old generations before they were destroyed")
            .sometimes("admin.a column key was resealed and its old generations destroyed")
            .sometimes("admin.a column key was destroyed")
            .sometimes("admin.a boot destroyed a dropped namespace's column key generation its drop left live")
            .sometimes("admin.a column key statement on a dropped namespace was refused by name")
            .sometimes("admin.a column key generation made while its namespace was dropped was destroyed with it")
            .sometimes("admin.a boot deleted the column catalogue a namespace's drop left")
            .sometimes("admin.a low-cardinality SEARCHABLE column was warned about")
            .sometimes("admin.an ENCRYPT over a property an index or constraint was declared on meanwhile was refused")
            .sometimes("admin.an ENCRYPT whose column key was dropped before it committed was refused")
            .sometimes("admin.a column's backfill finished and it was recorded active")
            .sometimes("admin.a property was returned to plaintext")
            .sometimes("admin.a column's reads were taken off the record")
            .counter("admin.statements")
            .counter("admin.catalogue changes published")
            .counter("admin.catalogue rows skipped at boot")
            .counter("admin.stored grants not enforced")
            .counter("admin.catalogue rows under another key refused in a settled catalogue")
            .counter("admin.catalogue rows superseded by their sealed successor at boot")
            .counter("admin.catalogue rows moved under their key at boot")
            .counter("admin.catalogues found keyed apart by an earlier build")
            .counter("admin.catalogues recorded as settled under their sealed keys")
            .counter("admin.keys rotated by statement")
            .counter("admin.namespaces dropped")
            .counter("admin.a second key-custody request for a realm was refused")
            .counter("admin.a change of a realm's keys run at once was refused while a request to change them was pending")
            .counter("admin.requests of a failed change of a realm's keys withdrawn by a request for the change back")
            .counter("admin.requests of a failed change of a realm's keys withdrawn by the change back run at once")
            .counter("admin.requests for the very change a change of a realm's keys run at once made withdrawn with it")
            .counter("admin.a BIND run at once was refused as its realm was bound to a customer-held key meanwhile")
            .counter("admin.a BIND run at once was refused as a key of its realm was left under another customer-held key meanwhile")
            .counter("admin.requests settled by a failure past their irreversible step")
            .counter("admin.realms shredded")
            .counter("admin.realms dropped")
            .counter("admin.column keys created")
            .counter("admin.column keys rotated on their schedule")
            .counter("admin.column keys resealed")
            .counter("admin.reseals finished at boot")
            .counter("admin.reseals begun again under a fresh generation after a restore shut theirs")
            .counter("admin.column keys a restored key table left closed")
            .counter("admin.column keys naming a generation never made")
            .counter("admin.column keys destroyed")
            .counter("admin.column key generations made while their namespace was dropped destroyed with it")
            .counter("admin.column catalogue rows of dropped namespaces deleted")
            .counter("admin.column key generations of a dropped namespace destroyed at boot")
            .counter("admin.column key generations whose commit did not land destroyed at boot")
            .counter("admin.column key generations recorded as made settled at boot")
            .counter("admin.column key generations left recorded as made after their commit landed")
            .counter("admin.column key generations moved under their namespace's key at boot")
            .counter("admin.column shreds finished at boot")
            .counter("admin.shredded values deleted from the clear at boot")
            .counter("admin.properties encrypted")
            .counter("admin.decrypts resumed at boot")
            .counter("admin.backfills resumed at boot")
            .counter("admin.legal holds placed")
            .counter("admin.legal holds released")
            .counter("admin.subjects erased")
            .counter("admin.lapsed requests removed from the catalogue")
            .counter("admin.requests whose operation had run settled by their approval")
            .counter("admin.requests withdrawn by a statement that made anew what they named")
            .gate(Gate::new(
                "an irreversible operation waits for a second principal, and its requester's own approval is refused",
                Canary::new("d3-a-requester-approves-its-own-request"),
            ))
            .gate(
                Gate::new(
                    "a column key's or a namespace's drop destroys every generation it names, a stopped reseal's \
                     included, and is on the record",
                    Canary::new("d3-a-drop-spares-a-stopped-reseals-generations"),
                )
                .and_canary(Canary::new("d3-a-namespace-is-dropped-off-the-record"))
                .and_canary(Canary::new("d3-a-drop-keeps-its-stopped-reseals-row")),
            )
            .gate(Gate::new(
                "what a key custodian answered is kept from an administrative statement's client, named by a reference",
                Canary::new("d3-a-custodians-answer-reaches-the-administrator"),
            ))
            .gate(
                Gate::new(
                    "a column key being resealed is not rotated, encrypted under or decrypted, and no reseal starts \
                     over a property of its key that is pending or decrypting",
                    Canary::new("d3-a-key-being-resealed-is-rotated"),
                )
                .and_canary(Canary::new("d3-a-reseal-runs-over-a-pending-property")),
            )
            .gate(Gate::new(
                "a change of the key table's custodian reads the data directory's witness of the table and writes \
                 none, so the build that served the table before reads the directory after",
                Canary::new("d3-a-custodian-change-writes-the-witness"),
            ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every counter the admin seam counts is declared by its registration
    /// (ledger L-1626): seven were counted with `counted!` in `admin.rs` or
    /// `admin/columns.rs` and missing from its `.counter(…)` list, so the
    /// registration, which a reader takes to say what the seam counts, did
    /// not name them.
    #[test]
    fn every_counter_the_admin_seam_counts_is_declared() {
        let declared: std::collections::BTreeSet<&str> = AdminSeam::register().counters().iter().map(|c| c.0).collect();
        let mut counted = std::collections::BTreeSet::new();
        for source in [include_str!("admin.rs"), include_str!("admin/columns.rs")] {
            for (at, _) in source.match_indices("counted!(\"") {
                let name = &source[at + "counted!(\"".len()..];
                counted.insert(&name[..name.find('"').unwrap_or(0)]);
            }
        }
        assert!(counted.len() > 30, "the scan found {} counters: the `counted!(\"…\"` shape must have changed", counted.len());
        let undeclared: Vec<&&str> = counted.difference(&declared).collect();
        assert!(undeclared.is_empty(), "the admin seam counts {undeclared:?}, which its registration does not declare");
    }

    /// What a custodian answered is kept from an administrative statement's
    /// client (remediation plan M36), and nothing else is: a key the key ring
    /// could not produce — its custodian's or its key table's answer, as
    /// itself or as the column key the graph could not produce — is; a
    /// destroyed key, as itself or as the graph refuses it by name, or a
    /// write still settling, says what it says. Told apart by variant, never
    /// by the words in a text.
    #[test]
    fn the_custodians_answer_is_told_apart_from_a_destroyed_key() {
        let id = engram_crypto::KeyId::new(Realm(7), engram_crypto::KeyEpoch(2));
        let answered = engram_crypto::KeyError::Unavailable {
            detail: "OpenBao denied the request: POST transit/keys/engram-realm-7: 403 permission denied".into(),
        };
        assert!(answered.custodian_answer().is_some_and(|a| a.contains("403 permission denied")));
        assert_eq!(engram_crypto::KeyError::Destroyed(id).custodian_answer(), None);
        // A column key the graph could not produce, and one it refuses by
        // name: the two forms the graph gives them.
        let column = engram_graph::GraphError::Unavailable(format!("a column key: {answered}"));
        assert!(column.custodian_answer().is_some_and(|a| a.contains("transit/keys")));
        let destroyed = engram_crypto::KeyError::Destroyed(id);
        assert_eq!(engram_graph::GraphError::SchemaConflict(format!("a column key: {destroyed}")).custodian_answer(), None);
        assert_eq!(engram_graph::GraphError::Forbidden("writing `ssn` is refused: its column key was destroyed".into()).custodian_answer(), None);
        assert_eq!(
            engram_graph::GraphError::Unsettled("a write that began before the encrypted properties last changed has not finished".into())
                .custodian_answer(),
            None
        );
        let refused = failed_over(Realm(7), "the column key", &answered);
        assert!(!refused.message.contains("403") && refused.message.contains(engram_bolt::KEYS_UNAVAILABLE), "{}", refused.message);
        assert_eq!(refused.custodian().map(|(r, _)| r), Some(Realm(7)));
        let destroyed = failed_over(Realm(7), "the column key", &engram_crypto::KeyError::Destroyed(id));
        assert!(destroyed.message.contains("destroyed") && destroyed.custodian().is_none(), "{}", destroyed.message);
    }

    #[test]
    fn an_rfc3339_timestamp_parses_to_its_instant_and_a_malformed_one_does_not() {
        assert_eq!(parse_rfc3339("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_rfc3339("2027-01-01T00:00:00Z"), Some(1_798_761_600_000));
        assert_eq!(parse_rfc3339("2027-01-01T01:00:00+01:00"), Some(1_798_761_600_000));
        assert_eq!(parse_rfc3339("2026-12-31T19:00:00-05:00"), Some(1_798_761_600_000));
        assert_eq!(parse_rfc3339("2027-01-01T00:00:00.25Z"), Some(1_798_761_600_250));
        assert_eq!(parse_rfc3339("2024-02-29T00:00:00Z"), Some(1_709_164_800_000));
        for bad in [
            "",
            "2027-01-01",
            "2027-01-01T00:00:00",
            "2027-13-01T00:00:00Z",
            "2023-02-29T00:00:00Z",
            "2027-01-01T24:00:00Z",
            "2027-01-01T00:00:00+0100",
            "2027-01-01T00:00:00.Z",
            "+027-01-01T00:00:00Z",
            "1969-12-31T23:59:59Z",
        ] {
            assert_eq!(parse_rfc3339(bad), None, "{bad:?}");
        }
        for ms in [0, 1_798_761_600_000, 1_709_164_800_000, 4_102_444_800_000] {
            assert_eq!(parse_rfc3339(&format_rfc3339(ms)), Some(ms));
        }
    }

    // ─── The keys rows are stored under (H12) ───────────────────────────────

    /// An in-memory store that seals at rest, as an opted-in directory does.
    fn sealed_store() -> Store {
        use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
        let rng = Arc::new(SystemKeyRng::new());
        let ring = Arc::new(KeyRing::new(
            Arc::new(LocalCustodian::new(vec![(1, [7u8; 32])], rng.clone())),
            Arc::new(MemoryKeyTable::new()),
            rng,
            KeyRingConfig::default(),
        ));
        Store::with_at_rest(engram_store::AtRest::new(ring, Arc::new(|| 1_000)))
    }

    /// A fresh registry serving the catalogue, and its one capability — a
    /// boot's.
    fn catalogue() -> (Arc<crate::Served>, SystemWriteCap) {
        let mut reg = NamespaceRegistry::new();
        reg.declare(AUTHZ_NS, NamespaceRole::System).expect("declare");
        let cap = reg.mint_system_write().expect("the one capability");
        (Arc::new(crate::Served::new(reg)), cap)
    }

    /// When the tests' catalogues are opened: 1,000 ms, before the
    /// statements they make, at 2,000 ms, so the requests they make are
    /// still waiting when a catalogue is opened again.
    fn tests_boot() -> u64 {
        1_000
    }

    /// The catalogue over `store`, opened with a minute's request window.
    fn open(store: &Store) -> Result<Loaded, String> {
        let (reg, cap) = catalogue();
        Administration::open(
            store.clone(),
            reg,
            cap,
            PolicySnapshot::new(),
            AdminOptions {
                request_window_ms: 60_000,
                clock: tests_boot,
                ..AdminOptions::default()
            },
            Box::new(|_| {}),
        )
    }

    /// `rows` written under the keys given, as an earlier release or the
    /// files left them.
    fn plant(store: &Store, rows: &[(&CatalogueRow, Vec<u8>)]) {
        let (reg, cap) = catalogue();
        let writes = rows
            .iter()
            .map(|(row, body)| SystemWrite::Put {
                kind: row.kind(),
                partition: PARTITION,
                body: body.clone(),
                value: StoredValue::Plain(row.encode()),
            })
            .collect();
        system_commit(store, &reg.load(), &cap, AUTHZ_NS, writes).expect("planted");
    }

    /// A row's key in a directory that does not seal at rest.
    fn plaintext_key(row: &CatalogueRow) -> Vec<u8> {
        let mut h = blake3::Hasher::new();
        h.update(KEY_DOMAIN.as_bytes());
        h.update(&[0]);
        h.update(&row.identity());
        h.finalize().as_bytes()[..16].to_vec()
    }

    /// A row's key once the directory seals at rest.
    fn sealed_key(store: &Store, row: &CatalogueRow) -> Vec<u8> {
        let ar = store.at_rest().expect("a sealed store");
        let h = ar.name_hasher(SYSTEM_REALM, AUTHZ_NS).expect("the catalogue's hasher");
        h.hash_bytes(KEY_DOMAIN, &row.identity()).to_vec()
    }

    /// The keys stored under `kind`.
    fn keys(store: &Store, kind: engram_key::Kind) -> Vec<Vec<u8>> {
        let prefix = KeyPrefix {
            realm: SYSTEM_REALM,
            namespace: AUTHZ_NS,
            kind,
            partition: PARTITION,
        };
        store.scan(&prefix).into_iter().map(|(k, _)| k).collect()
    }

    fn role(name: &str, realm: u32) -> CatalogueRow {
        CatalogueRow::Role {
            name: name.into(),
            realm: Some(Realm(realm)),
        }
    }

    /// `GRANT READ ON REALM 7 TO role`, as `by` made it.
    fn grant_by(role: &str, by: &str) -> CatalogueRow {
        CatalogueRow::Grant(
            Grant::new(role, Effect::Allow, Action::Read, Resource::Realm(Realm(7)))
                .expect("a grant")
                .granted_by(by),
        )
    }

    #[test]
    fn a_sealed_boot_moves_every_row_written_in_plaintext_under_the_key_a_statement_computes() {
        let store = sealed_store();
        let staff = role("staff", 7);
        let grant = CatalogueRow::Grant(
            Grant::new("staff", Effect::Allow, Action::Read, Resource::Realm(Realm(7)))
                .expect("a grant")
                .granted_by("local/tad"),
        );
        let binding = CatalogueRow::Binding {
            issuer: "local".into(),
            subject: "alice".into(),
            role: "staff".into(),
            realm: Some(Realm(7)),
        };
        plant(
            &store,
            &[
                (&staff, plaintext_key(&staff)),
                (&grant, plaintext_key(&grant)),
                (&binding, plaintext_key(&binding)),
            ],
        );
        let loaded = open(&store).expect("the opt-in boot");
        assert!(loaded.notices.is_empty(), "nothing to report: {:?}", loaded.notices);
        let live = loaded.admin.policy().load_full();
        assert_eq!(live.role("staff").and_then(|d| d.realm()), Some(Realm(7)), "the role was applied");
        assert_eq!(live.grants().len(), 1, "the grant was applied");
        assert!(live.is_bound("local", "alice", "staff"), "the binding was applied");
        for row in [&staff, &grant, &binding] {
            assert_eq!(
                keys(&store, row.kind()),
                vec![sealed_key(&store, row)],
                "{row:?} is stored under its sealed key and no other"
            );
        }
        // Once moved, a boot has nothing to move.
        let again = open(&store).expect("the next boot");
        assert_eq!(again.admin.policy().load().grants().len(), 1);
        assert_eq!(keys(&store, grant.kind()), vec![sealed_key(&store, &grant)]);
    }

    #[test]
    fn a_plaintext_row_beside_its_sealed_successor_is_removed_and_the_sealed_one_kept() {
        // A directory opted in by a release that did not move its rows, whose
        // later GRANT wrote the sealed form of a fact the plaintext form still
        // held — the sealed one is the later, and the one kept. (Two realms'
        // roles of one name are two facts, remediation plan M15, so the fact
        // written twice is a grant, which only its provenance tells apart.)
        let store = sealed_store();
        let staff = role("staff", 7);
        let (before, after) = (grant_by("staff", "local/before"), grant_by("staff", "local/after"));
        let other = grant_by("other", "local/tad");
        plant(
            &store,
            &[
                (&staff, sealed_key(&store, &staff)),
                (&role("other", 7), sealed_key(&store, &role("other", 7))),
                (&before, plaintext_key(&before)),
                (&after, sealed_key(&store, &after)),
                (&other, plaintext_key(&other)),
            ],
        );
        let loaded = open(&store).expect("the boot");
        let live = loaded.admin.policy().load_full();
        let of_staff: Vec<&str> = live.grants().iter().filter(|g| g.role() == "staff").map(|g| g.provenance()).collect();
        assert_eq!(of_staff, vec!["local/after"], "the later row is the one applied");
        let mut expected = vec![sealed_key(&store, &after), sealed_key(&store, &other)];
        expected.sort();
        assert_eq!(keys(&store, engram_key::Kind::GRANT), expected, "the earlier row is gone");
        assert!(
            loaded.notices.iter().any(|n| n.contains("SHOW PRIVILEGES")),
            "the boot says a take-back made since the opt-in may have missed a fact: {:?}",
            loaded.notices
        );
    }

    #[test]
    fn two_rows_of_one_fact_refuse_the_boot_by_name() {
        for store in [Store::new(), sealed_store()] {
            let (one, another) = (grant_by("twice", "local/one"), grant_by("twice", "local/another"));
            let home = match store.at_rest() {
                Some(_) => sealed_key(&store, &one),
                None => plaintext_key(&one),
            };
            plant(&store, &[(&one, home), (&another, vec![0xAB; 16])]);
            let refused = match open(&store) {
                Ok(_) => panic!("a boot served a policy with two rows of role \"twice\""),
                Err(e) => e,
            };
            assert!(refused.contains("role \"twice\""), "the refusal names the fact: {refused}");
        }
    }

    /// A catalogue a release before role names were scoped to realms wrote
    /// (remediation plan M15): each role keyed by its name alone, and each
    /// binding naming its role alone. The boot moves each role under the key
    /// of its realm's, rewrites each binding naming its role's realm, and a
    /// binding taken back after is taken back for good.
    #[test]
    fn a_catalogue_from_before_role_names_were_scoped_to_realms_is_rewritten_naming_them() {
        let store = sealed_store();
        let staff = role("staff", 7);
        // Its key then: a hash of its name alone, which is what a role of the
        // whole server's identity still is.
        let then = CatalogueRow::Role {
            name: "staff".into(),
            realm: None,
        };
        let legacy = CatalogueRow::LegacyBinding {
            issuer: "local".into(),
            subject: "alice".into(),
            role: "staff".into(),
        };
        plant(&store, &[(&staff, sealed_key(&store, &then)), (&legacy, sealed_key(&store, &legacy))]);
        let loaded = open(&store).expect("the boot");
        let bound = CatalogueRow::Binding {
            issuer: "local".into(),
            subject: "alice".into(),
            role: "staff".into(),
            realm: Some(Realm(7)),
        };
        assert_eq!(keys(&store, engram_key::Kind::ROLE_DEF), vec![sealed_key(&store, &staff)]);
        assert_eq!(keys(&store, engram_key::Kind::SUBJECT_ROLE), vec![sealed_key(&store, &bound)]);
        let prefix = KeyPrefix {
            realm: SYSTEM_REALM,
            namespace: AUTHZ_NS,
            kind: engram_key::Kind::SUBJECT_ROLE,
            partition: PARTITION,
        };
        let (_, value) = store.scan(&prefix).pop().expect("the binding");
        assert_eq!(CatalogueRow::decode(engram_key::Kind::SUBJECT_ROLE, &value), Ok(bound.clone()));
        assert!(loaded.notices.iter().any(|n| n.contains("name their role's realm")), "{:?}", loaded.notices);
        assert!(loaded.admin.policy().load().is_bound_in("local", "alice", &(Some(Realm(7)), "staff".to_string())));

        // Taken back, it stays taken back.
        let tad = principal_of("tad", &[7], &["tenant_admin:7"]);
        let revoke = AdminCmd::RevokeRole {
            role: "staff".into(),
            realm: None,
            user: AdminUser {
                subject: "alice".into(),
                issuer: None,
            },
        };
        as_principal(&loaded.admin, &tad, &revoke).expect("revoked");
        drop(loaded);
        let again = open(&store).expect("the next boot");
        assert!(!again.admin.policy().load().is_bound("local", "alice", "staff"));
        assert!(keys(&store, engram_key::Kind::SUBJECT_ROLE).is_empty());
    }

    /// A tenant's overlay namespace a build before this one keyed by its
    /// number alone (the namespace lifecycle's follow-up) is moved at boot
    /// under the key that names its realm too — in a catalogue settled under
    /// its sealed keys already, which refuses every other row under a key a
    /// statement does not compute — and is declared for its realm.
    #[test]
    fn an_overlay_keyed_by_its_number_alone_is_moved_under_its_realms_key_in_a_settled_catalogue() {
        let store = sealed_store();
        drop(open(&store).expect("the first boot settles the empty catalogue"));
        let row = CatalogueRow::Namespace {
            ns: Namespace(2),
            owner: Some(Realm(7)),
        };
        // Its key then: a hash of its number alone, which is what a system
        // corpus's identity still is.
        let then = CatalogueRow::Namespace {
            ns: Namespace(2),
            owner: None,
        };
        plant(&store, &[(&row, sealed_key(&store, &then))]);
        let (reg, cap) = catalogue();
        let loaded = Administration::open(
            store.clone(),
            Arc::clone(&reg),
            cap,
            PolicySnapshot::new(),
            AdminOptions {
                request_window_ms: 60_000,
                clock: tests_boot,
                ..AdminOptions::default()
            },
            Box::new(|_| {}),
        )
        .unwrap_or_else(|e| panic!("a settled catalogue holding an overlay keyed by its number alone refused the boot: {e}"));
        assert_eq!(
            keys(&store, engram_key::Kind::NAMESPACE_DECL),
            vec![sealed_key(&store, &row)],
            "moved under the key that names its realm, and kept under no other"
        );
        assert_eq!(
            reg.load().role_in(Realm(7), Namespace(2)),
            Some(NamespaceRole::TenantOverlay(Realm(7))),
            "and declared for its realm"
        );
        drop(loaded);
    }

    /// The fact a realm's role was keyed by before role names were scoped
    /// to realms (remediation plan M15): its name alone.
    fn by_name_alone(name: &str) -> CatalogueRow {
        CatalogueRow::Role {
            name: name.into(),
            realm: None,
        }
    }

    #[test]
    fn a_realms_role_keyed_by_its_name_alone_beside_its_sealed_form_is_kept_once() {
        // A catalogue written before role names were scoped to realms, opted
        // in by a build that did not move its rows, and administered after:
        // `DROP ROLE staff` deleted only the sealed form of the key, where
        // nothing was, and `CREATE ROLE staff FOR REALM 7` wrote it. One fact,
        // under both forms of the key its name alone had — neither of them
        // the key a statement computes now.
        let store = sealed_store();
        let staff = role("staff", 7);
        let then = by_name_alone("staff");
        plant(&store, &[(&staff, plaintext_key(&then)), (&staff, sealed_key(&store, &then))]);
        let loaded = open(&store).expect("the boot");
        let live = loaded.admin.policy().load_full();
        assert_eq!(live.role("staff").and_then(|d| d.realm()), Some(Realm(7)), "the role was applied");
        assert_eq!(
            keys(&store, engram_key::Kind::ROLE_DEF),
            vec![sealed_key(&store, &staff)],
            "one row is left, under the key a statement computes"
        );
        assert!(
            loaded.notices.iter().any(|n| n.contains("SHOW PRIVILEGES")),
            "the boot says a take-back made since the opt-in may have missed a fact: {:?}",
            loaded.notices
        );
    }

    #[test]
    fn a_role_dropped_before_names_were_scoped_to_realms_stays_dropped_when_its_name_is_made_again_for_another_realm() {
        // `staff` — realm 7's, or the whole server's — written in plaintext
        // before role names were scoped to realms; dropped after an opt-in by
        // a build that deleted only the sealed form of its key, where nothing
        // was; and made again for realm 8, under that sealed form. Both rows
        // are under the key the name alone had, which was one fact then: the
        // sealed row is the later, and the one kept, so the drop stands — and
        // the boot says to look.
        for dropped in [role("staff", 7), by_name_alone("staff")] {
            let store = sealed_store();
            let then = by_name_alone("staff");
            let eight = role("staff", 8);
            plant(&store, &[(&dropped, plaintext_key(&then)), (&eight, sealed_key(&store, &then))]);
            let loaded = open(&store).expect("the boot");
            let live = loaded.admin.policy().load_full();
            let realms: Vec<Option<Realm>> = live.roles_named("staff").map(|d| d.realm()).collect();
            assert_eq!(realms, vec![Some(Realm(8))], "the role dropped as {dropped:?} came back");
            assert_eq!(
                keys(&store, engram_key::Kind::ROLE_DEF),
                vec![sealed_key(&store, &eight)],
                "one row is left, under the key a statement computes"
            );
            assert!(
                loaded.notices.iter().any(|n| n.contains("SHOW PRIVILEGES")),
                "a row from before the opt-in beside one from after it, and the boot said nothing: {:?}",
                loaded.notices
            );
        }
    }

    /// What confers a role besides a binding, marked with its source: an
    /// account and a certificate holding its name in its realm, and a token
    /// of an organisation bound to its realm carrying the role key it comes
    /// from — and nothing that holds the name only in another realm.
    #[test]
    fn the_access_review_names_an_account_a_certificate_and_a_token_that_confer_a_role() {
        let mut snap = PolicySnapshot::new();
        snap.declare_role("reader:7", Some(Realm(7))).expect("realm 7's");
        snap.declare_role("reader:7", Some(Realm(8))).expect("realm 8's, of the same name");
        snap.bind_org("", "acme", Realm(7)).expect("acme is realm 7's");
        snap.bind_org("https://b.example", "acme", Realm(8)).expect("but issuer b's acme is realm 8's");
        let holder = |subject: &str, realms: &[u32], roles: &[&str]| Holder {
            subject: subject.into(),
            realms: realms.iter().map(|r| Realm(*r)).collect(),
            roles: roles.iter().map(|r| r.to_string()).collect(),
        };
        let c = Conferrers {
            accounts: vec![holder("rita", &[7], &["reader:7"]), holder("otto", &[8], &["reader:7"])],
            certificates: vec![holder("svc", &[7], &["reader:7", "security_admin"])],
            issuers: vec![
                ("https://a.example".into(), ["ops".to_string()].into_iter().collect()),
                ("https://b.example".into(), BTreeSet::new()),
            ],
        };
        assert_eq!(
            conferrals(&snap, &c, &(Some(Realm(7)), "reader:7".into()), Some(Realm(7))),
            vec![
                "account local/rita".to_string(),
                "certificate cert/svc".into(),
                "token https://a.example organisation acme role key reader".into(),
            ]
        );
        assert_eq!(
            conferrals(&snap, &c, &(Some(Realm(8)), "reader:7".into()), Some(Realm(8))),
            vec!["account local/otto".to_string()],
            "a token's reader:7 is realm 7's, whichever realm also declared the name"
        );
        assert_eq!(
            conferrals(&snap, &c, &(None, "security_admin".into()), None),
            vec!["certificate cert/svc".to_string(), "token https://a.example organisation ops role key security_admin".into()]
        );
    }

    /// A grant of one realm's data to a role of the whole server reaches
    /// only its holders of that realm, so the access review of the grant
    /// names only them (remediation plan M14): an account, a certificate or
    /// a binding of another realm's identity holding the role cannot use the
    /// grant, and its name is not that realm's administrator's to read.
    #[test]
    fn the_review_of_a_realms_grant_to_a_role_of_the_server_names_only_that_realms_holders() {
        let mut base = PolicySnapshot::new();
        base.declare_role("analyst", None).expect("a role of the server");
        for r in [7, 8] {
            let g = Grant::new("analyst", Effect::Allow, Action::Read, Resource::Realm(Realm(r))).expect("a grant");
            base.grant(g).expect("granted");
        }
        for who in ["rita", "bob"] {
            base.bind_in("local", who, None, "analyst").expect("bound");
        }
        let holder = |subject: &str, realm: u32| Holder {
            subject: subject.into(),
            realms: [Realm(realm)].into_iter().collect(),
            roles: ["analyst".to_string()].into_iter().collect(),
        };
        let (reg, cap) = catalogue();
        let admin = Administration::open(
            Store::new(),
            reg,
            cap,
            base,
            AdminOptions {
                request_window_ms: 60_000,
                conferrers: Conferrers {
                    accounts: vec![holder("rita", 7), holder("bob", 8)],
                    certificates: vec![holder("svc", 8)],
                    issuers: Vec::new(),
                },
                clock: tests_boot,
                ..AdminOptions::default()
            },
            Box::new(|_| {}),
        )
        .expect("open")
        .admin;
        let list = |items: &[&str]| Value::List(items.iter().map(|i| Value::Str(i.to_string())).collect::<Vec<_>>().into());
        let review = |p: &engram_authz::Principal| {
            let all = AdminCmd::ShowPrivileges {
                on: None,
                role: None,
                user: None,
            };
            as_principal(&admin, p, &all).expect("the review").rows
        };
        let tad = review(&principal_of("tad", &[7], &["tenant_admin:7"]));
        assert_eq!(tad.len(), 1, "realm 7's grant, and not realm 8's: {tad:?}");
        assert_eq!(tad[0][3], Value::Str("realm 7".into()));
        assert_eq!(tad[0][6], list(&["local/rita"]), "realm 7's review named another realm's binding: {tad:?}");
        assert_eq!(
            tad[0][9],
            list(&["account local/rita"]),
            "realm 7's review named another realm's account or certificate: {tad:?}"
        );
        // The whole server's review of realm 8's grant names realm 8's.
        let sec = review(&principal("sec", &["security_admin"]));
        let eight = sec.iter().find(|r| r[3] == Value::Str("realm 8".into())).expect("realm 8's grant");
        assert_eq!(eight[6], list(&["local/bob"]));
        assert_eq!(eight[9], list(&["account local/bob", "certificate cert/svc"]));
    }

    /// A customer-held key, as the key ring knows it by the name
    /// `[[keys.tenant]]` gives it: a keystore of its own.
    struct Customer(String, engram_crypto::LocalCustodian);

    impl engram_crypto::Custodian for Customer {
        fn name(&self) -> &str {
            &self.0
        }
        fn root_epoch(&self) -> u32 {
            self.1.root_epoch()
        }
        fn wrap(
            &self,
            id: engram_crypto::KeyId,
            m: &engram_crypto::KeyMaterial,
        ) -> Result<engram_crypto::WrappedKey, engram_crypto::KeyError> {
            let mut w = self.1.wrap(id, m)?;
            w.custodian = self.0.clone();
            Ok(w)
        }
        fn unwrap(
            &self,
            id: engram_crypto::KeyId,
            w: &engram_crypto::WrappedKey,
        ) -> Result<engram_crypto::KeyMaterial, engram_crypto::KeyError> {
            self.1.unwrap(id, w)
        }
    }

    /// A request outlives a restart, and so may outlive the configuration it
    /// was asked under (remediation plan M11): `BIND REALM 7 KEYS TO
    /// 'acme-next'`, asked while `acme-next` was declared for realm 7, is
    /// refused at its approval once the key is declared for realm 8 — it
    /// would put realm 7 under another tenant's key.
    #[test]
    fn a_pending_rebind_is_refused_once_its_key_is_declared_for_another_realm() {
        let store = sealed_store();
        let ring = Arc::clone(store.at_rest().expect("sealed").ring());
        ring.provision(Realm(7), 1_000).expect("realm 7's key");
        for (name, seed) in [("acme", 3u8), ("acme-next", 4)] {
            ring.register(Arc::new(Customer(
                crate::bao::tenant_custodian(name),
                engram_crypto::LocalCustodian::new(vec![(1, [seed; 32])], Arc::new(engram_crypto::SystemKeyRng::new())),
            )));
        }
        let opened = |declared: &[(&str, u32)]| {
            let (reg, cap) = catalogue();
            Administration::open(
                store.clone(),
                reg,
                cap,
                PolicySnapshot::new(),
                AdminOptions {
                    request_window_ms: 60_000,
                    tenant_keys: declared.iter().map(|(n, r)| (n.to_string(), Realm(*r))).collect(),
                    clock: tests_boot,
                    ..AdminOptions::default()
                },
                Box::new(|_| {}),
            )
            .expect("open")
            .admin
        };
        let bind = |to: &str| AdminCmd::BindRealmKeys {
            realm: 7,
            custodian: to.into(),
        };
        let kate = principal("kate", &["key_admin"]);
        let admin = opened(&[("acme", 7), ("acme-next", 7)]);
        as_principal(&admin, &kate, &bind("acme")).expect("realm 7 under its tenant's key");
        let asked = as_principal(&admin, &kate, &bind("acme-next")).expect("a request");
        let Value::Str(id) = asked.rows[0][0].clone() else {
            panic!("a request id: {:?}", asked.rows);
        };
        drop(admin);
        // Restarted, with `acme-next` declared for another tenant's realm.
        let admin = opened(&[("acme", 7), ("acme-next", 8)]);
        let approve = AdminCmd::ApproveRequest { id };
        let refused = match as_principal(&admin, &principal("omar", &["key_admin"]), &approve) {
            Ok(r) => panic!("realm 7 was put under a key declared for realm 8: {:?}", r.rows),
            Err(e) => e,
        };
        assert!(
            refused.message.contains("acme-next") && refused.message.contains("realm 8"),
            "the refusal names the key and the realm it is declared for: {}",
            refused.message
        );
        assert_eq!(ring.custodian_name(Realm(7)), "bao:acme", "realm 7 stays under its own tenant's key");
    }

    /// The customer-held key `name` declares, as [`Customer`] makes it.
    fn customer(name: &str, seed: u8) -> Arc<Customer> {
        Arc::new(Customer(
            crate::bao::tenant_custodian(name),
            engram_crypto::LocalCustodian::new(vec![(1, [seed; 32])], Arc::new(engram_crypto::SystemKeyRng::new())),
        ))
    }

    /// Administration over `store`, with `declared` the `[[keys.tenant]]`
    /// keys and the realms they are declared for.
    fn declaring(store: &Store, declared: &[(&str, u32)]) -> Arc<Administration> {
        let (reg, cap) = catalogue();
        Administration::open(
            store.clone(),
            reg,
            cap,
            PolicySnapshot::new(),
            AdminOptions {
                request_window_ms: 60_000,
                tenant_keys: declared.iter().map(|(n, r)| (n.to_string(), Realm(*r))).collect(),
                clock: tests_boot,
                ..AdminOptions::default()
            },
            Box::new(|_| {}),
        )
        .expect("open")
        .admin
    }

    /// Realm 7 under `acme`'s key, as `BIND REALM 7 KEYS TO 'acme'` leaves
    /// it, with the key bound to the realm but registered under no name: so
    /// [`engram_crypto::KeyRing::unbind_realm`] stands for a restart whose
    /// configuration no longer declares `acme` — the ring binds the realm to
    /// nothing, and nothing registers the key its rows are wrapped by.
    fn under_acme(store: &Store) -> Arc<engram_crypto::KeyRing> {
        let ring = Arc::clone(store.at_rest().expect("sealed").ring());
        ring.bind_realm(Realm(7), customer("acme", 3));
        ring.provision(Realm(7), 1_000).expect("realm 7's key, wrapped by its tenant's");
        ring
    }

    /// A request outlives a restart, and so may outlive the declaration of
    /// the key it takes a realm off (the R4 review of M21+M25+M22): `UNBIND
    /// REALM 7 KEYS`, asked while `acme` held realm 7, is refused at its
    /// approval once a restart finds `acme` no longer declared. Nothing
    /// unwraps the realm's keys to rewrap them, and the key ring leaves such
    /// a realm as it is, so an approval that ran would report a change of
    /// custody done, and record it, having moved nothing: the realm would be
    /// back under `acme` as soon as the key was declared again.
    #[test]
    fn a_pending_unbind_approved_after_its_key_was_removed_from_the_config_is_refused() {
        let store = sealed_store();
        let ring = under_acme(&store);
        let admin = declaring(&store, &[("acme", 7)]);
        let asked = as_principal(&admin, &principal("kate", &["key_admin"]), &AdminCmd::UnbindRealmKeys { realm: 7 })
            .expect("a request");
        let Value::Str(id) = asked.rows[0][0].clone() else {
            panic!("a request id: {:?}", asked.rows);
        };
        drop(admin);
        // Restarted, with `acme`'s `[[keys.tenant]]` removed.
        ring.unbind_realm(Realm(7));
        let orphaned = vec![(Realm(7), crate::bao::tenant_custodian("acme"))];
        assert_eq!(ring.unregistered_custodians().expect("the key table"), orphaned);
        let admin = declaring(&store, &[]);
        let taken = Taken::default();
        let approve = AdminCmd::ApproveRequest { id: id.clone() };
        let refused = match audited_as(&admin, &principal("omar", &["key_admin"]), &approve, &taken) {
            Ok(r) => panic!("the unbind was reported done, having moved nothing: {:?}", r.rows),
            Err(e) => e,
        };
        assert!(
            refused.message.contains("\"acme\"") && refused.message.contains("no longer declares"),
            "the refusal names the key that holds the realm, and why: {}",
            refused.message
        );
        assert_eq!(
            taken.durable.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "the approval of an unbind that did not run is on the record"
        );
        assert!(
            admin.requests.lock().unwrap_or_else(|e| e.into_inner()).contains_key(&id),
            "the request is no longer pending"
        );
        assert_eq!(ring.unregistered_custodians().expect("the key table"), orphaned, "realm 7 is still acme's");
    }

    /// `UNBIND REALM 7 KEYS`, and a `BIND` to another of the tenant's keys,
    /// of a realm whose key the configuration no longer declares are refused
    /// naming the key that holds it (the R4 review of M21+M25+M22) — not as
    /// a realm bound to no customer-held key, which it is not, nor as a
    /// rewrap that failed.
    #[test]
    fn a_realm_whose_key_is_no_longer_declared_is_refused_an_unbind_or_a_bind_naming_the_key() {
        let store = sealed_store();
        let ring = under_acme(&store);
        ring.unbind_realm(Realm(7));
        ring.register(customer("acme-next", 4));
        let admin = declaring(&store, &[("acme-next", 7)]);
        let kate = principal("kate", &["key_admin"]);
        for cmd in [
            AdminCmd::UnbindRealmKeys { realm: 7 },
            AdminCmd::BindRealmKeys {
                realm: 7,
                custodian: "acme-next".into(),
            },
        ] {
            let refused = match as_principal(&admin, &kate, &cmd) {
                Ok(r) => panic!("{cmd:?} of a realm whose key is no longer declared: {:?}", r.rows),
                Err(e) => e,
            };
            assert!(
                refused.message.contains("\"acme\"") && refused.message.contains("no longer declares"),
                "{cmd:?}: the refusal names the key that holds the realm, and why: {}",
                refused.message
            );
        }
        assert_eq!(
            ring.unregistered_custodians().expect("the key table"),
            vec![(Realm(7), crate::bao::tenant_custodian("acme"))],
            "realm 7 is still acme's"
        );
    }

    /// A key table in memory whose write of the key it is armed with lands
    /// and then fails: a table kept in a file makes a row durable by its
    /// rename, and its ledger, its witness or its anchor's check-and-set can
    /// still fail after it.
    struct LandsThenFails {
        inner: engram_crypto::MemoryKeyTable,
        armed: Mutex<Option<engram_crypto::KeyId>>,
    }

    impl engram_crypto::KeyTable for LandsThenFails {
        fn get(&self, id: engram_crypto::KeyId) -> Result<Option<engram_crypto::KeyRow>, engram_crypto::KeyError> {
            self.inner.get(id)
        }
        fn put(&self, id: engram_crypto::KeyId, row: engram_crypto::KeyRow) -> Result<(), engram_crypto::KeyError> {
            self.inner.put(id, row)?;
            let mut armed = self.armed.lock().unwrap_or_else(|e| e.into_inner());
            if *armed != Some(id) {
                return Ok(());
            }
            *armed = None;
            Err(engram_crypto::KeyError::Unavailable {
                detail: format!("the key table wrote {id}'s row, and then its ledger did not take it"),
            })
        }
        fn put_new(&self, id: engram_crypto::KeyId, row: engram_crypto::KeyRow) -> Result<bool, engram_crypto::KeyError> {
            self.inner.put_new(id, row)
        }
        fn begin_shred(&self, realm: Realm, record: engram_crypto::ShredRecord) -> Result<(), engram_crypto::KeyError> {
            self.inner.begin_shred(realm, record)
        }
        fn finish_shred(&self, realm: Realm) -> Result<(), engram_crypto::KeyError> {
            self.inner.finish_shred(realm)
        }
        fn shreds(&self) -> Result<BTreeMap<Realm, engram_crypto::ShredRecord>, engram_crypto::KeyError> {
            self.inner.shreds()
        }
        fn begin_destroy(&self, ids: &[engram_crypto::KeyId], at_ms: u64) -> Result<(), engram_crypto::KeyError> {
            self.inner.begin_destroy(ids, at_ms)
        }
        fn pending_destroys(&self) -> Result<Vec<engram_crypto::KeyId>, engram_crypto::KeyError> {
            self.inner.pending_destroys()
        }
        fn doomed(&self, id: engram_crypto::KeyId) -> Result<bool, engram_crypto::KeyError> {
            self.inner.doomed(id)
        }
        fn epochs(&self, realm: Realm) -> Result<Vec<engram_crypto::KeyEpoch>, engram_crypto::KeyError> {
            self.inner.epochs(realm)
        }
        fn keys(&self, realm: Realm) -> Result<Vec<engram_crypto::KeyId>, engram_crypto::KeyError> {
            self.inner.keys(realm)
        }
        fn realms(&self) -> Result<Vec<Realm>, engram_crypto::KeyError> {
            self.inner.realms()
        }
        fn reserve_streams(&self, id: engram_crypto::KeyId, n: u32) -> Result<std::ops::Range<u32>, engram_crypto::KeyError> {
            self.inner.reserve_streams(id, n)
        }
        fn record_sealed_directory(&self, dir: &str) -> Result<(), engram_crypto::KeyError> {
            self.inner.record_sealed_directory(dir)
        }
        fn sealed_directories(&self) -> Result<BTreeSet<String>, engram_crypto::KeyError> {
            self.inner.sealed_directories()
        }
        fn record_opt_in(&self, dir: &str) -> Result<(), engram_crypto::KeyError> {
            self.inner.record_opt_in(dir)
        }
        fn opt_ins(&self) -> Result<BTreeSet<String>, engram_crypto::KeyError> {
            self.inner.opt_ins()
        }
    }

    /// A customer-held key under OpenBao, simulated: the in-process
    /// custodian under the name `[[keys.tenant]]` gives it, saying an unwrap
    /// is a round trip, whose key manager can refuse to wrap, and to unwrap.
    struct RefusingWraps {
        name: String,
        inner: engram_crypto::LocalCustodian,
        refusing: std::sync::atomic::AtomicBool,
        refusing_unwraps: std::sync::atomic::AtomicBool,
    }

    impl engram_crypto::Custodian for RefusingWraps {
        fn name(&self) -> &str {
            &self.name
        }
        fn root_epoch(&self) -> u32 {
            self.inner.root_epoch()
        }
        fn is_remote(&self) -> bool {
            true
        }
        fn wrap(&self, id: engram_crypto::KeyId, m: &engram_crypto::KeyMaterial) -> Result<engram_crypto::WrappedKey, engram_crypto::KeyError> {
            if self.refusing.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(engram_crypto::KeyError::Unavailable { detail: "the key manager refused to wrap".into() });
            }
            let mut w = self.inner.wrap(id, m)?;
            w.custodian = self.name.clone();
            Ok(w)
        }
        fn unwrap(&self, id: engram_crypto::KeyId, w: &engram_crypto::WrappedKey) -> Result<engram_crypto::KeyMaterial, engram_crypto::KeyError> {
            if self.refusing_unwraps.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(engram_crypto::KeyError::Unavailable { detail: "the key manager refused to unwrap".into() });
            }
            self.inner.unwrap(id, w)
        }
    }

    /// The server's own custodian, as [`sealed_store`]'s, over a key table
    /// whose write of the key it is armed with lands and then fails
    /// ([`LandsThenFails`]), and the ring over the two.
    fn failing_moves() -> (Arc<LandsThenFails>, Arc<engram_crypto::KeyRing>) {
        use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
        let rng = Arc::new(SystemKeyRng::new());
        let table = Arc::new(LandsThenFails {
            inner: MemoryKeyTable::new(),
            armed: Mutex::new(None),
        });
        let ring = Arc::new(KeyRing::new(
            Arc::new(LocalCustodian::new(vec![(1, [7u8; 32])], rng.clone())),
            Arc::clone(&table) as Arc<dyn engram_crypto::KeyTable>,
            rng,
            KeyRingConfig::default(),
        ));
        (table, ring)
    }

    /// The customer-held key `[[keys.tenant]]` names `name`, its root made
    /// from `seed`, registered with `ring`.
    fn tenant_key(ring: &engram_crypto::KeyRing, name: &str, seed: u8) -> Arc<RefusingWraps> {
        let key = Arc::new(RefusingWraps {
            name: crate::bao::tenant_custodian(name),
            inner: engram_crypto::LocalCustodian::new(vec![(1, [seed; 32])], Arc::new(engram_crypto::SystemKeyRng::new())),
            refusing: std::sync::atomic::AtomicBool::new(false),
            refusing_unwraps: std::sync::atomic::AtomicBool::new(false),
        });
        ring.register(Arc::clone(&key) as Arc<dyn engram_crypto::Custodian>);
        key
    }

    /// Arm `table`'s next write of realm 7's current generation, its first,
    /// to land and then fail.
    fn arm_realm_7(table: &LandsThenFails) {
        *table.armed.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(engram_crypto::KeyId::new(Realm(7), engram_crypto::KeyEpoch(1)));
    }

    /// The custodian that wraps each live row of realm 7 in `table`.
    fn realm_7_wrapped_by(table: &LandsThenFails) -> BTreeSet<String> {
        use engram_crypto::KeyTable as _;
        let ids = table.inner.keys(Realm(7)).expect("realm 7's keys");
        assert!(!ids.is_empty(), "the fixture: realm 7 holds keys");
        ids.into_iter()
            .filter_map(|id| match table.inner.get(id).expect("a row") {
                Some(engram_crypto::KeyRow::Live { wrapped, .. }) => Some(wrapped.custodian),
                _ => None,
            })
            .collect()
    }

    /// A restart: a fresh ring over `table`, the server's own custodian as
    /// [`failing_moves`]' and `keys` registered under their names with
    /// their roots, binding each realm as a start does
    /// ([`engram_crypto::KeyRing::adopt_bindings`]).
    fn restarted_over(table: &Arc<LandsThenFails>, keys: &[(&str, u8)]) -> Arc<engram_crypto::KeyRing> {
        let rng = Arc::new(engram_crypto::SystemKeyRng::new());
        let ring = Arc::new(engram_crypto::KeyRing::new(
            Arc::new(engram_crypto::LocalCustodian::new(vec![(1, [7u8; 32])], rng.clone())),
            Arc::clone(table) as Arc<dyn engram_crypto::KeyTable>,
            rng,
            engram_crypto::KeyRingConfig::default(),
        ));
        for (name, seed) in keys {
            tenant_key(&ring, name, *seed);
        }
        ring.adopt_bindings().expect("the bindings a start adopts");
        ring
    }

    /// An `UNBIND REALM … KEYS` whose write of the realm's current key
    /// generation lands and then fails, and whose put-back cannot wrap that
    /// generation under the customer's key again, leaves every key of the
    /// realm under the server's own keys while the realm is bound to the
    /// customer's (L-1793): a statement's start unwraps each key through the
    /// custodian its row names, so the customer's revocation would no longer
    /// take the realm offline. The key ring refuses the realm until the
    /// change is run again, and the `UNBIND`'s refusal says so: it said only
    /// that the customer's key had to answer. Run again, it finishes.
    #[test]
    fn an_unbind_whose_current_generation_cannot_be_moved_back_says_the_realm_is_refused_until_it_is_run_again() {
        let (table, ring) = failing_moves();
        let acme = tenant_key(&ring, "acme", 3);
        ring.bind_realm(Realm(7), Arc::clone(&acme) as Arc<dyn engram_crypto::Custodian>);
        ring.provision(Realm(7), 1_000).expect("realm 7's key, wrapped by its tenant's");
        let store = Store::with_at_rest(engram_store::AtRest::new(Arc::clone(&ring), Arc::new(|| 1_000)));
        let admin = declaring_alone(&store, &[("acme", 7)]);
        let kate = principal("kate", &["key_admin"]);
        let unbind = AdminCmd::UnbindRealmKeys { realm: 7 };
        // The write of the realm's current generation lands and fails, and
        // the customer's key manager refuses to wrap it again.
        arm_realm_7(&table);
        acme.refusing.store(true, std::sync::atomic::Ordering::SeqCst);
        let refused = match as_principal(&admin, &kate, &unbind) {
            Ok(r) => panic!("an UNBIND whose write failed was reported done: {:?}", r.rows),
            Err(e) => e,
        };
        assert!(table.armed.lock().unwrap_or_else(|e| e.into_inner()).is_none(), "the fixture: the write landed and failed");
        assert_eq!(ring.custodian_name(Realm(7)), "bao:acme", "the control: realm 7 is put back on its tenant's key");
        assert!(ring.prepare(Realm(7), 2_000).is_err(), "realm 7 served after a failed UNBIND left its keys off its tenant's");
        assert!(
            refused.message.contains("refused until UNBIND REALM 7 KEYS is run again")
                && refused.message.contains("the server's own keys"),
            "the UNBIND's refusal does not say realm 7 is refused until it is run again, nor where its keys are: {}",
            refused.message
        );
        // Run again, it finishes.
        acme.refusing.store(false, std::sync::atomic::Ordering::SeqCst);
        as_principal(&admin, &kate, &unbind).unwrap_or_else(|e| panic!("the UNBIND run again: {}", e.message));
        assert_eq!(ring.custodian_name(Realm(7)), "keystore");
        ring.prepare(Realm(7), 3_000).expect("realm 7 served once the UNBIND was run again");
    }

    /// A `BIND` back to the customer-held key a failed `UNBIND` left the
    /// realm bound to moves the realm's keys back under it (L-1793). The
    /// `UNBIND`'s write of the current generation landed and failed, and its
    /// put-back could not wrap that generation under the customer's key
    /// again: every key of the realm is under the server's own keys while the
    /// realm is bound to the customer's, refused until a move of its keys
    /// runs to its end. The `BIND`, finding the realm bound to the key it
    /// names, reported done and moved nothing: the realm stayed refused, and
    /// a restart bound it to the server's keys, out of reach of its tenant's
    /// revocation.
    #[test]
    fn a_bind_back_to_the_key_a_failed_unbind_left_the_realm_bound_to_moves_its_keys_back() {
        let (table, ring) = failing_moves();
        let acme = tenant_key(&ring, "acme", 3);
        ring.bind_realm(Realm(7), Arc::clone(&acme) as Arc<dyn engram_crypto::Custodian>);
        ring.provision(Realm(7), 1_000).expect("realm 7's key, wrapped by its tenant's");
        let store = Store::with_at_rest(engram_store::AtRest::new(Arc::clone(&ring), Arc::new(|| 1_000)));
        let admin = declaring_alone(&store, &[("acme", 7)]);
        let kate = principal("kate", &["key_admin"]);
        arm_realm_7(&table);
        acme.refusing.store(true, std::sync::atomic::Ordering::SeqCst);
        let refused = match as_principal(&admin, &kate, &AdminCmd::UnbindRealmKeys { realm: 7 }) {
            Ok(r) => panic!("an UNBIND whose write failed was reported done: {:?}", r.rows),
            Err(e) => e,
        };
        assert!(
            refused.message.contains("or BIND REALM 7 KEYS TO \"acme\" moves its keys back"),
            "the UNBIND's refusal does not name the change back: {}",
            refused.message
        );
        assert_eq!(ring.custodian_name(Realm(7)), "bao:acme", "the fixture: realm 7 is put back on acme");
        assert!(ring.refused_after_a_failed_move(Realm(7)).is_some(), "the fixture: realm 7 is refused");
        assert_eq!(realm_7_wrapped_by(&table), BTreeSet::from(["keystore".to_string()]), "the fixture");
        // The tenant's key manager answers again, and the realm is bound back.
        acme.refusing.store(false, std::sync::atomic::Ordering::SeqCst);
        let bind = AdminCmd::BindRealmKeys {
            realm: 7,
            custodian: "acme".into(),
        };
        as_principal(&admin, &kate, &bind).unwrap_or_else(|e| panic!("the BIND back to acme: {}", e.message));
        assert_eq!(
            realm_7_wrapped_by(&table),
            BTreeSet::from(["bao:acme".to_string()]),
            "a BIND back to acme was reported done with realm 7's keys left under the server's"
        );
        ring.prepare(Realm(7), 3_000).expect("realm 7 served once it was bound back to acme");
        let restarted = restarted_over(&table, &[("acme", 3)]);
        assert_eq!(restarted.custodian_name(Realm(7)), "bao:acme", "a restart bound realm 7 off its tenant's key");
        restarted.prepare(Realm(7), 4_000).expect("realm 7 served after a restart, its keys unwrapped by acme");
    }

    /// A request to bind a realm back to the customer-held key a failed move
    /// to another of its tenant's keys left it bound to waits for a second
    /// key administrator, and once approved moves the realm's keys back
    /// (L-1793). The approved move to `beta` wrote the realm's current
    /// generation under `beta` and failed, and `acme` refused to take it back:
    /// every key of the realm is under `beta` while the realm is bound to
    /// `acme`, refused until a move of its keys runs to its end. The `BIND`
    /// back to `acme` reported done with no request, and the approval of one
    /// found the realm bound to `acme` and settled it as carried out already:
    /// either way nothing moved, and a restart bound the realm to `beta`.
    ///
    /// The failed move's request stays pending, since approved again it
    /// finishes the move, and a realm's keys change hands one request at a
    /// time: the `BIND` back, which the refusal named, was itself refused
    /// until that request lapsed — a day by default — and the realm stayed
    /// refused meanwhile. Asked for, it withdraws the failed move's request,
    /// on the record. Any other change of the realm's keys is still refused
    /// while the failed move's request is pending.
    #[test]
    fn a_bind_back_after_a_failed_move_to_another_tenant_key_is_carried_out_when_approved() {
        let (table, ring) = failing_moves();
        let acme = tenant_key(&ring, "acme", 3);
        tenant_key(&ring, "beta", 5);
        ring.bind_realm(Realm(7), Arc::clone(&acme) as Arc<dyn engram_crypto::Custodian>);
        ring.provision(Realm(7), 1_000).expect("realm 7's key, wrapped by its tenant's");
        let store = Store::with_at_rest(engram_store::AtRest::new(Arc::clone(&ring), Arc::new(|| 1_000)));
        let admin = declaring(&store, &[("acme", 7), ("beta", 7)]);
        let (kate, omar) = (principal("kate", &["key_admin"]), principal("omar", &["key_admin"]));
        let bind = |custodian: &str| AdminCmd::BindRealmKeys {
            realm: 7,
            custodian: custodian.into(),
        };
        let to_beta = pending_id(&as_principal(&admin, &kate, &bind("beta")).expect("the move to beta, requested"));
        arm_realm_7(&table);
        acme.refusing.store(true, std::sync::atomic::Ordering::SeqCst);
        let refused = match as_principal(&admin, &omar, &AdminCmd::ApproveRequest { id: to_beta.clone() }) {
            Ok(r) => panic!("a move to beta whose write failed was reported done: {:?}", r.rows),
            Err(e) => e,
        };
        assert!(
            refused.message.contains("or BIND REALM 7 KEYS TO \"acme\" moves its keys back")
                && refused.message.contains(&format!("request {to_beta} is approved again")),
            "the approval's refusal does not name the change back, nor its request approved again: {}",
            refused.message
        );
        assert_eq!(ring.custodian_name(Realm(7)), "bao:acme", "the fixture: realm 7 is put back on acme");
        assert!(ring.refused_after_a_failed_move(Realm(7)).is_some(), "the fixture: realm 7 is refused");
        assert_eq!(realm_7_wrapped_by(&table), BTreeSet::from(["bao:beta".to_string()]), "the fixture");
        // Not the change back: still one request at a time.
        let unbind = as_principal(&admin, &kate, &AdminCmd::UnbindRealmKeys { realm: 7 })
            .expect_err("an UNBIND asked for while the failed move's request is pending");
        assert!(unbind.message.contains(&to_beta), "{}", unbind.message);
        // With acme's key manager answering again, the realm is asked back
        // onto acme while the failed move's request is pending.
        acme.refusing.store(false, std::sync::atomic::Ordering::SeqCst);
        let kept = Kept::default();
        let back = audited_as(&admin, &kate, &bind("acme"), &kept)
            .unwrap_or_else(|e| panic!("the BIND back to acme, asked while the failed move's request is pending: {}", e.message));
        assert!(
            !back.rows.is_empty(),
            "a BIND back to acme was reported done with no request, realm 7's keys left under beta"
        );
        let back = pending_id(&back);
        assert_eq!(
            privileged(&kept, "withdraw BIND REALM KEYS"),
            vec!["BIND REALM 7 KEYS TO 'beta'".to_string()],
            "the failed move's withdrawal is not on the record"
        );
        let stale = as_principal(&admin, &omar, &AdminCmd::ApproveRequest { id: to_beta.clone() })
            .expect_err("the failed move's request, withdrawn");
        assert!(stale.message.contains(&format!("no request {to_beta:?} is pending")), "{}", stale.message);
        assert_eq!(realm_7_wrapped_by(&table), BTreeSet::from(["bao:beta".to_string()]), "a withdrawn request ran");
        as_principal(&admin, &omar, &AdminCmd::ApproveRequest { id: back })
            .unwrap_or_else(|e| panic!("the approval of the BIND back to acme: {}", e.message));
        assert_eq!(
            realm_7_wrapped_by(&table),
            BTreeSet::from(["bao:acme".to_string()]),
            "the approval of a BIND back to acme settled it as carried out, realm 7's keys left under beta"
        );
        assert!(keys(&store, Kind::ADMIN_REQUEST).is_empty(), "a request's row is still in the catalogue");
        ring.prepare(Realm(7), 3_000).expect("realm 7 served once it was bound back to acme");
        let restarted = restarted_over(&table, &[("acme", 3), ("beta", 5)]);
        assert_eq!(restarted.custodian_name(Realm(7)), "bao:acme", "a restart bound realm 7 to beta");
    }

    /// Under dual control, a `BIND` back to the customer-held key an approved
    /// `UNBIND` that failed left the realm bound to is asked for while the
    /// `UNBIND`'s request is pending, withdraws that request on the record,
    /// and once approved moves the realm's keys back (L-1793). The
    /// `UNBIND`'s write of the current generation landed and failed, and its
    /// put-back could not wrap that generation under the customer's key
    /// again: every key of the realm is under the server's own keys while the
    /// realm is bound to the customer's, refused until a move of its keys
    /// runs to its end. The `UNBIND`'s request stays pending, since approved
    /// again it finishes the unbind, and a realm's keys change hands one
    /// request at a time: the `BIND` back, which the refusal named, was
    /// refused until that request lapsed, a day by default, the realm refused
    /// and its keys out of reach of its tenant's revocation after a restart.
    #[test]
    fn a_bind_back_after_a_failed_approved_unbind_withdraws_its_request_and_is_carried_out_when_approved() {
        let (table, ring) = failing_moves();
        let acme = tenant_key(&ring, "acme", 3);
        ring.bind_realm(Realm(7), Arc::clone(&acme) as Arc<dyn engram_crypto::Custodian>);
        ring.provision(Realm(7), 1_000).expect("realm 7's key, wrapped by its tenant's");
        let store = Store::with_at_rest(engram_store::AtRest::new(Arc::clone(&ring), Arc::new(|| 1_000)));
        let admin = declaring(&store, &[("acme", 7)]);
        let (kate, omar) = (principal("kate", &["key_admin"]), principal("omar", &["key_admin"]));
        let unbind = pending_id(&as_principal(&admin, &kate, &AdminCmd::UnbindRealmKeys { realm: 7 }).expect("the UNBIND, requested"));
        arm_realm_7(&table);
        acme.refusing.store(true, std::sync::atomic::Ordering::SeqCst);
        let refused = match as_principal(&admin, &omar, &AdminCmd::ApproveRequest { id: unbind.clone() }) {
            Ok(r) => panic!("an UNBIND whose write failed was reported done: {:?}", r.rows),
            Err(e) => e,
        };
        assert!(
            refused.message.contains("or BIND REALM 7 KEYS TO \"acme\" moves its keys back")
                && refused.message.contains(&format!("withdraws request {unbind}")),
            "the approval's refusal does not name the change back, nor that asking for it withdraws the request: {}",
            refused.message
        );
        assert_eq!(ring.custodian_name(Realm(7)), "bao:acme", "the fixture: realm 7 is put back on acme");
        assert!(ring.refused_after_a_failed_move(Realm(7)).is_some(), "the fixture: realm 7 is refused");
        assert_eq!(realm_7_wrapped_by(&table), BTreeSet::from(["keystore".to_string()]), "the fixture");
        acme.refusing.store(false, std::sync::atomic::Ordering::SeqCst);
        let bind = AdminCmd::BindRealmKeys {
            realm: 7,
            custodian: "acme".into(),
        };
        let kept = Kept::default();
        let back = audited_as(&admin, &kate, &bind, &kept)
            .unwrap_or_else(|e| panic!("the BIND back to acme, asked while the failed UNBIND's request is pending: {}", e.message));
        let back = pending_id(&back);
        assert_eq!(
            privileged(&kept, "withdraw UNBIND REALM KEYS"),
            vec!["UNBIND REALM 7 KEYS".to_string()],
            "the failed UNBIND's withdrawal is not on the record"
        );
        let stale = as_principal(&admin, &omar, &AdminCmd::ApproveRequest { id: unbind.clone() })
            .expect_err("the failed UNBIND's request, withdrawn");
        assert!(stale.message.contains(&format!("no request {unbind:?} is pending")), "{}", stale.message);
        as_principal(&admin, &omar, &AdminCmd::ApproveRequest { id: back })
            .unwrap_or_else(|e| panic!("the approval of the BIND back to acme: {}", e.message));
        assert_eq!(
            realm_7_wrapped_by(&table),
            BTreeSet::from(["bao:acme".to_string()]),
            "the approval of a BIND back to acme left realm 7's keys under the server's"
        );
        assert!(keys(&store, Kind::ADMIN_REQUEST).is_empty(), "a request's row is still in the catalogue");
        ring.prepare(Realm(7), 3_000).expect("realm 7 served once it was bound back to acme");
        let restarted = restarted_over(&table, &[("acme", 3)]);
        assert_eq!(restarted.custodian_name(Realm(7)), "bao:acme", "a restart bound realm 7 off its tenant's key");
        restarted.prepare(Realm(7), 4_000).expect("realm 7 served after a restart, its keys unwrapped by acme");
    }

    /// Under dual control, `UNBIND REALM 7 KEYS` asked by one key
    /// administrator and approved by a second, whose write of the realm's
    /// current generation lands and fails, and whose put-back cannot wrap it
    /// under the customer's key again: realm 7 is refused, bound to `acme`,
    /// its keys under the server's, and the request is still pending. The
    /// tenant's key manager answers again once the approval has failed. The
    /// key table, the administration and the request's id.
    fn a_failed_approved_unbind_under_dual_control() -> (Arc<LandsThenFails>, Arc<Administration>, String) {
        let (table, ring) = failing_moves();
        let acme = tenant_key(&ring, "acme", 3);
        ring.bind_realm(Realm(7), Arc::clone(&acme) as Arc<dyn engram_crypto::Custodian>);
        ring.provision(Realm(7), 1_000).expect("realm 7's key, wrapped by its tenant's");
        let store = Store::with_at_rest(engram_store::AtRest::new(Arc::clone(&ring), Arc::new(|| 1_000)));
        let admin = declaring(&store, &[("acme", 7)]);
        let (kate, omar) = (principal("kate", &["key_admin"]), principal("omar", &["key_admin"]));
        let unbind = pending_id(&as_principal(&admin, &kate, &AdminCmd::UnbindRealmKeys { realm: 7 }).expect("the UNBIND, requested"));
        arm_realm_7(&table);
        acme.refusing.store(true, std::sync::atomic::Ordering::SeqCst);
        as_principal(&admin, &omar, &AdminCmd::ApproveRequest { id: unbind.clone() })
            .expect_err("an approved UNBIND whose write failed was reported done");
        acme.refusing.store(false, std::sync::atomic::Ordering::SeqCst);
        assert!(ring.refused_after_a_failed_move(Realm(7)).is_some(), "the fixture: realm 7 is refused");
        assert!(admin.listed(&RequestOp::UnbindKeys(Realm(7))), "the fixture: the failed UNBIND's request is pending");
        (table, admin, unbind)
    }

    /// Under dual control, a request for the change back after a failed
    /// approved `UNBIND` — `BIND REALM 7 KEYS TO 'acme'`, filed as a request —
    /// that cannot withdraw the failed `UNBIND`'s request, the catalogue
    /// taking no write, is refused, and puts on the record after the
    /// withdrawal that the withdrawal was not made (L-1946): the request is
    /// still listed, and the trail stood as a completed withdrawal of it. A
    /// trail that does not take that record is said in the refusal. Once the
    /// catalogue takes writes, the request is filed and withdraws the failed
    /// `UNBIND`'s.
    #[test]
    fn a_request_for_the_change_back_that_cannot_withdraw_the_failed_changes_request_says_so_on_the_record() {
        let (table, admin, id) = a_failed_approved_unbind_under_dual_control();
        let left = realm_7_wrapped_by(&table);
        let kate = principal("kate", &["key_admin"]);
        let bind = AdminCmd::BindRealmKeys {
            realm: 7,
            custodian: "acme".into(),
        };
        let back = RequestOp::RebindKeys {
            realm: Realm(7),
            custodian: "acme".into(),
        };
        // From here on the catalogue takes no write.
        let declared = Arc::clone(&*admin.registry.load());
        admin.registry.store(Arc::new(NamespaceRegistry::new()));
        let kept = Kept::default();
        let refused = audited_as(&admin, &kate, &bind, &kept);
        let unrecorded = RefusingRecords::of(&["withdraw UNBIND REALM KEYS, failed"]);
        let untaken = audited_as(&admin, &kate, &bind, &unrecorded);
        admin.registry.store(declared);
        let refused = refused.map(|_| ()).expect_err("a request for the change back was filed though the catalogue took no write");
        withdrawal_not_made(&kept, "withdraw UNBIND REALM KEYS", "UNBIND REALM 7 KEYS", refused.code, &id);
        assert!(
            !refused.message.contains("did not take the record"),
            "the refusal says the trail did not take a record it took: {}",
            refused.message
        );
        assert!(admin.listed(&RequestOp::UnbindKeys(Realm(7))), "the failed UNBIND's request is no longer listed");
        assert!(!admin.listed(&back), "a request for the change back was listed though its write failed");
        assert_eq!(realm_7_wrapped_by(&table), left, "a refused request moved a key of realm 7");
        // The trail does not take the record that the withdrawal was not
        // made: the refusal says so.
        let untaken = untaken.map(|_| ()).expect_err("a request for the change back was filed though the catalogue took no write");
        assert_eq!(
            privileged(&unrecorded.kept, "withdraw UNBIND REALM KEYS"),
            vec!["UNBIND REALM 7 KEYS".to_string()],
            "the fixture: the trail took the withdrawal's record"
        );
        assert!(
            untaken.message.ends_with("; the audit trail did not take the record that the withdrawal was not made"),
            "the refusal does not say the trail did not take the record that the withdrawal was not made: {}",
            untaken.message
        );
        // Once the catalogue takes writes, the request for the change back is
        // filed and withdraws the failed UNBIND's.
        let kept = Kept::default();
        let filed = audited_as(&admin, &kate, &bind, &kept)
            .unwrap_or_else(|e| panic!("the request for the change back, once the catalogue takes writes: {}", e.message));
        pending_id(&filed);
        assert!(!admin.listed(&RequestOp::UnbindKeys(Realm(7))), "the failed UNBIND's request is listed");
        assert_eq!(
            privileged(&kept, "withdraw UNBIND REALM KEYS, failed"),
            Vec::<String>::new(),
            "a withdrawal made is on the record as not made"
        );
    }

    /// Under dual control, a request for the change back after a failed
    /// approved `UNBIND` whose own record the audit trail does not take,
    /// after it took the withdrawal of the failed `UNBIND`'s request, is
    /// refused, and puts on the record that the withdrawal was not made
    /// (L-1946): nothing was committed, and the request is still listed.
    /// Only a failed commit was followed by that record. A step after the
    /// first withdrawal's record that failed — the request's own record, a
    /// row's key — returned first, and the trail stood as a completed
    /// withdrawal of a request still listed.
    #[test]
    fn a_request_for_the_change_back_whose_own_record_is_refused_says_its_withdrawal_was_not_made() {
        let (table, admin, id) = a_failed_approved_unbind_under_dual_control();
        let left = realm_7_wrapped_by(&table);
        let bind = AdminCmd::BindRealmKeys {
            realm: 7,
            custodian: "acme".into(),
        };
        let trail = RefusingRecords::of(&["request BIND REALM KEYS"]);
        let refused = audited_as(&admin, &principal("kate", &["key_admin"]), &bind, &trail)
            .map(|_| ())
            .expect_err("a request for the change back was filed though the trail did not take its record");
        withdrawal_not_made(&trail.kept, "withdraw UNBIND REALM KEYS", "UNBIND REALM 7 KEYS", refused.code, &id);
        assert!(admin.listed(&RequestOp::UnbindKeys(Realm(7))), "the failed UNBIND's request is no longer listed");
        assert!(
            !admin.listed(&RequestOp::RebindKeys {
                realm: Realm(7),
                custodian: "acme".into(),
            }),
            "a request for the change back was listed though the trail did not take its record"
        );
        assert_eq!(realm_7_wrapped_by(&table), left, "a refused request moved a key of realm 7");
    }

    /// An `UNBIND` of a realm a failed `BIND` left refused moves its keys back
    /// under the server's own (L-1793). The `BIND`'s write of the realm's
    /// current generation under `acme` landed and failed, and its put-back
    /// could not unwrap that generation through `acme` to move it back: every
    /// key of the realm is under `acme` while the realm is bound to the
    /// server's own keys, refused until a move of its keys runs to its end.
    /// The `UNBIND`, finding the realm bound to no customer-held key, was
    /// refused as one, its keys under one.
    #[test]
    fn an_unbind_of_a_realm_a_failed_bind_left_refused_moves_its_keys_back_to_the_servers() {
        let (table, ring) = failing_moves();
        let acme = tenant_key(&ring, "acme", 3);
        ring.provision(Realm(7), 1_000).expect("realm 7's key, wrapped by the server's");
        let store = Store::with_at_rest(engram_store::AtRest::new(Arc::clone(&ring), Arc::new(|| 1_000)));
        let admin = declaring_alone(&store, &[("acme", 7)]);
        let kate = principal("kate", &["key_admin"]);
        arm_realm_7(&table);
        acme.refusing_unwraps.store(true, std::sync::atomic::Ordering::SeqCst);
        let bind = AdminCmd::BindRealmKeys {
            realm: 7,
            custodian: "acme".into(),
        };
        let refused = match as_principal(&admin, &kate, &bind) {
            Ok(r) => panic!("a BIND whose write failed was reported done: {:?}", r.rows),
            Err(e) => e,
        };
        assert!(
            refused.message.contains("or UNBIND REALM 7 KEYS moves its keys back"),
            "the BIND's refusal does not name the change back: {}",
            refused.message
        );
        assert_eq!(ring.custodian_name(Realm(7)), "keystore", "the fixture: realm 7 is put back on the server's keys");
        assert!(ring.refused_after_a_failed_move(Realm(7)).is_some(), "the fixture: realm 7 is refused");
        assert_eq!(realm_7_wrapped_by(&table), BTreeSet::from(["bao:acme".to_string()]), "the fixture");
        acme.refusing_unwraps.store(false, std::sync::atomic::Ordering::SeqCst);
        as_principal(&admin, &kate, &AdminCmd::UnbindRealmKeys { realm: 7 })
            .unwrap_or_else(|e| panic!("the UNBIND of realm 7, its keys under acme: {}", e.message));
        assert_eq!(
            realm_7_wrapped_by(&table),
            BTreeSet::from(["keystore".to_string()]),
            "an UNBIND left realm 7's keys under acme"
        );
        ring.prepare(Realm(7), 3_000).expect("realm 7 served once it was unbound");
        let restarted = restarted_over(&table, &[("acme", 3)]);
        assert_eq!(restarted.custodian_name(Realm(7)), "keystore", "a restart bound realm 7 to acme");
    }

    /// Realm 7 with two generations, the second its current, each wrapped
    /// by the custodian the realm is bound to: a move takes the first before
    /// the current one, and [`arm_realm_7`] arms the first.
    fn two_generations(ring: &engram_crypto::KeyRing) {
        ring.provision(Realm(7), 1_000).expect("realm 7's first generation");
        ring.rotate(Realm(7), 1_500).expect("realm 7's second generation, its current");
    }

    /// A `BIND` to the customer-held key a realm is bound to moves back a key
    /// a failed `UNBIND` left under the server's own keys (L-1898). The
    /// `UNBIND`'s write of the realm's older generation landed and failed,
    /// and its put-back moved the current generation back and then stopped,
    /// the customer's key manager refusing to wrap the older one again: the
    /// realm is bound to its tenant's key and served, not refused, with that
    /// generation under the server's keys, out of reach of the tenant's
    /// revocation and of a backup of the key table. The `BIND`, finding the
    /// realm bound to the key it names and not refused, was answered done and
    /// moved nothing.
    #[test]
    fn a_bind_to_the_key_a_realm_is_bound_to_moves_back_a_key_a_failed_unbind_left_under_the_servers() {
        let (table, ring) = failing_moves();
        let acme = tenant_key(&ring, "acme", 3);
        ring.bind_realm(Realm(7), Arc::clone(&acme) as Arc<dyn engram_crypto::Custodian>);
        two_generations(&ring);
        let store = Store::with_at_rest(engram_store::AtRest::new(Arc::clone(&ring), Arc::new(|| 1_000)));
        let admin = declaring_alone(&store, &[("acme", 7)]);
        let kate = principal("kate", &["key_admin"]);
        // The write of the older generation lands and fails, and the
        // customer's key manager refuses to wrap it again.
        arm_realm_7(&table);
        acme.refusing.store(true, std::sync::atomic::Ordering::SeqCst);
        let refused = as_principal(&admin, &kate, &AdminCmd::UnbindRealmKeys { realm: 7 })
            .expect_err("an UNBIND whose write failed was reported done");
        assert!(table.armed.lock().unwrap_or_else(|e| e.into_inner()).is_none(), "the fixture: the write landed and failed");
        assert_eq!(ring.custodian_name(Realm(7)), "bao:acme", "the fixture: realm 7 is put back on acme");
        assert!(ring.refused_after_a_failed_move(Realm(7)).is_none(), "the fixture: realm 7 is not refused");
        assert_eq!(
            realm_7_wrapped_by(&table),
            BTreeSet::from(["bao:acme".to_string(), "keystore".to_string()]),
            "the fixture: a key of realm 7 is left under the server's keys"
        );
        ring.prepare(Realm(7), 2_000).expect("the fixture: realm 7 is served");
        assert!(
            refused.message.contains("a key of realm 7 could not be moved back: it is under the server's own keys")
                && refused.message.contains("or BIND REALM 7 KEYS TO \"acme\" moves it back"),
            "the UNBIND's refusal does not say a key of realm 7 is left under the server's keys, nor what moves it \
             back: {}",
            refused.message
        );
        // The tenant's key manager answers again, and the realm is bound to
        // the key it is bound to.
        acme.refusing.store(false, std::sync::atomic::Ordering::SeqCst);
        let bind = AdminCmd::BindRealmKeys {
            realm: 7,
            custodian: "acme".into(),
        };
        as_principal(&admin, &kate, &bind).unwrap_or_else(|e| panic!("the BIND to acme: {}", e.message));
        assert_eq!(
            realm_7_wrapped_by(&table),
            BTreeSet::from(["bao:acme".to_string()]),
            "a BIND to acme, the key realm 7 is bound to, was answered done with a key of it left under the server's"
        );
        ring.prepare(Realm(7), 3_000).expect("realm 7 served once it was bound to acme");
        let restarted = restarted_over(&table, &[("acme", 3)]);
        assert_eq!(restarted.custodian_name(Realm(7)), "bao:acme", "a restart bound realm 7 off its tenant's key");
        restarted.prepare(Realm(7), 4_000).expect("realm 7 served after a restart, its keys unwrapped by acme");
    }

    /// A start names, in a warning and a counter, each realm a failed change
    /// of its keys left served with a key under another key than the one it
    /// is bound to, and the change that moves it back (L-1931). The failed
    /// change's refusal said so, and a restart forgot it: the realm was
    /// served with the key still off its binding, and nothing at a start
    /// named it. A failed `UNBIND` left a key of realm 7 under the server's
    /// own keys, the realm on its tenant's; a failed `BIND` from the server's
    /// keys left one under the tenant's, the realm on the server's. A realm
    /// whose every key is under its binding is not named, nor one held by a
    /// key the configuration no longer declares, which the boot names
    /// already; and once the change back has moved the key, a start names
    /// nothing.
    #[test]
    fn a_start_names_each_realm_a_failed_change_of_its_keys_left_with_a_key_off_its_binding() {
        const NAMED: &str = "server.a realm with a key off its binding was named at a start";
        let named_at_a_start = |ring: &engram_crypto::KeyRing, undeclared: &[(Realm, String)]| {
            let (said, trace) = engram_observe::with_trace(|| crate::audit::keys_off_their_binding(ring, undeclared));
            (said, trace.counters().get(NAMED).copied().unwrap_or(0))
        };

        // A failed UNBIND, its put-back stopped once the current generation
        // was back: a key of realm 7 under the server's keys.
        let (table, ring) = failing_moves();
        let acme = tenant_key(&ring, "acme", 3);
        ring.bind_realm(Realm(7), Arc::clone(&acme) as Arc<dyn engram_crypto::Custodian>);
        two_generations(&ring);
        ring.provision(Realm(8), 1_000).expect("realm 8's key, every one under the server's");
        let store = Store::with_at_rest(engram_store::AtRest::new(Arc::clone(&ring), Arc::new(|| 1_000)));
        let admin = declaring_alone(&store, &[("acme", 7)]);
        let kate = principal("kate", &["key_admin"]);
        arm_realm_7(&table);
        acme.refusing.store(true, std::sync::atomic::Ordering::SeqCst);
        as_principal(&admin, &kate, &AdminCmd::UnbindRealmKeys { realm: 7 }).expect_err("an UNBIND whose write failed was reported done");
        acme.refusing.store(false, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            realm_7_wrapped_by(&table),
            BTreeSet::from(["bao:acme".to_string(), "keystore".to_string()]),
            "the fixture: a key of realm 7 is left under the server's keys"
        );
        let restarted = restarted_over(&table, &[("acme", 3)]);
        assert_eq!(restarted.custodian_name(Realm(7)), "bao:acme", "the fixture: a restart binds realm 7 to acme");
        restarted.prepare(Realm(7), 2_000).expect("the fixture: realm 7 is served after the restart");
        let (said, counted) = named_at_a_start(&restarted, &[]);
        let line = said.iter().find(|l| l.contains("realm 7 ")).unwrap_or_else(|| {
            panic!(
                "a start served realm 7 with a key a failed UNBIND left under the server's keys, and named it nowhere: \
                 {said:?}"
            )
        });
        assert!(
            line.contains("realm 7 is bound to the customer-held key \"acme\"")
                && line.contains("a key of it is under the server's own keys")
                && line.contains("BIND REALM 7 KEYS TO \"acme\" moves"),
            "the start does not say where realm 7's key is, nor what moves it back: {line}"
        );
        assert!(!said.iter().any(|l| l.contains("realm 8 ")), "a realm whose every key is under its binding was named: {said:?}");
        assert_eq!((said.len(), counted), (1, 1), "the realms named, and counted: {said:?}");
        // One held by a key no longer declared is the boot's to name already.
        let (said, counted) = named_at_a_start(&restarted, &[(Realm(7), "bao:acme".into())]);
        assert_eq!((said.len(), counted), (0, 0), "a realm the boot names as held by an undeclared key was named again: {said:?}");
        // The change back moves the key, and a start names nothing.
        let (reg, cap) = catalogue();
        let admin = Administration::open(
            Store::with_at_rest(engram_store::AtRest::new(Arc::clone(&restarted), Arc::new(|| 3_000))),
            reg,
            cap,
            PolicySnapshot::new(),
            AdminOptions {
                dual_control: false,
                tenant_keys: [("acme".to_string(), Realm(7))].into_iter().collect(),
                clock: tests_boot,
                ..AdminOptions::default()
            },
            Box::new(|_| {}),
        )
        .expect("open")
        .admin;
        let bind = AdminCmd::BindRealmKeys {
            realm: 7,
            custodian: "acme".into(),
        };
        as_principal(&admin, &kate, &bind).unwrap_or_else(|e| panic!("the BIND to acme: {}", e.message));
        assert_eq!(realm_7_wrapped_by(&table), BTreeSet::from(["bao:acme".to_string()]), "the BIND to acme moved the key back");
        let (said, counted) = named_at_a_start(&restarted_over(&table, &[("acme", 3)]), &[]);
        assert_eq!((said.len(), counted), (0, 0), "a start named a realm whose every key is under its binding: {said:?}");

        // A failed BIND from the server's keys, its put-back stopped once the
        // current generation was back: a key of realm 7 under acme.
        let FailedBind { table, .. } = a_failed_bind_from_the_servers_keys(true);
        let restarted = restarted_over(&table, &[("acme", 3), ("beta", 5)]);
        assert_eq!(restarted.custodian_name(Realm(7)), "keystore", "the fixture: a restart binds realm 7 to the server's keys");
        let (said, counted) = named_at_a_start(&restarted, &[]);
        let line = said.iter().find(|l| l.contains("realm 7 ")).unwrap_or_else(|| {
            panic!("a start served realm 7 with a key a failed BIND left under acme, and named it nowhere: {said:?}")
        });
        assert!(
            line.contains("realm 7 is bound to the server's own keys")
                && line.contains("a key of it is under the customer-held key \"acme\"")
                && line.contains("UNBIND REALM 7 KEYS moves"),
            "the start does not say where realm 7's key is, nor what moves it back: {line}"
        );
        assert_eq!(counted, 1, "the realm named is not counted");
    }

    /// Under dual control, a `BIND` to the customer-held key a realm is
    /// bound to, while a failed `UNBIND` left a key of the realm under the
    /// server's own keys, waits for a second key administrator, and once
    /// approved moves that key back (L-1898). The approved `UNBIND` failed
    /// part way, as in
    /// [`a_bind_to_the_key_a_realm_is_bound_to_moves_back_a_key_a_failed_unbind_left_under_the_servers`],
    /// and its request lapsed. The `BIND` was answered done with no request,
    /// and the approval of one found the realm bound to the key it names and
    /// settled it as carried out already: either way the key stayed under
    /// the server's.
    #[test]
    fn an_approved_bind_to_the_key_a_realm_is_bound_to_moves_back_a_key_a_failed_unbind_left_under_the_servers() {
        let (table, ring) = failing_moves();
        let acme = tenant_key(&ring, "acme", 3);
        ring.bind_realm(Realm(7), Arc::clone(&acme) as Arc<dyn engram_crypto::Custodian>);
        two_generations(&ring);
        let store = Store::with_at_rest(engram_store::AtRest::new(Arc::clone(&ring), Arc::new(|| 1_000)));
        let admin = declaring(&store, &[("acme", 7)]);
        let (kate, omar) = (principal("kate", &["key_admin"]), principal("omar", &["key_admin"]));
        let unbind = pending_id(&as_principal(&admin, &kate, &AdminCmd::UnbindRealmKeys { realm: 7 }).expect("the UNBIND, requested"));
        arm_realm_7(&table);
        acme.refusing.store(true, std::sync::atomic::Ordering::SeqCst);
        let refused = as_principal(&admin, &omar, &AdminCmd::ApproveRequest { id: unbind.clone() })
            .expect_err("an approved UNBIND whose write failed was reported done");
        assert_eq!(ring.custodian_name(Realm(7)), "bao:acme", "the fixture: realm 7 is put back on acme");
        assert!(ring.refused_after_a_failed_move(Realm(7)).is_none(), "the fixture: realm 7 is not refused");
        assert_eq!(
            realm_7_wrapped_by(&table),
            BTreeSet::from(["bao:acme".to_string(), "keystore".to_string()]),
            "the fixture: a key of realm 7 is left under the server's keys"
        );
        assert!(
            refused.message.contains(&format!("until request {unbind} is approved again"))
                && refused
                    .message
                    .contains("once that request is no longer pending, BIND REALM 7 KEYS TO \"acme\" moves it back"),
            "the approval's refusal does not say a key of realm 7 is left under the server's keys, nor what moves it \
             back: {}",
            refused.message
        );
        acme.refusing.store(false, std::sync::atomic::Ordering::SeqCst);
        // Once the failed UNBIND's request has lapsed — a minute here — the
        // realm is bound to the key it is bound to.
        let lapsed = 70_000;
        let bind = AdminCmd::BindRealmKeys {
            realm: 7,
            custodian: "acme".into(),
        };
        let back = at_ms(&admin, &kate, &bind, lapsed).unwrap_or_else(|e| panic!("the BIND to acme: {}", e.message));
        assert!(
            !back.rows.is_empty(),
            "a BIND to acme, the key realm 7 is bound to, was answered done with no request, a key of it left under the \
             server's"
        );
        let back = pending_id(&back);
        at_ms(&admin, &omar, &AdminCmd::ApproveRequest { id: back }, lapsed)
            .unwrap_or_else(|e| panic!("the approval of the BIND to acme: {}", e.message));
        assert_eq!(
            realm_7_wrapped_by(&table),
            BTreeSet::from(["bao:acme".to_string()]),
            "the approval of a BIND to acme settled it as carried out, a key of realm 7 left under the server's"
        );
        assert!(keys(&store, Kind::ADMIN_REQUEST).is_empty(), "a request's row is still in the catalogue");
    }

    /// An `UNBIND` of a realm on the server's own keys moves back a key a
    /// failed `BIND` left under its tenant's (L-1898). The `BIND`'s write of
    /// the realm's older generation under `acme` landed and failed, and its
    /// put-back moved the current generation back and then stopped, `acme`'s
    /// key manager refusing to unwrap the older one: the realm is on the
    /// server's keys and served, with that generation under `acme`, which can
    /// take it offline by revoking the server's access. The `UNBIND` was
    /// refused as bound to no customer-held key, though a key of it is under
    /// one. Under dual control it waits for a second key administrator, and
    /// its approval, finding the realm on the server's keys, would settle it
    /// as carried out already.
    #[test]
    fn an_unbind_of_a_realm_on_the_servers_keys_moves_back_a_key_a_failed_bind_left_under_its_tenants() {
        let (table, ring) = failing_moves();
        let acme = tenant_key(&ring, "acme", 3);
        two_generations(&ring);
        let store = Store::with_at_rest(engram_store::AtRest::new(Arc::clone(&ring), Arc::new(|| 1_000)));
        let admin = declaring(&store, &[("acme", 7)]);
        let (kate, omar) = (principal("kate", &["key_admin"]), principal("omar", &["key_admin"]));
        arm_realm_7(&table);
        acme.refusing_unwraps.store(true, std::sync::atomic::Ordering::SeqCst);
        let bind = AdminCmd::BindRealmKeys {
            realm: 7,
            custodian: "acme".into(),
        };
        let refused = as_principal(&admin, &kate, &bind).expect_err("a BIND whose write failed was reported done");
        assert_eq!(ring.custodian_name(Realm(7)), "keystore", "the fixture: realm 7 is put back on the server's keys");
        assert!(ring.refused_after_a_failed_move(Realm(7)).is_none(), "the fixture: realm 7 is not refused");
        assert_eq!(
            realm_7_wrapped_by(&table),
            BTreeSet::from(["bao:acme".to_string(), "keystore".to_string()]),
            "the fixture: a key of realm 7 is left under acme"
        );
        assert!(
            refused
                .message
                .contains("a key of realm 7 could not be moved back: it is under the customer-held key \"acme\"")
                && refused.message.contains("or UNBIND REALM 7 KEYS moves it back"),
            "the BIND's refusal does not say a key of realm 7 is left under acme, nor what moves it back: {}",
            refused.message
        );
        acme.refusing_unwraps.store(false, std::sync::atomic::Ordering::SeqCst);
        let unbind = as_principal(&admin, &kate, &AdminCmd::UnbindRealmKeys { realm: 7 })
            .unwrap_or_else(|e| panic!("the UNBIND of realm 7, a key of it under acme: {}", e.message));
        let unbind = pending_id(&unbind);
        as_principal(&admin, &omar, &AdminCmd::ApproveRequest { id: unbind })
            .unwrap_or_else(|e| panic!("the approval of the UNBIND of realm 7: {}", e.message));
        assert_eq!(
            realm_7_wrapped_by(&table),
            BTreeSet::from(["keystore".to_string()]),
            "the approval of an UNBIND of realm 7 settled it as carried out, a key of it left under acme"
        );
        assert!(keys(&store, Kind::ADMIN_REQUEST).is_empty(), "a request's row is still in the catalogue");
        let restarted = restarted_over(&table, &[("acme", 3)]);
        assert_eq!(restarted.custodian_name(Realm(7)), "keystore", "a restart bound realm 7 to acme");
    }

    /// Under dual control, a `BIND` from the server's own keys, which runs at
    /// once, is refused while an `UNBIND` of the realm asked after a failed
    /// `BIND` is pending, naming it; approved, the `UNBIND` moves the realm's
    /// keys back, and the `BIND` then runs. A failed `BIND` from the server's
    /// keys left a key of realm 7 under its tenant's key, and its refusal
    /// names two ways on: the `BIND` run again, and an `UNBIND`, which under
    /// dual control is a request. The `BIND` run again went ahead and left
    /// the request listed, not carried out while a key was off the realm's
    /// binding; approved after it, the request found the realm on the
    /// tenant's key and took it back onto the server's, out of reach of the
    /// tenant's revocation, on a decision to move a stray key back, not to
    /// undo the `BIND`. And the refused `BIND` was on the audit trail as a
    /// key bind of the realm, its record written before the check (L-1929).
    /// `generations` picks the failure: with two, the put-back moved the
    /// current one back and stopped at the older, the realm served (L-1898);
    /// with one, it could not move the current one back, the realm refused
    /// (L-1793).
    fn a_bind_run_at_once_waits_for_a_pending_unbind(generations: bool) {
        let (table, ring) = failing_moves();
        let acme = tenant_key(&ring, "acme", 3);
        if generations {
            two_generations(&ring);
        } else {
            ring.provision(Realm(7), 1_000).expect("realm 7's key, wrapped by the server's");
        }
        let store = Store::with_at_rest(engram_store::AtRest::new(Arc::clone(&ring), Arc::new(|| 1_000)));
        let admin = declaring(&store, &[("acme", 7)]);
        let (kate, omar) = (principal("kate", &["key_admin"]), principal("omar", &["key_admin"]));
        let bind = AdminCmd::BindRealmKeys {
            realm: 7,
            custodian: "acme".into(),
        };
        // The `BIND`'s write lands and fails, and `acme`'s key manager
        // refuses to unwrap what was moved under it.
        arm_realm_7(&table);
        acme.refusing_unwraps.store(true, std::sync::atomic::Ordering::SeqCst);
        let failed = as_principal(&admin, &kate, &bind).expect_err("a BIND whose write failed was reported done");
        assert!(failed.message.contains("UNBIND REALM 7 KEYS moves"), "the fixture: {}", failed.message);
        assert_eq!(ring.custodian_name(Realm(7)), "keystore", "the fixture: realm 7 is put back on the server's keys");
        assert_eq!(
            ring.refused_after_a_failed_move(Realm(7)).is_some(),
            !generations,
            "the fixture: realm 7 is refused only when its current generation could not be moved back"
        );
        let left = realm_7_wrapped_by(&table);
        assert!(left.contains("bao:acme"), "the fixture: a key of realm 7 is left under acme: {left:?}");
        acme.refusing_unwraps.store(false, std::sync::atomic::Ordering::SeqCst);
        // The `UNBIND` the refusal names, asked: a request.
        let unbind = pending_id(&as_principal(&admin, &kate, &AdminCmd::UnbindRealmKeys { realm: 7 }).expect("the UNBIND"));
        // The `BIND` run again, which the refusal names too.
        let kept = Kept::default();
        let refused = match audited_as(&admin, &omar, &bind, &kept) {
            Ok(_) => {
                let approved = as_principal(&admin, &omar, &AdminCmd::ApproveRequest { id: unbind.clone() })
                    .map(|_| ())
                    .map_err(|e| e.message);
                panic!(
                    "a BIND run at once while UNBIND request {unbind} was pending was carried out, and the request, \
                     approved after it ({approved:?}), left realm 7 bound to {:?}, its keys under {:?}",
                    ring.custodian_name(Realm(7)),
                    realm_7_wrapped_by(&table)
                );
            }
            Err(e) => e,
        };
        assert!(
            refused.message.contains(&format!("UNBIND REALM 7 KEYS is pending for realm 7, as {unbind}"))
                && refused.message.contains("approve it, or let it expire, first"),
            "the BIND's refusal does not name the pending UNBIND: {}",
            refused.message
        );
        // Refused before anything is written (L-1929): a key record of the
        // bind would put realm 7 on its tenant's key on the trail, though
        // nothing was bound.
        assert_eq!(
            keyed(&kept, "bind"),
            Vec::<Realm>::new(),
            "a BIND refused for a pending request is on the trail as a key bind"
        );
        assert_eq!(ring.custodian_name(Realm(7)), "keystore", "a refused BIND bound realm 7");
        assert_eq!(realm_7_wrapped_by(&table), left, "a refused BIND moved a key of realm 7");
        // Approved, the `UNBIND` moves the realm's keys back; the `BIND`
        // then runs at once, and no request is left to undo it.
        as_principal(&admin, &omar, &AdminCmd::ApproveRequest { id: unbind })
            .unwrap_or_else(|e| panic!("the approval of the UNBIND of realm 7: {}", e.message));
        assert_eq!(realm_7_wrapped_by(&table), BTreeSet::from(["keystore".to_string()]), "the approved UNBIND");
        assert!(ring.refused_after_a_failed_move(Realm(7)).is_none(), "realm 7 refused once its keys were moved back");
        let kept = Kept::default();
        audited_as(&admin, &omar, &bind, &kept).unwrap_or_else(|e| panic!("the BIND once the UNBIND ran: {}", e.message));
        assert_eq!(realm_7_wrapped_by(&table), BTreeSet::from(["bao:acme".to_string()]), "the BIND, run");
        assert_eq!(keyed(&kept, "bind"), vec![Realm(7)], "the BIND that ran is not on the trail as a key bind");
        assert!(keys(&store, Kind::ADMIN_REQUEST).is_empty(), "a request's row is still in the catalogue");
        ring.prepare(Realm(7), 3_000).expect("realm 7 served under acme");
        let restarted = restarted_over(&table, &[("acme", 3)]);
        assert_eq!(restarted.custodian_name(Realm(7)), "bao:acme", "a restart bound realm 7 off its tenant's key");
    }

    /// [`a_bind_run_at_once_waits_for_a_pending_unbind`], after a failed
    /// `BIND` whose put-back moved the current generation back and stopped
    /// at an older one, left under the tenant's key, the realm served
    /// (L-1898).
    #[test]
    fn a_bind_run_at_once_while_an_unbind_of_a_key_a_failed_bind_left_is_pending_is_refused_naming_it() {
        a_bind_run_at_once_waits_for_a_pending_unbind(true);
    }

    /// [`a_bind_run_at_once_waits_for_a_pending_unbind`], after a failed
    /// `BIND` whose put-back could not move the current generation back,
    /// every key of the realm left under the tenant's key, the realm refused
    /// (L-1793).
    #[test]
    fn a_bind_run_at_once_while_an_unbind_of_a_realm_a_failed_bind_left_refused_is_pending_is_refused_naming_it() {
        a_bind_run_at_once_waits_for_a_pending_unbind(false);
    }

    /// A request to change who holds a realm's keys waits while a change of
    /// them is under way, and is filed once the change is made. A `BIND`
    /// from the server's own keys runs at once: it holds the realm
    /// ([`Administration::changing_custody`]) from its checks to its
    /// rewrap's end, finds under `lock` that no request to change the realm's
    /// keys is pending ([`Administration::no_custody_pending`]), and rewraps
    /// outside `lock`. An `UNBIND` asked meanwhile was filed while the realm
    /// was still on the server's keys, and left listed behind the `BIND`,
    /// to take the realm off its tenant's key once approved.
    #[test]
    fn a_request_to_change_a_realms_keys_waits_while_a_change_of_them_is_under_way() {
        let (table, ring) = failing_moves();
        let acme = tenant_key(&ring, "acme", 3);
        ring.bind_realm(Realm(7), Arc::clone(&acme) as Arc<dyn engram_crypto::Custodian>);
        ring.provision(Realm(7), 1_000).expect("realm 7's key, wrapped by its tenant's");
        let store = Store::with_at_rest(engram_store::AtRest::new(Arc::clone(&ring), Arc::new(|| 1_000)));
        let admin = declaring(&store, &[("acme", 7)]);
        let kate = principal("kate", &["key_admin"]);
        let unbind = AdminCmd::UnbindRealmKeys { realm: 7 };
        let (filed_meanwhile, asked) = std::thread::scope(|s| {
            // A change of realm 7's keys under way, holding the realm as a
            // change holds it until its rewrap ends.
            let changing = admin.changing_custody(Realm(7));
            let asking = s.spawn(|| as_principal(&admin, &kate, &unbind));
            std::thread::sleep(std::time::Duration::from_millis(300));
            let filed: Vec<String> = admin
                .requests
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .values()
                .map(|r| r.op.describe())
                .collect();
            drop(changing);
            (filed, asking.join().expect("the UNBIND's thread"))
        });
        assert!(
            filed_meanwhile.is_empty(),
            "a request was filed while a change of realm 7's keys was under way: {filed_meanwhile:?}"
        );
        let id = pending_id(&asked.unwrap_or_else(|e| panic!("the UNBIND, asked once the change was made: {}", e.message)));
        assert!(admin.listed(&RequestOp::UnbindKeys(Realm(7))), "the UNBIND's request {id} is not listed");
        assert_eq!(realm_7_wrapped_by(&table), BTreeSet::from(["bao:acme".to_string()]), "a request moved a key");
    }

    /// Under dual control, a `BIND` that read its realm on the server's own
    /// keys, and so runs at once, is refused by name, before anything is
    /// written, once another `BIND` has put the realm on another
    /// customer-held key meanwhile: a move from one customer-held key to
    /// another waits for a second key administrator (remediation plan M11).
    /// Two `BIND`s of realm 7, to `beta` and to `acme`, both declared for
    /// it, each read the realm on the server's keys before holding it
    /// ([`Administration::changing_custody`]); the second to hold it found it
    /// on the first's key and moved it from that key to its own at once,
    /// with no second key administrator (L-1930).
    ///
    /// Where the `BIND` to `acme` lands is fixed, not left to the scheduler:
    /// while the `BIND` to `beta` holds the realm, its checks made and its
    /// rewrap not begun — at its record, before which the realm is still on
    /// the server's keys, since the rewrap binds it first — the `BIND` to
    /// `acme` reads the realm's keys, chooses to run at once, and is seen to
    /// wait for the hold. Landing later, it read the realm on `beta` and was
    /// filed as a request, whether or not the hold's check ran; so a request
    /// filed fails here, as a `BIND` run.
    #[test]
    fn a_bind_run_at_once_is_refused_once_a_bind_meanwhile_put_its_realm_on_another_customer_held_key() {
        let BindsAtOnce {
            table,
            ring,
            admin,
            second: acme,
            kept: kept_acme,
        } = a_bind_run_at_once_while_a_bind_to_beta_holds_its_realm("acme");
        let refused = match acme {
            Ok(()) => panic!(
                "the BIND to acme, run at once after the BIND to beta, moved realm 7 from one customer-held key to the \
                 other with no second key administrator: realm 7 is bound to {:?}, its keys under {:?}",
                ring.custodian_name(Realm(7)),
                realm_7_wrapped_by(&table)
            ),
            Err(e) => e,
        };
        assert!(
            refused.contains("realm 7 was bound to the customer-held key \"beta\" meanwhile")
                && refused.contains("a move from one customer-held key to another waits for a second key administrator"),
            "the BIND to acme's refusal does not say realm 7 was bound to beta meanwhile, nor why it waits: {refused}"
        );
        assert_eq!(ring.custodian_name(Realm(7)), "bao:beta", "the BIND to beta ran, and realm 7 is not bound to beta");
        assert_eq!(
            realm_7_wrapped_by(&table),
            BTreeSet::from(["bao:beta".to_string()]),
            "the BIND to beta ran, and realm 7's keys are not under beta"
        );
        assert!(
            !admin.listed(&RequestOp::RebindKeys {
                realm: Realm(7),
                custodian: "acme".into(),
            }),
            "the BIND to acme, refused, was filed as a request"
        );
        assert_eq!(keyed(&kept_acme, "bind"), Vec::<Realm>::new(), "the BIND to acme, refused, is on the trail as a key bind");
    }

    /// What [`a_bind_run_at_once_while_a_bind_to_beta_holds_its_realm`]
    /// leaves: realm 7's key table and the ring over it, administration under
    /// dual control, and the second `BIND`'s answer and its records.
    struct BindsAtOnce {
        table: Arc<LandsThenFails>,
        ring: Arc<engram_crypto::KeyRing>,
        admin: Arc<Administration>,
        second: Result<(), String>,
        kept: Arc<Kept>,
    }

    /// Under dual control, realm 7 on the server's own keys with `acme` and
    /// `beta` both declared for it: one key administrator's `BIND REALM 7
    /// KEYS TO 'beta'` runs at once, and a second's `BIND` to `second` lands
    /// while the first holds the realm ([`Administration::changing_custody`])
    /// with its checks made and its rewrap not begun — at its record, before
    /// which the realm is still on the server's keys, since the rewrap binds
    /// it first. The second `BIND` reads the realm's keys there, chooses to
    /// run at once, and is seen to wait for the hold; landing later, it read
    /// the realm on `beta`, and that fails here as the fixture. Its answer
    /// once the first has let the realm go, through a [`Kept`] sink.
    fn a_bind_run_at_once_while_a_bind_to_beta_holds_its_realm(second: &str) -> BindsAtOnce {
        use std::sync::mpsc::RecvTimeoutError;
        let (table, ring) = failing_moves();
        tenant_key(&ring, "acme", 3);
        tenant_key(&ring, "beta", 5);
        ring.provision(Realm(7), 1_000).expect("realm 7's key, wrapped by the server's");
        let store = Store::with_at_rest(engram_store::AtRest::new(Arc::clone(&ring), Arc::new(|| 1_000)));
        let admin = declaring(&store, &[("acme", 7), ("beta", 7)]);
        let (kate, omar) = (principal("kate", &["key_admin"]), principal("omar", &["key_admin"]));
        let bind = |custodian: &str| AdminCmd::BindRealmKeys {
            realm: 7,
            custodian: custodian.into(),
        };
        let kept = Arc::new(Kept::default());
        // What the second BIND was seen to do while the BIND to beta held
        // realm 7 — `None` once past its read of the realm's keys, on its way
        // to run at once, `Some` its answer — first and then a moment later,
        // and its thread, to join once the BIND to beta is over.
        type Seen = (
            Result<Option<Result<(), String>>, RecvTimeoutError>,
            Result<Option<Result<(), String>>, RecvTimeoutError>,
            RunningMeanwhile,
        );
        let seen: Arc<Mutex<Option<Seen>>> = Arc::default();
        let between = Between::new(|| {
            let (tx, rx) = std::sync::mpsc::channel();
            let reached = tx.clone();
            admin.arm_for_test("bind: run at once, its realm not yet held", move || {
                let _ = reached.send(None);
            });
            let (by, p, kept, cmd) = (Arc::clone(&admin), omar.clone(), Arc::clone(&kept), bind(second));
            let running = std::thread::spawn(move || {
                let ran = audited_as(&by, &p, &cmd, &*kept).map(|_| ()).map_err(|r| r.message);
                let _ = tx.send(Some(ran.clone()));
                ran
            });
            let first = rx.recv_timeout(std::time::Duration::from_secs(60));
            let then = rx.recv_timeout(std::time::Duration::from_millis(300));
            *seen.lock().unwrap_or_else(|e| e.into_inner()) = Some((first, then, running));
        });
        audited_as(&admin, &kate, &bind("beta"), &between)
            .unwrap_or_else(|r| panic!("the BIND to beta, run at once: {}", r.message));
        let (first, then, running) = seen
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .expect("the fixture: the BIND to beta made no record before its rewrap");
        let answer = running.join().expect("the second BIND's thread");
        assert_eq!(
            first,
            Ok(None),
            "the fixture: the BIND to {second}, landing while the BIND to beta held realm 7 on the server's keys, did \
             not choose to run at once"
        );
        assert_eq!(
            then,
            Err(RecvTimeoutError::Timeout),
            "the BIND to {second} was answered while the BIND to beta held realm 7"
        );
        BindsAtOnce {
            table,
            ring,
            admin,
            second: answer,
            kept,
        }
    }

    /// Under dual control, a `BIND` that read its realm on the server's own
    /// keys, and so runs at once, is answered done once another `BIND` has
    /// put the realm on the very key it names meanwhile, every key of the
    /// realm under it (L-1930's re-check; L-1943): it files no request,
    /// writes no key record, and moves nothing, since what it asks is done.
    /// Two `BIND`s of realm 7 to `beta`, each reading the realm on the
    /// server's keys before holding it; the second to hold it, refused by the
    /// re-check as finding the realm bound to a customer-held key meanwhile,
    /// was told that moving its keys back under the key it is bound to waits
    /// for a second key administrator, though asked again it is answered
    /// done.
    #[test]
    fn a_bind_run_at_once_is_answered_done_once_a_bind_meanwhile_put_its_realm_on_the_same_key() {
        let BindsAtOnce {
            table,
            ring,
            admin,
            second,
            kept,
        } = a_bind_run_at_once_while_a_bind_to_beta_holds_its_realm("beta");
        if let Err(refused) = second {
            panic!(
                "the second BIND to beta, run at once after the first put realm 7 on beta, was refused, though what it \
                 asks is done: {refused}"
            );
        }
        assert!(
            !admin.listed(&RequestOp::RebindKeys {
                realm: Realm(7),
                custodian: "beta".into(),
            }),
            "the second BIND to beta, answered done, was filed as a request"
        );
        assert_eq!(
            keyed(&kept, "bind"),
            Vec::<Realm>::new(),
            "the second BIND to beta, answered done, is on the trail as a key bind of its own"
        );
        assert_eq!(ring.custodian_name(Realm(7)), "bao:beta", "realm 7 is not bound to beta");
        assert_eq!(
            realm_7_wrapped_by(&table),
            BTreeSet::from(["bao:beta".to_string()]),
            "realm 7's keys are not under beta"
        );
        ring.prepare(Realm(7), 3_000).expect("realm 7 served under beta");
    }

    /// What [`a_failed_bind_from_the_servers_keys`] leaves: realm 7's key
    /// table and the ring over it, the store, administration under dual
    /// control with `acme` and `beta` both declared for realm 7, and the
    /// custodians `left` wrapping realm 7's keys.
    struct FailedBind {
        table: Arc<LandsThenFails>,
        ring: Arc<engram_crypto::KeyRing>,
        store: Store,
        admin: Arc<Administration>,
        left: BTreeSet<String>,
    }

    /// Realm 7 on the server's own keys, with one generation, or with two
    /// when `generations`, its first a move takes the one [`arm_realm_7`]
    /// arms.
    fn on_the_servers_keys(ring: &engram_crypto::KeyRing, generations: bool) {
        if generations {
            two_generations(ring);
        } else {
            ring.provision(Realm(7), 1_000).expect("realm 7's key, wrapped by the server's");
        }
    }

    /// Under dual control, `BIND REALM 7 KEYS TO 'acme'`, run at once from the
    /// server's own keys by one key administrator, whose rewrap fails: the
    /// realm is put back on the server's keys with a key of it under `acme`,
    /// and no request is filed, since the `BIND` ran at once. `generations`
    /// picks the failure, as in [`a_bind_run_at_once_waits_for_a_pending_unbind`]:
    /// with two, the put-back moved the current one back and stopped at the
    /// older, left under `acme`, the realm served (L-1898); with one, it could
    /// not move the current one back, every key of the realm left under
    /// `acme`, the realm refused (L-1793). `acme`'s key manager answers again
    /// once the `BIND` has failed.
    fn a_failed_bind_from_the_servers_keys(generations: bool) -> FailedBind {
        let (table, ring) = failing_moves();
        let acme = tenant_key(&ring, "acme", 3);
        tenant_key(&ring, "beta", 5);
        on_the_servers_keys(&ring, generations);
        let store = Store::with_at_rest(engram_store::AtRest::new(Arc::clone(&ring), Arc::new(|| 1_000)));
        let admin = declaring(&store, &[("acme", 7), ("beta", 7)]);
        let kate = principal("kate", &["key_admin"]);
        let bind = AdminCmd::BindRealmKeys {
            realm: 7,
            custodian: "acme".into(),
        };
        // The `BIND`'s write lands and fails, and `acme`'s key manager
        // refuses to unwrap what was moved under it.
        arm_realm_7(&table);
        acme.refusing_unwraps.store(true, std::sync::atomic::Ordering::SeqCst);
        as_principal(&admin, &kate, &bind).expect_err("a BIND whose write failed was reported done");
        acme.refusing_unwraps.store(false, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(ring.custodian_name(Realm(7)), "keystore", "the fixture: realm 7 is put back on the server's keys");
        assert_eq!(
            ring.refused_after_a_failed_move(Realm(7)).is_some(),
            !generations,
            "the fixture: realm 7 is refused only when its current generation could not be moved back"
        );
        let left = realm_7_wrapped_by(&table);
        let expected = if generations {
            BTreeSet::from(["bao:acme".to_string(), "keystore".to_string()])
        } else {
            BTreeSet::from(["bao:acme".to_string()])
        };
        assert_eq!(left, expected, "the fixture: where the failed BIND left realm 7's keys");
        assert!(keys(&store, Kind::ADMIN_REQUEST).is_empty(), "the fixture: the failed BIND, run at once, filed a request");
        FailedBind {
            table,
            ring,
            store,
            admin,
            left,
        }
    }

    /// Under dual control, a `BIND` of a realm on the server's own keys to
    /// one of its tenant's keys, while a failed `BIND` left a key of the
    /// realm, or every key, under another of its tenant's keys, waits for a
    /// second key administrator, and once approved moves every key of the
    /// realm to the key it names (L-1944). It moves that key from one
    /// customer-held key to another, which ends the first's hold on it, and
    /// that waits for a second key administrator (remediation plan M11), as
    /// the `UNBIND` in the same state does. The `BIND` chose to run at once
    /// from the realm's binding alone, the server's keys, found no request
    /// pending, since the failed `BIND` ran at once and filed none, and moved
    /// realm 7's keys from `acme` to `beta` on one key administrator's word.
    fn a_bind_off_another_tenant_key_a_failed_bind_left_waits_for_a_second_key_administrator(generations: bool) {
        let FailedBind {
            table,
            ring,
            store,
            admin,
            left,
        } = a_failed_bind_from_the_servers_keys(generations);
        let (kate, omar) = (principal("kate", &["key_admin"]), principal("omar", &["key_admin"]));
        let to_beta = AdminCmd::BindRealmKeys {
            realm: 7,
            custodian: "beta".into(),
        };
        let kept = Kept::default();
        let asked = audited_as(&admin, &kate, &to_beta, &kept);
        let filed = admin.listed(&RequestOp::RebindKeys {
            realm: Realm(7),
            custodian: "beta".into(),
        });
        if !filed {
            panic!(
                "a BIND to beta, asked by one key administrator after a failed BIND left realm 7's keys under acme, was \
                 not filed as a request ({:?}): realm 7 is bound to {:?}, its keys under {:?}, moved off acme with no \
                 second key administrator",
                asked.map(|r| r.rows).map_err(|e| e.message),
                ring.custodian_name(Realm(7)),
                realm_7_wrapped_by(&table)
            );
        }
        let id = pending_id(&asked.unwrap_or_else(|e| panic!("the BIND to beta, filed: {}", e.message)));
        assert_eq!(realm_7_wrapped_by(&table), left, "a BIND to beta, filed as a request, moved a key of realm 7");
        assert_eq!(ring.custodian_name(Realm(7)), "keystore", "a BIND to beta, filed as a request, bound realm 7");
        assert_eq!(
            keyed(&kept, "bind"),
            Vec::<Realm>::new(),
            "a BIND to beta, filed as a request, is on the trail as a key bind"
        );
        assert_eq!(
            privileged(&kept, "request BIND REALM KEYS"),
            vec!["BIND REALM 7 KEYS TO 'beta'".to_string()],
            "the request for the BIND to beta is not on the record"
        );
        // Its requester cannot approve it; a second key administrator does.
        as_principal(&admin, &kate, &AdminCmd::ApproveRequest { id: id.clone() })
            .expect_err("the requester approved its own BIND to beta");
        as_principal(&admin, &omar, &AdminCmd::ApproveRequest { id })
            .unwrap_or_else(|e| panic!("the approval of the BIND to beta: {}", e.message));
        assert_eq!(
            realm_7_wrapped_by(&table),
            BTreeSet::from(["bao:beta".to_string()]),
            "the approved BIND to beta left a key of realm 7 off beta"
        );
        assert_eq!(ring.custodian_name(Realm(7)), "bao:beta", "the approved BIND to beta did not bind realm 7 to beta");
        assert!(ring.refused_after_a_failed_move(Realm(7)).is_none(), "realm 7 refused once its keys were moved to beta");
        ring.prepare(Realm(7), 3_000).expect("realm 7 served under beta");
        assert!(keys(&store, Kind::ADMIN_REQUEST).is_empty(), "a request's row is still in the catalogue");
        let restarted = restarted_over(&table, &[("acme", 3), ("beta", 5)]);
        assert_eq!(restarted.custodian_name(Realm(7)), "bao:beta", "a restart bound realm 7 off beta");
    }

    /// [`a_bind_off_another_tenant_key_a_failed_bind_left_waits_for_a_second_key_administrator`],
    /// after a failed `BIND` whose put-back could not move the current
    /// generation back, every key of the realm left under `acme`, the realm
    /// refused (L-1793).
    #[test]
    fn a_bind_off_the_tenant_key_a_failed_bind_left_a_refused_realms_keys_under_waits_for_a_second_key_administrator() {
        a_bind_off_another_tenant_key_a_failed_bind_left_waits_for_a_second_key_administrator(false);
    }

    /// [`a_bind_off_another_tenant_key_a_failed_bind_left_waits_for_a_second_key_administrator`],
    /// after a failed `BIND` whose put-back moved the current generation back
    /// and stopped at an older one, left under `acme`, the realm served
    /// (L-1898).
    #[test]
    fn a_bind_off_the_tenant_key_a_failed_bind_left_a_served_realms_key_under_waits_for_a_second_key_administrator() {
        a_bind_off_another_tenant_key_a_failed_bind_left_waits_for_a_second_key_administrator(true);
    }

    /// Under dual control, the `BIND` run again after a failed `BIND` from
    /// the server's own keys — to the key the failure left the realm's keys
    /// under — still runs at once, on one key administrator's word, and
    /// finishes the change (L-1793, L-1898): it takes no customer-held key's
    /// hold on the realm. Only a key of the realm under another of its
    /// tenant's keys makes a `BIND` from the server's keys wait (L-1944).
    #[test]
    fn a_bind_run_again_to_the_key_a_failed_bind_left_its_realms_keys_under_runs_at_once() {
        for generations in [false, true] {
            let FailedBind {
                table, ring, admin, ..
            } = a_failed_bind_from_the_servers_keys(generations);
            let kate = principal("kate", &["key_admin"]);
            let again = AdminCmd::BindRealmKeys {
                realm: 7,
                custodian: "acme".into(),
            };
            let kept = Kept::default();
            let ran = audited_as(&admin, &kate, &again, &kept)
                .unwrap_or_else(|e| panic!("the BIND to acme run again ({generations}): {}", e.message));
            assert!(
                !admin.listed(&RequestOp::RebindKeys {
                    realm: Realm(7),
                    custodian: "acme".into(),
                }),
                "the BIND to acme run again was filed as a request ({generations}): {:?}",
                ran.rows
            );
            assert_eq!(
                realm_7_wrapped_by(&table),
                BTreeSet::from(["bao:acme".to_string()]),
                "the BIND to acme run again left a key of realm 7 off acme ({generations})"
            );
            assert_eq!(ring.custodian_name(Realm(7)), "bao:acme", "the BIND to acme run again ({generations})");
            ring.prepare(Realm(7), 3_000).expect("realm 7 served under acme");
            assert_eq!(keyed(&kept, "bind"), vec![Realm(7)], "the BIND run again is not on the trail as a key bind");
        }
    }

    /// Under dual control, a `BIND` that read its realm on the server's own
    /// keys, every key of it under them, and so runs at once, is refused by
    /// name, before anything is written, once a failed `BIND` of the realm
    /// to another of its tenant's keys left a key of it there meanwhile
    /// (L-1944): moving that key on waits for a second key administrator.
    /// The re-check under the realm's hold (L-1930) asked only who the realm
    /// was bound to — the server's keys still — and the `BIND` to `beta` moved
    /// realm 7's keys from `acme` to `beta` at once. Asked again, it is filed
    /// as a request.
    ///
    /// The failed `BIND` to `acme` lands where the `BIND` to `beta` has chosen
    /// to run at once and not yet held the realm: at its test point, run by
    /// the `BIND` to `beta`'s own thread, as another administrator's
    /// statement landing there.
    #[test]
    fn a_bind_run_at_once_is_refused_once_a_failed_bind_meanwhile_left_its_realms_keys_under_another_customer_held_key() {
        for generations in [false, true] {
            let (table, ring) = failing_moves();
            let acme = tenant_key(&ring, "acme", 3);
            tenant_key(&ring, "beta", 5);
            on_the_servers_keys(&ring, generations);
            let store = Store::with_at_rest(engram_store::AtRest::new(Arc::clone(&ring), Arc::new(|| 1_000)));
            let admin = declaring(&store, &[("acme", 7), ("beta", 7)]);
            let (kate, omar) = (principal("kate", &["key_admin"]), principal("omar", &["key_admin"]));
            let bind = |custodian: &str| AdminCmd::BindRealmKeys {
                realm: 7,
                custodian: custodian.into(),
            };
            let meanwhile: Arc<Mutex<Option<Result<(), String>>>> = Arc::default();
            {
                let (by, p, cmd, table, acme, seen) =
                    (Arc::clone(&admin), kate.clone(), bind("acme"), Arc::clone(&table), Arc::clone(&acme), Arc::clone(&meanwhile));
                admin.arm_for_test("bind: run at once, its realm not yet held", move || {
                    // The `BIND` to acme's write lands and fails, and acme's
                    // key manager refuses to unwrap what was moved under it.
                    arm_realm_7(&table);
                    acme.refusing_unwraps.store(true, std::sync::atomic::Ordering::SeqCst);
                    let ran = as_principal(&by, &p, &cmd).map(|_| ()).map_err(|e| e.message);
                    acme.refusing_unwraps.store(false, std::sync::atomic::Ordering::SeqCst);
                    *seen.lock().unwrap_or_else(|e| e.into_inner()) = Some(ran);
                });
            }
            let kept = Kept::default();
            let to_beta = audited_as(&admin, &omar, &bind("beta"), &kept);
            let failed = meanwhile
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
                .expect("the fixture: the BIND to beta did not choose to run at once");
            assert!(failed.is_err(), "the fixture: the BIND to acme meanwhile was reported done ({generations})");
            let refused = match to_beta {
                Ok(_) => panic!(
                    "the BIND to beta, run at once after a failed BIND to acme left realm 7's keys under acme, moved them \
                     off acme with no second key administrator ({generations}): realm 7 is bound to {:?}, its keys \
                     under {:?}",
                    ring.custodian_name(Realm(7)),
                    realm_7_wrapped_by(&table)
                ),
                Err(e) => e.message,
            };
            assert!(
                refused.contains("left a key of it under the customer-held key \"acme\"")
                    && refused.contains("a move from one customer-held key to another waits for a second key administrator")
                    && refused.contains("ask again, and it is filed as a request"),
                "the BIND to beta's refusal does not say a key of realm 7 was left under acme meanwhile, nor why it \
                 waits ({generations}): {refused}"
            );
            assert_eq!(ring.custodian_name(Realm(7)), "keystore", "the BIND to beta, refused, bound realm 7");
            let left = realm_7_wrapped_by(&table);
            assert!(
                left.contains("bao:acme") && !left.contains("bao:beta"),
                "the BIND to beta, refused, moved a key of realm 7 ({generations}): {left:?}"
            );
            assert!(
                !admin.listed(&RequestOp::RebindKeys {
                    realm: Realm(7),
                    custodian: "beta".into(),
                }),
                "the BIND to beta, refused, was filed as a request"
            );
            assert_eq!(keyed(&kept, "bind"), Vec::<Realm>::new(), "the BIND to beta, refused, is on the trail as a key bind");
            // Asked again, it is filed as a request.
            let asked = as_principal(&admin, &omar, &bind("beta"))
                .unwrap_or_else(|e| panic!("the BIND to beta, asked again ({generations}): {}", e.message));
            pending_id(&asked);
            assert_eq!(realm_7_wrapped_by(&table), left, "the BIND to beta, filed as a request, moved a key of realm 7");
        }
    }

    /// What [`a_failed_approved_unbind`] leaves: realm 7's key table and the
    /// ring over it, administration restarted with dual control off, the
    /// failed `UNBIND`'s request `id`, still pending, the approval's refusal,
    /// and the custodians `left` wrapping realm 7's keys.
    struct FailedUnbind {
        table: Arc<LandsThenFails>,
        ring: Arc<engram_crypto::KeyRing>,
        admin: Arc<Administration>,
        id: String,
        failed: AdminRefusal,
        left: BTreeSet<String>,
    }

    /// Under dual control, `UNBIND REALM 7 KEYS` asked by one key
    /// administrator, the server restarted with dual control off, and the
    /// request approved by a second, whose rewrap fails part way: the
    /// request stays pending, to be approved again. `generations` picks the
    /// failure: with one, the put-back could not move the realm's current
    /// generation back, the realm refused (L-1793); with two, it moved the
    /// current one back and stopped at the older, left under the server's
    /// keys, the realm served (L-1898). The tenant's key manager answers
    /// again once the approval has failed.
    fn a_failed_approved_unbind(generations: bool) -> FailedUnbind {
        let (table, ring) = failing_moves();
        let acme = tenant_key(&ring, "acme", 3);
        ring.bind_realm(Realm(7), Arc::clone(&acme) as Arc<dyn engram_crypto::Custodian>);
        if generations {
            two_generations(&ring);
        } else {
            ring.provision(Realm(7), 1_000).expect("realm 7's key, wrapped by its tenant's");
        }
        let store = Store::with_at_rest(engram_store::AtRest::new(Arc::clone(&ring), Arc::new(|| 1_000)));
        let (kate, omar) = (principal("kate", &["key_admin"]), principal("omar", &["key_admin"]));
        let unbind = AdminCmd::UnbindRealmKeys { realm: 7 };
        let asked = as_principal(&declaring(&store, &[("acme", 7)]), &kate, &unbind).expect("the UNBIND, requested");
        let unbind_id = pending_id(&asked);
        // Restarted with dual control off: the request is still listed.
        let admin = declaring_alone(&store, &[("acme", 7)]);
        assert!(admin.listed(&RequestOp::UnbindKeys(Realm(7))), "the fixture: the UNBIND's request survives the restart");
        arm_realm_7(&table);
        acme.refusing.store(true, std::sync::atomic::Ordering::SeqCst);
        let failed = as_principal(&admin, &omar, &AdminCmd::ApproveRequest { id: unbind_id.clone() })
            .expect_err("an approved UNBIND whose write failed was reported done");
        assert_eq!(ring.custodian_name(Realm(7)), "bao:acme", "the fixture: realm 7 is put back on acme");
        assert_eq!(
            ring.refused_after_a_failed_move(Realm(7)).is_some(),
            !generations,
            "the fixture: realm 7 is refused only when its current generation could not be moved back"
        );
        let left = realm_7_wrapped_by(&table);
        assert!(left.contains("keystore"), "the fixture: a key of realm 7 is left under the server's keys: {left:?}");
        assert!(admin.listed(&RequestOp::UnbindKeys(Realm(7))), "the fixture: the failed UNBIND's request is pending");
        acme.refusing.store(false, std::sync::atomic::Ordering::SeqCst);
        FailedUnbind {
            table,
            ring,
            admin,
            id: unbind_id,
            failed,
            left,
        }
    }

    /// [`a_failed_approved_unbind`], then `BIND REALM 7 KEYS TO 'acme'`, the
    /// change back, run at once with dual control off.
    ///
    /// It withdrew no request but one whose change was in place, so the
    /// failed `UNBIND`'s request was left listed behind it, not in place
    /// while the realm was on `acme`; approved after it, it took the realm
    /// off `acme` again, on a decision about the realm as it was before the
    /// change back (L-1897). The change back after a refused realm now
    /// withdraws it, on the record, as a request for the change back
    /// does ([`Administration::request`]); any other change run at once is
    /// refused while it is pending, naming it, before anything is written,
    /// as a `BIND` from the server's keys is
    /// ([`Administration::no_custody_pending`]).
    fn the_change_back_run_at_once_after_a_failed_approved_unbind(generations: bool) {
        let FailedUnbind {
            table,
            ring,
            admin,
            id: unbind_id,
            failed,
            left,
        } = a_failed_approved_unbind(generations);
        let (kate, omar) = (principal("kate", &["key_admin"]), principal("omar", &["key_admin"]));
        let bind = AdminCmd::BindRealmKeys {
            realm: 7,
            custodian: "acme".into(),
        };
        let kept = Kept::default();
        let back = audited_as(&admin, &kate, &bind, &kept);
        if generations {
            // Not the change back after a refused realm: refused while the
            // failed UNBIND's request is pending, naming it.
            let refused = match back {
                Ok(_) => {
                    let approved = as_principal(&admin, &omar, &AdminCmd::ApproveRequest { id: unbind_id.clone() })
                        .map(|_| ())
                        .map_err(|e| e.message);
                    panic!(
                        "a BIND run at once while UNBIND request {unbind_id} was pending was carried out, and the \
                         request, approved after it ({approved:?}), left realm 7 bound to {:?}, its keys under {:?}",
                        ring.custodian_name(Realm(7)),
                        realm_7_wrapped_by(&table)
                    );
                }
                Err(e) => e,
            };
            assert!(
                refused.message.contains(&format!("UNBIND REALM 7 KEYS is pending for realm 7, as {unbind_id}")),
                "the BIND's refusal does not name the pending UNBIND: {}",
                refused.message
            );
            assert_eq!(keyed(&kept, "bind"), Vec::<Realm>::new(), "a refused BIND is on the trail as a key bind");
            assert_eq!(realm_7_wrapped_by(&table), left, "a refused BIND moved a key of realm 7");
            assert!(
                failed.message.contains("once that request is no longer pending, BIND REALM 7 KEYS TO \"acme\" moves it back"),
                "the approval's refusal says the BIND moves the key back while the request is pending: {}",
                failed.message
            );
            // Once the request has lapsed — a minute here — the `BIND` runs.
            at_ms(&admin, &kate, &bind, 70_000).unwrap_or_else(|e| panic!("the BIND once the request lapsed: {}", e.message));
        } else {
            back.unwrap_or_else(|e| panic!("the change back, run at once: {}", e.message));
            assert_eq!(realm_7_wrapped_by(&table), BTreeSet::from(["bao:acme".to_string()]), "the change back, run");
            let stale = match as_principal(&admin, &omar, &AdminCmd::ApproveRequest { id: unbind_id.clone() }) {
                Ok(_) => panic!(
                    "the failed UNBIND's request {unbind_id}, approved after the change back ran at once, was carried \
                     out again: realm 7 is bound to {:?}, its keys under {:?}",
                    ring.custodian_name(Realm(7)),
                    realm_7_wrapped_by(&table)
                ),
                Err(e) => e,
            };
            assert!(stale.message.contains(&format!("no request {unbind_id:?} is pending")), "{}", stale.message);
            assert!(!admin.listed(&RequestOp::UnbindKeys(Realm(7))), "the failed UNBIND's request is listed");
            assert_eq!(
                privileged(&kept, "withdraw UNBIND REALM KEYS"),
                vec!["UNBIND REALM 7 KEYS".to_string()],
                "the failed UNBIND's withdrawal is not on the record"
            );
            assert_eq!(keyed(&kept, "bind"), vec![Realm(7)], "the change back is not on the trail as a key bind");
            assert!(
                failed.message.contains(&format!("withdraws request {unbind_id}")),
                "the approval's refusal does not say the change back withdraws its request: {}",
                failed.message
            );
        }
        assert_eq!(realm_7_wrapped_by(&table), BTreeSet::from(["bao:acme".to_string()]), "realm 7's keys");
        let restarted = restarted_over(&table, &[("acme", 3)]);
        assert_eq!(restarted.custodian_name(Realm(7)), "bao:acme", "a restart bound realm 7 off its tenant's key");
    }

    /// With dual control off, the failed change run again at once — the
    /// `UNBIND` a failed approval left pending, asked under dual control
    /// before a restart — finishes it, and withdraws its request, on the
    /// record, before it runs (L-1945): it is the very change the request
    /// names. It was refused, naming the request, until a second key
    /// administrator approved it again or it lapsed, though the approval's
    /// refusal named the change run again as a way on. Both failures: the
    /// realm left refused, and served with a key under the server's keys.
    #[test]
    fn with_dual_control_off_the_failed_change_run_again_at_once_finishes_it_and_withdraws_its_request() {
        for generations in [false, true] {
            let FailedUnbind {
                table,
                ring,
                admin,
                id,
                failed,
                ..
            } = a_failed_approved_unbind(generations);
            assert!(
                failed.message.contains(&format!("request {id} is approved again"))
                    && failed.message.contains("or UNBIND REALM 7 KEYS is run again"),
                "the approval's refusal does not name the UNBIND run again beside the request approved again \
                 ({generations}): {}",
                failed.message
            );
            let (kate, omar) = (principal("kate", &["key_admin"]), principal("omar", &["key_admin"]));
            let kept = Kept::default();
            if let Err(e) = audited_as(&admin, &kate, &AdminCmd::UnbindRealmKeys { realm: 7 }, &kept) {
                panic!(
                    "the failed UNBIND, run again at once with dual control off, was refused while its own request {id} \
                     was pending ({generations}): {}",
                    e.message
                );
            }
            assert_eq!(
                realm_7_wrapped_by(&table),
                BTreeSet::from(["keystore".to_string()]),
                "the UNBIND run again left a key of realm 7 off the server's keys ({generations})"
            );
            assert_eq!(ring.custodian_name(Realm(7)), "keystore", "the UNBIND run again ({generations})");
            assert!(ring.refused_after_a_failed_move(Realm(7)).is_none(), "realm 7 is still refused ({generations})");
            assert!(!admin.listed(&RequestOp::UnbindKeys(Realm(7))), "the failed UNBIND's request is listed ({generations})");
            assert_eq!(
                privileged(&kept, "withdraw UNBIND REALM KEYS"),
                vec!["UNBIND REALM 7 KEYS".to_string()],
                "the failed UNBIND's withdrawal is not on the record ({generations})"
            );
            assert_eq!(keyed(&kept, "unbind"), vec![Realm(7)], "the UNBIND run again is not on the trail ({generations})");
            let stale = as_principal(&admin, &omar, &AdminCmd::ApproveRequest { id: id.clone() })
                .map(|_| ())
                .expect_err("the failed UNBIND's request, withdrawn, was approved");
            assert!(stale.message.contains(&format!("no request {id:?} is pending")), "{}", stale.message);
        }
    }

    /// [`the_change_back_run_at_once_after_a_failed_approved_unbind`], the
    /// realm refused: the change back withdraws the failed `UNBIND`'s
    /// request, on the record.
    #[test]
    fn with_dual_control_off_the_change_back_after_a_failed_approved_unbind_withdraws_its_request() {
        the_change_back_run_at_once_after_a_failed_approved_unbind(false);
    }

    /// [`the_change_back_run_at_once_after_a_failed_approved_unbind`], the
    /// realm served with a key under the server's: the `BIND` is refused
    /// while the failed `UNBIND`'s request is pending, naming it.
    #[test]
    fn with_dual_control_off_a_bind_after_a_failed_approved_unbind_is_refused_while_its_request_is_pending() {
        the_change_back_run_at_once_after_a_failed_approved_unbind(true);
    }

    /// With dual control off, the change back after a failed approved
    /// `UNBIND` left realm 7 refused — `BIND REALM 7 KEYS TO 'acme'`, run at
    /// once — that cannot withdraw the failed `UNBIND`'s request, the
    /// catalogue taking no write, is refused by name, and changes nothing
    /// (L-1897). It says which statement was refused, which request it could
    /// not withdraw, and why the request goes first: it names the failed
    /// change the change back moves back, which, approved after it, would
    /// run again — not that its move is in place, as a change that cannot
    /// withdraw a request carried out says. Run anyway, the change back left
    /// the request listed behind it, to take the realm off `acme` again once
    /// approved. The realm stays refused, its keys where the failure left
    /// them; nor is the change on the audit trail as made (L-1929), nor
    /// counted as a withdrawal. Once the catalogue takes writes, the change
    /// back withdraws the request and runs.
    #[test]
    fn the_change_back_that_cannot_withdraw_the_failed_changes_request_is_refused_by_name_and_changes_nothing() {
        const WITHDRAWN: &str = "admin.requests of a failed change of a realm's keys withdrawn by the change back run at once";
        let FailedUnbind {
            table,
            ring,
            admin,
            id,
            left,
            ..
        } = a_failed_approved_unbind(false);
        let (kate, omar) = (principal("kate", &["key_admin"]), principal("omar", &["key_admin"]));
        let bind = AdminCmd::BindRealmKeys {
            realm: 7,
            custodian: "acme".into(),
        };
        // From here on the catalogue takes no write.
        let declared = Arc::clone(&*admin.registry.load());
        admin.registry.store(Arc::new(NamespaceRegistry::new()));
        let kept = Kept::default();
        let (back, trace) = engram_observe::with_trace(|| audited_as(&admin, &kate, &bind, &kept));
        admin.registry.store(declared);
        let (refused, code) = match back {
            Ok(_) => {
                let approved = as_principal(&admin, &omar, &AdminCmd::ApproveRequest { id: id.clone() })
                    .map(|_| ())
                    .map_err(|e| e.message);
                panic!(
                    "the change back ran though the failed UNBIND's request {id} could not be withdrawn, and the \
                     request, approved after it ({approved:?}), left realm 7 bound to {:?}, its keys under {:?}",
                    ring.custodian_name(Realm(7)),
                    realm_7_wrapped_by(&table)
                );
            }
            Err(e) => (e.message, e.code),
        };
        withdrawal_not_made(&kept, "withdraw UNBIND REALM KEYS", "UNBIND REALM 7 KEYS", code, &id);
        assert!(
            refused.contains("BIND REALM 7 KEYS TO 'acme' is refused, and nothing was changed")
                && refused.contains(&format!(
                    "request {id} names a change of realm 7's keys that failed, which this one moves back, and could \
                     not be withdrawn first: approved after it, it would run that change again"
                )),
            "the change back's refusal does not name the statement refused, the request it could not withdraw, and \
             why: {refused}"
        );
        assert!(!refused.contains("in place already"), "the change back's refusal says its request is in place: {refused}");
        assert!(ring.refused_after_a_failed_move(Realm(7)).is_some(), "a refused change back served realm 7: {refused}");
        assert_eq!(ring.custodian_name(Realm(7)), "bao:acme", "a refused change back bound realm 7 elsewhere");
        assert_eq!(realm_7_wrapped_by(&table), left, "a refused change back moved a key of realm 7");
        assert!(admin.listed(&RequestOp::UnbindKeys(Realm(7))), "the failed UNBIND's request is no longer listed");
        assert_eq!(keyed(&kept, "bind"), Vec::<Realm>::new(), "a refused change back is on the trail as a key bind");
        assert_eq!(trace.counters().get(WITHDRAWN), None, "a request the change back could not withdraw is counted as withdrawn");

        // Once the catalogue takes writes, the change back withdraws the
        // request and runs.
        let kept = Kept::default();
        let (back, trace) = engram_observe::with_trace(|| audited_as(&admin, &kate, &bind, &kept));
        back.unwrap_or_else(|e| panic!("the change back, once the catalogue takes writes: {}", e.message));
        assert_eq!(realm_7_wrapped_by(&table), BTreeSet::from(["bao:acme".to_string()]), "the change back, run");
        assert!(ring.refused_after_a_failed_move(Realm(7)).is_none(), "realm 7 is refused after the change back ran");
        assert!(!admin.listed(&RequestOp::UnbindKeys(Realm(7))), "the failed UNBIND's request is listed");
        assert_eq!(
            privileged(&kept, "withdraw UNBIND REALM KEYS"),
            vec!["UNBIND REALM 7 KEYS".to_string()],
            "the failed UNBIND's withdrawal is not on the record"
        );
        assert_eq!(keyed(&kept, "bind"), vec![Realm(7)], "the change back is not on the trail as a key bind");
        assert_eq!(trace.counters().get(WITHDRAWN).copied(), Some(1), "the withdrawal is not counted");
        let stale = as_principal(&admin, &omar, &AdminCmd::ApproveRequest { id: id.clone() })
            .map(|_| ())
            .expect_err("the failed UNBIND's request, withdrawn, was approved");
        assert!(stale.message.contains(&format!("no request {id:?} is pending")), "{}", stale.message);
    }

    /// With dual control off, a change of a realm's keys run at once — a
    /// `BIND` from one customer-held key to another, an `UNBIND` — is
    /// refused by name, before anything is written, while a request for
    /// another change of them asked under dual control is pending and not
    /// carried out (L-1897). Requests outlive a restart, and so the setting
    /// they were asked under. The change run at once left the request listed
    /// behind it, not in place; approved after it, the request acted on a
    /// decision about the realm as it was before the change: an `UNBIND`
    /// asked while the realm was on `acme` took it off `beta`, where the
    /// `BIND` had put it. The `UNBIND` run at once wrote its key record
    /// before its refusals, so a refused one was on the trail as an unbind
    /// (L-1929's order). A `BIND` to `beta` while an `UNBIND` is pending, and
    /// an `UNBIND` while a `BIND` to `beta` is. The very change a pending
    /// request names runs at once, and withdraws it
    /// ([`with_dual_control_off_the_very_change_a_pending_request_names_runs_at_once_and_withdraws_it`];
    /// L-1945): this test asked the `UNBIND` refused while an `UNBIND` was
    /// pending, until then.
    #[test]
    fn with_dual_control_off_a_change_of_a_realms_keys_run_at_once_waits_for_a_request_asked_under_dual_control() {
        let (unbind, to_beta) = (
            AdminCmd::UnbindRealmKeys { realm: 7 },
            AdminCmd::BindRealmKeys {
                realm: 7,
                custodian: "beta".into(),
            },
        );
        let bind_op = RequestOp::RebindKeys {
            realm: Realm(7),
            custodian: "beta".into(),
        };
        for (asked, op, pending, what, cmd) in [
            (&unbind, RequestOp::UnbindKeys(Realm(7)), "UNBIND REALM 7 KEYS", "a BIND to beta", &to_beta),
            (&to_beta, bind_op, "BIND REALM 7 KEYS TO 'beta'", "an UNBIND", &unbind),
        ] {
            let (table, ring) = failing_moves();
            let acme = tenant_key(&ring, "acme", 3);
            tenant_key(&ring, "beta", 5);
            ring.bind_realm(Realm(7), Arc::clone(&acme) as Arc<dyn engram_crypto::Custodian>);
            ring.provision(Realm(7), 1_000).expect("realm 7's key, wrapped by its tenant's");
            let store = Store::with_at_rest(engram_store::AtRest::new(Arc::clone(&ring), Arc::new(|| 1_000)));
            let declared = [("acme", 7), ("beta", 7)];
            let (kate, omar) = (principal("kate", &["key_admin"]), principal("omar", &["key_admin"]));
            let id = pending_id(&as_principal(&declaring(&store, &declared), &kate, asked).expect("requested"));
            // Restarted with dual control off: the request is still listed.
            let admin = declaring_alone(&store, &declared);
            let kept = Kept::default();
            let refused = match audited_as(&admin, &omar, cmd, &kept) {
                Ok(_) => {
                    let approved = as_principal(&admin, &omar, &AdminCmd::ApproveRequest { id: id.clone() })
                        .map(|_| ())
                        .map_err(|e| e.message);
                    panic!(
                        "{what} run at once while request {id} for {pending}, asked under dual control, was pending was \
                         carried out, and the request, approved after it ({approved:?}), left realm 7 bound to {:?}, its \
                         keys under {:?}",
                        ring.custodian_name(Realm(7)),
                        realm_7_wrapped_by(&table)
                    );
                }
                Err(e) => e,
            };
            assert!(
                refused.message.contains(&format!("{pending} is pending for realm 7, as {id}"))
                    && refused.message.contains("approve it, or let it expire, first"),
                "{what}'s refusal does not name the pending request for {pending}: {}",
                refused.message
            );
            let written: Vec<AuditEvent> = kept.taken();
            assert!(
                written.iter().all(|e| !matches!(e, AuditEvent::Key { .. })),
                "{what}, refused, is on the trail as a change of realm 7's keys: {written:?}"
            );
            assert_eq!(realm_7_wrapped_by(&table), BTreeSet::from(["bao:acme".to_string()]), "{what}, refused, moved a key");
            assert!(admin.listed(&op), "{what}, refused, withdrew request {id} for {pending}");
            // Once the request has lapsed — a minute here — the change runs
            // at once.
            at_ms(&admin, &omar, cmd, 70_000).unwrap_or_else(|e| panic!("{what} once the request lapsed: {}", e.message));
            assert!(
                !realm_7_wrapped_by(&table).contains("bao:acme"),
                "{what}, run once the request lapsed, left a key of realm 7 under acme"
            );
        }
    }

    /// With dual control off, a change of a realm's keys run at once that is
    /// the very change a pending request names — asked under dual control
    /// before a restart, not yet carried out — runs, and withdraws that
    /// request, on the record, in the write before its change (L-1945). It
    /// was refused, naming the request, until a second key administrator
    /// approved it or it lapsed (a day by default), though one key
    /// administrator may make that change at once with dual control off, and
    /// the request, approved after it, would have found it in place. An
    /// `UNBIND` asked under dual control, run at once; then a `BIND` to
    /// another of the tenant's keys asked under dual control, run at once.
    /// A change other than the one a request names is still refused while
    /// it is pending
    /// ([`with_dual_control_off_a_change_of_a_realms_keys_run_at_once_waits_for_a_request_asked_under_dual_control`]).
    #[test]
    fn with_dual_control_off_the_very_change_a_pending_request_names_runs_at_once_and_withdraws_it() {
        let (table, ring) = failing_moves();
        let acme = tenant_key(&ring, "acme", 3);
        tenant_key(&ring, "beta", 5);
        ring.bind_realm(Realm(7), Arc::clone(&acme) as Arc<dyn engram_crypto::Custodian>);
        ring.provision(Realm(7), 1_000).expect("realm 7's key, wrapped by its tenant's");
        let store = Store::with_at_rest(engram_store::AtRest::new(Arc::clone(&ring), Arc::new(|| 1_000)));
        let declared = [("acme", 7), ("beta", 7)];
        let (kate, omar) = (principal("kate", &["key_admin"]), principal("omar", &["key_admin"]));
        let (unbind, to_acme, to_beta) = (
            AdminCmd::UnbindRealmKeys { realm: 7 },
            AdminCmd::BindRealmKeys {
                realm: 7,
                custodian: "acme".into(),
            },
            AdminCmd::BindRealmKeys {
                realm: 7,
                custodian: "beta".into(),
            },
        );
        let at_once = |asked: &AdminCmd, what: &str, op: RequestOp, withdrawal: &str, key: &str, under: &str| {
            let id = pending_id(&as_principal(&declaring(&store, &declared), &kate, asked).expect("requested"));
            // Restarted with dual control off: the request is still listed.
            let admin = declaring_alone(&store, &declared);
            assert!(admin.listed(&op), "the fixture: {what}'s request survives the restart");
            let kept = Kept::default();
            if let Err(e) = audited_as(&admin, &omar, asked, &kept) {
                panic!(
                    "{what}, run at once with dual control off, was refused while request {id} for that very change, asked \
                     under dual control, was pending: {}",
                    e.message
                );
            }
            assert_eq!(realm_7_wrapped_by(&table), BTreeSet::from([under.to_string()]), "{what}, run at once");
            assert!(!admin.listed(&op), "{what}'s request {id} is still listed after the change it names was made");
            assert_eq!(
                privileged(&kept, withdrawal),
                vec![op.recorded()],
                "the withdrawal of {what}'s request {id} is not on the record"
            );
            assert_eq!(keyed(&kept, key), vec![Realm(7)], "{what}, run at once, is not on the trail as a change of realm 7's keys");
            assert!(keys(&store, Kind::ADMIN_REQUEST).is_empty(), "{what}'s request's row is still in the catalogue");
            let stale = as_principal(&admin, &kate, &AdminCmd::ApproveRequest { id: id.clone() })
                .map(|_| ())
                .expect_err("a withdrawn request was approved");
            assert!(stale.message.contains(&format!("no request {id:?} is pending")), "{}", stale.message);
        };
        at_once(&unbind, "an UNBIND", RequestOp::UnbindKeys(Realm(7)), "withdraw UNBIND REALM KEYS", "unbind", "keystore");
        // Realm 7 back on acme, at once from the server's keys; a move from
        // acme to beta under dual control is a request.
        as_principal(&declaring(&store, &declared), &kate, &to_acme).unwrap_or_else(|e| panic!("the BIND to acme: {}", e.message));
        at_once(
            &to_beta,
            "a BIND to beta",
            RequestOp::RebindKeys {
                realm: Realm(7),
                custodian: "beta".into(),
            },
            "withdraw BIND REALM KEYS",
            "bind",
            "bao:beta",
        );
        assert_eq!(ring.custodian_name(Realm(7)), "bao:beta", "realm 7 is not bound to beta");
    }

    /// With dual control off, the very change a pending request names, run
    /// at once, that cannot withdraw that request — the catalogue taking no
    /// write — is refused by name and changes nothing (L-1945, L-1946): it
    /// says the request names the very change it makes and could not be
    /// withdrawn first, and puts on the record after the withdrawal that the
    /// withdrawal was not made; the request is still listed, and the realm
    /// where it was. A `BIND` to `beta`, asked under dual control before a
    /// restart, run at once after it. Once the catalogue takes writes, the
    /// change runs and withdraws the request.
    #[test]
    fn with_dual_control_off_the_very_change_a_pending_request_names_that_cannot_withdraw_it_is_refused_by_name() {
        let (table, ring) = failing_moves();
        let acme = tenant_key(&ring, "acme", 3);
        tenant_key(&ring, "beta", 5);
        ring.bind_realm(Realm(7), Arc::clone(&acme) as Arc<dyn engram_crypto::Custodian>);
        ring.provision(Realm(7), 1_000).expect("realm 7's key, wrapped by its tenant's");
        let store = Store::with_at_rest(engram_store::AtRest::new(Arc::clone(&ring), Arc::new(|| 1_000)));
        let declared = [("acme", 7), ("beta", 7)];
        let (kate, omar) = (principal("kate", &["key_admin"]), principal("omar", &["key_admin"]));
        let to_beta = AdminCmd::BindRealmKeys {
            realm: 7,
            custodian: "beta".into(),
        };
        let op = RequestOp::RebindKeys {
            realm: Realm(7),
            custodian: "beta".into(),
        };
        let id = pending_id(&as_principal(&declaring(&store, &declared), &kate, &to_beta).expect("requested"));
        // Restarted with dual control off: the request is still listed.
        let admin = declaring_alone(&store, &declared);
        assert!(admin.listed(&op), "the fixture: the BIND's request survives the restart");
        // From here on the catalogue takes no write.
        let served = Arc::clone(&*admin.registry.load());
        admin.registry.store(Arc::new(NamespaceRegistry::new()));
        let kept = Kept::default();
        let refused = audited_as(&admin, &omar, &to_beta, &kept);
        admin.registry.store(served);
        let refused = refused.map(|_| ()).expect_err("the BIND to beta ran though its request could not be withdrawn");
        withdrawal_not_made(&kept, "withdraw BIND REALM KEYS", "BIND REALM 7 KEYS TO 'beta'", refused.code, &id);
        assert!(
            refused.message.contains("BIND REALM 7 KEYS TO 'beta' is refused, and nothing was changed")
                && refused.message.contains(&format!(
                    "request {id} names BIND REALM 7 KEYS TO 'beta', the very change this one makes, and could not be \
                     withdrawn first: left listed, it would stay pending once the change is made"
                )),
            "the BIND's refusal does not name the statement refused, the request it could not withdraw, and why: {}",
            refused.message
        );
        assert!(admin.listed(&op), "the request {id} is no longer listed, though its withdrawal was not made");
        assert_eq!(ring.custodian_name(Realm(7)), "bao:acme", "a refused BIND bound realm 7 elsewhere");
        assert_eq!(realm_7_wrapped_by(&table), BTreeSet::from(["bao:acme".to_string()]), "a refused BIND moved a key of realm 7");
        assert_eq!(keyed(&kept, "bind"), Vec::<Realm>::new(), "a refused BIND is on the trail as a key bind");
        // Once the catalogue takes writes, the change runs and withdraws it.
        as_principal(&admin, &omar, &to_beta).unwrap_or_else(|e| panic!("the BIND to beta, once the catalogue takes writes: {}", e.message));
        assert!(!admin.listed(&op), "the request {id} is still listed after the change it names was made");
        assert_eq!(realm_7_wrapped_by(&table), BTreeSet::from(["bao:beta".to_string()]), "the BIND to beta, run");
    }

    // ─── Dual control (L5) ──────────────────────────────────────────────────

    /// A local principal holding `roles`.
    fn principal(subject: &str, roles: &[&str]) -> engram_authz::Principal {
        principal_of(subject, &[], roles)
    }

    /// A local principal of `realms` holding `roles`.
    fn principal_of(subject: &str, realms: &[u32], roles: &[&str]) -> engram_authz::Principal {
        engram_authz::Principal::new(engram_authz::PrincipalParts {
            subject: subject.into(),
            issuer: "local".into(),
            realms: realms.iter().map(|r| Realm(*r)).collect(),
            roles: roles.iter().map(|r| r.to_string()).collect(),
            authenticated_at_ms: 1_000,
            ..engram_authz::PrincipalParts::default()
        })
    }

    /// `cmd`, run by `p` against `admin`, with nothing audited.
    fn as_principal(admin: &Administration, p: &engram_authz::Principal, cmd: &AdminCmd) -> Result<QueryResult, AdminRefusal> {
        audited_as(admin, p, cmd, &engram_bolt::NoAudit)
    }

    /// `cmd`, run by `p` against `admin`, recorded through `audit`.
    fn audited_as(
        admin: &Administration,
        p: &engram_authz::Principal,
        cmd: &AdminCmd,
        audit: &dyn engram_bolt::AuditSink,
    ) -> Result<QueryResult, AdminRefusal> {
        charged_as(admin, p, cmd, audit, engram_bolt::AuditShare::Realm(SYSTEM_REALM))
    }

    /// [`audited_as`], from a session whose records take `share`.
    fn charged_as(
        admin: &Administration,
        p: &engram_authz::Principal,
        cmd: &AdminCmd,
        audit: &dyn engram_bolt::AuditSink,
        share: engram_bolt::AuditShare,
    ) -> Result<QueryResult, AdminRefusal> {
        stated_as(admin, p, cmd, audit, share, [0; 32])
    }

    /// [`charged_as`], for a statement whose digest is `statement`.
    fn stated_as(
        admin: &Administration,
        p: &engram_authz::Principal,
        cmd: &AdminCmd,
        audit: &dyn engram_bolt::AuditSink,
        share: engram_bolt::AuditShare,
        statement: [u8; 32],
    ) -> Result<QueryResult, AdminRefusal> {
        let policy = engram_authz::SessionPolicy::compile(p, &admin.policy().load(), 2_000).expect("a policy");
        let mut tickets = Vec::new();
        let caller = engram_bolt::AdminCaller {
            connection: 1,
            principal: p,
            policy: &policy,
            now_ms: 2_000,
            tls: false,
            loopback: true,
            statement,
            realm: SYSTEM_REALM,
            share,
        };
        let mut cx = AdminContext::new(caller, audit, &mut tickets);
        admin.execute(&mut cx, cmd)
    }

    /// A key destruction is on the audit trail's disk before the keys go
    /// (remediation plan M29): a crash between its record and the shred finds
    /// the record there, and a trail that cannot make the record durable
    /// stops the shred. Run against a real trail — its thread, its fsync —
    /// first stalled, so a record merely queued shows as not on disk, then
    /// healthy.
    #[test]
    fn a_key_destruction_record_is_durable_before_the_keys_are_destroyed() {
        const BETWEEN: &str = "bolt.between_an_administrative_record_and_its_change";
        let dir = std::env::temp_dir().join(format!("engram-admin-m29-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for d in ["conf", "audit", "beacons"] {
            std::fs::create_dir_all(dir.join(d)).expect("dir");
        }
        let lit = |rel: &str| format!("'{}'", dir.join(rel).display());
        let sec = crate::config::SecurityConfig::parse(&format!(
            "[keys]\nkeystore = {}\nunlock_file = {}\n\n[audit]\ndir = {}\nbeacons = {}\n",
            lit("conf/keystore"),
            lit("conf/unlock"),
            lit("audit"),
            lit("beacons/beacons"),
        ))
        .expect("the test configuration parses");
        let place = sec.audit_place().expect("the trail has a place");
        let ring = crate::audit::open_ring(sec.keys.as_ref().expect("keys"), None).expect("the keystore");
        let boot = crate::audit::BootReport {
            source: "test".into(),
            digest: sec.digest(),
            weakened: Vec::new(),
        };
        let trail = crate::audit::start(&sec.audit, &place, ring, boot).expect("the trail");
        let sink = crate::auth::TrailSink(Some(trail.clone()));
        let (wal, beacons) = (place.dir.join("audit.wal"), place.beacons.clone());
        let on_disk = || match engram_audit::verify_file(&wal, &engram_audit::FileBeacons::new(beacons.clone())) {
            Ok((engram_log::ChainVerify::Intact { len, .. }, _)) => len,
            other => panic!("the chain on disk: {other:?}"),
        };
        let settled = || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while !trail.available() {
                assert!(std::time::Instant::now() < deadline, "the trail never took records again");
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
        };

        let store = sealed_store();
        let keys = Arc::clone(store.at_rest().expect("sealed").ring());
        keys.provision(Realm(7), 1_000).expect("realm 7's key");
        let (reg, cap) = catalogue();
        let admin = Administration::open(
            store,
            reg,
            cap,
            PolicySnapshot::new(),
            AdminOptions {
                dual_control: false,
                clock: tests_boot,
                ..AdminOptions::default()
            },
            Box::new(|_| {}),
        )
        .expect("open")
        .admin;
        let kate = principal("kate", &["key_admin"]);
        let destroy = AdminCmd::DestroyKeys { realm: 7 };

        // A stalled trail: nothing reaches its disk. A crash between the
        // record and the shred must not find the keys about to go with no
        // record of it there — the statement waits for the record, and is
        // refused when it does not come.
        let before = on_disk();
        {
            let _stalled = trail.pause();
            let _servers_bound = crate::audit::TrailWait::servers();
            match engram_observe::with_crash_at(BETWEEN, || audited_as(&admin, &kate, &destroy, &sink)) {
                Err(_) => assert!(
                    on_disk() > before,
                    "a crash between a key destruction's record and the destruction found no record of it on \
                     disk: the keys were about to go off the record"
                ),
                Ok(r) => {
                    let refused = r.expect_err("a destruction whose record never became durable was made");
                    assert_eq!(refused.code, engram_bolt::AUDIT_UNAVAILABLE, "{}", refused.message);
                }
            }
            assert!(keys.current_epoch(Realm(7)).is_ok(), "the keys went while their record was not durable");
        }

        // A healthy trail: the crash falls with the record on disk and the
        // keys still there.
        settled();
        let before = on_disk();
        let crashed = engram_observe::with_crash_at(BETWEEN, || audited_as(&admin, &kate, &destroy, &sink));
        assert!(crashed.is_err(), "the destruction never reached the boundary between its record and its effect");
        assert!(on_disk() > before, "the crash found the destruction's record not yet on disk");
        assert!(keys.current_epoch(Realm(7)).is_ok(), "the crash fell after the keys went");

        // And with no crash, the keys go — after their record.
        let before = on_disk();
        audited_as(&admin, &kate, &destroy, &sink).expect("the keys are destroyed");
        assert!(keys.current_epoch(Realm(7)).is_err(), "realm 7's keys are gone");
        assert!(on_disk() > before, "and its destruction is on the record");
        drop(sink);
        trail.close();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A column key's scheduled rotation is put on the audit record and
    /// waited for: a trail too full to take the record when the rotation is
    /// made takes it once it drains, where an offer that never waits dropped
    /// it and counted it. One the trail never takes is said, naming the key
    /// and its new generation, and the rotation stands. Run against a real
    /// trail, stalled with its queue full.
    #[test]
    fn a_scheduled_column_rotation_waits_for_its_record_rather_than_dropping_it() {
        const DAY: u64 = 86_400_000;
        let dir = std::env::temp_dir().join(format!("engram-admin-column-schedule-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for d in ["conf", "audit", "beacons"] {
            std::fs::create_dir_all(dir.join(d)).expect("dir");
        }
        let lit = |rel: &str| format!("'{}'", dir.join(rel).display());
        let sec = crate::config::SecurityConfig::parse(&format!(
            "[keys]\nkeystore = {}\nunlock_file = {}\n\n[audit]\ndir = {}\nbeacons = {}\nqueue = 2\n",
            lit("conf/keystore"),
            lit("conf/unlock"),
            lit("audit"),
            lit("beacons/beacons"),
        ))
        .expect("the test configuration parses");
        let place = sec.audit_place().expect("the trail has a place");
        let ring = crate::audit::open_ring(sec.keys.as_ref().expect("keys"), None).expect("the keystore");
        let boot = crate::audit::BootReport {
            source: "test".into(),
            digest: sec.digest(),
            weakened: Vec::new(),
        };
        let trail = crate::audit::start(&sec.audit, &place, Arc::clone(&ring), boot).expect("the trail");
        let (admin, _graph) = serving(&sealed_store(), 2);
        salary_under_hr(&admin, false);

        // hr is due when the schedule looks, and the trail is stalled with
        // its queue full: it drains a moment later.
        let said = {
            let stalled = trail.pause();
            while trail.ticketed(Realm(3), None, None, AuditEvent::tls_refused()).is_ok() {}
            std::thread::scope(|s| {
                let rotating = s.spawn(|| admin.rotate_column_keys_due(2_000 + 2 * DAY, DAY, Some(&trail), &|| false));
                std::thread::sleep(std::time::Duration::from_millis(300));
                drop(stalled);
                rotating.join().expect("the schedule")
            })
        };
        let rotated = hr_generations(&admin);
        assert_eq!(rotated.len(), 2, "the control: the schedule rotated hr: {said:?}");
        assert!(said.iter().all(Result::is_ok), "{said:?}");
        assert!(trail.stop(std::time::Duration::from_secs(10)), "the trail stopped with a beacon");
        let cipher = engram_audit::KeyRingCipher::existing(Arc::clone(&ring)).expect("the audit key");
        let (_, entries, _) = engram_log::Wal::open_anchored(&place.dir.join("audit.wal")).expect("the chain");
        let keyed: Vec<(String, Realm, u32)> = entries
            .iter()
            .filter_map(|e| match engram_audit::open_entry(&cipher, e).expect("a record opens").event {
                AuditEvent::Key { op, key_realm, epoch, .. } => Some((op, key_realm, epoch)),
                _ => None,
            })
            .collect();
        assert!(
            keyed.contains(&("rotate column key".to_string(), Realm(7), rotated[1])),
            "a trail too full to take a scheduled column rotation's record at once lost it: {keyed:?}"
        );

        // A trail that takes no record: the rotation stands, and is said.
        let said = admin.rotate_column_keys_due(2_000 + 4 * DAY, DAY, Some(&trail), &|| false);
        let now = hr_generations(&admin);
        assert_eq!(now.len(), 3, "the schedule rotated hr again: {said:?}");
        let unrecorded = format!(
            "column key hr of graph 7/1 rotated to generation {} on its schedule, and the audit trail did not take its record",
            now[2]
        );
        assert!(
            said.iter().any(|l| matches!(l, Err(l) if l.contains(&unrecorded))),
            "a rotation the trail did not record went unsaid: {said:?}"
        );
        drop(trail);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A stop of the database cuts short a scheduled column key rotation's
    /// wait for its record, and the schedule begins no other rotation once
    /// the database is stopping, as the tenant keys' schedule does (the
    /// owner's decision of 2026-10-17, made for thousands of tenants): with
    /// the trail stalled and many column keys due, each key's record held
    /// the stop for ten seconds more.
    #[test]
    fn a_stop_cuts_a_scheduled_column_key_rotations_wait_for_its_record_short_and_begins_no_other() {
        const DAY: u64 = 86_400_000;
        const DUE: usize = 3;
        let (dir, trail) = holding_trail("column-schedule-stop");
        let (admin, _graph) = serving(&sealed_store(), 0);
        // Keys made at 2,000 ms, each due at the schedule's first check.
        let names: Vec<String> = (0..DUE).map(|i| format!("k{i}")).collect();
        for name in &names {
            by_tad(&admin, &format!("CREATE COLUMN KEY {name} ON GRAPH 7/1"));
        }
        let rotated = || {
            let snap = admin.policy().load();
            let keys = snap.columns_of(Realm(7), Namespace(1)).map(|g| g.keys.clone()).unwrap_or_default();
            names.iter().filter(|n| keys.get(*n).is_some_and(|g| g.len() > 1)).count()
        };
        let ctl = crate::control::Control::new();
        let (took, left, made) = {
            // Stalled for good: no rotation's record is taken.
            let _stalled = trail.pause();
            crate::at_rest::spawn_column_rotation_on(
                &ctl,
                Arc::clone(&admin),
                DAY,
                std::time::Duration::from_secs(3_600),
                Some(trail.clone()),
            );
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while rotated() == 0 && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            assert_eq!(rotated(), 1, "the fixture: the schedule did not rotate one key and wait for its record");
            let at = std::time::Instant::now();
            ctl.stop();
            let left = ctl.join(std::time::Duration::from_secs(5));
            (at.elapsed(), left, rotated())
        };
        assert!(trail.stop(std::time::Duration::from_secs(10)), "the trail did not stop");
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            left.is_empty(),
            "a stop waited {took:?} for a scheduled column key rotation's record, and left {left:?} running"
        );
        assert!(
            made < DUE,
            "the schedule rotated {made} of the {DUE} column keys due, going on after the database was asked to stop"
        );
    }

    /// A legal hold (remediation plan M35) is refused by name where nothing
    /// would keep it — a server keeping no audit trail, a realm the server
    /// keeps for itself — and to anyone but a security administrator. Placed,
    /// it is a catalogue row that a reopened catalogue holds again, placed
    /// twice it is one; with dual control off one security administrator
    /// releases it at once, after which no row of it is left and a realm
    /// under no hold has none to release.
    #[test]
    fn a_legal_hold_is_kept_in_the_catalogue_until_released_and_refused_where_nothing_keeps_it() {
        let dir = std::env::temp_dir().join(format!("engram-admin-hold-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for d in ["conf", "audit", "beacons"] {
            std::fs::create_dir_all(dir.join(d)).expect("dir");
        }
        let lit = |rel: &str| format!("'{}'", dir.join(rel).display());
        let sec_config = crate::config::SecurityConfig::parse(&format!(
            "[keys]\nkeystore = {}\nunlock_file = {}\n\n[audit]\ndir = {}\nbeacons = {}\n",
            lit("conf/keystore"),
            lit("conf/unlock"),
            lit("audit"),
            lit("beacons/beacons"),
        ))
        .expect("the test configuration parses");
        let place = sec_config.audit_place().expect("the trail has a place");
        let ring = crate::audit::open_ring(sec_config.keys.as_ref().expect("keys"), None).expect("the keystore");
        let boot = crate::audit::BootReport {
            source: "test".into(),
            digest: sec_config.digest(),
            weakened: Vec::new(),
        };

        let store = sealed_store();
        let (reg, cap) = catalogue();
        let admin = Administration::open(
            store.clone(),
            reg,
            cap,
            PolicySnapshot::new(),
            AdminOptions {
                dual_control: false,
                clock: tests_boot,
                ..AdminOptions::default()
            },
            Box::new(|_| {}),
        )
        .expect("open")
        .admin;
        let sec = principal("sec", &["security_admin"]);
        let hold = AdminCmd::SetLegalHold { realm: 9 };
        let release = AdminCmd::ReleaseLegalHold { realm: 9 };
        let refused = as_principal(&admin, &sec, &hold).expect_err("a hold with no trail to keep it");
        assert!(refused.message.contains("[audit]"), "the refusal names what is missing: {}", refused.message);

        let trail = crate::audit::start(&sec_config.audit, &place, ring, boot).expect("the trail");
        admin.set_trail(trail.clone());
        let sink = crate::auth::TrailSink(Some(trail.clone()));
        let reserved = audited_as(&admin, &sec, &AdminCmd::SetLegalHold { realm: 0xFFFF_FF00 }, &sink)
            .expect_err("a realm no record is filed under");
        assert!(reserved.message.contains("server's own"), "{}", reserved.message);
        for p in [principal("kate", &["key_admin"]), principal("ann", &["auditor"]), principal_of("tad", &[9], &["tenant_admin:9"])] {
            let refused = audited_as(&admin, &p, &hold, &sink).expect_err("only a security administrator holds");
            assert_eq!(refused.code, AdminRefusal::forbidden(String::new()).code, "{}", refused.message);
        }
        assert_eq!(stored_legal_holds(&store), Ok(BTreeSet::new()), "nothing refused was kept");

        let held = audited_as(&admin, &sec, &hold, &sink).expect("held");
        assert_eq!(held.rows, vec![vec![Value::Int(9), text("held")]]);
        audited_as(&admin, &sec, &hold, &sink).expect("held again");
        assert_eq!(stored_legal_holds(&store), Ok([Realm(9)].into()), "one row, kept in the catalogue");
        let reopened = open(&store).expect("reopen").admin;
        reopened.set_trail(trail.clone());
        let asked = as_principal(&reopened, &sec, &release).expect("the reopened catalogue holds the realm");
        assert_eq!(asked.rows[0][1], text("pending"), "and under dual control a release is a request");

        let released = audited_as(&admin, &sec, &release, &sink).expect("released at once");
        assert_eq!(released.rows, vec![vec![Value::Int(9), text("released")]]);
        assert_eq!(stored_legal_holds(&store), Ok(BTreeSet::new()), "no row of a released hold is left");
        let again = audited_as(&admin, &sec, &release, &sink).expect_err("nothing left to release");
        assert!(again.message.contains("under no legal hold"), "{}", again.message);
        drop(sink);
        trail.stop(std::time::Duration::from_secs(10));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A real audit trail in a directory of its own, for a legal hold's tests:
    /// the directory, and the trail.
    fn holding_trail(tag: &str) -> (std::path::PathBuf, crate::audit::AuditHandle) {
        holding_trail_with(tag, "")
    }

    /// [`holding_trail`], its `[audit]` section given `settings` too.
    fn holding_trail_with(tag: &str, settings: &str) -> (std::path::PathBuf, crate::audit::AuditHandle) {
        let dir = std::env::temp_dir().join(format!("engram-admin-hold-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for d in ["conf", "audit", "beacons"] {
            std::fs::create_dir_all(dir.join(d)).expect("dir");
        }
        let trail = trail_in_with(&dir, settings);
        (dir, trail)
    }

    /// The audit trail [`holding_trail`] keeps in `dir`, started again over
    /// what it wrote there: a restart's.
    fn trail_in(dir: &std::path::Path) -> crate::audit::AuditHandle {
        trail_in_with(dir, "")
    }

    /// [`trail_in`], its `[audit]` section given `settings` too.
    fn trail_in_with(dir: &std::path::Path, settings: &str) -> crate::audit::AuditHandle {
        let lit = |rel: &str| format!("'{}'", dir.join(rel).display());
        let sec = crate::config::SecurityConfig::parse(&format!(
            "[keys]\nkeystore = {}\nunlock_file = {}\n\n[audit]\ndir = {}\nbeacons = {}\n{settings}",
            lit("conf/keystore"),
            lit("conf/unlock"),
            lit("audit"),
            lit("beacons/beacons"),
        ))
        .expect("the test configuration parses");
        let place = sec.audit_place().expect("the trail has a place");
        let ring = crate::audit::open_ring(sec.keys.as_ref().expect("keys"), None).expect("the keystore");
        let boot = crate::audit::BootReport {
            source: "test".into(),
            digest: sec.digest(),
            weakened: Vec::new(),
        };
        crate::audit::start(&sec.audit, &place, ring, boot).expect("the trail")
    }

    /// The request a statement under dual control answered with.
    fn requested(asked: &QueryResult) -> String {
        assert_eq!(asked.rows[0][1], text("pending"), "{asked:?}");
        match &asked.rows[0][0] {
            Value::Str(id) => id.clone(),
            other => panic!("a request id: {other:?}"),
        }
    }

    /// `SHOW LEGAL HOLDS` lists the holds in force — each realm, when its
    /// hold was placed, and the release that waits for approval, if one
    /// does — to a security administrator and to the auditor, and to nobody
    /// else, on the record as a listing. Only the audit export showed them,
    /// so an operator could place and release a hold and not see which
    /// stood. A released hold is listed no more, and the next start lists
    /// what the catalogue keeps.
    #[test]
    fn the_legal_holds_in_force_are_listed_with_when_each_was_placed() {
        let (dir, trail) = holding_trail("listed");
        let store = sealed_store();
        let admin = open(&store).expect("open").admin;
        admin.set_trail(trail.clone());
        let (sec, sue, ann) = (
            principal("sec", &["security_admin"]),
            principal("sue", &["security_admin"]),
            principal("ann", &["auditor"]),
        );
        let show = statement("SHOW LEGAL HOLDS");
        assert!(as_principal(&admin, &sec, &show).expect("listed").rows.is_empty(), "no hold is placed yet");
        as_principal(&admin, &sec, &AdminCmd::SetLegalHold { realm: 9 }).expect("realm 9 held");
        at_ms(&admin, &sec, &AdminCmd::SetLegalHold { realm: 4 }, 86_400_000).expect("realm 4 held, a day later");
        let id = requested(&as_principal(&admin, &sec, &AdminCmd::ReleaseLegalHold { realm: 9 }).expect("requested"));
        for p in [&sec, &ann] {
            let kept = Kept::default();
            let listed = audited_as(&admin, p, &show, &kept).unwrap_or_else(|r| panic!("{}: {}", p.subject(), r.message));
            assert_eq!(listed.columns, vec!["realm", "held_since", "release_request"], "{}", p.subject());
            assert_eq!(
                listed.rows,
                vec![
                    vec![Value::Int(4), text("1970-01-02T00:00:00Z"), Value::Null],
                    vec![Value::Int(9), text("1970-01-01T00:00:02Z"), text(id.clone())],
                ],
                "{}",
                p.subject()
            );
            let recorded = kept.taken();
            assert!(
                recorded.iter().any(|e| matches!(e, AuditEvent::Ddl { command, .. } if command == "SHOW LEGAL HOLDS")),
                "the listing is not on the record: {recorded:?}"
            );
        }
        let forbidden = AdminRefusal::forbidden(String::new()).code;
        for p in [principal("kate", &["key_admin"]), principal_of("tad", &[9], &["tenant_admin:9"])] {
            let refused = as_principal(&admin, &p, &show).expect_err("only a security administrator or the auditor lists holds");
            assert_eq!(refused.code, forbidden, "{}: {}", p.subject(), refused.message);
        }

        // Released, realm 9's hold is listed no more, here or after a restart.
        as_principal(&admin, &sue, &AdminCmd::ApproveRequest { id }).unwrap_or_else(|r| panic!("released: {}", r.message));
        let reopened = open(&store).expect("reopen").admin;
        for (what, a) in [("the server that released it", &admin), ("the next start", &reopened)] {
            let listed = as_principal(a, &ann, &show).unwrap_or_else(|r| panic!("{what}: {}", r.message));
            assert_eq!(listed.rows, vec![vec![Value::Int(4), text("1970-01-02T00:00:00Z"), Value::Null]], "{what}");
        }
        trail.stop(std::time::Duration::from_secs(10));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An approved release that the audit trail does not confirm (remediation
    /// plan M35) is released in the catalogue, and its request is used up
    /// with it. Left pending, the request could be approved again, by anyone
    /// but its requester, and lift a hold placed since on that one approval.
    #[test]
    fn an_approved_release_the_trail_does_not_confirm_is_used_up_and_lifts_no_later_hold() {
        let (dir, trail) = holding_trail("used-up");
        let store = sealed_store();
        let admin = open(&store).expect("open").admin;
        admin.set_trail(trail.clone());
        let sec = principal("sec", &["security_admin"]);
        let sue = principal("sue", &["security_admin"]);
        let sam = principal("sam", &["security_admin"]);
        let hold = AdminCmd::SetLegalHold { realm: 9 };
        as_principal(&admin, &sec, &hold).expect("held");
        let id = requested(&as_principal(&admin, &sec, &AdminCmd::ReleaseLegalHold { realm: 9 }).expect("requested"));
        let approve = AdminCmd::ApproveRequest { id };
        {
            let _stalled = trail.pause();
            let _servers_bound = crate::audit::TrailWait::servers();
            let untaken = as_principal(&admin, &sue, &approve).expect_err("the trail did not confirm the release");
            assert!(untaken.message.contains("released in the security catalogue"), "{}", untaken.message);
        }
        assert_eq!(stored_legal_holds(&store), Ok(BTreeSet::new()), "released in the catalogue");

        // A hold placed since, for another matter, is lifted by nobody's
        // single approval.
        as_principal(&admin, &sec, &hold).expect("held again");
        let again = as_principal(&admin, &sam, &approve).map(|r| r.rows);
        assert_eq!(stored_legal_holds(&store), Ok([Realm(9)].into()), "a request approved once lifted a later hold: {again:?}");
        assert!(again.is_err_and(|e| e.message.contains("no request")), "the request was not used up");
        let reopened = open(&store).expect("reopen").admin;
        let after = as_principal(&reopened, &sam, &approve).expect_err("a restart found the request pending");
        assert!(after.message.contains("no request"), "{}", after.message);
        trail.stop(std::time::Duration::from_secs(10));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A hold set on a realm whose release waits for its approval
    /// (remediation plan M35) withdraws the release, on the record with the
    /// statement. A realm has one hold, so the approval would otherwise lift
    /// the hold the second administrator was just told stands.
    #[test]
    fn a_hold_set_while_its_release_waits_withdraws_the_release_on_the_record() {
        let (dir, trail) = holding_trail("withdrawn");
        let store = sealed_store();
        let admin = open(&store).expect("open").admin;
        admin.set_trail(trail.clone());
        let sec = principal("sec", &["security_admin"]);
        let sue = principal("sue", &["security_admin"]);
        let sam = principal("sam", &["security_admin"]);
        let hold = AdminCmd::SetLegalHold { realm: 9 };
        as_principal(&admin, &sec, &hold).expect("held");
        let id = requested(&as_principal(&admin, &sec, &AdminCmd::ReleaseLegalHold { realm: 9 }).expect("requested"));

        let kept = Kept::default();
        let again = audited_as(&admin, &sue, &hold, &kept).expect("held still");
        assert_eq!(again.rows, vec![vec![Value::Int(9), text("held")]]);
        let recorded = kept.taken();
        assert!(
            recorded.iter().any(|e| matches!(e, AuditEvent::Ddl { command, .. } if command == "SET LEGAL HOLD")),
            "a hold set on a held realm is not on the record: {recorded:?}"
        );
        assert!(
            recorded.iter().any(|e| matches!(
                e,
                AuditEvent::Privileged { op, target: Some(SchemaName(t)) }
                    if op == "withdraw RELEASE LEGAL HOLD" && t == "RELEASE LEGAL HOLD ON REALM 9"
            )),
            "the release it withdrew is not on the record: {recorded:?}"
        );
        let approve = AdminCmd::ApproveRequest { id };
        let refused = as_principal(&admin, &sam, &approve).expect_err("a withdrawn release was approved");
        assert!(refused.message.contains("no request"), "{}", refused.message);
        assert_eq!(stored_legal_holds(&store), Ok([Realm(9)].into()), "the hold stands");
        let reopened = open(&store).expect("reopen").admin;
        let after = as_principal(&reopened, &sam, &approve).expect_err("a restart found the withdrawn release pending");
        assert!(after.message.contains("no request"), "{}", after.message);

        // With no release waiting, a hold set again is on the record too.
        audited_as(&admin, &sue, &hold, &kept).expect("held still");
        let recorded = kept.taken();
        assert!(
            recorded.iter().any(|e| matches!(e, AuditEvent::Ddl { command, .. } if command == "SET LEGAL HOLD")),
            "{recorded:?}"
        );
        trail.stop(std::time::Duration::from_secs(10));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The catalogue keeps a hold before the trail is told of it (remediation
    /// plan M35). A hold the trail recorded and the catalogue did not keep —
    /// a crash between the two — would be lost at the next start, and its
    /// records rotated away though the chain says they are held. So a hold
    /// the trail does not confirm is refused, saying so, and kept: the next
    /// start holds the realm, and it can be released.
    #[test]
    fn a_hold_the_trail_does_not_confirm_is_kept_in_the_catalogue_for_the_next_start() {
        let (dir, trail) = holding_trail("unconfirmed");
        let store = sealed_store();
        let admin = open(&store).expect("open").admin;
        admin.set_trail(trail.clone());
        let sec = principal("sec", &["security_admin"]);
        {
            let _stalled = trail.pause();
            let _servers_bound = crate::audit::TrailWait::servers();
            let refused = as_principal(&admin, &sec, &AdminCmd::SetLegalHold { realm: 9 })
                .expect_err("the trail did not confirm the hold");
            assert_eq!(
                stored_legal_holds(&store),
                Ok([Realm(9)].into()),
                "a hold the trail did not confirm is not kept for the next start: {}",
                refused.message
            );
            assert!(refused.message.contains("next start"), "{}", refused.message);
        }
        let asked = as_principal(&admin, &sec, &AdminCmd::ReleaseLegalHold { realm: 9 }).expect("the realm is held");
        requested(&asked);
        trail.stop(std::time::Duration::from_secs(10));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Where no audit trail is kept (remediation plan M35) — `[audit] enabled
    /// = false`, or no place to keep one — a hold is neither placed nor
    /// released, alone or by approval, and each refusal names both causes. A
    /// hold placed while a trail was kept stays in the catalogue until a
    /// server that records its release releases it.
    #[test]
    fn a_hold_is_released_only_where_a_trail_records_the_release() {
        let (dir, trail) = holding_trail("untrailed");
        let store = sealed_store();
        let admin = open(&store).expect("open").admin;
        admin.set_trail(trail.clone());
        let sec = principal("sec", &["security_admin"]);
        let sue = principal("sue", &["security_admin"]);
        let hold = AdminCmd::SetLegalHold { realm: 9 };
        let release = AdminCmd::ReleaseLegalHold { realm: 9 };
        as_principal(&admin, &sec, &hold).expect("held");
        let approve = AdminCmd::ApproveRequest {
            id: requested(&as_principal(&admin, &sec, &release).expect("requested")),
        };
        trail.stop(std::time::Duration::from_secs(10));

        // The next boots keep no trail: one alone, one under dual control.
        let alone = serving_alone(&store);
        let paired = open(&store).expect("reopen").admin;
        for (what, admin, who, cmd) in [
            ("a release run at once", &alone, &sec, &release),
            ("an approval", &paired, &sue, &approve),
            ("a release requested", &paired, &sec, &release),
            ("a hold", &paired, &sec, &hold),
        ] {
            let refused = match as_principal(admin, who, cmd) {
                Ok(r) => panic!("{what} ran where no trail records it: {r:?}"),
                Err(e) => e.message,
            };
            assert!(
                refused.contains("[audit] enabled = false") && refused.contains("no [audit] dir"),
                "the refusal of {what} names neither cause: {refused}"
            );
        }
        assert_eq!(stored_legal_holds(&store), Ok([Realm(9)].into()), "the catalogue keeps the hold");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `ERASE SUBJECT` (remediation plan M35) is refused by name where no
    /// audit trail keeps subjects, to anyone but a security administrator,
    /// for a name longer than the security catalogue keeps, and to the
    /// subject itself, asked or approved. Its request's records name no
    /// subject. With dual control off one security administrator erases at
    /// once; either way the answer says how many pseudonyms no longer
    /// resolve: none for a subject the trail never held, or holds no longer.
    /// A request for the subject that is left in the catalogue — one that
    /// lapsed since the start, one made while dual control was on — goes no
    /// later than the erasure, approved or run at once, since it names the
    /// subject.
    #[test]
    fn an_erasure_is_refused_where_nothing_keeps_its_subject_and_to_the_subject_itself() {
        let (dir, trail) = holding_trail("erase");
        let store = sealed_store();
        // A request to erase sue that lapses unapproved after the start, at
        // 1,000 ms, and before the statements, at 2,000 ms: naming her still.
        let lapsed = CatalogueRow::Request(PendingRequest {
            id: "r-lapsed".into(),
            op: RequestOp::EraseSubject {
                issuer: "local".into(),
                subject: "sue".into(),
            },
            requester: ("local".into(), "sec".into()),
            created_ms: 0,
            expires_ms: 1_500,
        });
        plant(&store, &[(&lapsed, sealed_key(&store, &lapsed))]);
        let admin = open(&store).expect("open").admin;
        let sec = principal("sec", &["security_admin"]);
        let sue = principal("sue", &["security_admin"]);
        let erase = |subject: &str| AdminCmd::EraseSubject {
            subject: subject.into(),
            issuer: "local".into(),
        };
        let untrailed = as_principal(&admin, &sec, &erase("alice")).expect_err("an erasure with no trail");
        assert!(
            untrailed.message.contains("[audit] enabled = false") && untrailed.message.contains("no subject to erase"),
            "{}",
            untrailed.message
        );

        admin.set_trail(trail.clone());
        let forbidden = AdminRefusal::forbidden(String::new()).code;
        for p in [
            principal("kate", &["key_admin"]),
            principal("ann", &["auditor"]),
            principal("sid", &["server_admin"]),
            principal_of("tad", &[9], &["tenant_admin:9"]),
        ] {
            let refused = as_principal(&admin, &p, &erase("alice")).expect_err("only a security administrator erases");
            assert_eq!(refused.code, forbidden, "{}", refused.message);
        }
        let own = as_principal(&admin, &sec, &erase("sec")).expect_err("an administrator's own erasure");
        assert_eq!(own.code, forbidden, "{}", own.message);
        let most = engram_authz::catalogue::MAX_ROW_STRING;
        let long = as_principal(&admin, &sec, &erase(&"m".repeat(most + 1))).expect_err("an over-long subject");
        assert!(long.message.contains(&most.to_string()), "{}", long.message);
        let pending: Vec<String> = admin.requests.lock().unwrap_or_else(|e| e.into_inner()).keys().cloned().collect();
        assert_eq!(pending, vec!["r-lapsed".to_string()], "a refused erasure is pending");

        // Asked by one for a second: the second cannot approve her own
        // erasure, and a third can.
        let kept = Kept::default();
        let id = requested(&audited_as(&admin, &sec, &erase("sue"), &kept).expect("requested"));
        let approve = AdminCmd::ApproveRequest { id };
        let refused = audited_as(&admin, &sue, &approve, &kept).expect_err("sue approved her own erasure");
        assert_eq!(refused.code, forbidden, "{}", refused.message);
        let sam = principal("sam", &["security_admin"]);
        let done = audited_as(&admin, &sam, &approve, &kept).expect("approved");
        assert_eq!(done.rows[0][1], text("executed"), "{done:?}");
        // How many pseudonyms it unlinked: none, sue being on no record, so
        // the approver can tell it erased nothing.
        assert_eq!(done.columns.get(2).map(String::as_str), Some("pseudonyms_erased"), "{done:?}");
        assert_eq!(done.rows[0].get(2), Some(&Value::Int(0)), "{done:?}");
        // The lapsed request named sue: it went no later than the erasure.
        let reopened = open(&store).expect("reopen").admin;
        assert!(
            reopened.requests.lock().unwrap_or_else(|e| e.into_inner()).is_empty(),
            "the catalogue still holds a request naming the erased subject"
        );
        let recorded = kept.taken();
        for op in ["request ERASE SUBJECT", "approve ERASE SUBJECT"] {
            assert!(
                recorded.iter().any(|e| matches!(
                    e,
                    AuditEvent::Privileged { op: o, target: Some(SchemaName(t)) } if o == op && t == "ERASE SUBJECT"
                )),
                "{op} is not on the record as an erasure naming no subject: {recorded:?}"
            );
        }
        assert!(!format!("{recorded:?}").contains("sue"), "a record names the erased subject: {recorded:?}");

        // With dual control off, at once — and a request to erase bob made
        // while dual control was on, waiting still, goes with his erasure.
        let waiting = CatalogueRow::Request(PendingRequest {
            id: "r-waiting-bob".into(),
            op: RequestOp::EraseSubject {
                issuer: "local".into(),
                subject: "bob".into(),
            },
            requester: ("local".into(), "sec".into()),
            created_ms: 0,
            expires_ms: u64::MAX,
        });
        plant(&store, &[(&waiting, sealed_key(&store, &waiting))]);
        let alone = serving_alone(&store);
        alone.set_trail(trail.clone());
        let sink = crate::auth::TrailSink(Some(trail.clone()));
        let none = audited_as(&alone, &sec, &erase("nobody"), &sink).expect("erased at once");
        assert_eq!(none.rows, vec![vec![Value::Int(0)]], "a subject the trail never held");
        // Bob is on the record once, refused, under the system realm.
        let bob = principal("bob", &[]);
        audited_as(&alone, &bob, &AdminCmd::ShowRoles, &sink).expect_err("bob may not list roles");
        let erased = audited_as(&alone, &sec, &erase("bob"), &sink).expect("erased at once");
        assert_eq!(erased.rows, vec![vec![Value::Int(1)]], "bob's one pseudonym");
        let again = audited_as(&alone, &sec, &erase("bob"), &sink).expect("erased again");
        assert_eq!(again.rows, vec![vec![Value::Int(0)]], "an erased subject has nothing left to erase");
        let reopened = open(&store).expect("reopen").admin;
        for (what, admin) in [("the server erasing at once", &alone), ("the next start", &reopened)] {
            assert!(
                admin.requests.lock().unwrap_or_else(|e| e.into_inner()).is_empty(),
                "{what} still holds a request naming bob, erased at once"
            );
        }
        // A failed logon's claim keeps only the start of a longer name, and
        // the name whole erases it.
        let claimed = "c".repeat(engram_audit::PARTY_BYTES + 44);
        let failed = AuditEvent::auth_failed("basic", "the credentials did not verify")
            .naming(None, Some(Party::claimed("local", &claimed)));
        trail.lazy(SYSTEM_REALM, None, failed);
        let erased = audited_as(&alone, &sec, &erase(&claimed), &sink).expect("a long claim erased at once");
        assert_eq!(erased.rows, vec![vec![Value::Int(1)]], "the claim of a name longer than a claim keeps");
        drop(sink);
        trail.stop(std::time::Duration::from_secs(10));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An erasure the trail does not confirm in time (remediation plan M35)
    /// is refused, saying so, whether it runs at once or is approved: it was
    /// handed to the trail, and may be done or yet be. An approval's request
    /// stays listed (L-1797), and its next approval asks the trail whether
    /// the erasure was made — the trail records that it was made for the
    /// request (L-1706) — and is settled by that, erasing nothing again. The
    /// request was used up, and the approver told to run `ERASE SUBJECT`
    /// again, which under dual control is a new request for a second
    /// approval. Once the trail takes them, each subject is erased: erasing
    /// it again finds nothing left.
    #[test]
    fn an_erasure_the_trail_does_not_confirm_is_refused_and_its_request_stays_pending() {
        let (dir, trail) = holding_trail("erase-unconfirmed");
        let store = sealed_store();
        let admin = open(&store).expect("open").admin;
        admin.set_trail(trail.clone());
        let alone = serving_alone(&store);
        alone.set_trail(trail.clone());
        let sec = principal("sec", &["security_admin"]);
        let sam = principal("sam", &["security_admin"]);
        let erase = |subject: &str| AdminCmd::EraseSubject {
            subject: subject.into(),
            issuer: "local".into(),
        };
        // Bob and carl are each on the record once, refused.
        let sink = crate::auth::TrailSink(Some(trail.clone()));
        for who in ["bob", "carl"] {
            audited_as(&alone, &principal(who, &[]), &AdminCmd::ShowRoles, &sink).expect_err("may not list roles");
        }
        let id = requested(&as_principal(&admin, &sec, &erase("carl")).expect("requested"));
        let approve = AdminCmd::ApproveRequest { id: id.clone() };
        {
            let _stalled = trail.pause();
            let _servers_bound = crate::audit::TrailWait::servers();
            let at_once = as_principal(&alone, &sec, &erase("bob")).expect_err("an erasure the trail did not confirm");
            assert!(at_once.message.contains("did not confirm"), "{}", at_once.message);
            let approved = as_principal(&admin, &sam, &approve).expect_err("an approval the trail did not confirm");
            assert!(
                approved.message.contains("did not confirm") && approved.message.contains(&format!("approve request {id} again")),
                "the refusal does not say the request is still pending, to be approved again: {}",
                approved.message
            );
        }
        let pending = admin.requests.lock().unwrap_or_else(|e| e.into_inner()).contains_key(&id);
        let listed = open(&store).expect("reopen").admin.requests.lock().unwrap_or_else(|e| e.into_inner()).contains_key(&id);
        assert!(
            pending && listed,
            "an approved erasure the trail did not confirm used up its request (in memory: {pending}, in the catalogue: \
             {listed})"
        );
        // Approved again, the trail says the erasure was made: settled, and
        // nothing erased again. An approval that erased again answers
        // `executed` too, with the pseudonyms it erased beside it; one the
        // trail settles answers the request and its status alone, as an
        // operation found already run.
        let (again, trace) = engram_observe::with_trace(|| as_principal(&admin, &sam, &approve));
        let again = again.expect("the request approved again");
        assert_eq!(again.rows[0][1], text("executed"), "{again:?}");
        assert_eq!(
            again.columns,
            vec!["request".to_string(), "status".to_string()],
            "the request approved again erased its subject again rather than ask the trail whether it had: {again:?}"
        );
        assert_eq!(
            trace.counters().get("admin.requests whose operation had run settled by their approval").copied(),
            Some(1),
            "the approval again was not settled by the trail's record that the erasure was made"
        );
        assert!(
            !admin.requests.lock().unwrap_or_else(|e| e.into_inner()).contains_key(&id),
            "the request approved again once the trail made its erasure is still pending"
        );
        for who in ["bob", "carl"] {
            let after = audited_as(&alone, &sec, &erase(who), &sink).expect("erased at once");
            assert_eq!(after.rows, vec![vec![Value::Int(0)]], "{who}'s erasure was not done once the trail took it");
        }
        drop(sink);
        trail.stop(std::time::Duration::from_secs(10));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An erasure handed to a trail whose chain's file refuses every write
    /// is refused as erasing nothing, naming the file's refusal, whether it
    /// runs at once or is approved, and an approval's request stays listed,
    /// to be approved once the trail takes records again. The trail
    /// answers such an erasure without running it, and it was refused as one
    /// the trail had not confirmed, which may be done, its approval's
    /// request used up, though nothing was erased.
    #[test]
    fn an_erasure_handed_to_a_trail_whose_log_refuses_every_write_is_refused_as_erasing_nothing() {
        let (dir, trail) = holding_trail("erase-unwritable");
        let store = sealed_store();
        let admin = open(&store).expect("open").admin;
        admin.set_trail(trail.clone());
        let alone = serving_alone(&store);
        alone.set_trail(trail.clone());
        let sec = principal("sec", &["security_admin"]);
        let sam = principal("sam", &["security_admin"]);
        let erase = |subject: &str| AdminCmd::EraseSubject {
            subject: subject.into(),
            issuer: "local".into(),
        };
        let id = requested(&as_principal(&admin, &sec, &erase("carl")).expect("requested"));
        // The disk refuses the next batch's fsync, and the chain's file
        // refuses every write after it.
        trail.fail_next_sync();
        trail
            .durable(Realm(3), None, Some(1), AuditEvent::tls_refused(), std::time::Duration::from_secs(10))
            .expect_err("the fixture: a record whose fsync failed was acknowledged");
        let at_once = as_principal(&alone, &sec, &erase("bob")).expect_err("an erasure the trail refused");
        let approved = as_principal(&admin, &sam, &AdminCmd::ApproveRequest { id: id.clone() })
            .expect_err("an approved erasure the trail refused");
        let pending = admin.requests.lock().unwrap_or_else(|e| e.into_inner()).contains_key(&id);
        let listed = open(&store).expect("reopen").admin.requests.lock().unwrap_or_else(|e| e.into_inner()).contains_key(&id);
        // No beacon: the file takes none.
        trail.stop(std::time::Duration::from_secs(10));
        let _ = std::fs::remove_dir_all(&dir);
        for (what, refused) in [("run at once", &at_once), ("approved", &approved)] {
            assert_eq!(refused.code, engram_bolt::AUDIT_UNAVAILABLE, "{what}: {}", refused.message);
            assert!(
                refused.message.contains("erased nothing")
                    && refused.message.contains("refuses every write")
                    && !refused.message.contains("may be done"),
                "an erasure {what}, handed to a trail whose log refuses every write, was not refused as erasing \
                 nothing, naming the log's refusal: {}",
                refused.message
            );
        }
        assert!(approved.message.contains(&format!("approve request {id} again")), "{}", approved.message);
        assert!(
            pending && listed,
            "an approved erasure the trail refused, erasing nothing, is no longer pending (in memory: {pending}, in \
             the catalogue: {listed})"
        );
    }

    /// An erasure whose own pass's sync fails is refused as one the trail
    /// made and did not confirm, naming the failure, whether it runs at once
    /// or is approved, and an approval's request stays listed (L-1736): the
    /// erasure's records may not be on the disk, nor the record that it was
    /// made for the request, so approved again it erases what the next start
    /// did not finish, or the trail's record settles it. It was refused as
    /// not confirmed in time, the failure thrown away, and the approval's
    /// request used up.
    #[test]
    fn an_erasure_whose_own_sync_fails_is_refused_naming_the_failure_and_its_request_stays_pending() {
        let (dir, trail) = holding_trail("erase-unsynced");
        let (dir_at_once, at_once_trail) = holding_trail("erase-unsynced-at-once");
        let store = sealed_store();
        let admin = open(&store).expect("open").admin;
        admin.set_trail(trail.clone());
        let alone = serving_alone(&store);
        alone.set_trail(at_once_trail.clone());
        let sec = principal("sec", &["security_admin"]);
        let sam = principal("sam", &["security_admin"]);
        let erase = |subject: &str| AdminCmd::EraseSubject {
            subject: subject.into(),
            issuer: "local".into(),
        };
        // Carl is on the approval's trail, and bob on the other, each once,
        // refused.
        let on_the_record = |who: &str, on: &crate::audit::AuditHandle, admin: &Administration| {
            let sink = crate::auth::TrailSink(Some(on.clone()));
            audited_as(admin, &principal(who, &[]), &AdminCmd::ShowRoles, &sink).expect_err("may not list roles");
            // The refusal's record is not waited on: a record that is, sent
            // after it, is durable only once it is, so the erasure's is the
            // next pass to sync.
            on.durable(Realm(3), None, Some(9), AuditEvent::tls_refused(), std::time::Duration::from_secs(10))
                .expect("the fixture: the trail took the refusal");
        };
        on_the_record("carl", &trail, &admin);
        on_the_record("bob", &at_once_trail, &alone);
        let id = requested(&as_principal(&admin, &sec, &erase("carl")).expect("requested"));
        // Each trail's disk refuses the fsync of the erasure's own pass.
        trail.fail_next_sync();
        at_once_trail.fail_next_sync();
        let at_once = as_principal(&alone, &sec, &erase("bob")).expect_err("an erasure whose sync failed");
        let approved = as_principal(&admin, &sam, &AdminCmd::ApproveRequest { id: id.clone() })
            .expect_err("an approved erasure whose sync failed");
        let pending = admin.requests.lock().unwrap_or_else(|e| e.into_inner()).contains_key(&id);
        let listed = open(&store).expect("reopen").admin.requests.lock().unwrap_or_else(|e| e.into_inner()).contains_key(&id);
        // No beacon: the files take none.
        trail.stop(std::time::Duration::from_secs(10));
        at_once_trail.stop(std::time::Duration::from_secs(10));
        for d in [&dir, &dir_at_once] {
            let _ = std::fs::remove_dir_all(d);
        }
        for (what, refused, again) in [
            ("run at once", &at_once, "run ERASE SUBJECT again".to_string()),
            ("approved", &approved, format!("approve request {id} again")),
        ] {
            assert_eq!(refused.code, engram_bolt::AUDIT_UNAVAILABLE, "{what}: {}", refused.message);
            assert!(
                refused.message.contains("injected: the disk refused an fsync")
                    && refused.message.contains("may be done")
                    && refused.message.contains(&again)
                    && !refused.message.contains("erased nothing"),
                "an erasure {what} whose own sync failed was not refused as one that may be done, naming the \
                 failure: {}",
                refused.message
            );
        }
        assert!(
            pending && listed,
            "an approved erasure whose records the sync did not make durable is no longer pending (in memory: \
             {pending}, in the catalogue: {listed})"
        );
    }

    /// An erasure whose records the chain's fsync made durable, and whose
    /// beacon could not be published, is refused as one the trail made and
    /// did not confirm, saying it is done and naming the failure, whether it
    /// runs at once or is approved; an approval's request stays listed, and
    /// approved again once the beacons publish, it is settled (L-1736). It
    /// was refused as one whose records the sync did not make durable, which
    /// may be done or yet be, though its records were on the disk and the
    /// subject table on disk held it.
    #[test]
    fn an_erasure_whose_beacon_cannot_be_published_is_refused_saying_it_is_done_and_its_request_stays_pending() {
        // Every sync publishes a beacon.
        let (dir, trail) = holding_trail_with("erase-unattested", "beacon_every = 1\n");
        let (dir_at_once, at_once_trail) = holding_trail_with("erase-unattested-at-once", "beacon_every = 1\n");
        let store = sealed_store();
        let admin = open(&store).expect("open").admin;
        admin.set_trail(trail.clone());
        let alone = serving_alone(&store);
        alone.set_trail(at_once_trail.clone());
        let sec = principal("sec", &["security_admin"]);
        let sam = principal("sam", &["security_admin"]);
        let erase = |subject: &str| AdminCmd::EraseSubject {
            subject: subject.into(),
            issuer: "local".into(),
        };
        // Carl is on the approval's trail, and bob on the other, each once,
        // refused.
        for (who, on, admin) in [("carl", &trail, &admin), ("bob", &at_once_trail, &alone)] {
            let sink = crate::auth::TrailSink(Some(on.clone()));
            audited_as(admin, &principal(who, &[]), &AdminCmd::ShowRoles, &sink).expect_err("may not list roles");
            on.durable(Realm(3), None, Some(9), AuditEvent::tls_refused(), std::time::Duration::from_secs(10))
                .expect("the fixture: the trail took the refusal");
        }
        let id = requested(&as_principal(&admin, &sec, &erase("carl")).expect("requested"));
        // Neither trail's beacons can be published: a directory where their
        // file is.
        let beacons = [dir.join("beacons/beacons"), dir_at_once.join("beacons/beacons")];
        let beaconed: Vec<Vec<u8>> = beacons.iter().map(|b| std::fs::read(b).expect("the beacons")).collect();
        for b in &beacons {
            std::fs::remove_file(b).expect("take the beacons away");
            std::fs::create_dir(b).expect("block the beacons");
        }
        let approve = AdminCmd::ApproveRequest { id: id.clone() };
        let at_once = as_principal(&alone, &sec, &erase("bob")).expect_err("an erasure whose beacon failed");
        let approved = as_principal(&admin, &sam, &approve).expect_err("an approved erasure whose beacon failed");
        let pending = admin.requests.lock().unwrap_or_else(|e| e.into_inner()).contains_key(&id);
        let listed = open(&store).expect("reopen").admin.requests.lock().unwrap_or_else(|e| e.into_inner()).contains_key(&id);
        // Published again: approved again, the request is settled.
        for (b, was) in beacons.iter().zip(&beaconed) {
            std::fs::remove_dir(b).expect("unblock the beacons");
            std::fs::write(b, was).expect("the beacons as they were");
        }
        let again = as_principal(&admin, &sam, &approve);
        let settled = !admin.requests.lock().unwrap_or_else(|e| e.into_inner()).contains_key(&id);
        trail.stop(std::time::Duration::from_secs(10));
        at_once_trail.stop(std::time::Duration::from_secs(10));
        for d in [&dir, &dir_at_once] {
            let _ = std::fs::remove_dir_all(d);
        }
        for (what, refused, again) in [
            ("run at once", &at_once, "run ERASE SUBJECT again".to_string()),
            ("approved", &approved, format!("approve request {id} again")),
        ] {
            assert_eq!(refused.code, engram_bolt::AUDIT_UNAVAILABLE, "{what}: {}", refused.message);
            assert!(
                refused.message.contains("its records are on the disk")
                    && refused.message.contains("It is done")
                    && refused.message.contains(&again)
                    && !refused.message.contains("may be done")
                    && !refused.message.contains("erased nothing"),
                "an erasure {what} whose records were on the disk, unattested, was not refused as one that is \
                 done, naming the failure: {}",
                refused.message
            );
        }
        assert!(
            pending && listed,
            "an approved erasure whose records were not attested is no longer pending (in memory: {pending}, in the \
             catalogue: {listed})"
        );
        let again = again.expect("the request approved again once the beacons publish");
        assert_eq!(again.rows[0][1], text("executed"), "{again:?}");
        assert!(settled, "the request approved again once the beacons publish is still pending");
    }

    /// An approved erasure whose request's row cannot be deleted — the
    /// catalogue taking no write from that moment — is carried out once, and
    /// said to be: its request stays listed until the trail has made the
    /// erasure (L-1706), and then leaves the catalogue with every other
    /// request for it (`Administration::erasure_requests_used_up`). A row
    /// that cannot be deleted leaves it listed as one that ran, so approved
    /// again it erases nothing again; after a restart the trail's record that
    /// the erasure was made for it says so. No record the approval makes
    /// names the subject: a record is sealed into the chain for good, and an
    /// export carries its target as it is, pseudonymous or not. The record
    /// that the erasure ran once named the operation as `SHOW REQUESTS` lists
    /// it, the subject with it.
    #[test]
    fn an_approved_erasure_whose_request_cannot_be_deleted_is_carried_out_once_and_names_no_subject_on_the_record() {
        let (dir, trail) = holding_trail("erase-listed");
        let store = sealed_store();
        let (served, cap) = catalogue();
        let admin = Administration::open(
            store.clone(),
            Arc::clone(&served),
            cap,
            PolicySnapshot::new(),
            AdminOptions {
                request_window_ms: 60_000,
                clock: tests_boot,
                ..AdminOptions::default()
            },
            Box::new(|_| {}),
        )
        .expect("open")
        .admin;
        admin.set_trail(trail.clone());
        let erase = AdminCmd::EraseSubject {
            subject: "sue".into(),
            issuer: "local".into(),
        };
        // Sue is on the record once, refused.
        let sink = crate::auth::TrailSink(Some(trail.clone()));
        audited_as(&admin, &principal("sue", &[]), &AdminCmd::ShowRoles, &sink).expect_err("sue may not list roles");
        let id = requested(&as_principal(&admin, &principal("sec", &["security_admin"]), &erase).expect("requested"));
        // From here the catalogue's namespace is not served, and no row of it
        // is written.
        let declared = Arc::clone(&*served.load());
        served.store(Arc::new(NamespaceRegistry::new()));
        let kept = Kept::default();
        let approve = AdminCmd::ApproveRequest { id: id.clone() };
        let sam = principal("sam", &["security_admin"]);
        let failed = audited_as(&admin, &sam, &approve, &kept).expect_err("the request's row could not be deleted");
        assert!(
            failed.message.contains("carried out") && failed.message.contains(&id) && failed.message.contains("still listed"),
            "the refusal does not say that the erasure ran and its request is still listed: {}",
            failed.message
        );
        let executed = privileged(&kept, "approved, executed");
        assert!(
            !executed.is_empty() && executed.iter().all(|t| t.starts_with("ERASE SUBJECT:")),
            "the erasure that ran is not recorded as run, or its record names more than the operation: {executed:?}"
        );
        let recorded = kept.taken();
        assert!(!format!("{recorded:?}").contains("sue"), "a record names the subject: {recorded:?}");
        // Approved again once the catalogue takes writes, the request is
        // settled, and nothing is erased again.
        served.store(declared);
        let done = audited_as(&admin, &sam, &approve, &kept).unwrap_or_else(|r| panic!("approved: {}", r.message));
        assert_eq!(
            done.rows,
            vec![vec![text(id.as_str()), text("executed")]],
            "approved again, the erasure that ran erased again: {done:?}"
        );
        assert!(keys(&store, Kind::ADMIN_REQUEST).is_empty(), "the request's row is still in the catalogue");
        assert!(!format!("{:?}", kept.taken()).contains("sue"), "a record names the erased subject");
        // The first approval unlinked sue's one pseudonym: erased again at
        // once, nothing is left of her to unlink.
        let alone = serving_alone(&store);
        alone.set_trail(trail.clone());
        let again = audited_as(&alone, &principal("sec", &["security_admin"]), &erase, &sink).expect("erased at once");
        assert_eq!(again.rows, vec![vec![Value::Int(0)]], "the approval whose request could not be deleted erased nothing");
        drop(sink);
        drop(admin);
        trail.stop(std::time::Duration::from_secs(10));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An erasure is refused by name while a legal hold keeps records that
    /// name its subject: the hold preserves them for a legal claim, and the
    /// erasure would take from them whom they are about, which GDPR Art.
    /// 17(3)(e) lets wait. Refused run at once and asked for, and its
    /// approval refused too, the request left pending; a hold on a realm
    /// whose records do not name the subject holds nothing back, but one
    /// that acts under the server's own pseudonyms may be named in any
    /// realm's records, and any hold holds it back; and once the hold is
    /// released the erasure runs, and the approval goes through. The hold is
    /// placed by one executor and the erasures asked of another, which
    /// learns of it from the trail alone.
    #[test]
    fn an_erasure_is_refused_while_a_legal_hold_keeps_its_subjects_records() {
        let (dir, trail) = holding_trail("erase-held");
        let store = sealed_store();
        let paired = open(&store).expect("open").admin;
        paired.set_trail(trail.clone());
        let alone = serving_alone(&store);
        alone.set_trail(trail.clone());
        let (sec, sue) = (principal("sec", &["security_admin"]), principal("sue", &["security_admin"]));
        let erase = |subject: &str| AdminCmd::EraseSubject {
            subject: subject.into(),
            issuer: "local".into(),
        };
        let sink = crate::auth::TrailSink(Some(trail.clone()));
        // Bob and carl are on the record under realm 0, refused a listing,
        // and act under its pseudonyms; dave, of realm 9, under realm 9
        // alone, refused a hold on it.
        for who in ["bob", "carl"] {
            audited_as(&alone, &principal(who, &[]), &AdminCmd::ShowRoles, &sink).expect_err("may not list roles");
        }
        audited_as(&alone, &principal_of("dave", &[9], &[]), &AdminCmd::SetLegalHold { realm: 9 }, &sink)
            .expect_err("may not place a hold");
        // Carl's erasure is asked for before the hold.
        let approve = AdminCmd::ApproveRequest {
            id: requested(&as_principal(&paired, &sec, &erase("carl")).expect("requested")),
        };
        audited_as(&alone, &sec, &AdminCmd::SetLegalHold { realm: 0 }, &sink).expect("realm 0 held");

        let held = |what: &str, answered: Result<QueryResult, AdminRefusal>| match answered {
            Ok(r) => panic!("{what} ran while a legal hold keeps its subject's records: {:?}", r.rows),
            Err(e) => assert!(
                e.message.contains("legal hold") && e.message.contains("realm 0"),
                "{what} is not refused naming the hold: {}",
                e.message
            ),
        };
        held("an erasure run at once", audited_as(&alone, &sec, &erase("bob"), &sink));
        held("an erasure asked for", as_principal(&paired, &sec, &erase("bob")));
        held("an approved erasure", as_principal(&paired, &sue, &approve));
        let pending = || paired.requests.lock().unwrap_or_else(|e| e.into_inner()).len();
        assert_eq!(pending(), 1, "an approval refused for a hold used its request up, or a refused erasure made one");
        // Dave's records are realm 9's, which no hold keeps.
        let dave = audited_as(&alone, &sec, &erase("dave"), &sink).expect("dave erased");
        assert_eq!(dave.rows, vec![vec![Value::Int(1)]], "dave's one pseudonym");

        // Released, the hold holds nothing back — but a hold on any realm
        // holds back one who acts under the server's own pseudonyms.
        audited_as(&alone, &sec, &AdminCmd::ReleaseLegalHold { realm: 0 }, &sink).expect("released at once");
        audited_as(&alone, &sec, &AdminCmd::SetLegalHold { realm: 4 }, &sink).expect("realm 4 held");
        let anywhere = audited_as(&alone, &sec, &erase("bob"), &sink).expect_err("bob may be named in realm 4's records");
        assert!(anywhere.message.contains("legal hold on realm 4"), "{}", anywhere.message);
        audited_as(&alone, &sec, &AdminCmd::ReleaseLegalHold { realm: 4 }, &sink).expect("released at once");
        let bob = audited_as(&alone, &sec, &erase("bob"), &sink).expect("bob erased");
        assert_eq!(bob.rows, vec![vec![Value::Int(1)]], "bob's one pseudonym");
        let carl = as_principal(&paired, &sue, &approve).unwrap_or_else(|r| panic!("carl's erasure: {}", r.message));
        assert_eq!(carl.rows[0].get(2), Some(&Value::Int(1)), "carl's one pseudonym: {:?}", carl.rows);
        assert_eq!(pending(), 0);
        drop(sink);
        trail.stop(std::time::Duration::from_secs(10));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A statement naming another tenant's realm is filed under that realm
    /// (remediation plan M32), refused or not — but it is charged to the
    /// share of the trail its own session takes (M28). So a tenant whose
    /// principals flood refusals naming realm 2 fills realm 1's share, its
    /// own, and realm 2's administrator still has every record of its own
    /// taken. Run against a real trail, stalled, so what is taken stays
    /// taken and the shares fill.
    #[test]
    fn denied_statements_naming_another_realm_do_not_use_its_audit_quota() {
        use engram_bolt::AuditShare;
        let dir = std::env::temp_dir().join(format!("engram-admin-m28-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for d in ["conf", "audit", "beacons"] {
            std::fs::create_dir_all(dir.join(d)).expect("dir");
        }
        let lit = |rel: &str| format!("'{}'", dir.join(rel).display());
        let sec = crate::config::SecurityConfig::parse(&format!(
            "[keys]\nkeystore = {}\nunlock_file = {}\n\n[audit]\ndir = {}\nbeacons = {}\nqueue = 16\n",
            lit("conf/keystore"),
            lit("conf/unlock"),
            lit("audit"),
            lit("beacons/beacons"),
        ))
        .expect("the test configuration parses");
        let place = sec.audit_place().expect("the trail has a place");
        let ring = crate::audit::open_ring(sec.keys.as_ref().expect("keys"), None).expect("the keystore");
        let boot = crate::audit::BootReport {
            source: "test".into(),
            digest: sec.digest(),
            weakened: Vec::new(),
        };
        let trail = crate::audit::start(&sec.audit, &place, ring, boot).expect("the trail");
        let sink = crate::auth::TrailSink(Some(trail.clone()));
        let admin = open(&sealed_store()).expect("open").admin;
        let on_realm_2 = AdminCmd::RotateKeys { realm: 2 };
        {
            let _stalled = trail.pause();
            let _servers_bound = crate::audit::TrailWait::servers();
            // Realm 1's principals, none of them holding a right, each refused
            // on realm 2 — distinct principals, so none is counted into
            // another's record and every refusal is a record of its own.
            let mut spent = None;
            for i in 0..64 {
                let m = principal_of(&format!("m{i}"), &[1], &[]);
                let refused = charged_as(&admin, &m, &on_realm_2, &sink, AuditShare::Realm(Realm(1)))
                    .expect_err("a principal with no right rotated realm 2's keys");
                if refused.code == engram_bolt::AUDIT_UNAVAILABLE {
                    spent = Some(i);
                    break;
                }
                assert_eq!(refused.code, "Neo.ClientError.Security.Forbidden", "{}", refused.message);
            }
            let spent = spent.expect("sixty-four refusals on a stalled trail of sixteen were all taken");
            assert!(spent >= 1, "realm 1's first refusal was refused");
            // Realm 2's own refusal is taken: realm 1 spent its own share,
            // never realm 2's, though everything it did is filed under realm 2.
            let t2 = principal_of("t2", &[2], &[]);
            let own = charged_as(&admin, &t2, &on_realm_2, &sink, AuditShare::Realm(Realm(2)))
                .expect_err("a principal with no right rotated realm 2's keys");
            assert_eq!(
                own.code, "Neo.ClientError.Security.Forbidden",
                "realm 2's own record was refused after realm 1's {spent} refusals naming realm 2: \
                 they used up realm 2's share of the trail ({})",
                own.message
            );
            assert!(trail.available(), "realm 1's refusals made the trail refuse every tenant");
        }
        drop(sink);
        trail.close();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A sink that counts how it was asked to take each record: waited on
    /// by the statement until durable, or handed to the reply to wait on.
    #[derive(Default)]
    struct Taken {
        durable: std::sync::atomic::AtomicUsize,
        for_reply: std::sync::atomic::AtomicUsize,
    }

    impl engram_bolt::AuditSink for Taken {
        fn record(
            &self,
            _: u64,
            _: Realm,
            _: Option<&engram_authz::Principal>,
            _: AuditEvent,
        ) -> Result<Option<engram_bolt::AuditTicket>, engram_bolt::AuditRefused> {
            self.for_reply.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(None)
        }

        fn record_durable(
            &self,
            _: u64,
            _: Realm,
            _: Option<&engram_authz::Principal>,
            _: AuditEvent,
        ) -> Result<(), engram_bolt::AuditRefused> {
            self.durable.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
    }

    /// A listing changes nothing, so its record is the reply's to wait on,
    /// as a read's is: the statement does not hold the engine worker on the
    /// trail's fsync, which would stall every session pinned to that worker
    /// for as long as a flood of listings kept it waiting. The record is
    /// still taken, before anything is listed.
    #[test]
    fn a_listing_is_on_the_record_for_its_reply_and_parks_no_worker_on_the_fsync() {
        use std::sync::atomic::Ordering;
        let admin = open(&sealed_store()).expect("open").admin;
        let sec = principal("sec", &["security_admin"]);
        for cmd in [
            AdminCmd::ShowNamespaces,
            AdminCmd::ShowRoles,
            AdminCmd::ShowPrivileges {
                on: None,
                role: None,
                user: None,
            },
            AdminCmd::ShowRequests,
            AdminCmd::ShowEncrypted { graph: None },
        ] {
            let taken = Taken::default();
            audited_as(&admin, &sec, &cmd, &taken).unwrap_or_else(|r| panic!("{cmd:?}: {}", r.message));
            assert_eq!(
                taken.durable.load(Ordering::SeqCst),
                0,
                "{cmd:?} held the worker until its record was durable, though no change follows it"
            );
            assert_eq!(taken.for_reply.load(Ordering::SeqCst), 1, "{cmd:?} is not on the record");
        }
        // A change still waits for its record.
        let taken = Taken::default();
        audited_as(
            &admin,
            &sec,
            &AdminCmd::CreateRole {
                name: "analysts".into(),
                realm: None,
                if_not_exists: false,
            },
            &taken,
        )
        .expect("a role");
        assert_eq!(taken.durable.load(Ordering::SeqCst), 1, "a change did not wait for its record");
    }

    /// `SHOW ENCRYPTED PROPERTIES` is refused by name to a session with no
    /// right over any graph's schema and no server-wide review — as the
    /// other listings are — rather than answered with an empty listing. A
    /// session with the right over one realm's schema is still answered.
    #[test]
    fn the_encrypted_properties_are_refused_by_name_to_a_session_with_no_right_to_list_any() {
        let admin = open(&sealed_store()).expect("open").admin;
        let alice = principal_of("alice", &[7], &[]);
        let taken = Taken::default();
        let refused = audited_as(&admin, &alice, &AdminCmd::ShowEncrypted { graph: None }, &taken)
            .expect_err("a session with no right over any graph was answered");
        assert_eq!(refused.code, "Neo.ClientError.Security.Forbidden", "{}", refused.message);
        assert!(refused.message.contains("encrypted properties"), "{}", refused.message);
        assert_eq!(taken.for_reply.load(std::sync::atomic::Ordering::SeqCst), 1, "the refusal is not on the record");
        let tad = principal_of("tad", &[7], &["tenant_admin:7"]);
        as_principal(&admin, &tad, &AdminCmd::ShowEncrypted { graph: None }).expect("realm 7's administrator lists");
    }

    /// Two approvals of one request arriving together: one runs it, and the
    /// other is told it is no longer pending — never both. The shred is
    /// slowed at its last step, so each approval is still at work while the
    /// other checks the request.
    #[test]
    fn a_request_approved_twice_at_once_runs_once() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let store = sealed_store();
        store.at_rest().expect("sealed").ring().provision(Realm(7), 1_000).expect("realm 7's key");
        let (reg, cap) = catalogue();
        let shreds = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&shreds);
        let loaded = Administration::open(
            store,
            reg,
            cap,
            PolicySnapshot::new(),
            AdminOptions {
                request_window_ms: 60_000,
                clock: tests_boot,
                ..AdminOptions::default()
            },
            Box::new(move |_| {
                counted.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(std::time::Duration::from_millis(300));
            }),
        )
        .expect("open");
        let admin = loaded.admin;
        let asked = as_principal(&admin, &principal("kate", &["key_admin"]), &AdminCmd::DestroyKeys { realm: 7 })
            .expect("a request");
        let Value::Str(id) = asked.rows[0][0].clone() else {
            panic!("a request id: {:?}", asked.rows);
        };
        let barrier = std::sync::Barrier::new(2);
        let answers: Vec<Result<QueryResult, AdminRefusal>> = std::thread::scope(|s| {
            let approvals: Vec<_> = ["omar", "olga"]
                .into_iter()
                .map(|who| {
                    let (admin, barrier, id) = (&admin, &barrier, id.clone());
                    s.spawn(move || {
                        let p = principal(who, &["key_admin"]);
                        barrier.wait();
                        as_principal(admin, &p, &AdminCmd::ApproveRequest { id })
                    })
                })
                .collect();
            approvals.into_iter().map(|h| h.join().expect("an approval")).collect()
        });
        let ran = answers.iter().filter(|a| a.is_ok()).count();
        assert_eq!(ran, 1, "one approval runs the request: {answers:?}");
        assert_eq!(shreds.load(Ordering::SeqCst), 1, "the realm was shredded once");
        let refused = answers.iter().find_map(|a| a.as_ref().err()).expect("the other is refused");
        assert_eq!(refused.code, "Neo.ClientError.Statement.SemanticError");
        assert!(refused.message.contains("no request"), "{}", refused.message);
    }

    /// [`stated_as`] at `now_ms`, not at the tests' 2,000 ms: a statement
    /// made later, with nothing audited.
    fn at_ms(admin: &Administration, p: &engram_authz::Principal, cmd: &AdminCmd, now_ms: u64) -> Result<QueryResult, AdminRefusal> {
        let policy = engram_authz::SessionPolicy::compile(p, &admin.policy().load(), now_ms).expect("a policy");
        let mut tickets = Vec::new();
        let caller = engram_bolt::AdminCaller {
            connection: 1,
            principal: p,
            policy: &policy,
            now_ms,
            tls: false,
            loopback: true,
            statement: [0; 32],
            realm: SYSTEM_REALM,
            share: engram_bolt::AuditShare::Realm(SYSTEM_REALM),
        };
        let mut cx = AdminContext::new(caller, &engram_bolt::NoAudit, &mut tickets);
        admin.execute(&mut cx, cmd)
    }

    /// A request that lapses unapproved leaves the security catalogue: at
    /// the next start, and when a new request is made, in the commit that
    /// writes it. Listed by nobody and approvable by nobody, it stayed for
    /// good, and the catalogue grew by every request nobody approved. A
    /// request still waiting stays.
    #[test]
    fn a_lapsed_request_is_removed_from_the_catalogue() {
        let store = sealed_store();
        let request = |id: &str, expires_ms: u64| {
            CatalogueRow::Request(PendingRequest {
                id: id.into(),
                op: RequestOp::BindOrg {
                    issuer: "https://idp.example".into(),
                    org: id.into(),
                    realm: Realm(7),
                },
                requester: ("local".into(), "sec".into()),
                created_ms: 0,
                expires_ms,
            })
        };
        // One that lapsed before the start the tests make at 1,000 ms, and
        // one still waiting then.
        let (lapsed, waiting) = (request("r-lapsed", 500), request("r-waiting", 1_000_000));
        plant(&store, &[(&lapsed, sealed_key(&store, &lapsed)), (&waiting, sealed_key(&store, &waiting))]);
        let rows = || keys(&store, Kind::ADMIN_REQUEST).len();
        assert_eq!(rows(), 2, "the control: both are in the catalogue");
        let admin = open(&store).expect("open").admin;
        let pending = |admin: &Administration| -> Vec<String> {
            admin.requests.lock().unwrap_or_else(|e| e.into_inner()).keys().cloned().collect()
        };
        assert_eq!(rows(), 1, "the start kept a request that lapsed unapproved in the catalogue");
        assert_eq!(pending(&admin), vec!["r-waiting".to_string()]);

        // Made at 2,000 ms, it lapses at 62,000 ms, the minute's window the
        // tests open the catalogue with; the next request, made after that,
        // takes it out.
        let sec = principal("sec", &["security_admin"]);
        let bind = |org: &str| AdminCmd::BindOrg {
            org: org.into(),
            issuer: Some("https://idp.example".into()),
            realm: 7,
        };
        let first = pending_id(&at_ms(&admin, &sec, &bind("acme"), 2_000).expect("requested"));
        assert_eq!(rows(), 2);
        let second = pending_id(&at_ms(&admin, &sec, &bind("globex"), 70_000).expect("requested"));
        assert_eq!(rows(), 2, "a request made after another lapsed left the lapsed one in the catalogue");
        let now = pending(&admin);
        assert!(!now.contains(&first) && now.contains(&second) && now.contains(&"r-waiting".to_string()), "{now:?}");
        let reopened = open(&store).expect("reopen").admin;
        assert!(!pending(&reopened).contains(&first), "a restart found the lapsed request again");
    }

    /// Where an approved request's operation has run, the security
    /// catalogue takes no write until the test lets it again: what deleting
    /// the request's row meets when the catalogue fails just then. Returns
    /// the registry to put back.
    fn the_catalogue_fails_once_carried_out(admin: &Administration) -> Arc<NamespaceRegistry> {
        let served = Arc::clone(&admin.registry);
        let declared = Arc::clone(&*served.load());
        admin.arm_for_test("approve: carried out, its request not yet deleted", move || {
            served.store(Arc::new(NamespaceRegistry::new()))
        });
        declared
    }

    /// An approved request whose operation ran and whose row could not then
    /// be deleted is not run again by its next approval, which deletes its
    /// row and settles it; and an approval that finds the operation's effect
    /// in place — after a restart, which no longer knows the operation ran —
    /// settles it too. Run again, `DROP COLUMN KEY` met no key and failed
    /// until the request expired; `BIND ORG`, approved again after a later
    /// `UNBIND ORG`, bound the organisation again on no second decision.
    #[test]
    fn a_request_whose_operation_ran_is_settled_by_its_next_approval_and_not_run_again() {
        const ISSUER: &str = "https://idp.example";
        let store = sealed_store();
        let (admin, _graph) = serving(&store, 4);
        let (sam, sue, omar) = (principal("sam", &["security_admin"]), principal("sue", &["security_admin"]), principal("omar", &["key_admin"]));
        let bound = |admin: &Administration| admin.policy().load().org_realm(ISSUER, "acme");

        // A BIND ORG approved once binds once.
        let bind = AdminCmd::BindOrg {
            org: "acme".into(),
            issuer: Some(ISSUER.into()),
            realm: 7,
        };
        let approve = AdminCmd::ApproveRequest {
            id: pending_id(&as_principal(&admin, &sam, &bind).expect("requested")),
        };
        let declared = the_catalogue_fails_once_carried_out(&admin);
        let first = as_principal(&admin, &sue, &approve).map(|r| r.rows);
        admin.registry.store(declared);
        assert_eq!(bound(&admin), Some(Realm(7)), "the control: the organisation was bound: {first:?}");
        as_principal(&admin, &sam, &AdminCmd::UnbindOrg { org: "acme".into(), issuer: Some(ISSUER.into()) })
            .unwrap_or_else(|r| panic!("unbound: {}", r.message));
        let again = as_principal(&admin, &sue, &approve).map(|r| r.rows);
        assert_eq!(bound(&admin), None, "a BIND ORG approved again after a later UNBIND ORG bound it again: {again:?}");
        assert!(admin.requests.lock().unwrap_or_else(|e| e.into_inner()).is_empty(), "the request is still pending");

        // A DROP COLUMN KEY whose row could not be deleted.
        by_tad(&admin, "CREATE COLUMN KEY hr ON GRAPH 7/1");
        let id = pending_id(&as_principal(&admin, &principal("kate", &["key_admin"]), &drop_key("hr")).expect("requested"));
        let approve = AdminCmd::ApproveRequest { id: id.clone() };
        let declared = the_catalogue_fails_once_carried_out(&admin);
        let listed = as_principal(&admin, &omar, &approve).expect_err("its row could not be deleted");
        admin.registry.store(declared);
        assert!(listed.message.contains("carried out") && listed.message.contains(&id), "{}", listed.message);
        let settled = as_principal(&admin, &omar, &approve).unwrap_or_else(|r| panic!("approved again: {}", r.message));
        assert_eq!(settled.rows[0][1], text("executed"), "{:?}", settled.rows);
        assert!(keys(&store, Kind::ADMIN_REQUEST).is_empty(), "the request's row is still in the catalogue");

        // And after a restart, which does not know the drop ran.
        by_tad(&admin, "CREATE COLUMN KEY hr2 ON GRAPH 7/1");
        let id = pending_id(&as_principal(&admin, &principal("kate", &["key_admin"]), &drop_key("hr2")).expect("requested"));
        let approve = AdminCmd::ApproveRequest { id: id.clone() };
        let declared = the_catalogue_fails_once_carried_out(&admin);
        as_principal(&admin, &omar, &approve).expect_err("its row could not be deleted");
        admin.registry.store(declared);
        drop(admin);
        let (restarted, _graph, _said) = restarted(&store);
        let settled = as_principal(&restarted, &omar, &approve)
            .unwrap_or_else(|r| panic!("approved after a restart: {}", r.message));
        assert_eq!(settled.rows[0][1], text("executed"), "{:?}", settled.rows);
        assert!(keys(&store, Kind::ADMIN_REQUEST).is_empty(), "the request's row is still in the catalogue");
    }

    /// A `DROP COLUMN KEY` carried out, whose row could not then be deleted,
    /// destroys no key made again under its name: the `CREATE COLUMN KEY`
    /// that makes it withdraws the request, on the record and in its own
    /// write, as `SET LEGAL HOLD` withdraws a release. Left listed, the
    /// request was approved after a restart — which no longer knew that the
    /// drop ran, and found a key of the name — and destroyed the new key and
    /// shredded what it encrypted, on no decision about that key.
    #[test]
    fn a_drop_column_key_that_ran_destroys_no_key_made_again_under_its_name() {
        let store = sealed_store();
        let (admin, _graph) = serving(&store, 20);
        let (kate, omar) = (principal("kate", &["key_admin"]), principal("omar", &["key_admin"]));
        by_tad(&admin, "CREATE COLUMN KEY hr ON GRAPH 7/1");
        let id = pending_id(&as_principal(&admin, &kate, &drop_key("hr")).expect("requested"));
        let approve = AdminCmd::ApproveRequest { id: id.clone() };
        let declared = the_catalogue_fails_once_carried_out(&admin);
        as_principal(&admin, &omar, &approve).expect_err("its row could not be deleted");
        admin.registry.store(declared);
        assert!(hr_generations(&admin).is_empty(), "the control: the drop ran");

        // The name made again, and salary encrypted under the new key.
        let kept = Kept::default();
        audited_as(&admin, &tad(), &statement("CREATE COLUMN KEY hr ON GRAPH 7/1"), &kept)
            .unwrap_or_else(|r| panic!("made again: {}", r.message));
        by_tad(&admin, "ALTER PROPERTY salary ON GRAPH 7/1 ENCRYPT WITH KEY hr");
        let made = hr_generations(&admin);
        assert_eq!(made.len(), 1, "the control: the key made again");
        drop(admin);
        let (restarted, graph, said) = restarted(&store);
        let again = as_principal(&restarted, &omar, &approve).map(|r| r.rows).map_err(|r| r.message);
        assert_eq!(
            hr_generations(&restarted),
            made,
            "a DROP COLUMN KEY that ran, approved after a restart, took the key made again under its name: {again:?} {said:?}"
        );
        assert!(!destroyed(&store, made[0]), "the key made again was destroyed: {again:?}");
        assert_eq!(
            salary_row(&restarted).map(|c| c.state),
            Some(engram_authz::ColumnPhase::Active),
            "what the key made again encrypts was shredded: {again:?}"
        );
        assert_eq!(salaries_read(&graph, &["salary"]), written(20), "{again:?}");
        let refused = again.expect_err("the request was withdrawn");
        assert!(refused.contains(&format!("no request {id:?} is pending")), "{refused}");
        assert!(keys(&store, Kind::ADMIN_REQUEST).is_empty(), "the request's row is still in the catalogue");
        assert_eq!(
            privileged(&kept, "withdraw DROP COLUMN KEY"),
            vec!["DROP COLUMN KEY hr ON GRAPH 7/1 CASCADE".to_string()],
            "the withdrawal is not on the record"
        );
    }

    /// A `DECRYPT FORCE` carried out, whose row could not then be deleted,
    /// returns no column encrypted again to plaintext: the `ENCRYPT` that
    /// encrypts the property afresh withdraws the request, on the record and
    /// in its own write. Left listed, the request was approved after a
    /// restart — which found the property encrypted — and decrypted the new
    /// column, on no decision about it.
    #[test]
    fn a_decrypt_force_that_ran_returns_no_property_encrypted_again_to_plaintext() {
        let store = sealed_store();
        let (admin, _graph) = serving(&store, 20);
        salary_under_hr(&admin, false);
        let id = pending_id(&by_tad(&admin, "ALTER PROPERTY salary ON GRAPH 7/1 DECRYPT FORCE"));
        let approve = AdminCmd::ApproveRequest { id: id.clone() };
        let declared = the_catalogue_fails_once_carried_out(&admin);
        approved_by_omar(&admin, &id).expect_err("its row could not be deleted");
        admin.registry.store(declared);
        assert_eq!(salary_row(&admin), None, "the control: the decrypt ran");

        // Encrypted again.
        let kept = Kept::default();
        audited_as(&admin, &tad(), &statement("ALTER PROPERTY salary ON GRAPH 7/1 ENCRYPT WITH KEY hr"), &kept)
            .unwrap_or_else(|r| panic!("encrypted again: {}", r.message));
        drop(admin);
        let (restarted, graph, said) = restarted(&store);
        let again = as_principal(&restarted, &principal("omar", &["key_admin"]), &approve)
            .map(|r| r.rows)
            .map_err(|r| r.message);
        assert_eq!(
            salary_row(&restarted).map(|c| c.state),
            Some(engram_authz::ColumnPhase::Active),
            "a DECRYPT FORCE that ran, approved after a restart, returned the property encrypted again to plaintext: \
             {again:?} {said:?}"
        );
        assert!(
            read_as(&graph, &[], &[], "MATCH (n:P) RETURN n.salary").is_err(),
            "a session without DECRYPT reads the salaries: {again:?}"
        );
        assert_eq!(salaries_read(&graph, &["salary"]), written(20), "{again:?}");
        let refused = again.expect_err("the request was withdrawn");
        assert!(refused.contains(&format!("no request {id:?} is pending")), "{refused}");
        assert!(keys(&store, Kind::ADMIN_REQUEST).is_empty(), "the request's row is still in the catalogue");
        assert_eq!(
            privileged(&kept, "withdraw DECRYPT FORCE"),
            vec!["ALTER PROPERTY salary ON GRAPH 7/1 DECRYPT FORCE".to_string()],
            "the withdrawal is not on the record"
        );
    }

    /// An approved `ROTATE COLUMN KEY … RESEAL` is settled in the write that
    /// records the reseal, so a catalogue that takes no write after it leaves
    /// no request to approve again. Listed, the request was approved again
    /// after a restart — which did not know the reseal had run, and finished
    /// it — and resealed the key a second time, destroying the generation
    /// the first reseal made, on no second decision.
    #[test]
    fn a_reseal_that_ran_is_not_run_again_after_a_restart() {
        let store = sealed_store();
        let (admin, _graph) = serving(&store, 20);
        salary_under_hr(&admin, false);
        let id = reseal_asked(&admin);
        let declared = the_catalogue_fails_once_carried_out(&admin);
        let first = approved_by_omar(&admin, &id).map(|r| r.rows).map_err(|r| r.message);
        admin.registry.store(declared);
        drop(admin);
        let (restarted, graph, said) = restarted(&store);
        let resealed = hr_generations(&restarted);
        assert_eq!(resealed.len(), 1, "the control: the reseal finished at the start: {first:?} {said:?}");
        let again = approved_by_omar(&restarted, &id).map(|r| r.rows).map_err(|r| r.message);
        assert_eq!(
            hr_generations(&restarted),
            resealed,
            "a reseal that ran, approved again after a restart, resealed the key again: {first:?} {again:?}"
        );
        assert!(!destroyed(&store, resealed[0]), "the generation the reseal made was destroyed: {again:?}");
        assert_eq!(salaries_read(&graph, &["salary"]), written(20), "{again:?}");
        let refused = again.expect_err("the request was settled");
        assert!(refused.contains(&format!("no request {id:?} is pending")), "{refused}");
        assert!(keys(&store, Kind::ADMIN_REQUEST).is_empty(), "the request's row is still in the catalogue");
    }

    /// Realm 7's key provisioned on `store`'s ring, and `names` registered
    /// on it as customer-held keys, each as [`customer`] makes it.
    fn custodied(store: &Store, names: &[(&str, u8)]) -> Arc<engram_crypto::KeyRing> {
        let ring = Arc::clone(store.at_rest().expect("sealed").ring());
        ring.provision(Realm(7), 1_000).expect("realm 7's key");
        for (name, seed) in names {
            ring.register(customer(name, *seed));
        }
        ring
    }

    /// [`declaring`], with dual control off: a change of a realm's keys runs
    /// on one key administrator's word.
    fn declaring_alone(store: &Store, declared: &[(&str, u32)]) -> Arc<Administration> {
        let (reg, cap) = catalogue();
        Administration::open(
            store.clone(),
            reg,
            cap,
            PolicySnapshot::new(),
            AdminOptions {
                dual_control: false,
                request_window_ms: 60_000,
                tenant_keys: declared.iter().map(|(n, r)| (n.to_string(), Realm(*r))).collect(),
                clock: tests_boot,
                ..AdminOptions::default()
            },
            Box::new(|_| {}),
        )
        .expect("open")
        .admin
    }

    /// An `UNBIND REALM … KEYS` carried out, whose row could not then be
    /// deleted, does not take the realm off its tenant's key again once a
    /// later `BIND` has put it back under it: the `BIND`, run at once from the
    /// server's keys, withdraws the request first, on the record. Left
    /// listed, the request was approved after a restart — which no longer
    /// knew that the unbind ran — and unbound the realm again, ending its
    /// tenant's power over its keys on no decision about the binding made
    /// since. Key custody is the key table's, not the catalogue's, so the
    /// unbind cannot delete its request in its own write.
    #[test]
    fn an_unbind_realm_keys_that_ran_does_not_unbind_a_realm_bound_again_since() {
        let store = sealed_store();
        let ring = custodied(&store, &[("acme", 3)]);
        let (kate, omar) = (principal("kate", &["key_admin"]), principal("omar", &["key_admin"]));
        let bind = AdminCmd::BindRealmKeys {
            realm: 7,
            custodian: "acme".into(),
        };
        let admin = declaring(&store, &[("acme", 7)]);
        as_principal(&admin, &kate, &bind).unwrap_or_else(|r| panic!("bound at once: {}", r.message));
        let id = requested(&as_principal(&admin, &kate, &AdminCmd::UnbindRealmKeys { realm: 7 }).expect("requested"));
        let approve = AdminCmd::ApproveRequest { id: id.clone() };
        let declared = the_catalogue_fails_once_carried_out(&admin);
        as_principal(&admin, &omar, &approve).expect_err("its row could not be deleted");
        admin.registry.store(declared);
        assert!(!ring.custodian_name(Realm(7)).starts_with("bao:"), "the control: the unbind ran");
        drop(admin);

        // After a restart, which does not know the unbind ran, the realm is
        // put under its tenant's key again.
        let restarted = declaring(&store, &[("acme", 7)]);
        let kept = Kept::default();
        audited_as(&restarted, &kate, &bind, &kept).unwrap_or_else(|r| panic!("bound again: {}", r.message));
        let again = as_principal(&restarted, &omar, &approve).map(|r| r.rows).map_err(|r| r.message);
        assert_eq!(
            ring.custodian_name(Realm(7)),
            "bao:acme",
            "an UNBIND REALM 7 KEYS that ran, approved after a restart, took the realm off the key a later BIND put it \
             under: {again:?}"
        );
        let refused = again.expect_err("the request was withdrawn");
        assert!(refused.contains(&format!("no request {id:?} is pending")), "{refused}");
        assert!(keys(&store, Kind::ADMIN_REQUEST).is_empty(), "the request's row is still in the catalogue");
        assert_eq!(
            privileged(&kept, "withdraw UNBIND REALM KEYS"),
            vec!["UNBIND REALM 7 KEYS".to_string()],
            "the withdrawal is not on the record"
        );
    }

    /// A change of who holds a realm's keys carried out, whose row could not
    /// then be deleted, is settled by its approval after a restart, which no
    /// longer knows that it ran, without running it again: the realm is on
    /// the keys it was to move to. On the record as carried out already.
    #[test]
    fn a_change_of_a_realms_keys_that_ran_is_settled_by_its_approval_after_a_restart() {
        let store = sealed_store();
        let ring = custodied(&store, &[("acme", 3), ("acme-next", 4)]);
        let both = [("acme", 7), ("acme-next", 7)];
        let (kate, omar) = (principal("kate", &["key_admin"]), principal("omar", &["key_admin"]));
        let bind = |to: &str| AdminCmd::BindRealmKeys {
            realm: 7,
            custodian: to.into(),
        };
        let admin = declaring(&store, &both);
        as_principal(&admin, &kate, &bind("acme")).unwrap_or_else(|r| panic!("bound at once: {}", r.message));
        drop(admin);
        for (cmd, on) in [
            (bind("acme-next"), "bao:acme-next"),
            (AdminCmd::UnbindRealmKeys { realm: 7 }, "keystore"),
        ] {
            let admin = declaring(&store, &both);
            let id = requested(&as_principal(&admin, &kate, &cmd).expect("requested"));
            let approve = AdminCmd::ApproveRequest { id: id.clone() };
            let declared = the_catalogue_fails_once_carried_out(&admin);
            as_principal(&admin, &omar, &approve).expect_err("its row could not be deleted");
            admin.registry.store(declared);
            assert_eq!(ring.custodian_name(Realm(7)), on, "the control: {cmd:?} ran");
            drop(admin);
            let restarted = declaring(&store, &both);
            let kept = Kept::default();
            let settled = audited_as(&restarted, &omar, &approve, &kept)
                .unwrap_or_else(|r| panic!("{cmd:?} approved after a restart: {}", r.message));
            assert_eq!(settled.rows[0][1], text("executed"), "{settled:?}");
            assert_eq!(ring.custodian_name(Realm(7)), on, "{cmd:?}");
            let recorded = kept.taken();
            assert!(
                recorded.iter().all(|e| !matches!(e, AuditEvent::Key { .. })),
                "{cmd:?}, in place, ran again: {recorded:?}"
            );
            assert!(keys(&store, Kind::ADMIN_REQUEST).is_empty(), "the request's row is still in the catalogue");
        }
    }

    /// A `BIND REALM … KEYS` that moved a realm to another of its tenant's
    /// keys, carried out, whose row could not then be deleted, does not move
    /// the realm to that key again once a later change of its keys has moved
    /// it off: the change withdraws the request first, on the record. Left
    /// listed, the request was approved after a restart and moved the realm
    /// back, ending the power over it of the custody chosen since.
    #[test]
    fn a_move_to_another_customer_key_that_ran_does_not_move_a_realm_moved_since() {
        let store = sealed_store();
        let ring = custodied(&store, &[("acme", 3), ("acme-next", 4)]);
        let both = [("acme", 7), ("acme-next", 7)];
        let (kate, omar) = (principal("kate", &["key_admin"]), principal("omar", &["key_admin"]));
        let bind = |to: &str| AdminCmd::BindRealmKeys {
            realm: 7,
            custodian: to.into(),
        };
        let admin = declaring(&store, &both);
        as_principal(&admin, &kate, &bind("acme")).unwrap_or_else(|r| panic!("bound at once: {}", r.message));
        let id = requested(&as_principal(&admin, &kate, &bind("acme-next")).expect("requested"));
        let approve = AdminCmd::ApproveRequest { id: id.clone() };
        let declared = the_catalogue_fails_once_carried_out(&admin);
        as_principal(&admin, &omar, &approve).expect_err("its row could not be deleted");
        admin.registry.store(declared);
        assert_eq!(ring.custodian_name(Realm(7)), "bao:acme-next", "the control: the move ran");
        drop(admin);

        // After a restart with dual control off, the realm is taken back to
        // the server's keys at once; then dual control is on again.
        let alone = declaring_alone(&store, &both);
        let kept = Kept::default();
        audited_as(&alone, &kate, &AdminCmd::UnbindRealmKeys { realm: 7 }, &kept)
            .unwrap_or_else(|r| panic!("unbound at once: {}", r.message));
        drop(alone);
        let restarted = declaring(&store, &both);
        let again = as_principal(&restarted, &omar, &approve).map(|r| r.rows).map_err(|r| r.message);
        assert!(
            !ring.custodian_name(Realm(7)).starts_with("bao:"),
            "a BIND REALM 7 KEYS TO 'acme-next' that ran, approved after a restart, moved the realm to the key a later \
             UNBIND took it off: {again:?}"
        );
        let refused = again.expect_err("the request was withdrawn");
        assert!(refused.contains(&format!("no request {id:?} is pending")), "{refused}");
        assert!(keys(&store, Kind::ADMIN_REQUEST).is_empty(), "the request's row is still in the catalogue");
        assert_eq!(
            privileged(&kept, "withdraw BIND REALM KEYS"),
            vec!["BIND REALM 7 KEYS TO 'acme-next'".to_string()],
            "the withdrawal is not on the record"
        );
    }

    /// A customer-held key whose key manager is slow to answer once: the
    /// first wrap or unwrap the key ring asks of it runs `stall` before it
    /// answers.
    struct Stalling {
        key: Arc<Customer>,
        stall: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    }

    impl Stalling {
        /// Run `stall` at the next wrap or unwrap asked of this key.
        fn arm(&self, stall: impl FnOnce() + Send + 'static) {
            *self.stall.lock().unwrap_or_else(|e| e.into_inner()) = Some(Box::new(stall));
        }

        fn answer(&self) {
            let stall = self.stall.lock().unwrap_or_else(|e| e.into_inner()).take();
            if let Some(stall) = stall {
                stall();
            }
        }
    }

    impl engram_crypto::Custodian for Stalling {
        fn name(&self) -> &str {
            engram_crypto::Custodian::name(&*self.key)
        }
        fn root_epoch(&self) -> u32 {
            engram_crypto::Custodian::root_epoch(&*self.key)
        }
        fn wrap(
            &self,
            id: engram_crypto::KeyId,
            m: &engram_crypto::KeyMaterial,
        ) -> Result<engram_crypto::WrappedKey, engram_crypto::KeyError> {
            self.answer();
            engram_crypto::Custodian::wrap(&*self.key, id, m)
        }
        fn unwrap(
            &self,
            id: engram_crypto::KeyId,
            w: &engram_crypto::WrappedKey,
        ) -> Result<engram_crypto::KeyMaterial, engram_crypto::KeyError> {
            self.answer();
            engram_crypto::Custodian::unwrap(&*self.key, id, w)
        }
    }

    /// What a statement run [`meanwhile`] was answered, or `Err(Timeout)`
    /// while it still waits.
    type AnsweredMeanwhile = Result<Result<(), String>, std::sync::mpsc::RecvTimeoutError>;

    /// The thread a statement run [`meanwhile`] runs on, to join once the
    /// stall is over.
    type RunningMeanwhile = std::thread::JoinHandle<Result<(), String>>;

    /// `cmd`, run by `p` on a thread of its own while `admin`'s key manager
    /// stalls: what it was answered within `wait`, or `Err(Timeout)` while
    /// it still waits — and the thread, to join once the stall is over.
    fn meanwhile(
        admin: &Arc<Administration>,
        p: engram_authz::Principal,
        cmd: AdminCmd,
        wait: std::time::Duration,
    ) -> (AnsweredMeanwhile, RunningMeanwhile) {
        let (tx, rx) = std::sync::mpsc::channel();
        let admin = Arc::clone(admin);
        let running = std::thread::spawn(move || {
            let ran = as_principal(&admin, &p, &cmd).map(|_| ()).map_err(|r| r.message);
            let _ = tx.send(ran.clone());
            ran
        });
        (rx.recv_timeout(wait), running)
    }

    /// A change of who holds a realm's keys — `BIND` or `UNBIND REALM …
    /// KEYS`, run at once or approved — holds up no other tenant's
    /// administration while the customer's key manager answers it. Its
    /// rewrap asks that key manager once for every key of the realm, each
    /// bounded only by its timeout; held under the lock every catalogue
    /// change takes, a key manager slow or hung for one realm held up every
    /// `GRANT`, `CREATE ROLE`, request and settlement on the server. Two
    /// changes of one realm's keys still run one after the other: a `BIND`
    /// landing while an `UNBIND` rewraps waits for it, and then runs.
    #[test]
    fn a_change_of_a_realms_keys_holds_up_no_other_administrative_statement_while_its_key_manager_answers() {
        let store = sealed_store();
        let ring = Arc::clone(store.at_rest().expect("sealed").ring());
        ring.provision(Realm(7), 1_000).expect("realm 7's key");
        let acme = Arc::new(Stalling {
            key: customer("acme", 3),
            stall: Mutex::new(None),
        });
        ring.register(Arc::clone(&acme) as Arc<dyn engram_crypto::Custodian>);
        let kate = principal("kate", &["key_admin"]);
        let sec = principal("sec", &["security_admin"]);
        let bind = AdminCmd::BindRealmKeys {
            realm: 7,
            custodian: "acme".into(),
        };
        let unbind = AdminCmd::UnbindRealmKeys { realm: 7 };
        let quick = std::time::Duration::from_secs(10);
        // What another tenant's administrator was answered while the change
        // waited on the key manager, by the change it waited on, and its
        // thread, joined once the change is over.
        type Answered = (&'static str, String, RunningMeanwhile);
        let during: Arc<Mutex<Vec<Answered>>> = Arc::default();
        let role = |name: &str, realm: u32| statement(&format!("CREATE ROLE {name} FOR REALM {realm}"));
        let stalled_under = |admin: &Arc<Administration>, change: &'static str, name: &'static str, realm: u32| {
            let (admin, sec, seen) = (Arc::clone(admin), sec.clone(), Arc::clone(&during));
            let cmd = role(name, realm);
            acme.arm(move || {
                let (answered, running) = meanwhile(&admin, sec, cmd, quick);
                seen.lock().unwrap_or_else(|e| e.into_inner()).push((change, format!("{answered:?}"), running));
            });
        };

        let alone = declaring_alone(&store, &[("acme", 7)]);
        stalled_under(&alone, "BIND REALM 7 KEYS run at once", "r8", 8);
        as_principal(&alone, &kate, &bind).unwrap_or_else(|r| panic!("bound at once: {}", r.message));
        assert_eq!(ring.custodian_name(Realm(7)), "bao:acme", "the control: the bind ran");
        stalled_under(&alone, "UNBIND REALM 7 KEYS run at once", "r9", 9);
        as_principal(&alone, &kate, &unbind).unwrap_or_else(|r| panic!("unbound at once: {}", r.message));
        assert_eq!(ring.custodian_name(Realm(7)), "keystore", "the control: the unbind ran");
        as_principal(&alone, &kate, &bind).unwrap_or_else(|r| panic!("bound again: {}", r.message));
        drop(alone);

        let paired = declaring(&store, &[("acme", 7)]);
        let id = requested(&as_principal(&paired, &kate, &unbind).expect("requested"));
        stalled_under(&paired, "UNBIND REALM 7 KEYS approved", "r10", 10);
        as_principal(&paired, &principal("omar", &["key_admin"]), &AdminCmd::ApproveRequest { id })
            .unwrap_or_else(|r| panic!("the unbind approved: {}", r.message));
        assert_eq!(ring.custodian_name(Realm(7)), "keystore", "the control: the approved unbind ran");
        let during: Vec<(&str, String)> = std::mem::take(&mut *during.lock().unwrap_or_else(|e| e.into_inner()))
            .into_iter()
            .map(|(change, answered, running)| {
                let _ = running.join();
                (change, answered)
            })
            .collect();
        assert_eq!(during.len(), 3, "a change of the realm's keys asked its key manager nothing: {during:?}");
        for (change, answered) in &during {
            assert_eq!(
                answered, "Ok(Ok(()))",
                "another tenant's CREATE ROLE waited on the key manager of a {change}, or was refused"
            );
        }

        // A BIND of the realm landing while an UNBIND of it rewraps waits
        // for the unbind, then puts the realm under its tenant's key.
        let alone = declaring_alone(&store, &[("acme", 7)]);
        as_principal(&alone, &kate, &bind).unwrap_or_else(|r| panic!("bound: {}", r.message));
        let raced: Arc<Mutex<Option<_>>> = Arc::default();
        let (by, seen) = (Arc::clone(&alone), Arc::clone(&raced));
        let (rebind, k) = (bind.clone(), kate.clone());
        acme.arm(move || {
            let (answered, running) = meanwhile(&by, k, rebind, std::time::Duration::from_millis(500));
            *seen.lock().unwrap_or_else(|e| e.into_inner()) = Some((format!("{answered:?}"), running));
        });
        as_principal(&alone, &kate, &unbind).unwrap_or_else(|r| panic!("unbound: {}", r.message));
        let (answered, running) = raced.lock().unwrap_or_else(|e| e.into_inner()).take().expect("the unbind rewrapped");
        assert!(answered.contains("Timeout"), "a BIND ran while an UNBIND of the realm rewrapped: {answered}");
        assert_eq!(running.join().expect("the bind's thread"), Ok(()), "the BIND that waited");
        assert_eq!(ring.custodian_name(Realm(7)), "bao:acme", "the BIND that waited did not run after the UNBIND");
    }

    /// A change of who holds a realm's keys that cannot withdraw a request
    /// whose move is in place already — the catalogue taking no write — is
    /// refused by name, and changes nothing: it says which statement was
    /// refused and which request it could not withdraw. Its refusal was the
    /// catalogue's alone, which did not say whether the realm's keys had
    /// moved. Nor is it on the audit trail as a change made (L-1929). Once
    /// the catalogue takes writes, the change withdraws the request and runs.
    #[test]
    fn a_change_of_a_realms_keys_that_cannot_withdraw_a_request_in_place_is_refused_by_name_and_changes_nothing() {
        let store = sealed_store();
        let ring = custodied(&store, &[("acme", 3)]);
        let (kate, omar) = (principal("kate", &["key_admin"]), principal("omar", &["key_admin"]));
        let bind = AdminCmd::BindRealmKeys {
            realm: 7,
            custodian: "acme".into(),
        };
        let admin = declaring(&store, &[("acme", 7)]);
        as_principal(&admin, &kate, &bind).unwrap_or_else(|r| panic!("bound at once: {}", r.message));
        let id = requested(&as_principal(&admin, &kate, &AdminCmd::UnbindRealmKeys { realm: 7 }).expect("requested"));
        // The unbind runs, and from then on the catalogue takes no write.
        let declared = the_catalogue_fails_once_carried_out(&admin);
        as_principal(&admin, &omar, &AdminCmd::ApproveRequest { id: id.clone() }).expect_err("its row could not be deleted");
        assert_eq!(ring.custodian_name(Realm(7)), "keystore", "the control: the unbind ran");

        let kept = Kept::default();
        let refused = audited_as(&admin, &kate, &bind, &kept).expect_err("the request in place could not be withdrawn");
        admin.registry.store(declared);
        withdrawal_not_made(&kept, "withdraw UNBIND REALM KEYS", "UNBIND REALM 7 KEYS", refused.code, &id);
        assert_eq!(ring.custodian_name(Realm(7)), "keystore", "a refused BIND moved the realm: {}", refused.message);
        assert!(
            refused.message.contains("BIND REALM 7 KEYS TO 'acme' is refused, and nothing was changed")
                && refused.message.contains(&id),
            "the refusal does not name the statement refused, and the request it could not withdraw: {}",
            refused.message
        );
        // Refused before its record (L-1929): nothing was bound.
        assert_eq!(keyed(&kept, "bind"), Vec::<Realm>::new(), "a refused BIND is on the trail as a key bind");
        as_principal(&admin, &kate, &bind).unwrap_or_else(|r| panic!("bound once the catalogue takes writes: {}", r.message));
        assert_eq!(ring.custodian_name(Realm(7)), "bao:acme");
        assert!(keys(&store, Kind::ADMIN_REQUEST).is_empty(), "the request's row is still in the catalogue");
    }

    /// An approved `ERASE SUBJECT` that ran, and whose request could not then
    /// be taken out of the catalogue, unlinks nothing recorded since when it
    /// is approved again after a restart, which no longer knows that it ran:
    /// the trail records, with the erasure, that it was made for that
    /// request, and the approval asks the trail before it erases, settling
    /// the request without erasing again. The request stays listed until the
    /// erasure has run (L-1706), since an erasure changes the trail and not
    /// the catalogue and cannot take its request out in its own write. Run
    /// again, it unlinked what the subject had been recorded under since, on
    /// no second decision.
    #[test]
    fn an_erase_subject_that_ran_unlinks_nothing_recorded_since_when_approved_after_a_restart() {
        let (dir, trail) = holding_trail("erase-again");
        let store = sealed_store();
        let admin = open(&store).expect("open").admin;
        admin.set_trail(trail.clone());
        let (sec, sue) = (principal("sec", &["security_admin"]), principal("sue", &["security_admin"]));
        let erase = AdminCmd::EraseSubject {
            subject: "bob".into(),
            issuer: "local".into(),
        };
        let sink = crate::auth::TrailSink(Some(trail.clone()));
        let bob_acts = |admin: &Administration, sink: &crate::auth::TrailSink| {
            audited_as(admin, &principal("bob", &[]), &AdminCmd::ShowRoles, sink).expect_err("bob may not list roles");
        };
        bob_acts(&admin, &sink);
        let id = requested(&as_principal(&admin, &sec, &erase).expect("requested"));
        let approve = AdminCmd::ApproveRequest { id: id.clone() };
        let declared = the_catalogue_fails_once_carried_out(&admin);
        let first = as_principal(&admin, &sue, &approve).map(|r| r.rows).map_err(|r| r.message);
        admin.registry.store(declared);
        let listed = first.expect_err("the erasure ran, and its request could not be taken out");
        assert!(listed.contains("carried out") && listed.contains(&id), "{listed}");
        // Bob acts again, under a fresh pseudonym.
        bob_acts(&admin, &sink);
        drop(admin);

        // The server restarts, its trail with it.
        drop(sink);
        trail.stop(std::time::Duration::from_secs(10));
        let trail = trail_in(&dir);
        let sink = crate::auth::TrailSink(Some(trail.clone()));
        let restarted = open(&store).expect("reopen").admin;
        restarted.set_trail(trail.clone());
        let kept = Kept::default();
        let again = audited_as(&restarted, &sue, &approve, &kept)
            .unwrap_or_else(|r| panic!("the erasure that ran, approved after a restart: {}", r.message));
        assert_eq!(
            again.rows,
            vec![vec![text(id.as_str()), text("executed")]],
            "an ERASE SUBJECT that ran, approved after a restart, erased again: {again:?}"
        );
        assert_eq!(privileged(&kept, "approved, carried out already"), vec!["ERASE SUBJECT".to_string()]);
        assert!(keys(&store, Kind::ADMIN_REQUEST).is_empty(), "the request's row is still in the catalogue");
        // What bob was recorded under since is still his: erased now, at
        // once, it is one pseudonym.
        let alone = serving_alone(&store);
        alone.set_trail(trail.clone());
        let now = audited_as(&alone, &sec, &erase, &sink).expect("erased at once");
        assert_eq!(now.rows, vec![vec![Value::Int(1)]], "bob's pseudonym since");
        drop(sink);
        trail.stop(std::time::Duration::from_secs(10));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An approved `ERASE SUBJECT` cut off — a kill, a crash, a power loss —
    /// before the trail is handed the erasure leaves its request pending
    /// (L-1706): approved again after the restart, it erases. Its request
    /// left the catalogue before the trail was handed the erasure, so a stop
    /// between the two erased nothing and left no request listed, though the
    /// approval was on the record, and the erasure had to be asked for again.
    #[test]
    fn an_approved_erasure_cut_off_before_the_trail_is_handed_it_is_still_pending_after_a_restart() {
        let (dir, trail) = holding_trail("erase-cut-off");
        let store = sealed_store();
        let admin = open(&store).expect("open").admin;
        admin.set_trail(trail.clone());
        let (sec, sue) = (principal("sec", &["security_admin"]), principal("sue", &["security_admin"]));
        let erase = AdminCmd::EraseSubject {
            subject: "bob".into(),
            issuer: "local".into(),
        };
        let sink = crate::auth::TrailSink(Some(trail.clone()));
        audited_as(&admin, &principal("bob", &[]), &AdminCmd::ShowRoles, &sink).expect_err("bob may not list roles");
        let id = requested(&as_principal(&admin, &sec, &erase).expect("requested"));
        let approve = AdminCmd::ApproveRequest { id: id.clone() };
        // The server is killed once the approval is on the record, before
        // the trail is handed the erasure.
        admin.arm_for_test("approve: the erasure not yet handed to the trail", || panic!("the server is killed"));
        let killed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| as_principal(&admin, &sue, &approve)));
        assert!(killed.is_err(), "the control: the approval was cut off");
        drop(admin);
        drop(sink);
        trail.stop(std::time::Duration::from_secs(10));

        let trail = trail_in(&dir);
        let restarted = open(&store).expect("reopen").admin;
        restarted.set_trail(trail.clone());
        assert!(
            restarted.requests.lock().unwrap_or_else(|e| e.into_inner()).contains_key(&id),
            "an approved erasure cut off before the trail was handed it erased nothing, and left no request pending \
             after a restart"
        );
        let done = as_principal(&restarted, &sue, &approve).unwrap_or_else(|r| panic!("approved again: {}", r.message));
        assert_eq!(done.rows[0].get(2), Some(&Value::Int(1)), "bob's one pseudonym: {done:?}");
        assert!(keys(&store, Kind::ADMIN_REQUEST).is_empty(), "the request's row is still in the catalogue");
        trail.stop(std::time::Duration::from_secs(10));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An `ERASE SUBJECT` run at once takes the requests for it, made while
    /// dual control was on, out of the catalogue before it erases, in a
    /// write of its own: a catalogue that takes no write refuses the erasure,
    /// and nothing is erased. Erased first, the erasure was answered as
    /// refused though it ran, and left such a request listed, to unlink,
    /// approved later, what the subject was recorded under since.
    #[test]
    fn an_erasure_run_at_once_that_cannot_take_out_a_request_for_it_erases_nothing() {
        let (dir, trail) = holding_trail("erase-at-once-listed");
        let store = sealed_store();
        let paired = open(&store).expect("open").admin;
        paired.set_trail(trail.clone());
        let (sec, sue) = (principal("sec", &["security_admin"]), principal("sue", &["security_admin"]));
        let erase = AdminCmd::EraseSubject {
            subject: "bob".into(),
            issuer: "local".into(),
        };
        let sink = crate::auth::TrailSink(Some(trail.clone()));
        audited_as(&paired, &principal("bob", &[]), &AdminCmd::ShowRoles, &sink).expect_err("bob may not list roles");
        let id = requested(&as_principal(&paired, &sec, &erase).expect("requested"));
        drop(paired);

        // Restarted with dual control off, the catalogue taking no write.
        let alone = serving_alone(&store);
        alone.set_trail(trail.clone());
        let declared = Arc::clone(&*alone.registry.load());
        alone.registry.store(Arc::new(NamespaceRegistry::new()));
        let refused = audited_as(&alone, &sec, &erase, &sink).map(|r| r.rows).map_err(|r| r.message);
        alone.registry.store(declared);
        let refused = refused.expect_err("the request for the erasure could not be taken out");
        assert!(
            refused.contains("ERASE SUBJECT is refused") && refused.contains("nothing was erased"),
            "the refusal does not say what it refused, and that nothing was erased: {refused}"
        );
        // Nothing was erased: the request, approved now, unlinks bob's one
        // pseudonym.
        let approved = as_principal(&alone, &sue, &AdminCmd::ApproveRequest { id })
            .unwrap_or_else(|r| panic!("approved: {}", r.message));
        assert_eq!(
            approved.rows[0].get(2),
            Some(&Value::Int(1)),
            "an erasure run at once, refused for want of its request's deletion, erased bob anyway: {refused} \
             {approved:?}"
        );
        drop(sink);
        trail.stop(std::time::Duration::from_secs(10));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An approved erasure the trail erases nothing of — a trail that takes
    /// nothing — stays pending: its request stays listed, in memory and in
    /// the catalogue, while the trail erases nothing, so a restart finds it
    /// pending still, and it is approved once a trail takes it.
    #[test]
    fn an_approved_erasure_the_trail_erases_nothing_of_stays_pending() {
        let (dir, trail) = holding_trail("erase-stays-pending");
        let store = sealed_store();
        let admin = open(&store).expect("open").admin;
        admin.set_trail(trail.clone());
        let (sec, sue) = (principal("sec", &["security_admin"]), principal("sue", &["security_admin"]));
        let erase = AdminCmd::EraseSubject {
            subject: "bob".into(),
            issuer: "local".into(),
        };
        let id = requested(&as_principal(&admin, &sec, &erase).expect("requested"));
        let approve = AdminCmd::ApproveRequest { id: id.clone() };
        // The trail stops, and takes nothing more.
        trail.stop(std::time::Duration::from_secs(10));
        let refused = as_principal(&admin, &sue, &approve).expect_err("a trail that takes nothing erased");
        assert_eq!(refused.code, engram_bolt::AUDIT_UNAVAILABLE, "{}", refused.message);
        assert!(
            !refused.message.contains("used up"),
            "the refusal says the request was used up, though the trail erased nothing: {}",
            refused.message
        );
        assert!(
            admin.requests.lock().unwrap_or_else(|e| e.into_inner()).contains_key(&id),
            "an approval that erased nothing used its request up"
        );
        assert_eq!(
            keys(&store, Kind::ADMIN_REQUEST).len(),
            1,
            "the request's row left the catalogue, though the trail erased nothing"
        );
        drop(admin);
        let (again, working) = holding_trail("erase-stays-pending-again");
        let restarted = open(&store).expect("reopen").admin;
        restarted.set_trail(working.clone());
        assert!(
            restarted.requests.lock().unwrap_or_else(|e| e.into_inner()).contains_key(&id),
            "a restart did not find the request pending"
        );
        let done = as_principal(&restarted, &sue, &approve).unwrap_or_else(|r| panic!("approved: {}", r.message));
        assert_eq!(done.rows[0][1], text("executed"), "{done:?}");
        assert!(keys(&store, Kind::ADMIN_REQUEST).is_empty(), "the request's row is still in the catalogue");
        working.stop(std::time::Duration::from_secs(10));
        for d in [dir, again] {
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    /// A realm `DESTROY KEYS` shredded, and a namespace `DROP NAMESPACE`
    /// dropped, are served no more: the running server stops counting them
    /// among the tenants it divides its workers, its connections and the
    /// realm-wide limits between, as it publishes the shred, and not only at
    /// its next start. The registry keeps their declarations — it only grows
    /// — so it counted them until a restart, and a retired tenant kept its
    /// share of a server it would never use again.
    #[test]
    fn a_shredded_realm_or_a_dropped_namespace_is_no_longer_counted_among_the_tenants_served() {
        let store = sealed_store();
        let ring = store.at_rest().expect("sealed").ring();
        for r in [7, 8, 9] {
            ring.provision(Realm(r), 1_000).expect("the realm's key");
        }
        let mut reg = NamespaceRegistry::new();
        reg.declare(AUTHZ_NS, NamespaceRole::System).expect("declare");
        let cap = reg.mint_system_write().expect("the one capability");
        for (ns, realm) in [(1, 7), (2, 8), (3, 9), (4, 9)] {
            reg.declare(Namespace(ns), NamespaceRole::TenantOverlay(Realm(realm))).expect("declare");
        }
        let served = Arc::new(crate::Served::new(reg));
        assert_eq!(served.realms().get(), 3, "the control: three tenants' realms served");
        let admin = Administration::open(
            store,
            Arc::clone(&served),
            cap,
            PolicySnapshot::new(),
            AdminOptions {
                dual_control: false,
                clock: tests_boot,
                ..AdminOptions::default()
            },
            Box::new(|_| {}),
        )
        .expect("open")
        .admin;
        let kate = principal("kate", &["key_admin"]);
        as_principal(&admin, &kate, &AdminCmd::DestroyKeys { realm: 7 }).expect("realm 7 shredded");
        assert_eq!(served.realms().get(), 2, "a shredded realm is still counted among the tenants served");
        as_principal(&admin, &kate, &AdminCmd::DropNamespace { ns: 3, realm: 9 }).expect("namespace 3 dropped");
        assert_eq!(served.realms().get(), 2, "realm 9 still serves namespace 4");
        as_principal(&admin, &kate, &AdminCmd::DropNamespace { ns: 2, realm: 8 }).expect("namespace 2 dropped");
        assert_eq!(served.realms().get(), 1, "a realm whose every namespace is dropped is still counted");
    }

    /// A statement naming a shredded realm is refused by name, whatever it
    /// would have changed. An exact repeat of what the realm holds already —
    /// a grant, a deny, a role's binding, a role made `IF NOT EXISTS` — was
    /// answered as done before the shred was asked, there being nothing to
    /// write, while the same statement naming anything new was refused as
    /// shredded. Nothing is written either way.
    #[test]
    fn a_repeat_of_what_a_shredded_realm_holds_is_refused_as_shredded() {
        let store = sealed_store();
        store.at_rest().expect("sealed").ring().provision(Realm(7), 1_000).expect("the realm's key");
        let (reg, cap) = catalogue();
        let admin = Administration::open(
            store,
            reg,
            cap,
            PolicySnapshot::new(),
            AdminOptions {
                dual_control: false,
                clock: tests_boot,
                ..AdminOptions::default()
            },
            Box::new(|_| {}),
        )
        .expect("open")
        .admin;
        let held = [
            "CREATE ROLE r7 IF NOT EXISTS FOR REALM 7",
            "GRANT READ ON REALM 7 TO r7",
            "DENY READ ON GRAPH 7/1 PROPERTIES salary TO r7",
            "GRANT ROLE r7 FOR REALM 7 TO USER 'ann'",
        ];
        for src in held {
            by_tad(&admin, src);
        }
        as_principal(&admin, &principal("kate", &["key_admin"]), &AdminCmd::DestroyKeys { realm: 7 })
            .expect("realm 7 shredded");
        let epoch = admin.policy().load().epoch();
        // Each repeat, and — the control — a grant the realm does not hold.
        for src in held.into_iter().chain(["GRANT READ ON GRAPH 7/1 TO r7"]) {
            let refused = match as_principal(&admin, &tad(), &statement(src)) {
                Ok(r) => panic!("{src} on a shredded realm was answered as done: {:?}", r.rows),
                Err(e) => e,
            };
            assert!(refused.message.contains("realm 7 was shredded"), "{src}: {}", refused.message);
        }
        assert_eq!(admin.policy().load().epoch(), epoch, "a statement refused as shredded changed the policy");
    }

    /// A `GRANT` is one fact whoever made it (`CatalogueRow::identity`
    /// leaves who granted it out): one repeating a stored grant another
    /// administrator made writes nothing and is answered as done, while one
    /// that differs from it in its condition or its expiry, which are as much
    /// the grant as its resource, is a grant of its own. Each is found among
    /// many grants of the role, and nothing else is written.
    #[test]
    fn a_grant_repeating_a_stored_one_whoever_made_it_writes_nothing() {
        let store = sealed_store();
        let admin = open(&store).expect("open").admin;
        by_tad(&admin, "CREATE ROLE r7 FOR REALM 7");
        for i in 0..200 {
            by_tad(&admin, &format!("GRANT READ ON GRAPH 7/1 NODES L{i} TO r7"));
        }
        let rows = || keys(&store, Kind::GRANT).len();
        let before = rows();
        assert_eq!(before, 200, "the control: one row a grant");
        let other_admin = principal_of("tom", &[7], &["tenant_admin:7"]);
        for (src, adds) in [
            ("GRANT READ ON GRAPH 7/1 NODES L17 TO r7", 0),
            ("GRANT READ ON GRAPH 7/1 NODES L17 TO r7 WHERE attr.team = 'a'", 1),
            ("GRANT READ ON GRAPH 7/1 NODES L17 TO r7 VALID UNTIL '2099-01-01T00:00:00Z'", 1),
            ("GRANT READ ON GRAPH 7/1 NODES L17 TO r7 WHERE attr.team = 'a'", 0),
            ("DENY READ ON GRAPH 7/1 NODES L17 TO r7", 1),
            ("DENY READ ON GRAPH 7/1 NODES L17 TO r7", 0),
        ] {
            let was = rows();
            let answered = as_principal(&admin, &other_admin, &statement(src)).unwrap_or_else(|r| panic!("{src}: {}", r.message));
            assert!(answered.rows.is_empty(), "{src}: {:?}", answered.rows);
            assert_eq!(rows(), was + adds, "{src} wrote {} row(s), not {adds}", rows() - was);
        }
    }

    /// Two grants are one fact by their fields exactly when their catalogue
    /// rows are one by their identities: what a `GRANT` compares to find its
    /// repeat, field by field, is the identity it is stored under, which it
    /// no longer encodes for every grant the catalogue holds.
    #[test]
    fn grants_are_one_fact_by_their_fields_exactly_when_their_rows_are_one() {
        let grant = |role: &str, effect: Effect, action: Action, resource: Resource| {
            Grant::new(role, effect, action, resource).expect("a grant")
        };
        let base = || grant("r7", Effect::Allow, Action::Read, Resource::Realm(Realm(7)));
        let team = |values: &[&str]| AttrPredicate::In("team".into(), values.iter().map(|v| v.to_string()).collect());
        let variants = vec![
            base(),
            base().granted_by("local/tom"),
            grant("r8", Effect::Allow, Action::Read, Resource::Realm(Realm(7))),
            grant("r7", Effect::Deny, Action::Read, Resource::Realm(Realm(7))),
            grant("r7", Effect::Allow, Action::Write, Resource::Realm(Realm(7))),
            grant("r7", Effect::Allow, Action::Read, Resource::Namespace(Realm(7), Namespace(1))),
            base().when(vec![AttrPredicate::Eq("team".into(), "a".into())]).expect("a condition"),
            base().when(vec![team(&["a", "b"])]).expect("a condition"),
            base().when(vec![team(&["b", "a"])]).expect("a condition").granted_by("local/ann"),
            base().when(vec![team(&["a", "b", "c"])]).expect("a condition"),
            base().valid_until(5_000),
            base().valid_until(6_000).granted_by("local/ann"),
        ];
        for a in &variants {
            for b in &variants {
                let rows = CatalogueRow::Grant(a.clone()).identity() == CatalogueRow::Grant(b.clone()).identity();
                assert_eq!(same_grant(a, b), rows, "{a:?} against {b:?}");
            }
        }
    }

    /// What a `GRANT` costs to look for its repeat among 100,000 stored
    /// grants: the search as it was — each stored grant cloned into a
    /// catalogue row and its identity encoded, then compared — against
    /// [`same_grant`], which compares their fields. One binary, the arms
    /// alternating, medians of seven with their ranges
    /// (`ENGRAM_MEASURE_SAMPLES` sets another count). The repeat is the last
    /// grant stored and made by another administrator, so each search reads
    /// every grant, as a `GRANT` that repeats none does.
    ///
    /// ```text
    /// cargo test --release -p engram-server --lib -- --ignored --exact \
    ///   admin::tests::a_grant_finds_its_repeat_among_100k_grants_without_encoding_them --nocapture
    /// ```
    #[test]
    #[ignore = "a measurement: run in release with --ignored --nocapture"]
    fn a_grant_finds_its_repeat_among_100k_grants_without_encoding_them() {
        const GRANTS: usize = 100_000;
        let samples = std::env::var("ENGRAM_MEASURE_SAMPLES").ok().and_then(|s| s.parse().ok()).filter(|n| *n > 0).unwrap_or(7);
        let label = |i: usize| Resource::Label {
            realm: Realm(7),
            ns: Namespace(1),
            label: format!("L{i}"),
        };
        let stored: Vec<Grant> = (0..GRANTS)
            .map(|i| Grant::new("r7", Effect::Allow, Action::Read, label(i)).expect("a grant").granted_by("local/tad"))
            .collect();
        let repeat = Grant::new("r7", Effect::Allow, Action::Read, label(GRANTS - 1)).expect("a grant").granted_by("local/tom");
        let absent = Grant::new("r7", Effect::Allow, Action::Read, label(GRANTS)).expect("a grant").granted_by("local/tom");
        // The search as it was, and as it is.
        let encoding = |g: &Grant| {
            let key = CatalogueRow::Grant(g.clone()).identity();
            stored.iter().any(|x| CatalogueRow::Grant(x.clone()).identity() == key)
        };
        let comparing = |g: &Grant| stored.iter().any(|x| same_grant(x, g));
        assert!(encoding(&repeat) && comparing(&repeat), "the control: the repeat is found either way");
        assert!(!encoding(&absent) && !comparing(&absent), "the control: a new grant is found neither way");
        let mut ms: [Vec<f64>; 2] = [Vec::new(), Vec::new()];
        for s in 0..samples {
            for arm in if s % 2 == 0 { [0, 1] } else { [1, 0] } {
                let t = std::time::Instant::now();
                let found = if arm == 0 {
                    encoding(std::hint::black_box(&repeat))
                } else {
                    comparing(std::hint::black_box(&repeat))
                };
                ms[arm].push(t.elapsed().as_secs_f64() * 1e3);
                assert!(std::hint::black_box(found), "the repeat was not found");
            }
        }
        let [encoded, compared] = ms;
        let ((e, el, eh), (c, cl, ch)) = (median_range(encoded), median_range(compared));
        println!("{samples} samples per arm, alternating, {GRANTS} stored grants; one GRANT's search for its repeat, medians [range]:");
        println!("identities encoded (as it was) {e:>9.2} ms [{el:.2}–{eh:.2}]   {:.0} ns a grant", e * 1e6 / GRANTS as f64);
        println!("fields compared (same_grant)   {c:>9.2} ms [{cl:.2}–{ch:.2}]   {:.0} ns a grant", c * 1e6 / GRANTS as f64);
        println!("the encoding search takes {:.1}x the comparing one's time", e / c);
    }

    /// An unbinding that leaves an organisation bound elsewhere moves its
    /// members, as a `BIND ORG` does, so it waits for a second security
    /// administrator too (remediation plan M13): an issuer's own binding of
    /// the organisation wins over the one for every issuer, and taking it
    /// away puts that issuer's tokens of the organisation in the other's
    /// realm. An unbinding that leaves the organisation bound to nothing only
    /// takes access away, and runs at once. A binding for every issuer is
    /// one an earlier release made — `BIND ORG` now names its issuer
    /// (remediation plan L2) — so it is planted as that release wrote it.
    #[test]
    fn an_unbinding_that_moves_an_organisation_to_another_realm_waits_for_a_second_security_administrator() {
        const ISSUER: &str = "https://a.example";
        let store = Store::new();
        let every_issuer = CatalogueRow::Org {
            issuer: String::new(),
            org: "acme".into(),
            realm: Realm(8),
        };
        plant(&store, &[(&every_issuer, plaintext_key(&every_issuer))]);
        let admin = open(&store).expect("open").admin;
        let (sam, sue) = (principal("sam", &["security_admin"]), principal("sue", &["security_admin"]));
        let request_id = |asked: &QueryResult| match asked.rows.first().map(|r| (&r[0], &r[1])) {
            Some((Value::Str(id), Value::Str(status))) if status == "pending" => id.clone(),
            _ => panic!("not a pending request: {:?}", asked.rows),
        };
        let approved = |asked: QueryResult| {
            let id = request_id(&asked);
            as_principal(&admin, &sue, &AdminCmd::ApproveRequest { id }).expect("approved");
        };
        let bind = |issuer: Option<&str>, realm: u32| AdminCmd::BindOrg {
            org: "acme".into(),
            issuer: issuer.map(str::to_string),
            realm,
        };
        let unbind = |issuer: Option<&str>| AdminCmd::UnbindOrg {
            org: "acme".into(),
            issuer: issuer.map(str::to_string),
        };
        approved(as_principal(&admin, &sam, &bind(Some(ISSUER), 7)).expect("a request"));
        let refused = as_principal(&admin, &sam, &bind(None, 8)).expect_err("a binding for every issuer");
        assert!(refused.message.contains("names no ISSUER"), "{}", refused.message);
        let realm_of = || admin.policy().load().org_realm(ISSUER, "acme");
        assert_eq!(realm_of(), Some(Realm(7)), "the issuer's own binding wins");

        let asked = as_principal(&admin, &sam, &unbind(Some(ISSUER))).expect("the unbinding");
        assert!(
            matches!(asked.rows.first().map(|r| &r[1]), Some(Value::Str(s)) if s == "pending"),
            "one security administrator moved acme's members from realm 7 to realm 8: {:?}",
            asked.rows
        );
        assert_eq!(realm_of(), Some(Realm(7)), "nothing moves until a second approves");
        approved(asked);
        assert_eq!(realm_of(), Some(Realm(8)), "approved, the organisation is realm 8's");

        // The binding for every issuer was the last: unbound, acme's tokens
        // log on to nothing, and that runs at once.
        let asked = as_principal(&admin, &sam, &unbind(None)).expect("the unbinding");
        assert!(asked.rows.is_empty(), "an unbinding to nothing ran at once: {:?}", asked.rows);
        assert_eq!(realm_of(), None);
    }

    /// A request to bind an organisation for every issuer, asked for before
    /// `BIND ORG` had to name its issuer, is refused at its approval as the
    /// statement now is (remediation plan L2), and binds nothing.
    #[test]
    fn a_waiting_request_to_bind_an_organisation_for_every_issuer_is_refused_at_its_approval() {
        let store = Store::new();
        let waiting = CatalogueRow::Request(PendingRequest {
            id: "r-0000000000aa".into(),
            op: RequestOp::BindOrg {
                issuer: String::new(),
                org: "acme".into(),
                realm: Realm(8),
            },
            requester: ("local".into(), "sam".into()),
            created_ms: 0,
            expires_ms: u64::MAX,
        });
        plant(&store, &[(&waiting, plaintext_key(&waiting))]);
        let admin = open(&store).expect("open").admin;
        let approve = AdminCmd::ApproveRequest {
            id: "r-0000000000aa".into(),
        };
        let refused = as_principal(&admin, &principal("sue", &["security_admin"]), &approve)
            .expect_err("a binding for every issuer was approved");
        assert!(refused.message.contains("names no ISSUER"), "{}", refused.message);
        assert_eq!(admin.policy().load().org_realm("https://a.example", "acme"), None, "it bound the organisation");
    }

    /// A binding for every issuer that an earlier release wrote is kept — it
    /// still puts every configured issuer's tokens naming the organisation in
    /// its realm — and each boot reports it as a weakened default, naming the
    /// organisation and the realm and how to replace it (remediation plan
    /// L2). An issuer's own binding is not reported.
    #[test]
    fn a_binding_for_every_issuer_the_catalogue_holds_is_a_weakened_default_at_boot() {
        let store = Store::new();
        let every_issuer = CatalogueRow::Org {
            issuer: String::new(),
            org: "acme".into(),
            realm: Realm(8),
        };
        let one_issuer = CatalogueRow::Org {
            issuer: "https://a.example".into(),
            org: "globex".into(),
            realm: Realm(7),
        };
        plant(
            &store,
            &[
                (&every_issuer, plaintext_key(&every_issuer)),
                (&one_issuer, plaintext_key(&one_issuer)),
            ],
        );
        let loaded = open(&store).expect("open");
        assert_eq!(
            loaded.admin.policy().load().org_realm("https://b.example", "acme"),
            Some(Realm(8)),
            "the row is kept"
        );
        let said: Vec<&String> = loaded.weakened.iter().filter(|w| w.contains("acme")).collect();
        assert_eq!(said.len(), 1, "the binding for every issuer is a weakened default: {:?}", loaded.weakened);
        let w = said[0];
        assert!(
            w.contains("realm 8") && w.contains("every configured issuer") && w.contains("UNBIND ORG \"acme\""),
            "it names the organisation, the realm, what it does and its remedy: {w}"
        );
        assert!(!loaded.weakened.iter().any(|w| w.contains("globex")), "{:?}", loaded.weakened);
    }

    #[test]
    fn the_server_keeps_its_own_realms_out_of_reach_of_a_shred() {
        assert!(reserved_realm(SYSTEM_REALM));
        assert!(reserved_realm(crate::auth::BOOKMARK_KEY_REALM));
        assert!(reserved_realm(engram_audit::AUDIT_KEY_REALM));
        assert!(!reserved_realm(Realm(1)));
        assert!(!reserved_realm(Realm(0xFFFF_FEFF)));
    }

    // ─── Column statements against a drop of their key (H13) ────────────────

    /// An executor over `store` serving graph 7/1, which holds `n` nodes
    /// `(:P {name, salary})` written in the clear, and that graph.
    fn serving(store: &Store, n: i64) -> (Arc<Administration>, Arc<engram_graph::Graph>) {
        serving_over(open(store).expect("open").admin, store, n)
    }

    /// [`serving`] with no nodes, its catalogue kept in the data directory
    /// named `directory`, as a server over one opens it.
    fn serving_in(store: &Store, directory: &str) -> (Arc<Administration>, Arc<engram_graph::Graph>) {
        let (reg, cap) = catalogue();
        let options = AdminOptions {
            request_window_ms: 60_000,
            clock: tests_boot,
            directory: Some(directory.into()),
            ..AdminOptions::default()
        };
        let admin = Administration::open(store.clone(), reg, cap, PolicySnapshot::new(), options, Box::new(|_| {}))
            .expect("open")
            .admin;
        serving_over(admin, store, 0)
    }

    /// `admin`, over `store`, serving graph 7/1 and its `n` nodes.
    fn serving_over(admin: Arc<Administration>, store: &Store, n: i64) -> (Arc<Administration>, Arc<engram_graph::Graph>) {
        let graph = Arc::new(engram_graph::Graph::new(store.clone(), Realm(7), Namespace(1)));
        for i in 0..n {
            let props = [
                ("name".to_string(), Value::Str(format!("p{i}"))),
                ("salary".to_string(), Value::Str(format!("salarymarker-{i}"))),
            ]
            .into_iter()
            .collect();
            graph.create_node(&["P".to_string()], &props).expect("a node");
        }
        let served = Arc::clone(&graph);
        let resolver: Arc<engram_bolt::GraphResolver> = Arc::new(move |r: Realm, ns: Namespace| {
            if (r, ns) == (Realm(7), Namespace(1)) {
                Ok(Arc::clone(&served))
            } else {
                Err(engram_bolt::ResolveError::NotServed)
            }
        });
        admin.set_graphs(resolver);
        (admin, graph)
    }

    /// Graph 7/1's `salary` as an `ENCRYPT` a stop interrupted leaves it:
    /// `PENDING` under column key `hr`, its backfill not begun.
    fn plant_pending_salary(store: &Store) {
        let ring = store.at_rest().expect("sealed").ring();
        ring.provision(Realm(7), 1_000).expect("realm 7's key");
        let k = ring.create_column_key(Realm(7), 1_000).expect("a column key");
        let key = CatalogueRow::ColumnKey {
            realm: Realm(7),
            ns: Namespace(1),
            name: "hr".into(),
            generations: vec![k.epoch.0],
        };
        let salary = CatalogueRow::EncryptedProperty {
            realm: Realm(7),
            ns: Namespace(1),
            property: "salary".into(),
            searchable: false,
            key: "hr".into(),
            audit_reads: false,
            state: engram_authz::ColumnPhase::Pending,
        };
        plant(store, &[(&key, sealed_key(store, &key)), (&salary, sealed_key(store, &salary))]);
    }

    /// A key table an earlier build wrote — its column keys keys of the realm
    /// as a whole, wrapped under the realm's identity — opens, and each column
    /// key its catalogue names is moved under its graph's namespace once, by
    /// the boot that opens it (remediation plan L-864): the boot says so,
    /// the moved key opens what was sealed under it before, its old row is
    /// gone from the live table, and the boot after it moves nothing.
    #[test]
    fn a_key_table_from_before_namespaced_column_keys_is_rewrapped_once_at_boot() {
        use engram_crypto::column::{Mode, open_column, seal_column};
        let store = sealed_store();
        plant_pending_salary(&store);
        let ring = store.at_rest().expect("sealed").ring();
        let old = engram_crypto::KeyId::new(Realm(7), engram_crypto::KeyEpoch(engram_crypto::COLUMN_EPOCHS.start));
        let sealed = seal_column(&mut ring.column_sealer(old).expect("the earlier build's key"), Mode::Randomized, b"c", b"r", b"kept");

        let loaded = open(&store).expect("the boot");
        let new = engram_crypto::KeyId::column(Realm(7), Namespace(1), old.epoch);
        assert!(
            loaded.notices.iter().any(|n| n.contains("1 column key generation(s)") && n.contains("moved")),
            "the boot did not say it moved the column key: {:?}",
            loaded.notices
        );
        assert!(!ring.in_table(old).expect("asks"), "the realm-shaped row outlived the boot");
        ring.evict(Realm(7));
        let key = ring.key(new).expect("the moved key");
        assert_eq!(open_column(&key, &sealed, b"r").expect("opens").expose(), b"kept");
        let again = open(&store).expect("the next boot");
        assert!(
            !again.notices.iter().any(|n| n.contains("column key generation")),
            "the next boot moved a column key again: {:?}",
            again.notices
        );
    }

    /// A tenant's key manager that can be down: the in-process custodian
    /// under a name of its own, saying an unwrap is a round trip.
    struct DownableKeyManager {
        inner: engram_crypto::LocalCustodian,
        down: std::sync::atomic::AtomicBool,
    }

    impl engram_crypto::Custodian for DownableKeyManager {
        fn name(&self) -> &str {
            "remote:downable"
        }
        fn root_epoch(&self) -> u32 {
            self.inner.root_epoch()
        }
        fn is_remote(&self) -> bool {
            true
        }
        fn wrap(&self, id: engram_crypto::KeyId, m: &engram_crypto::KeyMaterial) -> Result<engram_crypto::WrappedKey, engram_crypto::KeyError> {
            if self.down.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(engram_crypto::KeyError::Unavailable { detail: "the key manager is down".into() });
            }
            let mut w = self.inner.wrap(id, m)?;
            w.custodian = self.name().to_string();
            Ok(w)
        }
        fn unwrap(&self, id: engram_crypto::KeyId, w: &engram_crypto::WrappedKey) -> Result<engram_crypto::KeyMaterial, engram_crypto::KeyError> {
            if self.down.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(engram_crypto::KeyError::Unavailable { detail: "the key manager is down".into() });
            }
            self.inner.unwrap(id, w)
        }
    }

    /// A column key an earlier build made, which the boot could not move
    /// under its graph's namespace because its tenant's key manager was down,
    /// is moved once the key manager answers, without a restart (L-1565): it
    /// was left to the next start, and until then every statement under
    /// OpenBao that needed it was refused as unavailable.
    #[test]
    fn a_column_key_the_boot_could_not_move_is_moved_once_its_key_manager_answers() {
        use engram_crypto::{KeyRing, KeyRingConfig, KeyTable, LocalCustodian, MemoryKeyTable, SystemKeyRng};
        let rng = Arc::new(SystemKeyRng::new());
        let table = Arc::new(MemoryKeyTable::new());
        let ring = Arc::new(KeyRing::new(
            Arc::new(LocalCustodian::new(vec![(1, [7u8; 32])], rng.clone())),
            Arc::clone(&table) as Arc<dyn KeyTable>,
            rng.clone(),
            KeyRingConfig::default(),
        ));
        let theirs = Arc::new(DownableKeyManager {
            inner: LocalCustodian::new(vec![(1, [9u8; 32])], rng),
            down: std::sync::atomic::AtomicBool::new(false),
        });
        ring.register(Arc::clone(&theirs) as Arc<dyn engram_crypto::Custodian>);
        ring.bind_realm(Realm(7), Arc::clone(&theirs) as Arc<dyn engram_crypto::Custodian>);
        let store = Store::with_at_rest(engram_store::AtRest::new(Arc::clone(&ring), Arc::new(|| 1_000)));
        plant_pending_salary(&store);
        let old = engram_crypto::KeyId::new(Realm(7), engram_crypto::KeyEpoch(engram_crypto::COLUMN_EPOCHS.start));
        let new = engram_crypto::KeyId::column(Realm(7), Namespace(1), old.epoch);
        ring.evict(Realm(7));
        theirs.down.store(true, std::sync::atomic::Ordering::SeqCst);
        let loaded = open(&store).expect("the boot");
        assert!(
            loaded.notices.iter().any(|n| n.contains("could not be moved")),
            "the control: the boot said nothing of the key it could not move: {:?}",
            loaded.notices
        );
        assert_eq!(loaded.admin.column_keys_left_unmoved(), 1, "the boot left one generation to move");
        assert!(loaded.admin.move_column_keys_left(2_000).iter().any(|n| n.contains("could not be moved")), "still down");
        assert_eq!(loaded.admin.column_keys_left_unmoved(), 1);
        theirs.down.store(false, std::sync::atomic::Ordering::SeqCst);
        let said = loaded.admin.move_column_keys_left(3_000);
        assert!(said.iter().any(|n| n.contains("were moved")), "the key was not moved once its key manager answered: {said:?}");
        assert_eq!(loaded.admin.column_keys_left_unmoved(), 0, "{said:?}");
        assert!(table.get(new).expect("asks").is_some() && table.get(old).expect("asks").is_none(), "the key's row did not move");
        assert!(loaded.admin.move_column_keys_left(4_000).is_empty(), "a move was tried again with none left");
    }

    /// A store whose realm 7 is held by a key manager that is down, holding
    /// a column key an earlier build made as a key of the realm — its graph's
    /// catalogue naming it — that a boot cannot move: the store, its key
    /// table, the key manager, and the key's id before its move and after.
    fn an_unmoved_column_key_whose_key_manager_is_down() -> (
        Store,
        Arc<engram_crypto::MemoryKeyTable>,
        Arc<DownableKeyManager>,
        engram_crypto::KeyId,
        engram_crypto::KeyId,
    ) {
        use engram_crypto::{KeyRing, KeyRingConfig, KeyTable, LocalCustodian, MemoryKeyTable, SystemKeyRng};
        let rng = Arc::new(SystemKeyRng::new());
        let table = Arc::new(MemoryKeyTable::new());
        let ring = Arc::new(KeyRing::new(
            Arc::new(LocalCustodian::new(vec![(1, [7u8; 32])], rng.clone())),
            Arc::clone(&table) as Arc<dyn KeyTable>,
            rng.clone(),
            KeyRingConfig::default(),
        ));
        let theirs = Arc::new(DownableKeyManager {
            inner: LocalCustodian::new(vec![(1, [9u8; 32])], rng),
            down: std::sync::atomic::AtomicBool::new(false),
        });
        ring.register(Arc::clone(&theirs) as Arc<dyn engram_crypto::Custodian>);
        ring.bind_realm(Realm(7), Arc::clone(&theirs) as Arc<dyn engram_crypto::Custodian>);
        let store = Store::with_at_rest(engram_store::AtRest::new(Arc::clone(&ring), Arc::new(|| 1_000)));
        plant_pending_salary(&store);
        let old = engram_crypto::KeyId::new(Realm(7), engram_crypto::KeyEpoch(engram_crypto::COLUMN_EPOCHS.start));
        let new = engram_crypto::KeyId::column(Realm(7), Namespace(1), old.epoch);
        ring.evict(Realm(7));
        theirs.down.store(true, std::sync::atomic::Ordering::SeqCst);
        (store, table, theirs, old, new)
    }

    /// The boot of a server that could not move a column key, its key
    /// manager down, starts the thread that moves it once the key manager
    /// answers (the review of L-1565): the move tried again by hand passed
    /// whether the boot started that thread or not.
    #[test]
    fn a_boot_that_could_not_move_a_column_key_starts_the_thread_that_moves_it() {
        let (store, _table, _theirs, _old, _new) = an_unmoved_column_key_whose_key_manager_is_down();
        let security = crate::config::SecurityConfig::parse("[auth]\nadmin_step_up = false\n\n[[namespace]]\nrealm = 7\nnamespace = 1\n")
            .expect("the configuration parses");
        let host = crate::host::Host::start(
            move || (store, Realm(1), Namespace(1)),
            crate::ServerConfig {
                workers: 1,
                read_timeout: None,
                security: Some(Arc::new(security)),
                ..crate::ServerConfig::default()
            },
            crate::host::HostOptions::default(),
        )
        .expect("the host boots");
        let threads = host.control().thread_names();
        assert!(
            threads.iter().any(|t| t == "column-key-moves"),
            "the boot left a column key unmoved and started no thread to move it: {threads:?}"
        );
        host.shutdown(std::time::Duration::from_secs(10));
    }

    /// The thread the boot starts moves a column key the boot could not move
    /// once its key manager answers, with no restart, and ends once none is
    /// left (the review of L-1565): it tries again at every interval while
    /// the key manager is down.
    #[test]
    fn the_column_key_moves_thread_moves_the_key_once_its_key_manager_answers() {
        let (store, table, theirs, old, new) = an_unmoved_column_key_whose_key_manager_is_down();
        let loaded = open(&store).expect("the boot");
        assert_eq!(loaded.admin.column_keys_left_unmoved(), 1, "the control: the boot left one generation to move");
        let ctl = crate::control::Control::new();
        crate::at_rest::spawn_column_key_moves_on(&ctl, Arc::clone(&loaded.admin), std::time::Duration::from_millis(20));
        // Down for a few of its tries.
        std::thread::sleep(std::time::Duration::from_millis(200));
        assert_eq!(loaded.admin.column_keys_left_unmoved(), 1, "moved while its key manager was down");
        theirs.down.store(false, std::sync::atomic::Ordering::SeqCst);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while loaded.admin.column_keys_left_unmoved() > 0 {
            assert!(std::time::Instant::now() < deadline, "the key was not moved once its key manager answered");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        use engram_crypto::KeyTable;
        assert!(table.get(new).expect("asks").is_some() && table.get(old).expect("asks").is_none(), "the key's row did not move");
        assert!(ctl.join(std::time::Duration::from_secs(5)).is_empty(), "the thread did not end once no key was left to move");
    }

    /// The generation a column statement's answer names.
    fn generation_named(answer: &QueryResult) -> engram_crypto::KeyId {
        match answer.rows.first().and_then(|r| r.get(1)) {
            Some(Value::Int(g)) => engram_crypto::KeyId::column(Realm(7), Namespace(1), engram_crypto::KeyEpoch(*g as u32)),
            other => panic!("no generation in the answer: {other:?}"),
        }
    }

    /// Make the next column statement's catalogue commit fail after its key
    /// was made: the catalogue's namespace is not served meanwhile, so no
    /// row of it is written. What `then` returns, the namespace served again.
    fn with_the_catalogue_unwritable<T>(admin: &Administration, then: impl FnOnce() -> T) -> T {
        let declared = Arc::clone(&*admin.registry.load());
        admin.registry.store(Arc::new(NamespaceRegistry::new()));
        let out = then();
        admin.registry.store(declared);
        out
    }

    /// A column statement makes its key's generation before its catalogue
    /// commit (L-1709), and a commit that fails may have landed, so the
    /// statement leaves the generation live: one whose commit did not land
    /// is named by no column key, and no drop of a key or of its namespace
    /// destroys it. So the key table records each generation a statement
    /// makes as made for the statement's data directory, in the write that
    /// makes it, until the commit that names it lands; and the next start of
    /// that directory destroys every one its record names whose commit its
    /// catalogue shows did not land (L-1795) — on the record first, once the
    /// boot has completed and the realm's column statements are held — and
    /// leaves every generation the catalogue names. A generation no
    /// statement of this directory recorded is left live, though the
    /// catalogue names it nowhere: one an earlier build made of the realm as
    /// a whole, or one another directory served with the same keys made,
    /// which that directory's catalogue may name. (The first form of this
    /// test asked it destroyed: a generation missing from one directory's
    /// catalogue is no proof that it was orphaned.)
    #[test]
    fn a_column_key_generation_whose_catalogue_commit_failed_is_destroyed_at_the_next_start() {
        const HERE: &str = "/srv/engram/data";
        let store = sealed_store();
        let ring = Arc::clone(store.at_rest().expect("sealed").ring());
        let (admin, _graph) = serving_in(&store, HERE);
        let sec = principal_of("tad", &[7], &["tenant_admin:7"]);
        let made = with_the_catalogue_unwritable(&admin, || as_principal(&admin, &sec, &create_key("hr")))
            .expect_err("a CREATE whose catalogue commit failed");
        assert!(made.message.contains("catalogue"), "the control: the CREATE failed at its commit: {made:?}");
        let made = engram_crypto::KeyId::column(Realm(7), Namespace(1), engram_crypto::KeyEpoch(engram_crypto::COLUMN_EPOCHS.start));
        assert_eq!(ring.is_destroyed(made), Ok(false), "the control: the generation the CREATE made is live");
        assert!(ring.in_table(made).expect("asks"), "the control: the CREATE made its generation");
        assert_eq!(
            ring.column_keys_made_for(HERE),
            Ok(vec![made]),
            "the generation a CREATE whose commit failed made is not recorded as made for its directory"
        );
        // A key of the catalogue's, which the start leaves live, and one an
        // earlier build made of the realm as a whole that nothing names.
        let kept = generation_named(&as_principal(&admin, &sec, &create_key("fin")).expect("a CREATE that commits"));
        assert_eq!(
            ring.column_keys_made_for(HERE),
            Ok(vec![made]),
            "a generation whose commit landed is still recorded as one its catalogue may not name"
        );
        let realms = ring.create_column_key(Realm(7), 1_000).expect("a key of the realm as a whole");
        drop(admin);
        // The next start.
        let (admin, _graph) = serving_in(&store, HERE);
        let records = Mutex::new(Vec::new());
        let recording = |_: Realm, e: AuditEvent| -> Result<(), String> {
            records.lock().unwrap_or_else(|e| e.into_inner()).push(e);
            Ok(())
        };
        let ctl = crate::control::Control::new();
        let mut said = Vec::new();
        crate::resume_what_a_stop_left(&admin, &|| 3_000, &recording, &ctl, &mut |s| said.push(s));
        assert_eq!(
            ring.is_destroyed(realms),
            Ok(false),
            "the start destroyed a generation no statement of its directory made, which its catalogue names nowhere: {said:?}"
        );
        assert_eq!(ring.is_destroyed(kept), Ok(false), "the start destroyed a generation its catalogue names: {said:?}");
        assert_eq!(
            ring.is_destroyed(made),
            Ok(true),
            "a column key generation this directory's statement made, whose commit did not land, outlived the next start live: {said:?}"
        );
        assert_eq!(ring.column_keys_made_for(HERE), Ok(Vec::new()), "the start left a generation recorded as made for its directory");
        let recorded = std::mem::take(&mut *records.lock().unwrap_or_else(|e| e.into_inner()));
        assert!(
            recorded.iter().any(|e| matches!(e, AuditEvent::Key { op, epoch, .. } if op.contains("commit did not land") && *epoch == made.epoch.0)),
            "the destruction is not on the record: {recorded:?}"
        );
        assert!(said.iter().any(|s| s.contains("commit did not land")), "the start did not say what it destroyed: {said:?}");
        // The start after it finds nothing more.
        let mut said = Vec::new();
        crate::resume_what_a_stop_left(&admin, &|| 4_000, &recording, &ctl, &mut |s| said.push(s));
        assert!(!said.iter().any(|s| s.contains("commit did not land")), "the next start destroyed again: {said:?}");
    }

    /// One key table serves every data directory booted with the same keys:
    /// a copy restored from a backup is served only with the keys it was
    /// taken under, and its catalogue is the one as of the backup (the review
    /// of L-1795). The generations made since — a rotation's, and one a
    /// failed commit left — are named nowhere in the copy's catalogue, and
    /// the copy's first start destroyed both, though the directory the backup
    /// was taken of names the rotation's and its values are sealed under it.
    /// A start destroys only what a statement of its own directory recorded
    /// and its catalogue does not name: the copy's destroys nothing of the
    /// original's, and the original's own next start destroys the generation
    /// its failed commit left, and keeps the rotation's.
    #[test]
    fn a_restored_copy_served_with_the_same_keys_destroys_no_generation_its_original_made() {
        const ORIGINAL: &str = "/srv/engram/data";
        const COPY: &str = "/srv/engram/restored";
        let store = sealed_store();
        let ring = Arc::clone(store.at_rest().expect("sealed").ring());
        let (admin, _graph) = serving_in(&store, ORIGINAL);
        let sec = principal_of("tad", &[7], &["tenant_admin:7"]);
        let first = generation_named(&as_principal(&admin, &sec, &create_key("hr")).expect("a CREATE"));
        // The backup is taken here, its catalogue naming `hr` at its first
        // generation alone.
        let backup = store.log_tail(0);
        let rotation = AdminCmd::RotateColumnKey {
            name: "hr".into(),
            realm: 7,
            ns: 1,
            reseal: false,
        };
        let rotated = generation_named(&as_principal(&admin, &sec, &rotation).expect("a rotation after the backup"));
        with_the_catalogue_unwritable(&admin, || as_principal(&admin, &sec, &create_key("fin")))
            .expect_err("a CREATE whose catalogue commit failed");
        let left = engram_crypto::KeyId::column(Realm(7), Namespace(1), engram_crypto::KeyEpoch(rotated.epoch.0 + 1));
        assert!(ring.in_table(left).expect("asks"), "the control: the failed CREATE made its generation");
        drop(admin);

        // The copy, restored and served with the same keys.
        let copy = Store::recover_with(&backup, Some(engram_store::AtRest::new(Arc::clone(&ring), Arc::new(|| 1_000))))
            .expect("the backup restores");
        let (restored, _copy_graph) = serving_in(&copy, COPY);
        assert_eq!(
            restored.policy().load().columns_of(Realm(7), Namespace(1)).and_then(|g| g.keys.get("hr").cloned()),
            Some(vec![first.epoch.0]),
            "the control: the copy's catalogue names the key as of the backup"
        );
        let ctl = crate::control::Control::new();
        let mut said = Vec::new();
        crate::resume_what_a_stop_left(&restored, &|| 3_000, &|_, _| Ok(()), &ctl, &mut |s| said.push(s));
        for (what, id) in [
            ("the rotation's generation, which the original's catalogue names", rotated),
            ("the generation the original's failed commit left", left),
            ("the key's first generation", first),
        ] {
            assert_eq!(
                ring.is_destroyed(id),
                Ok(false),
                "a restored copy's start, served with the same keys, destroyed {what} ({id}): {said:?}"
            );
        }
        drop(restored);

        // The original's next start settles its own.
        let (admin, _graph) = serving_in(&store, ORIGINAL);
        let mut said = Vec::new();
        crate::resume_what_a_stop_left(&admin, &|| 4_000, &|_, _| Ok(()), &ctl, &mut |s| said.push(s));
        assert_eq!(ring.is_destroyed(left), Ok(true), "the original's start left the generation its failed commit made live: {said:?}");
        for id in [first, rotated] {
            assert_eq!(ring.is_destroyed(id), Ok(false), "the original's start destroyed a generation its catalogue names ({id}): {said:?}");
        }
    }

    /// A start destroys only what the records an earlier process left name
    /// (the review of L-1795). It listed its directory's records once the
    /// boot had completed, while sessions were served, so a column
    /// statement of its own whose catalogue commit landed and then failed —
    /// the generation named by the catalogue on disk, not by the policy the
    /// statement never published — had its generation destroyed by the
    /// start's sweep; and the next start found the key the catalogue names
    /// destroyed, and finished it as a dropped key. The records are listed
    /// when the catalogue is opened, before anything of the process makes a
    /// key, and one a statement of the process made is left to the next
    /// start, whose catalogue shows whether its commit landed.
    #[test]
    fn a_starts_sweep_leaves_a_generation_its_own_statement_made_whose_commit_landed_and_failed() {
        const HERE: &str = "/srv/engram/data";
        let store = sealed_store();
        let ring = Arc::clone(store.at_rest().expect("sealed").ring());
        let (admin, _graph) = serving_in(&store, HERE);
        let sec = principal_of("tad", &[7], &["tenant_admin:7"]);
        with_the_catalogue_unwritable(&admin, || as_principal(&admin, &sec, &create_key("hr")))
            .expect_err("a CREATE whose catalogue commit failed");
        let made = engram_crypto::KeyId::column(Realm(7), Namespace(1), engram_crypto::KeyEpoch(engram_crypto::COLUMN_EPOCHS.start));
        assert_eq!(ring.column_keys_made_for(HERE), Ok(vec![made]), "the control: the CREATE's generation is recorded as made");
        // Its commit landed, and its answer was lost: the row it wrote is in
        // the catalogue on disk.
        let row = CatalogueRow::ColumnKey {
            realm: Realm(7),
            ns: Namespace(1),
            name: "hr".into(),
            generations: vec![made.epoch.0],
        };
        plant(&store, &[(&row, sealed_key(&store, &row))]);
        // This process's start, its sweep run once its boot had completed.
        let ctl = crate::control::Control::new();
        let mut said = Vec::new();
        crate::resume_what_a_stop_left(&admin, &|| 3_000, &|_, _| Ok(()), &ctl, &mut |s| said.push(s));
        assert_eq!(
            ring.is_destroyed(made),
            Ok(false),
            "a start's sweep destroyed the generation of its own process's statement, whose commit landed: {said:?}"
        );
        assert_eq!(ring.column_keys_made_for(HERE), Ok(vec![made]), "the sweep settled a record its process made: {said:?}");
        drop(admin);
        // The next start finds the catalogue naming it: kept, and settled.
        let (admin, _graph) = serving_in(&store, HERE);
        assert_eq!(hr_generations(&admin), vec![made.epoch.0], "the control: the catalogue names the CREATE's generation");
        let mut said = Vec::new();
        crate::resume_what_a_stop_left(&admin, &|| 4_000, &|_, _| Ok(()), &ctl, &mut |s| said.push(s));
        assert_eq!(ring.is_destroyed(made), Ok(false), "the next start destroyed the generation its catalogue names: {said:?}");
        assert_eq!(ring.column_keys_made_for(HERE), Ok(Vec::new()), "the next start left the generation recorded as made: {said:?}");
    }

    fn create_key(name: &str) -> AdminCmd {
        AdminCmd::CreateColumnKey {
            name: name.into(),
            realm: 7,
            ns: 1,
        }
    }

    fn drop_key(name: &str) -> AdminCmd {
        AdminCmd::DropColumnKey {
            name: name.into(),
            realm: 7,
            ns: 1,
        }
    }

    fn encrypt(property: &str, key: &str) -> AdminCmd {
        AdminCmd::EncryptProperty {
            property: property.into(),
            realm: 7,
            ns: 1,
            key: key.into(),
            searchable: false,
        }
    }

    /// The id of the request `asked` returned.
    fn pending_id(asked: &QueryResult) -> String {
        match asked.rows.first().map(|r| (&r[0], &r[1])) {
            Some((Value::Str(id), Value::Str(status))) if status == "pending" => id.clone(),
            _ => panic!("not a pending request: {:?}", asked.rows),
        }
    }

    /// `salary`'s row in graph 7/1's catalogue.
    fn salary_row(admin: &Administration) -> Option<engram_authz::EncryptedColumn> {
        admin
            .policy()
            .load()
            .columns_of(Realm(7), Namespace(1))
            .and_then(|g| g.props.get("salary").cloned())
    }

    /// Every property of graph 7/1 that reads SHREDDED and still has values
    /// in the clear, and how many.
    fn shredded_in_the_clear(admin: &Administration, graph: &engram_graph::Graph) -> Vec<(String, u64)> {
        catalog_for(&admin.policy().load(), Realm(7), Namespace(1))
            .columns
            .into_iter()
            .filter(|(_, d)| d.state == engram_graph::ColumnPhase::Shredded)
            .map(|(p, _)| {
                let left = graph.plaintext_count(&p).expect("counted");
                (p, left)
            })
            .filter(|(_, left)| *left > 0)
            .collect()
    }

    /// A sink that runs `then` at the first record a change waits for — when
    /// a statement has made its checks and not yet its change — as if another
    /// administrator's statement landed there.
    struct Between<F: Fn() + Send + Sync> {
        then: F,
        ran: std::sync::atomic::AtomicBool,
    }

    impl<F: Fn() + Send + Sync> Between<F> {
        fn new(then: F) -> Self {
            Between {
                then,
                ran: std::sync::atomic::AtomicBool::new(false),
            }
        }
    }

    impl<F: Fn() + Send + Sync> engram_bolt::AuditSink for Between<F> {
        fn record(
            &self,
            _: u64,
            _: Realm,
            _: Option<&engram_authz::Principal>,
            _: AuditEvent,
        ) -> Result<Option<engram_bolt::AuditTicket>, engram_bolt::AuditRefused> {
            Ok(None)
        }

        fn record_durable(
            &self,
            _: u64,
            _: Realm,
            _: Option<&engram_authz::Principal>,
            _: AuditEvent,
        ) -> Result<(), engram_bolt::AuditRefused> {
            if !self.ran.swap(true, std::sync::atomic::Ordering::SeqCst) {
                (self.then)();
            }
            Ok(())
        }
    }

    /// A `DROP COLUMN KEY … CASCADE` approved after an `ENCRYPT` under that
    /// key made its checks, and before it commits, refuses the `ENCRYPT`,
    /// which changes nothing. Committed, it would record the property under
    /// a key the catalogue no longer holds: SHREDDED, with every value still
    /// in the clear, wedged — neither encrypted again nor decrypted — and
    /// deleted, every value, by the next start, though the drop shredded no
    /// property.
    #[test]
    fn an_encrypt_whose_column_key_is_dropped_before_it_commits_is_refused_and_changes_nothing() {
        const N: i64 = 20;
        let (admin, graph) = serving(&sealed_store(), N);
        let tad = principal_of("tad", &[7], &["tenant_admin:7"]);
        as_principal(&admin, &tad, &create_key("hr")).expect("the column key");
        let id = pending_id(&as_principal(&admin, &principal("kate", &["key_admin"]), &drop_key("hr")).expect("a request"));
        let dropped = Mutex::new(None);
        let between = Between::new(|| {
            let approve = AdminCmd::ApproveRequest { id: id.clone() };
            *dropped.lock().unwrap_or_else(|e| e.into_inner()) =
                Some(as_principal(&admin, &principal("omar", &["key_admin"]), &approve));
        });
        let encrypted = audited_as(&admin, &tad, &encrypt("salary", "hr"), &between);
        let dropped = dropped.into_inner().unwrap_or_else(|e| e.into_inner());
        dropped
            .expect("the drop landed between the ENCRYPT's checks and its commit")
            .unwrap_or_else(|r| panic!("the drop: {}", r.message));

        let left = shredded_in_the_clear(&admin, &graph);
        assert!(left.is_empty(), "a property reads SHREDDED with its values in the clear: {left:?}");
        assert_eq!(salary_row(&admin), None, "the catalogue records `salary` under a key it no longer holds");
        let refused = encrypted.expect_err("an ENCRYPT committed under a column key dropped after its checks");
        assert!(
            refused.message.contains("column key hr") && refused.message.contains("dropped") && refused.message.contains("nothing was changed"),
            "refused by name: {}",
            refused.message
        );
        // Never encrypted, `salary` is as it was, and the next start deletes
        // none of it.
        assert!(admin.resume_shreds(3_000, &unrecorded).is_empty());
        assert_eq!(graph.plaintext_count("salary").expect("counted"), N as u64, "a value of a property no drop shredded was deleted");
    }

    /// `ENCRYPT` run again over an ACTIVE column, the drop of its key
    /// approved between its checks and its commit, leaves the column
    /// SHREDDED. Committed, it would write the column ACTIVE over the drop's
    /// SHREDDED row, and a later `CREATE COLUMN KEY` of that name would bring
    /// it back to life, its values never rewritten.
    #[test]
    fn an_encrypt_run_again_as_its_column_key_is_dropped_leaves_the_column_shredded() {
        let (admin, _graph) = serving(&sealed_store(), 20);
        let tad = principal_of("tad", &[7], &["tenant_admin:7"]);
        as_principal(&admin, &tad, &create_key("hr")).expect("the column key");
        as_principal(&admin, &tad, &encrypt("salary", "hr")).expect("encrypted");
        assert_eq!(salary_row(&admin).map(|c| c.state), Some(engram_authz::ColumnPhase::Active), "the control");
        let id = pending_id(&as_principal(&admin, &principal("kate", &["key_admin"]), &drop_key("hr")).expect("a request"));
        let dropped = Mutex::new(None);
        let between = Between::new(|| {
            let approve = AdminCmd::ApproveRequest { id: id.clone() };
            *dropped.lock().unwrap_or_else(|e| e.into_inner()) =
                Some(as_principal(&admin, &principal("omar", &["key_admin"]), &approve));
        });
        let again = audited_as(&admin, &tad, &encrypt("salary", "hr"), &between);
        dropped
            .into_inner()
            .unwrap_or_else(|e| e.into_inner())
            .expect("the drop landed between the ENCRYPT's checks and its commit")
            .unwrap_or_else(|r| panic!("the drop: {}", r.message));

        assert_eq!(
            salary_row(&admin).map(|c| c.state),
            Some(engram_authz::ColumnPhase::Shredded),
            "the drop's SHREDDED row was written over"
        );
        as_principal(&admin, &tad, &create_key("hr")).expect("a new key of the dropped one's name");
        let installed = catalog_for(&admin.policy().load(), Realm(7), Namespace(1));
        assert_eq!(
            installed.columns.get("salary").map(|d| d.state),
            Some(engram_graph::ColumnPhase::Shredded),
            "a new key of the dropped one's name brought its column back"
        );
        let refused = again.expect_err("an ENCRYPT committed under a column key dropped after its checks");
        assert!(refused.message.contains("column key hr") && refused.message.contains("dropped"), "{}", refused.message);
    }

    /// A column key a drop destroyed and did not record — a stop or a failure
    /// after the key went, before the shred was — encrypts nothing: `ENCRYPT`
    /// under it is refused by name. Accepted, it would record the property
    /// under that key, and the drop, finished by the next start, would delete
    /// every value of a property it was never asked to shred.
    #[test]
    fn an_encrypt_under_a_column_key_its_drop_destroyed_is_refused() {
        const N: i64 = 20;
        let store = sealed_store();
        let (admin, graph) = serving(&store, N);
        let tad = principal_of("tad", &[7], &["tenant_admin:7"]);
        let made = as_principal(&admin, &tad, &create_key("hr")).expect("the column key");
        let Value::Int(generation) = made.rows[0][1] else {
            panic!("a generation: {:?}", made.rows);
        };
        let ring = store.at_rest().expect("sealed").ring();
        let generation = engram_crypto::KeyEpoch(u32::try_from(generation).expect("a generation"));
        ring.destroy(engram_crypto::KeyId::column(Realm(7), Namespace(1), generation), 1_500)
            .expect("the drop destroyed the key");

        let refused = as_principal(&admin, &tad, &encrypt("salary", "hr"));
        assert_eq!(salary_row(&admin), None, "the catalogue records `salary` under a destroyed column key");
        let refused = refused.expect_err("an ENCRYPT under a destroyed column key");
        assert!(refused.message.contains("column key hr") && refused.message.contains("destroyed"), "{}", refused.message);
        admin.resume_shreds(3_000, &unrecorded);
        assert_eq!(graph.plaintext_count("salary").expect("counted"), N as u64, "the finished drop deleted a property it never shredded");
    }

    /// The values a PENDING column's backfill never reached are deleted
    /// once its key's drop is recorded, outside the locks every
    /// administrative change and every approval take: the deletion takes as
    /// long as there are values, and two administrators of one tenant must
    /// not hold up another's `REVOKE SESSIONS`, or an approval, meanwhile.
    #[test]
    fn a_drop_deleting_values_in_the_clear_holds_up_no_other_administrative_statement() {
        const N: i64 = 20;
        let store = sealed_store();
        plant_pending_salary(&store);
        let (admin, graph) = serving(&store, N);
        let dropping = pending_id(&as_principal(&admin, &principal("kate", &["key_admin"]), &drop_key("hr")).expect("a request"));
        let bind = AdminCmd::BindOrg {
            org: "acme".into(),
            issuer: Some("https://a.example".into()),
            realm: 8,
        };
        let binding = pending_id(&as_principal(&admin, &principal("sam", &["security_admin"]), &bind).expect("a request"));
        let during = Arc::new(Mutex::new(None));
        let (served, seen) = (Arc::clone(&admin), Arc::clone(&during));
        graph.set_column_rewrite_hook_for_test(Some(Arc::new(move |_: &engram_graph::Graph| {
            // The drop is deleting `salary`'s values in the clear.
            let (tx, rx) = std::sync::mpsc::channel();
            let (admin, id) = (Arc::clone(&served), binding.clone());
            std::thread::spawn(move || {
                let sec = principal("sue", &["security_admin"]);
                let revoke = AdminCmd::RevokeSessions {
                    user: AdminUser {
                        subject: "alice".into(),
                        issuer: None,
                    },
                };
                let ran = as_principal(&admin, &sec, &revoke)
                    .and_then(|_| as_principal(&admin, &sec, &AdminCmd::ApproveRequest { id }))
                    .map(|_| ())
                    .map_err(|r| r.message);
                let _ = tx.send(ran);
            });
            *seen.lock().unwrap_or_else(|e| e.into_inner()) = Some(rx.recv_timeout(std::time::Duration::from_secs(5)));
        })));
        let approve = AdminCmd::ApproveRequest { id: dropping };
        as_principal(&admin, &principal("omar", &["key_admin"]), &approve).unwrap_or_else(|r| panic!("the drop: {}", r.message));

        let during = during.lock().unwrap_or_else(|e| e.into_inner()).take();
        assert!(
            matches!(during, Some(Ok(Ok(())))),
            "a REVOKE SESSIONS and an approval waited on a drop deleting values in the clear: {during:?}"
        );
        assert_eq!(graph.plaintext_count("salary").expect("counted"), 0, "the drop left values in the clear");
        assert_eq!(salary_row(&admin).map(|c| c.state), Some(engram_authz::ColumnPhase::Shredded));
    }

    /// A drop that cannot delete the values still in the clear — here, the
    /// property's installed rule moved under the deletion — has still
    /// destroyed its key and recorded the property SHREDDED. It says so, and
    /// that the next start deletes what is left, which it does.
    #[test]
    fn a_drop_that_cannot_delete_the_values_in_the_clear_is_recorded_and_the_next_start_deletes_them() {
        const N: i64 = 20;
        let store = sealed_store();
        plant_pending_salary(&store);
        let (admin, graph) = serving(&store, N);
        let id = pending_id(&as_principal(&admin, &principal("kate", &["key_admin"]), &drop_key("hr")).expect("a request"));
        graph.set_column_rewrite_hook_for_test(Some(Arc::new(|g: &engram_graph::Graph| {
            g.set_columns(engram_graph::ColumnCatalog::default()).expect("columns");
        })));
        let failed = as_principal(&admin, &principal("omar", &["key_admin"]), &AdminCmd::ApproveRequest { id });

        let live = admin.policy().load_full();
        let keys: Vec<String> = live.columns_of(Realm(7), Namespace(1)).map(|g| g.keys.keys().cloned().collect()).unwrap_or_default();
        assert!(keys.is_empty(), "the drop was not recorded: the catalogue still holds column key(s) {keys:?}");
        assert_eq!(salary_row(&admin).map(|c| c.state), Some(engram_authz::ColumnPhase::Shredded));
        let failed = failed.expect_err("the deletion failed");
        assert!(failed.message.contains("SHREDDED") && failed.message.contains("next start"), "{}", failed.message);
        assert_eq!(graph.plaintext_count("salary").expect("counted"), N as u64, "the control: the deletion was stopped");

        // The next start: the graph installs the catalogue's columns, and the
        // shreds are finished.
        graph.set_columns(catalog_for(&live, Realm(7), Namespace(1))).expect("columns");
        let said = admin.resume_shreds(3_000, &unrecorded);
        assert_eq!(graph.plaintext_count("salary").expect("counted"), 0, "the next start left shredded values in the clear: {said:?}");
    }

    // ─── What a column key's records name (the audit follow-ups) ────────────

    /// An executor over `store` serving an empty graph 7/1, with dual
    /// control off: an irreversible statement runs on one principal's word.
    fn serving_alone(store: &Store) -> Arc<Administration> {
        serving_alone_in(store, None)
    }

    /// [`serving_alone`], its catalogue kept in the data directory named
    /// `directory` where there is one, as a server over one opens it.
    fn serving_alone_in(store: &Store, directory: Option<&str>) -> Arc<Administration> {
        let (reg, cap) = catalogue();
        let options = AdminOptions {
            dual_control: false,
            request_window_ms: 60_000,
            clock: tests_boot,
            directory: directory.map(String::from),
            ..AdminOptions::default()
        };
        let admin = Administration::open(store.clone(), reg, cap, PolicySnapshot::new(), options, Box::new(|_| {}))
            .expect("open")
            .admin;
        let graph = Arc::new(engram_graph::Graph::new(store.clone(), Realm(7), Namespace(1)));
        let resolver: Arc<engram_bolt::GraphResolver> = Arc::new(move |r: Realm, ns: Namespace| {
            if (r, ns) == (Realm(7), Namespace(1)) {
                Ok(Arc::clone(&graph))
            } else {
                Err(engram_bolt::ResolveError::NotServed)
            }
        });
        admin.set_graphs(resolver);
        admin
    }

    /// Every record of a column key names the graph it belongs to and the
    /// key — `CREATE`, `ROTATE`, `ROTATE … RESEAL` and `DROP COLUMN KEY`,
    /// each run alone and each approved: a tenant's graphs each have keys of
    /// their own, and a record naming the realm alone said neither whose
    /// graph's key it was nor which.
    #[test]
    fn every_column_key_record_names_its_graph_and_key() {
        let kate = principal("kate", &["key_admin"]);
        let omar = principal("omar", &["key_admin"]);
        let named = |kept: &Kept| -> Vec<String> {
            kept.taken()
                .into_iter()
                .filter_map(|e| match e {
                    AuditEvent::Key {
                        op,
                        key_realm,
                        namespace,
                        column_key,
                        ..
                    } => {
                        assert_eq!(
                            (key_realm, namespace, column_key.as_ref().map(|k| k.0.as_str())),
                            (Realm(7), Some(Namespace(1)), Some("hr")),
                            "the record of {op} names its graph and its key"
                        );
                        Some(op)
                    }
                    _ => None,
                })
                .collect()
        };
        let kept = Kept::default();

        let alone = serving_alone(&sealed_store());
        for (who, src) in [
            (tad(), "CREATE COLUMN KEY hr ON GRAPH 7/1"),
            (tad(), "ROTATE COLUMN KEY hr ON GRAPH 7/1"),
            (tad(), RESEAL),
            (kate.clone(), "DROP COLUMN KEY hr ON GRAPH 7/1 CASCADE"),
        ] {
            audited_as(&alone, &who, &statement(src), &kept).unwrap_or_else(|r| panic!("{src}: {}", r.message));
        }
        assert_eq!(
            named(&kept),
            ["create column key", "rotate column key", "reseal column key", "destroy column key"],
            "each run alone"
        );

        let (approved, _graph) = serving(&sealed_store(), 0);
        audited_as(&approved, &tad(), &statement("CREATE COLUMN KEY hr ON GRAPH 7/1"), &kept).expect("the column key");
        for (who, src) in [(tad(), RESEAL), (kate, "DROP COLUMN KEY hr ON GRAPH 7/1 CASCADE")] {
            let asked = audited_as(&approved, &who, &statement(src), &kept).unwrap_or_else(|r| panic!("{src}: {}", r.message));
            let approve = AdminCmd::ApproveRequest { id: pending_id(&asked) };
            audited_as(&approved, &omar, &approve, &kept).unwrap_or_else(|r| panic!("approving {src}: {}", r.message));
        }
        assert_eq!(
            named(&kept),
            ["create column key", "reseal column key", "destroy column key"],
            "and approved"
        );
    }

    /// `DROP COLUMN KEY … CASCADE` run alone — dual control off — puts its
    /// statement on the record before the key's destruction, as `DROP
    /// NAMESPACE` run alone does: without it the trail held that a column
    /// key was destroyed, and not the statement that destroyed it. The
    /// statement's digest is one no other record carries, so a record of
    /// zeros in its place is told apart.
    #[test]
    fn a_column_key_dropped_without_dual_control_records_its_statement() {
        const STATED: [u8; 32] = [0x5a; 32];
        let admin = serving_alone(&sealed_store());
        by_tad(&admin, "CREATE COLUMN KEY hr ON GRAPH 7/1");
        let kept = Kept::default();
        let share = engram_bolt::AuditShare::Realm(SYSTEM_REALM);
        stated_as(&admin, &principal("kate", &["key_admin"]), &drop_key("hr"), &kept, share, STATED)
            .unwrap_or_else(|r| panic!("the drop: {}", r.message));
        let taken: Vec<String> = kept
            .taken()
            .iter()
            .map(|e| match e {
                AuditEvent::Ddl { command, statement, .. } => format!("ddl {command} {}", statement.0 == STATED),
                AuditEvent::Key { op, .. } => format!("key {op}"),
                other => other.name().to_string(),
            })
            .collect();
        assert_eq!(
            taken,
            ["ddl DROP COLUMN KEY true", "key destroy column key"],
            "the statement, by its digest, then the destruction"
        );
    }

    /// A `DROP COLUMN KEY … CASCADE`'s own record of the key's destruction,
    /// run alone or approved, counts the values of its properties still in
    /// the clear that the drop deletes, as `values_deleted` (the owner's
    /// decision of 2026-10-17): counted before the drop is made, as the
    /// record of a drop the next start goes on with counts them. The count
    /// was only in the statement's result, which the trail does not keep.
    #[test]
    fn a_drop_column_keys_own_record_counts_the_values_it_deletes() {
        const N: i64 = 20;
        let (kate, omar) = (principal("kate", &["key_admin"]), principal("omar", &["key_admin"]));
        // What each record of the key's destruction counts.
        let counted = |kept: &Kept| -> Vec<Option<u64>> {
            kept.taken()
                .into_iter()
                .filter_map(|e| match e {
                    AuditEvent::Key { op, values_deleted, .. } if op == "destroy column key" => Some(values_deleted),
                    _ => None,
                })
                .collect()
        };
        // The values the drop's result says it deleted.
        let deleted = |done: &QueryResult| -> Value {
            let i = done.columns.iter().position(|c| c == "values_deleted").expect("a values_deleted column");
            done.rows[0][i].clone()
        };

        // Approved: `salary` PENDING under `hr`, N of its values in the clear.
        let store = sealed_store();
        plant_pending_salary(&store);
        let (admin, graph) = serving(&store, N);
        let kept = Kept::default();
        let asked = audited_as(&admin, &kate, &drop_key("hr"), &kept).unwrap_or_else(|r| panic!("the drop: {}", r.message));
        let approve = AdminCmd::ApproveRequest { id: pending_id(&asked) };
        audited_as(&admin, &omar, &approve, &kept).unwrap_or_else(|r| panic!("its approval: {}", r.message));
        assert_eq!(graph.plaintext_count("salary").expect("counted"), 0, "the control: the approved drop left values in the clear");
        assert_eq!(
            counted(&kept),
            vec![Some(N as u64)],
            "an approved drop's record of the key's destruction does not count the values it deletes"
        );

        // Run alone, dual control off.
        let store = sealed_store();
        plant_pending_salary(&store);
        drop(serving(&store, N));
        let alone = serving_alone(&store);
        let kept = Kept::default();
        let done = audited_as(&alone, &kate, &drop_key("hr"), &kept).unwrap_or_else(|r| panic!("the drop: {}", r.message));
        assert_eq!(deleted(&done), Value::Int(N), "the control: the drop run alone deleted its values in the clear");
        assert_eq!(
            counted(&kept),
            vec![Some(N as u64)],
            "a drop run alone has a record of the key's destruction that does not count the values it deletes"
        );
    }

    /// A sink that keeps every record a statement made, as [`Kept`] does,
    /// and runs `then` once, as it takes the record of a column key's
    /// destruction: when a `DROP COLUMN KEY` has counted the values it
    /// deletes from the clear, and has not yet taken the lock its shred
    /// holds.
    struct AtDestruction<F: Fn() + Send + Sync> {
        kept: Kept,
        then: F,
        ran: std::sync::atomic::AtomicBool,
    }

    impl<F: Fn() + Send + Sync> AtDestruction<F> {
        fn new(then: F) -> Self {
            AtDestruction {
                kept: Kept::default(),
                then,
                ran: std::sync::atomic::AtomicBool::new(false),
            }
        }
    }

    impl<F: Fn() + Send + Sync> engram_bolt::AuditSink for AtDestruction<F> {
        fn record(
            &self,
            at: u64,
            realm: Realm,
            who: Option<&engram_authz::Principal>,
            event: AuditEvent,
        ) -> Result<Option<engram_bolt::AuditTicket>, engram_bolt::AuditRefused> {
            engram_bolt::AuditSink::record(&self.kept, at, realm, who, event)
        }

        fn record_durable(
            &self,
            at: u64,
            realm: Realm,
            who: Option<&engram_authz::Principal>,
            event: AuditEvent,
        ) -> Result<(), engram_bolt::AuditRefused> {
            let destroying = matches!(&event, AuditEvent::Key { op, .. } if op == "destroy column key");
            engram_bolt::AuditSink::record_durable(&self.kept, at, realm, who, event)?;
            if destroying && !self.ran.swap(true, std::sync::atomic::Ordering::SeqCst) {
                (self.then)();
            }
            Ok(())
        }
    }

    /// A property encrypted under a column key after the key's drop counted
    /// the values it deletes from the clear, and before the drop took the
    /// lock its shred holds, refuses the drop, run alone or approved, by
    /// name, and nothing is destroyed. Shredded with the others, its values
    /// in the clear were deleted with theirs, and the record of the key's
    /// destruction (the owner's decision of 2026-10-17) counted fewer values
    /// than the drop deleted. Run again, or approved again, the drop counts
    /// every value it deletes.
    ///
    /// The property is `name`, its `ENCRYPT` stopped — the process killed —
    /// after its backfill's first batch, so it is `PENDING` with values
    /// still in the clear as the drop's record is taken.
    #[test]
    fn a_property_encrypted_under_a_column_key_after_its_drop_counted_refuses_the_drop() {
        const N: i64 = 600;
        let (kate, omar) = (principal("kate", &["key_admin"]), principal("omar", &["key_admin"]));
        // What each record of the key's destruction counts.
        let counted = |kept: &Kept| -> Vec<Option<u64>> {
            kept.taken()
                .into_iter()
                .filter_map(|e| match e {
                    AuditEvent::Key { op, values_deleted, .. } if op == "destroy column key" => Some(values_deleted),
                    _ => None,
                })
                .collect()
        };
        // The values of graph 7/1's key's properties in the clear.
        let in_the_clear = |graph: &engram_graph::Graph| graph.plaintext_count("salary").expect("counted") + graph.plaintext_count("name").expect("counted");
        // `name` encrypted under `hr` by the tenant's administrator, its
        // backfill stopped after its first batch: whether it was stopped, and
        // the values in the clear the drop then goes on over.
        let encrypt_name = |admin: &Administration, graph: &engram_graph::Graph| -> (bool, u64) {
            let stopped =
                engram_observe::with_crash_at("columns.between_backfilled_rows", || as_principal(admin, &tad(), &encrypt("name", "hr")))
                    .is_err();
            (stopped, in_the_clear(graph))
        };
        let refused_by_name = |first: Result<QueryResult, AdminRefusal>, kept: &Kept, met: Option<(bool, u64)>, how: &str| {
            let Some((true, left)) = met else {
                panic!("{how}: the fixture: `name`'s ENCRYPT did not run, or was not stopped, between the count and the shred: {met:?}");
            };
            assert!(left > N as u64, "{how}: the fixture: `name` has no values left in the clear ({left} in all)");
            match first {
                Ok(_) => panic!(
                    "{how}: the drop went on over {left} value(s) in the clear, and its record of the key's destruction counts {:?}: a property encrypted under the key after the count was shredded with the others",
                    counted(kept)
                ),
                Err(r) => assert!(
                    r.message.contains("counted: `salary`; now: `name`, `salary`") && r.message.contains("nothing was destroyed"),
                    "{how}: refused, but not by name: {}",
                    r.message
                ),
            }
            left
        };

        // Approved.
        let store = sealed_store();
        plant_pending_salary(&store);
        let (admin, graph) = serving(&store, N);
        let generations = hr_generations(&admin);
        let asked = audited_as(&admin, &kate, &drop_key("hr"), &Kept::default()).unwrap_or_else(|r| panic!("the drop: {}", r.message));
        let approve = AdminCmd::ApproveRequest { id: pending_id(&asked) };
        let met = Mutex::new(None);
        let at = AtDestruction::new(|| {
            *met.lock().unwrap_or_else(|e| e.into_inner()) = Some(encrypt_name(&admin, &graph));
        });
        let first = audited_as(&admin, &omar, &approve, &at);
        let left = refused_by_name(first, &at.kept, *met.lock().unwrap_or_else(|e| e.into_inner()), "approved");
        assert_eq!(hr_generations(&admin), generations, "the refused drop changed the key");
        assert!(generations.iter().all(|g| !destroyed(&store, *g)), "the refused drop destroyed a generation of the key");
        assert_eq!(in_the_clear(&graph), left, "the refused drop deleted values from the clear");
        // Still pending: approved again, it counts what it deletes.
        let kept = Kept::default();
        audited_as(&admin, &omar, &approve, &kept).unwrap_or_else(|r| panic!("approved again: {}", r.message));
        assert_eq!(in_the_clear(&graph), 0, "the control: the drop approved again left values in the clear");
        assert_eq!(counted(&kept), vec![Some(left)], "approved again, the drop's record does not count what it deletes");

        // Run alone, dual control off.
        let store = sealed_store();
        plant_pending_salary(&store);
        let (served, graph) = serving(&store, N);
        drop(served);
        let alone = serving_alone(&store);
        let generations = hr_generations(&alone);
        let met = Mutex::new(None);
        let at = AtDestruction::new(|| {
            *met.lock().unwrap_or_else(|e| e.into_inner()) = Some(encrypt_name(&alone, &graph));
        });
        let first = audited_as(&alone, &kate, &drop_key("hr"), &at);
        let left = refused_by_name(first, &at.kept, *met.lock().unwrap_or_else(|e| e.into_inner()), "run alone");
        assert_eq!(hr_generations(&alone), generations, "the refused drop changed the key");
        assert!(generations.iter().all(|g| !destroyed(&store, *g)), "the refused drop destroyed a generation of the key");
        assert_eq!(in_the_clear(&graph), left, "the refused drop deleted values from the clear");
        // Run again, it counts what it deletes.
        let kept = Kept::default();
        let done = audited_as(&alone, &kate, &drop_key("hr"), &kept).unwrap_or_else(|r| panic!("run again: {}", r.message));
        let i = done.columns.iter().position(|c| c == "values_deleted").expect("a values_deleted column");
        assert_eq!(done.rows[0][i], Value::Int(left as i64), "the control: the drop run again did not delete every value left in the clear");
        assert_eq!(counted(&kept), vec![Some(left)], "run again, the drop's record does not count what it deletes");
    }

    /// `ROTATE COLUMN KEY … RESEAL` and `DESTROY KEYS` run alone — dual
    /// control off — put their statement on the record before what they
    /// destroy, as `DROP COLUMN KEY` and `DROP NAMESPACE` run alone do:
    /// without it the trail held that a key's old generations, or a tenant's
    /// keys, were destroyed, and not the statement that destroyed them.
    #[test]
    fn a_reseal_and_a_tenant_shred_without_dual_control_record_their_statements() {
        const STATED: [u8; 32] = [0x5b; 32];
        let admin = serving_alone(&sealed_store());
        by_tad(&admin, "CREATE COLUMN KEY hr ON GRAPH 7/1");
        by_tad(&admin, "ROTATE COLUMN KEY hr ON GRAPH 7/1");
        let share = engram_bolt::AuditShare::Realm(SYSTEM_REALM);
        for (who, src, first) in [
            (tad(), RESEAL, ["ddl ROTATE COLUMN KEY RESEAL true", "key reseal column key"]),
            (principal("kate", &["key_admin"]), "DESTROY KEYS FOR REALM 7", ["ddl DESTROY KEYS true", "key destroy"]),
        ] {
            let kept = Kept::default();
            stated_as(&admin, &who, &statement(src), &kept, share, STATED).unwrap_or_else(|r| panic!("{src}: {}", r.message));
            let taken: Vec<String> = kept
                .taken()
                .iter()
                .map(|e| match e {
                    AuditEvent::Ddl { command, statement, .. } => format!("ddl {command} {}", statement.0 == STATED),
                    AuditEvent::Key { op, .. } => format!("key {op}"),
                    other => other.name().to_string(),
                })
                .collect();
            assert_eq!(
                taken.iter().take(2).map(String::as_str).collect::<Vec<_>>(),
                first,
                "{src}: the statement, by its digest, then the destruction: {taken:?}"
            );
        }
    }

    /// Every DDL record of a statement on keys, a namespace, an
    /// organisation's binding or a column names what the statement acted on
    /// (the remediation plan's audit follow-ups): the realm and the graph,
    /// the organisation and its issuer, the column key and the property —
    /// each run alone, as with dual control off they run at once. They named
    /// no target, and `CREATE NAMESPACE` and an organisation bound at once
    /// had no other record beside theirs: the trail held that a namespace
    /// was declared, and an organisation bound, and not which.
    #[test]
    fn every_ddl_record_names_what_its_statement_acted_on() {
        let admin = serving_alone(&sealed_store());
        let (sam, sue, kate) = (
            principal("sam", &["server_admin"]),
            principal("sue", &["security_admin"]),
            principal("kate", &["key_admin"]),
        );
        let graph = || DdlTarget::graph(Realm(7), Namespace(1));
        let kept = Kept::default();
        for (who, src, target) in [
            (sam.clone(), "CREATE NAMESPACE 5 AS OVERLAY FOR REALM 7", DdlTarget::graph(Realm(7), Namespace(5))),
            (sam, "CREATE NAMESPACE 6 AS SYSTEM", DdlTarget::graph(SYSTEM_REALM, Namespace(6))),
            (
                sue.clone(),
                "BIND ORG 'acme-org' ISSUER 'https://a.example' TO REALM 8",
                DdlTarget::organisation("acme-org", "https://a.example", Some(Realm(8))),
            ),
            (
                sue,
                "UNBIND ORG 'acme-org' ISSUER 'https://a.example'",
                DdlTarget::organisation("acme-org", "https://a.example", None),
            ),
            (tad(), "CREATE COLUMN KEY hr ON GRAPH 7/1", graph().column_key("hr")),
            (tad(), "ROTATE COLUMN KEY hr ON GRAPH 7/1", graph().column_key("hr")),
            (kate.clone(), "ROTATE KEYS FOR REALM 7", DdlTarget::realm(Realm(7))),
            (
                tad(),
                "ALTER PROPERTY salary ON GRAPH 7/1 ENCRYPT WITH KEY hr",
                graph().property("salary").column_key("hr"),
            ),
            (tad(), "ALTER PROPERTY salary ON GRAPH 7/1 AUDIT READS", graph().property("salary").column_key("hr")),
            (tad(), "ALTER PROPERTY salary ON GRAPH 7/1 DECRYPT FORCE", graph().property("salary").column_key("hr")),
            (kate, "DROP COLUMN KEY hr ON GRAPH 7/1 CASCADE", graph().column_key("hr")),
        ] {
            audited_as(&admin, &who, &statement(src), &kept).unwrap_or_else(|r| panic!("{src}: {}", r.message));
            let named: Vec<Option<DdlTarget>> = kept
                .taken()
                .into_iter()
                .filter_map(|e| match e {
                    AuditEvent::Ddl { target, .. } => Some(target.map(|t| *t)),
                    _ => None,
                })
                .collect();
            assert_eq!(named, vec![Some(target)], "{src}: its DDL record does not name what it acted on");
        }
    }

    /// What a boot destroys or deletes is on the audit trail before it does
    /// it (the remediation plan's audit follow-ups), as the drop of a column
    /// key the boot goes on with is: the generations of a dropped
    /// namespace's column keys its drop left live, a stopped reseal's old
    /// generations, and a shredded property's values left in the clear. Each
    /// was only logged. A trail that does not take the record stops it there,
    /// with nothing destroyed, and the next start goes on with it.
    #[test]
    fn a_boot_destroying_keys_or_shredded_values_is_audited() {
        let kept = Mutex::new(Vec::new());
        let keeping = |r: Realm, e: AuditEvent| -> Result<(), String> {
            kept.lock().unwrap_or_else(|e| e.into_inner()).push((r, e));
            Ok(())
        };
        let refusing = |_: Realm, _: AuditEvent| -> Result<(), String> { Err("the trail is full".into()) };
        let recorded = || std::mem::take(&mut *kept.lock().unwrap_or_else(|e| e.into_inner()));
        let op_of = |e: &AuditEvent| match e {
            AuditEvent::Key { op, .. } => op.clone(),
            other => other.name().to_string(),
        };

        // A generation of a dropped namespace's column key its drop left live.
        let (store, table) = store_before_the_record();
        let (admin, _graph) = serving(&store, 20);
        salary_under_hr(&admin, false);
        let late = dropped_with_a_late_generation_unrecorded(&admin, &table);
        drop(admin);
        let (admin, _graph) = serving(&store, 0);
        let said = admin.resume_shreds(3_000, &refusing);
        assert!(!destroyed(&store, late), "a boot destroyed a generation it could not record destroying: {said:?}");
        let said = admin.resume_shreds(3_000, &keeping);
        assert!(destroyed(&store, late), "the next start left generation {late} live: {said:?}");
        let records = recorded();
        assert!(
            records.iter().any(|(r, e)| *r == Realm(7)
                && matches!(e, AuditEvent::Key { op, key_realm: Realm(7), namespace: Some(Namespace(1)), .. }
                    if op == "destroy column key generations of a dropped namespace at boot")),
            "the destruction of a dropped namespace's live generations is not on the record: {:?}",
            records.iter().map(|(_, e)| op_of(e)).collect::<Vec<_>>()
        );

        // A stopped reseal's old generation.
        let store = sealed_store();
        let (admin, old, _new) = a_reseal_stopped_before_it_destroyed_its_old_generation(&store);
        let said = admin.resume_reseals(3_000, &refusing);
        assert!(!destroyed(&store, old), "a boot finished a reseal it could not record: {said:?}");
        let said = admin.resume_reseals(3_000, &keeping);
        assert!(destroyed(&store, old), "the next start did not finish the reseal: {said:?}");
        let records = recorded();
        assert!(
            records.iter().any(|(r, e)| *r == Realm(7)
                && matches!(e, AuditEvent::Key { op, namespace: Some(Namespace(1)), column_key: Some(k), .. }
                    if op == "reseal column key resumed at boot" && k.0 == "hr")),
            "the reseal a boot finished is not on the record: {:?}",
            records.iter().map(|(_, e)| op_of(e)).collect::<Vec<_>>()
        );

        // A shredded property's values left in the clear.
        const N: i64 = 20;
        let store = sealed_store();
        let (admin, _graph) = serving(&store, N);
        let salary = CatalogueRow::EncryptedProperty {
            realm: Realm(7),
            ns: Namespace(1),
            property: "salary".into(),
            searchable: false,
            key: "hr".into(),
            audit_reads: false,
            state: engram_authz::ColumnPhase::Shredded,
        };
        plant(&store, &[(&salary, sealed_key(&store, &salary))]);
        drop(admin);
        let (admin, graph) = serving(&store, 0);
        graph
            .set_columns(catalog_for(&admin.policy().load(), Realm(7), Namespace(1)))
            .expect("columns");
        let said = admin.resume_shreds(3_000, &refusing);
        assert_eq!(graph.plaintext_count("salary").expect("counted"), N as u64, "a boot deleted values it could not record deleting: {said:?}");
        let said = admin.resume_shreds(3_000, &keeping);
        assert_eq!(graph.plaintext_count("salary").expect("counted"), 0, "the next start left shredded values in the clear: {said:?}");
        let records = recorded();
        assert!(
            records.iter().any(|(r, e)| *r == Realm(7)
                && matches!(e, AuditEvent::Key { op, column_key: Some(k), values_deleted: Some(v), .. }
                    if op == "delete shredded values at boot" && k.0 == "hr" && *v == N as u64)),
            "the deletion of a shredded property's values left in the clear is not on the record: {:?}",
            records.iter().map(|(_, e)| op_of(e)).collect::<Vec<_>>()
        );
    }

    /// A write to a property whose column key's drop a stop interrupted —
    /// the key destroyed, its properties not yet recorded shredded — made
    /// before the next start has finished that drop, is refused as a write
    /// to a shredded property is: by name. The start installs the graph's
    /// columns from the catalogue as it stands, which still holds the key,
    /// and finishes the drop off its path; meanwhile the write met the
    /// destroyed key and was refused as keys being unavailable, which a
    /// client retries and an operator chases, for a key gone for good.
    #[test]
    fn a_write_to_a_shredded_column_before_the_boot_finishes_its_drop_is_refused_as_shredded() {
        let store = sealed_store();
        let (admin, _graph) = serving(&store, 5);
        let made = by_tad(&admin, "CREATE COLUMN KEY hr ON GRAPH 7/1");
        by_tad(&admin, "ALTER PROPERTY salary ON GRAPH 7/1 ENCRYPT WITH KEY hr");
        let Value::Int(generation) = made.rows[0][1] else {
            panic!("a generation: {:?}", made.rows);
        };
        let generation = engram_crypto::KeyEpoch(u32::try_from(generation).expect("a generation"));
        store
            .at_rest()
            .expect("sealed")
            .ring()
            .destroy(engram_crypto::KeyId::column(Realm(7), Namespace(1), generation), 1_500)
            .expect("the drop destroyed the key, and stopped");

        // The next start, before it has finished the drop.
        let (admin, graph) = serving(&store, 0);
        graph
            .set_columns(catalog_for(&admin.policy().load(), Realm(7), Namespace(1)))
            .expect("columns");
        let as_shredded = |when: &str| {
            for q in [
                "CREATE (:P {name: 'after', salary: 'salarymarker-after'})",
                "MATCH (n:P {name: 'p1'}) SET n.salary = 'salarymarker-after'",
            ] {
                let refused = read_as(&graph, &["salary"], &[], q).expect_err("a write to a property whose key is destroyed");
                assert!(
                    refused.contains("`salary`") && refused.contains("destroyed") && !refused.starts_with("unavailable"),
                    "{when}, {q} was not refused as a write to a shredded property: {refused}"
                );
            }
        };
        as_shredded("before the start finished the drop");
        admin.resume_shreds(3_000, &unrecorded);
        as_shredded("once it has");
    }

    /// Graph 7/1 as the next start finds a `DROP COLUMN KEY hr … CASCADE` a
    /// stop interrupted: `salary` PENDING under `hr`, `n` of its values that
    /// its backfill never reached in the clear, every generation of `hr`
    /// destroyed, and the catalogue not yet told — the graph's columns
    /// installed as the catalogue records them.
    fn a_drop_a_stop_interrupted(n: i64) -> (Arc<Administration>, Arc<engram_graph::Graph>) {
        let store = sealed_store();
        plant_pending_salary(&store);
        let (admin, graph) = serving(&store, n);
        let ring = store.at_rest().expect("sealed").ring();
        for g in hr_generations(&admin) {
            ring.destroy(engram_crypto::KeyId::column(Realm(7), Namespace(1), engram_crypto::KeyEpoch(g)), 1_500)
                .expect("the drop destroyed the key, and stopped");
        }
        graph
            .set_columns(catalog_for(&admin.policy().load(), Realm(7), Namespace(1)))
            .expect("columns");
        (admin, graph)
    }

    /// The records of column key `hr` a boot's trail took, under the realm
    /// each was filed in.
    fn records_of_hr(kept: &Mutex<Vec<(Realm, AuditEvent)>>) -> Vec<(Realm, AuditEvent)> {
        kept.lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|(_, e)| matches!(e, AuditEvent::Key { column_key: Some(k), .. } if k.0 == "hr"))
            .cloned()
            .collect()
    }

    /// A drop a stop interrupted is on the audit trail before the next start
    /// goes on with it (the remediation plan's audit follow-ups): a trail
    /// that does not take the record stops it there, with nothing changed —
    /// the key, destroyed, opens nothing, and a write to its properties is
    /// refused by name meanwhile — and the start after finishes it, on the
    /// record. Gone on unrecorded, the drop left the catalogue no key to find
    /// it by again, and nothing ever recorded it.
    #[test]
    fn a_drop_the_boot_cannot_record_is_left_unfinished_and_the_next_start_finishes_it() {
        const N: i64 = 20;
        let (admin, graph) = a_drop_a_stop_interrupted(N);
        let refusing = |_: Realm, _: AuditEvent| -> Result<(), String> { Err("the trail is full".into()) };
        let said = admin.resume_shreds(3_000, &refusing);
        assert!(!hr_generations(&admin).is_empty(), "a drop the audit trail did not take went on: {said:?}");
        assert_eq!(salary_row(&admin).map(|c| c.state), Some(engram_authz::ColumnPhase::Pending), "{said:?}");
        assert_eq!(graph.plaintext_count("salary").expect("counted"), N as u64, "{said:?}");
        assert!(
            said.iter()
                .any(|l| l.contains("column key hr") && l.contains("the trail is full") && l.contains("next start")),
            "the start says why the drop did not go on, and when it does: {said:?}"
        );

        // The next start, whose trail takes the record.
        let kept = Mutex::new(Vec::new());
        let keeping = |r: Realm, e: AuditEvent| -> Result<(), String> {
            kept.lock().unwrap_or_else(|e| e.into_inner()).push((r, e));
            Ok(())
        };
        let said = admin.resume_shreds(3_000, &keeping);
        assert!(hr_generations(&admin).is_empty(), "the next start did not finish the drop: {said:?}");
        assert_eq!(salary_row(&admin).map(|c| c.state), Some(engram_authz::ColumnPhase::Shredded), "{said:?}");
        assert_eq!(graph.plaintext_count("salary").expect("counted"), 0, "{said:?}");
        let recorded = records_of_hr(&kept);
        assert_eq!(recorded.len(), 1, "one record of the drop: {recorded:?}");
        assert!(
            matches!(
                &recorded[0],
                (Realm(7), AuditEvent::Key { op, key_realm: Realm(7), namespace: Some(Namespace(1)), values_deleted: Some(v), .. })
                    if op == "destroy column key resumed at boot" && *v == N as u64
            ),
            "the record names the graph, under the key's realm, and counts the values in the clear it deletes: {recorded:?}"
        );
        assert!(
            said.iter().any(|l| l.contains("column key hr") && l.contains(&format!("{N} of their values left in the clear were deleted"))),
            "the start says how many values it deleted: {said:?}"
        );
    }

    /// A drop the next start goes on with counts its values left in the
    /// clear under the graph's maintenance view, as every access is made once
    /// the store's boot has completed: the start's thread goes on with it
    /// beside the serving server, and counted with no view the read was
    /// refused by a panic that ended the thread, the drop never going on.
    #[test]
    fn a_drop_the_boot_resumes_counts_its_values_under_the_graphs_view() {
        const N: i64 = 20;
        let store = sealed_store();
        plant_pending_salary(&store);
        let (admin, graph) = serving(&store, N);
        let ring = store.at_rest().expect("sealed").ring();
        for g in hr_generations(&admin) {
            ring.destroy(engram_crypto::KeyId::column(Realm(7), Namespace(1), engram_crypto::KeyEpoch(g)), 1_500)
                .expect("the drop destroyed the key, and stopped");
        }
        graph
            .set_columns(catalog_for(&admin.policy().load(), Realm(7), Namespace(1)))
            .expect("columns");
        // The boot has completed: from here every access needs a view.
        store.require_key_views();
        let kept = Mutex::new(Vec::new());
        let keeping = |r: Realm, e: AuditEvent| -> Result<(), String> {
            kept.lock().unwrap_or_else(|e| e.into_inner()).push((r, e));
            Ok(())
        };
        let said = admin.resume_shreds(3_000, &keeping);
        assert!(hr_generations(&admin).is_empty(), "the drop did not go on: {said:?}");
        assert_eq!(salary_row(&admin).map(|c| c.state), Some(engram_authz::ColumnPhase::Shredded), "{said:?}");
        let recorded = records_of_hr(&kept);
        assert!(
            matches!(
                recorded.first(),
                Some((Realm(7), AuditEvent::Key { op, values_deleted: Some(v), .. }))
                    if op == "destroy column key resumed at boot" && *v == N as u64
            ),
            "the drop's record does not count the values in the clear it deletes: {recorded:?}"
        );
        assert_eq!(
            graph.under_maintenance_view(|| graph.plaintext_count("salary").expect("counted")).expect("counted under the view"),
            0,
            "{said:?}"
        );
    }

    /// The next start over `store`, as [`restarted`], but resuming what it
    /// finishes as the server's `backfill-resume` thread does: once the boot
    /// has completed, so with the store refusing every access made with no
    /// key view.
    fn resumed_after_the_boot(store: &Store) -> (Arc<Administration>, Arc<engram_graph::Graph>, Vec<String>) {
        let (admin, graph) = serving(store, 0);
        graph
            .set_columns(catalog_for(&admin.policy().load(), Realm(7), Namespace(1)))
            .expect("columns");
        store.require_key_views();
        let said = resumed_under_views(&admin);
        (admin, graph, said)
    }

    /// What a boot finishes, as [`boot_resumes`] runs it, every store access
    /// it makes counted if it was made with no key view (L-1539). Once the
    /// boot has completed the store refuses such an access — a read by a
    /// panic, a write or a key by the error that names it — and counts it,
    /// and none is allowed here: a write refused so would leave the job to
    /// fail at every start, and its outcome alone would not say why.
    fn resumed_under_views(admin: &Administration) -> Vec<String> {
        let (said, trace) = engram_observe::with_trace(|| boot_resumes(admin));
        assert_eq!(
            trace.counters().get("store.accesses refused with no key view").copied(),
            None,
            "a job the start resumed reached the store with no key view: {said:?}"
        );
        said
    }

    /// What a start finishes runs beside the server it starts, on a thread
    /// of its own, once the boot has completed — and so with the store
    /// refusing every access made with no key view: a read with none is
    /// refused by a panic that ends the thread, leaving the job unfinished
    /// until the next start, its values in the clear meanwhile. The thread
    /// raced the end of the boot, so whether an access with no view was
    /// served or refused depended on which came first. Each kind of job a
    /// stop leaves — a backfill, a return to plaintext, a reseal, a shred's
    /// values left in the clear, a drop of a column key after it destroyed
    /// the key, a dropped namespace's live generation and the column
    /// catalogue its drop left — is finished by a start whose store already
    /// requires a view, and no access the start makes is made with none.
    #[test]
    fn every_job_a_start_resumes_is_finished_once_the_boot_has_completed() {
        const N: i64 = 20;
        let counted = |graph: &engram_graph::Graph| {
            graph
                .under_maintenance_view(|| graph.plaintext_count("salary").expect("counted"))
                .expect("counted under the graph's view")
        };

        // A backfill a stop interrupted.
        let store = sealed_store();
        plant_pending_salary(&store);
        drop(serving(&store, N));
        let (admin, graph, said) = resumed_after_the_boot(&store);
        assert_eq!(salary_row(&admin).map(|c| c.state), Some(engram_authz::ColumnPhase::Active), "the backfill: {said:?}");
        assert_eq!(counted(&graph), 0, "the backfill left salaries in the clear: {said:?}");

        // A return to plaintext a stop interrupted.
        let store = sealed_store();
        let (admin, graph) = serving(&store, 600);
        salary_under_hr(&admin, false);
        let id = pending_id(&by_tad(&admin, "ALTER PROPERTY salary ON GRAPH 7/1 DECRYPT FORCE"));
        let encrypted = graph.column_catalog();
        graph.set_column_rewrite_hook_for_test(Some(Arc::new(move |g: &engram_graph::Graph| {
            let encrypted = encrypted.clone();
            g.set_column_rewrite_hook_for_test(Some(Arc::new(move |g: &engram_graph::Graph| {
                g.set_columns(encrypted.clone()).expect("columns");
            })));
        })));
        approved_by_omar(&admin, &id).expect_err("the control: the rewrite stopped");
        drop((admin, graph));
        let (admin, graph, said) = resumed_after_the_boot(&store);
        assert_eq!(salary_row(&admin), None, "the return to plaintext was not finished: {said:?}");
        assert_eq!(salaries_read(&graph, &[]), written(600), "a decrypted value is left sealed: {said:?}");

        // A reseal a stop interrupted before it destroyed its old generation.
        let store = sealed_store();
        let (admin, old, _new) = a_reseal_stopped_before_it_destroyed_its_old_generation(&store);
        drop(admin);
        let (_admin, _graph, said) = resumed_after_the_boot(&store);
        assert!(destroyed(&store, old), "the reseal was not finished: {said:?}");

        // A shredded property's values left in the clear.
        let store = sealed_store();
        let (admin, _graph) = serving(&store, N);
        let salary = CatalogueRow::EncryptedProperty {
            realm: Realm(7),
            ns: Namespace(1),
            property: "salary".into(),
            searchable: false,
            key: "hr".into(),
            audit_reads: false,
            state: engram_authz::ColumnPhase::Shredded,
        };
        plant(&store, &[(&salary, sealed_key(&store, &salary))]);
        drop(admin);
        let (_admin, graph, said) = resumed_after_the_boot(&store);
        assert_eq!(counted(&graph), 0, "a shredded property's values were left in the clear: {said:?}");

        // A drop a stop interrupted after it destroyed its key.
        let (admin, graph) = a_drop_a_stop_interrupted(N);
        let store = admin.store.clone();
        drop((admin, graph));
        let (admin, graph, said) = resumed_after_the_boot(&store);
        assert!(hr_generations(&admin).is_empty(), "the drop was not finished: {said:?}");
        assert_eq!(salary_row(&admin).map(|c| c.state), Some(engram_authz::ColumnPhase::Shredded), "{said:?}");
        assert_eq!(counted(&graph), 0, "the drop left salaries in the clear: {said:?}");

        // A dropped namespace whose drop left a generation of its column
        // keys live, and the column catalogue that names it.
        let (store, table) = store_before_the_record();
        let (admin, _graph) = serving(&store, N);
        salary_under_hr(&admin, false);
        let late = dropped_with_a_late_generation_unrecorded(&admin, &table);
        drop(admin);
        let (admin, _graph) = serving(&store, 0);
        store.require_key_views();
        let said = resumed_under_views(&admin);
        assert!(destroyed(&store, late), "the dropped namespace's generation {late} is live: {said:?}");
        let rows = in_catalogue(&store, || stored_column_rows(&store)).expect("read under the catalogue's view");
        assert!(rows.is_empty(), "the dropped namespace's column catalogue was left: {rows:?} {said:?}");
    }

    /// A stop of the database while its start finishes what an earlier stop
    /// left — the jobs the `backfill-resume` thread runs once the boot has
    /// completed — ends them where they are (L-1542): no job is begun once
    /// the stop is asked, and the one under way stops at its next batch,
    /// each left, as a stop anywhere leaves it, to the next start, which
    /// finishes them. The thread's waits for its records gave way to a stop,
    /// but it went on through every job after one — counting each one's
    /// values in the clear, waiting for its record, rewriting its graph's
    /// values — so on a large graph it held the database's close past its
    /// bound.
    #[test]
    fn a_stop_while_a_start_resumes_its_jobs_leaves_the_rest_to_the_next_start() {
        const N: i64 = 20;
        // Graph 7/1's `name` PENDING under column key `hr`, its backfill not
        // begun, and `dept` and `salary` SHREDDED with their values still in
        // the clear: three jobs, the two deletions each recorded before it
        // goes on.
        let store = sealed_store();
        let ring = store.at_rest().expect("sealed").ring();
        ring.provision(Realm(7), 1_000).expect("realm 7's key");
        let k = ring.create_column_key(Realm(7), 1_000).expect("a column key");
        let key = CatalogueRow::ColumnKey {
            realm: Realm(7),
            ns: Namespace(1),
            name: "hr".into(),
            generations: vec![k.epoch.0],
        };
        let column = |property: &str, key: &str, state| CatalogueRow::EncryptedProperty {
            realm: Realm(7),
            ns: Namespace(1),
            property: property.into(),
            searchable: false,
            key: key.into(),
            audit_reads: false,
            state,
        };
        let name = column("name", "hr", engram_authz::ColumnPhase::Pending);
        let dept = column("dept", "gone", engram_authz::ColumnPhase::Shredded);
        let salary = column("salary", "gone", engram_authz::ColumnPhase::Shredded);
        plant(
            &store,
            &[
                (&key, sealed_key(&store, &key)),
                (&name, sealed_key(&store, &name)),
                (&dept, sealed_key(&store, &dept)),
                (&salary, sealed_key(&store, &salary)),
            ],
        );
        let (admin, graph) = serving(&store, N);
        for i in 0..N {
            let props = [("dept".to_string(), Value::Str(format!("deptmarker-{i}")))].into_iter().collect();
            graph.create_node(&["P".to_string()], &props).expect("a node");
        }
        drop((admin, graph));
        let (admin, graph) = serving(&store, 0);
        graph
            .set_columns(catalog_for(&admin.policy().load(), Realm(7), Namespace(1)))
            .expect("columns");
        store.require_key_views();
        let in_the_clear = |p: &str| {
            graph
                .under_maintenance_view(|| graph.plaintext_count(p).expect("counted"))
                .expect("counted under the graph's view")
        };
        let state_of = |p: &str| {
            admin
                .policy()
                .load()
                .columns_of(Realm(7), Namespace(1))
                .and_then(|g| g.props.get(p).map(|c| c.state))
        };
        assert_eq!((in_the_clear("dept"), in_the_clear("salary")), (N as u64, N as u64), "the control");

        // The stop comes as the trail takes the first job's record: that job
        // goes on, and nothing after it is begun.
        let ctl = crate::control::Control::new();
        let records = Mutex::new(Vec::new());
        let stopping = |_: Realm, e: AuditEvent| -> Result<(), String> {
            records.lock().unwrap_or_else(|e| e.into_inner()).push(e);
            ctl.stop();
            Ok(())
        };
        let mut said = Vec::new();
        crate::resume_what_a_stop_left(&admin, &|| 3_000, &stopping, &ctl, &mut |s| said.push(s));
        let recorded = std::mem::take(&mut *records.lock().unwrap_or_else(|e| e.into_inner()));
        assert_eq!(recorded.len(), 1, "a job was begun after the stop, and recorded: {recorded:?} {said:?}");
        assert_eq!(
            state_of("name"),
            Some(engram_authz::ColumnPhase::Pending),
            "a backfill ran after the stop: {said:?}"
        );
        assert_eq!(
            in_the_clear("dept"),
            N as u64,
            "the deletion under way when the stop came did not stop at its next batch: {said:?}"
        );
        assert_eq!(in_the_clear("salary"), N as u64, "a deletion was begun after the stop: {said:?}");
        assert!(
            said.iter().any(|l| l.contains("stopping") && l.contains("next start")),
            "the start does not say what it left for the next one: {said:?}"
        );

        // The next start, which nothing stops, finishes every one.
        let ctl = crate::control::Control::new();
        let mut said = Vec::new();
        crate::resume_what_a_stop_left(&admin, &|| 3_000, &unrecorded, &ctl, &mut |s| said.push(s));
        assert_eq!(state_of("name"), Some(engram_authz::ColumnPhase::Active), "{said:?}");
        assert_eq!((in_the_clear("dept"), in_the_clear("salary")), (0, 0), "{said:?}");
    }

    /// Two jobs of every kind a start finishes, as stops left them: on
    /// graphs 7/2 and 7/3, whose namespaces were dropped, a generation of
    /// column key `hr` each drop left live and the column catalogue naming
    /// it; and on graph 7/1, which is served, the drops of column keys `fin`
    /// and `hr` a stop interrupted once it had destroyed them (`salary`
    /// PENDING under `hr`, `n` of its values in the clear, which that drop
    /// shreds: no backfill of it is left to run, and none is counted),
    /// `dept` and `level` SHREDDED with
    /// `n` values of each still in the clear, the backfill of `title` and
    /// the return to plaintext of `nick` under column key `ops`, each stopped
    /// after its last batch and before its record, and the reseals of column
    /// keys `bonus` and `pay`, stopped before they destroyed their old
    /// generations. The start that finds them runs once its boot has
    /// completed, as the `backfill-resume` thread does.
    struct EveryJobTwice {
        store: Store,
        admin: Arc<Administration>,
        graph: Arc<engram_graph::Graph>,
        /// Each dropped graph's namespace, and the generation of `hr` its
        /// drop left live.
        dropped: [(Namespace, u32); 2],
        /// Each reseal's column key, and the old generation it has yet to
        /// destroy.
        resealed: [(&'static str, u32); 2],
    }

    /// [`EveryJobTwice`], with `n` values in the clear of each property
    /// that has any.
    fn every_job_twice(n: i64) -> EveryJobTwice {
        use engram_authz::{ColumnPhase, ResealPhase};
        let store = sealed_store();
        let ring = Arc::clone(store.at_rest().expect("sealed").ring());
        ring.provision(Realm(7), 1_000).expect("realm 7's key");
        let made = |ns: u32| {
            ring.create_column_key_in(Realm(7), Namespace(ns), None, 1_000)
                .expect("a column key")
                .epoch
                .0
        };
        let key = |ns: u32, name: &str, generations: Vec<u32>| CatalogueRow::ColumnKey {
            realm: Realm(7),
            ns: Namespace(ns),
            name: name.into(),
            generations,
        };
        let column = |ns: u32, property: &str, key: &str, state| CatalogueRow::EncryptedProperty {
            realm: Realm(7),
            ns: Namespace(ns),
            property: property.into(),
            searchable: false,
            key: key.into(),
            audit_reads: false,
            state,
        };
        let mut rows = Vec::new();
        let dropped = [2, 3].map(|ns| {
            let g = made(ns);
            rows.push(key(ns, "hr", vec![g]));
            rows.push(column(ns, "salary", "hr", ColumnPhase::Active));
            (Namespace(ns), g)
        });
        let destroyed_by_drops = [made(1), made(1)];
        rows.push(key(1, "fin", vec![destroyed_by_drops[0]]));
        rows.push(key(1, "hr", vec![destroyed_by_drops[1]]));
        rows.push(column(1, "salary", "hr", ColumnPhase::Pending));
        rows.push(column(1, "dept", "gone", ColumnPhase::Shredded));
        rows.push(column(1, "level", "gone", ColumnPhase::Shredded));
        rows.push(key(1, "ops", vec![made(1)]));
        rows.push(column(1, "title", "ops", ColumnPhase::Pending));
        rows.push(column(1, "nick", "ops", ColumnPhase::Decrypting));
        let resealed = ["bonus", "pay"].map(|name| {
            let (old, new) = (made(1), made(1));
            rows.push(key(1, name, vec![new]));
            rows.push(CatalogueRow::ColumnReseal {
                realm: Realm(7),
                ns: Namespace(1),
                name: name.into(),
                from: vec![old],
                to: new,
                cursor: 0,
                state: ResealPhase::Retired,
            });
            (name, old)
        });
        let planted: Vec<(&CatalogueRow, Vec<u8>)> = rows.iter().map(|r| (r, sealed_key(&store, r))).collect();
        plant(&store, &planted);
        // Each namespace's drop as an earlier build recorded it: its own key,
        // and none of its graph's column keys.
        let ar = store.at_rest().expect("sealed");
        for (ns, _) in dropped {
            ar.drop_namespace(Realm(7), ns, &[]).expect("the namespace's drop");
        }
        for g in destroyed_by_drops {
            ring.destroy(engram_crypto::KeyId::column(Realm(7), Namespace(1), engram_crypto::KeyEpoch(g)), 1_500)
                .expect("the drop destroyed the key, and stopped");
        }
        let (admin, graph) = serving(&store, n);
        for i in 0..n {
            let props = [
                ("dept".to_string(), Value::Str(format!("deptmarker-{i}"))),
                ("level".to_string(), Value::Str(format!("levelmarker-{i}"))),
            ]
            .into_iter()
            .collect();
            graph.create_node(&["P".to_string()], &props).expect("a node");
        }
        drop((admin, graph));
        let (admin, graph) = serving(&store, 0);
        graph
            .set_columns(catalog_for(&admin.policy().load(), Realm(7), Namespace(1)))
            .expect("columns");
        store.require_key_views();
        EveryJobTwice {
            store,
            admin,
            graph,
            dropped,
            resealed,
        }
    }

    /// A stop that comes while the trail takes the first record of any kind
    /// of job a start finishes begins nothing after it (L-1542): the job the
    /// record is for goes on, or stops at its next batch, and no later job
    /// of that kind or of any kind after it is recorded or changed — a
    /// dropped graph's live generation left live and its column catalogue
    /// kept, a destroyed key's drop left with its key named, a shredded
    /// property's values left in the clear, a backfill left PENDING and a
    /// return to plaintext DECRYPTING, a reseal's old generation left live
    /// and its row kept. The start says, one line for each kind, how many
    /// jobs it did not begin — or, where only looking says whether there is
    /// a job at all, how many it did not look at — and the next start, which
    /// nothing stops, finishes every one. Each kind's check between its jobs
    /// is what holds it: the backfill and the return to plaintext have
    /// nothing left to rewrite, so no batch of theirs is there to see the
    /// stop.
    #[test]
    fn a_stop_inside_any_jobs_record_begins_no_job_after_it() {
        use engram_authz::ColumnPhase;
        const N: i64 = 20;
        let begun = |n: usize, what: &str| format!("the database is stopping: {n} {what} left by an earlier stop were not begun");
        let looked = |n: usize, what: &str| format!("the database is stopping: {n} {what} were not looked at");
        let (destructions, catalogues, drops) = (
            "destruction(s) of a dropped graph's live column key generations",
            "column catalogue(s) of a dropped graph",
            "drop(s) of a column key",
        );
        let (shredded, backfills, reseals) = (
            "shredded propert(ies)",
            "backfill(s) or return(s) to plaintext",
            "reseal(s) of a column key",
        );
        // Each kind of job with a record, in the order a start takes them:
        // the record the stop comes inside, how many records an unstopped
        // start takes before it, and what the start then says it left. The
        // backfills left are `title`'s and `nick`'s whichever drop the stop
        // comes before: `salary`, PENDING under the destroyed `hr`, is
        // `hr`'s drop's to finish, and was counted a third (L-1684).
        let stops = [
            (
                "destroy column key generations of a dropped namespace at boot",
                0,
                vec![
                    begun(1, destructions),
                    looked(2, catalogues),
                    begun(2, drops),
                    looked(2, shredded),
                    begun(2, backfills),
                    begun(2, reseals),
                ],
            ),
            (
                "destroy column key resumed at boot",
                2,
                vec![begun(1, drops), looked(2, shredded), begun(2, backfills), begun(2, reseals)],
            ),
            (
                "delete shredded values at boot",
                4,
                vec![looked(2, shredded), begun(2, backfills), begun(2, reseals)],
            ),
            ("reseal column key resumed at boot", 6, vec![begun(1, reseals)]),
        ];
        for (stage, (stop_at, before, left)) in stops.into_iter().enumerate() {
            let jobs = every_job_twice(N);
            let (admin, graph, store) = (&jobs.admin, &jobs.graph, &jobs.store);
            let ((second_ns, second_dropped), (pay, pay_old)) = (jobs.dropped[1], jobs.resealed[1]);
            let in_the_clear = |p: &str| {
                graph
                    .under_maintenance_view(|| graph.plaintext_count(p).expect("counted"))
                    .expect("counted under the graph's view")
            };
            let state_of = |p: &str| {
                admin
                    .policy()
                    .load()
                    .columns_of(Realm(7), Namespace(1))
                    .and_then(|g| g.props.get(p).map(|c| c.state))
            };
            let named = |k: &str| {
                admin
                    .policy()
                    .load()
                    .columns_of(Realm(7), Namespace(1))
                    .is_some_and(|g| g.keys.contains_key(k))
            };
            let resealing = |k: &str| {
                admin
                    .policy()
                    .load()
                    .columns_of(Realm(7), Namespace(1))
                    .is_some_and(|g| g.reseals.contains_key(k))
            };
            let catalogued = |ns: Namespace| admin.policy().load().columns_of(Realm(7), ns).is_some();
            let live = |ns: Namespace, g: u32| {
                !store
                    .at_rest()
                    .expect("sealed")
                    .ring()
                    .is_destroyed(engram_crypto::KeyId::column(Realm(7), ns, engram_crypto::KeyEpoch(g)))
                    .expect("the key table")
            };

            // The stop comes as the trail takes the first record of its kind.
            let ctl = crate::control::Control::new();
            let records = Mutex::new(Vec::<String>::new());
            let stopping = |_: Realm, e: AuditEvent| -> Result<(), String> {
                let AuditEvent::Key { op, .. } = &e else {
                    panic!("a job's record: {e:?}");
                };
                let mut taken = records.lock().unwrap_or_else(|e| e.into_inner());
                if op == stop_at && !taken.iter().any(|t| t == stop_at) {
                    ctl.stop();
                }
                taken.push(op.clone());
                Ok(())
            };
            let mut said = Vec::new();
            crate::resume_what_a_stop_left(admin, &|| 3_000, &stopping, &ctl, &mut |s| said.push(s));
            let recorded = std::mem::take(&mut *records.lock().unwrap_or_else(|e| e.into_inner()));
            assert_eq!(recorded.len(), before + 1, "{stop_at}: a job was begun after the stop, and recorded: {recorded:?} {said:?}");
            assert_eq!(recorded.last().map(String::as_str), Some(stop_at), "the control: {recorded:?}");

            // The dropped graphs' generations, and their column catalogues.
            if stage == 0 {
                assert!(live(second_ns, second_dropped), "a dropped graph's generation was destroyed after the stop: {said:?}");
                assert!(
                    catalogued(Namespace(2)) && catalogued(Namespace(3)),
                    "a dropped graph's column catalogue was deleted after the stop: {said:?}"
                );
            }
            // The drops of destroyed column keys.
            if stage <= 1 {
                assert!(named("hr"), "{stop_at}: a drop was begun after the stop: {said:?}");
                assert_eq!(state_of("salary"), Some(ColumnPhase::Pending), "{stop_at}: {said:?}");
                assert_eq!(in_the_clear("salary"), N as u64, "{stop_at}: {said:?}");
            }
            if stage == 0 {
                assert!(named("fin"), "a drop was begun after the stop: {said:?}");
            }
            // The deletions of shredded values left in the clear.
            if stage <= 2 {
                assert_eq!(in_the_clear("level"), N as u64, "{stop_at}: a deletion was begun after the stop: {said:?}");
            }
            if stage <= 1 {
                assert_eq!(in_the_clear("dept"), N as u64, "{stop_at}: a deletion was begun after the stop: {said:?}");
            }
            // The backfill and the return to plaintext.
            if stage <= 2 {
                assert_eq!(state_of("title"), Some(ColumnPhase::Pending), "{stop_at}: a backfill ran after the stop: {said:?}");
                assert_eq!(
                    state_of("nick"),
                    Some(ColumnPhase::Decrypting),
                    "{stop_at}: a return to plaintext ran after the stop: {said:?}"
                );
            }
            // The reseals.
            assert!(
                resealing(pay) && live(Namespace(1), pay_old),
                "{stop_at}: a reseal was begun after the stop: {said:?}"
            );
            if stage <= 2 {
                let (bonus, bonus_old) = jobs.resealed[0];
                assert!(
                    resealing(bonus) && live(Namespace(1), bonus_old),
                    "{stop_at}: a reseal was begun after the stop: {said:?}"
                );
            }
            // And what the start says it left, kind by kind.
            let stopping_said: Vec<&String> = said.iter().filter(|l| l.starts_with("the database is stopping")).collect();
            assert!(
                stopping_said.len() == left.len() && stopping_said.iter().zip(&left).all(|(l, w)| l.starts_with(w.as_str())),
                "{stop_at}: the start does not say, kind by kind, what it left: {stopping_said:#?}, not {left:#?}"
            );

            // The next start, which nothing stops, finishes every one.
            let ctl = crate::control::Control::new();
            let mut said = Vec::new();
            crate::resume_what_a_stop_left(admin, &|| 3_000, &unrecorded, &ctl, &mut |s| said.push(s));
            assert!(!said.iter().any(|l| l.contains("stopping")), "{stop_at}, the next start: {said:?}");
            for (ns, g) in jobs.dropped {
                assert!(!live(ns, g) && !catalogued(ns), "{stop_at}, the next start: dropped graph 7/{}: {said:?}", ns.0);
            }
            assert!(!named("fin") && !named("hr"), "{stop_at}, the next start: {said:?}");
            assert_eq!(state_of("salary"), Some(ColumnPhase::Shredded), "{stop_at}, the next start: {said:?}");
            assert_eq!(
                (in_the_clear("salary"), in_the_clear("dept"), in_the_clear("level")),
                (0, 0, 0),
                "{stop_at}, the next start: {said:?}"
            );
            assert_eq!(state_of("title"), Some(ColumnPhase::Active), "{stop_at}, the next start: {said:?}");
            assert_eq!(state_of("nick"), None, "{stop_at}, the next start: {said:?}");
            for (k, old) in jobs.resealed {
                assert!(!resealing(k) && !live(Namespace(1), old), "{stop_at}, the next start: the reseal of {k}: {said:?}");
            }
        }
    }

    /// A job a stop of the database ends while a start resumes it is said as
    /// the database's stop (L-1683): the rewrite under way stops at its next
    /// batch as a statement told to stop does, and the line said of it
    /// carried that statement's words, "the statement was cancelled", on the
    /// `backfill-resume` thread, which runs no statement. Each kind of job
    /// that rewrites values: a deletion of a shredded property's values left
    /// in the clear, a drop's deletion of them, a backfill, a return to
    /// plaintext and a reseal — the stop coming inside the job's record, or,
    /// for a job with no record, as its first batch is rewritten.
    #[test]
    fn a_job_a_stop_ends_is_said_as_the_databases_stop_not_a_cancelled_statement() {
        use engram_authz::ColumnPhase;
        // Small enough for one batch when the stop comes inside the record;
        // more than one batch when it comes inside the first.
        const N: i64 = 20;
        const BATCHES: i64 = 600;
        let cancelled = engram_graph::GraphError::Cancelled.to_string();
        // What a start over `admin` says, run as the `backfill-resume` thread
        // runs it, under `ctl`'s stop; `stop_in_record` stops it inside the
        // first record its trail takes.
        let resumed = |admin: &Administration, ctl: &crate::control::Control, stop_in_record: bool| {
            let stopping = |_: Realm, _: AuditEvent| -> Result<(), String> {
                if stop_in_record {
                    ctl.stop();
                }
                Ok(())
            };
            let mut said = Vec::new();
            crate::resume_what_a_stop_left(admin, &|| 3_000, &stopping, ctl, &mut |s| said.push(s));
            said
        };
        // A hook that stops `ctl` as the rewrite's first batch is written: the
        // batch commits, and the next sees the stop.
        let stop_at_the_first_batch = |graph: &engram_graph::Graph, ctl: &Arc<crate::control::Control>| {
            let ctl = Arc::clone(ctl);
            graph.set_column_rewrite_hook_for_test(Some(Arc::new(move |_: &engram_graph::Graph| ctl.stop())));
        };
        let installed = |admin: &Administration, graph: &engram_graph::Graph| {
            graph
                .set_columns(catalog_for(&admin.policy().load(), Realm(7), Namespace(1)))
                .expect("columns");
        };
        let mut wrong = Vec::new();
        let mut judge = |job: &str, of: &str, said: &[String]| {
            match said.iter().find(|l| l.contains(of)) {
                Some(line) if line.contains(&cancelled) || !line.contains("the database is stopping") => {
                    wrong.push(format!("{job}: {line}"));
                }
                Some(_) => {}
                None => wrong.push(format!("{job}: the start says nothing of it: {said:?}")),
            }
            if let Some(line) = said.iter().find(|l| l.contains(&cancelled)) {
                wrong.push(format!("{job}: a line says a statement was cancelled: {line}"));
            }
        };

        // A shredded property's values left in the clear, their deletion
        // stopped inside its record.
        let store = sealed_store();
        let (admin, _graph) = serving(&store, N);
        let salary = CatalogueRow::EncryptedProperty {
            realm: Realm(7),
            ns: Namespace(1),
            property: "salary".into(),
            searchable: false,
            key: "hr".into(),
            audit_reads: false,
            state: ColumnPhase::Shredded,
        };
        plant(&store, &[(&salary, sealed_key(&store, &salary))]);
        drop(admin);
        let (admin, graph) = serving(&store, 0);
        installed(&admin, &graph);
        let said = resumed(&admin, &crate::control::Control::new(), true);
        assert_eq!(graph.plaintext_count("salary").expect("counted"), N as u64, "the control: the deletion was stopped: {said:?}");
        judge("a shredded property's deletion", "shredded property `salary`", &said);

        // A drop a stop interrupted after it destroyed its key, its deletion
        // of the values left in the clear stopped inside the drop's record.
        let (admin, graph) = a_drop_a_stop_interrupted(N);
        let said = resumed(&admin, &crate::control::Control::new(), true);
        assert_eq!(salary_row(&admin).map(|c| c.state), Some(ColumnPhase::Shredded), "the control: the shred: {said:?}");
        assert_eq!(graph.plaintext_count("salary").expect("counted"), N as u64, "the control: the deletion was stopped: {said:?}");
        judge("a drop's deletion", "drop of column key hr", &said);

        // A backfill a stop interrupted, stopped as its first batch is
        // written.
        let store = sealed_store();
        plant_pending_salary(&store);
        let (admin, graph) = serving(&store, BATCHES);
        installed(&admin, &graph);
        let ctl = crate::control::Control::new();
        stop_at_the_first_batch(&graph, &ctl);
        let said = resumed(&admin, &ctl, false);
        assert_eq!(salary_row(&admin).map(|c| c.state), Some(ColumnPhase::Pending), "the control: the backfill was stopped: {said:?}");
        judge("a backfill", "backfill of `salary`", &said);

        // A return to plaintext a stop interrupted, stopped again as its
        // first batch is written.
        let store = sealed_store();
        let (admin, graph) = serving(&store, BATCHES);
        salary_under_hr(&admin, false);
        let id = pending_id(&by_tad(&admin, "ALTER PROPERTY salary ON GRAPH 7/1 DECRYPT FORCE"));
        let encrypted = graph.column_catalog();
        graph.set_column_rewrite_hook_for_test(Some(Arc::new(move |g: &engram_graph::Graph| {
            let encrypted = encrypted.clone();
            g.set_column_rewrite_hook_for_test(Some(Arc::new(move |g: &engram_graph::Graph| {
                g.set_columns(encrypted.clone()).expect("columns");
            })));
        })));
        approved_by_omar(&admin, &id).expect_err("the control: the rewrite stopped");
        drop((admin, graph));
        let (admin, graph) = serving(&store, 0);
        installed(&admin, &graph);
        let ctl = crate::control::Control::new();
        stop_at_the_first_batch(&graph, &ctl);
        let said = resumed(&admin, &ctl, false);
        assert_eq!(
            salary_row(&admin).map(|c| c.state),
            Some(ColumnPhase::Decrypting),
            "the control: the return to plaintext was stopped: {said:?}"
        );
        judge("a return to plaintext", "returning `salary`", &said);

        // A reseal a stop interrupted after a batch, stopped inside its
        // record.
        let store = sealed_store();
        let (admin, _graph) = serving(&store, BATCHES);
        salary_under_hr(&admin, false);
        let id = reseal_asked(&admin);
        let crashed = engram_observe::with_crash_at("columns.between_resealed_rows", || approved_by_omar(&admin, &id));
        assert!(crashed.is_err(), "the control: the crash point fired");
        drop(admin);
        let (admin, graph) = serving(&store, 0);
        installed(&admin, &graph);
        let said = resumed(&admin, &crate::control::Control::new(), true);
        assert_eq!(hr_generations(&admin).len(), 2, "the control: the reseal was stopped: {said:?}");
        judge("a reseal", "reseal of column key hr", &said);

        // The counts a start makes before a job (L-1682): a column read a
        // part of the id space at a time, the stop landing between its
        // parts. Ids past the first part (16,384) make the read more than
        // one part long.
        let pad = |graph: &engram_graph::Graph| {
            let stmt = engram_cypher::parse_any("UNWIND range(1, 16400) AS i CREATE (:Pad {i: i})").expect("parses");
            engram_graph::run_stmt(graph, &stmt, BTreeMap::new()).expect("ids past the first part");
        };
        let stop_between_parts = |ctl: &Arc<crate::control::Control>| {
            let ctl = Arc::clone(ctl);
            engram_graph::set_column_part_hook_for_test(Some(Box::new(move || ctl.stop())));
        };
        // A shredded property's values left in the clear, stopped as they
        // are counted.
        let store = sealed_store();
        let (admin, graph) = serving(&store, N);
        pad(&graph);
        plant(&store, &[(&salary, sealed_key(&store, &salary))]);
        drop((admin, graph));
        let (admin, graph) = serving(&store, 0);
        installed(&admin, &graph);
        let ctl = crate::control::Control::new();
        stop_between_parts(&ctl);
        let said = resumed(&admin, &ctl, false);
        engram_graph::set_column_part_hook_for_test(None);
        assert!(ctl.stopping(), "the control: the stop landed in the count: {said:?}");
        assert_eq!(graph.plaintext_count("salary").expect("counted"), N as u64, "the control: nothing was deleted: {said:?}");
        judge("a shredded property's count", "shredded property `salary`", &said);

        // A drop a stop interrupted after it destroyed its key, stopped as
        // its values left in the clear are counted.
        let (admin, graph) = a_drop_a_stop_interrupted(N);
        pad(&graph);
        let ctl = crate::control::Control::new();
        stop_between_parts(&ctl);
        let said = resumed(&admin, &ctl, false);
        engram_graph::set_column_part_hook_for_test(None);
        assert!(ctl.stopping(), "the control: the stop landed in the count: {said:?}");
        assert_eq!(graph.plaintext_count("salary").expect("counted"), N as u64, "the control: nothing was deleted: {said:?}");
        judge("a drop's count", "drop of column key hr", &said);

        assert!(wrong.is_empty(), "a start says a stop of the database as a statement cancelled: {wrong:#?}");
    }

    /// A `PENDING` column of a column key a stopped drop destroyed has no
    /// backfill left to run (L-1684): the drop, which a start runs before
    /// the backfills, shreds it and deletes its values left in the clear. A
    /// start whose drop did not go on — its record not taken — says why the
    /// drop did not, and that the next start tries again; it begins no
    /// backfill under the destroyed key, and says none. The property stays
    /// as the stop left it, its values in the clear opening for no one.
    #[test]
    fn a_column_whose_keys_drop_is_left_to_the_next_start_is_not_backfilled() {
        const N: i64 = 20;
        let (admin, graph) = a_drop_a_stop_interrupted(N);
        let refusing = |_: Realm, _: AuditEvent| -> Result<(), String> { Err("the trail is full".into()) };
        let ctl = crate::control::Control::new();
        let mut said = Vec::new();
        crate::resume_what_a_stop_left(&admin, &|| 3_000, &refusing, &ctl, &mut |s| said.push(s));
        assert!(!hr_generations(&admin).is_empty(), "the control: the drop did not go on: {said:?}");
        assert_eq!(salary_row(&admin).map(|c| c.state), Some(engram_authz::ColumnPhase::Pending), "{said:?}");
        assert_eq!(graph.plaintext_count("salary").expect("counted"), N as u64, "{said:?}");
        assert!(
            said.iter()
                .any(|l| l.contains("drop of column key hr") && l.contains("the trail is full") && l.contains("next start")),
            "the start says why the drop did not go on: {said:?}"
        );
        assert!(
            !said.iter().any(|l| l.contains("backfill")),
            "the start speaks of a backfill of a column whose key a drop destroyed: {said:?}"
        );
    }

    /// A drop the next start finishes is on the record though deleting its
    /// values still in the clear then fails: the record is made before the
    /// drop goes on. Made after, and only on the drop's success, it was never
    /// made: the shred committed, the catalogue no longer names the key, and
    /// the start after deletes the values without a drop to record. Each
    /// deletion of those values a start tries again — that start's own, and
    /// the next start's — is on the record before it, as a deletion of
    /// shredded values, and the drop is recorded once.
    #[test]
    fn a_drop_the_boot_resumes_is_on_the_record_though_deleting_its_values_fails() {
        const N: i64 = 20;
        let (admin, graph) = a_drop_a_stop_interrupted(N);
        graph.set_column_rewrite_hook_for_test(Some(Arc::new(|g: &engram_graph::Graph| {
            g.set_columns(engram_graph::ColumnCatalog::default()).expect("columns");
        })));
        let kept = Mutex::new(Vec::new());
        let keeping = |r: Realm, e: AuditEvent| -> Result<(), String> {
            kept.lock().unwrap_or_else(|e| e.into_inner()).push((r, e));
            Ok(())
        };
        let said = admin.resume_shreds(3_000, &keeping);
        assert!(hr_generations(&admin).is_empty(), "the control: the shred committed: {said:?}");
        assert_eq!(salary_row(&admin).map(|c| c.state), Some(engram_authz::ColumnPhase::Shredded), "{said:?}");
        assert_eq!(graph.plaintext_count("salary").expect("counted"), N as u64, "the control: the deletion was stopped: {said:?}");
        // The records of `hr` naming `op`, each with the values it counts.
        let of = |op: &str| -> Vec<(Realm, Option<u64>)> {
            records_of_hr(&kept)
                .into_iter()
                .filter_map(|(r, e)| match e {
                    AuditEvent::Key { op: o, values_deleted, .. } if o == op => Some((r, values_deleted)),
                    _ => None,
                })
                .collect()
        };
        const DROP: &str = "destroy column key resumed at boot";
        const DELETION: &str = "delete shredded values at boot";
        assert_eq!(
            of(DROP),
            vec![(Realm(7), Some(N as u64))],
            "a drop whose deletion failed is not on the record once, counting the values it deletes, counted \
             before it went on: {said:?}"
        );
        assert_eq!(of(DELETION), vec![(Realm(7), Some(N as u64))], "the deletion tried again is not on the record: {said:?}");
        assert!(said.iter().any(|l| l.contains("column key hr") && l.contains("next start")), "{said:?}");

        // The start after deletes the values, and records the drop no second
        // time: its record is on the trail. Its deletion is on the record.
        graph
            .set_columns(catalog_for(&admin.policy().load(), Realm(7), Namespace(1)))
            .expect("columns");
        let said = admin.resume_shreds(3_000, &keeping);
        assert_eq!(graph.plaintext_count("salary").expect("counted"), 0, "{said:?}");
        assert_eq!(of(DROP).len(), 1, "the drop was recorded a second time: {said:?}");
        assert_eq!(of(DELETION).len(), 2, "the next start's deletion is not on the record: {said:?}");
    }

    // ─── Column key rotation that reseals (NEW-7) ───────────────────────────

    /// `src`, an administrative statement, as the parser reads it.
    fn statement(src: &str) -> AdminCmd {
        match engram_cypher::parse_any(src) {
            Ok(engram_cypher::Stmt::Admin(cmd)) => cmd,
            other => panic!("{src}: {other:?}"),
        }
    }

    const RESEAL: &str = "ROTATE COLUMN KEY hr ON GRAPH 7/1 RESEAL";

    fn tad() -> engram_authz::Principal {
        principal_of("tad", &[7], &["tenant_admin:7"])
    }

    /// `src` run by the tenant's administrator, which must succeed.
    fn by_tad(admin: &Administration, src: &str) -> QueryResult {
        as_principal(admin, &tad(), &statement(src)).unwrap_or_else(|r| panic!("{src}: {}", r.message))
    }

    /// `q` on graph 7/1, run by a session holding DECRYPT on `decrypt` and
    /// SEARCH on `search`: its rows, or why it was refused.
    fn read_as(graph: &engram_graph::Graph, decrypt: &[&str], search: &[&str], q: &str) -> Result<Vec<Vec<Value>>, String> {
        let grants = engram_graph::ColumnGrants {
            decrypt: decrypt.iter().map(|s| s.to_string()).collect(),
            search: search.iter().map(|s| s.to_string()).collect(),
        };
        let stmt = engram_cypher::parse_statement(q).unwrap_or_else(|e| panic!("{q}: {e}"));
        graph
            .with_columns(&grants, || engram_graph::run_query(graph, &stmt, BTreeMap::new()))
            .map_err(|e| e.to_string())?
            .0
            .map(|r| r.rows)
            .map_err(|e| e.to_string())
    }

    /// Every salary a session reads, holding DECRYPT on `decrypt`.
    fn salaries_read(graph: &engram_graph::Graph, decrypt: &[&str]) -> BTreeSet<String> {
        read_as(graph, decrypt, &[], "MATCH (n:P) RETURN n.salary")
            .unwrap_or_else(|e| panic!("the salaries: {e}"))
            .into_iter()
            .filter_map(|r| match &r[0] {
                Value::Str(s) => Some(s.clone()),
                _ => None,
            })
            .collect()
    }

    /// The `n` salaries `serving` wrote.
    fn written(n: i64) -> BTreeSet<String> {
        (0..n).map(|i| format!("salarymarker-{i}")).collect()
    }

    /// The generations graph 7/1's catalogue records for column key `hr`.
    fn hr_generations(admin: &Administration) -> Vec<u32> {
        admin
            .policy()
            .load()
            .columns_of(Realm(7), Namespace(1))
            .and_then(|g| g.keys.get("hr").cloned())
            .unwrap_or_default()
    }

    /// `salary`'s row of `SHOW ENCRYPTED PROPERTIES ON GRAPH 7/1`.
    fn salary_shown(admin: &Administration) -> Vec<Value> {
        by_tad(admin, "SHOW ENCRYPTED PROPERTIES ON GRAPH 7/1")
            .rows
            .into_iter()
            .find(|r| r[1] == Value::Str("salary".into()))
            .expect("salary is listed")
    }

    /// Graph 7/1's `salary` encrypted under a new column key `hr`, its
    /// backfill finished: that key's one generation.
    fn salary_under_hr(admin: &Administration, searchable: bool) -> u32 {
        by_tad(admin, "CREATE COLUMN KEY hr ON GRAPH 7/1");
        let mode = if searchable { " MODE SEARCHABLE" } else { "" };
        by_tad(admin, &format!("ALTER PROPERTY salary ON GRAPH 7/1 ENCRYPT WITH KEY hr{mode}"));
        assert_eq!(salary_row(admin).map(|c| c.state), Some(engram_authz::ColumnPhase::Active), "the control");
        let g = hr_generations(admin);
        assert_eq!(g.len(), 1, "the control: one generation");
        g[0]
    }

    /// `ROTATE COLUMN KEY hr … RESEAL`, asked by the tenant's administrator
    /// under dual control: the request's id.
    fn reseal_asked(admin: &Administration) -> String {
        pending_id(&by_tad(admin, RESEAL))
    }

    fn approved_by_omar(admin: &Administration, id: &str) -> Result<QueryResult, AdminRefusal> {
        as_principal(admin, &principal("omar", &["key_admin"]), &AdminCmd::ApproveRequest { id: id.into() })
    }

    /// Whether the key ring holds realm 7's generation `g` destroyed.
    fn destroyed(store: &Store, g: u32) -> bool {
        store
            .at_rest()
            .expect("sealed")
            .ring()
            .is_destroyed(engram_crypto::KeyId::column(Realm(7), Namespace(1), engram_crypto::KeyEpoch(g)))
            .expect("the key table")
    }

    /// A boot's audit trail that takes every record and keeps none: what a
    /// drop the boot finishes records is checked on the server's own trail
    /// (`a_drop_finished_at_boot_is_audited`).
    fn unrecorded(_: Realm, _: AuditEvent) -> Result<(), String> {
        Ok(())
    }

    /// What a boot finishes, in the order the server's boot runs it.
    fn boot_resumes(admin: &Administration) -> Vec<String> {
        let mut said = admin.resume_shreds(3_000, &unrecorded);
        said.extend(admin.resume_backfills());
        said.extend(admin.resume_reseals(3_000, &unrecorded));
        said
    }

    /// The next start over `store`: the catalogue read again, graph 7/1
    /// built afresh with the columns the catalogue records, and what the
    /// boot finishes — said.
    fn restarted(store: &Store) -> (Arc<Administration>, Arc<engram_graph::Graph>, Vec<String>) {
        let (admin, graph) = serving(store, 0);
        graph
            .set_columns(catalog_for(&admin.policy().load(), Realm(7), Namespace(1)))
            .expect("columns");
        let said = boot_resumes(&admin);
        (admin, graph, said)
    }

    /// Graph 7/1's blind-index rows.
    fn blind_rows(store: &Store) -> usize {
        store
            .scan(&KeyPrefix {
                realm: Realm(7),
                namespace: Namespace(1),
                kind: Kind::PROTECTED_INDEX_ENTRY,
                partition: Partition(0),
            })
            .len()
    }

    /// A reseal rewrites every value under the key's new generation, and only
    /// then, on a second principal's word, destroys the old one: every value
    /// still opens, and the key keeps one generation, so a lookup asks one.
    #[test]
    fn a_resealed_column_opens_after_its_old_generation_is_destroyed() {
        const N: i64 = 600;
        let store = sealed_store();
        let (admin, graph) = serving(&store, N);
        let old = salary_under_hr(&admin, false);
        let id = reseal_asked(&admin);
        assert_eq!(hr_generations(&admin), vec![old], "one principal's word changed the key");
        assert!(!destroyed(&store, old), "one principal's word destroyed a generation");

        let done = approved_by_omar(&admin, &id).unwrap_or_else(|r| panic!("the reseal: {}", r.message));
        assert_eq!(done.rows[0][1], Value::Str("executed".into()), "{:?}", done.rows);

        let now = hr_generations(&admin);
        assert_eq!(now.len(), 1, "the key keeps its new generation alone: {now:?}");
        assert_ne!(now[0], old, "a new generation");
        assert!(destroyed(&store, old), "the old generation is destroyed");
        assert_eq!(salaries_read(&graph, &["salary"]), written(N), "every value opens under the new generation");
        let refused = read_as(&graph, &[], &[], "MATCH (n:P) RETURN n.salary").expect_err("a session without DECRYPT");
        assert!(refused.contains("DECRYPT"), "and none for a session without DECRYPT: {refused}");
        let shown = salary_shown(&admin);
        assert_eq!(
            (&shown[4], &shown[6], &shown[7], &shown[8]),
            (&Value::Int(1), &Value::Int(0), &Value::Str("ACTIVE".into()), &Value::Int(0)),
            "one generation, nothing awaiting a backfill or a reseal: {shown:?}"
        );
    }

    /// A reseal stopped after a batch has committed — the process killed —
    /// is resumed by the next start, from what the catalogue recorded with
    /// that batch: meanwhile the key holds both generations, every value
    /// opens under one or the other, and the old one is destroyed only once
    /// no value is left under it.
    #[test]
    fn a_reseal_interrupted_mid_batch_resumes_at_boot() {
        const N: i64 = 600;
        let store = sealed_store();
        let (admin, _graph) = serving(&store, N);
        let old = salary_under_hr(&admin, false);
        let id = reseal_asked(&admin);
        let crashed = engram_observe::with_crash_at("columns.between_resealed_rows", || approved_by_omar(&admin, &id));
        assert!(crashed.is_err(), "the crash point fired: {:?}", crashed.map(|r| r.map(|q| q.rows).map_err(|e| e.message)));
        drop(admin);

        // The next start, before it resumes anything: what the stop left.
        let (admin, graph) = serving(&store, 0);
        graph
            .set_columns(catalog_for(&admin.policy().load(), Realm(7), Namespace(1)))
            .expect("columns");
        let both = hr_generations(&admin);
        assert_eq!((both.len(), both[0]), (2, old), "the key holds both generations while it is resealed: {both:?}");
        assert!(!destroyed(&store, old), "the old generation was destroyed with values still under it");
        let shown = salary_shown(&admin);
        assert_eq!(shown[7], Value::Str("RESEALING".into()), "{shown:?}");
        let Value::Int(left) = shown[8] else {
            panic!("rows remaining: {shown:?}")
        };
        assert!(left > 0 && left < N, "part of the column is resealed: {left} of {N} still under the old generation");
        assert_eq!(salaries_read(&graph, &["salary"]), written(N), "every value opens under either generation");

        let said = boot_resumes(&admin);
        let now = hr_generations(&admin);
        assert_eq!(now, vec![both[1]], "the next start finished the reseal: {said:?}");
        assert!(destroyed(&store, old), "and destroyed the old generation: {said:?}");
        assert_eq!(salaries_read(&graph, &["salary"]), written(N), "every value opens after it");
        let shown = salary_shown(&admin);
        assert_eq!((&shown[7], &shown[8]), (&Value::Str("ACTIVE".into()), &Value::Int(0)), "{shown:?}");
    }

    /// A key table in memory that a test puts back from an older copy: it
    /// closes the fence of every key it holds, as a key table found restored
    /// does (`engram_keystore`), so no stream is reserved under any of them,
    /// and says it was restored until the key ring has moved every realm. A
    /// test can also have it hold no row of a key it made: lost by the
    /// restore — made after the copy — or never made at all, a catalogue
    /// naming it altered.
    struct RestoredTable {
        inner: engram_crypto::MemoryKeyTable,
        closed: Mutex<BTreeSet<engram_crypto::KeyId>>,
        restored: std::sync::atomic::AtomicBool,
        /// Keys the table holds no row of, each lost by a restore or not.
        hidden: Mutex<BTreeMap<engram_crypto::KeyId, bool>>,
        /// A hook the next settlement of a made-for record runs before it is
        /// written ([`engram_crypto::KeyTable::settle_made_for`]): a key
        /// table slow to take a durable change, as [`SlowToSettle`] is.
        settling: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    }

    impl RestoredTable {
        /// The table holds no row of `id` from here on: one a restore lost,
        /// with `lost`, and otherwise one it never had.
        fn hide(&self, id: engram_crypto::KeyId, lost: bool) {
            self.hidden.lock().unwrap_or_else(|e| e.into_inner()).insert(id, lost);
        }

        fn is_hidden(&self, id: engram_crypto::KeyId) -> bool {
            self.hidden.lock().unwrap_or_else(|e| e.into_inner()).contains_key(&id)
        }

        /// The table put back: every key it holds closed.
        fn restore(&self) {
            use engram_crypto::KeyTable;
            let mut closed = self.closed.lock().unwrap_or_else(|e| e.into_inner());
            for realm in self.inner.realms().expect("realms") {
                closed.extend(self.inner.keys(realm).expect("keys"));
            }
            self.restored.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    impl engram_crypto::KeyTable for RestoredTable {
        fn get(&self, id: engram_crypto::KeyId) -> Result<Option<engram_crypto::KeyRow>, engram_crypto::KeyError> {
            if self.is_hidden(id) {
                return Ok(None);
            }
            self.inner.get(id)
        }
        fn put(&self, id: engram_crypto::KeyId, row: engram_crypto::KeyRow) -> Result<(), engram_crypto::KeyError> {
            // A tombstone written for a key the table holds no row of is the
            // table's row of it from then on.
            if matches!(row, engram_crypto::KeyRow::Destroyed { .. }) {
                self.hidden.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
            }
            self.inner.put(id, row)
        }
        fn put_new(&self, id: engram_crypto::KeyId, row: engram_crypto::KeyRow) -> Result<bool, engram_crypto::KeyError> {
            self.inner.put_new(id, row)
        }
        fn put_new_made_for(
            &self,
            id: engram_crypto::KeyId,
            row: engram_crypto::KeyRow,
            dir: &str,
        ) -> Result<bool, engram_crypto::KeyError> {
            self.inner.put_new_made_for(id, row, dir)
        }
        fn settle_made_for(&self, ids: &[engram_crypto::KeyId]) -> Result<(), engram_crypto::KeyError> {
            let stall = self.settling.lock().unwrap_or_else(|e| e.into_inner()).take();
            if let Some(stall) = stall {
                stall();
            }
            self.inner.settle_made_for(ids)
        }
        fn made_for(&self, dir: &str) -> Result<Vec<engram_crypto::KeyId>, engram_crypto::KeyError> {
            self.inner.made_for(dir)
        }
        fn begin_shred(&self, realm: Realm, record: engram_crypto::ShredRecord) -> Result<(), engram_crypto::KeyError> {
            self.inner.begin_shred(realm, record)
        }
        fn finish_shred(&self, realm: Realm) -> Result<(), engram_crypto::KeyError> {
            self.inner.finish_shred(realm)
        }
        fn shreds(&self) -> Result<BTreeMap<Realm, engram_crypto::ShredRecord>, engram_crypto::KeyError> {
            self.inner.shreds()
        }
        fn begin_destroy(&self, ids: &[engram_crypto::KeyId], at_ms: u64) -> Result<(), engram_crypto::KeyError> {
            self.inner.begin_destroy(ids, at_ms)
        }
        fn pending_destroys(&self) -> Result<Vec<engram_crypto::KeyId>, engram_crypto::KeyError> {
            self.inner.pending_destroys()
        }
        fn doomed(&self, id: engram_crypto::KeyId) -> Result<bool, engram_crypto::KeyError> {
            self.inner.doomed(id)
        }
        fn epochs(&self, realm: Realm) -> Result<Vec<engram_crypto::KeyEpoch>, engram_crypto::KeyError> {
            self.inner.epochs(realm)
        }
        fn keys(&self, realm: Realm) -> Result<Vec<engram_crypto::KeyId>, engram_crypto::KeyError> {
            Ok(self.inner.keys(realm)?.into_iter().filter(|id| !self.is_hidden(*id)).collect())
        }
        fn realms(&self) -> Result<Vec<Realm>, engram_crypto::KeyError> {
            self.inner.realms()
        }
        fn lost(&self, id: engram_crypto::KeyId) -> Result<bool, engram_crypto::KeyError> {
            Ok(self.hidden.lock().unwrap_or_else(|e| e.into_inner()).get(&id) == Some(&true))
        }
        fn reserve_streams(&self, id: engram_crypto::KeyId, n: u32) -> Result<std::ops::Range<u32>, engram_crypto::KeyError> {
            if self.closed.lock().unwrap_or_else(|e| e.into_inner()).contains(&id) {
                return Err(engram_crypto::KeyError::Unavailable {
                    detail: format!("the nonce streams of {id} were closed when the key table was found restored"),
                });
            }
            self.inner.reserve_streams(id, n)
        }
        fn restored(&self) -> bool {
            self.restored.load(std::sync::atomic::Ordering::SeqCst)
        }
        fn settle_restore(&self) -> Result<(), engram_crypto::KeyError> {
            self.restored.store(false, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
        fn fence_closed(&self, id: engram_crypto::KeyId) -> Result<bool, engram_crypto::KeyError> {
            Ok(self.closed.lock().unwrap_or_else(|e| e.into_inner()).contains(&id))
        }
        fn record_sealed_directory(&self, dir: &str) -> Result<(), engram_crypto::KeyError> {
            self.inner.record_sealed_directory(dir)
        }
        fn sealed_directories(&self) -> Result<BTreeSet<String>, engram_crypto::KeyError> {
            self.inner.sealed_directories()
        }
        fn record_opt_in(&self, dir: &str) -> Result<(), engram_crypto::KeyError> {
            self.inner.record_opt_in(dir)
        }
        fn opt_ins(&self) -> Result<BTreeSet<String>, engram_crypto::KeyError> {
            self.inner.opt_ins()
        }
    }

    /// A store sealed at rest over a [`RestoredTable`], its key ring
    /// reserving one stream at a time: a sealer made after the table is put
    /// back asks the table, as the next boot's key ring does.
    fn restorable_store() -> (Store, Arc<RestoredTable>) {
        let rng = Arc::new(engram_crypto::SystemKeyRng::new());
        restorable_store_under(Arc::new(engram_crypto::LocalCustodian::new(vec![(1, [7u8; 32])], rng)))
    }

    /// [`restorable_store`], the server's own keys wrapped by `custodian`.
    fn restorable_store_under(custodian: Arc<dyn engram_crypto::Custodian>) -> (Store, Arc<RestoredTable>) {
        use engram_crypto::{KeyRing, KeyRingConfig, MemoryKeyTable, SystemKeyRng};
        let rng = Arc::new(SystemKeyRng::new());
        let table = Arc::new(RestoredTable {
            inner: MemoryKeyTable::new(),
            closed: Mutex::new(BTreeSet::new()),
            restored: std::sync::atomic::AtomicBool::new(false),
            hidden: Mutex::new(BTreeMap::new()),
            settling: Mutex::new(None),
        });
        let ring = Arc::new(KeyRing::new(
            custodian,
            Arc::clone(&table) as Arc<dyn engram_crypto::KeyTable>,
            rng,
            KeyRingConfig {
                stream_block: 1,
                ..KeyRingConfig::default()
            },
        ));
        (Store::with_at_rest(engram_store::AtRest::new(ring, Arc::new(|| 1_000))), table)
    }

    /// A key table copied after a reseal began, and put back, closes the
    /// reseal's new generation with every other key it holds (remediation
    /// plan M19): the reseal can never finish under it, and a plain rotation
    /// is refused while the reseal is recorded. So the start and the listing
    /// name the reseal's own statement, and that statement begins the reseal
    /// again under a fresh generation: every value moves to it, from the old
    /// generation and the closed one alike, both are destroyed, and the
    /// column seals again.
    #[test]
    fn a_reseal_whose_new_generation_a_restore_closed_finishes_under_a_fresh_one() {
        const N: i64 = 600;
        let (store, table) = restorable_store();
        let (admin, _graph) = serving(&store, N);
        let old = salary_under_hr(&admin, false);
        let id = reseal_asked(&admin);
        let crashed = engram_observe::with_crash_at("columns.between_resealed_rows", || approved_by_omar(&admin, &id));
        assert!(crashed.is_err(), "the crash point fired: {:?}", crashed.map(|r| r.map(|q| q.rows).map_err(|e| e.message)));
        drop(admin);

        // The copy was taken after the reseal began, and is put back: the
        // boot moves every realm's data to a fresh generation, as it does.
        table.restore();
        store.at_rest().expect("sealed").ring().settle_restore(2_000).expect("the restore settled");
        let (admin, graph, said) = restarted(&store);
        let both = hr_generations(&admin);
        assert_eq!((both.len(), both[0]), (2, old), "the control: the reseal is recorded: {both:?}");
        let closed = both[1];
        let named = admin.closed_column_keys();
        assert!(
            named.len() == 1 && named[0].contains(RESEAL),
            "the start names the reseal's statement, not a rotation the reseal refuses: {named:?}"
        );
        match &salary_shown(&admin)[9] {
            Value::Str(s) => assert!(s.contains(RESEAL), "the listing names a rotation the reseal refuses: {s}"),
            other => panic!("SHOW ENCRYPTED PROPERTIES does not say the key is closed: {other:?}"),
        }
        let resumed = said
            .iter()
            .find(|s| s.contains("reseal of column key hr"))
            .unwrap_or_else(|| panic!("the start says nothing of the reseal: {said:?}"));
        assert!(
            resumed.contains(&format!("generation {closed}")) && resumed.contains(RESEAL) && !resumed.contains("next start"),
            "the start says why the reseal did not finish, and what begins it again — not that a start finishes it: {resumed}"
        );
        assert_eq!(salaries_read(&graph, &["salary"]), written(N), "every value opens meanwhile");
        // A plain rotation is refused while the reseal is recorded, and says
        // what finishes the reseal: its own statement, which begins it again
        // under a fresh generation — not a start, which only says so.
        let refused = by_tad_result(&admin, "ROTATE COLUMN KEY hr ON GRAPH 7/1").expect_err("a rotation while the reseal is recorded");
        assert!(
            refused.contains(RESEAL) && refused.contains("begins it again") && !refused.contains("next start"),
            "a rotation refused during a reseal whose new generation is shut named a start as what finishes it: {refused}"
        );

        // The statement named begins the reseal again, and finishes it.
        by_tad(&admin, RESEAL);
        let now = hr_generations(&admin);
        assert!(
            now.len() == 1 && now[0] != old && now[0] != closed,
            "the key keeps a fresh generation alone: {now:?} (old {old}, closed {closed})"
        );
        assert!(destroyed(&store, old) && destroyed(&store, closed), "the old and the closed generations are destroyed");
        assert_eq!(salaries_read(&graph, &["salary"]), written(N), "every value opens under the fresh generation");
        assert_eq!(salary_shown(&admin)[9], Value::Null, "a resealed key is still listed closed");
        assert!(admin.closed_column_keys().is_empty(), "a resealed key is still named closed");
        read_as(&graph, &[], &[], "CREATE (:P {name: 'late', salary: 'salarymarker-late'})").expect("the column seals again");
    }

    /// The same for a key rotated one short of the most generations it
    /// keeps: its reseal holds the most while it runs, and begun again under
    /// a fresh generation it holds one more, as a reseal begun at the most
    /// does (`a_key_rotated_to_the_most_generations_is_resealed_back_to_one`).
    /// So the reseal a restore closed begins again there too, and finishes.
    #[test]
    fn a_reseal_a_restore_closed_begins_again_from_one_short_of_the_most_generations() {
        const N: i64 = 300;
        let most = engram_authz::MAX_COLUMN_GENERATIONS;
        let (store, table) = restorable_store();
        let (admin, _graph) = serving(&store, N);
        salary_under_hr(&admin, false);
        for _ in 1..most - 1 {
            by_tad(&admin, "ROTATE COLUMN KEY hr ON GRAPH 7/1");
        }
        let before = hr_generations(&admin);
        assert_eq!(before.len(), most - 1, "the control: the key is one short of the most");
        let id = reseal_asked(&admin);
        let crashed = engram_observe::with_crash_at("columns.between_resealed_rows", || approved_by_omar(&admin, &id));
        assert!(crashed.is_err(), "the crash point fired: {:?}", crashed.map(|r| r.map(|q| q.rows).map_err(|e| e.message)));
        assert_eq!(hr_generations(&admin).len(), most, "the reseal's generation is the key's");
        drop(admin);

        table.restore();
        store.at_rest().expect("sealed").ring().settle_restore(2_000).expect("the restore settled");
        let (admin, graph, _said) = restarted(&store);
        let closed = *hr_generations(&admin).last().expect("the reseal's generation");
        by_tad_result(&admin, RESEAL).unwrap_or_else(|e| panic!("the reseal a restore closed did not begin again: {e}"));
        let now = hr_generations(&admin);
        assert!(
            now.len() == 1 && !before.contains(&now[0]) && now[0] != closed,
            "the key keeps a fresh generation alone: {now:?}"
        );
        assert!(before.iter().chain([&closed]).all(|g| destroyed(&store, *g)), "an old or the closed generation is live");
        assert_eq!(salaries_read(&graph, &["salary"]), written(N), "every value opens under the fresh generation");
    }

    /// A reseal a restore shut, begun again and shut again by a second
    /// restore before it finished, begins again once more (the M18+M19
    /// review's follow-up): begun one short of the most generations a key
    /// keeps, the reseal holds the most, begun again one more, and a second
    /// beginning needs one more still — past what the catalogue read back, so
    /// it was refused, a plain rotation was refused while the reseal was
    /// recorded, and the key sealed nothing until it was dropped.
    #[test]
    fn a_reseal_two_restores_shut_in_turn_begins_again_and_finishes() {
        const N: i64 = 300;
        let most = engram_authz::MAX_COLUMN_GENERATIONS;
        let (store, table) = restorable_store();
        let (admin, _graph) = serving(&store, N);
        salary_under_hr(&admin, false);
        for _ in 1..most - 1 {
            by_tad(&admin, "ROTATE COLUMN KEY hr ON GRAPH 7/1");
        }
        let before = hr_generations(&admin);
        assert_eq!(before.len(), most - 1, "the control: the key is one short of the most");
        let id = reseal_asked(&admin);
        let crashed = engram_observe::with_crash_at("columns.between_resealed_rows", || approved_by_omar(&admin, &id));
        assert!(crashed.is_err(), "the crash point fired: {:?}", crashed.map(|r| r.map(|q| q.rows).map_err(|e| e.message)));
        drop(admin);
        // The first restore shuts the reseal's generation; the reseal is
        // begun again, and stopped part of the way.
        table.restore();
        store.at_rest().expect("sealed").ring().settle_restore(2_000).expect("the restore settled");
        let (admin, _graph, _said) = restarted(&store);
        let crashed = engram_observe::with_crash_at("columns.between_resealed_rows", || by_tad_result(&admin, RESEAL));
        assert!(crashed.is_err(), "the crash point fired: {:?}", crashed.map(|r| r.map(|_| ())));
        assert_eq!(hr_generations(&admin).len(), most + 1, "the control: begun again, the reseal holds one past the most");
        drop(admin);
        // The second shuts the generation it was begun again under.
        table.restore();
        store.at_rest().expect("sealed").ring().settle_restore(3_000).expect("the restore settled");
        let (admin, graph, _said) = restarted(&store);
        let shut = hr_generations(&admin);
        by_tad_result(&admin, RESEAL)
            .unwrap_or_else(|e| panic!("a reseal two restores shut in turn did not begin again: {e}"));
        let now = hr_generations(&admin);
        assert!(now.len() == 1 && !shut.contains(&now[0]), "the key keeps a fresh generation alone: {now:?}");
        assert!(shut.iter().all(|g| destroyed(&store, *g)), "an old or a shut generation is live: {shut:?}");
        assert_eq!(salaries_read(&graph, &["salary"]), written(N), "every value opens under the fresh generation");
    }

    /// Column key generation `g` of graph 7/1.
    fn hr_id(g: u32) -> engram_crypto::KeyId {
        engram_crypto::KeyId::column(Realm(7), Namespace(1), engram_crypto::KeyEpoch(g))
    }

    /// A reseal begun again three times, each time after a restore closed the
    /// generation it was moving values to, begins again and finishes (L-1532).
    /// A key rotated one short of the most generations it keeps holds the most
    /// while its reseal runs, one more each time it is begun again, and the
    /// third beginning was refused: the key then sealed nothing until it was
    /// dropped, a plain rotation being refused while a reseal is recorded,
    /// and nothing else ended the reseal.
    #[test]
    fn a_reseal_three_restores_closed_in_turn_begins_again_and_finishes() {
        const N: i64 = 200;
        let most = engram_authz::MAX_COLUMN_GENERATIONS;
        let (store, table) = restorable_store();
        let (admin, _graph) = serving(&store, N);
        salary_under_hr(&admin, false);
        for _ in 1..most - 1 {
            by_tad(&admin, "ROTATE COLUMN KEY hr ON GRAPH 7/1");
        }
        let id = reseal_asked(&admin);
        let crashed = engram_observe::with_crash_at("columns.between_resealed_rows", || approved_by_omar(&admin, &id));
        assert!(crashed.is_err(), "the crash point fired: {:?}", crashed.map(|r| r.map(|q| q.rows).map_err(|e| e.message)));
        drop(admin);
        for (n, at) in [(1, 2_000), (2, 3_000)] {
            table.restore();
            store.at_rest().expect("sealed").ring().settle_restore(at).expect("the restore settled");
            let (admin, _graph, _said) = restarted(&store);
            let crashed = engram_observe::with_crash_at("columns.between_resealed_rows", || by_tad_result(&admin, RESEAL));
            assert!(crashed.is_err(), "the crash point fired at the {n}th beginning: {:?}", crashed.map(|r| r.map(|_| ())));
            assert_eq!(hr_generations(&admin).len(), most + n, "the control: begun again {n} time(s)");
        }
        table.restore();
        store.at_rest().expect("sealed").ring().settle_restore(4_000).expect("the restore settled");
        let (admin, graph, _said) = restarted(&store);
        let shut = hr_generations(&admin);
        by_tad_result(&admin, RESEAL)
            .unwrap_or_else(|e| panic!("a reseal three restores closed in turn did not begin again: {e}"));
        let now = hr_generations(&admin);
        assert!(now.len() == 1 && !shut.contains(&now[0]), "the key keeps a fresh generation alone: {now:?}");
        assert!(shut.iter().all(|g| destroyed(&store, *g)), "an old or a closed generation is live: {shut:?}");
        assert_eq!(salaries_read(&graph, &["salary"]), written(N), "every value opens under the fresh generation");
    }

    /// A reseal whose new generation a restored key table lost — the copy
    /// taken before the reseal began — begins again without keeping that
    /// generation in the key (L-1532): nothing was sealed under it that
    /// opens, so it holds no value to move, and each such restore added a
    /// generation the key kept until the reseal finished, toward the most a
    /// reseal may begin again at.
    #[test]
    fn a_reseal_whose_new_generation_a_restore_lost_begins_again_without_keeping_it() {
        // Batches of the reseal enough that one begun again stops between two.
        const N: i64 = 1_000;
        let most = engram_authz::MAX_COLUMN_GENERATIONS;
        let (store, table) = restorable_store();
        let (admin, _graph) = serving(&store, N);
        salary_under_hr(&admin, false);
        for _ in 1..most - 1 {
            by_tad(&admin, "ROTATE COLUMN KEY hr ON GRAPH 7/1");
        }
        let id = reseal_asked(&admin);
        let crashed = engram_observe::with_crash_at("columns.between_resealed_rows", || approved_by_omar(&admin, &id));
        assert!(crashed.is_err(), "the crash point fired: {:?}", crashed.map(|r| r.map(|q| q.rows).map_err(|e| e.message)));
        let lost = *hr_generations(&admin).last().expect("the reseal's generation");
        // What the reseal had not moved when the copy was put back: the
        // values it had moved are under the generation the restore lost, and
        // read as absent, as anything sealed under a lost generation does.
        let Value::Int(left) = salary_shown(&admin)[8] else {
            panic!("the values left under the old generations");
        };
        assert!(left > 0 && left < N, "the control: part of the column was resealed: {left} of {N} left");
        drop(admin);
        table.hide(hr_id(lost), true);
        table.restore();
        store.at_rest().expect("sealed").ring().settle_restore(2_000).expect("the restore settled");
        let (admin, graph, _said) = restarted(&store);
        let crashed = engram_observe::with_crash_at("columns.between_resealed_rows", || by_tad_result(&admin, RESEAL));
        assert!(crashed.is_err(), "the crash point fired: {:?}", crashed.map(|r| r.map(|_| ())));
        let begun = hr_generations(&admin);
        assert!(
            begun.len() == most && !begun.contains(&lost),
            "begun again, the key kept the generation the restore lost: {} generations, {lost} among them: {begun:?}",
            begun.len()
        );
        by_tad_result(&admin, RESEAL).unwrap_or_else(|e| panic!("the reseal begun again did not finish: {e}"));
        let now = hr_generations(&admin);
        assert_eq!(now.len(), 1, "the key keeps a fresh generation alone: {now:?}");
        assert!(destroyed(&store, lost), "the lost generation is not destroyed with the reseal's old ones");
        let read = salaries_read(&graph, &["salary"]);
        assert!(
            read.len() as i64 == left && read.is_subset(&written(N)),
            "{} values open under the fresh generation, of the {left} the restore left under the old ones",
            read.len()
        );
    }

    /// A generation a restored key table lost is retired from its key by the
    /// key's reseal (L-1531): nothing sealed under it opens, so the reseal
    /// moves nothing from it, and it stayed in the key beside the new
    /// generation until the key was dropped — counted among the most a key
    /// keeps, so restores could fill one. The reseal takes it out of the key
    /// with the generations it resealed from and destroys it with them, as a
    /// tombstone that keeps it from being made again; the listing names it
    /// lost no more, and the next rotation makes a generation past it.
    #[test]
    fn a_reseal_retires_a_generation_a_restored_key_table_lost() {
        const N: i64 = 50;
        let (store, table) = restorable_store();
        let (admin, graph) = serving(&store, N);
        let first = salary_under_hr(&admin, false);
        by_tad(&admin, "ROTATE COLUMN KEY hr ON GRAPH 7/1");
        let lost = *hr_generations(&admin).last().expect("the rotation's generation");
        read_as(&graph, &[], &[], "CREATE (:P {name: 'late', salary: 'sealed under the generation lost'})").expect("a write");
        drop(admin);
        // The key table put back from a copy taken before the rotation.
        table.hide(hr_id(lost), true);
        table.restore();
        store.at_rest().expect("sealed").ring().settle_restore(2_000).expect("the restore settled");
        let (admin, graph, _said) = restarted(&store);
        assert_eq!(hr_generations(&admin), vec![first, lost], "the control: the lost generation is in the key");
        let id = reseal_asked(&admin);
        approved_by_omar(&admin, &id).unwrap_or_else(|e| panic!("the reseal: {}", e.message));
        let now = hr_generations(&admin);
        assert!(
            now.len() == 1 && now[0] != first && now[0] != lost,
            "the reseal left the generation the restore lost in the key: {now:?} (first {first}, lost {lost})"
        );
        assert!(destroyed(&store, first), "the generation resealed from is live");
        assert!(destroyed(&store, lost), "the lost generation was taken out of the key and not destroyed");
        let shown = salary_shown(&admin);
        assert_eq!((&shown[4], &shown[10]), (&Value::Int(1), &Value::Null), "the listing after the reseal: {shown:?}");
        assert_eq!(salaries_read(&graph, &["salary"]), written(N), "every value that opened opens under the new generation");
        let rotated = by_tad(&admin, "ROTATE COLUMN KEY hr ON GRAPH 7/1");
        let Value::Int(g) = rotated.rows[0][1] else {
            panic!("a generation: {:?}", rotated.rows);
        };
        assert!(g > i64::from(lost), "the rotation made generation {g}, at or below the lost {lost}");
    }

    /// A reseal an earlier build began kept a generation a restored key table
    /// lost in its key and out of the generations it retires; its finish
    /// takes that one out of the key with them and destroys it with them
    /// (L-1531). Stopped between the two, the next start finished the reseal
    /// from its row, which named the generations it resealed from alone: the
    /// lost one was out of the key, named by no row, and never destroyed —
    /// never given the tombstone that keeps its id from being made again (the
    /// review of L-1531). The row that takes the generations out of the key
    /// names every one it retires.
    #[test]
    fn a_reseal_stopped_before_its_destroy_destroys_the_lost_generation_it_took_out_of_its_key() {
        let (store, table) = restorable_store();
        let (admin, _graph) = serving(&store, 50);
        let first = salary_under_hr(&admin, false);
        by_tad(&admin, "ROTATE COLUMN KEY hr ON GRAPH 7/1");
        let lost = *hr_generations(&admin).last().expect("the rotation's generation");
        drop(admin);
        table.hide(hr_id(lost), true);
        table.restore();
        let ring = store.at_rest().expect("sealed").ring();
        ring.settle_restore(2_000).expect("the restore settled");
        // What an earlier build's reseal left: begun from the generation it
        // moves values from, the lost one kept in the key and out of it.
        let new = ring
            .create_column_key_in(Realm(7), Namespace(1), Some(engram_crypto::KeyEpoch(lost)), 2_500)
            .expect("the reseal's generation")
            .epoch
            .0;
        let key = CatalogueRow::ColumnKey {
            realm: Realm(7),
            ns: Namespace(1),
            name: "hr".into(),
            generations: vec![first, lost, new],
        };
        let reseal = CatalogueRow::ColumnReseal {
            realm: Realm(7),
            ns: Namespace(1),
            name: "hr".into(),
            from: vec![first],
            to: new,
            cursor: 0,
            state: engram_authz::ResealPhase::Resealing,
        };
        plant(&store, &[(&key, sealed_key(&store, &key)), (&reseal, sealed_key(&store, &reseal))]);
        // The start finishes it, and stops after the old generations left
        // the key and before they were destroyed.
        let crashed = engram_observe::with_crash_at(
            "admin.between_retiring_a_reseals_old_generations_and_destroying_them",
            || restarted(&store).0,
        );
        assert!(crashed.is_err(), "the fixture: the crash point fired");
        assert!(!destroyed(&store, lost), "the control: nothing was destroyed before the stop");
        let (admin, _graph, _said) = restarted(&store);
        assert_eq!(hr_generations(&admin), vec![new], "the key keeps the reseal's generation alone");
        assert!(destroyed(&store, first), "the generation resealed from is live");
        assert!(
            destroyed(&store, lost),
            "the lost generation the reseal took out of the key was not destroyed by the start that finished it"
        );
        assert!(admin.policy().load().columns_of(Realm(7), Namespace(1)).is_some_and(|g| g.reseals.is_empty()), "the reseal is still recorded");
    }

    /// A generation the catalogue names that the key table never held, and
    /// no restore of it lost, was never made: the catalogue was altered or
    /// damaged (L-1567, after L-1406). The column reader refuses it by name
    /// as never made; the boot's notices and SHOW ENCRYPTED PROPERTIES said
    /// every generation the table did not hold was lost by a restore, which
    /// sends an operator to a backup of the keys for a key that never
    /// existed.
    #[test]
    fn a_column_generation_never_made_is_named_so_at_the_boot_and_in_the_listing() {
        let (store, table) = restorable_store();
        let (admin, _graph) = serving(&store, 20);
        salary_under_hr(&admin, false);
        by_tad(&admin, "ROTATE COLUMN KEY hr ON GRAPH 7/1");
        let never = *hr_generations(&admin).last().expect("the rotation's generation");
        drop(admin);
        table.hide(hr_id(never), false);
        let (admin, _graph, _said) = restarted(&store);
        let named = admin.closed_column_keys();
        let line = named
            .iter()
            .find(|n| n.contains(&format!("generation {never}")))
            .unwrap_or_else(|| panic!("the boot does not name generation {never}: {named:?}"));
        assert!(
            line.contains("never made") && line.contains("altered or damaged") && !line.contains("is lost") && !line.contains("lost by"),
            "the boot calls a generation never made lost: {line}"
        );
        let shown = salary_shown(&admin);
        match &shown[9] {
            Value::Str(said) => assert!(
                said.contains(&format!("generation {never}")) && said.contains("never made") && !said.contains("lost by"),
                "key_closed calls a generation never made lost: {said}"
            ),
            other => panic!("SHOW ENCRYPTED PROPERTIES does not say the key seals nothing: {other:?}"),
        }
        assert_eq!(shown[10], Value::Null, "generations_lost lists a generation never made");
        match shown.get(11) {
            Some(Value::Str(said)) => assert!(
                said.contains(&format!("generation {never}")) && said.contains("never made"),
                "generations_never_made: {said}"
            ),
            other => panic!("SHOW ENCRYPTED PROPERTIES names no generation never made: {other:?}"),
        }
    }

    /// While a reseal runs, an equality is looked up under both generations:
    /// a value it has rewritten and one it has not are each found, once, and
    /// so is one written meanwhile; once it finishes, the blind index holds
    /// one row per value, under the new generation alone.
    #[test]
    fn a_search_during_a_reseal_finds_values_under_either_generation() {
        const N: i64 = 600;
        let store = sealed_store();
        let (admin, graph) = serving(&store, N);
        salary_under_hr(&admin, true);
        let id = reseal_asked(&admin);
        let found = |g: &engram_graph::Graph, v: &str| {
            read_as(g, &[], &["salary"], &format!("MATCH (n:P {{salary: '{v}'}}) RETURN count(n)"))
        };
        // The first value the reseal reaches, the last, and one written
        // while it runs.
        let looked_up = || ["salarymarker-0".to_string(), format!("salarymarker-{}", N - 1), "salarymarker-late".to_string()];
        let during = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&during);
        // Before the reseal's first batch, arm a look before its second: by
        // then one batch is under the new generation and the rest is not.
        graph.set_column_rewrite_hook_for_test(Some(Arc::new(move |g: &engram_graph::Graph| {
            let seen = Arc::clone(&seen);
            g.set_column_rewrite_hook_for_test(Some(Arc::new(move |g: &engram_graph::Graph| {
                let late = read_as(g, &[], &[], "CREATE (:P {name: 'late', salary: 'salarymarker-late'})").map(|_| ());
                let mut seen = seen.lock().unwrap_or_else(|e| e.into_inner());
                seen.push(("written meanwhile".to_string(), late.map(|()| vec![])));
                for v in looked_up() {
                    let r = found(g, &v);
                    seen.push((v, r));
                }
            })));
        })));
        approved_by_omar(&admin, &id).unwrap_or_else(|r| panic!("the reseal: {}", r.message));

        let during = during.lock().unwrap_or_else(|e| e.into_inner()).clone();
        assert_eq!(during.len(), 4, "the look ran while the reseal did: {during:?}");
        for (what, r) in &during[1..] {
            assert_eq!(r, &Ok(vec![vec![Value::Int(1)]]), "{what} during the reseal: {during:?}");
        }
        for v in looked_up() {
            assert_eq!(found(&graph, &v), Ok(vec![vec![Value::Int(1)]]), "{v} after the reseal");
        }
        assert_eq!(blind_rows(&store), N as usize + 1, "one blind row per value, none left under the old generation");
    }

    /// `at_batch`, run before every batch a rewrite of an encrypted
    /// property's values opens, each run arming it again.
    fn before_every_batch(at_batch: engram_graph::ColumnRewriteHook) -> engram_graph::ColumnRewriteHook {
        Arc::new(move |g: &engram_graph::Graph| {
            at_batch(g);
            g.set_column_rewrite_hook_for_test(Some(before_every_batch(Arc::clone(&at_batch))));
        })
    }

    /// An administrative statement told to stop while it runs — its
    /// statement timeout, its client's RESET or disconnect, its session's
    /// revocation, each of which sets the flag its session runs it under —
    /// stops between the batches its rewrite of a graph's values commits:
    /// the batch begun when the flag was set commits, the next is not begun,
    /// and the statement is refused, saying what is left and what finishes
    /// it. An `ENCRYPT` stopped so stays `PENDING`, and the next start
    /// finishes its backfill. It ran to its end, whatever its flag said.
    #[test]
    fn an_encrypt_whose_statement_is_stopped_stops_between_batches_and_stays_pending() {
        // Four batches of 256.
        const N: i64 = 1_000;
        let store = sealed_store();
        let (admin, graph) = serving(&store, N);
        by_tad(&admin, "CREATE COLUMN KEY hr ON GRAPH 7/1");
        let flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let begun = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (stop, batches) = (Arc::clone(&flag), Arc::clone(&begun));
        // The stop lands while the second batch runs.
        graph.set_column_rewrite_hook_for_test(Some(before_every_batch(Arc::new(move |_: &engram_graph::Graph| {
            if batches.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 1 {
                stop.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }))));
        let stopped = engram_graph::with_cancel(Some(Arc::clone(&flag)), || {
            as_principal(&admin, &tad(), &encrypt("salary", "hr"))
        });
        graph.set_column_rewrite_hook_for_test(None);
        let refused = match stopped {
            Ok(r) => panic!("an ENCRYPT ran its backfill to its end past its statement's stop: {:?}", r.rows),
            Err(e) => e,
        };
        assert!(
            refused.message.contains("cancelled") && refused.message.contains("PENDING"),
            "the refusal does not say the statement was stopped and what is left: {}",
            refused.message
        );
        assert_eq!(begun.load(std::sync::atomic::Ordering::SeqCst), 2, "a batch was begun after the stop");
        assert_eq!(salary_row(&admin).map(|c| c.state), Some(engram_authz::ColumnPhase::Pending));
        assert_eq!(graph.plaintext_count("salary").expect("counted"), N as u64 - 512, "what the two batches rewrote");
        let (admin, graph, said) = restarted(&store);
        assert_eq!(salary_row(&admin).map(|c| c.state), Some(engram_authz::ColumnPhase::Active), "{said:?}");
        assert_eq!(graph.plaintext_count("salary").expect("counted"), 0, "{said:?}");
    }

    /// No write that races a reseal is lost, a value written meanwhile is
    /// sealed under the new generation, and none is left under the old one
    /// when it is destroyed. A transaction open across the new generation's
    /// start, which wrote, is refused at commit as a conflict, and its retry
    /// seals under the new generation.
    #[test]
    fn a_reseal_loses_no_concurrent_write() {
        const N: i64 = 3_000;
        let store = sealed_store();
        let (admin, graph) = serving(&store, N);
        let old = salary_under_hr(&admin, false);
        let ids = graph.nodes_by_label(Some("P")).expect("ids");
        let id = reseal_asked(&admin);
        // Open, and written, before the reseal's new generation starts.
        let early = graph.open_txn();
        let (early, wrote) =
            graph.with_txn(early, || graph.set_prop(true, ids[1], "salary", &Value::Str("salarymarker-early".into())));
        wrote.expect("the write is buffered");

        // Before each batch, how many of the writers' commits had landed;
        // before the first, a wait for the transaction above, and before the
        // second, a wait for a writer's commit, so writes land between the
        // reseal's batches.
        let committed = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let at_batches = Arc::new(Mutex::new(Vec::<u64>::new()));
        let (began, under_way) = std::sync::mpsc::channel();
        let (go_on, proceed) = std::sync::mpsc::channel::<()>();
        let proceed = Mutex::new(proceed);
        let (seen, landed) = (Arc::clone(&at_batches), Arc::clone(&committed));
        graph.set_column_rewrite_hook_for_test(Some(before_every_batch(Arc::new(move |_: &engram_graph::Graph| {
            let batch = seen.lock().unwrap_or_else(|e| e.into_inner()).len();
            if batch == 1 {
                let waited = std::time::Instant::now();
                while landed.load(std::sync::atomic::Ordering::SeqCst) == 0
                    && waited.elapsed() < std::time::Duration::from_secs(20)
                {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
            }
            seen.lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(landed.load(std::sync::atomic::Ordering::SeqCst));
            if batch == 0 {
                let _ = began.send(());
                let _ = proceed
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .recv_timeout(std::time::Duration::from_secs(20));
            }
        }))));
        let resealing = std::sync::atomic::AtomicBool::new(true);
        let mut while_resealing = 0u64;
        let mut expected = written(N);
        std::thread::scope(|sc| {
            let reseal = sc.spawn(|| {
                let done = approved_by_omar(&admin, &id);
                resealing.store(false, std::sync::atomic::Ordering::SeqCst);
                done
            });
            under_way.recv_timeout(std::time::Duration::from_secs(20)).expect("the reseal began");
            // The reseal's new generation is installed, and no value has been
            // rewritten yet.
            let new = *hr_generations(&admin).last().expect("a generation");
            assert_ne!(new, old, "the control: the reseal made its generation");
            assert!(
                matches!(graph.commit_owned(early), Err(engram_graph::GraphError::TxnConflict)),
                "a transaction open across the new generation's start, which wrote, committed"
            );
            let retry = graph.open_txn();
            let (retry, wrote) =
                graph.with_txn(retry, || graph.set_prop(true, ids[1], "salary", &Value::Str("salarymarker-early".into())));
            wrote.expect("the write is buffered");
            graph.commit_owned(retry).expect("its retry");
            let under_new = [engram_crypto::KeyId::column(Realm(7), Namespace(1), engram_crypto::KeyEpoch(new))];
            assert_eq!(graph.sealed_count_under("salary", &under_new).expect("counted"), 1, "the retry sealed under the new generation");
            go_on.send(()).expect("the reseal waits");
            // From the end the reseal reaches last: another property of every
            // node, and every tenth node's salary itself, each its own
            // transaction, retried on a conflict as a session's are.
            for (i, nid) in ids.iter().enumerate().rev() {
                let salary = (i % 10 == 0).then(|| format!("salarymarker-new-{i}"));
                let mut attempts = 0;
                loop {
                    let txn = graph.open_txn();
                    let (txn, r) = graph.with_txn(txn, || {
                        graph.set_prop(true, *nid, "touched", &Value::Bool(true))?;
                        match &salary {
                            Some(s) => graph.set_prop(true, *nid, "salary", &Value::Str(s.clone())),
                            None => Ok(()),
                        }
                    });
                    r.expect("the writes are buffered");
                    match graph.commit_owned(txn) {
                        Ok(()) => {
                            committed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            if resealing.load(std::sync::atomic::Ordering::SeqCst) {
                                while_resealing += 1;
                            }
                            break;
                        }
                        Err(engram_graph::GraphError::TxnConflict) if attempts < 10_000 => attempts += 1,
                        Err(e) => panic!("node {nid}: {e}"),
                    }
                }
            }
            reseal.join().expect("the reseal does not panic").unwrap_or_else(|r| panic!("the reseal: {}", r.message));
        });
        graph.set_column_rewrite_hook_for_test(None);
        let at_batches = at_batches.lock().unwrap_or_else(|e| e.into_inner()).clone();
        assert!(
            at_batches.len() > 2 && at_batches.last() > at_batches.first(),
            "the control: writes landed between the reseal's batches: {at_batches:?}"
        );
        assert!(while_resealing > 0, "the control: writes committed while the reseal ran");
        for (i, _) in ids.iter().enumerate().filter(|(i, _)| i % 10 == 0) {
            // `serving` wrote node i's salary as marker i.
            expected.remove(&format!("salarymarker-{i}"));
            expected.insert(format!("salarymarker-new-{i}"));
        }
        expected.remove("salarymarker-1");
        expected.insert("salarymarker-early".into());
        assert_eq!(
            read_as(&graph, &[], &[], "MATCH (n:P) WHERE n.touched RETURN count(n)"),
            Ok(vec![vec![Value::Int(N)]]),
            "every write that raced the reseal is still there"
        );
        assert!(destroyed(&store, old), "the old generation is destroyed");
        assert_eq!(salaries_read(&graph, &["salary"]), expected, "every value opens after it, the ones written meanwhile too");
    }

    /// A backfill whose key is dropped after its rewrite has finished and
    /// before it records the column ACTIVE — the property then returned to
    /// plaintext, written again, and encrypted afresh under another key, or
    /// under a key made afresh with the dropped one's name, whose own
    /// backfill has not finished — records nothing ACTIVE: the successor
    /// still has values in the clear, and ACTIVE would answer a SEARCH from a
    /// blind index without them, and leave them for no start to backfill.
    #[test]
    fn a_backfill_under_a_dropped_key_never_marks_its_successor_active() {
        const N: i64 = 600;
        for successor in ["hr2", "hr"] {
            let store = sealed_store();
            let (admin, graph) = serving(&store, N);
            by_tad(&admin, "CREATE COLUMN KEY hr ON GRAPH 7/1");
            let dropping = pending_id(&as_principal(&admin, &principal("kate", &["key_admin"]), &drop_key("hr")).expect("a request"));
            let (served, g) = (Arc::clone(&admin), Arc::clone(&graph));
            let landed = Arc::new(Mutex::new(None));
            let seen = Arc::clone(&landed);
            // Once the first ENCRYPT's rewrite has finished, before it asks
            // whether the column is still the one it rewrote.
            admin.arm_for_test("complete_backfill: rewritten, not yet recorded", move || {
                let run = || -> Result<String, String> {
                    approved_by_omar(&served, &dropping).map_err(|r| format!("the drop: {}", r.message))?;
                    let decrypt = statement("ALTER PROPERTY salary ON GRAPH 7/1 DECRYPT FORCE");
                    let id = pending_id(&as_principal(&served, &tad(), &decrypt).map_err(|r| format!("DECRYPT FORCE: {}", r.message))?);
                    approved_by_omar(&served, &id).map_err(|r| format!("its approval: {}", r.message))?;
                    read_as(&g, &[], &[], "MATCH (n:P) SET n.salary = 'salarymarker-again'")?;
                    let key = statement(&format!("CREATE COLUMN KEY {successor} ON GRAPH 7/1"));
                    as_principal(&served, &tad(), &key).map_err(|r| r.message)?;
                    // The successor's own backfill stops before its first batch.
                    g.set_column_rewrite_hook_for_test(Some(Arc::new(|g: &engram_graph::Graph| {
                        g.set_columns(engram_graph::ColumnCatalog::default()).expect("columns");
                    })));
                    let again = statement(&format!("ALTER PROPERTY salary ON GRAPH 7/1 ENCRYPT WITH KEY {successor}"));
                    Ok(match as_principal(&served, &tad(), &again) {
                        Ok(_) => "the successor's backfill finished".to_string(),
                        Err(r) => r.message,
                    })
                };
                *seen.lock().unwrap_or_else(|e| e.into_inner()) = Some(run());
            });
            let first = by_tad_result(&admin, "ALTER PROPERTY salary ON GRAPH 7/1 ENCRYPT WITH KEY hr");
            let landed = landed.lock().unwrap_or_else(|e| e.into_inner()).take();
            let stopped = landed
                .expect("the drop and the new ENCRYPT landed between the backfill's rewrite and its record")
                .unwrap_or_else(|e| panic!("{successor}: {e}"));
            assert!(stopped.contains("`salary`"), "the control: the successor's backfill stopped: {stopped}");
            assert!(first.is_ok(), "the control: the first ENCRYPT's rewrite finished: {first:?}");
            let row = salary_row(&admin).expect("salary is encrypted");
            assert_eq!(
                (row.key.as_str(), row.state),
                (successor, engram_authz::ColumnPhase::Pending),
                "the successor under {successor} was recorded {:?} by a backfill that rewrote none of its values",
                row.state
            );
            assert!(graph.plaintext_count("salary").expect("counted") > 0, "the control: the successor has values in the clear");
            assert_eq!(
                graph.column_catalog().columns.get("salary").map(|d| d.state),
                Some(engram_graph::ColumnPhase::Pending),
                "{successor}: the successor was installed ACTIVE"
            );
            // And the next start finishes the successor's backfill.
            let said = admin.resume_backfills();
            assert_eq!(salary_row(&admin).map(|c| c.state), Some(engram_authz::ColumnPhase::Active), "{said:?}");
            assert_eq!(graph.plaintext_count("salary").expect("counted"), 0, "{said:?}");
        }
    }

    /// `src` run by the tenant's administrator: its rows, or its refusal.
    fn by_tad_result(admin: &Administration, src: &str) -> Result<Vec<Vec<Value>>, String> {
        as_principal(admin, &tad(), &statement(src)).map(|q| q.rows).map_err(|r| r.message)
    }

    /// A key a drop destroyed and did not record — a stop between the two —
    /// is rotated by nothing: the new generation would be destroyed again by
    /// the drop the next start finishes, after a statement that said it was
    /// made.
    #[test]
    fn a_rotation_of_a_column_key_its_drop_destroyed_is_refused() {
        let store = sealed_store();
        let (admin, _graph) = serving(&store, 5);
        let made = by_tad(&admin, "CREATE COLUMN KEY hr ON GRAPH 7/1");
        let Value::Int(generation) = made.rows[0][1] else {
            panic!("a generation: {:?}", made.rows);
        };
        let generation = u32::try_from(generation).expect("a generation");
        store
            .at_rest()
            .expect("sealed")
            .ring()
            .destroy(engram_crypto::KeyId::column(Realm(7), Namespace(1), engram_crypto::KeyEpoch(generation)), 1_500)
            .expect("the drop destroyed the key");
        for src in ["ROTATE COLUMN KEY hr ON GRAPH 7/1", RESEAL] {
            let refused = as_principal(&admin, &tad(), &statement(src)).expect_err(src);
            assert!(refused.message.contains("column key hr") && refused.message.contains("destroyed"), "{src}: {}", refused.message);
            assert_eq!(hr_generations(&admin), vec![generation], "{src} added a generation to a destroyed key");
        }
    }

    /// A reseal destroys the old generation the catalogue still named a
    /// moment before; a start after it — here one after a stop between the
    /// destruction's record and its end — must not take that for a drop the
    /// stop interrupted, and shred every property of a key that is live.
    #[test]
    fn a_resealed_key_survives_a_restart_after_its_old_generation_is_destroyed() {
        const N: i64 = 300;
        let store = sealed_store();
        let (admin, _graph) = serving(&store, N);
        let old = salary_under_hr(&admin, false);
        let id = reseal_asked(&admin);
        let crashed = engram_observe::with_crash_at("keyring.after_destroy_recorded", || approved_by_omar(&admin, &id));
        assert!(crashed.is_err(), "the crash point fired: {:?}", crashed.map(|r| r.map(|q| q.rows).map_err(|e| e.message)));
        assert!(destroyed(&store, old), "the control: the old generation's destruction is recorded");
        drop(admin);

        for start in ["the first start after the stop", "the start after that"] {
            let (admin, graph, said) = restarted(&store);
            assert!(!said.iter().any(|s| s.contains("drop of column key")), "{start} finished a drop nobody asked for: {said:?}");
            assert_eq!(salary_row(&admin).map(|c| c.state), Some(engram_authz::ColumnPhase::Active), "{start}: {said:?}");
            let now = hr_generations(&admin);
            assert!(now.len() == 1 && now[0] != old, "{start}: the key keeps its new generation: {now:?}");
            assert_eq!(salaries_read(&graph, &["salary"]), written(N), "{start}: every value opens");
            // And the key is held: it encrypts another property.
            by_tad(&admin, "ALTER PROPERTY name ON GRAPH 7/1 ENCRYPT WITH KEY hr");
        }
    }

    /// Column key `hr`'s reseal as a stop leaves it after the commit that took
    /// its old generation out of the key and before that generation was
    /// destroyed — as a key table that refused the destruction leaves it too:
    /// the old generation live in the key ring and named by the reseal alone
    /// — and the start after it, before it resumes anything. The executor,
    /// with the old generation and the new.
    fn a_reseal_stopped_before_it_destroyed_its_old_generation(store: &Store) -> (Arc<Administration>, u32, u32) {
        let (admin, _graph) = serving(store, 50);
        let old = salary_under_hr(&admin, false);
        let ring = store.at_rest().expect("sealed").ring();
        let new = ring.create_column_key(Realm(7), 2_000).expect("the new generation").epoch.0;
        let key = CatalogueRow::ColumnKey {
            realm: Realm(7),
            ns: Namespace(1),
            name: "hr".into(),
            generations: vec![new],
        };
        let reseal = CatalogueRow::ColumnReseal {
            realm: Realm(7),
            ns: Namespace(1),
            name: "hr".into(),
            from: vec![old],
            to: new,
            cursor: 50,
            state: engram_authz::ResealPhase::Retired,
        };
        plant(store, &[(&key, sealed_key(store, &key)), (&reseal, sealed_key(store, &reseal))]);
        drop(admin);
        let (admin, graph) = serving(store, 0);
        graph
            .set_columns(catalog_for(&admin.policy().load(), Realm(7), Namespace(1)))
            .expect("columns");
        assert_eq!(hr_generations(&admin), vec![new], "the control: the key holds its new generation alone");
        assert!(!destroyed(store, old), "the control: the old generation is live");
        (admin, old, new)
    }

    /// `DROP NAMESPACE` destroys every generation of its graph's column keys
    /// — the ones a reseal took out of a key and had not destroyed among
    /// them. The drop forgets the reseal, and every start passes over a
    /// dropped graph's reseals: a generation the drop left out would never be
    /// destroyed, and every older copy of the graph's encrypted values under
    /// it would open (the R3 review of NEW-3).
    #[test]
    fn drop_namespace_destroys_the_generations_a_stopped_reseal_had_not_destroyed() {
        let store = sealed_store();
        let (admin, old, new) = a_reseal_stopped_before_it_destroyed_its_old_generation(&store);
        let drop = AdminCmd::DropNamespace { ns: 1, realm: 7 };
        let id = pending_id(&as_principal(&admin, &principal("kate", &["key_admin"]), &drop).expect("a request"));
        approved_by_omar(&admin, &id).unwrap_or_else(|r| panic!("the drop: {}", r.message));
        let ring = store.at_rest().expect("sealed").ring();
        assert!(ring.is_namespace_dropped(Realm(7), Namespace(1)).expect("asks"), "the namespace is dropped");
        assert!(destroyed(&store, new), "the key's generation is destroyed");
        assert!(destroyed(&store, old), "the generation the reseal had taken out of the key is live after the drop");
    }

    /// `DROP COLUMN KEY` ends the key's reseal, and destroys the generations
    /// it names with the key's own, for the same reason.
    #[test]
    fn a_column_key_dropped_after_a_stopped_reseal_takes_its_old_generations() {
        let store = sealed_store();
        let (admin, old, new) = a_reseal_stopped_before_it_destroyed_its_old_generation(&store);
        let id = pending_id(&as_principal(&admin, &principal("kate", &["key_admin"]), &drop_key("hr")).expect("a request"));
        approved_by_omar(&admin, &id).unwrap_or_else(|r| panic!("the drop: {}", r.message));
        assert!(destroyed(&store, new), "the key's generation is destroyed");
        assert!(destroyed(&store, old), "the generation the reseal had taken out of the key is live after the drop");
    }

    /// A namespace whose drop left a generation of its column keys live — a
    /// drop by an earlier build, which named the keys' generations and not a
    /// stopped reseal's — has it destroyed by the next start.
    #[test]
    fn a_start_destroys_the_column_key_generations_a_namespaces_drop_left_live() {
        let store = sealed_store();
        let (admin, old, new) = a_reseal_stopped_before_it_destroyed_its_old_generation(&store);
        drop(admin);
        let ar = store.at_rest().expect("sealed");
        ar.drop_namespace(
            Realm(7),
            Namespace(1),
            &[engram_crypto::KeyId::column(Realm(7), Namespace(1), engram_crypto::KeyEpoch(new))],
        )
        .expect("the drop as an earlier build recorded it");
        assert!(!destroyed(&store, old), "the control: the drop left the old generation live");

        // The next start: the catalogue read again, and what the boot
        // finishes. A dropped graph is never built to serve, so its columns
        // are not installed.
        let started = || {
            let (admin, _graph) = serving(&store, 0);
            boot_resumes(&admin)
        };
        let said = started();
        assert!(destroyed(&store, old), "the start left a dropped namespace's column key generation live: {said:?}");
        assert!(said.iter().any(|s| s.contains("graph 7/1") && s.contains("1 generation")), "and says so: {said:?}");
        let said = started();
        assert!(!said.iter().any(|s| s.contains("generation(s) of the column keys")), "the start after it: {said:?}");
    }

    /// A namespace whose drop left its graph's column catalogue — a drop by
    /// an earlier build, which kept it, every generation it names destroyed
    /// — has it deleted by the next start: `SHOW ENCRYPTED PROPERTIES` lists
    /// none of the graph's properties, and the start after finds nothing
    /// left.
    #[test]
    fn a_start_deletes_the_column_catalogue_a_namespaces_drop_left() {
        let store = sealed_store();
        let (admin, _graph) = serving(&store, 20);
        let generation = salary_under_hr(&admin, false);
        drop(admin);
        store
            .at_rest()
            .expect("sealed")
            .drop_namespace(
                Realm(7),
                Namespace(1),
                &[engram_crypto::KeyId::column(Realm(7), Namespace(1), engram_crypto::KeyEpoch(generation))],
            )
            .expect("the drop as an earlier build recorded it");
        assert!(!keys(&store, Kind::ENCRYPTED_PROPERTY).is_empty(), "the control: the drop left the catalogue");

        let started = || {
            let (admin, _graph) = serving(&store, 0);
            let said = boot_resumes(&admin);
            (admin, said)
        };
        let (admin, said) = started();
        assert!(
            keys(&store, Kind::ENCRYPTED_PROPERTY).is_empty(),
            "the start left the dropped graph's column catalogue: {said:?}"
        );
        assert!(said.iter().any(|s| s.contains("graph 7/1") && s.contains("column catalogue")), "and says so: {said:?}");
        let shown = as_principal(&admin, &principal("kate", &["key_admin"]), &statement("SHOW ENCRYPTED PROPERTIES"))
            .unwrap_or_else(|r| panic!("listed: {}", r.message));
        assert!(shown.rows.is_empty(), "the dropped graph's properties are listed: {:?}", shown.rows);
        let (_, said) = started();
        assert!(!said.iter().any(|s| s.contains("column catalogue")), "the start after it: {said:?}");
    }

    /// `DROP REALM` of a realm `DESTROY KEYS` shredded before leaves its
    /// keys as they are and deletes what the shred left in the catalogue —
    /// its graphs' column catalogue — so nothing of the realm is listed; a
    /// second `DROP REALM` finds nothing left, and is refused by name.
    #[test]
    fn drop_realm_after_destroy_keys_deletes_what_the_shred_left_in_the_catalogue() {
        let store = sealed_store();
        let (admin, _graph) = serving(&store, 20);
        salary_under_hr(&admin, false);
        let kate = principal("kate", &["key_admin"]);
        let destroy = pending_id(&as_principal(&admin, &kate, &AdminCmd::DestroyKeys { realm: 7 }).expect("a request"));
        approved_by_omar(&admin, &destroy).unwrap_or_else(|r| panic!("the shred: {}", r.message));
        let listed = || {
            as_principal(&admin, &kate, &statement("SHOW ENCRYPTED PROPERTIES"))
                .unwrap_or_else(|r| panic!("listed: {}", r.message))
                .rows
        };
        assert!(!listed().is_empty(), "the control: a shredded realm's properties are listed");

        let drop = pending_id(&as_principal(&admin, &kate, &AdminCmd::DropRealm { realm: 7 }).expect("a request"));
        approved_by_omar(&admin, &drop).unwrap_or_else(|r| panic!("the drop: {}", r.message));
        assert_eq!(listed(), Vec::<Vec<Value>>::new(), "the dropped realm's properties are listed");
        assert!(keys(&store, Kind::ENCRYPTED_PROPERTY).is_empty(), "the realm's column catalogue is left in the store");
        let again = as_principal(&admin, &kate, &AdminCmd::DropRealm { realm: 7 }).expect_err("nothing is left to drop");
        assert!(again.message.contains("nothing of it is left to drop"), "{}", again.message);
    }

    /// A key table in memory that runs a statement, once, when a destruction
    /// is first about to be recorded: as if another administrator's
    /// statement landed after a `DROP NAMESPACE` read its graph's catalogue
    /// and before the drop was recorded. While `unreadable` names a key, a
    /// read of that key's row is not answered; while `unrecorded` is set, a
    /// destruction is not recorded.
    struct BeforeTheRecord {
        inner: engram_crypto::MemoryKeyTable,
        then: Mutex<Option<Box<dyn FnOnce() + Send>>>,
        unreadable: Mutex<Option<engram_crypto::KeyId>>,
        unrecorded: std::sync::atomic::AtomicBool,
    }

    impl engram_crypto::KeyTable for BeforeTheRecord {
        fn get(&self, id: engram_crypto::KeyId) -> Result<Option<engram_crypto::KeyRow>, engram_crypto::KeyError> {
            if *self.unreadable.lock().unwrap_or_else(|e| e.into_inner()) == Some(id) {
                return Err(engram_crypto::KeyError::Unavailable {
                    detail: format!("the key table did not answer for {id}"),
                });
            }
            self.inner.get(id)
        }
        fn put(&self, id: engram_crypto::KeyId, row: engram_crypto::KeyRow) -> Result<(), engram_crypto::KeyError> {
            self.inner.put(id, row)
        }
        fn put_new(&self, id: engram_crypto::KeyId, row: engram_crypto::KeyRow) -> Result<bool, engram_crypto::KeyError> {
            self.inner.put_new(id, row)
        }
        fn begin_shred(&self, realm: Realm, record: engram_crypto::ShredRecord) -> Result<(), engram_crypto::KeyError> {
            self.inner.begin_shred(realm, record)
        }
        fn finish_shred(&self, realm: Realm) -> Result<(), engram_crypto::KeyError> {
            self.inner.finish_shred(realm)
        }
        fn shreds(&self) -> Result<BTreeMap<Realm, engram_crypto::ShredRecord>, engram_crypto::KeyError> {
            self.inner.shreds()
        }
        fn begin_destroy(&self, ids: &[engram_crypto::KeyId], at_ms: u64) -> Result<(), engram_crypto::KeyError> {
            if self.unrecorded.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(engram_crypto::KeyError::Unavailable {
                    detail: "the key table did not record the destruction".into(),
                });
            }
            // Taken out first: the statement asks this table itself.
            let then = self.then.lock().unwrap_or_else(|e| e.into_inner()).take();
            if let Some(then) = then {
                then();
            }
            self.inner.begin_destroy(ids, at_ms)
        }
        fn pending_destroys(&self) -> Result<Vec<engram_crypto::KeyId>, engram_crypto::KeyError> {
            self.inner.pending_destroys()
        }
        fn doomed(&self, id: engram_crypto::KeyId) -> Result<bool, engram_crypto::KeyError> {
            self.inner.doomed(id)
        }
        fn epochs(&self, realm: Realm) -> Result<Vec<engram_crypto::KeyEpoch>, engram_crypto::KeyError> {
            self.inner.epochs(realm)
        }
        fn keys(&self, realm: Realm) -> Result<Vec<engram_crypto::KeyId>, engram_crypto::KeyError> {
            self.inner.keys(realm)
        }
        fn realms(&self) -> Result<Vec<Realm>, engram_crypto::KeyError> {
            self.inner.realms()
        }
        fn reserve_streams(&self, id: engram_crypto::KeyId, n: u32) -> Result<std::ops::Range<u32>, engram_crypto::KeyError> {
            self.inner.reserve_streams(id, n)
        }
        fn record_sealed_directory(&self, dir: &str) -> Result<(), engram_crypto::KeyError> {
            self.inner.record_sealed_directory(dir)
        }
        fn sealed_directories(&self) -> Result<BTreeSet<String>, engram_crypto::KeyError> {
            self.inner.sealed_directories()
        }
        fn record_opt_in(&self, dir: &str) -> Result<(), engram_crypto::KeyError> {
            self.inner.record_opt_in(dir)
        }
        fn opt_ins(&self) -> Result<BTreeSet<String>, engram_crypto::KeyError> {
            self.inner.opt_ins()
        }
    }

    /// A store sealed at rest over a [`BeforeTheRecord`] table.
    fn store_before_the_record() -> (Store, Arc<BeforeTheRecord>) {
        use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
        let rng = Arc::new(SystemKeyRng::new());
        let table = Arc::new(BeforeTheRecord {
            inner: MemoryKeyTable::new(),
            then: Mutex::new(None),
            unreadable: Mutex::new(None),
            unrecorded: std::sync::atomic::AtomicBool::new(false),
        });
        let ring = Arc::new(KeyRing::new(
            Arc::new(LocalCustodian::new(vec![(1, [7u8; 32])], rng.clone())),
            Arc::clone(&table) as Arc<dyn engram_crypto::KeyTable>,
            rng,
            KeyRingConfig::default(),
        ));
        (Store::with_at_rest(engram_store::AtRest::new(ring, Arc::new(|| 1_000))), table)
    }

    /// `DROP NAMESPACE 1 FOR REALM 7`, asked and approved, with `between` —
    /// run by the tenant's administrator — landing after the drop read the
    /// graph's catalogue and before the drop was recorded: what `between`
    /// was answered.
    fn dropped_around(admin: &Arc<Administration>, table: &BeforeTheRecord, between: AdminCmd) -> Result<QueryResult, AdminRefusal> {
        let drop = AdminCmd::DropNamespace { ns: 1, realm: 7 };
        let id = pending_id(&as_principal(admin, &principal("kate", &["key_admin"]), &drop).expect("a request"));
        let answer = Arc::new(Mutex::new(None));
        let (by, said) = (Arc::clone(admin), Arc::clone(&answer));
        *table.then.lock().unwrap_or_else(|e| e.into_inner()) = Some(Box::new(move || {
            *said.lock().unwrap_or_else(|e| e.into_inner()) = Some(as_principal(&by, &tad(), &between));
        }));
        approved_by_omar(admin, &id).unwrap_or_else(|r| panic!("the drop: {}", r.message));
        let answered = answer.lock().unwrap_or_else(|e| e.into_inner()).take();
        answered.expect("the statement landed inside the drop")
    }

    /// The generation `made` — a column key statement's answer — names.
    fn generation_in(made: &QueryResult) -> u32 {
        match made.rows.first().map(|r| &r[1]) {
            Some(Value::Int(g)) => u32::try_from(*g).expect("a generation"),
            _ => panic!("a generation: {:?}", made.rows),
        }
    }

    /// A `ROTATE COLUMN KEY` that commits after `DROP NAMESPACE` read its
    /// graph's catalogue, and before the drop is recorded, makes a generation
    /// the drop's record does not name. The drop destroys it too, where it
    /// publishes — not the next start: live until then, every older copy of
    /// the graph's values under it would open (the R3 review of NEW-3).
    #[test]
    fn a_column_key_rotated_while_its_namespace_drops_is_destroyed_by_the_drop() {
        let (store, table) = store_before_the_record();
        let (admin, _graph) = serving(&store, 20);
        let first = salary_under_hr(&admin, false);
        let rotated = dropped_around(&admin, &table, statement("ROTATE COLUMN KEY hr ON GRAPH 7/1"))
            .unwrap_or_else(|r| panic!("the rotation, before the drop was recorded: {}", r.message));
        let second = generation_in(&rotated);
        let ring = store.at_rest().expect("sealed").ring();
        assert!(ring.is_namespace_dropped(Realm(7), Namespace(1)).expect("asks"), "the namespace is dropped");
        assert!(destroyed(&store, first), "the generation the drop read is destroyed");
        assert!(
            destroyed(&store, second),
            "the generation a rotation made while its namespace dropped is live after the drop"
        );
    }

    /// A `CREATE COLUMN KEY` in the same place: a key the drop never read is
    /// destroyed with the namespace, and the dropped graph's catalogue names
    /// it no more.
    #[test]
    fn a_column_key_made_while_its_namespace_is_being_dropped_is_destroyed_with_it() {
        let (store, table) = store_before_the_record();
        let (admin, _graph) = serving(&store, 20);
        salary_under_hr(&admin, false);
        let made = dropped_around(&admin, &table, statement("CREATE COLUMN KEY late ON GRAPH 7/1"))
            .unwrap_or_else(|r| panic!("the new key, before the drop was recorded: {}", r.message));
        let generation = generation_in(&made);
        assert!(
            destroyed(&store, generation),
            "a column key made while its namespace was being dropped is live after the drop"
        );
        let named: Vec<String> = admin
            .policy()
            .load()
            .columns_of(Realm(7), Namespace(1))
            .map(|g| g.keys.keys().cloned().collect())
            .unwrap_or_default();
        assert!(named.is_empty(), "the dropped graph's catalogue still names column key(s) {named:?}");
    }

    /// A generation a rotation made while its namespace dropped, whose row
    /// the key table then does not answer for, is not taken for destroyed
    /// and left out of the drop: the drop records it doomed with the rest,
    /// and says that finishing stopped and the next start finishes it —
    /// never a success that leaves the generation live meanwhile.
    #[test]
    fn a_late_column_key_generation_the_key_table_does_not_answer_for_is_not_left_out_of_the_drop() {
        let (store, table) = store_before_the_record();
        let (admin, _graph) = serving(&store, 20);
        salary_under_hr(&admin, false);
        let drop = AdminCmd::DropNamespace { ns: 1, realm: 7 };
        let id = pending_id(&as_principal(&admin, &principal("kate", &["key_admin"]), &drop).expect("a request"));
        let rotated = Arc::new(Mutex::new(None));
        let (by, made, t) = (Arc::clone(&admin), Arc::clone(&rotated), Arc::clone(&table));
        *table.then.lock().unwrap_or_else(|e| e.into_inner()) = Some(Box::new(move || {
            let g = generation_in(&by_tad(&by, "ROTATE COLUMN KEY hr ON GRAPH 7/1"));
            *t.unreadable.lock().unwrap_or_else(|e| e.into_inner()) =
                Some(engram_crypto::KeyId::column(Realm(7), Namespace(1), engram_crypto::KeyEpoch(g)));
            *made.lock().unwrap_or_else(|e| e.into_inner()) = Some(g);
        }));
        let dropped = approved_by_omar(&admin, &id);
        *table.unreadable.lock().unwrap_or_else(|e| e.into_inner()) = None;
        let second = rotated
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .expect("the rotation landed inside the drop");
        match dropped {
            Ok(r) => panic!("the drop answered success with generation {second} left out of it: {:?}", r.rows),
            Err(r) => assert!(
                r.message.contains("namespace 1 of realm 7 is dropped") && r.message.contains("The next start finishes it"),
                "the drop's error does not say what is left: {}",
                r.message
            ),
        }
        assert!(destroyed(&store, second), "generation {second} is not recorded doomed by the drop");
    }

    /// The column catalogue rows `store` holds, decoded.
    fn stored_column_rows(store: &Store) -> Vec<CatalogueRow> {
        let prefix = KeyPrefix {
            realm: SYSTEM_REALM,
            namespace: AUTHZ_NS,
            kind: Kind::ENCRYPTED_PROPERTY,
            partition: PARTITION,
        };
        store
            .scan(&prefix)
            .into_iter()
            .map(|(_, v)| CatalogueRow::decode(Kind::ENCRYPTED_PROPERTY, &v).expect("a column row"))
            .collect()
    }

    /// `DROP NAMESPACE 1 FOR REALM 7`, asked and approved, with a `ROTATE
    /// COLUMN KEY hr` landing after the drop read the graph's catalogue and
    /// before the drop was recorded, and the key table then recording no
    /// destruction: the drop's own record is taken, the rotation's
    /// generation's is not. The drop says the next start finishes it, and
    /// the generation is live: what is returned.
    fn dropped_with_a_late_generation_unrecorded(admin: &Arc<Administration>, table: &Arc<BeforeTheRecord>) -> u32 {
        let drop = AdminCmd::DropNamespace { ns: 1, realm: 7 };
        let id = pending_id(&as_principal(admin, &principal("kate", &["key_admin"]), &drop).expect("a request"));
        let rotated = Arc::new(Mutex::new(None));
        let (by, made, t) = (Arc::clone(admin), Arc::clone(&rotated), Arc::clone(table));
        *table.then.lock().unwrap_or_else(|e| e.into_inner()) = Some(Box::new(move || {
            let g = generation_in(&by_tad(&by, "ROTATE COLUMN KEY hr ON GRAPH 7/1"));
            t.unrecorded.store(true, std::sync::atomic::Ordering::SeqCst);
            *made.lock().unwrap_or_else(|e| e.into_inner()) = Some(g);
        }));
        let dropped = approved_by_omar(admin, &id);
        table.unrecorded.store(false, std::sync::atomic::Ordering::SeqCst);
        let late = rotated
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .expect("the rotation landed inside the drop");
        match dropped {
            Ok(r) => panic!("the drop answered success with generation {late} not recorded destroyed: {:?}", r.rows),
            Err(r) => assert!(r.message.contains("The next start finishes it"), "{}", r.message),
        }
        late
    }

    /// A dropped graph's column catalogue stays while a generation it names
    /// is live — one a rotation made while the drop ran, whose destruction
    /// the key table did not record — and the next start destroys that
    /// generation by it, and then deletes it. Deleted with the generation
    /// live, nothing would name it to any start, and every older copy of the
    /// graph's values under it would open for good (the R3 review of NEW-3).
    #[test]
    fn a_dropped_graphs_column_catalogue_stays_while_a_generation_it_names_is_live() {
        let (store, table) = store_before_the_record();
        let (admin, _graph) = serving(&store, 20);
        salary_under_hr(&admin, false);
        let late = dropped_with_a_late_generation_unrecorded(&admin, &table);
        assert!(!destroyed(&store, late), "the control: generation {late} is live");
        let rows = stored_column_rows(&store);
        let names_it = |rows: &[CatalogueRow]| {
            rows.iter()
                .any(|r| matches!(r, CatalogueRow::ColumnKey { generations, .. } if generations.contains(&late)))
        };
        assert!(names_it(&rows), "the dropped graph's column catalogue was deleted with generation {late} live: {rows:?}");
        assert!(
            rows.iter().any(|r| matches!(r, CatalogueRow::EncryptedProperty { property, .. } if property == "salary")),
            "the dropped graph's encrypted properties were deleted with generation {late} live: {rows:?}"
        );
        drop(admin);

        let (admin, _graph) = serving(&store, 0);
        let said = boot_resumes(&admin);
        assert!(destroyed(&store, late), "the next start left generation {late} live: {said:?}");
        let rows = stored_column_rows(&store);
        assert!(rows.is_empty(), "the next start left the dropped graph's column catalogue: {rows:?} {said:?}");
    }

    /// `DROP REALM` after a namespace's drop kept its graph's column
    /// catalogue — a generation it names was live — deletes every row of it
    /// as the catalogue stores them. The namespace's drop took the graph's
    /// column keys out of the policy at once: deleted as the policy has
    /// them, their rows would be left, read again at every start, listed by
    /// nothing, and passed over by every start's clean-up of a dropped
    /// graph, since the realm is shredded.
    #[test]
    fn drop_realm_deletes_the_column_rows_a_namespaces_drop_kept() {
        let (store, table) = store_before_the_record();
        let (admin, _graph) = serving(&store, 20);
        salary_under_hr(&admin, false);
        dropped_with_a_late_generation_unrecorded(&admin, &table);
        let rows = stored_column_rows(&store);
        assert!(
            rows.iter().any(|r| matches!(r, CatalogueRow::ColumnKey { .. })),
            "the control: the namespace's drop kept its graph's column keys' rows: {rows:?}"
        );

        let kate = principal("kate", &["key_admin"]);
        let id = pending_id(&as_principal(&admin, &kate, &AdminCmd::DropRealm { realm: 7 }).expect("a request"));
        approved_by_omar(&admin, &id).unwrap_or_else(|r| panic!("the drop: {}", r.message));
        let rows = stored_column_rows(&store);
        assert!(rows.is_empty(), "the dropped realm's column catalogue is left in the store: {rows:?}");
        drop(admin);
        let (admin, _graph) = serving(&store, 0);
        let read: Vec<(Realm, Namespace)> = admin.policy().load().column_graphs().map(|(g, _)| *g).collect();
        assert!(read.is_empty(), "the next start read the dropped realm's column catalogue: {read:?}");
    }

    /// A `CREATE NAMESPACE … AS OVERLAY FOR REALM 7` asked before the realm
    /// was shredded — by `DROP REALM` or `DESTROY KEYS` — that reaches the
    /// lock it commits under only after the shred was published under it,
    /// and `DROP REALM` deleted the realm's declarations under it, is refused
    /// by name. Let through, its declaration would outlive the drop: declared
    /// at every start for a realm no key is ever made for, and counted among
    /// the tenants the server divides itself between.
    #[test]
    fn a_namespace_declared_while_its_realm_is_shredded_is_refused_where_it_commits() {
        let store = sealed_store();
        let (admin, _graph) = serving(&store, 1);
        let sam = principal("sam", &["server_admin"]);
        let declare = statement("CREATE NAMESPACE 5 AS OVERLAY FOR REALM 7");
        let answer = std::thread::scope(|s| {
            // The lock a shred is published under, held: the declaration
            // reaches it and waits.
            let held = admin.lock.lock().unwrap_or_else(|e| e.into_inner());
            let declaring = s.spawn(|| as_principal(&admin, &sam, &declare));
            std::thread::sleep(std::time::Duration::from_millis(300));
            // The shred, recorded and published as `shred` publishes it.
            // `DROP REALM`'s deletion of the realm's declarations, under the
            // same lock, finds none of namespace 5's yet.
            store.at_rest().expect("sealed").shred(Realm(7)).expect("the shred");
            let mut next = PolicySnapshot::clone(&admin.live.load());
            next.shred(Realm(7));
            admin.live.store(Arc::new(next));
            drop(held);
            declaring.join().expect("the declaration")
        });
        match answer {
            Ok(r) => panic!("a namespace was declared for the shredded realm: {:?}", r.rows),
            Err(r) => assert!(r.message.contains("realm 7 is shredded"), "not refused by name: {}", r.message),
        }
        let declared = admin.declared_by_statement(Realm(7)).expect("the catalogue");
        assert!(declared.is_empty(), "the catalogue holds a declaration for the shredded realm: {declared:?}");
        assert!(!admin.registry.load().serves(Realm(7), Namespace(5)), "the shredded realm's namespace 5 is served");
    }

    /// A `DROP REALM` whose deletion of the realm's declarations and column
    /// catalogue stopped after its shred — the catalogue could not be
    /// written — says how it is finished, and that is how: its request stays
    /// pending, so the statement asked again is refused as already asked,
    /// and approving the request again deletes the rest.
    #[test]
    fn a_drop_realm_that_stopped_after_its_shred_is_finished_by_approving_its_request_again() {
        let store = sealed_store();
        let (admin, _graph) = serving(&store, 20);
        salary_under_hr(&admin, false);
        as_principal(&admin, &principal("sam", &["server_admin"]), &statement("CREATE NAMESPACE 3 AS OVERLAY FOR REALM 7"))
            .unwrap_or_else(|r| panic!("the declaration: {}", r.message));
        let kate = principal("kate", &["key_admin"]);
        let id = pending_id(&as_principal(&admin, &kate, &AdminCmd::DropRealm { realm: 7 }).expect("a request"));

        // A registry that declares no catalogue: every write to it fails.
        let serving_registry = Arc::clone(&admin.registry.load());
        admin.registry.store(Arc::new(NamespaceRegistry::new()));
        let stopped = approved_by_omar(&admin, &id).expect_err("the catalogue could not be written");
        admin.registry.store(serving_registry);
        let ring = store.at_rest().expect("sealed").ring();
        assert!(ring.is_shredded(Realm(7)).expect("asks"), "the control: the realm is shredded");
        assert_eq!(admin.declared_by_statement(Realm(7)).expect("the catalogue").len(), 1, "the control: the declaration is left");
        assert!(
            stopped.message.contains(&format!("Approving request {id} again")),
            "the refusal does not name the step that finishes the drop: {}",
            stopped.message
        );

        let again = as_principal(&admin, &kate, &AdminCmd::DropRealm { realm: 7 }).expect_err("one request at a time");
        assert!(again.message.contains("already requested"), "{}", again.message);
        let done = approved_by_omar(&admin, &id).unwrap_or_else(|r| panic!("the request approved again: {}", r.message));
        assert_eq!(done.rows[0][1], Value::Str("executed".into()), "{:?}", done.rows);
        assert!(admin.declared_by_statement(Realm(7)).expect("the catalogue").is_empty(), "the realm's declaration is left");
        let rows = stored_column_rows(&store);
        assert!(rows.is_empty(), "the realm's column catalogue is left: {rows:?}");
        assert!(keys(&store, Kind::ADMIN_REQUEST).is_empty(), "the request is left pending");
    }

    /// Two `CREATE COLUMN KEY` statements of one name on one graph, the
    /// second landing after the first made its checks and before it took the
    /// lock: the one that commits second is refused by name where it would
    /// commit. Let through, it would put a second generation in the
    /// catalogue over the first's, and the first — live in the key ring,
    /// named by no catalogue row — would be destroyed by no drop of the key,
    /// its namespace or its realm's start.
    #[test]
    fn a_column_key_created_twice_at_once_is_made_once_and_leaves_no_generation_unnamed() {
        let store = sealed_store();
        let (admin, _graph) = serving(&store, 20);
        let first = Mutex::new(None);
        let between = Between::new(|| {
            *first.lock().unwrap_or_else(|e| e.into_inner()) =
                Some(as_principal(&admin, &tad(), &statement("CREATE COLUMN KEY hr ON GRAPH 7/1")));
        });
        let second = audited_as(&admin, &tad(), &statement("CREATE COLUMN KEY hr ON GRAPH 7/1"), &between);
        let first = first
            .into_inner()
            .unwrap_or_else(|e| e.into_inner())
            .expect("the first landed between the second's checks and its commit")
            .unwrap_or_else(|r| panic!("the first: {}", r.message));
        let made = generation_in(&first);
        match second {
            Ok(r) => panic!("a second column key hr was made over the first: {:?}", r.rows),
            Err(r) => assert!(r.message.contains("already has a column key named hr"), "not refused by name: {}", r.message),
        }
        assert_eq!(hr_generations(&admin), vec![made], "the catalogue names the first key's generation alone");
        assert!(!destroyed(&store, made), "the control: the first key's generation is live");
    }

    /// A column key statement that makes a generation — `CREATE` or `ROTATE
    /// COLUMN KEY`, or an approved reseal — past its checks when its
    /// namespace's drop lands, and committing after it, is refused by name
    /// where it commits, and makes nothing: a generation made then would be
    /// in no drop's record.
    #[test]
    fn a_column_key_statement_committing_after_its_namespace_was_dropped_is_refused_by_name() {
        let mut wrong = Vec::new();
        for src in ["CREATE COLUMN KEY late ON GRAPH 7/1", "ROTATE COLUMN KEY hr ON GRAPH 7/1", RESEAL] {
            let (admin, _graph) = serving(&sealed_store(), 20);
            salary_under_hr(&admin, false);
            let dropped = Mutex::new(None);
            let between = Between::new(|| {
                *dropped.lock().unwrap_or_else(|e| e.into_inner()) = Some(admin.shred_namespace(Realm(7), Namespace(1), 1_500));
            });
            let answer = if src == RESEAL {
                let id = reseal_asked(&admin);
                audited_as(&admin, &principal("omar", &["key_admin"]), &AdminCmd::ApproveRequest { id }, &between)
            } else {
                audited_as(&admin, &tad(), &statement(src), &between)
            };
            dropped
                .into_inner()
                .unwrap_or_else(|e| e.into_inner())
                .expect("the drop landed between the statement's checks and its commit")
                .unwrap_or_else(|r| panic!("the drop: {}", r.message));
            match answer {
                Ok(r) => wrong.push(format!("{src}: committed in a dropped namespace: {:?}", r.rows)),
                Err(r) if !(r.message.contains("namespace 1 of realm 7 was dropped") && r.message.contains("nothing was changed")) => {
                    wrong.push(format!("{src}: not refused by name: {}", r.message))
                }
                Err(_) => {}
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// `DECRYPT FORCE` stopped part of the way — its rewrite failed after the
    /// catalogue stopped encrypting the property — is finished by the next
    /// start: no value is left sealed with no catalogue row to open it, or
    /// to say a rewrite is owed.
    #[test]
    fn an_interrupted_decrypt_force_is_finished_at_the_next_start() {
        const N: i64 = 600;
        let store = sealed_store();
        let (admin, graph) = serving(&store, N);
        salary_under_hr(&admin, false);
        let id = pending_id(&by_tad(&admin, "ALTER PROPERTY salary ON GRAPH 7/1 DECRYPT FORCE"));
        // Before the rewrite's second batch, the property's rule moves under
        // it, and the rewrite stops with the first batch decrypted.
        let encrypted = graph.column_catalog();
        graph.set_column_rewrite_hook_for_test(Some(Arc::new(move |g: &engram_graph::Graph| {
            let encrypted = encrypted.clone();
            g.set_column_rewrite_hook_for_test(Some(Arc::new(move |g: &engram_graph::Graph| {
                g.set_columns(encrypted.clone()).expect("columns");
            })));
        })));
        approved_by_omar(&admin, &id).expect_err("the rewrite stopped");
        drop(admin);

        let (admin, graph, said) = restarted(&store);
        assert_eq!(
            salaries_read(&graph, &[]),
            written(N),
            "the next start left values of a decrypted property sealed: {said:?}"
        );
        assert_eq!(salary_row(&admin), None, "the property is not encrypted");
    }

    /// The ids `SHOW REQUESTS` lists.
    fn requests_listed(admin: &Administration) -> Vec<Value> {
        as_principal(admin, &principal("omar", &["key_admin"]), &statement("SHOW REQUESTS"))
            .unwrap_or_else(|r| panic!("SHOW REQUESTS: {}", r.message))
            .rows
            .into_iter()
            .map(|r| r[0].clone())
            .collect()
    }

    /// Request `id`'s approval by a second key administrator, recorded in
    /// `kept`.
    fn approved_on_the_record(admin: &Administration, id: &str, kept: &Kept) -> Result<QueryResult, AdminRefusal> {
        audited_as(admin, &principal("omar", &["key_admin"]), &AdminCmd::ApproveRequest { id: id.into() }, kept)
    }

    /// The targets of the settlements `kept` holds: approved requests whose
    /// operations failed.
    fn settlements(kept: &Kept) -> Vec<String> {
        privileged(kept, "approved, failed")
    }

    /// The realms of the key records `op` that `kept` holds.
    fn keyed(kept: &Kept, op: &str) -> Vec<Realm> {
        kept.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter_map(|(_, e)| match e {
                AuditEvent::Key { op: o, key_realm, .. } if o == op => Some(*key_realm),
                _ => None,
            })
            .collect()
    }

    /// That `kept` holds the withdrawal `op` of request `id`, whose recorded
    /// operation is `recorded`, and after it the record that its withdrawal
    /// was not made, naming the operation and `code`, the status of the
    /// refusal its failed write gave (L-1946). The withdrawal's record goes
    /// before its write (remediation plan M29), and stood alone on the trail
    /// as a withdrawal made, though the request is still listed.
    fn withdrawal_not_made(kept: &Kept, op: &str, recorded: &str, code: &str, id: &str) {
        let failed = format!("{op}, failed");
        let ops: Vec<String> = kept
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter_map(|(_, e)| match e {
                AuditEvent::Privileged { op: o, .. } if *o == op || *o == failed => Some(o.to_string()),
                _ => None,
            })
            .collect();
        assert_eq!(privileged(kept, op), vec![recorded.to_string()], "the withdrawal of request {id} is not on the record");
        assert_eq!(
            privileged(kept, &failed),
            vec![format!("{recorded}: {code}")],
            "the trail stands as a completed withdrawal of request {id}, though its write failed and it is still listed"
        );
        assert_eq!(ops, vec![op.to_string(), failed], "the withdrawal's failure is not on the record after its withdrawal");
    }

    /// The targets of the privileged records `op` that `kept` holds.
    fn privileged(kept: &Kept, op: &str) -> Vec<String> {
        kept.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter_map(|(_, e)| match e {
                AuditEvent::Privileged { op: o, target: Some(t) } if o == op => Some(t.0.clone()),
                _ => None,
            })
            .collect()
    }

    /// Request `id`, for `what`, approved by a second key administrator, and
    /// failed before this approval took any step: the refusal does not say
    /// it is settled, `SHOW REQUESTS` still lists it, and no settlement is on
    /// the record.
    fn left_pending(admin: &Administration, id: &str, what: &str) {
        let kept = Kept::default();
        let failed = approved_on_the_record(admin, id, &kept).expect_err(what);
        assert!(!failed.message.contains("settled"), "{what}: {}", failed.message);
        assert!(
            requests_listed(admin).contains(&text(id)),
            "{what}: request {id}, whose approval changed nothing, was settled: {}",
            failed.message
        );
        assert_eq!(settlements(&kept), Vec::<String>::new(), "{what}: a settlement on the record");
    }

    /// A key manager that wraps and unwraps as the built-in custodian does,
    /// under a name of its own, and does not answer a destruction while
    /// `refuses` is set: one that stops answering between a destruction's
    /// record and its end.
    struct RefusingDestruction {
        inner: engram_crypto::LocalCustodian,
        refuses: std::sync::atomic::AtomicBool,
    }

    impl RefusingDestruction {
        fn answer(&self) -> Result<(), engram_crypto::KeyError> {
            if self.refuses.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(engram_crypto::KeyError::Unavailable {
                    detail: "the key manager did not answer".into(),
                });
            }
            Ok(())
        }
    }

    impl engram_crypto::Custodian for RefusingDestruction {
        fn name(&self) -> &str {
            "refuses-destruction"
        }
        fn root_epoch(&self) -> u32 {
            self.inner.root_epoch()
        }
        fn wrap(&self, id: engram_crypto::KeyId, m: &engram_crypto::KeyMaterial) -> Result<engram_crypto::WrappedKey, engram_crypto::KeyError> {
            let mut w = self.inner.wrap(id, m)?;
            w.custodian = self.name().to_string();
            Ok(w)
        }
        fn unwrap(&self, id: engram_crypto::KeyId, w: &engram_crypto::WrappedKey) -> Result<engram_crypto::KeyMaterial, engram_crypto::KeyError> {
            self.inner.unwrap(id, w)
        }
        fn destroy(&self, _: engram_crypto::KeyId) -> Result<(), engram_crypto::KeyError> {
            self.answer()
        }
        fn destroy_realm(&self, _: Realm) -> Result<(), engram_crypto::KeyError> {
            self.answer()
        }
    }

    /// A sealed store whose realm 7 keys, from the first, are wrapped by a
    /// key manager refusing to destroy them, and that key manager.
    fn refusing_destruction() -> (Store, Arc<RefusingDestruction>) {
        let store = sealed_store();
        let manager = Arc::new(RefusingDestruction {
            inner: engram_crypto::LocalCustodian::new(vec![(1, [9u8; 32])], Arc::new(engram_crypto::SystemKeyRng::new())),
            refuses: std::sync::atomic::AtomicBool::new(true),
        });
        let ring = store.at_rest().expect("sealed").ring();
        ring.register(Arc::clone(&manager) as Arc<dyn engram_crypto::Custodian>);
        ring.bind_realm(Realm(7), Arc::clone(&manager) as Arc<dyn engram_crypto::Custodian>);
        (store, manager)
    }

    /// An executor over `store` serving `graph` as 7/1 while `served` holds
    /// of its catalogue as it stands, and none otherwise: a graph that cannot
    /// be served from the moment a step is taken, or until it is let be.
    fn served_while(
        store: &Store,
        graph: &Arc<engram_graph::Graph>,
        served: impl Fn(&PolicySnapshot) -> bool + Send + Sync + 'static,
    ) -> Arc<Administration> {
        let admin = open(store).expect("open").admin;
        let (executor, graph) = (Arc::downgrade(&admin), Arc::clone(graph));
        admin.set_graphs(Arc::new(move |r: Realm, ns: Namespace| {
            if !executor.upgrade().is_some_and(|a| served(&a.policy().load_full())) {
                Err(engram_bolt::ResolveError::Unavailable)
            } else if (r, ns) == (Realm(7), Namespace(1)) {
                Ok(Arc::clone(&graph))
            } else {
                Err(engram_bolt::ResolveError::NotServed)
            }
        }));
        admin
    }

    /// Request `id`, for `what`, settled by `failed`: the refusal names it
    /// and says it is settled, `SHOW REQUESTS` no longer lists it, an
    /// approval of it is refused as of no pending request, and its
    /// settlement is on the record with the refusal's status.
    fn settled(admin: &Administration, kept: &Kept, id: &str, failed: &AdminRefusal, what: &str) {
        assert!(!requests_listed(admin).contains(&text(id)), "{what}: SHOW REQUESTS still lists request {id}");
        assert!(
            failed.message.contains(id) && failed.message.contains("settled"),
            "{what}: the refusal does not say request {id} is settled: {}",
            failed.message
        );
        assert_eq!(settlements(kept), vec![format!("{what}: {}", failed.code)], "{what}: the settlement's record");
        let again = approved_by_omar(admin, id).expect_err("a settled request");
        assert!(again.message.contains("no request"), "{what}: {}", again.message);
    }

    /// An approval whose operation fails after the step it cannot take back
    /// settles its request (the R4 follow-up to L5): `DECRYPT FORCE`
    /// recorded the property `DECRYPTING` — written in the clear from then
    /// on, and finished by the next start — and its rewrite stopped. Left
    /// pending, the request would be listed as waiting for a decision that
    /// was made, and approved again it would run what already ran. The
    /// refusal names the request and says so, `SHOW REQUESTS` no longer
    /// lists it, and the settlement is on the record.
    #[test]
    fn a_request_whose_operation_fails_after_its_irreversible_step_is_settled_with_its_error() {
        let store = sealed_store();
        let (admin, graph) = serving(&store, 20);
        salary_under_hr(&admin, false);
        let id = pending_id(&by_tad(&admin, "ALTER PROPERTY salary ON GRAPH 7/1 DECRYPT FORCE"));
        // Before the rewrite's first batch, the property's rule moves under
        // it, and the rewrite stops.
        let encrypted = graph.column_catalog();
        graph.set_column_rewrite_hook_for_test(Some(Arc::new(move |g: &engram_graph::Graph| {
            g.set_columns(encrypted.clone()).expect("columns");
        })));
        let kept = Kept::default();
        let failed = approved_on_the_record(&admin, &id, &kept).expect_err("the rewrite stopped");
        assert_eq!(
            salary_row(&admin).map(|c| c.state),
            Some(engram_authz::ColumnPhase::Decrypting),
            "the control: the property is recorded DECRYPTING"
        );
        settled(&admin, &kept, &id, &failed, "ALTER PROPERTY salary ON GRAPH 7/1 DECRYPT FORCE");
    }

    /// The same of the work an approval finishes once it has let go of its
    /// locks — a dropped key's values in the clear deleted, a reseal's
    /// values rewritten — and of each operation failed inside, past its step:
    /// a shred, a namespace's drop and a column key's drop whose key manager
    /// stops answering once the destruction is recorded, a reseal and a
    /// `NO AUDIT READS` whose graph's columns cannot then be installed. And
    /// the line between: an approval whose operation fails before that step
    /// leaves its request pending, to be approved again once what failed is
    /// put right — and so does one whose step an earlier approval took, filed
    /// again to finish it.
    #[test]
    fn a_request_whose_operation_fails_after_an_irreversible_step_is_settled_with_its_error() {
        let stop_the_rewrite = |graph: &engram_graph::Graph| {
            graph.set_column_rewrite_hook_for_test(Some(Arc::new(|g: &engram_graph::Graph| {
                g.set_columns(engram_graph::ColumnCatalog::default()).expect("columns");
            })));
        };

        // `DROP COLUMN KEY`: the key destroyed and the shred recorded, then
        // the deletion of what the backfill never reached stopped.
        let store = sealed_store();
        plant_pending_salary(&store);
        let (admin, graph) = serving(&store, 20);
        let id = pending_id(&as_principal(&admin, &principal("kate", &["key_admin"]), &drop_key("hr")).expect("a request"));
        stop_the_rewrite(&graph);
        let kept = Kept::default();
        let failed = approved_on_the_record(&admin, &id, &kept).expect_err("the deletion stopped");
        assert_eq!(salary_row(&admin).map(|c| c.state), Some(engram_authz::ColumnPhase::Shredded), "the control");
        settled(&admin, &kept, &id, &failed, "DROP COLUMN KEY hr ON GRAPH 7/1 CASCADE");

        // `ROTATE COLUMN KEY … RESEAL`: the new generation and the reseal
        // recorded, then the rewrite stopped.
        let store = sealed_store();
        let (admin, graph) = serving(&store, 20);
        salary_under_hr(&admin, false);
        let id = reseal_asked(&admin);
        stop_the_rewrite(&graph);
        let kept = Kept::default();
        let failed = approved_on_the_record(&admin, &id, &kept).expect_err("the rewrite stopped");
        assert_eq!(hr_generations(&admin).len(), 2, "the control: the reseal's new generation is recorded");
        settled(&admin, &kept, &id, &failed, RESEAL);

        // And of a failure inside the operation, past its step. A key manager
        // that stops answering once a destruction is recorded: `DESTROY KEYS`
        // and `DROP NAMESPACE`, the shred or the drop recorded and its keys'
        // destruction not finished.
        let shredded: fn(&PolicySnapshot) -> bool = |p| p.is_shredded(Realm(7));
        let dropped: fn(&PolicySnapshot) -> bool = |p| p.is_dropped(Realm(7), Namespace(1));
        for (what, taken) in [("DESTROY KEYS FOR REALM 7", shredded), ("DROP NAMESPACE 1 FOR REALM 7", dropped)] {
            let (store, _manager) = refusing_destruction();
            let (admin, _graph) = serving(&store, 20);
            let id = pending_id(&as_principal(&admin, &principal("kate", &["key_admin"]), &statement(what)).expect("a request"));
            let kept = Kept::default();
            let failed = approved_on_the_record(&admin, &id, &kept).expect_err("the key manager did not answer");
            assert!(taken(&admin.policy().load_full()), "the control: {what} is in place");
            settled(&admin, &kept, &id, &failed, what);
        }

        // `DROP COLUMN KEY`: the key's destruction recorded, so the key
        // destroyed, and the drop not — the catalogue still holds the key.
        let (store, manager) = refusing_destruction();
        let (admin, graph) = serving(&store, 20);
        let generation = salary_under_hr(&admin, false);
        let dropping = "DROP COLUMN KEY hr ON GRAPH 7/1 CASCADE";
        let id = pending_id(&as_principal(&admin, &principal("kate", &["key_admin"]), &drop_key("hr")).expect("a request"));
        let kept = Kept::default();
        let failed = approved_on_the_record(&admin, &id, &kept).expect_err("the key manager did not answer");
        assert!(destroyed(&store, generation), "the control: the key's destruction is recorded");
        assert_eq!(hr_generations(&admin), vec![generation], "the control: the catalogue still holds the key");
        settled(&admin, &kept, &id, &failed, dropping);
        // Filed again, as the refusal of a rotation says — running it again
        // finishes it — and approved while the graph cannot be served: the
        // key was destroyed by the earlier approval, and this one took no
        // step. It stays pending, and finishes the drop when approved again.
        let again = pending_id(&as_principal(&admin, &principal("kate", &["key_admin"]), &drop_key("hr")).expect("filed again"));
        drop(admin);
        let unserved = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let gone = Arc::clone(&unserved);
        let admin = served_while(&store, &graph, move |_| !gone.load(std::sync::atomic::Ordering::SeqCst));
        left_pending(&admin, &again, dropping);
        manager.refuses.store(false, std::sync::atomic::Ordering::SeqCst);
        unserved.store(false, std::sync::atomic::Ordering::SeqCst);
        approved_by_omar(&admin, &again).unwrap_or_else(|r| panic!("approved again: {}", r.message));
        assert_eq!(hr_generations(&admin), Vec::<u32>::new(), "the drop is finished");
        assert_eq!(salary_row(&admin).map(|c| c.state), Some(engram_authz::ColumnPhase::Shredded));
        assert!(!requests_listed(&admin).contains(&text(&again)), "the finished request is still listed");

        // `ROTATE COLUMN KEY … RESEAL`, failed as it begins: the reseal and
        // its new generation recorded, and the graph's columns not installed
        // — the graph cannot be served from then.
        let store = sealed_store();
        let (admin, graph) = serving(&store, 20);
        salary_under_hr(&admin, false);
        let id = reseal_asked(&admin);
        drop(admin);
        let admin = served_while(&store, &graph, |p| {
            !p.columns_of(Realm(7), Namespace(1)).is_some_and(|g| g.reseals.contains_key("hr"))
        });
        let kept = Kept::default();
        let failed = approved_on_the_record(&admin, &id, &kept).expect_err("the columns could not be installed");
        assert_eq!(hr_generations(&admin).len(), 2, "the control: the reseal's new generation is recorded");
        settled(&admin, &kept, &id, &failed, RESEAL);

        // `NO AUDIT READS`: the column's reads recorded off the record, and
        // its columns not installed, likewise.
        let store = sealed_store();
        let (admin, graph) = serving(&store, 20);
        salary_under_hr(&admin, false);
        by_tad(&admin, "ALTER PROPERTY salary ON GRAPH 7/1 AUDIT READS");
        let off = "ALTER PROPERTY salary ON GRAPH 7/1 NO AUDIT READS";
        let id = pending_id(&as_principal(&admin, &principal("sam", &["security_admin"]), &statement(off)).expect("a request"));
        drop(admin);
        let admin = served_while(&store, &graph, |p| {
            p.columns_of(Realm(7), Namespace(1))
                .and_then(|g| g.props.get("salary"))
                .is_some_and(|c| c.audit_reads)
        });
        let kept = Kept::default();
        let approve = AdminCmd::ApproveRequest { id: id.clone() };
        let failed = audited_as(&admin, &principal("sue", &["security_admin"]), &approve, &kept).expect_err("the columns could not be installed");
        assert_eq!(salary_row(&admin).map(|c| c.audit_reads), Some(false), "the control: the reads are recorded off the record");
        settled(&admin, &kept, &id, &failed, off);

        // Before it: `DECRYPT FORCE` approved while its graph cannot be
        // served changes nothing, stays pending, and runs when approved again.
        let store = sealed_store();
        let (admin, graph) = serving(&store, 20);
        salary_under_hr(&admin, false);
        let id = pending_id(&by_tad(&admin, "ALTER PROPERTY salary ON GRAPH 7/1 DECRYPT FORCE"));
        drop(admin);
        let admin = open(&store).expect("open").admin;
        let gone = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let (served, unserved) = (Arc::clone(&graph), Arc::clone(&gone));
        admin.set_graphs(Arc::new(move |r: Realm, ns: Namespace| {
            if unserved.load(std::sync::atomic::Ordering::SeqCst) {
                Err(engram_bolt::ResolveError::Unavailable)
            } else if (r, ns) == (Realm(7), Namespace(1)) {
                Ok(Arc::clone(&served))
            } else {
                Err(engram_bolt::ResolveError::NotServed)
            }
        }));
        let kept = Kept::default();
        let failed = approved_on_the_record(&admin, &id, &kept).expect_err("the graph cannot be served");
        assert!(!failed.message.contains("settled"), "{}", failed.message);
        assert_eq!(salary_row(&admin).map(|c| c.state), Some(engram_authz::ColumnPhase::Active), "the control");
        assert!(requests_listed(&admin).contains(&text(&id)), "a request whose operation changed nothing was settled");
        assert_eq!(settlements(&kept), Vec::<String>::new());
        gone.store(false, std::sync::atomic::Ordering::SeqCst);
        approved_by_omar(&admin, &id).unwrap_or_else(|r| panic!("approved again: {}", r.message));
        assert_eq!(salary_row(&admin), None, "the property is not encrypted");

        // And a request filed again to finish what an earlier approval's step
        // began — `DECRYPT FORCE` again, as its refusal says, on a property a
        // settled one left `DECRYPTING` — approved while its graph cannot be
        // served: past the step already, it took none, and running it again
        // is how it finishes. It stays pending, and runs when approved again.
        let store = sealed_store();
        let (admin, graph) = serving(&store, 20);
        salary_under_hr(&admin, false);
        let decrypt = "ALTER PROPERTY salary ON GRAPH 7/1 DECRYPT FORCE";
        let first = pending_id(&by_tad(&admin, decrypt));
        let encrypted = graph.column_catalog();
        graph.set_column_rewrite_hook_for_test(Some(Arc::new(move |g: &engram_graph::Graph| {
            g.set_columns(encrypted.clone()).expect("columns");
        })));
        let kept = Kept::default();
        let failed = approved_on_the_record(&admin, &first, &kept).expect_err("the rewrite stopped");
        settled(&admin, &kept, &first, &failed, decrypt);
        let again = pending_id(&by_tad(&admin, decrypt));
        graph.set_column_rewrite_hook_for_test(None);
        drop(admin);
        let unserved = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let gone = Arc::clone(&unserved);
        let admin = served_while(&store, &graph, move |_| !gone.load(std::sync::atomic::Ordering::SeqCst));
        assert_eq!(salary_row(&admin).map(|c| c.state), Some(engram_authz::ColumnPhase::Decrypting), "the control");
        left_pending(&admin, &again, decrypt);
        unserved.store(false, std::sync::atomic::Ordering::SeqCst);
        approved_by_omar(&admin, &again).unwrap_or_else(|r| panic!("approved again: {}", r.message));
        assert_eq!(salary_row(&admin), None, "the property is not encrypted");
        assert_eq!(salaries_read(&graph, &[]), written(20), "every value is in the clear");
    }

    /// An approval whose operation ran, and whose request's row could not
    /// then be deleted — the catalogue taking no write from that moment —
    /// says so: the refusal names the request, says its operation was
    /// carried out and that the request is still listed, and the record says
    /// it ran. Approved again once the catalogue takes writes, it runs
    /// nothing again and is settled.
    #[test]
    fn an_approval_whose_request_cannot_then_be_deleted_says_its_operation_ran() {
        let store = sealed_store();
        store.at_rest().expect("sealed").ring().provision(Realm(7), 1_000).expect("realm 7's key");
        let (served, cap) = catalogue();
        let admin = Administration::open(
            store.clone(),
            Arc::clone(&served),
            cap,
            PolicySnapshot::new(),
            AdminOptions {
                request_window_ms: 60_000,
                clock: tests_boot,
                ..AdminOptions::default()
            },
            Box::new(|_| {}),
        )
        .expect("open")
        .admin;
        let what = "DESTROY KEYS FOR REALM 7";
        let id = pending_id(&as_principal(&admin, &principal("kate", &["key_admin"]), &statement(what)).expect("a request"));
        // From here the catalogue's namespace is not served, and no row of it
        // is written.
        let declared = Arc::clone(&*served.load());
        served.store(Arc::new(NamespaceRegistry::new()));
        let kept = Kept::default();
        let failed = approved_on_the_record(&admin, &id, &kept).expect_err("the request's row could not be deleted");
        assert!(admin.policy().load().is_shredded(Realm(7)), "the control: the operation ran");
        assert!(
            failed.message.contains(&id) && failed.message.contains("carried out") && failed.message.contains("still listed"),
            "the refusal does not say that request {id} ran and is still listed: {}",
            failed.message
        );
        assert_eq!(privileged(&kept, "approved, executed"), vec![format!("{what}: {}", failed.code)], "the record of what ran");
        assert_eq!(privileged(&kept, CHANGE_NOT_MADE), Vec::<String>::new(), "it ran: its change was made (L-2035)");
        assert_eq!(settlements(&kept), Vec::<String>::new(), "it ran: it did not fail");
        assert!(requests_listed(&admin).contains(&text(&id)), "the refusal said the request is still listed");

        served.store(declared);
        let done = approved_by_omar(&admin, &id).unwrap_or_else(|r| panic!("approved again: {}", r.message));
        assert_eq!(done.rows[0][1], Value::Str("executed".into()), "{:?}", done.rows);
        assert!(!requests_listed(&admin).contains(&text(&id)), "SHOW REQUESTS still lists the settled request");
    }

    /// A sink that keeps every record a statement made, as [`Kept`] does,
    /// but a settlement's, which it refuses: a trail that stops taking
    /// records between an approval's operation and the record of its
    /// failure.
    #[derive(Default)]
    struct RefusingSettlements {
        kept: Kept,
    }

    impl RefusingSettlements {
        fn refuses(event: &AuditEvent) -> bool {
            matches!(event, AuditEvent::Privileged { op, .. } if op == "approved, failed")
        }
    }

    impl engram_bolt::AuditSink for RefusingSettlements {
        fn record(
            &self,
            at: u64,
            realm: Realm,
            who: Option<&engram_authz::Principal>,
            event: AuditEvent,
        ) -> Result<Option<engram_bolt::AuditTicket>, engram_bolt::AuditRefused> {
            if Self::refuses(&event) {
                return Err(engram_bolt::AuditRefused);
            }
            engram_bolt::AuditSink::record(&self.kept, at, realm, who, event)
        }

        fn record_durable(
            &self,
            at: u64,
            realm: Realm,
            who: Option<&engram_authz::Principal>,
            event: AuditEvent,
        ) -> Result<(), engram_bolt::AuditRefused> {
            if Self::refuses(&event) {
                return Err(engram_bolt::AuditRefused);
            }
            engram_bolt::AuditSink::record_durable(&self.kept, at, realm, who, event)
        }
    }

    /// A sink that keeps every record a statement made, as [`Kept`] does,
    /// but the privileged records whose operation is among `refused`, which
    /// it refuses: a trail that stops taking records part way through a
    /// statement's.
    struct RefusingRecords {
        kept: Kept,
        refused: &'static [&'static str],
    }

    impl RefusingRecords {
        fn of(refused: &'static [&'static str]) -> RefusingRecords {
            RefusingRecords {
                kept: Kept::default(),
                refused,
            }
        }

        fn refuses(&self, event: &AuditEvent) -> bool {
            matches!(event, AuditEvent::Privileged { op, .. } if self.refused.contains(&op.as_str()))
        }
    }

    impl engram_bolt::AuditSink for RefusingRecords {
        fn record(
            &self,
            at: u64,
            realm: Realm,
            who: Option<&engram_authz::Principal>,
            event: AuditEvent,
        ) -> Result<Option<engram_bolt::AuditTicket>, engram_bolt::AuditRefused> {
            if self.refuses(&event) {
                return Err(engram_bolt::AuditRefused);
            }
            engram_bolt::AuditSink::record(&self.kept, at, realm, who, event)
        }

        fn record_durable(
            &self,
            at: u64,
            realm: Realm,
            who: Option<&engram_authz::Principal>,
            event: AuditEvent,
        ) -> Result<(), engram_bolt::AuditRefused> {
            if self.refuses(&event) {
                return Err(engram_bolt::AuditRefused);
            }
            engram_bolt::AuditSink::record_durable(&self.kept, at, realm, who, event)
        }
    }

    /// Whether `kept` holds the record of a realm's keys destroyed.
    fn keys_destroyed_on_the_record(kept: &Kept) -> bool {
        kept.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .any(|(_, e)| matches!(e, AuditEvent::Key { op, .. } if op == "destroy"))
    }

    /// An approval whose operation fails past the step it cannot take back,
    /// and whose settlement the trail does not take, or whose request's row
    /// the catalogue does not then delete, leaves the request pending, and
    /// the refusal says so and why: settled off the record, the request
    /// would leave the catalogue on no record of its failure. Approved again
    /// once the trail and the catalogue take it, it is settled as carried
    /// out already — its shred is in place — and destroys nothing again:
    /// the key manager still refuses every destruction.
    #[test]
    fn a_failure_whose_settlement_is_not_taken_leaves_its_request_pending_and_says_so() {
        let what = "DESTROY KEYS FOR REALM 7";
        let approve = |id: &str| AdminCmd::ApproveRequest { id: id.into() };
        let settled_again = |admin: &Administration, id: &str| {
            let kept = Kept::default();
            let done = approved_on_the_record(admin, id, &kept).unwrap_or_else(|r| panic!("approved again: {}", r.message));
            assert_eq!(done.rows[0][1], Value::Str("executed".into()), "{:?}", done.rows);
            assert_eq!(privileged(&kept, "approved, carried out already"), vec![what.to_string()], "approved again");
            assert!(!keys_destroyed_on_the_record(&kept), "approved again, it destroyed the realm's keys a second time");
            assert!(!requests_listed(admin).contains(&text(id)), "SHOW REQUESTS still lists the settled request");
        };

        // The trail does not take the settlement's record.
        let (store, _manager) = refusing_destruction();
        let (admin, _graph) = serving(&store, 20);
        let id = pending_id(&as_principal(&admin, &principal("kate", &["key_admin"]), &statement(what)).expect("a request"));
        let trail = RefusingSettlements::default();
        let failed = audited_as(&admin, &principal("omar", &["key_admin"]), &approve(&id), &trail)
            .expect_err("the key manager did not answer");
        assert!(admin.policy().load().is_shredded(Realm(7)), "the control: the shred is in place");
        assert!(
            failed.message.contains(&format!("request {id} is still pending"))
                && failed.message.contains("did not take its settlement"),
            "the refusal does not say request {id} is still pending, its settlement untaken: {}",
            failed.message
        );
        assert!(requests_listed(&admin).contains(&text(&id)), "the refusal said the request is still pending");
        assert_eq!(settlements(&trail.kept), Vec::<String>::new(), "a settlement on the record");
        settled_again(&admin, &id);

        // The catalogue does not delete the request's row.
        let (store, _manager) = refusing_destruction();
        store.at_rest().expect("sealed").ring().provision(Realm(7), 1_000).expect("realm 7's key");
        let (served, cap) = catalogue();
        let admin = Administration::open(
            store.clone(),
            Arc::clone(&served),
            cap,
            PolicySnapshot::new(),
            AdminOptions {
                request_window_ms: 60_000,
                clock: tests_boot,
                ..AdminOptions::default()
            },
            Box::new(|_| {}),
        )
        .expect("open")
        .admin;
        let id = pending_id(&as_principal(&admin, &principal("kate", &["key_admin"]), &statement(what)).expect("a request"));
        // From here the catalogue's namespace is not served, and no row of it
        // is written.
        let declared = Arc::clone(&*served.load());
        served.store(Arc::new(NamespaceRegistry::new()));
        let kept = Kept::default();
        let failed = approved_on_the_record(&admin, &id, &kept).expect_err("the key manager did not answer");
        assert!(admin.policy().load().is_shredded(Realm(7)), "the control: the shred is in place");
        assert!(
            failed.message.contains(&format!("request {id} is still pending")) && failed.message.contains("deleting it failed"),
            "the refusal does not say request {id} is still pending, its row not deleted: {}",
            failed.message
        );
        assert!(requests_listed(&admin).contains(&text(&id)), "the refusal said the request is still pending");
        assert_eq!(settlements(&kept), vec![format!("{what}: {}", failed.code)], "the settlement's record");
        assert_eq!(
            privileged(&kept, CHANGE_NOT_MADE),
            Vec::<String>::new(),
            "its shred is in place: settled, not a change not made (L-2035)"
        );
        served.store(declared);
        settled_again(&admin, &id);
    }

    /// A reseal and a `NO AUDIT READS` delete their request in the write
    /// that takes their step, so one that fails past it is settled whatever
    /// the trail then takes. When the trail does not take the settlement's
    /// record, the refusal says the request is settled and its failure not
    /// on the record — never that it is still pending, which would send the
    /// approver to a request `SHOW REQUESTS` no longer lists, and whose
    /// approval is refused as of no pending request.
    #[test]
    fn a_request_settled_in_its_own_write_is_not_called_pending_when_the_trail_refuses_its_settlement() {
        let mut wrong = Vec::new();
        let mut check = |admin: &Administration, id: &str, what: &str, failed: &AdminRefusal, trail: &RefusingSettlements| {
            assert!(!requests_listed(admin).contains(&text(id)), "the control: {what}'s own write deleted request {id}");
            assert_eq!(settlements(&trail.kept), Vec::<String>::new(), "{what}: a settlement on the record");
            if failed.message.contains("still pending")
                || !(failed.message.contains(id)
                    && failed.message.contains("is settled")
                    && failed.message.contains("did not take the record of its failure"))
            {
                wrong.push(format!("{what}: {}", failed.message));
            }
        };

        // `ROTATE COLUMN KEY … RESEAL`, failed as it begins: the reseal and
        // its new generation recorded, and the graph's columns not installed.
        let store = sealed_store();
        let (admin, graph) = serving(&store, 20);
        salary_under_hr(&admin, false);
        let id = reseal_asked(&admin);
        drop(admin);
        let admin = served_while(&store, &graph, |p| {
            !p.columns_of(Realm(7), Namespace(1)).is_some_and(|g| g.reseals.contains_key("hr"))
        });
        let trail = RefusingSettlements::default();
        let approve = AdminCmd::ApproveRequest { id: id.clone() };
        let failed = audited_as(&admin, &principal("omar", &["key_admin"]), &approve, &trail)
            .expect_err("the columns could not be installed");
        assert_eq!(hr_generations(&admin).len(), 2, "the control: the reseal's new generation is recorded");
        check(&admin, &id, RESEAL, &failed, &trail);

        // `NO AUDIT READS`: the column's reads recorded off the record, and
        // its columns not installed, likewise.
        let store = sealed_store();
        let (admin, graph) = serving(&store, 20);
        salary_under_hr(&admin, false);
        by_tad(&admin, "ALTER PROPERTY salary ON GRAPH 7/1 AUDIT READS");
        let off = "ALTER PROPERTY salary ON GRAPH 7/1 NO AUDIT READS";
        let id = pending_id(&as_principal(&admin, &principal("sam", &["security_admin"]), &statement(off)).expect("a request"));
        drop(admin);
        let admin = served_while(&store, &graph, |p| {
            p.columns_of(Realm(7), Namespace(1))
                .and_then(|g| g.props.get("salary"))
                .is_some_and(|c| c.audit_reads)
        });
        let trail = RefusingSettlements::default();
        let approve = AdminCmd::ApproveRequest { id: id.clone() };
        let failed = audited_as(&admin, &principal("sue", &["security_admin"]), &approve, &trail)
            .expect_err("the columns could not be installed");
        assert_eq!(salary_row(&admin).map(|c| c.audit_reads), Some(false), "the control: the reads are recorded off the record");
        check(&admin, &id, off, &failed, &trail);

        assert!(wrong.is_empty(), "a request its own write settled is called pending: {wrong:#?}");
    }

    /// An index or a constraint declared between `ENCRYPT`'s first look and
    /// its change refuses the `ENCRYPT`, which changes nothing: committed, the
    /// column would sit under an index holding its values in the clear, or a
    /// uniqueness constraint whose markers answer an equality for anyone who
    /// writes one.
    #[test]
    fn an_index_or_constraint_declared_while_a_property_is_encrypted_refuses_the_encrypt() {
        for (property, ddl) in [
            ("salary", "CREATE CONSTRAINT p_salary FOR (n:P) REQUIRE n.salary IS UNIQUE"),
            ("name", "CREATE INDEX p_name FOR (n:P) ON (n.name)"),
        ] {
            let store = sealed_store();
            let (admin, graph) = serving(&store, 20);
            by_tad(&admin, "CREATE COLUMN KEY hr ON GRAPH 7/1");
            let declared = Mutex::new(None);
            let between = Between::new(|| {
                let stmt = engram_cypher::parse_any(ddl).expect("parses");
                *declared.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some(engram_graph::run_stmt(&graph, &stmt, BTreeMap::new()).map(|_| ()).map_err(|e| e.to_string()));
            });
            let encrypt = statement(&format!("ALTER PROPERTY {property} ON GRAPH 7/1 ENCRYPT WITH KEY hr"));
            let r = audited_as(&admin, &tad(), &encrypt, &between);
            declared
                .into_inner()
                .unwrap_or_else(|e| e.into_inner())
                .expect("the declaration landed between the ENCRYPT's look and its change")
                .unwrap_or_else(|e| panic!("{ddl}: {e}"));
            let refused = r.expect_err("an ENCRYPT over a property an index or constraint now holds");
            assert!(refused.message.contains(&format!("`{property}`")) && refused.message.contains("indexed or constrained"), "{}", refused.message);
            let row = admin.policy().load().columns_of(Realm(7), Namespace(1)).and_then(|g| g.props.get(property).cloned());
            assert_eq!(row, None, "{ddl}: the property was recorded encrypted");
            assert!(!graph.is_encrypted_property(property), "{ddl}: the property was installed encrypted");
        }
    }

    /// An `ENCRYPT` that comes while a declaration of a constraint has made
    /// its look for an encrypted property, and not yet its write, waits for
    /// the write, and is then refused by name, changing nothing (the library
    /// review's #16). Not held off, it would record and install the column
    /// between the two, and the constraint written after would keep markers
    /// that answer an equality over it.
    #[test]
    fn an_encrypt_waits_out_a_declaration_that_has_looked_and_is_then_refused() {
        let store = sealed_store();
        let (admin, graph) = serving(&store, 20);
        by_tad(&admin, "CREATE COLUMN KEY hr ON GRAPH 7/1");
        let (answered, answer) = std::sync::mpsc::channel();
        let answer = Arc::new(Mutex::new(answer));
        let meanwhile = Arc::new(Mutex::new(None));
        let (served, waits, seen) = (Arc::clone(&admin), Arc::clone(&answer), Arc::clone(&meanwhile));
        graph.set_schema_declare_hook_for_test(Some(Arc::new(move |_: &engram_graph::Graph| {
            let (admin, answered) = (Arc::clone(&served), answered.clone());
            std::thread::spawn(move || {
                let encrypt = statement("ALTER PROPERTY salary ON GRAPH 7/1 ENCRYPT WITH KEY hr");
                let _ = answered.send(as_principal(&admin, &tad(), &encrypt).map(|q| q.rows).map_err(|r| r.message));
            });
            // Time enough for an ENCRYPT nothing holds off to finish.
            let early = waits
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .recv_timeout(std::time::Duration::from_secs(1));
            *seen.lock().unwrap_or_else(|e| e.into_inner()) = Some(early);
        })));
        let ddl = engram_cypher::parse_any("CREATE CONSTRAINT p_salary FOR (n:P) REQUIRE n.salary IS UNIQUE").expect("parses");
        engram_graph::run_stmt(&graph, &ddl, BTreeMap::new())
            .map(|_| ())
            .unwrap_or_else(|e| panic!("the constraint: {e}"));
        let early = meanwhile
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .expect("the declaration looked");
        assert!(early.is_err(), "the ENCRYPT answered while the declaration had looked and not written: {early:?}");
        let refused = answer
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("the ENCRYPT answered")
            .expect_err("an ENCRYPT over a property a constraint was declared on meanwhile");
        assert!(refused.contains("`salary`") && refused.contains("indexed or constrained"), "{refused}");
        assert_eq!(salary_row(&admin), None, "the property was recorded encrypted");
        assert!(!graph.is_encrypted_property("salary"), "the property was installed encrypted");
    }

    /// A declaration of an index or a constraint that comes while an
    /// `ENCRYPT` holds the fence — it has looked again for what covers the
    /// property and not yet installed it — waits for the install, and is
    /// then refused for the encrypted property. Not held off, it would be
    /// written between the two, over a property encrypted just after.
    #[test]
    fn a_declaration_waits_out_an_encrypt_that_has_looked_and_is_then_refused() {
        for (property, ddl) in [
            ("salary", "CREATE CONSTRAINT p_salary FOR (n:P) REQUIRE n.salary IS UNIQUE"),
            ("name", "CREATE INDEX p_name FOR (n:P) ON (n.name)"),
        ] {
            let store = sealed_store();
            let (admin, graph) = serving(&store, 20);
            by_tad(&admin, "CREATE COLUMN KEY hr ON GRAPH 7/1");
            let (declared, answer) = std::sync::mpsc::channel();
            let answer = Arc::new(Mutex::new(answer));
            let meanwhile = Arc::new(Mutex::new(None));
            let (g, waits, seen) = (Arc::clone(&graph), Arc::clone(&answer), Arc::clone(&meanwhile));
            admin.arm_for_test("commit_encrypt: looked again, inside the fence", move || {
                std::thread::spawn(move || {
                    let stmt = engram_cypher::parse_any(ddl).expect("parses");
                    let _ = declared.send(engram_graph::run_stmt(&g, &stmt, BTreeMap::new()).map(|_| ()).map_err(|e| e.to_string()));
                });
                // Time enough for a declaration nothing holds off to be written.
                let early = waits
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .recv_timeout(std::time::Duration::from_secs(1));
                *seen.lock().unwrap_or_else(|e| e.into_inner()) = Some(early);
            });
            by_tad(&admin, &format!("ALTER PROPERTY {property} ON GRAPH 7/1 ENCRYPT WITH KEY hr"));
            let early = meanwhile
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
                .expect("the ENCRYPT looked again");
            assert!(early.is_err(), "{ddl}: written while the ENCRYPT had looked and not installed: {early:?}");
            let refused = answer
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .recv_timeout(std::time::Duration::from_secs(30))
                .expect("the declaration answered")
                .expect_err("a declaration over a property encrypted meanwhile");
            assert!(refused.contains(&format!("`{property}` is encrypted")), "{ddl}: {refused}");
            assert!(
                graph.schema_on_property(property).expect("the schema").is_empty(),
                "{ddl}: declared over the encrypted property"
            );
            assert!(graph.is_encrypted_property(property), "the control: {property} is encrypted");
        }
    }

    /// `hr`'s reseal, asked and approved, stopped — the process killed — once
    /// its first batch has committed; the executor goes on, as the statements
    /// run before the next start meet it.
    fn reseal_stopped_mid_batch(admin: &Administration) {
        let id = reseal_asked(admin);
        let crashed = engram_observe::with_crash_at("columns.between_resealed_rows", || approved_by_omar(admin, &id));
        assert!(crashed.is_err(), "the crash point fired: {:?}", crashed.map(|r| r.map(|q| q.rows).map_err(|e| e.message)));
        assert_eq!(hr_generations(admin).len(), 2, "the control: the key holds both generations");
    }

    /// Whether graph 7/1's catalogue records a reseal of any of its keys.
    fn reseals(admin: &Administration) -> usize {
        admin
            .policy()
            .load()
            .columns_of(Realm(7), Namespace(1))
            .map_or(0, |g| g.reseals.len())
    }

    /// A reseal stopped part of the way is finished by running the statement
    /// again — by the administrator who asked for it, alone: what it
    /// destroys was asked for and approved — which answers with what it did,
    /// not with a request, counting every value it resealed in either run.
    #[test]
    fn a_stopped_reseal_finished_by_running_it_again_needs_no_second_approval() {
        const N: i64 = 600;
        let store = sealed_store();
        let (admin, graph) = serving(&store, N);
        let old = salary_under_hr(&admin, false);
        reseal_stopped_mid_batch(&admin);
        let new = hr_generations(&admin)[1];

        let done = by_tad(&admin, RESEAL);
        assert_eq!(done.columns, ["key", "generation", "values_resealed", "generations_destroyed"], "{:?}", done.rows);
        assert_eq!(
            done.rows,
            vec![vec![Value::Str("hr".into()), Value::Int(i64::from(new)), Value::Int(N), Value::Int(1)]],
            "the reseal finished, every value counted"
        );
        assert_eq!(hr_generations(&admin), vec![new], "the key keeps its new generation alone");
        assert!(destroyed(&store, old), "the old generation is destroyed");
        assert_eq!(reseals(&admin), 0, "the reseal is forgotten");
        assert_eq!(salaries_read(&graph, &["salary"]), written(N), "every value opens");
    }

    /// A reseal stopped twice — mid-batch, then after the commit that took its
    /// old generation out of the key — leaves the catalogue counting every
    /// value it resealed in either run: each batch carries the count forward
    /// from the catalogue's row, which no batch publishes to the policy.
    #[test]
    fn a_reseal_stopped_twice_records_every_value_it_resealed() {
        const N: i64 = 600;
        let store = sealed_store();
        let (admin, _graph) = serving(&store, N);
        salary_under_hr(&admin, false);
        reseal_stopped_mid_batch(&admin);
        let crashed = engram_observe::with_crash_at("keyring.after_destroy_recorded", || by_tad_result(&admin, RESEAL));
        assert!(crashed.is_err(), "the crash point fired: {crashed:?}");
        drop(admin);

        let (admin, _graph) = serving(&store, 0);
        let recorded = admin
            .policy()
            .load()
            .columns_of(Realm(7), Namespace(1))
            .and_then(|g| g.reseals.get("hr").cloned())
            .expect("the reseal is recorded");
        assert_eq!(
            (recorded.state, recorded.cursor),
            (engram_authz::ResealPhase::Retired, N as u64),
            "the catalogue's count of the values resealed: {recorded:?}"
        );
    }

    /// While a key is being resealed it is not rotated again, nothing is
    /// encrypted under it, and none of its properties is decrypted — asked
    /// when each statement runs, and again where a decrypt approved meanwhile
    /// takes effect — each refused by name.
    #[test]
    fn a_key_being_resealed_is_not_rotated_encrypted_under_or_decrypted() {
        const N: i64 = 600;
        let store = sealed_store();
        let (admin, _graph) = serving(&store, N);
        salary_under_hr(&admin, false);
        // Asked before the reseal, and approved while it waits to be finished.
        let decrypting = pending_id(&by_tad(&admin, "ALTER PROPERTY salary ON GRAPH 7/1 DECRYPT FORCE"));
        reseal_stopped_mid_batch(&admin);
        let both = hr_generations(&admin);

        for src in [
            "ROTATE COLUMN KEY hr ON GRAPH 7/1",
            "ALTER PROPERTY name ON GRAPH 7/1 ENCRYPT WITH KEY hr",
            "ALTER PROPERTY salary ON GRAPH 7/1 DECRYPT FORCE",
        ] {
            let refused = by_tad_result(&admin, src).expect_err(src);
            assert!(refused.contains("column key hr") && refused.contains("is being resealed"), "{src}: {refused}");
        }
        let refused = approved_by_omar(&admin, &decrypting).expect_err("a DECRYPT FORCE approved while its key is resealed");
        assert!(refused.message.contains("is being resealed"), "{}", refused.message);
        assert_eq!(hr_generations(&admin), both, "a generation was added to a key being resealed");
        assert_eq!(salary_row(&admin).map(|c| c.state), Some(engram_authz::ColumnPhase::Active), "salary was decrypted");
        let name = admin
            .policy()
            .load()
            .columns_of(Realm(7), Namespace(1))
            .and_then(|g| g.props.get("name").cloned());
        assert_eq!(name, None, "a property was encrypted under a key being resealed");
    }

    /// `DROP COLUMN KEY … CASCADE` of a key whose reseal stopped part of the
    /// way ends the reseal: every generation goes, the reseal's row is
    /// deleted with the key's, and no start takes it up again.
    #[test]
    fn a_drop_ends_a_stopped_reseal_and_no_start_resumes_it() {
        const N: i64 = 600;
        let store = sealed_store();
        let (admin, _graph) = serving(&store, N);
        let old = salary_under_hr(&admin, false);
        reseal_stopped_mid_batch(&admin);
        let new = hr_generations(&admin)[1];

        let id = pending_id(&as_principal(&admin, &principal("kate", &["key_admin"]), &drop_key("hr")).expect("a request"));
        approved_by_omar(&admin, &id).unwrap_or_else(|r| panic!("the drop: {}", r.message));
        assert!(destroyed(&store, old) && destroyed(&store, new), "a generation of the dropped key is live");
        assert_eq!(reseals(&admin), 0, "the drop left the reseal in the policy");
        drop(admin);

        let (admin, _graph, said) = restarted(&store);
        assert_eq!(reseals(&admin), 0, "the catalogue still records the reseal: {said:?}");
        assert!(!said.iter().any(|s| s.contains("reseal")), "a start took up a reseal the drop ended: {said:?}");
        assert_eq!(salary_row(&admin).map(|c| c.state), Some(engram_authz::ColumnPhase::Shredded), "{said:?}");
    }

    /// A reseal is refused, naming the property, while a property of its key
    /// is still PENDING — its backfill seals under a first generation the
    /// reseal would retire — or still DECRYPTING, which needs the generations
    /// the reseal would destroy.
    #[test]
    fn a_reseal_is_refused_while_a_property_of_its_key_is_pending_or_decrypting() {
        const N: i64 = 600;
        // PENDING: an ENCRYPT a stop interrupted.
        let store = sealed_store();
        plant_pending_salary(&store);
        let (admin, _graph) = serving(&store, N);
        let refused = by_tad_result(&admin, RESEAL).expect_err("a reseal over a PENDING property");
        assert!(refused.contains("`salary`") && refused.contains("PENDING"), "{refused}");
        assert_eq!(hr_generations(&admin).len(), 1, "a reseal refused made a generation");
        assert_eq!(reseals(&admin), 0, "a reseal refused was recorded");

        // DECRYPTING: a DECRYPT FORCE whose rewrite stopped part of the way.
        let store = sealed_store();
        let (admin, graph) = serving(&store, N);
        salary_under_hr(&admin, false);
        let id = pending_id(&by_tad(&admin, "ALTER PROPERTY salary ON GRAPH 7/1 DECRYPT FORCE"));
        let encrypted = graph.column_catalog();
        graph.set_column_rewrite_hook_for_test(Some(Arc::new(move |g: &engram_graph::Graph| {
            let encrypted = encrypted.clone();
            g.set_column_rewrite_hook_for_test(Some(Arc::new(move |g: &engram_graph::Graph| {
                g.set_columns(encrypted.clone()).expect("columns");
            })));
        })));
        approved_by_omar(&admin, &id).expect_err("the rewrite stopped");
        assert_eq!(salary_row(&admin).map(|c| c.state), Some(engram_authz::ColumnPhase::Decrypting), "the control");
        let refused = by_tad_result(&admin, RESEAL).expect_err("a reseal over a DECRYPTING property");
        assert!(refused.contains("`salary`") && refused.contains("DECRYPTING"), "{refused}");
        assert_eq!(hr_generations(&admin).len(), 1, "a reseal refused made a generation");
        assert_eq!(reseals(&admin), 0, "a reseal refused was recorded");
    }

    /// A plain rotation stops one short of the most generations a key keeps,
    /// and says to reseal. A reseal brings a key back to one from there, and
    /// from the most itself, where a release before this one let a plain
    /// rotation take a key: it holds one more than the most while it runs,
    /// across a restart.
    #[test]
    fn a_key_rotated_to_the_most_generations_is_resealed_back_to_one() {
        const N: i64 = 300;
        let most = engram_authz::MAX_COLUMN_GENERATIONS;
        for from in [most - 1, most] {
            let store = sealed_store();
            let (admin, _graph) = serving(&store, N);
            salary_under_hr(&admin, false);
            for _ in 1..most - 1 {
                by_tad(&admin, "ROTATE COLUMN KEY hr ON GRAPH 7/1");
            }
            let refused = by_tad_result(&admin, "ROTATE COLUMN KEY hr ON GRAPH 7/1").expect_err("a rotation past the most one leaves");
            assert!(refused.contains(&format!("{} generations", most - 1)) && refused.contains("RESEAL"), "{refused}");
            let mut generations = hr_generations(&admin);
            assert_eq!(generations.len(), most - 1, "the control: a rotation added nothing");
            let admin = if from == most {
                // As a release before this one left a key it rotated to the most.
                let ring = store.at_rest().expect("sealed").ring();
                generations.push(ring.create_column_key(Realm(7), 2_000).expect("a generation").epoch.0);
                let key = CatalogueRow::ColumnKey {
                    realm: Realm(7),
                    ns: Namespace(1),
                    name: "hr".into(),
                    generations: generations.clone(),
                };
                drop(admin);
                plant(&store, &[(&key, sealed_key(&store, &key))]);
                restarted(&store).0
            } else {
                admin
            };
            assert_eq!(hr_generations(&admin), generations, "the control");

            let id = reseal_asked(&admin);
            let crashed = engram_observe::with_crash_at("columns.between_resealed_rows", || approved_by_omar(&admin, &id));
            assert!(crashed.is_err(), "{from}: the crash point fired: {:?}", crashed.map(|r| r.map(|q| q.rows).map_err(|e| e.message)));
            assert_eq!(hr_generations(&admin).len(), from + 1, "{from}: the reseal's generation is the key's");
            drop(admin);
            let (admin, graph, said) = restarted(&store);
            let now = hr_generations(&admin);
            assert!(now.len() == 1 && !generations.contains(&now[0]), "{from}: the next start finished the reseal: {now:?} {said:?}");
            assert!(generations.iter().all(|g| destroyed(&store, *g)), "{from}: an old generation is live: {said:?}");
            assert_eq!(salaries_read(&graph, &["salary"]), written(N), "{from}: every value opens");
        }
    }

    // ─── What a reseal and a plain rotation cost (V12, F192.a) ──────────────

    const RESEALED: &str = "columns.values resealed";
    const BACKFILLED: &str = "columns.values backfilled";
    const ENCRYPTED: &str = "columns.values encrypted";
    const RULES_MOVED: &str = "columns.column rules moved";
    const REFUSED_ACROSS: &str = "columns.commits refused across a change of the column rules";
    const COLUMN_SCANS: &str = "store.column scans";
    const ROTATE: &str = "ROTATE COLUMN KEY hr ON GRAPH 7/1";

    /// The rewrites the rate measurement times.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Rewriting {
        /// `ENCRYPT`'s backfill of `bonus`.
        Backfill,
        /// `ROTATE COLUMN KEY hr … RESEAL` of `salary`, approved.
        Reseal,
        /// The same reseal, without its last count of the values left under
        /// the generations it retires ([`columns::SKIP_LAST_COUNT`]).
        ResealUncounted,
    }

    /// This thread's reseals skip their last count while it lives.
    struct LastCountSkipped;

    impl LastCountSkipped {
        fn new() -> Self {
            columns::SKIP_LAST_COUNT.with(|c| c.set(true));
            Self
        }
    }

    impl Drop for LastCountSkipped {
        fn drop(&mut self) {
            columns::SKIP_LAST_COUNT.with(|c| c.set(false));
        }
    }

    fn fired(counters: &BTreeMap<String, u64>, name: &str) -> u64 {
        counters.get(name).copied().unwrap_or(0)
    }

    /// Graph 7/1 holding `n` nodes `(:P {name, salary, bonus})`, served: its
    /// `salary` encrypted under column key `hr` and backfilled, its `bonus` in
    /// the clear, and a column key `hr2` made for it — the same rows for a
    /// backfill and a reseal to rewrite.
    fn two_columns(n: i64) -> (Store, Arc<Administration>, Arc<engram_graph::Graph>) {
        let store = sealed_store();
        let (admin, graph) = serving(&store, n);
        read_as(&graph, &[], &[], "MATCH (n:P) SET n.bonus = 'bonusmarker-' + n.name").expect("the bonuses");
        salary_under_hr(&admin, false);
        by_tad(&admin, "CREATE COLUMN KEY hr2 ON GRAPH 7/1");
        (store, admin, graph)
    }

    /// One arm of the rewrite rate over every node of [`two_columns`]: the
    /// backfill of `bonus` (`ENCRYPT`), or the reseal of `salary`
    /// (`ROTATE COLUMN KEY hr … RESEAL`, approved) with its last count or
    /// without it, timed from the statement that runs the rewrite — the
    /// reseal's request is asked first.
    fn rewritten(admin: &Administration, arm: Rewriting) -> std::time::Duration {
        if arm == Rewriting::Backfill {
            let t = std::time::Instant::now();
            by_tad(admin, "ALTER PROPERTY bonus ON GRAPH 7/1 ENCRYPT WITH KEY hr2");
            return t.elapsed();
        }
        let id = reseal_asked(admin);
        let skipped = (arm == Rewriting::ResealUncounted).then(LastCountSkipped::new);
        let t = std::time::Instant::now();
        let done = approved_by_omar(admin, &id).unwrap_or_else(|r| panic!("the reseal: {}", r.message));
        let took = t.elapsed();
        drop(skipped);
        assert_eq!(done.rows[0][1], Value::Str("executed".into()), "{:?}", done.rows);
        took
    }

    /// Column key `hr`'s generations, as the key ring names them: what a
    /// reseal begun now retires.
    fn hr_ids(admin: &Administration) -> Vec<engram_crypto::KeyId> {
        hr_generations(admin)
            .into_iter()
            .map(|g| engram_crypto::KeyId::column(Realm(7), Namespace(1), engram_crypto::KeyEpoch(g)))
            .collect()
    }

    /// What one rewrite arm fires over `n` nodes, traced, having checked that
    /// it rewrote every value it is for.
    fn rewrite_fired(n: i64, arm: Rewriting) -> BTreeMap<String, u64> {
        let (_store, admin, graph) = two_columns(n);
        let old = hr_ids(&admin);
        let (_, t) = engram_observe::with_trace(|| rewritten(&admin, arm));
        if arm == Rewriting::Backfill {
            assert_eq!(graph.plaintext_count("bonus").expect("counted"), 0, "the backfill left bonuses in the clear");
        } else {
            assert_eq!(graph.sealed_count_under("salary", &old).expect("counted"), 0, "{arm:?} left salaries under the old generation");
        }
        t.counters().clone()
    }

    /// A transaction writing a salary, with a plain rotation of its column
    /// key landing inside it or not: its commit, and what it fired.
    fn across_a_rotation(rotate: bool) -> (Result<(), engram_graph::GraphError>, BTreeMap<String, u64>) {
        let store = sealed_store();
        let (admin, graph) = serving(&store, 10);
        salary_under_hr(&admin, false);
        let nid = graph.nodes_by_label(Some("P")).expect("ids")[0];
        let (done, t) = engram_observe::with_trace(|| {
            let txn = graph.open_txn();
            let (txn, r) = graph.with_txn(txn, || graph.set_prop(true, nid, "salary", &Value::Str("salarymarker-raced".into())));
            r.expect("the write is buffered");
            if rotate {
                by_tad(&admin, ROTATE);
            }
            graph.commit_owned(txn)
        });
        (done, t.counters().clone())
    }

    /// The arms of the reseal-rate and rotation measurement, told apart by
    /// their counters both ways: the reseal counts every value resealed and
    /// no backfill, the backfill a backfill and no value resealed, and each
    /// seals every value once; the reseal without its last count reseals as
    /// much and reads the column twice fewer, once for nodes and once for
    /// relationships; a write open across a plain rotation is refused at
    /// commit and counted, and the same write with no rotation inside it
    /// commits and counts nothing.
    #[test]
    fn the_reseal_and_rotation_arms_are_told_apart_by_their_counters() {
        const N: i64 = 200;
        let reseal = rewrite_fired(N, Rewriting::Reseal);
        let backfill = rewrite_fired(N, Rewriting::Backfill);
        let uncounted = rewrite_fired(N, Rewriting::ResealUncounted);
        assert_eq!((fired(&reseal, RESEALED), fired(&reseal, BACKFILLED)), (N as u64, 0), "the reseal arm: {reseal:?}");
        assert_eq!(
            (fired(&backfill, RESEALED), fired(&backfill, BACKFILLED)),
            (0, N as u64),
            "the backfill arm counts every value it backfilled, as the reseal's counts every value it resealed: {backfill:?}"
        );
        assert_eq!(
            (fired(&reseal, ENCRYPTED), fired(&backfill, ENCRYPTED)),
            (N as u64, N as u64),
            "each arm seals every value once"
        );
        assert_eq!(
            (fired(&uncounted, RESEALED), fired(&uncounted, ENCRYPTED), fired(&uncounted, BACKFILLED)),
            (N as u64, N as u64, 0),
            "the reseal arm without its last count: {uncounted:?}"
        );
        assert_eq!(
            fired(&reseal, COLUMN_SCANS),
            fired(&uncounted, COLUMN_SCANS) + 2,
            "the last count reads the column for nodes and for relationships, and the arm without it does not: \
             {reseal:?} against {uncounted:?}"
        );

        let (rotated, across) = across_a_rotation(true);
        assert!(
            matches!(rotated, Err(engram_graph::GraphError::TxnConflict)),
            "a write open across a rotation committed: {rotated:?}"
        );
        assert_eq!((fired(&across, RULES_MOVED), fired(&across, REFUSED_ACROSS)), (1, 1), "the rotation arm: {across:?}");
        let (kept, alone) = across_a_rotation(false);
        assert!(kept.is_ok(), "a write with no rotation inside it was refused: {kept:?}");
        assert_eq!((fired(&alone, RULES_MOVED), fired(&alone, REFUSED_ACROSS)), (0, 0), "the arm with no rotation: {alone:?}");
    }

    /// Nanoseconds per open of a column value the size of a salary under
    /// column key `hr`'s newest generation: what a reseal does to each value
    /// that a backfill does not.
    fn one_open(store: &Store, admin: &Administration) -> f64 {
        const OPENS: usize = 20_000;
        use engram_crypto::column::{Mode, open_column, seal_column};
        let ring = store.at_rest().expect("sealed").ring();
        let newest = *hr_generations(admin).last().expect("a generation");
        let id = engram_crypto::KeyId::column(Realm(7), Namespace(1), engram_crypto::KeyEpoch(newest));
        let key = ring.key(id).expect("the column key");
        let mut sealer = ring.column_sealer(id).expect("a sealer");
        let bindings: Vec<Vec<u8>> = (0..OPENS as u64).map(|i| i.to_be_bytes().repeat(3)).collect();
        let sealed: Vec<Vec<u8>> = bindings
            .iter()
            .enumerate()
            .map(|(i, b)| seal_column(&mut sealer, Mode::Randomized, b"salary", b, format!("salarymarker-{i}").as_bytes()))
            .collect();
        let t = std::time::Instant::now();
        for (s, b) in sealed.iter().zip(&bindings) {
            std::hint::black_box(open_column(&key, s, b).expect("opens"));
        }
        t.elapsed().as_nanos() as f64 / OPENS as f64
    }

    /// What one run of writers across plain rotations, or none, measured.
    struct Raced {
        /// Writes committed.
        committed: u64,
        /// Commits refused and retried.
        retries: u64,
        /// Each write's nanoseconds, opened to committed, its retries in it.
        writes_ns: Vec<u64>,
        /// Each rotation's nanoseconds.
        rotations_ns: Vec<u64>,
        /// The run's wall time.
        wall: std::time::Duration,
    }

    /// The writers of the rotation arm.
    const WRITERS: usize = 8;
    /// The nodes each writer writes, its own.
    const PER_WRITER: usize = 64;
    /// The rotations a run makes, `GAP` apart.
    const ROTATIONS: usize = 8;
    const GAP: std::time::Duration = std::time::Duration::from_millis(25);

    /// `WRITERS` writers, each setting the salaries of nodes of its own, one
    /// transaction a write, retrying a refused commit as a session does,
    /// while the main thread rotates `hr` `ROTATIONS` times `GAP` apart — or,
    /// with `rotate` off, waits as long and rotates nothing.
    fn raced(rotate: bool) -> Raced {
        use std::sync::atomic::{AtomicBool, Ordering};
        let store = sealed_store();
        let (admin, graph) = serving(&store, (WRITERS * PER_WRITER) as i64);
        salary_under_hr(&admin, false);
        let ids = graph.nodes_by_label(Some("P")).expect("ids");
        let stop = AtomicBool::new(false);
        let start = std::sync::Barrier::new(WRITERS + 1);
        std::thread::scope(|s| {
            let writers: Vec<_> = (0..WRITERS)
                .map(|w| {
                    let (graph, ids, stop, start) = (&graph, &ids, &stop, &start);
                    s.spawn(move || {
                        let mine = &ids[w * PER_WRITER..(w + 1) * PER_WRITER];
                        let (mut writes_ns, mut retries) = (Vec::new(), 0u64);
                        start.wait();
                        let mut i = 0usize;
                        while !stop.load(Ordering::Relaxed) {
                            let (nid, value) = (mine[i % PER_WRITER], Value::Str(format!("salarymarker-{w}-{i}")));
                            let t = std::time::Instant::now();
                            let mut attempts = 0;
                            loop {
                                let txn = graph.open_txn();
                                let (txn, r) = graph.with_txn(txn, || graph.set_prop(true, nid, "salary", &value));
                                r.expect("the write is buffered");
                                match graph.commit_owned(txn) {
                                    Ok(()) => break,
                                    Err(engram_graph::GraphError::TxnConflict) if attempts < 10_000 => attempts += 1,
                                    Err(e) => panic!("writer {w}: {e}"),
                                }
                            }
                            writes_ns.push(t.elapsed().as_nanos() as u64);
                            retries += attempts;
                            i += 1;
                        }
                        (writes_ns, retries)
                    })
                })
                .collect();
            start.wait();
            let began = std::time::Instant::now();
            let mut rotations_ns = Vec::new();
            for _ in 0..ROTATIONS {
                std::thread::sleep(GAP);
                if rotate {
                    let t = std::time::Instant::now();
                    by_tad(&admin, ROTATE);
                    rotations_ns.push(t.elapsed().as_nanos() as u64);
                }
            }
            std::thread::sleep(GAP);
            stop.store(true, Ordering::Relaxed);
            let mut out = Raced { committed: 0, retries: 0, writes_ns: Vec::new(), rotations_ns, wall: began.elapsed() };
            for h in writers {
                let (writes_ns, retries) = h.join().expect("a writer");
                out.committed += writes_ns.len() as u64;
                out.retries += retries;
                out.writes_ns.extend(writes_ns);
            }
            out.writes_ns.sort_unstable();
            out
        })
    }

    /// The `q` quantile of sorted `v`.
    fn quantile(v: &[u64], q: f64) -> f64 {
        v.get(((v.len().saturating_sub(1)) as f64 * q).round() as usize).copied().unwrap_or(0) as f64
    }

    /// The median of `v`, with its range.
    fn median_range(mut v: Vec<f64>) -> (f64, f64, f64) {
        v.sort_by(f64::total_cmp);
        (v[v.len() / 2], v[0], v[v.len() - 1])
    }

    /// The reseal's rate beside the backfill's (remediation plan NEW-7 and
    /// H13), and what the epoch move a plain rotation makes costs the
    /// writers it races (F192.a): one binary, the arms in a rotating order,
    /// medians of seven with their ranges (`ENGRAM_MEASURE_SAMPLES` sets
    /// another count), arm identity as
    /// [`the_reseal_and_rotation_arms_are_told_apart_by_their_counters`]
    /// asserts it, checked first.
    ///
    /// 1. **The rewrite rate.** Over the same rows, the backfill of one
    ///    property (`ENCRYPT`) and the reseal of another
    ///    (`ROTATE COLUMN KEY … RESEAL`, approved), in values a second. Both
    ///    read each record and seal its value in the same batched
    ///    transactions; the reseal also opens each value under the
    ///    generation it retires, so it should rewrite at the backfill's rate
    ///    less one open per value, which is timed apart beside them. Before
    ///    it lets the old generations go, the reseal also counts what is left
    ///    under them, a read of the column the backfill does not make: a
    ///    third arm reseals the same rows without that count, so a sample's
    ///    two reseals price the count where the reseal makes it.
    /// 2. **The epoch move.** A plain `ROTATE COLUMN KEY` moves the column
    ///    rules, so a transaction that wrote and is open across it is refused
    ///    at commit and retried. Eight writers of nodes of their own, while
    ///    the key is rotated eight times, against the same writers and no
    ///    rotation: writes committed a second, retried conflicts, and a
    ///    write's latency, opened to committed with its retries in it.
    ///
    /// ```text
    /// cargo test --release -p engram-server --lib -- --ignored --exact \
    ///   admin::tests::a_reseal_rewrites_at_the_backfill_rate_less_one_open_per_value --nocapture
    /// ```
    #[test]
    #[ignore = "a measurement: run in release with --ignored --nocapture"]
    fn a_reseal_rewrites_at_the_backfill_rate_less_one_open_per_value() {
        const ROWS: i64 = 20_000;
        let samples = std::env::var("ENGRAM_MEASURE_SAMPLES").ok().and_then(|s| s.parse().ok()).filter(|n| *n > 0).unwrap_or(7);
        the_reseal_and_rotation_arms_are_told_apart_by_their_counters();

        const ARMS: [Rewriting; 3] = [Rewriting::Backfill, Rewriting::Reseal, Rewriting::ResealUncounted];
        // Every order of the three, so each arm runs in each place, and each
        // reseal before the other, as often as the rest.
        const ORDERS: [[usize; 3]; 6] = [[0, 1, 2], [2, 1, 0], [1, 2, 0], [0, 2, 1], [2, 0, 1], [1, 0, 2]];
        let mut rates: [Vec<f64>; 3] = [Vec::new(), Vec::new(), Vec::new()];
        let (mut open, mut count) = (Vec::new(), Vec::new());
        for s in 0..samples {
            let (store, admin, graph) = two_columns(ROWS);
            let mut per_value = [0f64; 3];
            for i in ORDERS[s % ORDERS.len()] {
                let retired = hr_ids(&admin);
                let took = rewritten(&admin, ARMS[i]);
                // Asked outside the time: the reseal without its last count
                // left no salary behind either, so both did the same rewrite.
                if ARMS[i] != Rewriting::Backfill {
                    assert_eq!(graph.sealed_count_under("salary", &retired).expect("counted"), 0, "{:?} left a salary under a retired generation", ARMS[i]);
                }
                per_value[i] = took.as_nanos() as f64 / ROWS as f64;
                rates[i].push(ROWS as f64 / took.as_secs_f64());
            }
            open.push(one_open(&store, &admin));
            // The last count where the reseal makes it: this sample's two
            // reseals of the same rows, with it and without it.
            count.push(per_value[1] - per_value[2]);
        }
        let [backfill, reseal, uncounted] = rates;
        let ((b, bl, bh), (r, rl, rh), (u, ul, uh)) = (median_range(backfill), median_range(reseal), median_range(uncounted));
        let ((o, ol, oh), (c, cl, ch)) = (median_range(open), median_range(count));
        println!("{samples} samples per arm, the arms in a rotating order, {ROWS} rows; medians [range]:");
        println!("backfill (ENCRYPT)            {b:>9.0} values/s [{bl:.0}–{bh:.0}]   {:.0} ns a value", 1e9 / b);
        println!(
            "reseal (RESEAL)               {r:>9.0} values/s [{rl:.0}–{rh:.0}]   {:.0} ns a value   {:+.1}% against the backfill's rate",
            1e9 / r,
            (r / b - 1.0) * 100.0
        );
        println!(
            "reseal without its last count {u:>9.0} values/s [{ul:.0}–{uh:.0}]   {:.0} ns a value   {:+.1}% against the backfill's rate",
            1e9 / u,
            (u / b - 1.0) * 100.0
        );
        println!(
            "the last count, in place      {c:>9.0} ns a value [{cl:.0}–{ch:.0}]   a sample's reseal less its reseal without the count"
        );
        println!(
            "one open, timed apart         {o:>9.0} ns [{ol:.0}–{oh:.0}]   the backfill's rate less one open a value: {:.0} values/s",
            1e9 / (1e9 / b + o)
        );

        let mut runs: [Vec<Raced>; 2] = [Vec::new(), Vec::new()];
        for s in 0..samples {
            for rotate in if s % 2 == 0 { [true, false] } else { [false, true] } {
                let run = raced(rotate);
                if !rotate {
                    assert_eq!(run.retries, 0, "writers of nodes of their own conflicted with no rotation");
                }
                runs[usize::from(!rotate)].push(run);
            }
        }
        assert!(runs[0].iter().any(|r| r.retries > 0), "no write was open across any rotation: the arm measured nothing");
        println!(
            "{WRITERS} writers of {PER_WRITER} nodes each, {ROTATIONS} plain rotations {} ms apart against none; medians [range]:",
            GAP.as_millis()
        );
        for (arm, runs) in ["rotated", "no rotation"].iter().zip(&runs) {
            let per = |f: &dyn Fn(&Raced) -> f64| median_range(runs.iter().map(f).collect());
            let (c, cl, ch) = per(&|r| r.committed as f64 / r.wall.as_secs_f64());
            let (y, yl, yh) = per(&|r| r.retries as f64);
            let ps: Vec<(f64, f64, f64)> =
                [0.5, 0.99, 0.999].iter().map(|q| per(&|r| quantile(&r.writes_ns, *q) / 1e3)).collect();
            println!(
                "{arm:<12} {c:>8.0} writes/s [{cl:.0}–{ch:.0}]   retried {y:.0} [{yl:.0}–{yh:.0}]   \
                 write p50 {:.1} µs [{:.1}–{:.1}]  p99 {:.1} µs [{:.1}–{:.1}]  p99.9 {:.1} µs [{:.1}–{:.1}]",
                ps[0].0, ps[0].1, ps[0].2, ps[1].0, ps[1].1, ps[1].2, ps[2].0, ps[2].1, ps[2].2
            );
        }
        let (t, tl, th) = median_range(runs[0].iter().flat_map(|r| r.rotations_ns.iter().map(|n| *n as f64 / 1e3)).collect());
        println!("a plain rotation took {t:.0} µs [{tl:.0}–{th:.0}], over every rotation of every run");
    }

    // ─── A column statement's keys, after its right (NEW-1's follow-up) ─────

    /// Another tenant's key manager, simulated: the in-process custodian
    /// under a name of its own, saying an unwrap is a round trip, and
    /// counting every key it is asked to wrap or unwrap.
    struct TheirKeyManager {
        inner: engram_crypto::LocalCustodian,
        asked: std::sync::atomic::AtomicUsize,
    }

    impl TheirKeyManager {
        fn asked(&self) -> usize {
            self.asked.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl engram_crypto::Custodian for TheirKeyManager {
        fn name(&self) -> &str {
            "remote:theirs"
        }
        fn root_epoch(&self) -> u32 {
            self.inner.root_epoch()
        }
        fn is_remote(&self) -> bool {
            true
        }
        fn wrap(&self, id: engram_crypto::KeyId, m: &engram_crypto::KeyMaterial) -> Result<engram_crypto::WrappedKey, engram_crypto::KeyError> {
            self.asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut w = self.inner.wrap(id, m)?;
            w.custodian = self.name().to_string();
            Ok(w)
        }
        fn unwrap(&self, id: engram_crypto::KeyId, w: &engram_crypto::WrappedKey) -> Result<engram_crypto::KeyMaterial, engram_crypto::KeyError> {
            self.asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.inner.unwrap(id, w)
        }
    }

    /// `BACKUP STORE TO '<dir>'` (ledger L-2180): the server administrator
    /// backs up the paged store while it serves, on a thread of its own; the
    /// start is a privileged record naming the directory, and says when the
    /// backup is in the clear; one runs at a time; `SHOW BACKUP` reports the
    /// one running, then how it ended. No other built-in role may, a tenant's
    /// least of all: a backup holds every tenant.
    #[test]
    fn the_server_administrator_backs_up_the_paged_store_one_backup_at_a_time() {
        let root = std::env::temp_dir().join(format!("engram-admin-backup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dir = root.join("store");
        std::fs::create_dir_all(&dir).expect("dir");
        // The log at the directory's own place, where the server finds it
        // when no --wal-dir moved it.
        let wal = engram_log::wal_path(&dir).expect("wal path");
        let (store, cache) = Store::open_paged_dir_with_wal(&dir, 8 << 20, &wal).expect("open");
        let px = engram_key::KeyPrefix {
            realm: Realm(1),
            namespace: Namespace(1),
            kind: engram_key::Kind::NODE,
            partition: engram_key::Partition(1),
        };
        for i in 0..2_000u64 {
            store
                .put(&px, &i.to_be_bytes(), engram_store::StoredValue::Plain(vec![(i % 251) as u8; 64]))
                .expect("put");
        }
        store.seal();
        let (_, below) = store.spill_sealed_into_reporting(&dir, &cache).expect("spill");
        if let Some(below) = below {
            store.checkpoint_wal(below).expect("checkpoint");
        }
        let (reg, cap) = catalogue();
        let admin = Administration::open(
            store.clone(),
            reg,
            cap,
            PolicySnapshot::new(),
            AdminOptions {
                request_window_ms: 60_000,
                clock: tests_boot,
                // Slow enough that the backup is still running when the second
                // one is asked for: the segment is some 100 KB.
                backup: Some(BackupSource {
                    paged_dir: dir.clone(),
                    read_bytes_per_sec: 40 << 10,
                    control: crate::control::Control::new(),
                }),
                ..AdminOptions::default()
            },
            Box::new(|_| {}),
        )
        .expect("open")
        .admin;
        let dest = root.join("backup").to_string_lossy().into_owned();
        let backup = AdminCmd::BackupStore { to: dest.clone() };
        for role in ["security_admin", "key_admin", "auditor", "tenant_admin:1"] {
            let p = principal_of("other", &[1], &[role]);
            let refused = as_principal(&admin, &p, &backup).expect_err("refused");
            assert_eq!(refused.code, "Neo.ClientError.Security.Forbidden", "{role}: {}", refused.message);
            assert!(as_principal(&admin, &p, &AdminCmd::ShowBackup).is_err(), "{role} may not see backups");
        }
        let srv = principal("srv", &["server_admin"]);
        assert!(as_principal(&admin, &srv, &AdminCmd::ShowBackup).expect("show").rows.is_empty(), "none has run");
        let kept = Kept::default();
        let started = audited_as(&admin, &srv, &backup, &kept).unwrap_or_else(|r| panic!("{}", r.message));
        assert_eq!(started.rows[0][1], Value::Str("started".into()));
        assert_eq!(started.rows[0][2], Value::Bool(false), "this store does not seal at rest");
        assert!(
            matches!(&started.rows[0][3], Value::Str(n) if n.contains("in the clear")),
            "the answer says the backup is in the clear: {:?}",
            started.rows[0][3]
        );
        assert!(
            kept.taken().iter().any(|e| matches!(
                e,
                AuditEvent::Privileged { op, target: Some(SchemaName(t)) } if op == "backup started, in the clear" && *t == dest
            )),
            "the start is a privileged record naming the directory and that it is in the clear"
        );
        let second = as_principal(&admin, &srv, &AdminCmd::BackupStore { to: root.join("other").to_string_lossy().into_owned() })
            .expect_err("one at a time");
        assert!(second.message.contains("is running"), "{}", second.message);
        let shown = as_principal(&admin, &srv, &AdminCmd::ShowBackup).expect("show");
        assert_eq!(shown.rows[0][1], Value::Str("running".into()));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        let ended = loop {
            let shown = as_principal(&admin, &srv, &AdminCmd::ShowBackup).expect("show");
            if shown.rows[0][1] != Value::Str("running".into()) || std::time::Instant::now() > deadline {
                break shown;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        };
        assert_eq!(ended.rows[0][1], Value::Str("finished".into()), "{:?}", ended.rows);
        assert!(matches!(ended.rows[0][5], Value::Int(n) if n >= 1), "segments: {:?}", ended.rows[0]);
        crate::paged_backup::verify_paged_backup(std::path::Path::new(&dest), None).expect("the backup verifies");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The backup schedule (ledger L-2377), a round at a time in its period's
    /// place, on a clock of the test's own: each round's backup is named for
    /// the moment the server's clock gives, and verifies. Keeping two, three
    /// rounds leave the newest two complete backups, the first deleted, and
    /// the incomplete one a stop left before them deleted too. Nothing in the
    /// directory the schedule did not name — a directory of another name, a
    /// file named as a backup — is touched. A round that finds a backup
    /// running is skipped and writes nothing. A round whose backup fails, or
    /// that finds no room for its copy and its reserve, deletes no backup and
    /// is counted; one cut short deletes the partial copy it made, and keeps
    /// a directory that was there before it began. A round on a clock set
    /// back below the backups there keeps its own backup, and the gauge a
    /// schedule seeds is never ahead of the clock. On unix, a backup's
    /// directories and files are readable by the server's user alone.
    #[test]
    fn a_scheduled_backup_runs_and_keeps_the_newest() {
        use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
        static NOW: AtomicU64 = AtomicU64::new(0);
        fn now() -> u64 {
            NOW.load(SeqCst)
        }
        // 2027-01-01T00:00:00Z, and an hour a round.
        const T0: u64 = 1_798_761_600_000;
        const HOUR: u64 = 3_600_000;
        NOW.store(T0, SeqCst);
        assert_eq!(scheduled_backup_name(T0), "engram-20270101T000000Z");
        assert_eq!(scheduled_backup_stamp("engram-20270101T000000Z"), Some(T0));
        for not_the_schedules in [
            "engram-latest",
            "engram-20270101T000000Z.old",
            "engram-2027-01-01T00:00:00Z",
            "engram-20271301T000000Z",
            "engram-20270101 000000Z",
            "backup-20270101T000000Z",
        ] {
            assert_eq!(scheduled_backup_stamp(not_the_schedules), None, "{not_the_schedules}");
        }

        let root = std::env::temp_dir().join(format!("engram-admin-schedule-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dir = root.join("store");
        std::fs::create_dir_all(&dir).expect("dir");
        let wal = engram_log::wal_path(&dir).expect("wal path");
        let (store, cache) = Store::open_paged_dir_with_wal(&dir, 8 << 20, &wal).expect("open");
        let px = engram_key::KeyPrefix {
            realm: Realm(1),
            namespace: Namespace(1),
            kind: engram_key::Kind::NODE,
            partition: engram_key::Partition(1),
        };
        for i in 0..2_000u64 {
            store
                .put(&px, &i.to_be_bytes(), engram_store::StoredValue::Plain(vec![(i % 251) as u8; 64]))
                .expect("put");
        }
        store.seal();
        let (_, below) = store.spill_sealed_into_reporting(&dir, &cache).expect("spill");
        if let Some(below) = below {
            store.checkpoint_wal(below).expect("checkpoint");
        }
        let (reg, cap) = catalogue();
        let admin = Administration::open(
            store.clone(),
            reg,
            cap,
            PolicySnapshot::new(),
            AdminOptions {
                request_window_ms: 60_000,
                clock: now,
                backup: Some(BackupSource {
                    paged_dir: dir.clone(),
                    read_bytes_per_sec: 0,
                    control: crate::control::Control::new(),
                }),
                ..AdminOptions::default()
            },
            Box::new(|_| {}),
        )
        .expect("open")
        .admin;
        // The rounds' records go on a real trail, as the system's.
        let (trail_dir, trail) = holding_trail("schedule");
        admin.set_trail(trail.clone());

        let backups = root.join("backups");
        // What the schedule did not make: a directory of the operator's, one
        // named almost as the schedule names its backups, and a file named
        // exactly so, older than any backup.
        let theirs = backups.join("kept-by-hand");
        std::fs::create_dir_all(&theirs).expect("dir");
        std::fs::write(theirs.join("notes"), b"not the schedule's").expect("write");
        std::fs::create_dir_all(backups.join("engram-latest")).expect("dir");
        let a_file = scheduled_backup_name(T0 - 2 * HOUR);
        std::fs::write(backups.join(&a_file), b"a file, not a backup").expect("write");
        // An incomplete backup a stop left before the first round's.
        let stopped = backups.join(scheduled_backup_name(T0 - HOUR));
        std::fs::create_dir_all(&stopped).expect("dir");
        std::fs::write(stopped.join(crate::paged_backup::INCOMPLETE), b"a backup is being written here\n").expect("write");

        // No reserve: the test's volume is whatever it is.
        let schedule = BackupSchedule {
            dir: backups.clone(),
            every: std::time::Duration::from_secs(3600),
            keep: 2,
            reserve_bytes: Some(0),
        };
        let names: Vec<String> = (0..3u64)
            .map(|i| {
                NOW.store(T0 + i * HOUR, SeqCst);
                assert_eq!(admin.scheduled_backup_round(&schedule), ScheduledRound::Finished, "round {i}");
                scheduled_backup_name(T0 + i * HOUR)
            })
            .collect();
        let listed = |p: &std::path::Path| -> BTreeSet<String> {
            std::fs::read_dir(p)
                .expect("the backups' directory")
                .filter_map(Result::ok)
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        };
        let want: BTreeSet<String> = [names[1].as_str(), names[2].as_str(), "kept-by-hand", "engram-latest", a_file.as_str()]
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        assert_eq!(
            listed(&backups),
            want,
            "the newest two complete backups are kept, the first and the stopped one deleted, and nothing the \
             schedule did not make is touched"
        );
        assert_eq!(std::fs::read(theirs.join("notes")).expect("kept"), b"not the schedule's");
        for n in &names[1..] {
            crate::paged_backup::verify_paged_backup(&backups.join(n), None).expect("a kept backup verifies");
        }
        assert_eq!(
            newest_complete_backup(&backups),
            Some(T0 + 2 * HOUR),
            "what a restarted schedule judges its first round by"
        );
        {
            let state = admin.backups.lock().unwrap_or_else(|e| e.into_inner());
            let (run, _, ended) = state.last.as_ref().expect("SHOW BACKUP reports the last round's backup");
            assert!(run.scheduled && run.to == backups.join(&names[2]).display().to_string(), "{run:?}");
            assert!(ended.is_ok(), "{ended:?}");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &std::path::Path| std::fs::metadata(p).expect("metadata").permissions().mode() & 0o777;
            let kept = backups.join(&names[2]);
            assert_eq!(mode(&kept), 0o700, "a backup's directory is the server's user's alone");
            assert_eq!(mode(&kept.join(crate::paged_backup::SEGMENTS)), 0o700, "so is its segments' directory");
            for file in [crate::paged_backup::MANIFEST, crate::paged_backup::WAL] {
                assert_eq!(mode(&kept.join(file)), 0o600, "{file} is the server's user's alone");
            }
            for seg in std::fs::read_dir(kept.join(crate::paged_backup::SEGMENTS)).expect("segments").flatten() {
                assert_eq!(mode(&seg.path()), 0o600, "{} is the server's user's alone", seg.path().display());
            }
        }

        // A round that finds a backup running is skipped, and writes nothing.
        admin.backups.lock().unwrap_or_else(|e| e.into_inner()).running = Some(BackupRun {
            to: root.join("by-statement").display().to_string(),
            started_ms: T0 + 3 * HOUR,
            sealed: false,
            scheduled: false,
        });
        NOW.store(T0 + 3 * HOUR + 1_000, SeqCst);
        assert_eq!(admin.scheduled_backup_round(&schedule), ScheduledRound::Skipped);
        assert_eq!(listed(&backups), want, "a skipped round makes no backup and deletes none");
        admin.backups.lock().unwrap_or_else(|e| e.into_inner()).running = None;

        // A round whose backup fails deletes no backup: its place is taken,
        // and was before the round began, so the backup is refused before it
        // writes and what holds the place is kept.
        NOW.store(T0 + 4 * HOUR, SeqCst);
        let taken = scheduled_backup_name(T0 + 4 * HOUR);
        std::fs::create_dir_all(backups.join(&taken)).expect("dir");
        std::fs::write(backups.join(&taken).join("in-the-way"), b"x").expect("write");
        let failures = crate::counters::BACKUPS_FAILED.load(SeqCst);
        let failed = admin.scheduled_backup_round(&schedule);
        assert!(matches!(failed, ScheduledRound::Failed(_)), "the backup's place was taken: {failed:?}");
        assert!(crate::counters::BACKUPS_FAILED.load(SeqCst) > failures, "the failure is counted");
        let mut and_taken = want.clone();
        and_taken.insert(taken);
        assert_eq!(listed(&backups), and_taken, "a failed round deletes no backup");

        // A round with no room for its copy and its reserve is not begun:
        // nothing written, and counted.
        NOW.store(T0 + 5 * HOUR, SeqCst);
        let no_room = BackupSchedule {
            reserve_bytes: Some(u64::MAX),
            ..schedule.clone()
        };
        let failures = crate::counters::BACKUPS_FAILED.load(SeqCst);
        let refused = admin.scheduled_backup_round(&no_room);
        assert!(
            matches!(&refused, ScheduledRound::Failed(why) if why.contains("reserve") && why.contains("not begun")),
            "{refused:?}"
        );
        assert!(crate::counters::BACKUPS_FAILED.load(SeqCst) > failures, "a round refused for room is counted");
        assert_eq!(listed(&backups), and_taken, "a round refused for room writes nothing");

        // A round on a clock set back names its backup below those there,
        // and keeping the newest two by name would delete it: it is kept,
        // with the two.
        NOW.store(T0 - 10 * HOUR, SeqCst);
        assert_eq!(admin.scheduled_backup_round(&schedule), ScheduledRound::Finished, "the round on a clock set back");
        let set_back = scheduled_backup_name(T0 - 10 * HOUR);
        crate::paged_backup::verify_paged_backup(&backups.join(&set_back), None).expect("the round's own backup is kept");
        let mut and_set_back = and_taken.clone();
        and_set_back.insert(set_back);
        assert_eq!(listed(&backups), and_set_back, "the round's own backup and the newest two are kept");
        // The gauge a schedule seeds as it starts is the newest complete
        // backup's moment, never later than the clock.
        assert_eq!(seeded_last_success(Some(T0 + 2 * HOUR), T0 - 10 * HOUR), Some((T0 - 10 * HOUR) / 1000));
        assert_eq!(seeded_last_success(Some(T0), T0 + HOUR), Some(T0 / 1000));
        assert_eq!(seeded_last_success(None, T0), None);

        // A round cut short — by a stop, here — leaves a partial copy marked
        // incomplete, and deletes it: its own. A directory that was there
        // before a round began is kept, though the round wrote into it.
        let stopping = crate::control::Control::new();
        stopping.stop();
        let (reg, cap) = catalogue();
        let halted = Administration::open(
            store.clone(),
            reg,
            cap,
            PolicySnapshot::new(),
            AdminOptions {
                request_window_ms: 60_000,
                clock: now,
                backup: Some(BackupSource {
                    paged_dir: dir.clone(),
                    read_bytes_per_sec: 0,
                    control: Arc::clone(&stopping),
                }),
                ..AdminOptions::default()
            },
            Box::new(|_| {}),
        )
        .expect("open again")
        .admin;
        NOW.store(T0 + 6 * HOUR, SeqCst);
        let cut_short = halted.scheduled_backup_round(&schedule);
        assert!(matches!(cut_short, ScheduledRound::Failed(_)), "a stop cuts the copy short: {cut_short:?}");
        assert_eq!(listed(&backups), and_set_back, "the round's own partial copy is deleted");
        NOW.store(T0 + 7 * HOUR, SeqCst);
        let there = scheduled_backup_name(T0 + 7 * HOUR);
        std::fs::create_dir_all(backups.join(&there)).expect("an empty directory, a backup's place");
        let cut_short = halted.scheduled_backup_round(&schedule);
        assert!(matches!(cut_short, ScheduledRound::Failed(_)), "a stop cuts the copy short: {cut_short:?}");
        assert!(
            backups.join(&there).join(crate::paged_backup::INCOMPLETE).is_file(),
            "a directory there before the round began is not the round's to delete"
        );

        trail.stop(std::time::Duration::from_secs(10));
        let _ = std::fs::remove_dir_all(&trail_dir);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A sink that keeps every record a statement made, and the realm each
    /// is filed under.
    #[derive(Default)]
    struct Kept(Mutex<Vec<(Realm, AuditEvent)>>);

    impl engram_bolt::AuditSink for Kept {
        fn record(
            &self,
            _: u64,
            realm: Realm,
            _: Option<&engram_authz::Principal>,
            event: AuditEvent,
        ) -> Result<Option<engram_bolt::AuditTicket>, engram_bolt::AuditRefused> {
            self.0.lock().unwrap_or_else(|e| e.into_inner()).push((realm, event));
            Ok(None)
        }

        fn record_durable(
            &self,
            _: u64,
            realm: Realm,
            _: Option<&engram_authz::Principal>,
            event: AuditEvent,
        ) -> Result<(), engram_bolt::AuditRefused> {
            self.0.lock().unwrap_or_else(|e| e.into_inner()).push((realm, event));
            Ok(())
        }
    }

    /// A CHANGE WHOSE CATALOGUE COMMIT FAILS IS FOLLOWED ON THE RECORD BY THAT
    /// FAILURE (L-2035). With the catalogue taking no write, a role's
    /// creation, a request to release a legal hold and a legal hold each put
    /// their change on the record, then fail at the commit: `change not made`
    /// follows, naming the statement and the failure's status code, as the
    /// trail's last record. With the catalogue taking writes again, each is
    /// made and nothing of the kind follows.
    #[test]
    fn a_change_whose_commit_fails_is_followed_on_the_record_by_that_failure() {
        let (dir, trail) = holding_trail("not-made");
        let store = sealed_store();
        let admin = open(&store).expect("open").admin;
        admin.set_trail(trail.clone());
        let sec = principal("sec", &["security_admin"]);
        as_principal(&admin, &sec, &AdminCmd::SetLegalHold { realm: 5 }).expect("realm 5 held");
        let cases = [
            statement("CREATE ROLE analyst"),
            AdminCmd::ReleaseLegalHold { realm: 5 },
            AdminCmd::SetLegalHold { realm: 4 },
        ];
        let not_made = |events: &[AuditEvent]| -> Vec<String> {
            events
                .iter()
                .filter_map(|e| match e {
                    AuditEvent::Privileged { op, target: Some(t) } if *op == CHANGE_NOT_MADE => Some(t.0.clone()),
                    _ => None,
                })
                .collect()
        };
        // From here on the catalogue takes no write.
        let declared = Arc::clone(&*admin.registry.load());
        admin.registry.store(Arc::new(NamespaceRegistry::new()));
        for cmd in &cases {
            let kept = Kept::default();
            let refused = audited_as(&admin, &sec, cmd, &kept).expect_err("the catalogue took no write");
            let events = kept.taken();
            let word = command_word(cmd);
            assert!(events.len() >= 2, "{word}: its change and its failure: {events:?}");
            assert!(is_change(&events[events.len() - 2]), "{word}: the change came first: {events:?}");
            assert_eq!(not_made(&events), vec![format!("{word}: {}", refused.code)], "{word}: {events:?}");
            assert!(
                matches!(events.last(), Some(AuditEvent::Privileged { op, .. }) if *op == CHANGE_NOT_MADE),
                "{word}: the failure is the trail's last record: {events:?}"
            );
        }
        admin.registry.store(declared);
        for cmd in &cases {
            let kept = Kept::default();
            audited_as(&admin, &sec, cmd, &kept).unwrap_or_else(|e| panic!("{}: {}", command_word(cmd), e.message));
            assert!(not_made(&kept.taken()).is_empty(), "{}: a change made", command_word(cmd));
        }
        trail.stop(std::time::Duration::from_secs(10));
        let _ = std::fs::remove_dir_all(&dir);
    }

    impl Kept {
        /// The events recorded since the last look, in order, without the
        /// realm each is filed under.
        fn taken(&self) -> Vec<AuditEvent> {
            std::mem::take(&mut *self.0.lock().unwrap_or_else(|e| e.into_inner()))
                .into_iter()
                .map(|(_, e)| e)
                .collect()
        }
    }

    /// A column statement names its graph in its text, any realm's. The
    /// work it does on that graph runs under the graph's administration
    /// view, whose keys are resolved first — made and unwrapped at the
    /// graph's tenant's key manager — so the session's right to the graph,
    /// and the graph's being served, are asked before that, never after: a
    /// tenant's administrator naming another tenant's graph is refused as
    /// forbidden and on the record as denied, and that tenant's key manager
    /// is not asked for anything, nor a key made for it — not even for a
    /// namespace this server does not serve. A key administrator who may
    /// manage the graph's columns is refused a graph the server does not
    /// serve before any key is made for it, and served one, its keys are
    /// had.
    #[test]
    fn a_column_statement_on_another_realms_graph_is_denied_before_its_keys_are_touched() {
        let store = sealed_store();
        let ring = Arc::clone(store.at_rest().expect("sealed").ring());
        let theirs = Arc::new(TheirKeyManager {
            inner: engram_crypto::LocalCustodian::new(vec![(1, [9u8; 32])], Arc::new(engram_crypto::SystemKeyRng::new())),
            asked: std::sync::atomic::AtomicUsize::new(0),
        });
        ring.bind_realm(Realm(8), Arc::clone(&theirs) as Arc<dyn engram_crypto::Custodian>);
        ring.provision(Realm(8), 1_000).expect("realm 8's key, at its own key manager");
        let admin = open(&store).expect("open").admin;
        let served = Arc::new(engram_graph::Graph::new(store.clone(), Realm(8), Namespace(1)));
        let resolver: Arc<engram_bolt::GraphResolver> = Arc::new(move |r: Realm, ns: Namespace| {
            if (r, ns) == (Realm(8), Namespace(1)) {
                Ok(Arc::clone(&served))
            } else {
                Err(engram_bolt::ResolveError::NotServed)
            }
        });
        admin.set_graphs(resolver);
        let asked = theirs.asked();
        let keyed = |ns: u32| ring.namespace_keyed(Realm(8), Namespace(ns)).expect("the key table answers");

        // Realm 7's administrator, naming realm 8's graph, and a namespace of
        // realm 8 nobody serves.
        let sink = Kept::default();
        let statements = [
            "CREATE COLUMN KEY k ON GRAPH 8/1",
            "CREATE COLUMN KEY k ON GRAPH 8/77",
            "ROTATE COLUMN KEY k ON GRAPH 8/1",
            "ROTATE COLUMN KEY k ON GRAPH 8/1 RESEAL",
            "DROP COLUMN KEY k ON GRAPH 8/1 CASCADE",
            "ALTER PROPERTY ssn ON GRAPH 8/1 ENCRYPT WITH KEY k",
            "ALTER PROPERTY ssn ON GRAPH 8/1 DECRYPT FORCE",
            "ALTER PROPERTY ssn ON GRAPH 8/1 AUDIT READS",
            "ALTER PROPERTY ssn ON GRAPH 8/1 NO AUDIT READS",
        ];
        for src in statements {
            let refused = audited_as(&admin, &tad(), &statement(src), &sink).expect_err(src);
            assert_eq!(refused.code, "Neo.ClientError.Security.Forbidden", "{src}: {}", refused.message);
        }
        assert_eq!(
            theirs.asked(),
            asked,
            "realm 8's key manager was asked for its keys by statements their session had no right to make"
        );
        assert!(!keyed(1) && !keyed(77), "a namespace key of realm 8 was made for a statement refused as forbidden");
        let records = sink.0.into_inner().unwrap_or_else(|e| e.into_inner());
        assert_eq!(records.len(), statements.len(), "one record for each refusal: {records:?}");
        assert!(
            records.iter().all(|(_, e)| matches!(e, AuditEvent::Denied { .. })),
            "each refusal is on the record as denied, and nothing else is: {records:?}"
        );

        // A key administrator may manage any graph's columns: a graph this
        // server does not serve is refused before a key is made for it.
        let kate = principal("kate", &["key_admin"]);
        let refused = as_principal(&admin, &kate, &statement("CREATE COLUMN KEY k ON GRAPH 8/77"))
            .expect_err("a column key for a graph this server does not serve");
        assert!(refused.message.contains("not declared on this server"), "{}", refused.message);
        assert_eq!(theirs.asked(), asked, "realm 8's key manager was asked for a graph this server does not serve");
        assert!(!keyed(77), "a namespace key was made for a namespace this server does not serve");
        // A served one: its keys are had, from realm 8's key manager.
        as_principal(&admin, &kate, &statement("CREATE COLUMN KEY k ON GRAPH 8/1")).unwrap_or_else(|r| panic!("{}", r.message));
        assert!(theirs.asked() > asked, "the column key was made with no word to realm 8's key manager");
    }

    // ─── One tenant's key manager holds up no other tenant ──────────────────

    /// A custodian whose next wrap runs a hook before it answers: a key
    /// manager slow to answer the making of one key, for a test to land
    /// another statement meanwhile. Its unwraps answer at once.
    struct SlowToWrap {
        key: Arc<dyn engram_crypto::Custodian>,
        stall: Mutex<Option<Stall>>,
    }

    /// What a [`SlowToWrap`] runs at a wrap: whether only a column key's
    /// wrap runs it, and the hook.
    type Stall = (bool, Box<dyn FnOnce() + Send>);

    impl SlowToWrap {
        fn over(key: Arc<dyn engram_crypto::Custodian>) -> Arc<SlowToWrap> {
            Arc::new(SlowToWrap {
                key,
                stall: Mutex::new(None),
            })
        }

        /// Run `stall` at the next wrap asked of this key.
        fn arm(&self, stall: impl FnOnce() + Send + 'static) {
            *self.stall.lock().unwrap_or_else(|e| e.into_inner()) = Some((false, Box::new(stall)));
        }

        /// Run `stall` at the next wrap of a column key asked of this key
        /// ([`engram_crypto::KeyId::is_column`]), passing over the wraps of
        /// the realm's and the namespace's own keys made before it.
        fn arm_for_a_column_key(&self, stall: impl FnOnce() + Send + 'static) {
            *self.stall.lock().unwrap_or_else(|e| e.into_inner()) = Some((true, Box::new(stall)));
        }
    }

    impl engram_crypto::Custodian for SlowToWrap {
        fn name(&self) -> &str {
            self.key.name()
        }
        fn root_epoch(&self) -> u32 {
            self.key.root_epoch()
        }
        fn wrap(
            &self,
            id: engram_crypto::KeyId,
            m: &engram_crypto::KeyMaterial,
        ) -> Result<engram_crypto::WrappedKey, engram_crypto::KeyError> {
            let stall = {
                let mut armed = self.stall.lock().unwrap_or_else(|e| e.into_inner());
                if armed.as_ref().is_some_and(|(columns_only, _)| !columns_only || id.is_column()) {
                    armed.take()
                } else {
                    None
                }
            };
            if let Some((_, stall)) = stall {
                stall();
            }
            self.key.wrap(id, m)
        }
        fn unwrap(
            &self,
            id: engram_crypto::KeyId,
            w: &engram_crypto::WrappedKey,
        ) -> Result<engram_crypto::KeyMaterial, engram_crypto::KeyError> {
            self.key.unwrap(id, w)
        }
    }

    /// An approval waiting on one tenant's key manager holds up no other
    /// tenant's approval (L-1710). Approvals ran one at a time on the whole
    /// server, from reading the request to removing it (remediation plan
    /// L5), so an approved `UNBIND REALM 7 KEYS` waiting on realm 7's key
    /// manager for its rewrap held up realm 8's `APPROVE REQUEST` until that
    /// key manager answered or timed out. They run one at a time for each
    /// realm a request acts in.
    #[test]
    fn an_approval_waiting_on_one_tenants_key_manager_holds_up_no_other_tenants_approval() {
        let store = sealed_store();
        let ring = Arc::clone(store.at_rest().expect("sealed").ring());
        for r in [7, 8] {
            ring.provision(Realm(r), 1_000).expect("the realm's key");
        }
        let acme = Arc::new(Stalling {
            key: customer("acme", 3),
            stall: Mutex::new(None),
        });
        ring.register(Arc::clone(&acme) as Arc<dyn engram_crypto::Custodian>);
        let (kate, omar, sue) = (
            principal("kate", &["key_admin"]),
            principal("omar", &["key_admin"]),
            principal("sue", &["key_admin"]),
        );
        let admin = declaring(&store, &[("acme", 7)]);
        let bind = AdminCmd::BindRealmKeys {
            realm: 7,
            custodian: "acme".into(),
        };
        as_principal(&admin, &kate, &bind).unwrap_or_else(|r| panic!("bound at once: {}", r.message));
        let unbind = requested(&as_principal(&admin, &kate, &AdminCmd::UnbindRealmKeys { realm: 7 }).expect("requested"));
        let destroy = requested(&as_principal(&admin, &kate, &AdminCmd::DestroyKeys { realm: 8 }).expect("requested"));
        let during: Arc<Mutex<Option<(String, RunningMeanwhile)>>> = Arc::default();
        let (by, seen) = (Arc::clone(&admin), Arc::clone(&during));
        acme.arm(move || {
            let approve = AdminCmd::ApproveRequest { id: destroy };
            let (answered, running) = meanwhile(&by, sue, approve, std::time::Duration::from_secs(10));
            *seen.lock().unwrap_or_else(|e| e.into_inner()) = Some((format!("{answered:?}"), running));
        });
        as_principal(&admin, &omar, &AdminCmd::ApproveRequest { id: unbind })
            .unwrap_or_else(|r| panic!("the unbind approved: {}", r.message));
        assert_eq!(ring.custodian_name(Realm(7)), "keystore", "the control: the approved unbind ran");
        let (answered, running) = during
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .expect("the unbind asked realm 7's key manager");
        let joined = running.join().expect("the approval's thread");
        assert_eq!(
            answered, "Ok(Ok(()))",
            "realm 8's APPROVE REQUEST waited on realm 7's key manager, or was refused: {joined:?}"
        );
        assert!(admin.policy().load().is_shredded(Realm(8)), "realm 8's approved DESTROY KEYS did not run");
    }

    /// A `DESTROY KEYS`, a `DROP NAMESPACE` or a `DROP REALM` carried out,
    /// whose row could not then be deleted, is settled by its approval after
    /// a restart, which no longer knows that it ran, without running it again
    /// (L-1707): what it destroyed is retired, and the start finished what
    /// it left. Run again, it destroyed nothing a second time, but put a
    /// second destruction of the keys on the record. On the record as
    /// carried out already. A `DROP REALM` that stopped after its shred,
    /// with the realm's declarations or column catalogue left, is finished by
    /// approving it again (`a_drop_realm_that_stopped_after_its_shred_is_
    /// finished_by_approving_its_request_again`).
    #[test]
    fn a_shred_that_ran_is_settled_by_its_approval_after_a_restart_and_destroys_nothing_again() {
        let store = sealed_store();
        let ring = Arc::clone(store.at_rest().expect("sealed").ring());
        for r in [7, 8, 9] {
            ring.provision(Realm(r), 1_000).expect("the realm's key");
        }
        ring.namespace_key(Realm(8), Namespace(2), 1_000).expect("namespace 2 of realm 8's key");
        let (kate, omar) = (principal("kate", &["key_admin"]), principal("omar", &["key_admin"]));
        for cmd in [
            AdminCmd::DestroyKeys { realm: 7 },
            AdminCmd::DropNamespace { ns: 2, realm: 8 },
            AdminCmd::DropRealm { realm: 9 },
        ] {
            let admin = open(&store).expect("open").admin;
            let id = requested(&as_principal(&admin, &kate, &cmd).expect("requested"));
            let approve = AdminCmd::ApproveRequest { id: id.clone() };
            let declared = the_catalogue_fails_once_carried_out(&admin);
            let listed = as_principal(&admin, &omar, &approve).expect_err("its row could not be deleted");
            admin.registry.store(declared);
            assert!(listed.message.contains("carried out"), "the control: {cmd:?} ran: {}", listed.message);
            drop(admin);
            let restarted = open(&store).expect("reopen").admin;
            let kept = Kept::default();
            let settled = audited_as(&restarted, &omar, &approve, &kept)
                .unwrap_or_else(|r| panic!("{cmd:?} approved after a restart: {}", r.message));
            assert_eq!(settled.rows[0][1], text("executed"), "{settled:?}");
            let recorded = kept.taken();
            assert!(
                recorded.iter().all(|e| !matches!(e, AuditEvent::Key { .. }))
                    && recorded.iter().any(
                        |e| matches!(e, AuditEvent::Privileged { op, .. } if op == "approved, carried out already")
                    )
                    && !recorded
                        .iter()
                        .any(|e| matches!(e, AuditEvent::Privileged { op, .. } if op.starts_with("approve "))),
                "{cmd:?}, in place, ran again: {recorded:?}"
            );
            assert!(keys(&store, Kind::ADMIN_REQUEST).is_empty(), "the request's row is still in the catalogue");
        }
    }

    /// A rotation of a realm's key during a `BIND REALM … KEYS` leaves the
    /// realm on its tenant's key after a restart (L-1708). The key ring read
    /// the realm's custodian — the server's own — before it wrapped the new
    /// generation and wrote its row, and the bind's move landed between the
    /// two: its rewrap listed the realm's keys before the row was there, so
    /// the realm's current generation stayed under the server's key. A
    /// restart binds each realm by its current generation's custodian, so
    /// the realm silently left its tenant's key, and the tenant's revocation
    /// no longer took it offline. The move waits for a key being made for
    /// the realm, and moves it with the rest.
    #[test]
    fn a_rotation_during_a_bind_leaves_the_realm_on_its_tenants_key_after_a_restart() {
        use engram_crypto::{KeyRing, KeyRingConfig, KeyTable, LocalCustodian, MemoryKeyTable, SystemKeyRng};
        let rng = Arc::new(SystemKeyRng::new());
        let table = Arc::new(MemoryKeyTable::new());
        let servers = SlowToWrap::over(Arc::new(LocalCustodian::new(vec![(1, [7u8; 32])], rng.clone())));
        let ring = Arc::new(KeyRing::new(
            Arc::clone(&servers) as Arc<dyn engram_crypto::Custodian>,
            Arc::clone(&table) as Arc<dyn KeyTable>,
            rng.clone(),
            KeyRingConfig::default(),
        ));
        let store = Store::with_at_rest(engram_store::AtRest::new(Arc::clone(&ring), Arc::new(|| 1_000)));
        ring.provision(Realm(7), 1_000).expect("realm 7's key");
        ring.register(customer("acme", 3));
        let kate = principal("kate", &["key_admin"]);
        let admin = declaring(&store, &[("acme", 7)]);
        let bound: Arc<Mutex<Option<(String, RunningMeanwhile)>>> = Arc::default();
        let (by, seen, k) = (Arc::clone(&admin), Arc::clone(&bound), kate.clone());
        servers.arm(move || {
            let bind = AdminCmd::BindRealmKeys {
                realm: 7,
                custodian: "acme".into(),
            };
            let (answered, running) = meanwhile(&by, k, bind, std::time::Duration::from_secs(2));
            *seen.lock().unwrap_or_else(|e| e.into_inner()) = Some((format!("{answered:?}"), running));
        });
        let rotated = as_principal(&admin, &kate, &AdminCmd::RotateKeys { realm: 7 })
            .unwrap_or_else(|r| panic!("rotated: {}", r.message));
        let (answered, running) = bound
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .expect("the rotation wrapped its new generation");
        assert_eq!(running.join().expect("the bind's thread"), Ok(()), "the BIND, which answered {answered}");
        assert_eq!(ring.custodian_name(Realm(7)), "bao:acme", "the control: the bind ran");

        // A restart binds the realm by its current generation's custodian.
        let again = KeyRing::new(
            Arc::new(LocalCustodian::new(vec![(1, [7u8; 32])], rng.clone())),
            table as Arc<dyn KeyTable>,
            rng,
            KeyRingConfig::default(),
        );
        again.register(customer("acme", 3));
        again.adopt_bindings().expect("the key table");
        assert_eq!(
            again.custodian_name(Realm(7)),
            "bao:acme",
            "a rotation during the BIND left realm 7 on the server's key after a restart ({:?}; the BIND answered \
             {answered} while the generation was made)",
            rotated.rows
        );
        assert!(answered.contains("Timeout"), "the BIND moved realm 7 while its new generation was made: {answered}");
    }

    /// A column key statement holds up no other tenant's administration while
    /// its realm's key manager makes the key (L-1709). `CREATE`, `ROTATE` and
    /// `ROTATE … RESEAL COLUMN KEY`, and the scheduled rotation, each made
    /// the new generation under the lock every catalogue change takes, and
    /// the making is a round trip to the tenant's key manager bounded only by
    /// its timeout: a slow or hung one held up every `GRANT`, `CREATE ROLE`,
    /// request and settlement on the server, as a change of a realm's keys
    /// did before. The key is made outside it, and what the statement checked
    /// is asked again where it commits. Each statement is held up at the
    /// making of its column key itself, not at the realm's or the
    /// namespace's own key that `CREATE` makes first.
    #[test]
    fn a_column_key_statement_holds_up_no_other_tenants_administration_while_its_key_manager_answers() {
        let store = sealed_store();
        let ring = Arc::clone(store.at_rest().expect("sealed").ring());
        let acme = SlowToWrap::over(customer("acme", 3));
        ring.bind_realm(Realm(7), Arc::clone(&acme) as Arc<dyn engram_crypto::Custodian>);
        let admin = serving_alone(&store);
        let sec = principal("sec", &["security_admin"]);
        // What another tenant's administrator was answered while each
        // statement waited on realm 7's key manager, and its thread.
        type Answered = (&'static str, String, RunningMeanwhile);
        let during: Arc<Mutex<Vec<Answered>>> = Arc::default();
        let stalled_under = |what: &'static str, role: &'static str| {
            let (admin, sec, seen) = (Arc::clone(&admin), sec.clone(), Arc::clone(&during));
            acme.arm_for_a_column_key(move || {
                let cmd = statement(&format!("CREATE ROLE {role} FOR REALM 8"));
                let (answered, running) = meanwhile(&admin, sec, cmd, std::time::Duration::from_secs(10));
                seen.lock().unwrap_or_else(|e| e.into_inner()).push((what, format!("{answered:?}"), running));
            });
        };
        stalled_under("CREATE COLUMN KEY", "r1");
        by_tad(&admin, "CREATE COLUMN KEY hr ON GRAPH 7/1");
        stalled_under("ROTATE COLUMN KEY", "r2");
        by_tad(&admin, "ROTATE COLUMN KEY hr ON GRAPH 7/1");
        stalled_under("ROTATE COLUMN KEY … RESEAL", "r3");
        by_tad(&admin, RESEAL);
        stalled_under("the scheduled rotation", "r4");
        let rotated = admin.rotate_column_keys_due(10_000_000, 1_000, None, &|| false);
        assert!(
            !rotated.is_empty() && rotated.iter().all(Result::is_ok),
            "the control: hr was rotated on its schedule: {rotated:?}"
        );
        let during: Vec<(&str, String)> = std::mem::take(&mut *during.lock().unwrap_or_else(|e| e.into_inner()))
            .into_iter()
            .map(|(what, answered, running)| {
                let _ = running.join();
                (what, answered)
            })
            .collect();
        assert_eq!(during.len(), 4, "a column key statement asked realm 7's key manager to make nothing: {during:?}");
        for (what, answered) in &during {
            assert_eq!(
                answered, "Ok(Ok(()))",
                "another tenant's CREATE ROLE waited on realm 7's key manager while a {what} made its key, or was \
                 refused"
            );
        }
        assert_eq!(hr_generations(&admin).len(), 2, "the control: hr resealed, then rotated once more");
    }

    /// A key table in memory whose next settlement of the record that a
    /// column generation was made for a data directory
    /// ([`engram_crypto::KeyTable::settle_made_for`]) runs a hook before it
    /// is written: a key table slow to take a durable change — a table frame
    /// and a ledger frame, each synced, the witness written whole, and under
    /// OpenBao its anchor's check-and-set.
    struct SlowToSettle {
        inner: engram_crypto::MemoryKeyTable,
        stall: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    }

    impl engram_crypto::KeyTable for SlowToSettle {
        fn get(&self, id: engram_crypto::KeyId) -> Result<Option<engram_crypto::KeyRow>, engram_crypto::KeyError> {
            self.inner.get(id)
        }
        fn put(&self, id: engram_crypto::KeyId, row: engram_crypto::KeyRow) -> Result<(), engram_crypto::KeyError> {
            self.inner.put(id, row)
        }
        fn put_new(&self, id: engram_crypto::KeyId, row: engram_crypto::KeyRow) -> Result<bool, engram_crypto::KeyError> {
            self.inner.put_new(id, row)
        }
        fn put_new_made_for(
            &self,
            id: engram_crypto::KeyId,
            row: engram_crypto::KeyRow,
            dir: &str,
        ) -> Result<bool, engram_crypto::KeyError> {
            self.inner.put_new_made_for(id, row, dir)
        }
        fn settle_made_for(&self, ids: &[engram_crypto::KeyId]) -> Result<(), engram_crypto::KeyError> {
            let stall = self.stall.lock().unwrap_or_else(|e| e.into_inner()).take();
            if let Some(stall) = stall {
                stall();
            }
            self.inner.settle_made_for(ids)
        }
        fn made_for(&self, dir: &str) -> Result<Vec<engram_crypto::KeyId>, engram_crypto::KeyError> {
            self.inner.made_for(dir)
        }
        fn begin_shred(&self, realm: Realm, record: engram_crypto::ShredRecord) -> Result<(), engram_crypto::KeyError> {
            self.inner.begin_shred(realm, record)
        }
        fn finish_shred(&self, realm: Realm) -> Result<(), engram_crypto::KeyError> {
            self.inner.finish_shred(realm)
        }
        fn shreds(&self) -> Result<BTreeMap<Realm, engram_crypto::ShredRecord>, engram_crypto::KeyError> {
            self.inner.shreds()
        }
        fn begin_destroy(&self, ids: &[engram_crypto::KeyId], at_ms: u64) -> Result<(), engram_crypto::KeyError> {
            self.inner.begin_destroy(ids, at_ms)
        }
        fn pending_destroys(&self) -> Result<Vec<engram_crypto::KeyId>, engram_crypto::KeyError> {
            self.inner.pending_destroys()
        }
        fn doomed(&self, id: engram_crypto::KeyId) -> Result<bool, engram_crypto::KeyError> {
            self.inner.doomed(id)
        }
        fn epochs(&self, realm: Realm) -> Result<Vec<engram_crypto::KeyEpoch>, engram_crypto::KeyError> {
            self.inner.epochs(realm)
        }
        fn keys(&self, realm: Realm) -> Result<Vec<engram_crypto::KeyId>, engram_crypto::KeyError> {
            self.inner.keys(realm)
        }
        fn realms(&self) -> Result<Vec<Realm>, engram_crypto::KeyError> {
            self.inner.realms()
        }
        fn reserve_streams(&self, id: engram_crypto::KeyId, n: u32) -> Result<std::ops::Range<u32>, engram_crypto::KeyError> {
            self.inner.reserve_streams(id, n)
        }
        fn record_sealed_directory(&self, dir: &str) -> Result<(), engram_crypto::KeyError> {
            self.inner.record_sealed_directory(dir)
        }
        fn sealed_directories(&self) -> Result<BTreeSet<String>, engram_crypto::KeyError> {
            self.inner.sealed_directories()
        }
        fn record_opt_in(&self, dir: &str) -> Result<(), engram_crypto::KeyError> {
            self.inner.record_opt_in(dir)
        }
        fn opt_ins(&self) -> Result<BTreeSet<String>, engram_crypto::KeyError> {
            self.inner.opt_ins()
        }
    }

    /// A column key statement settles the record that its directory made
    /// its key's generation with administration's lock let go (L-1795,
    /// against L-1709). The settlement is a durable key-table change, and
    /// `CREATE`, `ROTATE` and `ROTATE … RESEAL COLUMN KEY` and the scheduled
    /// rotation each made it under the lock every catalogue change takes, so
    /// a key table slow to take it held up every other tenant's `GRANT`,
    /// `CREATE ROLE`, request and settlement. Each settles it after letting
    /// the lock go, still holding its realm's column statements, which
    /// orders the settlement against a start's sweep of the records.
    #[test]
    fn a_column_key_statement_settles_its_keys_record_holding_up_no_other_tenants_administration() {
        use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
        const HERE: &str = "/srv/engram/data";
        let rng = Arc::new(SystemKeyRng::new());
        let table = Arc::new(SlowToSettle {
            inner: MemoryKeyTable::new(),
            stall: Mutex::new(None),
        });
        let ring = Arc::new(KeyRing::new(
            Arc::new(LocalCustodian::new(vec![(1, [7u8; 32])], rng.clone())),
            Arc::clone(&table) as Arc<dyn engram_crypto::KeyTable>,
            rng,
            KeyRingConfig::default(),
        ));
        let store = Store::with_at_rest(engram_store::AtRest::new(Arc::clone(&ring), Arc::new(|| 1_000)));
        let admin = serving_alone_in(&store, Some(HERE));
        let sec = principal("sec", &["security_admin"]);
        // What another tenant's administrator was answered while each
        // statement's settlement waited on the key table, and its thread.
        type Answered = (&'static str, String, RunningMeanwhile);
        let during: Arc<Mutex<Vec<Answered>>> = Arc::default();
        let stalled_under = |what: &'static str, role: &'static str| {
            let (admin, sec, seen) = (Arc::clone(&admin), sec.clone(), Arc::clone(&during));
            *table.stall.lock().unwrap_or_else(|e| e.into_inner()) = Some(Box::new(move || {
                let cmd = statement(&format!("CREATE ROLE {role} FOR REALM 8"));
                let (answered, running) = meanwhile(&admin, sec, cmd, std::time::Duration::from_secs(5));
                seen.lock().unwrap_or_else(|e| e.into_inner()).push((what, format!("{answered:?}"), running));
            }));
        };
        stalled_under("CREATE COLUMN KEY", "r1");
        by_tad(&admin, "CREATE COLUMN KEY hr ON GRAPH 7/1");
        stalled_under("ROTATE COLUMN KEY", "r2");
        by_tad(&admin, "ROTATE COLUMN KEY hr ON GRAPH 7/1");
        stalled_under("ROTATE COLUMN KEY … RESEAL", "r3");
        by_tad(&admin, RESEAL);
        stalled_under("the scheduled rotation", "r4");
        let rotated = admin.rotate_column_keys_due(10_000_000, 1_000, None, &|| false);
        assert!(
            !rotated.is_empty() && rotated.iter().all(Result::is_ok),
            "the control: hr was rotated on its schedule: {rotated:?}"
        );
        let during: Vec<(&str, String)> = std::mem::take(&mut *during.lock().unwrap_or_else(|e| e.into_inner()))
            .into_iter()
            .map(|(what, answered, running)| {
                let _ = running.join();
                (what, answered)
            })
            .collect();
        assert_eq!(during.len(), 4, "a column key statement settled no record of its key: {during:?}");
        for (what, answered) in &during {
            assert_eq!(
                answered, "Ok(Ok(()))",
                "another tenant's CREATE ROLE waited on the key table while a {what} settled its key's record, or was \
                 refused"
            );
        }
        assert_eq!(ring.column_keys_made_for(HERE), Ok(Vec::new()), "the control: each statement settled its record");
        assert_eq!(hr_generations(&admin).len(), 2, "the control: hr resealed, then rotated once more");
    }

    /// The reseal a restored key table shut, begun again under a fresh
    /// generation by its own statement (`restart_shut_reseal`), makes that
    /// generation with administration's lock let go, and settles the record
    /// that its directory made it with the lock let go too, holding up no
    /// other tenant's administration while realm 7's key manager answers or
    /// the key table takes the settlement (L-1709, L-1795; L-1896). The two
    /// tests of the other column statements skip this one, which needs a
    /// reseal recorded whose generation a restore closed: here an approved
    /// reseal stopped between its batches, the key table put back, and the
    /// statement run again in the data directory it was recorded for.
    #[test]
    fn the_reseal_a_restore_shut_begins_again_holding_up_no_other_tenants_administration() {
        const HERE: &str = "/srv/engram/data";
        const N: i64 = 100;
        const BEGUN_AGAIN: &str = "admin.reseals begun again under a fresh generation after a restore shut theirs";
        let rng = Arc::new(engram_crypto::SystemKeyRng::new());
        let servers = SlowToWrap::over(Arc::new(engram_crypto::LocalCustodian::new(vec![(1, [7u8; 32])], rng)));
        let (store, table) = restorable_store_under(Arc::clone(&servers) as Arc<dyn engram_crypto::Custodian>);
        let ring = Arc::clone(store.at_rest().expect("sealed").ring());
        let in_here = |n: i64| {
            let (reg, cap) = catalogue();
            let options = AdminOptions {
                request_window_ms: 60_000,
                clock: tests_boot,
                directory: Some(HERE.into()),
                ..AdminOptions::default()
            };
            let admin = Administration::open(store.clone(), reg, cap, PolicySnapshot::new(), options, Box::new(|_| {}))
                .expect("open")
                .admin;
            serving_over(admin, &store, n)
        };
        let (admin, _graph) = in_here(N);
        let old = salary_under_hr(&admin, false);
        let id = reseal_asked(&admin);
        let crashed = engram_observe::with_crash_at("columns.between_resealed_rows", || approved_by_omar(&admin, &id));
        assert!(crashed.is_err(), "the fixture: the crash point fired: {:?}", crashed.map(|r| r.map(|q| q.rows).map_err(|e| e.message)));
        drop(admin);
        // The key table put back from a copy taken after the reseal began,
        // which closes the reseal's generation, and the next start.
        table.restore();
        ring.settle_restore(2_000).expect("the restore settled");
        let (admin, graph) = in_here(0);
        graph.set_columns(catalog_for(&admin.policy().load(), Realm(7), Namespace(1))).expect("columns");
        let shut = hr_generations(&admin);
        assert_eq!((shut.len(), shut[0]), (2, old), "the fixture: the reseal is recorded: {shut:?}");
        assert_eq!(ring.column_keys_made_for(HERE), Ok(Vec::new()), "the fixture: the reseal's own record is settled");

        // What another tenant's administrator was answered while the
        // statement waited on realm 7's key manager, and on the key table,
        // and its thread.
        type Answered = (&'static str, String, RunningMeanwhile);
        let during: Arc<Mutex<Vec<Answered>>> = Arc::default();
        let sec = principal("sec", &["security_admin"]);
        let stalled_at = |what: &'static str, role: &'static str| {
            let (admin, sec, seen) = (Arc::clone(&admin), sec.clone(), Arc::clone(&during));
            move || {
                let cmd = statement(&format!("CREATE ROLE {role} FOR REALM 8"));
                let (answered, running) = meanwhile(&admin, sec, cmd, std::time::Duration::from_secs(10));
                seen.lock().unwrap_or_else(|e| e.into_inner()).push((what, format!("{answered:?}"), running));
            }
        };
        servers.arm_for_a_column_key(stalled_at("its fresh generation's making", "r1"));
        *table.settling.lock().unwrap_or_else(|e| e.into_inner()) = Some(Box::new(stalled_at("its record's settling", "r2")));
        let ((), trace) = engram_observe::with_trace(|| {
            by_tad(&admin, RESEAL);
        });
        assert_eq!(
            trace.counters().get(BEGUN_AGAIN).copied(),
            Some(1),
            "the fixture: the statement did not begin the shut reseal again"
        );
        let during: Vec<(&str, String)> = std::mem::take(&mut *during.lock().unwrap_or_else(|e| e.into_inner()))
            .into_iter()
            .map(|(what, answered, running)| {
                let _ = running.join();
                (what, answered)
            })
            .collect();
        assert_eq!(
            during.iter().map(|(what, _)| *what).collect::<Vec<_>>(),
            vec!["its fresh generation's making", "its record's settling"],
            "the reseal begun again neither made a generation nor settled its record: {during:?}"
        );
        for (what, answered) in &during {
            assert_eq!(
                answered, "Ok(Ok(()))",
                "another tenant's CREATE ROLE waited on {what} while the reseal a restore shut began again, or was refused"
            );
        }
        assert_eq!(ring.column_keys_made_for(HERE), Ok(Vec::new()), "the fresh generation's record was not settled");
        let fresh = hr_generations(&admin);
        assert!(
            fresh.len() == 1 && !shut.contains(&fresh[0]),
            "the key keeps a fresh generation alone: {fresh:?} (shut {shut:?})"
        );
        assert!(destroyed(&store, old) && destroyed(&store, shut[1]), "the old and the shut generations are destroyed");
        read_as(&graph, &[], &[], "CREATE (:P {name: 'late', salary: 'salarymarker-late'})").expect("the column seals again");
    }
}
