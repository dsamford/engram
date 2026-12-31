//! The server's authentication (security milestone §4.2–§4.3): the
//! authenticator chain, the policy snapshot and the session security each
//! Bolt session is given, built from the configuration file.
//!
//! Until the catalogue's DDL lands (step 10), the policy — roles, grants,
//! subject bindings — is the configuration's `[auth]` section, compiled at
//! boot; a policy that does not compile refuses the boot.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use engram_authz::authn::SourcesChange;
use engram_authz::{
    CertBinding, CertMatch, CertificateAuthenticator, ChainAuthenticator, LocalAccount,
    LocalAuthenticator, Lockout, LoginThrottle, Principal, SYSTEM_REALM, ThrottleConfig,
};
use engram_bolt::{
    AuditRefused, AuditShare, AuditSink, AuditTicket, BookmarkKey, BookmarkKeys, Charge, SessionSecurity,
};
use engram_bolt::BookmarkKeyError;
use engram_crypto::{BookmarkCipher, Dek, KeyEpoch, KeyError, KeyId, KeyRing, STABLE_EPOCH, SystemKeyRng, is_column_epoch};
use engram_cypher::escape_for_log;
use engram_key::{Namespace, Realm};

use crate::config::{CertMatchSetting, SecurityConfig};

/// The key-ring realm the bookmark key lives under — the server's own, never
/// a tenant's.
pub const BOOKMARK_KEY_REALM: Realm = Realm(0xFFFF_FFFD);

/// The bookmark key's generations, from the key ring. The realm is rotated
/// like any other — on the schedule, or by `ROTATE KEYS` — and bookmarks
/// follow: every session seals under the new generation from its next
/// bookmark, and every live generation keeps opening what it sealed. Each
/// generation's cipher is derived once and kept until the ring's keys
/// change, so a destroyed generation stops opening at once.
///
/// The cache's lock is held to look up and to insert, never to resolve a
/// key: a key that is not resident is the custodian's to unwrap — with a
/// remote key manager a round trip, and in an outage one that waits out its
/// timeout. Resolved under the lock, one BEGIN whose bookmark named an
/// evicted generation (any tenant can relabel its own) held every session's
/// next bookmark for as long as the custodian took.
///
/// Nor is a remote key manager asked at all where a bookmark is opened
/// (remediation plan M26, the H6 follow-up): that is the presenting
/// session's engine worker, inside its BEGIN, and an unwrap there held the
/// worker — and every session queued behind it — for the custodian's
/// timeout. So the bookmark realm is kept resident in the ring
/// ([`KeyRing::keep_resident`]): every live generation is unwrapped at boot
/// (remote realms are resolved then) or on its first use, and is never
/// evicted to make room for another realm's key. A generation the ring
/// holds no copy of all the same is refused at once, rather than fetched on
/// the worker ([`engram_crypto::hold_remote_unwraps`]) — as unavailable, not
/// as unknown: the bookmark naming it may well be this server's
/// ([`BookmarkKeyError`]).
struct RingBookmarks {
    ring: Arc<KeyRing>,
    cache: Mutex<RingCache>,
}

#[derive(Default)]
struct RingCache {
    /// The ring's key-change count this cache was filled at.
    stamp: Option<u64>,
    current: Option<Arc<BookmarkCipher>>,
    generations: BTreeMap<KeyEpoch, Arc<BookmarkCipher>>,
}

impl RingBookmarks {
    /// The cache, emptied first if it was filled before the ring's keys
    /// changed at `stamp`. A caller that read an older stamp than the cache's
    /// finds it as it is: a cache is never emptied backwards.
    fn cache_at(&self, stamp: u64) -> std::sync::MutexGuard<'_, RingCache> {
        let mut c = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if c.stamp.is_none_or(|filled| filled < stamp) {
            *c = RingCache {
                stamp: Some(stamp),
                ..RingCache::default()
            };
        }
        c
    }

    /// Generation `epoch`, resolved with the lock released and kept only
    /// if the ring's keys still stand at `stamp`, read before the key was: a
    /// change since may have destroyed it.
    fn generation_at(&self, stamp: u64, epoch: KeyEpoch) -> Result<Arc<BookmarkCipher>, BookmarkKeyError> {
        // Only a data generation seals bookmarks: an epoch read off a
        // client's bookmark never reaches a stable or a column key.
        if epoch == STABLE_EPOCH || is_column_epoch(epoch) {
            return Err(BookmarkKeyError::Unknown);
        }
        if let Some(cached) = self.cache_at(stamp).generations.get(&epoch).cloned() {
            return Ok(cached);
        }
        // On a session's worker: a generation a remote key manager would have
        // to unwrap is refused, never waited for — as transient, like a key
        // whose custodian did not answer: the generation is live, and the
        // bookmark naming it may well be this server's. Whatever else the
        // ring says — no such generation, or one destroyed — the bookmark is
        // not one this server can have issued.
        let id = KeyId::new(BOOKMARK_KEY_REALM, epoch);
        let dek = {
            let _worker = engram_crypto::hold_remote_unwraps();
            self.ring.key(id).map_err(|e| match e {
                KeyError::Pending(_) | KeyError::Unavailable { .. } => BookmarkKeyError::Unavailable {
                    key: id,
                    cause: e.to_string(),
                },
                _ => BookmarkKeyError::Unknown,
            })?
        };
        let g = Arc::new(BookmarkCipher::new(&dek));
        let mut c = self.cache_at(stamp);
        if c.stamp == Some(stamp) {
            c.generations.entry(epoch).or_insert_with(|| Arc::clone(&g));
        }
        Ok(g)
    }
}

impl BookmarkKeys for RingBookmarks {
    fn stamp(&self) -> u64 {
        self.ring.key_changes()
    }

    fn current(&self) -> Option<Arc<BookmarkCipher>> {
        let stamp = self.ring.key_changes();
        let cached = self.cache_at(stamp).current.clone();
        if cached.is_some() {
            return cached;
        }
        // Read from the key table with the lock released, as a key is.
        let epoch = self.ring.current_epoch(BOOKMARK_KEY_REALM).ok()?;
        let g = self.generation_at(stamp, epoch).ok()?;
        let mut c = self.cache_at(stamp);
        if c.stamp == Some(stamp) {
            c.current = Some(Arc::clone(&g));
        }
        Some(g)
    }

    fn generation(&self, epoch: KeyEpoch) -> Result<Arc<BookmarkCipher>, BookmarkKeyError> {
        self.generation_at(self.ring.key_changes(), epoch)
    }
}

/// How long an administrative statement waits for its record to reach the
/// disk before it is refused: the bound a held reply waits for its own.
const ADMIN_RECORD_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// A session's connection as its records name it: none for a record made on none.
fn on_record(connection: u64) -> Option<u64> {
    (connection != engram_bolt::NO_CONNECTION).then_some(connection)
}

/// The audit trail, as a session's sink.
pub(crate) struct TrailSink(pub(crate) Option<crate::audit::AuditHandle>);

impl AuditSink for TrailSink {
    /// Filed under `realm`, the realm the act was in: never the first of the
    /// principal's realms, which for a principal of several mis-filed what it
    /// did in the others (remediation plan M32). The actor's pseudonym is
    /// that realm's too when the principal belongs to it, and the system
    /// realm's when it does not — a server administrator's, or a refused
    /// attempt on another tenant's realm. Every realm a subject is
    /// pseudonymised in is an entry the trail keeps for good, and a
    /// statement may name any realm, refused or not: keyed on the
    /// realm named, a principal with no right at all grew the table by one
    /// entry for every realm it named.
    fn record(
        &self,
        connection: u64,
        realm: Realm,
        actor: Option<&Principal>,
        event: engram_audit::AuditEvent,
    ) -> Result<Option<AuditTicket>, AuditRefused> {
        self.record_charged(connection, realm, actor, Charge::once(share_of(realm, actor)), event)
    }

    /// Charged to the share the session names (remediation plan M28) — its
    /// own, never the realm the record is filed under — and, for a refusal
    /// that repeats, counted with its repetitions: `Ok(None)` when it was.
    fn record_charged(
        &self,
        connection: u64,
        realm: Realm,
        actor: Option<&Principal>,
        charge: Charge<'_>,
        event: engram_audit::AuditEvent,
    ) -> Result<Option<AuditTicket>, AuditRefused> {
        let Some(h) = self.0.as_ref() else {
            return Ok(None);
        };
        let pseudonymised = |p: &Principal| if p.realms().contains(&realm) { realm } else { SYSTEM_REALM };
        // A principal of tenants acting outside them — an administrator
        // bound to no graph, a login refused the graph it named — is counted
        // against its tenant from its login, and pseudonymised in the system
        // realm, which says nothing of a tenant: the trail is told which
        // tenants count it, and keeps them beside its entry there, so a
        // restart counts it against them still (L-1615).
        if let Some(p) = actor.filter(|p| !p.realms().is_empty() && !p.realms().contains(&realm)) {
            h.acting_outside(p.realms(), p.issuer(), p.subject());
        }
        h.ticketed_charged(
            charge,
            realm,
            actor.map(|p| (pseudonymised(p), p.issuer(), p.subject())),
            on_record(connection),
            event,
        )
        .map_err(|_| AuditRefused)
    }

    /// Charged to `share` and stamped `at_ms` (ledger L-2134): dropped, and
    /// counted, where the share has no room.
    fn record_lazy(&self, connection: u64, realm: Realm, share: AuditShare, at_ms: u64, event: engram_audit::AuditEvent) {
        if let Some(h) = self.0.as_ref() {
            h.lazy_charged_at(share, realm, Some(connection), event, at_ms);
        }
    }

    /// Taken as a ticketed record is — refused at once by a full trail, so a
    /// worker is never parked on the queue — then waited on until it is
    /// fsynced, for [`ADMIN_RECORD_WAIT`] at most (remediation plan M29).
    fn record_durable(
        &self,
        connection: u64,
        realm: Realm,
        actor: Option<&Principal>,
        event: engram_audit::AuditEvent,
    ) -> Result<(), AuditRefused> {
        self.record_durable_charged(connection, realm, actor, share_of(realm, actor), event)
    }

    fn record_durable_charged(
        &self,
        connection: u64,
        realm: Realm,
        actor: Option<&Principal>,
        share: AuditShare,
        event: engram_audit::AuditEvent,
    ) -> Result<(), AuditRefused> {
        let Some(h) = self.0.as_ref() else {
            return Ok(());
        };
        // Named on the server's log, should the trail refuse it.
        let what = crate::audit::described(&event);
        let ticket = self
            .record_charged(connection, realm, actor, Charge::once(share), event)?
            .ok_or(AuditRefused)?;
        h.await_durable(ticket, crate::audit::trail_wait(ADMIN_RECORD_WAIT), &what)
            .map(|_| ())
            .map_err(|_| AuditRefused)
    }

    fn available(&self) -> bool {
        self.0.as_ref().is_none_or(|h| h.available())
    }

    fn available_to(&self, share: AuditShare) -> bool {
        self.0.as_ref().is_none_or(|h| h.available_to(share))
    }

    /// The trail's subject table, held to `[audit] subjects_per_tenant`
    /// identities in each tenant's realm (L-962).
    fn admits(&self, realm: Realm, issuer: &str, subject: &str) -> Result<(), engram_audit::SubjectsAtLimit> {
        self.0.as_ref().map_or(Ok(()), |h| h.admit_subject(realm, issuer, subject))
    }
}

/// The share a record made without one named takes: the realm it is filed
/// under when it has an actor, and when it has none the unauthenticated
/// share of a source no one named. Every record a session makes names its
/// share; this is for any other caller of [`AuditSink::record`].
fn share_of(realm: Realm, actor: Option<&Principal>) -> AuditShare {
    match actor {
        Some(_) => AuditShare::Realm(realm),
        None => AuditShare::unauthenticated("unknown"),
    }
}

/// The key bookmarks are sealed under. With a keystore it is held by the key
/// ring and outlives the process, so a driver's bookmark still opens after a
/// restart, and after a rotation; without one it is minted per process, and
/// a bookmark from before a restart is refused as unknown.
fn bookmark_key(ring: Option<&Arc<KeyRing>>) -> Result<BookmarkKey, String> {
    match ring {
        Some(r) => {
            // Its generations stay resident: a bookmark is opened on the
            // presenting session's worker, which never waits on a custodian.
            r.keep_resident(BOOKMARK_KEY_REALM);
            let id = r
                .provision(BOOKMARK_KEY_REALM, crate::unix_ms())
                .map_err(|e| format!("the bookmark key: {e}"))?;
            // Resolved now, so a keystore that cannot produce the key refuses
            // the boot rather than every later bookmark — and, under a remote
            // key manager, every live generation with it, kept from here on.
            r.key(id).map_err(|e| format!("the bookmark key: {e}"))?;
            drop(
                r.resolve(BOOKMARK_KEY_REALM, &[], crate::unix_ms())
                    .map_err(|e| format!("the bookmark key: {e}"))?,
            );
            Ok(BookmarkKey::over(Arc::new(RingBookmarks {
                ring: Arc::clone(r),
                cache: Mutex::new(RingCache::default()),
            })))
        }
        None => {
            let dek = Dek::generate(
                KeyId::new(BOOKMARK_KEY_REALM, KeyEpoch(1)),
                &SystemKeyRng::new(),
            )
            .map_err(|_| "the bookmark key: the key generator is unavailable".to_string())?;
            Ok(BookmarkKey::new(&dek))
        }
    }
}

/// The policy `live` publishes, as the sessions read it: lent to each
/// statement's boundary where it is published ([`Published`]).
fn published_policy(live: Arc<arc_swap::ArcSwap<engram_authz::PolicySnapshot>>) -> Arc<dyn engram_bolt::PolicySource> {
    Arc::new(Published(live))
}

/// The catalogue's published policy, as every session's statement boundary
/// reads it. A read borrows the snapshot through `arc-swap`'s guard, which
/// notes the borrow in a slot of the reading thread's own and takes no count
/// of the snapshot, unless every slot of the thread's is taken or a publish
/// meets the borrow: a clone of its `Arc` (`load_full`) at every boundary was
/// a count every session's statements wrote (ledger L-1760). A boundary
/// reads the policy published now, as before.
struct Published(Arc<arc_swap::ArcSwap<engram_authz::PolicySnapshot>>);

impl engram_bolt::PolicySource for Published {
    fn read(&self, read: &mut dyn FnMut(&engram_authz::PolicySnapshot)) {
        read(&self.0.load())
    }

    fn snapshot(&self) -> Arc<engram_authz::PolicySnapshot> {
        self.0.load_full()
    }
}

/// What administration hands the sessions: the effective policy it keeps,
/// the executor, and the bootstrap token if one was minted.
pub struct Administered {
    /// The effective policy — the configuration's with the catalogue applied.
    pub policy: Arc<arc_swap::ArcSwap<engram_authz::PolicySnapshot>>,
    /// The executor of administrative statements.
    pub admin: Arc<dyn engram_bolt::AdminExecutor>,
    /// The bootstrap token's authenticator, consulted before every other.
    pub bootstrap: Option<Arc<engram_authz::BootstrapAuthenticator>>,
}

/// Where a bootstrap token is delivered: where `[auth] bootstrap_token_file`
/// names, for a configuration whose own directory the server may not write;
/// otherwise beside the configuration file, named after it (`engram.toml` →
/// `engram.bootstrap-token`), or — with no configuration file — in the keys
/// directory generated beside the data directory. `None` when the server has
/// none of them.
pub fn bootstrap_token_file(sec: &SecurityConfig) -> Option<std::path::PathBuf> {
    if let Some(named) = &sec.auth.bootstrap_token_file {
        return Some(named.clone());
    }
    if let Some(conf) = &sec.source {
        let stem = conf
            .file_stem()
            .map_or_else(|| "engram".into(), |s| s.to_string_lossy().into_owned());
        return Some(conf.with_file_name(format!("{stem}.bootstrap-token")));
    }
    let data = sec.data_dir.as_ref()?;
    let keys = crate::at_rest::default_keys(data).keystore;
    Some(keys.with_file_name("bootstrap-token"))
}

/// The file in the data directory a server keeps its local accounts' known
/// addresses in (the owner's decision of 2026-10-17, item 64): for each
/// account, the addresses it logged on from most recently, at most
/// [`engram_authz::authn::KNOWN_SOURCES`], each as the login throttle counts
/// it. At those, a stranger who knows the account's name can neither lock it
/// out nor hold back its logon, and a restart that forgot them let him lock
/// it out of every address until it logged on again — and local accounts
/// are the bootstrap and emergency path, which is when a restart is likely.
/// JSON, `{"accounts": {subject: [address, …]}}`, readable by the server's
/// owner only, and sealed under the server's own key
/// ([`BOOKMARK_KEY_REALM`]) wherever the server keeps a key ring — every
/// server with a data directory and an audit trail, or encryption at rest —
/// so a data directory sealed at rest names no account and no address: one
/// in the clear there is removed at the start, unread.
pub const KNOWN_SOURCES_FILE: &str = "local-account-sources.json";

/// What a sealed [`KNOWN_SOURCES_FILE`] begins with, before its envelope.
const KNOWN_SOURCES_SEALED: &[u8] = b"engram sealed local-account-sources 1\n";

/// What a sealed [`KNOWN_SOURCES_FILE`]'s envelope is bound to, so no other
/// envelope under the same key opens as it, nor it as another.
const KNOWN_SOURCES_BINDING: &[u8] = b"engram.local-account-sources";

/// [`KNOWN_SOURCES_FILE`] in `sec`'s data directory; `None` for a server
/// with none, whose local accounts' known addresses live in memory alone.
pub fn known_sources_file(sec: &SecurityConfig) -> Option<std::path::PathBuf> {
    sec.data_dir.as_ref().map(|d| d.join(KNOWN_SOURCES_FILE))
}

/// Remove [`KNOWN_SOURCES_FILE`], and a temporary a write of it left, from
/// beside a server that keeps a key ring, where they are in the clear:
/// written before the data directory had a ring — with no audit trail and
/// no encryption at rest — or put there by anyone who can write the
/// directory. Such a server writes the file sealed, so one in the clear is
/// not its own: it names local accounts and the addresses they logged on
/// from beside data sealed at rest, and nothing says who wrote it, so it is
/// not read — an address it named would be one at which the account
/// answers to its failures there alone, its lock elsewhere not holding. Its
/// accounts learn their addresses afresh. A file that cannot be removed
/// refuses the boot, by name.
fn remove_known_sources_in_the_clear(file: &std::path::Path, ring: Option<&Arc<KeyRing>>) -> Result<(), String> {
    if ring.is_none() {
        return Ok(());
    }
    for at in [file.to_path_buf(), file.with_extension("json.tmp")] {
        // Not there, or unreadable: nothing is read from it either, and
        // the read at the start says why of the file itself.
        let Ok(bytes) = std::fs::read(&at) else {
            continue;
        };
        if bytes.starts_with(KNOWN_SOURCES_SEALED) {
            continue;
        }
        std::fs::remove_file(&at)
            .and_then(|()| engram_log::sync_parent_dir(&at))
            .map_err(|e| {
                format!(
                    "{} names local accounts and the addresses they logged on from in the clear, beside data \
                     this server seals, and could not be removed: {e}. Remove it; each account learns its \
                     addresses again as it logs on",
                    at.display()
                )
            })?;
        engram_observe::log_warn!(
            "[engram] {} named local accounts and the addresses they logged on from in the clear, which this \
             server keeps sealed, and was removed unread. Until each account logs on, a stranger's failures \
             anywhere can lock it out",
            at.display()
        );
    }
    Ok(())
}

/// The known addresses `file` keeps, by account, opened under `ring` when it
/// was sealed; none when there is no file yet. One that cannot be read or
/// opened, or is not the file's format, is said and taken for none: its
/// accounts learn their addresses afresh, as before the file was kept — a
/// missing defence against a stranger's failures, never a way in, so not a
/// reason to refuse the boot. So is one in the clear when there is a ring,
/// which [`remove_known_sources_in_the_clear`] removed before this reads.
fn read_known_sources(file: &std::path::Path, ring: Option<&Arc<KeyRing>>) -> BTreeMap<String, Vec<String>> {
    let read = match std::fs::read(file) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return BTreeMap::new(),
        Err(e) => {
            engram_observe::log_warn!(
                "[engram] the addresses local accounts logged on from could not be read from {}: {e}. Until \
                 each logs on, a stranger's failures anywhere can lock it out",
                file.display()
            );
            return BTreeMap::new();
        }
    };
    let opened;
    let bytes: &[u8] = match (read.strip_prefix(KNOWN_SOURCES_SEALED), ring) {
        (None, None) => &read,
        // Not this server's: it seals the file wherever it has a ring.
        (None, Some(_)) => &[],
        (Some(envelope), Some(ring)) => match ring.open(BOOKMARK_KEY_REALM, envelope, KNOWN_SOURCES_BINDING) {
            Ok(engram_crypto::OpenOutcome::Opened(plain)) => {
                opened = plain;
                opened.expose()
            }
            _ => &[],
        },
        (Some(_), None) => &[],
    };
    let parsed = serde_json::from_slice::<serde_json::Value>(bytes).ok().and_then(|v| {
        v.get("accounts")?
            .as_object()?
            .iter()
            .map(|(subject, sources)| {
                let sources = sources
                    .as_array()?
                    .iter()
                    .map(|s| s.as_str().map(str::to_string))
                    .collect::<Option<Vec<String>>>()?;
                Some((subject.clone(), sources))
            })
            .collect::<Option<BTreeMap<String, Vec<String>>>>()
    });
    parsed.unwrap_or_else(|| {
        engram_observe::log_warn!(
            "[engram] {} could not be opened under the server's key, or does not hold the addresses local \
             accounts logged on from in its format, and was not read. Until each logs on, a stranger's \
             failures anywhere can lock it out; the next logon from a new address rewrites it",
            file.display()
        );
        BTreeMap::new()
    })
}

/// Keep `known`, every local account's known addresses, in `file`, sealed
/// under `ring`'s server key when there is a ring: written to a temporary
/// file created new and readable by its owner only
/// ([`engram_keystore::create_owner_only`]), synced, renamed over `file`,
/// and its directory synced, so a reader never sees half of it and a power
/// loss does not take back what a logon taught.
fn write_known_sources(
    file: &std::path::Path,
    known: &BTreeMap<String, Vec<String>>,
    ring: Option<&KeyRing>,
) -> std::io::Result<()> {
    use std::io::Write;
    let json = serde_json::to_vec(&serde_json::json!({ "accounts": known })).map_err(std::io::Error::other)?;
    let bytes = match ring {
        None => json,
        Some(ring) => {
            let mut sealer = ring.sealer(BOOKMARK_KEY_REALM).map_err(|e| std::io::Error::other(e.to_string()))?;
            [KNOWN_SOURCES_SEALED, sealer.seal_slice_bound(&json, KNOWN_SOURCES_BINDING).as_bytes()].concat()
        }
    };
    let tmp = file.with_extension("json.tmp");
    let _ = std::fs::remove_file(&tmp);
    let written = engram_keystore::create_owner_only(&tmp).and_then(|mut f| {
        f.write_all(&bytes)?;
        f.sync_all()
    });
    if let Err(e) = written.and_then(|()| std::fs::rename(&tmp, file)) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    engram_log::sync_parent_dir(file)
}

/// How long a move of an address an account knows to its most recent
/// ([`SourcesChange::Reordered`]) waits before it is written, with every
/// move after it in the one write. The order decides only which address an
/// account lets go first once it learns one past
/// [`engram_authz::authn::KNOWN_SOURCES`], and an account used from two
/// addresses in turn moves one at almost every logon: written at each, a
/// sealed, synced rewrite of the file for nothing that a restart within the
/// minute would miss. A close writes what is waiting.
const REORDERED_SOURCES_WRITE_AFTER: std::time::Duration = std::time::Duration::from_secs(60);

/// The local accounts' known addresses on their way to
/// [`KNOWN_SOURCES_FILE`]: a logon that changes them posts them here
/// ([`KnownSourcesKeeper::post`]), and a writer of their own
/// ([`keep_known_sources`]) seals, syncs and renames them into place. The
/// logon is verified on the authentication threads every tenant's logons
/// share, two by default, and the file's volume is the data's, where a sync
/// can wait seconds behind other writeback: written there, two such logons
/// held both threads, and every other tenant's logon queued behind them
/// until the queue was full and the rest were refused.
#[derive(Default)]
struct KnownSourcesKeeper {
    latest: Mutex<PostedSources>,
    posted: std::sync::Condvar,
}

/// Every local account's known addresses, least recent first, by subject
/// ([`LocalAuthenticator::known_sources`]).
type KnownSources = BTreeMap<String, Vec<String>>;

/// What waits for [`keep_known_sources`] to write.
#[derive(Default)]
struct PostedSources {
    /// Every account's known addresses as the latest post found them, not
    /// written yet. A later post replaces it: only the latest is written.
    known: Option<KnownSources>,
    /// An address was learned since the last write, not only moved: written
    /// at once rather than after [`REORDERED_SOURCES_WRITE_AFTER`].
    learned: bool,
}

impl KnownSourcesKeeper {
    /// Post every account's known addresses, which `known` reads, after
    /// `change`. Read under the post's own lock, so of two logons' posts the
    /// later holds what both changed, and the last written is never older
    /// than the last change. Never waits on the write.
    fn post(&self, known: impl FnOnce() -> KnownSources, change: SourcesChange) {
        let mut posted = self.latest.lock().unwrap_or_else(|e| e.into_inner());
        posted.known = Some(known());
        posted.learned |= change == SourcesChange::Learned;
        drop(posted);
        self.posted.notify_one();
    }
}

/// The writer [`KnownSourcesKeeper`] posts to, until `ctl` is asked to stop
/// or the logons that post to it are gone — writing what is waiting first,
/// either way. A learned address is handed to `write` as soon as the writer
/// is free; a move alone after `reorder_after`; and every post that comes
/// while a write is under way is one write after it, of the latest.
fn keep_known_sources(
    keeper: &Arc<KnownSourcesKeeper>,
    ctl: &crate::control::Control,
    reorder_after: std::time::Duration,
    write: &dyn Fn(&KnownSources),
) {
    // A stop wakes the writer, which waits on a condition of its own: a
    // close waited out `stop_poll` for it (ledger L-1672). Held weakly: the
    // writer ends once it alone holds the keeper.
    let woken = Arc::downgrade(keeper);
    ctl.wake_at_stop(move || {
        if let Some(k) = woken.upgrade() {
            let _latest = k.latest.lock().unwrap_or_else(|e| e.into_inner());
            k.posted.notify_all();
        }
    });
    let poll = ctl.stop_poll();
    loop {
        let known = {
            let mut posted = keeper.latest.lock().unwrap_or_else(|e| e.into_inner());
            let mut moved_at: Option<std::time::Instant> = None;
            loop {
                // Only this thread holds the keeper once the authenticator
                // posting to it is gone.
                let ending = ctl.stopping() || Arc::strong_count(keeper) == 1;
                if posted.known.is_none() {
                    if ending {
                        return;
                    }
                    posted = keeper.posted.wait_timeout(posted, poll).unwrap_or_else(|e| e.into_inner()).0;
                    continue;
                }
                if posted.learned || ending {
                    break;
                }
                let waited = moved_at.get_or_insert_with(std::time::Instant::now).elapsed();
                let left = reorder_after.saturating_sub(waited);
                if left.is_zero() {
                    break;
                }
                posted = keeper
                    .posted
                    .wait_timeout(posted, left.min(poll))
                    .unwrap_or_else(|e| e.into_inner())
                    .0;
            }
            posted.learned = false;
            posted.known.take()
        };
        if let Some(known) = known {
            write(&known);
        }
    }
}

/// Deliver the token: to a temporary file created new, readable by its owner
/// only ([`engram_keystore::create_owner_only`]: mode 0600 on Unix, an
/// owner-only access control list on Windows), synced, then renamed over
/// `path`, so a token from an earlier boot is replaced whole and a reader
/// never sees half of one; the rename keeps the temporary's protection. A
/// directory made to hold it is made owner-only. This is the one place the
/// token's text leaves its type.
///
/// The file holds the token and nothing else — no line ending — because its
/// contents are the password, compared byte for byte. A delivery that fails
/// after the rename removes the file: the token is not armed, and a file
/// holding one that opens nothing would say otherwise.
///
/// Only a token an earlier boot left is replaced. Anything else at `path` —
/// another file, which a mis-set `bootstrap_token_file` can name, a
/// directory, a link or a FIFO — refuses the delivery, and is left as it is.
fn deliver_bootstrap_token(path: &std::path::Path, token: &engram_authz::BootstrapToken) -> std::io::Result<()> {
    use std::io::Write;
    if at_token_path(path)? == AtTokenPath::Other {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "it holds something other than a bootstrap token, which a token does not replace",
        ));
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        engram_keystore::create_dir_owner_only(parent)?;
    }
    let tmp = delivery_tmp(path);
    let _ = std::fs::remove_file(&tmp);
    let written = engram_keystore::create_owner_only(&tmp).and_then(|mut f| {
        f.write_all(token.expose_token().as_bytes())?;
        f.sync_all()
    });
    if let Err(e) = written.and_then(|()| std::fs::rename(&tmp, path)) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    engram_log::sync_parent_dir(path).inspect_err(|_| {
        let _ = std::fs::remove_file(path);
    })
}

/// The temporary a token is written to before it is renamed over `path`.
fn delivery_tmp(path: &std::path::Path) -> std::path::PathBuf {
    path.with_extension("bootstrap-token-tmp")
}

/// What stands at a bootstrap token's path.
#[derive(Debug, PartialEq, Eq)]
enum AtTokenPath {
    /// Nothing.
    Nothing,
    /// A regular file whose first bytes are a bootstrap token's.
    Token,
    /// Anything else: a file holding something else, a directory, a link,
    /// a FIFO or a device. The server neither replaces nor removes it.
    Other,
}

/// What stands at `file`. Only a regular file is opened: opening a FIFO
/// waits for a writer, and one planted at an operator's chosen path would
/// hold the boot there for good.
fn at_token_path(file: &std::path::Path) -> std::io::Result<AtTokenPath> {
    use std::io::Read;
    match std::fs::symlink_metadata(file) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(AtTokenPath::Nothing),
        Err(e) => return Err(e),
        Ok(m) if !m.file_type().is_file() => return Ok(AtTokenPath::Other),
        Ok(_) => {}
    }
    let prefix = engram_authz::BOOTSTRAP_TOKEN_PREFIX.as_bytes();
    let mut head = Vec::new();
    std::fs::File::open(file)?.take(prefix.len() as u64).read_to_end(&mut head)?;
    Ok(if head == prefix { AtTokenPath::Token } else { AtTokenPath::Other })
}

/// Remove what an earlier boot left at `path` and its temporary, when this
/// boot mints no token (remediation plan L3): the token there opened one
/// session in the process that minted it and opens nothing now, and a file
/// holding one says otherwise. Only a file holding a token is removed, so a
/// `bootstrap_token_file` naming some other file never deletes it. The
/// removal is made durable, and only the path is logged.
fn remove_earlier_token(path: &std::path::Path) {
    for file in [path.to_path_buf(), delivery_tmp(path)] {
        if !matches!(at_token_path(&file), Ok(AtTokenPath::Token)) {
            continue;
        }
        if let Err(e) = std::fs::remove_file(&file) {
            engram_observe::log_line!(
                "[engram] the bootstrap token an earlier boot left in {} could not be removed: {e}. It \
                 opens nothing; delete the file",
                file.display()
            );
            continue;
        }
        match engram_log::sync_parent_dir(&file) {
            Ok(()) => engram_observe::log_line!(
                "[engram] removed the bootstrap token an earlier boot left in {}: it opens nothing, \
                 and this boot mints none",
                file.display()
            ),
            // Removed, though a crash may bring it back; the next boot that
            // mints none removes it again.
            Err(e) => engram_observe::log_line!(
                "[engram] removed the bootstrap token an earlier boot left in {}, but the removal may \
                 not be durable: its directory could not be synced: {e}. It opens nothing",
                file.display()
            ),
        }
    }
}

/// Whether this boot mints a bootstrap token: the server has no security
/// administrator, and `[auth] bootstrap_minutes` is not zero.
fn mints_bootstrap_token(sec: &SecurityConfig, admin: &crate::admin::Administration) -> bool {
    sec.auth.bootstrap_minutes != 0 && !admin.has_security_admin(configures_security_admin(sec))
}

/// Whether the configuration names a security administrator itself: a local
/// account or a certificate holding the role, or a single sign-on issuer
/// listing `admin_orgs`, whose members' tokens carry the server's roles
/// (remediation plan L3). Without the last, a server whose administrators
/// all sign on minted a bootstrap token at every boot.
fn configures_security_admin(sec: &SecurityConfig) -> bool {
    let role = engram_authz::BuiltinRole::SecurityAdmin.name();
    sec.auth.local.iter().any(|l| l.roles.contains(&role))
        || sec.auth.certificates.iter().any(|c| c.roles.contains(&role))
        || sec.oidc.iter().any(|i| !i.admin_orgs.is_empty())
}

/// The weakened default a bootstrap token's file is, where this build cannot
/// make it readable by its owner only ([`engram_keystore::OWNER_ONLY_FILES`]):
/// it takes what its directory gives, so whoever can read that directory can
/// read the token, and every local user reaches loopback. Said at boot and on
/// the configuration's audit record, like every other weakened default.
/// `None` on Unix and on Windows, which create it owner-only (Windows since
/// remediation plan M17), and when this boot mints no token.
pub fn bootstrap_token_weakened(sec: &SecurityConfig, admin: &crate::admin::Administration) -> Option<String> {
    if engram_keystore::OWNER_ONLY_FILES || !mints_bootstrap_token(sec, admin) {
        return None;
    }
    let file = bootstrap_token_file(sec)?;
    Some(format!(
        "auth.bootstrap_minutes: the bootstrap token's file, {}, takes what its directory gives on \
         this platform rather than being readable by its owner only — anyone who can read that \
         directory can log on over loopback as security_admin until the token is used or \
         expires. Restrict the directory to the server's account, or name a security \
         administrator in the configuration file and set bootstrap_minutes = 0",
        file.display()
    ))
}

/// What the server binary logs, with no configuration file, in place of a
/// bootstrap token ([`without_a_configuration_file`]).
pub const NO_CONFIGURATION_FILE_NO_TOKEN: &str = "no bootstrap token was minted: this server runs with no \
     configuration file, so it has no [tls], and it refuses a bootstrap token over plaintext — bootstrapping needs \
     a configuration file with [tls]. Give one with --config, and while no security administrator exists the next \
     boot writes a token beside it, or name a security administrator in it";

/// The security configuration the server binary runs with no configuration
/// file (ledger L-944, the owner's decision of 2026-10-17): the built-in
/// defaults, minting no bootstrap token. With no file there is no `[tls]`,
/// and outside the development profile a bootstrap token is refused over
/// plaintext before it is checked (decision D11); the binary has no
/// in-process session to present one, so a token it minted could open
/// nothing. `bootstrap_minutes = 0` mints none, and a token an earlier boot
/// left beside the data is removed, as at any boot that mints none; the
/// binary logs [`NO_CONFIGURATION_FILE_NO_TOKEN`] in its place. A library
/// opened with the secure defaults is not this: its program's own sessions
/// present the token in-process.
pub fn without_a_configuration_file() -> SecurityConfig {
    let mut sec = SecurityConfig::default();
    sec.auth.bootstrap_minutes = 0;
    sec
}

/// Mint a bootstrap token if the server has no security administrator and
/// `[auth] bootstrap_minutes` is not zero, and write it to
/// [`bootstrap_token_file`] — never to stderr, which on every container
/// platform is a log others read. Only the file's path is logged. A token
/// that cannot be delivered is not armed. A boot that mints none removes
/// the token an earlier boot left in that file.
pub fn bootstrap(
    sec: &SecurityConfig,
    admin: &crate::admin::Administration,
) -> Option<Arc<engram_authz::BootstrapAuthenticator>> {
    if !mints_bootstrap_token(sec, admin) {
        if let Some(file) = bootstrap_token_file(sec) {
            remove_earlier_token(&file);
        }
        return None;
    }
    let Some(file) = bootstrap_token_file(sec) else {
        engram_observe::log_line!(
            "[engram] no security administrator exists, and no bootstrap token was minted: one is \
             delivered in a file beside the configuration file or the data directory, or where \
             [auth] bootstrap_token_file names, and this server has none of them. Name a security \
             administrator in the configuration file"
        );
        return None;
    };
    // How the token may be presented (decision D11): from loopback, and over
    // plaintext only under the development profile.
    let over = match (sec.profile, sec.tls.is_some()) {
        (crate::config::Profile::Development, _) => {
            "from loopback (over plaintext too, under profile = \"development\")"
        }
        (_, true) => "from loopback over TLS",
        (_, false) => {
            "in-process, from loopback over TLS once [tls] is configured, or over plaintext from loopback \
             under profile = \"development\","
        }
    };
    arm_delivered(&file, sec.auth.bootstrap_minutes, over)
}

/// Mint a token good for `minutes`, write it to `file`, and return it armed
/// only once it is there: a token nobody was given is never armed. `over`
/// says, in the log line, how it may be presented.
fn arm_delivered(
    file: &std::path::Path,
    minutes: u64,
    over: &str,
) -> Option<Arc<engram_authz::BootstrapAuthenticator>> {
    let (auth, token) = match engram_authz::BootstrapAuthenticator::arm(
        &SystemKeyRng::new(),
        crate::unix_ms(),
        minutes.saturating_mul(60_000),
    ) {
        Ok(armed) => armed,
        Err(_) => {
            engram_observe::log_error!("[engram] a bootstrap token could not be minted: the random generator is unavailable");
            return None;
        }
    };
    if let Err(e) = deliver_bootstrap_token(file, &token) {
        engram_observe::log_line!(
            "[engram] no security administrator exists, and no bootstrap token was armed: it could \
             not be written to {}: {e}. Name a security administrator in the configuration file, \
             make that directory writable, or name a file elsewhere with [auth] bootstrap_token_file",
            file.display()
        );
        return None;
    }
    drop(token);
    engram_observe::log_line!(
        "[engram] no security administrator exists, so a one-shot bootstrap token was minted and \
         written to {}{}. Log on {over} within {minutes} minute(s) with the basic scheme, \
         principal \"{}\" and the file's contents as the password, then GRANT ROLE security_admin \
         to a real identity. It opens one session; delete the file once it has, or the next boot \
         that finds an administrator removes it",
        file.display(),
        if engram_keystore::OWNER_ONLY_FILES {
            ", readable by its owner only"
        } else {
            " (on this platform it takes what its directory gives)"
        },
        engram_authz::BOOTSTRAP_PRINCIPAL,
    );
    Some(Arc::new(auth))
}

/// The OpenID Connect authenticator for `sec`'s issuers, each verified over
/// https against its own `ca` and `system_roots`. The realm an organisation
/// is comes from the live policy — `BIND ORG` — at every login.
/// Its requests to the providers are held to one fewer than the `verifiers`
/// threads verifying credentials, and at least one, so a provider that stops
/// answering leaves a thread for every password and certificate.
fn oidc(
    sec: &SecurityConfig,
    policy: Arc<arc_swap::ArcSwap<engram_authz::PolicySnapshot>>,
    verifiers: usize,
) -> Result<engram_oidc::OidcAuthenticator, String> {
    use engram_oidc::{Algorithm, ClaimNames, Introspection, IssuerSettings, StepUp, Trust};
    let mut issuers = Vec::new();
    for i in &sec.oidc {
        let mut s = IssuerSettings::zitadel(i.issuer.clone(), i.audiences.clone());
        // Its own `ca` and `system_roots`, never pooled with another
        // issuer's: pooled, every issuer trusted every other's authority,
        // and the platform's roots if any one issuer took them.
        s.trust = Some(Trust {
            ca_pem: match &i.ca {
                Some(p) => Some(std::fs::read(p).map_err(|e| format!("oidc.issuer ca {}: {e}", p.display()))?),
                None => None,
            },
            system_roots: i.system_roots,
        });
        s.jwks_uri = i.jwks_uri.clone();
        if !i.algorithms.is_empty() {
            s.algorithms = i
                .algorithms
                .iter()
                .map(|a| match a.as_str() {
                    "RS256" => Ok(Algorithm::RS256),
                    "RS384" => Ok(Algorithm::RS384),
                    "RS512" => Ok(Algorithm::RS512),
                    "PS256" => Ok(Algorithm::PS256),
                    "PS384" => Ok(Algorithm::PS384),
                    "PS512" => Ok(Algorithm::PS512),
                    "ES256" => Ok(Algorithm::ES256),
                    "ES384" => Ok(Algorithm::ES384),
                    "EdDSA" => Ok(Algorithm::EdDSA),
                    other => Err(format!("oidc.issuer algorithm {other:?}")),
                })
                .collect::<Result<_, _>>()?;
        }
        let d = ClaimNames::default();
        s.claims = ClaimNames {
            org: i.org_claim.clone().unwrap_or(d.org),
            // Named, or the project's own claim of each audience the token
            // names: never Zitadel's generic claim unless it is named, since
            // that holds the requesting client's project's roles (L-1596).
            roles: i.roles_claim.clone().or(d.roles),
            metadata: i.metadata_claim.clone().or(d.metadata),
        };
        let z = StepUp::zitadel();
        s.step_up = StepUp {
            amr: i.strong_amr.clone().map_or(z.amr, |v| v.into_iter().collect()),
            acr: i.strong_acr.iter().cloned().collect(),
        };
        s.leeway_secs = i.leeway_secs;
        s.admin_orgs = i.admin_orgs.iter().cloned().collect();
        if let Some(x) = &i.introspection {
            let secret = x.client_secret.read().map_err(|e| e.to_string())?;
            s.introspection = Some(Introspection {
                endpoint: x.endpoint.clone(),
                client_id: x.client_id.clone(),
                client_secret: zeroize::Zeroizing::new(
                    String::from_utf8(secret)
                        .map_err(|_| "the introspection secret is not text".to_string())?
                        .trim()
                        .to_string(),
                ),
                cache: std::time::Duration::from_secs(x.cache_secs),
            });
        }
        issuers.push(s);
    }
    Ok(engram_oidc::OidcAuthenticator::new(
        issuers,
        // Every issuer names its own; none takes this.
        &Trust::default(),
        Arc::new(move |iss: &str, org: &str| policy.load().org_realm(iss, org)),
    )?
    .with_requests_at_once(verifiers.saturating_sub(1)))
}

/// Build what every authenticating session is given, for a server whose
/// tenants' realms `realms_served` counts as it serves them
/// ([`crate::Served`]) and whose credentials `verifiers` threads verify
/// ([`crate::ServerConfig::auth_threads`]). `certificate_revoked` asks the
/// revocation lists the TLS configuration serves now
/// ([`crate::tls::certificate_revoked`]), for a server that verifies client
/// certificates.
///
/// For a caller that runs no database of its own: the writer that keeps the
/// local accounts' known addresses ([`KNOWN_SOURCES_FILE`]) is started
/// through a control nothing stops, and ends once the security returned is
/// gone. A server's boot calls [`session_security_on`], whose close joins it.
#[allow(clippy::too_many_arguments)]
pub fn session_security(
    sec: &SecurityConfig,
    realms_served: Arc<engram_authz::RealmsServed>,
    verifiers: usize,
    default_namespace: Namespace,
    ring: Option<&Arc<KeyRing>>,
    audit: Option<crate::audit::AuditHandle>,
    administered: Administered,
    certificate_revoked: Option<engram_bolt::CertificateRevoked>,
) -> Result<Arc<SessionSecurity>, String> {
    session_security_on(
        &crate::control::Control::new(),
        sec,
        realms_served,
        verifiers,
        default_namespace,
        ring,
        audit,
        administered,
        certificate_revoked,
    )
}

/// [`session_security`], for the database `ctl` runs: the local accounts'
/// known addresses ([`KNOWN_SOURCES_FILE`]) are kept by a writer `ctl`
/// starts, never on the thread that verifies the logon, which writes what
/// is waiting when `ctl` is asked to stop and is joined by its close. A writer
/// that could not be started is the boot's to refuse
/// ([`crate::control::Control::spawn_failure`]).
#[allow(clippy::too_many_arguments)]
pub fn session_security_on(
    ctl: &Arc<crate::control::Control>,
    sec: &SecurityConfig,
    realms_served: Arc<engram_authz::RealmsServed>,
    verifiers: usize,
    default_namespace: Namespace,
    ring: Option<&Arc<KeyRing>>,
    audit: Option<crate::audit::AuditHandle>,
    administered: Administered,
    certificate_revoked: Option<engram_bolt::CertificateRevoked>,
) -> Result<Arc<SessionSecurity>, String> {
    let a = &sec.auth;
    let mut accounts = Vec::new();
    for l in &a.local {
        let phc = l
            .verifier
            .read()
            .map_err(|e| format!("the verifier of local account {:?}: {e}", l.subject))?;
        let phc = String::from_utf8(phc)
            .map_err(|_| format!("the verifier of local account {:?} is not text", l.subject))?;
        accounts.push(LocalAccount {
            subject: l.subject.clone(),
            verifier: phc.trim().to_string(),
            realms: l.realms.iter().map(|r| Realm(*r)).collect(),
            roles: l.roles.iter().cloned().collect(),
            disabled: false,
        });
    }
    let lockout = Lockout {
        after_failures: a.lockout_failures,
        for_ms: a.lockout_minutes.saturating_mul(60_000),
    };
    let bindings = a
        .certificates
        .iter()
        .map(|c| CertBinding {
            matches: match &c.matches {
                CertMatchSetting::Spiffe(s) => CertMatch::Spiffe(s.clone()),
                CertMatchSetting::SubjectDn(d) => CertMatch::SubjectDn(d.clone()),
                CertMatchSetting::Spki(k) => CertMatch::Spki(*k),
            },
            subject: c.subject.clone(),
            realms: c.realms.iter().map(|r| Realm(*r)).collect(),
            roles: c.roles.iter().cloned().collect(),
            strong: c.strong,
        })
        .collect();
    let mut authenticator = ChainAuthenticator::new();
    if let Some(b) = administered.bootstrap {
        authenticator = authenticator.with(b);
    }
    // The addresses each local account logged on from, kept beside the data
    // across restarts (the owner's decision of 2026-10-17, item 64): the
    // account and the throttle both know them from the start, and each one
    // learned is kept as soon as the writer below is free, never on the
    // logon's own thread.
    // Sealed under the server's own key, which this provisions and keeps
    // resident for the bookmarks it seals too.
    let bookmarks = bookmark_key(ring)?;
    // One in the clear beside a server that seals it goes, whether or not
    // any local account is configured now: it names those that were.
    if let Some(file) = known_sources_file(sec) {
        remove_known_sources_in_the_clear(&file, ring)?;
    }
    let kept = known_sources_file(sec).filter(|_| !a.local.is_empty());
    let known = kept.as_deref().map(|f| read_known_sources(f, ring)).unwrap_or_default();
    let mut throttle = LoginThrottle::new(ThrottleConfig::default());
    for (subject, sources) in known.iter().filter(|(s, _)| a.local.iter().any(|l| &l.subject == *s)) {
        let recent = sources.len().saturating_sub(engram_authz::authn::KNOWN_SOURCES);
        for source in &sources[recent..] {
            throttle.remember_logged_on(source, subject);
        }
    }
    let mut local = LocalAuthenticator::new(accounts, lockout, &SystemKeyRng::new()).with_known_sources(&known);
    if let Some(file) = kept {
        let keeper = Arc::new(KnownSourcesKeeper::default());
        let posting = Arc::clone(&keeper);
        local = local.on_sources_learned(move |local, change| posting.post(|| local.known_sources(), change));
        let (ring, stop) = (ring.cloned(), Arc::clone(ctl));
        ctl.must_spawn("local-account-sources", None, move || {
            keep_known_sources(&keeper, &stop, REORDERED_SOURCES_WRITE_AFTER, &|known| {
                if let Err(e) = write_known_sources(&file, known, ring.as_deref()) {
                    engram_observe::log_warn!(
                        "[engram] the addresses local accounts logged on from could not be kept in {}: {e}. After \
                         a restart, until an account logs on, a stranger's failures elsewhere can lock it out of them",
                        file.display()
                    );
                }
            });
        });
    }
    let mut authenticator = authenticator
        .with(Arc::new(local))
        .with(Arc::new(CertificateAuthenticator::new(bindings)));
    let policy = administered.policy;
    // One account of every realm's key outages, for the statement boundary
    // and for a key met inside a statement alike.
    let outages = Arc::new(KeysOutages::default());
    if !sec.oidc.is_empty() {
        authenticator = authenticator.with(Arc::new(oidc(sec, Arc::clone(&policy), verifiers)?));
    }
    Ok(Arc::new(SessionSecurity {
        authenticator: Arc::new(authenticator),
        policy: published_policy(policy),
        clock: Arc::new(crate::unix_ms),
        throttle: Arc::new(Mutex::new(throttle)),
        audit: Arc::new(TrailSink(audit)),
        bookmarks: Arc::new(bookmarks),
        max_token_lifetime_ms: Some(a.max_token_lifetime_secs.saturating_mul(1000)),
        default_namespace,
        admin: Some(administered.admin),
        admin_step_up: a.admin_step_up,
        // The realm-wide limits apply while two or more realms are served,
        // as the connection and worker shares do (remediation plan M37).
        limits: (!sec.limits.limits.is_off())
            .then(|| Arc::new(engram_authz::Limiter::with_realms(sec.limits.limits, realms_served))),
        prepare: ring.map(|r| {
            let (r, outages) = (Arc::clone(r), Arc::clone(&outages));
            Arc::new(move |realm: Realm| {
                r.prepare(realm, crate::unix_ms())
                    .map_err(|e| outages.report(realm, &e.to_string()))
            }) as engram_bolt::PrepareKeys
        }),
        keys_unavailable: Some(
            Arc::new(move |realm: Realm, cause: &str| outages.report(realm, cause)) as engram_bolt::ReportKeysUnavailable,
        ),
        certificate_revoked,
    }))
}

/// How long one cause of a realm's keys being unavailable keeps its
/// reference and its one log line. A refusal for the same cause within it is
/// told the same reference and writes nothing; after it, a fresh line and
/// reference say the outage goes on.
const KEYS_OUTAGE_MS: u64 = 60_000;

/// The most causes one realm logs a line for within [`KEYS_OUTAGE_MS`]. A
/// custodian whose answers vary — a request id in each — would otherwise
/// write a line per refused statement; past this, a refusal is told the
/// reference of the realm's latest line.
const KEYS_OUTAGE_CAUSES: usize = 4;

/// The refusals of statements whose realm's keys are unavailable, as the
/// operator's log sees them: one line per outage — per realm and cause —
/// under a reference every client it refuses is told. A statement refused
/// at the boundary comes before the `[limits]` rate limiter and costs the
/// client nothing but a round trip, so a line per refusal would let a tenant
/// write the operator's log at wire speed. Touched only on a refusal: a
/// statement whose keys resolve never takes the lock.
#[derive(Default)]
struct KeysOutages {
    realms: Mutex<BTreeMap<Realm, Vec<KeysOutage>>>,
}

/// One cause of one realm's keys being unavailable, and the reference its
/// line carries.
struct KeysOutage {
    cause: String,
    reference: [u8; 6],
    since_ms: u64,
}

impl KeysOutages {
    /// Refuse a statement in `realm` whose keys are unavailable for `cause`,
    /// the custodian's answer: log it under a fresh reference if it opens an
    /// outage, and return the reference — all the refused client is told.
    /// The answer is escaped on the way to the log: it is a remote server's
    /// text, and a line break in it would forge a line of this server's own.
    fn report(&self, realm: Realm, cause: &str) -> engram_bolt::KeysUnavailable {
        let refused = self.refuse(realm, cause, crate::unix_ms(), fresh_reference);
        if refused.first {
            let cause = escape_for_log(cause);
            engram_observe::log_warn!("[engram] realm {}'s keys are unavailable (reference {refused}): {cause}", realm.0);
        }
        refused
    }

    /// [`KeysOutages::report`] without the log line, at `now_ms`: the
    /// reference of the outage `cause` belongs to, opening one — with a
    /// reference from `fresh`, `first` set — when none is open.
    fn refuse(
        &self,
        realm: Realm,
        cause: &str,
        now_ms: u64,
        fresh: impl FnOnce() -> [u8; 6],
    ) -> engram_bolt::KeysUnavailable {
        let open = |o: &KeysOutage| now_ms.saturating_sub(o.since_ms) < KEYS_OUTAGE_MS;
        let mut realms = self.realms.lock().unwrap_or_else(|e| e.into_inner());
        let outages = realms.entry(realm).or_default();
        outages.retain(open);
        let known = match outages.iter().find(|o| o.cause == cause) {
            Some(o) => Some(o),
            None if outages.len() >= KEYS_OUTAGE_CAUSES => outages.last(),
            None => None,
        };
        if let Some(o) = known {
            return engram_bolt::KeysUnavailable {
                reference: o.reference,
                first: false,
            };
        }
        let reference = fresh();
        outages.push(KeysOutage {
            cause: cause.to_string(),
            reference,
            since_ms: now_ms,
        });
        // Realms whose outages have all ended are forgotten here, where a line
        // is written — a few a minute at most — not on every refusal.
        realms.retain(|_, o| {
            o.retain(open);
            !o.is_empty()
        });
        engram_bolt::KeysUnavailable { reference, first: true }
    }
}

/// A new outage's reference: random, so it says nothing about how many came
/// before it.
fn fresh_reference() -> [u8; 6] {
    let mut reference = [0u8; 6];
    if engram_crypto::KeyRng::fill(&SystemKeyRng::new(), &mut reference).is_err() {
        // A reference only has to tell this outage from its neighbours on
        // the log, and the clock still does that.
        reference.copy_from_slice(&crate::unix_ms().to_be_bytes()[2..]);
    }
    reference
}

#[cfg(test)]
mod tests {
    use super::*;
    use engram_authz::{Authenticator, Credentials};

    /// No administration: the security below is only read.
    struct NoAdmin;

    impl engram_bolt::AdminExecutor for NoAdmin {
        fn execute(
            &self,
            _: &mut engram_bolt::AdminContext<'_>,
            _: &engram_cypher::AdminCmd,
        ) -> Result<engram_graph::QueryResult, engram_bolt::AdminRefusal> {
            Err(engram_bolt::AdminRefusal::forbidden("no administration here"))
        }
    }

    /// A record made on no connection names none, and the first connection, number
    /// 0, is one like the others.
    #[test]
    fn a_record_made_on_no_connection_names_none() {
        assert_eq!(on_record(engram_bolt::NO_CONNECTION), None);
        assert_eq!((on_record(0), on_record(7)), (Some(0), Some(7)));
    }

    /// Each statement's boundary is lent the policy where the catalogue
    /// publishes it, and takes no count of it (ledger L-1760): the sessions
    /// were handed a clone of the published snapshot's `Arc` at every
    /// boundary, a count every session's statements wrote. Lent, the
    /// snapshot's count is what it is at rest, the published one is what is
    /// read, and the next one published is read at the next boundary.
    ///
    /// Read through the security the server builds ([`session_security`])
    /// over the policy administration publishes, so that the source its
    /// sessions are given is the one held, not only [`Published`]: a closure
    /// that clones the snapshot is a source too, and given to the sessions in
    /// its place it would take the count again at every boundary.
    #[test]
    fn a_statement_boundary_is_lent_the_published_policy_and_takes_no_count_of_it() {
        use engram_authz::PolicySnapshot;
        let live = Arc::new(arc_swap::ArcSwap::from_pointee(PolicySnapshot::new()));
        let built = session_security(
            &SecurityConfig::default(),
            engram_authz::RealmsServed::new(1),
            1,
            Namespace(1),
            None,
            None,
            Administered {
                policy: Arc::clone(&live),
                admin: Arc::new(NoAdmin),
                bootstrap: None,
            },
            None,
        )
        .expect("the session security");
        let source = &built.policy;
        let published = live.load_full();
        let at_rest = Arc::strong_count(&published);
        let mut lent = None;
        source.read(&mut |snapshot| lent = Some((Arc::strong_count(&published), std::ptr::eq(snapshot, &*published))));
        assert_eq!(
            lent,
            Some((at_rest, true)),
            "the boundary was handed (count, the published one?) where the count at rest is {at_rest}: a count of \
             the published policy every session's statements write"
        );
        let mut next = PolicySnapshot::new();
        next.declare_role("reader", None).expect("a role");
        live.store(Arc::new(next));
        let republished = live.load_full();
        let mut read_next = false;
        source.read(&mut |snapshot| read_next = std::ptr::eq(snapshot, &*republished));
        assert!(read_next, "the boundary after a publish read the policy published before it");
        assert!(Arc::ptr_eq(&source.snapshot(), &republished), "a copy kept is of the policy published now");
    }

    /// One outage is one line, however many statements it refuses: the same
    /// answer in the same realm is told the same reference, and only the
    /// first refusal under it writes the line and the audit record. Another
    /// answer, another realm, or the same answer once its minute is up each
    /// open a line of their own. And a custodian whose every answer differs
    /// still writes only a few lines a minute for a realm, each later refusal
    /// told a reference that is on one of them.
    #[test]
    fn a_keys_outage_is_one_line_however_many_statements_it_refuses() {
        let outages = KeysOutages::default();
        let mut made = 0u8;
        let mut fresh = || {
            made += 1;
            [made; 6]
        };
        let (seven, eight) = (Realm(7), Realm(8));
        let first = outages.refuse(seven, "403 permission denied", 1_000, &mut fresh);
        assert!(first.first, "the first refusal opens the outage");
        for at in [1_001, 30_000, 60_999] {
            let again = outages.refuse(seven, "403 permission denied", at, &mut fresh);
            assert_eq!(again, engram_bolt::KeysUnavailable { first: false, ..first }, "at {at}");
        }
        let other = outages.refuse(seven, "503 sealed", 2_000, &mut fresh);
        assert!(other.first && other.reference != first.reference, "another answer is another line");
        let elsewhere = outages.refuse(eight, "403 permission denied", 2_000, &mut fresh);
        assert!(elsewhere.first && elsewhere.reference != first.reference, "another realm is another line");
        let later = outages.refuse(seven, "403 permission denied", 61_000, &mut fresh);
        assert!(later.first && later.reference != first.reference, "a minute on, the outage is logged again");

        let nine = Realm(9);
        let told: Vec<_> = (0..20)
            .map(|i| outages.refuse(nine, &format!("request {i} denied"), 5_000, &mut fresh))
            .collect();
        let lines: Vec<[u8; 6]> = told.iter().filter(|r| r.first).map(|r| r.reference).collect();
        assert_eq!(lines.len(), KEYS_OUTAGE_CAUSES, "a realm writes a few lines a minute, not one per refusal");
        assert!(
            told.iter().all(|r| lines.contains(&r.reference)),
            "every refusal is told a reference some line carries"
        );
    }

    /// A token is armed only once it is in its file, so a boot that cannot
    /// write the file leaves no bootstrap session anyone could open — and
    /// none that could be opened by whoever later finds the token somewhere
    /// it was not meant to be. Every refused bootstrap LOGON is told the same
    /// thing, so over the wire an armed token nobody was given looks like no
    /// token at all; this is where the difference shows. The same call,
    /// given a file it can write, arms the token that file holds.
    #[test]
    fn a_bootstrap_token_that_cannot_be_delivered_is_not_armed() {
        let dir = std::env::temp_dir().join(format!("engram-auth-bootstrap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let blocked = dir.join("blocked.bootstrap-token");
        std::fs::create_dir_all(&blocked).expect("a directory where the token file would go");
        let refused = arm_delivered(&blocked, 5, "from loopback over TLS");
        let open = dir.join("engram.bootstrap-token");
        let armed = arm_delivered(&open, 5, "from loopback over TLS");
        let token = std::fs::read_to_string(&open);
        let _ = std::fs::remove_dir_all(&dir);

        assert!(refused.is_none(), "a token that could not be written was armed");
        let armed = armed.expect("a token that was written is armed");
        let token = token.expect("the token file");
        let creds = Credentials::Basic {
            principal: engram_authz::BOOTSTRAP_PRINCIPAL,
            password: &token,
        };
        assert!(
            armed.authenticate(&creds, crate::unix_ms()).is_ok(),
            "the file's contents, as they are, open the session"
        );
    }

    /// Only a regular file whose first bytes are a token's is the server's
    /// to replace or remove; anything else at the path is left as it is,
    /// and is not opened unless it is a regular file.
    #[test]
    fn only_a_regular_file_holding_a_token_is_the_servers_to_replace_or_remove() {
        let dir = std::env::temp_dir().join(format!("engram-auth-token-path-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("a-directory")).expect("dir");
        let token = format!("{}{}", engram_authz::BOOTSTRAP_TOKEN_PREFIX, "ab".repeat(32));
        std::fs::write(dir.join("token"), &token).expect("write");
        std::fs::write(dir.join("other"), "{\"db\": 1}").expect("write");
        std::fs::write(dir.join("empty"), "").expect("write");
        std::fs::write(dir.join("short"), &engram_authz::BOOTSTRAP_TOKEN_PREFIX[..2]).expect("write");
        let at = |name: &str| at_token_path(&dir.join(name)).map_err(|e| e.to_string());
        let seen = ["absent", "token", "other", "empty", "short", "a-directory"].map(at);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            seen,
            [
                Ok(AtTokenPath::Nothing),
                Ok(AtTokenPath::Token),
                Ok(AtTokenPath::Other),
                Ok(AtTokenPath::Other),
                Ok(AtTokenPath::Other),
                Ok(AtTokenPath::Other),
            ]
        );
    }

    /// The writer the logons post the local accounts' known addresses to
    /// (the owner's decision of 2026-10-17, item 64). A post never waits on
    /// the write: while a write is held up — a sync on a volume busy with
    /// other writeback can take seconds — every logon's post returns, and
    /// the posts that came meanwhile are one write of the latest, made as
    /// soon as the writer is free when an address was learned among them. A
    /// move alone waits its while, with the moves after it, and a stop
    /// writes what is waiting before the writer ends.
    #[test]
    fn a_post_of_known_addresses_never_waits_on_their_write() {
        use std::sync::mpsc;
        use std::time::Duration;
        let known = |sources: &[&str]| -> BTreeMap<String, Vec<String>> {
            [("root".to_string(), sources.iter().map(|s| s.to_string()).collect())]
                .into_iter()
                .collect()
        };
        let patience = Duration::from_secs(10);
        let ctl = crate::control::Control::new();
        let keeper = Arc::new(KnownSourcesKeeper::default());
        let (wrote, writes) = mpsc::channel::<BTreeMap<String, Vec<String>>>();
        let (release, held) = mpsc::channel::<()>();
        {
            let (keeper, stop, held) = (Arc::clone(&keeper), Arc::clone(&ctl), Mutex::new(held));
            ctl.must_spawn("local-account-sources", None, move || {
                keep_known_sources(&keeper, &stop, Duration::from_secs(3600), &|k| {
                    wrote.send(k.clone()).expect("the test listens");
                    // Each write is held up until the test lets it go.
                    let _ = held.lock().expect("held").recv();
                });
            });
        }
        keeper.post(|| known(&["10.0.0.1"]), SourcesChange::Learned);
        assert_eq!(
            writes.recv_timeout(patience).expect("an address learned was not written"),
            known(&["10.0.0.1"])
        );
        // The write is held up: every post returns all the same.
        let posting = Arc::clone(&keeper);
        let (posted, all_posted) = mpsc::channel();
        std::thread::spawn(move || {
            posting.post(|| known(&["10.0.0.1", "10.0.0.2"]), SourcesChange::Learned);
            posting.post(|| known(&["10.0.0.2", "10.0.0.1"]), SourcesChange::Reordered);
            posting.post(|| known(&["10.0.0.1", "10.0.0.2"]), SourcesChange::Reordered);
            let _ = posted.send(());
        });
        all_posted
            .recv_timeout(patience)
            .expect("a logon's post waited on a write of the known addresses that was held up");
        release.send(()).expect("the writer listens");
        assert_eq!(
            writes.recv_timeout(patience).expect("the posts made while a write was held up were not written"),
            known(&["10.0.0.1", "10.0.0.2"]),
            "not one write of the latest"
        );
        release.send(()).expect("the writer listens");
        keeper.post(|| known(&["10.0.0.2", "10.0.0.1"]), SourcesChange::Reordered);
        assert!(
            writes.recv_timeout(Duration::from_millis(300)).is_err(),
            "a move alone was written at once"
        );
        ctl.stop();
        assert_eq!(
            writes.recv_timeout(patience).expect("a stop did not write the move that was waiting"),
            known(&["10.0.0.2", "10.0.0.1"])
        );
        release.send(()).expect("the writer listens");
        assert!(ctl.join(patience).is_empty(), "the writer did not end at the stop");
        assert!(writes.try_recv().is_err(), "written again after the stop");
    }

    /// A move alone is written once it has waited its while, with the moves
    /// after it in the same write; and the writer ends, writing what is
    /// waiting, once the logons that post to it are gone.
    #[test]
    fn a_move_alone_is_written_after_its_while_and_the_writer_ends_with_its_logons() {
        use std::sync::mpsc;
        use std::time::Duration;
        let patience = Duration::from_secs(10);
        let ctl = crate::control::Control::new();
        let keeper = Arc::new(KnownSourcesKeeper::default());
        let (wrote, writes) = mpsc::channel::<BTreeMap<String, Vec<String>>>();
        {
            let (keeper, stop) = (Arc::clone(&keeper), Arc::clone(&ctl));
            ctl.must_spawn("local-account-sources", None, move || {
                keep_known_sources(&keeper, &stop, Duration::from_millis(200), &|k| {
                    let _ = wrote.send(k.clone());
                });
            });
        }
        let one = |order: &[&str]| -> BTreeMap<String, Vec<String>> {
            [("root".to_string(), order.iter().map(|s| s.to_string()).collect())]
                .into_iter()
                .collect()
        };
        keeper.post(|| one(&["a", "b"]), SourcesChange::Reordered);
        keeper.post(|| one(&["b", "a"]), SourcesChange::Reordered);
        assert_eq!(
            writes.recv_timeout(patience).expect("a move alone was never written"),
            one(&["b", "a"])
        );
        assert!(writes.recv_timeout(Duration::from_millis(400)).is_err(), "two moves were two writes");
        keeper.post(|| one(&["a", "b"]), SourcesChange::Reordered);
        drop(keeper);
        assert_eq!(
            writes.recv_timeout(patience).expect("the writer's last move was lost when its logons went"),
            one(&["a", "b"])
        );
        assert!(ctl.join(patience).is_empty(), "the writer outlived the logons that post to it");
    }
}
