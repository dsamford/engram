//! What an AUTHENTICATING session needs from its server (security milestone
//! §4.2), injected — this crate stays sans-io: nothing here reads a clock,
//! opens a socket or spawns a thread.
//!
//! With a [`SessionSecurity`] installed, a session:
//!
//! - **records HELLO's coordinate as a claim and resolves nothing**, answering
//!   HELLO with only what an unauthenticated peer may know;
//! - **binds at LOGON**: authenticate, compile the principal's policy, and bind
//!   the requested coordinate only if the principal belongs to its realm and
//!   may read it — a HELLO that names a realm it cannot prove is refused;
//! - **verifies a LOGON off its own thread when told to**
//!   ([`crate::BoltServer::set_deferred_logon`]): what is cheap — the audit
//!   trail's availability, the credential's size, the throttle — is decided
//!   at once, and the credential goes to the server as a
//!   [`PendingLogon`], to be verified where a password's key stretching or an
//!   identity provider's round trip holds no other session. Nothing, the
//!   LOGON or anything sent behind it, is answered until its verdict is
//!   delivered;
//! - **revalidates at every statement boundary** — an expired token or client
//!   certificate, a revoked subject, a client certificate the server's
//!   revocation lists now name, a changed catalogue or an organisation no
//!   longer bound to the session's realm bites at the next RUN, BEGIN or
//!   COMMIT, never in the middle of a statement. COMMIT also decides again
//!   the rights the transaction's writes were made under, and a refused
//!   COMMIT publishes nothing;
//! - **refuses the Bolt extras it does not honour** — `imp_user`, and a `db`
//!   naming anything but its own graph — and holds a transaction or statement
//!   opened with `mode: "r"` to reading;
//! - **authorizes each statement** by its kind — a schema change, a write, or
//!   a read — against the namespace it is bound to;
//! - **honours the trace marker only for a principal holding `TRACE`**;
//! - **issues opaque, realm-bound bookmarks**, so a bookmark tells a tenant
//!   nothing about the store-wide commit clock, and refuses one from another
//!   realm.
//!
//! Every authentication and every refusal is handed to the [`AuditSink`],
//! charged to the session's own share of the trail ([`AuditShare`]) whatever
//! realm it is filed under — a refusal that repeats one cause, a rate limit
//! or an outage of a realm's keys, at most once an interval rather than each
//! time it recurs, and one a client can repeat at wire speed, a failed or
//! throttled login or a denial, marked as such ([`Repeats`]) for the sink to
//! count its repetitions into one record an interval — so a client retrying
//! at wire speed does not write the trail for it. The ticket
//! a record returns is the server's to await before it releases the
//! reply, so a refusal is on the record before the client learns of it,
//! and an audited column's values leave only with their record. An
//! administrative statement's record is durable before the change it
//! describes is made ([`AdminContext::record`]). Every record is filed under
//! the realm its act was in. A sink that cannot take a record refuses it,
//! and the session then answers `Neo.TransientError.General.AuditUnavailable`
//! in place of whatever the record was about — a login is not granted, a
//! failure is not told and an audited column is not sent, off the record —
//! and refuses new statements until the sink says it is available again.
//! Refuse, never park: a worker waiting on a full sink would stall every
//! session pinned to it.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use engram_authz::{Authenticator, LoginThrottle, PeerCert, PolicySnapshot, Principal};
use engram_crypto::{BOOKMARK_LEN, BookmarkCipher, CURSOR_LEN, Dek, KeyEpoch, KeyId};
use engram_key::{Namespace, Realm};
use engram_observe::{counted, sometimes};

/// Resolves when the audit record it stands for is durable (`Ok(seq)`) or
/// could not be made so (`Err`).
pub type AuditTicket = std::sync::mpsc::Receiver<Result<u64, String>>;

/// The kind of event a held ticket's record is: what the server counts a
/// reply's wait on the trail by, and a record not durable in time by
/// (ledger L-2552). Named by [`TicketKind::name`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TicketKind {
    /// A login's success.
    Logon,
    /// A failed login, or a TLS handshake refused.
    AuthFailed,
    /// A login throttled.
    Throttled,
    /// An authorization denial.
    Denied,
    /// A statement refused by a rate limit.
    RateLimited,
    /// A key that could not be produced.
    Keys,
    /// A privileged operation, `TRACE` among them.
    Privileged,
    /// A decrypted read of a column under `AUDIT READS`.
    DataAccess,
    /// A dataset export.
    Export,
    /// A record an administrative statement's reply waits on.
    Admin,
    /// Any other record.
    Other,
}

/// The names of the [`TicketKind`]s, in their order: `TICKET_KINDS[k.index()]`
/// is `k.name()`.
pub const TICKET_KINDS: [&str; 11] = [
    "logon",
    "auth_failed",
    "throttled",
    "denied",
    "rate_limited",
    "keys",
    "privileged",
    "data_access",
    "export",
    "admin",
    "other",
];

impl TicketKind {
    /// The kind of `event`'s record.
    #[must_use]
    pub fn of(event: &engram_audit::AuditEvent) -> TicketKind {
        use engram_audit::AuditEvent as E;
        match event {
            E::AuthSucceeded { .. } => TicketKind::Logon,
            E::AuthFailed { .. } | E::TlsRefused { .. } => TicketKind::AuthFailed,
            E::LoginThrottled { .. } => TicketKind::Throttled,
            E::Denied { .. } => TicketKind::Denied,
            E::RateLimited { .. } => TicketKind::RateLimited,
            E::Key { .. } => TicketKind::Keys,
            E::Privileged { .. } => TicketKind::Privileged,
            E::DataAccess { .. } | E::Import(_) => TicketKind::DataAccess,
            E::Export(_) => TicketKind::Export,
            _ => TicketKind::Other,
        }
    }

    /// Its place in [`TICKET_KINDS`].
    #[must_use]
    pub fn index(self) -> usize {
        self as usize
    }

    /// Its name, as the server's counts label it.
    #[must_use]
    pub fn name(self) -> &'static str {
        TICKET_KINDS[self.index()]
    }
}

/// A ticket a reply waits on, with the kind of event its record is.
#[derive(Debug)]
pub struct HeldTicket {
    /// The kind of event the record is.
    pub kind: TicketKind,
    /// Resolves when the record is durable, or could not be made so.
    pub answer: AuditTicket,
}

/// The audit sink could not take a record now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditRefused;

/// The connection of a record made on none: a server's own connections are
/// numbered from 0, so 0 is one of them. A trail keeps such a record with none.
pub const NO_CONNECTION: u64 = u64::MAX;

/// Whose share of the audit trail a record takes (remediation plan M28). A
/// sink that bounds what it holds bounds each share on its own, so one that
/// fills refuses its own records and no one else's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AuditShare {
    /// Before authentication — a refused handshake, a failed or throttled
    /// login, a connection opening or closing — the share of one peer
    /// ([`SourcePeer`]) within that of the peers whose sources fall in one
    /// [`SourceGroup`], within the share every unauthenticated peer takes
    /// together. A LOGON is refused for want of room in its own peer's part,
    /// so a peer that fills its part holds back no other — not even one of
    /// its group — and one with an address in many groups fills none of
    /// them (remediation plan M31). Enough peers in one group still fill
    /// the group's part, and refuse the LOGONs of the rest of it.
    Unauthenticated(SourceGroup, SourcePeer),
    /// An authenticated session's: the realm it acts in — the one it is
    /// bound to, and for one bound to no graph its principal's single
    /// realm, else the system realm. Never a realm a statement names, which
    /// may be another tenant's: a record is filed there (M32) but charged
    /// here, so naming a realm cannot spend its share.
    Realm(Realm),
}

impl AuditShare {
    /// The unauthenticated share of a peer at `source`, the address it
    /// connected from.
    pub fn unauthenticated(source: &str) -> AuditShare {
        AuditShare::Unauthenticated(SourceGroup::of(source), SourcePeer::of(source))
    }
}

/// One unauthenticated peer, as the share of its [`SourceGroup`] is divided
/// among the peers it holds records for: a digest of its [`source_prefix`],
/// but of an IPv6 address by its /48, the block one site is given, rather
/// than its /64 — an IPv4 peer a translator carries in 64:ff9b::/96 being
/// the IPv4 address it carries, as its source prefix is. A client a program
/// relays, whose label is an address, is keyed as that address's socket
/// would be, under `forwarded:`, so it is still apart from every socket's
/// peer ([`engram_authz::forwarded_source`]). The group a site's address falls in is still its /64's, so
/// a site's /64s are spread over the groups and the site is one peer in
/// each, held to its part there. A peer arriving in a group may take a
/// record while the group holds less than its whole part, so with each /64
/// a peer, ten of one site's 65,536 in a group filled that part whatever
/// each held (remediation plan M31).
///
/// Its digest is not the group's: one hash of the prefix gives the group
/// from its first two bytes and the peer from the next four — of the /48's
/// hash for an IPv6 peer. Four, so a share is as small as it was with the
/// group alone, and every record on the audit trail's channel carries one:
/// two peers of one group whose digests met would share a part, and hold
/// back each other and no one else.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SourcePeer(pub u32);

impl SourcePeer {
    /// The peer at `source`.
    pub fn of(source: &str) -> SourcePeer {
        let prefix = source_prefix(source);
        // A relayed client's label is read as a socket's address is. Read
        // as the whole source, it never parsed, and a relayed IPv6 client
        // was a peer per /64 where a socket's is one per /48.
        let (relayed, address) = match engram_authz::forwarded_label(source) {
            Some(label) => (true, label),
            None => (false, source),
        };
        let site = match address.parse::<std::net::IpAddr>().map(|ip| ip.to_canonical()) {
            // An address its source prefix keeps as IPv6, by its /64 — not
            // one a translator carries an IPv4 peer in, which is that
            // address's peer as it is its source.
            Ok(std::net::IpAddr::V6(v6)) if prefix.ends_with("/64") => {
                let s = v6.segments();
                let net = std::net::Ipv6Addr::new(s[0], s[1], s[2], 0, 0, 0, 0, 0);
                let site = format!("{net}/48");
                std::borrow::Cow::Owned(if relayed { engram_authz::forwarded_source(&site) } else { site })
            }
            _ => prefix,
        };
        let h = blake3::hash(site.as_bytes());
        let b = h.as_bytes();
        SourcePeer(u32::from_le_bytes([b[2], b[3], b[4], b[5]]))
    }
}

/// How many groups the unauthenticated peers' share of the audit trail is
/// divided into by source ([`SourceGroup`]).
pub const SOURCE_GROUPS: u16 = 64;

/// One of the [`SOURCE_GROUPS`] groups an unauthenticated peer's source falls
/// in: a digest of [`source_prefix`], so every address of one IPv6 /64 is in
/// one group, and so are the repetitions an IPv4 host sends from one address.
///
/// The digest is not keyed. A peer that chose addresses to land in a
/// victim's group would put no more of its records there than one that
/// spread them over every group, since it is the number of its peers in
/// that group that counts ([`SourcePeer`]: its IPv4 addresses, or its IPv6
/// /48s), not which addresses they are.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SourceGroup(pub u16);

impl SourceGroup {
    /// The group a peer at `source` falls in.
    pub fn of(source: &str) -> SourceGroup {
        let h = blake3::hash(source_prefix(source).as_bytes());
        let b = h.as_bytes();
        SourceGroup(u16::from_le_bytes([b[0], b[1]]) % SOURCE_GROUPS)
    }
}

// The login throttle and the gate on unauthenticated connections key on it
// too, and live in engram-authz, which cannot depend on this crate: one
// definition of a source, there, for all of them.
pub use engram_authz::source_prefix;

/// Whether a record is one of a refusal a client can repeat at wire speed,
/// and whose repetition it is (remediation plan M28). A sink may count the
/// repetitions within an interval into one record rather than taking each:
/// the first of an interval is a record of its own, durable before its
/// reply, and the rest are counted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Repeats<'a> {
    /// Taken every time: an act, not a refusal.
    Never,
    /// A refusal before authentication — a handshake, a failed or throttled
    /// login — repeated by the address it came from: by its
    /// [`source_prefix`], so an IPv6 peer is one source however many
    /// addresses of its /64 it sends from — and by the principal its
    /// credential claimed, where the event names one (remediation plan
    /// M31), so one source's guesses at two accounts repeat apart.
    BySource(&'a str),
    /// A refusal of an authenticated actor's — a denial, a session its
    /// credential no longer holds — repeated by that actor.
    ByActor,
}

/// What a record costs the trail: whose share it takes, and how it repeats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Charge<'a> {
    /// The share it takes.
    pub share: AuditShare,
    /// Whether, and by whom, it repeats.
    pub repeats: Repeats<'a>,
}

impl Charge<'_> {
    /// A record taken every time, from `share`.
    pub fn once(share: AuditShare) -> Charge<'static> {
        Charge {
            share,
            repeats: Repeats::Never,
        }
    }
}

/// Where a session's audit events go.
pub trait AuditSink: Send + Sync {
    /// Record `event` on `connection`, acted by `actor` if known, filed under
    /// `realm`: the realm the act was in — the one the session is bound to,
    /// the one an administrative statement names, or the system realm for a
    /// session bound to neither — never merely the first of the actor's
    /// realms (remediation plan M32). The record's retention and a hold on
    /// its realm are that realm's, and so is the actor's pseudonym when the
    /// actor belongs to it: `realm` may be any realm a statement names, the
    /// refused ones too, so a sink that minted a pseudonym in each would
    /// grow without bound. The ticket, if one is returned, must resolve
    /// before the reply that follows the event is released to the client.
    /// `Err` — the sink cannot take the record, and the session must not act
    /// as if it had.
    fn record(
        &self,
        connection: u64,
        realm: Realm,
        actor: Option<&Principal>,
        event: engram_audit::AuditEvent,
    ) -> Result<Option<AuditTicket>, AuditRefused>;

    /// [`AuditSink::record`], returning only once the record is durable: for
    /// a record the change it describes must not outrun (remediation plan
    /// M29), so a crash between the two finds the record on disk. `Err` — the
    /// sink could not take the record or make it durable, and the caller must
    /// not make the change. The default waits on the ticket `record` returns;
    /// a sink whose records can take long to reach the disk bounds the wait
    /// itself, and refuses once it has passed.
    fn record_durable(
        &self,
        connection: u64,
        realm: Realm,
        actor: Option<&Principal>,
        event: engram_audit::AuditEvent,
    ) -> Result<(), AuditRefused> {
        match self.record(connection, realm, actor, event)? {
            None => Ok(()),
            Some(t) => match t.recv() {
                Ok(Ok(_)) => Ok(()),
                _ => Err(AuditRefused),
            },
        }
    }

    /// [`AuditSink::record`], charged to `charge`'s share and, for a refusal
    /// that repeats, counted with its repetitions (remediation plan M28):
    /// `Ok(None)` may then mean the record was counted into its interval's,
    /// which is not waited for. Every record a session makes goes through
    /// here. The default ignores the charge and takes every record.
    fn record_charged(
        &self,
        connection: u64,
        realm: Realm,
        actor: Option<&Principal>,
        charge: Charge<'_>,
        event: engram_audit::AuditEvent,
    ) -> Result<Option<AuditTicket>, AuditRefused> {
        let _ = charge;
        self.record(connection, realm, actor, event)
    }

    /// [`AuditSink::record_durable`], charged to `share`. The default
    /// ignores the share.
    fn record_durable_charged(
        &self,
        connection: u64,
        realm: Realm,
        actor: Option<&Principal>,
        share: AuditShare,
        event: engram_audit::AuditEvent,
    ) -> Result<(), AuditRefused> {
        let _ = share;
        self.record_durable(connection, realm, actor, event)
    }

    /// A record nothing waits for, stamped `at_ms`, when what it records
    /// happened, and charged to `share`: a session's opening, which a session
    /// that authenticates holds until its first record of its own, so that it
    /// is charged to the share the session takes by then — its realm's once
    /// it has logged on (ledger L-2134). Dropped, and counted, where the share
    /// has no room; never refused. The default takes it as
    /// [`AuditSink::record_charged`] does, nothing waiting on its ticket.
    fn record_lazy(&self, connection: u64, realm: Realm, share: AuditShare, at_ms: u64, event: engram_audit::AuditEvent) {
        let _ = at_ms;
        let _ = self.record_charged(connection, realm, None, Charge::once(share), event);
    }

    /// Whether the sink is taking records. Consulted at every statement
    /// boundary, so it must be as cheap as an atomic load.
    fn available(&self) -> bool {
        true
    }

    /// Whether the sink is taking records charged to `share`: not while the
    /// sink refuses every record, nor while that share is full. Consulted
    /// before a login's credential is checked — for the share of the peer
    /// itself, within its source group's — so a guess whose failure the
    /// trail could not take is never checked at all. The default is
    /// [`AuditSink::available`].
    fn available_to(&self, share: AuditShare) -> bool {
        let _ = share;
        self.available()
    }

    /// Whether the sink's subject table takes `(issuer, subject)` as an
    /// identity of tenant `realm` (L-962): one the realm holds, or a new one
    /// while it holds fewer than its limit, held from then on. Asked before a
    /// login or a grant records anything, so one refused names no new
    /// identity on the trail; `Err` names the realm and its limit, for the
    /// refusal to say. The default takes every identity.
    fn admits(&self, realm: Realm, issuer: &str, subject: &str) -> Result<(), engram_audit::SubjectsAtLimit> {
        let _ = (realm, issuer, subject);
        Ok(())
    }
}

/// An audit sink that records nothing — for embeddings and tests that do not
/// audit.
pub struct NoAudit;

impl AuditSink for NoAudit {
    fn record(
        &self,
        _: u64,
        _: Realm,
        _: Option<&Principal>,
        _: engram_audit::AuditEvent,
    ) -> Result<Option<AuditTicket>, AuditRefused> {
        Ok(None)
    }
}

/// The code a session answers with while its audit sink refuses records.
pub const AUDIT_UNAVAILABLE: &str = "Neo.TransientError.General.AuditUnavailable";

/// The longest principal or credential a LOGON may carry. No authenticator
/// sees a longer one: a password, a certificate-less principal and a bearer
/// token all fit well inside it, and a megabyte of token is parser input
/// nobody needs to accept before knowing who sent it.
pub const MAX_CREDENTIAL_BYTES: usize = 16 * 1024;

/// Where the bookmark key's generations come from: the key ring's, which
/// rotate, on a server with a keystore; one fixed generation otherwise.
pub trait BookmarkKeys: Send + Sync {
    /// A number that moves whenever the current generation may have. A
    /// session keeps the cipher it took while this stands still, so it is
    /// read for every bookmark and must be as cheap as an atomic load.
    fn stamp(&self) -> u64;

    /// The generation bookmarks are sealed under now. `None` — its key
    /// cannot be produced right now.
    fn current(&self) -> Option<Arc<BookmarkCipher>>;

    /// Generation `epoch`, to open a bookmark that names it, or why it
    /// cannot be had: there is no such live generation, or its key cannot be
    /// produced right now.
    fn generation(&self, epoch: KeyEpoch) -> Result<Arc<BookmarkCipher>, BookmarkKeyError>;
}

/// Why a generation of the bookmark key was not had, to open a bookmark
/// that names it ([`BookmarkKeys::generation`]) — and why a bookmark did not
/// open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BookmarkKeyError {
    /// No such live generation: none was made, it was destroyed, or no
    /// bookmark is sealed under that epoch at all. A bookmark naming one —
    /// like one that is malformed, or that does not open in the session's
    /// realm — is not one this server issued for this graph:
    /// `Neo.ClientError.Transaction.InvalidBookmark`.
    Unknown,
    /// The generation is live, and its key cannot be produced right now: its
    /// custodian did not answer, or is another process, which is never asked
    /// where a bookmark is opened, on the presenting session's worker. The
    /// bookmark may well be this server's, so the session refuses it as
    /// transient, `keys unavailable` and a reference, as it refuses a
    /// statement whose keys cannot be produced: a driver retries that, where
    /// it drops a bookmark refused as invalid, and the causal chain with it.
    Unavailable {
        /// The key that could not be produced.
        key: KeyId,
        /// What the key ring answered: the operator's, never the client's.
        cause: String,
    },
}

/// One generation, never rotated.
struct OneGeneration(Arc<BookmarkCipher>);

impl BookmarkKeys for OneGeneration {
    fn stamp(&self) -> u64 {
        0
    }

    fn current(&self) -> Option<Arc<BookmarkCipher>> {
        Some(Arc::clone(&self.0))
    }

    fn generation(&self, epoch: KeyEpoch) -> Result<Arc<BookmarkCipher>, BookmarkKeyError> {
        (epoch == self.0.epoch()).then(|| Arc::clone(&self.0)).ok_or(BookmarkKeyError::Unknown)
    }
}

/// The key bookmarks are sealed under: one per server. A bookmark's nonce
/// is derived from the point it names ([`engram_crypto::bookmark`]), so
/// issuing one takes no stream, no lock and no shared write.
pub struct BookmarkKey {
    keys: Arc<dyn BookmarkKeys>,
}

impl BookmarkKey {
    /// Bookmarks under `dek`'s one generation, never rotated — a server
    /// without a keystore mints one per process. Only the bookmark subkeys
    /// derived from `dek` are kept.
    pub fn new(dek: &Dek) -> Self {
        Self::over(Arc::new(OneGeneration(Arc::new(BookmarkCipher::new(dek)))))
    }

    /// Bookmarks under whichever generation `keys` says is current, opened
    /// under whichever generation each names.
    pub fn over(keys: Arc<dyn BookmarkKeys>) -> Self {
        BookmarkKey { keys }
    }

    /// The generation to seal under, as a session holds it: re-taken only
    /// when the key's stamp has moved, so the steady state is one atomic load
    /// and touches nothing another session writes.
    pub(crate) fn held<'a>(&self, held: &'a mut HeldGeneration) -> Option<&'a BookmarkCipher> {
        let stamp = self.keys.stamp();
        if held.as_ref().is_none_or(|(taken, _)| *taken != stamp) {
            *held = self.keys.current().map(|c| (stamp, c));
        }
        held.as_ref().map(|(_, c)| &**c)
    }

    /// The generation positions are sealed under now; `None` — its key cannot
    /// be produced right now.
    pub(crate) fn current(&self) -> Option<Arc<BookmarkCipher>> {
        self.keys.current()
    }

    /// Open a change-feed cursor issued for `ns` of `realm` (A5): the
    /// position it names, or `None` — for a malformed cursor, one of an
    /// unknown generation, one whose generation cannot be produced right now
    /// and one issued for another realm or namespace alike.
    pub fn open_cursor(&self, realm: Realm, ns: Namespace, cursor: &str) -> Option<(u64, u64)> {
        self.open_cursor_with(realm, ns, cursor).ok()
    }

    /// [`BookmarkKey::open_cursor`], saying why a cursor did not open:
    /// [`BookmarkKeyError::Unavailable`] when the generation it names cannot
    /// be produced right now — it may well be this server's — and
    /// [`BookmarkKeyError::Unknown`] for everything else `open_cursor`
    /// refuses.
    pub(crate) fn open_cursor_with(&self, realm: Realm, ns: Namespace, cursor: &str) -> Result<(u64, u64), BookmarkKeyError> {
        let bytes: [u8; CURSOR_LEN] = cursor
            .strip_prefix(CURSOR_PREFIX)
            .and_then(unhex::<CURSOR_LEN>)
            .ok_or(BookmarkKeyError::Unknown)?;
        let epoch = engram_crypto::cursor_epoch(&bytes).ok_or(BookmarkKeyError::Unknown)?;
        self.keys.generation(epoch)?.open_cursor(realm, ns, &bytes).ok_or(BookmarkKeyError::Unknown)
    }

    /// Open a bookmark issued in `realm`: the commit timestamp it carries, or
    /// `None` — for a malformed bookmark, one in an earlier format, one of an
    /// unknown generation, one whose generation cannot be produced right now
    /// and one issued in another realm alike.
    pub fn open(&self, realm: Realm, bookmark: &str) -> Option<u64> {
        self.open_with(None, realm, bookmark).ok()
    }

    /// [`BookmarkKey::open`], trying `current` — the generation the session
    /// holds — before asking for the one the bookmark names, and saying why
    /// a bookmark did not open: [`BookmarkKeyError::Unavailable`] when the
    /// generation it names cannot be produced right now, and
    /// [`BookmarkKeyError::Unknown`] for everything else `open` refuses.
    pub(crate) fn open_with(
        &self,
        current: Option<&BookmarkCipher>,
        realm: Realm,
        bookmark: &str,
    ) -> Result<u64, BookmarkKeyError> {
        let bytes: [u8; BOOKMARK_LEN] = bookmark
            .strip_prefix(BOOKMARK_PREFIX)
            .and_then(unhex::<BOOKMARK_LEN>)
            .ok_or(BookmarkKeyError::Unknown)?;
        let epoch = engram_crypto::bookmark_epoch(&bytes).ok_or(BookmarkKeyError::Unknown)?;
        let opened = match current {
            Some(c) if c.epoch() == epoch => c.open(realm, &bytes),
            _ => self.keys.generation(epoch)?.open(realm, &bytes),
        };
        opened.ok_or(BookmarkKeyError::Unknown)
    }

    /// The generation `bookmark` names, read without opening it; `None` for
    /// one [`BookmarkKey::open_with`] refuses before it asks for a key.
    pub(crate) fn epoch_of(bookmark: &str) -> Option<KeyEpoch> {
        let bytes: [u8; BOOKMARK_LEN] = bookmark.strip_prefix(BOOKMARK_PREFIX).and_then(unhex::<BOOKMARK_LEN>)?;
        engram_crypto::bookmark_epoch(&bytes)
    }
}

/// The bookmark generation a session seals under, and the key's stamp when
/// it was taken.
pub(crate) type HeldGeneration = Option<(u64, Arc<BookmarkCipher>)>;

/// An opaque bookmark's prefix. `eg:` (the plain clock) and `eg2:` (a nonce
/// stream's envelope) are earlier formats, and are refused.
pub const BOOKMARK_PREFIX: &str = "eg3:";

const HEX: &[u8; 16] = b"0123456789abcdef";

/// Lower-case only: a bookmark has one spelling.
fn nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

/// A change-feed cursor's prefix (A5). Its own, so no cursor is taken for a
/// bookmark or a bookmark for a cursor even before either is opened.
pub const CURSOR_PREFIX: &str = "eg3c:";

/// `N` bytes from exactly `2N` lower-case hex digits.
fn unhex<const N: usize>(hex: &str) -> Option<[u8; N]> {
    let hex = hex.as_bytes();
    if hex.len() != N * 2 {
        return None;
    }
    let mut bytes = [0u8; N];
    for (b, pair) in bytes.iter_mut().zip(hex.chunks_exact(2)) {
        *b = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Some(bytes)
}

/// `prefix` and `bytes` in lower-case hex: one allocation, the string itself.
fn hexed(prefix: &str, bytes: &[u8]) -> String {
    let mut out = String::with_capacity(prefix.len() + bytes.len() * 2);
    out.push_str(prefix);
    for b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

/// The bookmark for `ts` in `realm`: one allocation, the string itself.
pub(crate) fn seal_bookmark(cipher: &BookmarkCipher, realm: Realm, ts: u64) -> String {
    hexed(BOOKMARK_PREFIX, &cipher.seal(realm, ts))
}

/// The change-feed cursor for `ns` of `realm` past `seq` of the node and
/// relationship records of the transaction committed at `ts`: the engine's
/// count, which in an event's `id` also carries the view mark and the
/// last-seen bit, opaque here.
pub(crate) fn seal_cursor(cipher: &BookmarkCipher, realm: Realm, ns: Namespace, ts: u64, seq: u64) -> String {
    hexed(CURSOR_PREFIX, &cipher.seal_cursor(realm, ns, ts, seq))
}

/// Where administrative statements go (security milestone §4.6).
///
/// The session decides whether one may be attempted at all — an
/// authenticated principal, outside an explicit transaction, over TLS, or
/// plaintext from loopback where the server lets loopback administer (the
/// development profile, or an in-process connection), stepped up unless it
/// is the bootstrap session — and hands the rest to the executor, which the
/// SERVER owns: the catalogue, its capability and the key ring are never
/// reachable from a graph.
pub trait AdminExecutor: Send + Sync {
    /// Execute `cmd` for `cx`'s principal. The executor authorizes the
    /// command itself — which right it needs depends on what it names — and
    /// records it through [`AdminContext::record`] BEFORE it changes
    /// anything. That record is durable when `record` returns, so a change
    /// the audit trail cannot take, or cannot make durable, is not made, and
    /// a crash between the two leaves the record on disk.
    fn execute(
        &self,
        cx: &mut AdminContext<'_>,
        cmd: &engram_cypher::AdminCmd,
    ) -> Result<engram_graph::QueryResult, AdminRefusal>;

    /// The realm `cmd` acts in, when it names one: its records are filed
    /// there (remediation plan M32), and so is a refusal the session makes
    /// before the executor sees it — no TLS, no step-up, inside a
    /// transaction — so an attempt on a realm's keys is on that realm's
    /// record whichever check stopped it. `None`, the default: the records
    /// are the session's realm's.
    fn realm_named(&self, cmd: &engram_cypher::AdminCmd) -> Option<Realm> {
        let _ = cmd;
        None
    }
}

/// An administrative statement refused: the code and message the client
/// receives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminRefusal {
    /// The Neo4j status code.
    pub code: &'static str,
    /// What the client is told.
    pub message: String,
    /// The realm whose key a custodian could not produce, and what the
    /// custodian answered (remediation plan M36): the operator's, never the
    /// client's. Set only by [`AdminRefusal::with_keys_unavailable`].
    custodian: Option<(Realm, String)>,
}

/// The words a refusal for keys a custodian could not produce says to its
/// client, where the session puts the reference the operator's log line
/// carries: `keys unavailable (reference 0a1b2c3d4e5f)`.
pub const KEYS_UNAVAILABLE: &str = "keys unavailable";

impl AdminRefusal {
    /// A refusal with `code` and `message`.
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        AdminRefusal {
            code,
            message: message.into(),
            custodian: None,
        }
    }

    /// `Neo.TransientError.General.DatabaseUnavailable`: what `what` needed
    /// was a key of `realm` its custodian could not produce, and `cause` is
    /// what the custodian answered. The client is told `what`, that the keys
    /// are unavailable and a reference; `cause` goes to the operator's log
    /// under that reference, as a key a statement meets is refused
    /// (remediation plan M36).
    pub fn keys_unavailable(what: impl std::fmt::Display, realm: Realm, cause: impl Into<String>) -> Self {
        AdminRefusal::new(
            "Neo.TransientError.General.DatabaseUnavailable",
            format!("{what}: {KEYS_UNAVAILABLE}; retry"),
        )
        .with_keys_unavailable(realm, cause)
    }

    /// This refusal, with `cause` — what a custodian answered for a key of
    /// `realm` — kept from its client. Its message says [`KEYS_UNAVAILABLE`]
    /// where the custodian's answer would have gone, and the session puts the
    /// reference there that the operator's log line carries `cause` under.
    pub fn with_keys_unavailable(mut self, realm: Realm, cause: impl Into<String>) -> Self {
        if !self.message.contains(KEYS_UNAVAILABLE) {
            self.message = format!("{}: {KEYS_UNAVAILABLE}", self.message);
        }
        self.custodian = Some((realm, cause.into()));
        self
    }

    /// The realm and the custodian's answer this refusal keeps from its
    /// client, if it keeps one: for the session to report, and for the
    /// server's own log.
    pub fn custodian(&self) -> Option<(Realm, &str)> {
        self.custodian.as_ref().map(|(r, c)| (*r, c.as_str()))
    }

    /// The message with the custodian's answer after it — for the operator's
    /// log, such as the line a boot writes when work it resumes stops again,
    /// and never for a client.
    pub fn operator_message(&self) -> String {
        match &self.custodian {
            Some((_, cause)) => format!("{} ({cause})", self.message),
            None => self.message.clone(),
        }
    }

    /// `Neo.ClientError.Security.Forbidden`.
    pub fn forbidden(message: impl Into<String>) -> Self {
        AdminRefusal::new("Neo.ClientError.Security.Forbidden", message)
    }

    /// `Neo.ClientError.Statement.SemanticError`: well formed and permitted,
    /// but it cannot be done — the role exists, the realm is unknown.
    pub fn invalid(message: impl Into<String>) -> Self {
        AdminRefusal::new("Neo.ClientError.Statement.SemanticError", message)
    }

    /// The audit trail could not take the statement's record.
    pub fn audit_unavailable() -> Self {
        AdminRefusal::new(AUDIT_UNAVAILABLE, "the audit trail is unavailable; retry")
    }
}

/// Who is asking, and over what.
pub struct AdminCaller<'a> {
    /// The connection.
    pub connection: u64,
    /// The principal.
    pub principal: &'a Principal,
    /// Its compiled policy.
    pub policy: &'a engram_authz::SessionPolicy,
    /// Now, in wall-clock milliseconds.
    pub now_ms: u64,
    /// Whether the connection is TLS.
    pub tls: bool,
    /// Whether the peer is on loopback.
    pub loopback: bool,
    /// The statement's digest, for its audit record.
    pub statement: [u8; 32],
    /// The realm the statement's records are filed under: the session's
    /// bound realm, or the system realm for a session bound to no graph.
    /// The executor narrows it to the realm a statement names, which is the
    /// realm it acts in (remediation plan M32).
    pub realm: Realm,
    /// The share of the audit trail the statement's records take: the
    /// session's own, whatever realm they are filed under (remediation plan
    /// M28). The executor never changes it — a statement naming another
    /// tenant's realm, refused or not, spends its own session's share.
    pub share: AuditShare,
}

/// What an [`AdminExecutor`] is given: the caller, and the audit trail the
/// statement is recorded in.
pub struct AdminContext<'a> {
    /// Who, and over what.
    pub caller: AdminCaller<'a>,
    audit: &'a dyn AuditSink,
    tickets: &'a mut Vec<AuditTicket>,
    home: Option<(Realm, engram_key::Namespace)>,
}

impl<'a> AdminContext<'a> {
    /// A context recording through `audit`; the tickets its records return
    /// are pushed to `tickets`, which the reply waits on.
    pub fn new(caller: AdminCaller<'a>, audit: &'a dyn AuditSink, tickets: &'a mut Vec<AuditTicket>) -> Self {
        AdminContext {
            caller,
            audit,
            tickets,
            home: None,
        }
    }

    /// This context, of a session bound to the namespace `home`; `None`, of
    /// one bound to no graph, as a new context is.
    pub fn at_home(mut self, home: Option<(Realm, engram_key::Namespace)>) -> Self {
        self.home = home;
        self
    }

    /// The namespace the session is bound to, whose databases are the ones a
    /// statement names: `None` for a session bound to no graph.
    pub fn home(&self) -> Option<(Realm, engram_key::Namespace)> {
        self.home
    }

    /// Whether the audit trail's subject table takes `(issuer, subject)` as
    /// an identity of tenant `realm` ([`AuditSink::admits`], L-962): for a
    /// statement that would name a new identity there — a grant — to be
    /// refused by name past the realm's limit, before it records anything.
    pub fn admits(&self, realm: Realm, issuer: &str, subject: &str) -> Result<(), engram_audit::SubjectsAtLimit> {
        self.audit.admits(realm, issuer, subject)
    }

    /// Record `event`, acted by the caller, and return once it is durable
    /// (remediation plan M29). `Err` — the trail cannot take it or could not
    /// make it durable in time, and the executor must not make the change.
    /// The change comes after this returns, so a crash between the two finds
    /// the record on disk: no key destruction, rotation, binding or grant
    /// happens that the trail does not show. The engine worker waits here,
    /// for one fsync of a record the trail has taken — a trail with no room
    /// refuses at once — which an administrative statement, rare and never
    /// on a hot path, can afford where a session's reads cannot.
    pub fn record(&mut self, event: engram_audit::AuditEvent) -> Result<(), AuditRefused> {
        self.audit.record_durable_charged(
            self.caller.connection,
            self.caller.realm,
            Some(self.caller.principal),
            self.caller.share,
            event,
        )?;
        engram_observe::crash_point("bolt.between_an_administrative_record_and_its_change");
        Ok(())
    }

    /// Record `event`, acted by the caller, without waiting for it: the
    /// reply waits on it instead, as a session's refusals do. For a record
    /// no change follows — the detail of a change already on the record, a
    /// listing — so nothing parks on the trail's fsync. `Err` — the trail
    /// cannot take it.
    pub fn record_for_reply(&mut self, event: engram_audit::AuditEvent) -> Result<(), AuditRefused> {
        self.charged_for_reply(Repeats::Never, event)
    }

    /// Record a refusal of the caller's, for its reply to wait on, as one
    /// the caller can repeat (remediation plan M28): the first of its
    /// interval is durable before the reply, and the rest may be counted
    /// into one record, so a principal refused for want of a right neither
    /// parks anybody on the trail's fsync nor floods it. `Err` — the trail
    /// cannot take it.
    pub fn record_refusal(&mut self, event: engram_audit::AuditEvent) -> Result<(), AuditRefused> {
        self.charged_for_reply(Repeats::ByActor, event)
    }

    fn charged_for_reply(&mut self, repeats: Repeats<'_>, event: engram_audit::AuditEvent) -> Result<(), AuditRefused> {
        let charge = Charge {
            share: self.caller.share,
            repeats,
        };
        if let Some(t) = self.audit.record_charged(
            self.caller.connection,
            self.caller.realm,
            Some(self.caller.principal),
            charge,
            event,
        )? {
            self.tickets.push(t);
        }
        Ok(())
    }
}

/// Where a session reads the policy published now: a server's catalogue, or
/// a snapshot a test or a program fixed. Every statement's boundary reads it,
/// from every session, so a source that can lends the snapshot where it is
/// published rather than handing out a count of it: a clone of the
/// snapshot's `Arc` is a count every session's statements write (ledger
/// L-1760). A closure that returns the snapshot is a source, which clones it
/// at each read.
pub trait PolicySource: Send + Sync {
    /// Lend the policy published now to `read`, once, for as long as it
    /// runs.
    fn read(&self, read: &mut dyn FnMut(&PolicySnapshot));

    /// The policy published now, kept, for a caller that holds it past one
    /// read.
    fn snapshot(&self) -> Arc<PolicySnapshot>;
}

impl<F> PolicySource for F
where
    F: Fn() -> Arc<PolicySnapshot> + Send + Sync,
{
    fn read(&self, read: &mut dyn FnMut(&PolicySnapshot)) {
        read(&self())
    }

    fn snapshot(&self) -> Arc<PolicySnapshot> {
        self()
    }
}

impl dyn PolicySource {
    /// What `f` makes of the policy published now, lent for as long as it
    /// runs ([`PolicySource::read`]).
    pub fn with<R>(&self, f: impl FnOnce(&PolicySnapshot) -> R) -> R {
        let (mut f, mut made) = (Some(f), None);
        self.read(&mut |snapshot| {
            if let Some(f) = f.take() {
                made = Some(f(snapshot));
            }
        });
        made.expect("a policy source lends the policy to what reads it")
    }
}

/// What an authenticating session is given.
#[derive(Clone)]
pub struct SessionSecurity {
    /// Verifies credentials.
    pub authenticator: Arc<dyn Authenticator>,
    /// The current catalogue snapshot, lent to each statement's boundary
    /// ([`PolicySource`]).
    pub policy: Arc<dyn PolicySource>,
    /// Wall-clock milliseconds.
    pub clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    /// Failed-login backoff, shared by every session.
    pub throttle: Arc<Mutex<LoginThrottle>>,
    /// The audit trail.
    pub audit: Arc<dyn AuditSink>,
    /// Bookmarks.
    pub bookmarks: Arc<BookmarkKey>,
    /// The longest-lived token accepted, in milliseconds: token lifetime IS
    /// the revocation latency for a validated token, so it is bounded.
    pub max_token_lifetime_ms: Option<u64>,
    /// The namespace a LOGON binds when HELLO named none.
    pub default_namespace: Namespace,
    /// Where administrative statements go; `None` refuses every one.
    pub admin: Option<Arc<dyn AdminExecutor>>,
    /// Administrative statements require a stepped-up principal — a second
    /// factor, or a certificate from an administrative authority. `false`
    /// is a weakened default.
    pub admin_step_up: bool,
    /// Resolve the bound realm's keys at every statement boundary, before the
    /// statement touches the store — a realm whose keys a remote custodian
    /// holds. `Err` refuses the statement: the custodian did not answer, and
    /// the realm is offline until it does. `None` — every key is local.
    pub prepare: Option<PrepareKeys>,
    /// Where a key the engine could not produce INSIDE a statement is
    /// reported: a realm's first key, a rotation's new generation or a column
    /// key met on first use, a write sealed at COMMIT. The statement is
    /// refused as at the boundary, with the reference this returns; `None` —
    /// the client is told the keys are unavailable, and nothing else.
    pub keys_unavailable: Option<ReportKeysUnavailable>,
    /// Rate limits on authenticated statements (§5.2): per principal and
    /// realm, refused with a retry time and never waited on. `None` — none.
    pub limits: Option<Arc<engram_authz::Limiter>>,
    /// Whether the revocation lists the server serves NOW name a
    /// connection's client certificate, or an intermediate it verified
    /// through. Asked at the LOGON, at every statement boundary and at every
    /// PULL and DISCARD of a session whose connection presented one, so a
    /// certificate a reloaded list revokes is refused at its session's next
    /// statement, and reads nothing more of what it holds, rather than only
    /// at its next handshake (remediation plan L1) — once for each
    /// configuration served where the session is told which serves
    /// ([`crate::BoltServer::set_revocation_lists_served`]). `None` — only
    /// the handshake checks revocation.
    pub certificate_revoked: Option<CertificateRevoked>,
}

/// Whether the server's revocation lists, as they stand now, revoke a
/// connection's client certificate ([`SessionSecurity::certificate_revoked`]).
pub type CertificateRevoked = Arc<dyn Fn(&PeerCert) -> bool + Send + Sync>;

/// Which revocation lists the server serves now, as a number that differs
/// for each TLS configuration it has served. The answer [`CertificateRevoked`]
/// gives for a connection's certificate changes only when the lists do, so
/// a session that has asked it once asks again only after this has changed
/// — a reload — rather than at every PULL and every statement
/// ([`crate::BoltServer::set_revocation_lists_served`]).
pub type RevocationListsServed = Arc<dyn Fn() -> u64 + Send + Sync>;

/// Verify `creds` — the one place a session's credential is checked, on
/// whichever thread runs it — from `source`, as the login throttle counts it
/// ([`source_prefix`]). A failure is charged to the throttle as it is
/// decided, so the next attempt from the same source or for the same
/// principal sees it however many were waiting beside it.
pub(crate) fn verify(
    sec: &SessionSecurity,
    creds: &engram_authz::Credentials<'_>,
    source: &str,
    claimed: Option<&str>,
    now_ms: u64,
) -> Result<Principal, engram_authz::AuthError> {
    let verdict = sec.authenticator.authenticate_from(creds, source, now_ms);
    if let Err(e) = &verdict {
        charge(sec, e, source, claimed, now_ms);
    }
    verdict
}

/// Charge a refused credential to the throttle — unless the refusal decided
/// nothing about the credential: a throttle's own refusal, or a provider
/// that could not be asked. Charging an outage would leave everyone who
/// retried through it throttled once it ended. A refusal decided before
/// anything the credential claims was verified — a token whose signature did
/// not verify — is charged as one that may be anyone's.
pub(crate) fn charge(
    sec: &SessionSecurity,
    e: &engram_authz::AuthError,
    source: &str,
    claimed: Option<&str>,
    now_ms: u64,
) {
    use engram_authz::AuthError;
    if matches!(e, AuthError::Throttled { .. } | AuthError::ProviderUnavailable { .. }) {
        return;
    }
    let mut throttle = sec.throttle.lock().unwrap_or_else(|x| x.into_inner());
    if e.verified_nothing() {
        throttle.record_unverified_failure(source, claimed, now_ms);
    } else {
        throttle.record_failure(source, claimed, now_ms);
    }
}

/// A LOGON whose credential waits to be verified off the thread that runs
/// its session's statements (remediation plan H11): what
/// [`crate::BoltServer::take_pending_logon`] hands the server once the
/// session was told to defer. Verifying costs a password's key stretching —
/// argon2's memory and time — or an identity provider's round trip, and on
/// the session's thread either would hold every other session that thread
/// serves. The server verifies it on a thread of its own and hands the
/// [`LogonVerdict`] back to [`crate::BoltServer::deliver_logon`]; the
/// session answers nothing, the LOGON or anything sent behind it, until
/// then. The credential is overwritten when this is dropped.
pub struct PendingLogon {
    pub(crate) ticket: u64,
    pub(crate) creds: engram_authz::OwnedCredentials,
    pub(crate) source: String,
    pub(crate) claimed: Option<String>,
    pub(crate) security: Arc<SessionSecurity>,
    /// Set once the session that handed it over has ended, however it
    /// ended: nobody is left to answer.
    pub(crate) ended: Arc<AtomicBool>,
    /// The coordinate the session's HELLO claimed: its realm, if it named
    /// one, and its namespace or the default one. What answering the LOGON
    /// binds, if the principal proves it ([`LogonVerdict::opens`]).
    pub(crate) coordinate: (Option<Realm>, Namespace),
}

impl PendingLogon {
    /// Verify it, on the calling thread — unless its session has ended
    /// meanwhile: a credential nobody is left to answer is not verified, and
    /// nothing is charged for it, so a client that hands one over and closes
    /// its connection spends no key stretching or provider round trip, and
    /// holds no place among those verifying, past its connection.
    ///
    /// The throttle is asked again first: a LOGON may have waited here while
    /// others from its source, or for its principal, failed — without
    /// asking, a burst queued together would all be verified before the
    /// first failure counted. A failure is charged as it is decided.
    pub fn authenticate(&self) -> LogonVerdict {
        if self.ended.load(Ordering::Acquire) {
            sometimes!("bolt.a logon whose session had ended was not verified", true);
            counted!("bolt.logons not verified because their session had ended");
            return self.unattempted();
        }
        let sec = &self.security;
        let now = (sec.clock)();
        let checked = sec
            .throttle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .check(&self.source, self.claimed.as_deref(), now);
        let outcome = match checked {
            Err(retry_after_ms) => Err(engram_authz::AuthError::Throttled { retry_after_ms }),
            Ok(()) => verify(sec, &self.creds.borrow(), &self.source, self.claimed.as_deref(), now),
        };
        LogonVerdict {
            ticket: self.ticket,
            outcome: Verdict::Verified(outcome),
            coordinate: self.coordinate,
        }
    }

    /// The source the LOGON came from, as the login throttle counts it and
    /// its authenticator is told it ([`source_prefix`]): a socket peer's
    /// address, an IPv6 one by its /64, or the name the server gave a
    /// connection that has none — a program's own in-process one, or a
    /// client a gateway relayed. What a server shares the room LOGONs wait in
    /// out by, so one source cannot take all of it.
    pub fn source(&self) -> &str {
        &self.source
    }

    /// The verdict for a LOGON nothing verified — there was no room to
    /// queue it. The session refuses it as transient, and charges it to no
    /// throttle: it decided nothing about the credential.
    pub fn unattempted(&self) -> LogonVerdict {
        LogonVerdict {
            ticket: self.ticket,
            outcome: Verdict::Unattempted,
            coordinate: self.coordinate,
        }
    }

    /// The verdict for a LOGON refused a place to wait because its source's
    /// LOGONs hold the source's share of those places already. Refused as
    /// transient and charged to no throttle, as [`PendingLogon::unattempted`]
    /// is, but recorded and answered as what it was: the threads may be
    /// idle and the queue nearly empty, and the operator's record must not
    /// call one address's share a server out of capacity.
    pub fn at_source_share(&self) -> LogonVerdict {
        LogonVerdict {
            ticket: self.ticket,
            outcome: Verdict::AtSourceShare,
            coordinate: self.coordinate,
        }
    }

    /// The verdict for a LOGON whose verification ended without an answer:
    /// the authenticator panicked. Refused as transient and charged to no
    /// throttle, as [`PendingLogon::unattempted`] is, but recorded as what
    /// it was — the operator's record must not call a crash a full queue.
    pub fn crashed(&self) -> LogonVerdict {
        LogonVerdict {
            ticket: self.ticket,
            outcome: Verdict::Crashed,
            coordinate: self.coordinate,
        }
    }
}

impl std::fmt::Debug for PendingLogon {
    /// Names the ticket and the scheme, never the secret.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingLogon")
            .field("ticket", &self.ticket)
            .field("scheme", &self.creds.borrow().scheme())
            .finish_non_exhaustive()
    }
}

/// Marks the session of a handed-over LOGON ended when it is dropped: held
/// by the session while the LOGON waits, so a session dropped for any reason
/// — closed, refused at the wire, or after a panic — tells its credential.
pub(crate) struct SessionEnds(pub(crate) Arc<AtomicBool>);

impl Drop for SessionEnds {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

/// What became of a [`PendingLogon`], for the session that produced it.
#[derive(Debug)]
pub struct LogonVerdict {
    pub(crate) ticket: u64,
    pub(crate) outcome: Verdict,
    /// The coordinate its LOGON's HELLO claimed ([`PendingLogon`]).
    pub(crate) coordinate: (Option<Realm>, Namespace),
}

impl LogonVerdict {
    /// The graph answering this verdict opens, when its credential verified
    /// a principal that belongs to the realm its LOGON binds: the realm its
    /// HELLO named, or, for a HELLO that named none, the principal's realm
    /// when it has just one — in the namespace its HELLO named, or the
    /// default one. `None` for a credential refused or not verified, and for
    /// a principal that does not belong to that realm, whose LOGON is refused
    /// or binds no graph.
    ///
    /// Proven by the credential, so a server may count the turn that answers
    /// the verdict to that realm (remediation plan F217.b): opening a graph
    /// can wait on its tenant's key manager, and that wait is the tenant's to
    /// share, not every tenant's. A coordinate HELLO named is no proof of
    /// anything: anyone can name any realm.
    pub fn opens(&self) -> Option<(Realm, Namespace)> {
        let Verdict::Verified(Ok(principal)) = &self.outcome else {
            return None;
        };
        let (named, ns) = self.coordinate;
        let realms = principal.realms();
        logon_realm(named, realms)
            .filter(|r| realms.contains(r))
            .map(|r| (r, ns))
    }
}

/// The realm a LOGON binds, for a HELLO that named `named` and a principal
/// that belongs to `realms`: the one named, or, when none was, the
/// principal's realm when it has just one. Bound only if the principal
/// belongs to it, and may use its graph.
pub(crate) fn logon_realm(
    named: Option<Realm>,
    realms: &std::collections::BTreeSet<Realm>,
) -> Option<Realm> {
    match named {
        Some(r) => Some(r),
        None if realms.len() == 1 => realms.iter().next().copied(),
        None => None,
    }
}

/// A verdict's substance.
#[derive(Debug)]
pub(crate) enum Verdict {
    /// The authenticator's answer, or the throttle's.
    Verified(Result<Principal, engram_authz::AuthError>),
    /// Nothing verified it: no room to queue it, or its session ended first.
    Unattempted,
    /// Nothing verified it: its source's LOGONs held the source's share of
    /// the room to queue it.
    AtSourceShare,
    /// Its verification ended without an answer.
    Crashed,
}

/// The code a LOGON nothing could verify is refused with: Neo4j's own, for
/// a request no thread was free to serve. Transient, so a driver retries.
pub const AUTHENTICATION_AT_CAPACITY: &str = "Neo.TransientError.Request.NoThreadsAvailable";

/// The `retry_after_ms` a LOGON refused with [`AUTHENTICATION_AT_CAPACITY`]
/// is told. A fixed second: the queue drains as fast as credentials verify,
/// which is the authenticators' to say and not known here, and a retry
/// refused again costs its client a round trip and nothing more.
pub const AUTHENTICATION_RETRY_AFTER_MS: u64 = 1_000;

/// The failure code for a LOGON past the connections its principal, or its
/// realm's sessions together, may hold (remediation plan M41). Transient: a
/// driver retries it, and it succeeds once one of those connections closes.
/// The message names which cap it met.
pub const CONNECTIONS_AT_CAPACITY: &str = "Neo.TransientError.General.ConnectionLimitExceeded";

/// Resolves a realm's keys before a statement, or refuses it with the
/// reference the server logged the custodian's answer under.
pub type PrepareKeys = Arc<dyn Fn(Realm) -> Result<(), KeysUnavailable> + Send + Sync>;

/// Reports why a statement in a realm met a key the engine could not produce
/// — the text is the custodian's answer — and returns the reference the
/// server logged it under.
pub type ReportKeysUnavailable = Arc<dyn Fn(Realm, &str) -> KeysUnavailable + Send + Sync>;

/// A realm's keys could not be resolved: its custodian refused or did not
/// answer. The client is told only that, and this reference. What the
/// custodian answered — OpenBao's method, path, status and errors — names
/// its layout and its keys, so it stays with the server, on the operator's
/// log line that carries the same reference. The type holds nothing else,
/// so no custodian's text can reach a client through it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeysUnavailable {
    /// The correlation id: random, so it says nothing about how many
    /// refusals came before it. One outage keeps one reference, so every
    /// client it refuses quotes the same log line.
    pub reference: [u8; 6],
    /// Whether this is the refusal that wrote the reference's log line. The
    /// session puts that one on the audit trail; the refusals after it under
    /// the same reference are the same outage, already on the record.
    pub first: bool,
}

impl std::fmt::Display for KeysUnavailable {
    /// The reference as lower-case hex, the one spelling the client and the
    /// log line share.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.reference.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

/// One token of a statement as the audit digest and a log line's shape both
/// see it: a literal reduced to its class, anything else as it lexed. The one
/// normaliser behind [`statement_digest`] and
/// [`crate::statement_log::statement_shape`], so the shape a log line shows
/// and the digest beside it describe the same statement.
pub(crate) enum Masked {
    /// A literal, with its value gone: `b's'` a string, `b'i'` an integer,
    /// `b'f'` a float, `b'b'` a boolean, and `b'w'` a word that may be a name.
    Literal(u8),
    /// Any other token.
    Kept(engram_cypher::TokenKind),
}

/// `query`'s tokens, every literal masked; the lexer's refusal when it does
/// not lex. Comments are not tokens, so they are gone too, and so are the
/// `CYPHER` and the options before it: they say nothing of what it does.
pub(crate) fn masked_tokens(query: &str) -> Result<Vec<Masked>, engram_cypher::LexError> {
    use engram_cypher::TokenKind;
    let text = engram_cypher::tokens_of_statement(query)?;
    let slip = crate::database_names::is_a_slip(query, &text);
    let mut tokens: Vec<Masked> = text
        .into_iter()
        .map(|t| match t.kind {
            TokenKind::Str(_) => Masked::Literal(b's'),
            TokenKind::Int(_) | TokenKind::LeastInt => Masked::Literal(b'i'),
            TokenKind::Float(_) => Masked::Literal(b'f'),
            // The lexer spells a boolean as a keyword, but it is the client's
            // value as a string is. `NULL` is kept: `IS NULL` is syntax, and a
            // null carries no value.
            TokenKind::Keyword("TRUE" | "FALSE") => Masked::Literal(b'b'),
            other => Masked::Kept(other),
        })
        .collect();
    // Options that are refused leave no place where the statement begins, and
    // a database's name is found by its place: any word may be one, a word of
    // the language too.
    if engram_cypher::options_are_refused(query) {
        for t in tokens.iter_mut().skip(1) {
            if matches!(t, Masked::Kept(TokenKind::Ident(_) | TokenKind::Keyword(_) | TokenKind::Param(_))) {
                *t = Masked::Literal(b'w');
            }
        }
        return Ok(tokens);
    }
    if slip {
        crate::database_names::mask_a_slip(&mut tokens);
        return Ok(tokens);
    }
    // A database's name is its tenant's text.
    crate::database_names::mask(&mut tokens);
    Ok(tokens)
}

/// For a statement that does not lex, refused as `e`: the masked tokens of
/// the part before the byte the lexer refused at — none when that part does
/// not lex either — and that byte. The shape and the digest of such a
/// statement are both taken over this, so they describe the same part.
pub(crate) fn masked_prefix(query: &str, e: &engram_cypher::LexError) -> (Vec<Masked>, usize) {
    let at = e.at();
    let lexed = query.get(..at).and_then(|p| masked_tokens(p).ok()).unwrap_or_default();
    (lexed, at)
}

/// A statement's digest for the audit trail: BLAKE3 over its tokens with
/// every LITERAL masked, so two runs of one statement shape share a digest
/// and no literal — the very value a policy may protect — is recoverable
/// from it by guessing. A statement that does not lex is digested as the
/// masked part before the byte the lexer refused at — the part its log shape
/// shows — marked as not lexing so it shares a digest with no statement that
/// does. That byte is left out: it moves with the length of the literals
/// before it.
pub fn statement_digest(query: &str) -> [u8; 32] {
    use engram_cypher::TokenKind;
    let mut h = blake3::Hasher::new();
    h.update(b"engram-statement-shape-v1\0");
    let (tokens, lexed) = match masked_tokens(query) {
        Ok(tokens) => (tokens, true),
        Err(e) => (masked_prefix(query, &e).0, false),
    };
    for t in tokens {
        match t {
            Masked::Literal(class) => h.update(&[0x01, class]),
            Masked::Kept(TokenKind::Ident(s)) => {
                h.update(b"\x02");
                h.update(s.as_bytes())
            }
            Masked::Kept(TokenKind::Param(p)) => {
                h.update(b"\x03");
                h.update(p.as_bytes())
            }
            Masked::Kept(TokenKind::Keyword(k)) => {
                h.update(b"\x04");
                h.update(k.as_bytes())
            }
            Masked::Kept(other) => {
                h.update(b"\x05");
                h.update(format!("{other:?}").as_bytes())
            }
        };
    }
    if !lexed {
        h.update(b"\x06unlexable");
    }
    *h.finalize().as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verdict(outcome: Verdict, coordinate: (Option<Realm>, Namespace)) -> LogonVerdict {
        LogonVerdict {
            ticket: 0,
            outcome,
            coordinate,
        }
    }

    fn verified(realms: &[u32]) -> Verdict {
        Verdict::Verified(Ok(Principal::new(engram_authz::PrincipalParts {
            subject: "alice".into(),
            issuer: "local".into(),
            realms: realms.iter().map(|r| Realm(*r)).collect(),
            ..Default::default()
        })))
    }

    /// The graph a verdict's answer opens is one its credential proved: the
    /// realm HELLO named only if the principal belongs to it — a peer that
    /// names another tenant's realm proves nothing — and, for a HELLO that
    /// named none, the principal's one realm, as the LOGON binds it. A
    /// credential refused, or not verified, proves no realm.
    #[test]
    fn a_verdict_opens_only_a_realm_its_credential_proved() {
        let ns = Namespace(3);
        assert_eq!(verdict(verified(&[1]), (Some(Realm(1)), ns)).opens(), Some((Realm(1), ns)));
        assert_eq!(
            verdict(verified(&[1]), (Some(Realm(2)), ns)).opens(),
            None,
            "a realm HELLO named that the principal does not belong to"
        );
        assert_eq!(
            verdict(verified(&[1]), (None, ns)).opens(),
            Some((Realm(1), ns)),
            "a HELLO that named no realm, as the standard drivers send it"
        );
        assert_eq!(verdict(verified(&[1, 2]), (None, ns)).opens(), None, "no one realm to bind");
        let refused = Verdict::Verified(Err(engram_authz::AuthError::Unauthenticated));
        for outcome in [refused, Verdict::Unattempted, Verdict::AtSourceShare, Verdict::Crashed] {
            assert_eq!(verdict(outcome, (Some(Realm(1)), ns)).opens(), None, "no credential verified");
        }
    }

    /// An IPv4 peer that a translator in front of an IPv6-only listener
    /// carries, in the well-known prefix 64:ff9b::/96, is the peer of the
    /// IPv4 address it carries, as it is that address's source: every peer
    /// the translator carries shares its one /48, and taken by it they would
    /// be one peer, each held back by the others' records in every group.
    /// An IPv6 site is still one peer across its /64s.
    #[test]
    fn a_peer_a_translator_carries_is_the_peer_of_its_ipv4_address() {
        let translated = SourcePeer::of("64:ff9b::a00:1");
        assert_eq!(translated, SourcePeer::of("10.0.0.1"), "a translated peer is not its IPv4 address's peer");
        assert_ne!(
            translated,
            SourcePeer::of("64:ff9b::a00:2"),
            "two IPv4 peers one translator carries are one peer"
        );
        assert_eq!(
            SourcePeer::of("2001:db8:1:1::5"),
            SourcePeer::of("2001:db8:1:2::5"),
            "two /64s of one IPv6 /48 are two peers"
        );
    }

    /// A client a program relays, labelled by its IPv6 address, is one peer
    /// across its site's /64s, as a socket's peer is, and still apart from
    /// the socket peer its label names. Keyed by its /64, each of a relayed
    /// site's 65,536 /64s was a peer of its own in the unauthenticated share.
    #[test]
    fn a_relayed_ipv6_client_is_the_peer_of_its_48_as_a_sockets_peer_is() {
        let relayed = |label: &str| SourcePeer::of(&engram_authz::forwarded_source(label));
        assert_eq!(
            relayed("2001:db8:1:1::5"),
            relayed("2001:db8:1:2::5"),
            "two /64s of one relayed IPv6 /48 are two peers"
        );
        assert_ne!(relayed("2001:db8:1:1::5"), relayed("2001:db8:2:1::5"), "two relayed /48s are one peer");
        assert_ne!(
            relayed("2001:db8:1:1::5"),
            SourcePeer::of("2001:db8:1:1::5"),
            "a relayed client is the peer of the socket its label names"
        );
        assert_eq!(
            relayed("64:ff9b::a00:1"),
            relayed("10.0.0.1"),
            "a relayed translated peer is not its IPv4 address's peer"
        );
        assert_ne!(relayed("gateway-user-1"), relayed("gateway-user-2"), "two labels that are not addresses are one peer");
    }
}
